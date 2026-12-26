//! # Secure Agentic Wasm Tool-Use Runner with Zero-Copy Apache Arrow & eBPF Isolation
//!
//! Executes Wasm/WAT plugins from `plugins/wasm/` inside metered `wasmtime` sandboxes with:
//! 1. **Capability Manifest Enforcement** (`*.capabilities.json`: path, network, fuel, memory limits).
//! 2. **eBPF & Kernel Seccomp-BPF Binding** (`EbpfSyscallSandbox` + `deploy/ebpf/hgb_syscall_sandbox.bpf.o`
//!    ELF verification, `hgb_policy_map` layout packing, and optional per-worker-thread `SECCOMP_MODE_FILTER`).
//! 3. **Zero-Copy Apache Arrow Data Passing**: binds host `ArrowArray` / `&[f32]` / `&mut [f32]` buffers directly
//!    as `hgb_arrow::{read_f32, write_f32, col_len}` imports without copying tensors into Wasm linear memory.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use wasmtime::{Caller, Config, Engine, Linker, Module, Store, Val};

use crate::arrow_flatbuffers_ipc::ArrowArray;
use crate::autonomous_wasm_plugin_healer::inspect_wasm_memory_limits;
use crate::ebpf_syscall_sandbox::{
    EbpfEnforcementMode, EbpfSyscallPolicy, EbpfSyscallSandbox,
};
use crate::error::{HgbError, Result};

/// Default plugin capability limits when a companion `.capabilities.json` is minimal or omitted.
pub const DEFAULT_PLUGIN_FUEL_LIMIT: u64 = 2_000_000;
pub const DEFAULT_PLUGIN_MAX_MEMORY_BYTES: u64 = 16 * 1024 * 1024;
const BLOCKED_IMDS_HOSTS: &[&str] = &[
    "169.254.169.254",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata.goog",
];
const SENSITIVE_SYSTEM_PREFIXES: &[&str] = &[
    "/proc",
    "/sys",
    "/etc/shadow",
    "/etc/sudoers",
    "/root",
    "/dev/mem",
    "/boot",
];

/// Capability contract parsed from `plugins/wasm/<plugin>.capabilities.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginCapabilityManifest {
    #[serde(default)]
    pub allowed_read_paths: Vec<String>,
    #[serde(default)]
    pub allowed_write_paths: Vec<String>,
    #[serde(default)]
    pub allowed_network_hosts: Vec<String>,
    #[serde(default = "default_fuel_limit")]
    pub fuel_limit: u64,
    #[serde(default = "default_max_memory_bytes")]
    pub max_memory_bytes: u64,
    #[serde(default)]
    pub allow_arrow_zero_copy: bool,
    #[serde(default)]
    pub allow_arrow_write: bool,
}

fn default_fuel_limit() -> u64 {
    DEFAULT_PLUGIN_FUEL_LIMIT
}

fn default_max_memory_bytes() -> u64 {
    DEFAULT_PLUGIN_MAX_MEMORY_BYTES
}

impl Default for PluginCapabilityManifest {
    fn default() -> Self {
        Self {
            allowed_read_paths: Vec::new(),
            allowed_write_paths: Vec::new(),
            allowed_network_hosts: Vec::new(),
            fuel_limit: DEFAULT_PLUGIN_FUEL_LIMIT,
            max_memory_bytes: DEFAULT_PLUGIN_MAX_MEMORY_BYTES,
            allow_arrow_zero_copy: true,
            allow_arrow_write: false,
        }
    }
}

/// Scalar Wasm argument / return value matching `wasmtime::Val` primitives.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum WasmScalarVal {
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
}

impl WasmScalarVal {
    fn to_wasmtime_val(self) -> Val {
        match self {
            Self::I32(v) => Val::I32(v),
            Self::I64(v) => Val::I64(v),
            Self::F32(v) => Val::F32(v.to_bits()),
            Self::F64(v) => Val::F64(v.to_bits()),
        }
    }

    fn from_wasmtime_val(v: &Val) -> Result<Self> {
        match *v {
            Val::I32(x) => Ok(Self::I32(x)),
            Val::I64(x) => Ok(Self::I64(x)),
            Val::F32(bits) => Ok(Self::F32(f32::from_bits(bits))),
            Val::F64(bits) => Ok(Self::F64(f64::from_bits(bits))),
            _ => Err(HgbError::Execution(
                "Unsupported non-scalar Wasm return type".into(),
            )),
        }
    }

    pub fn as_i32(self) -> Option<i32> {
        match self {
            Self::I32(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_f32(self) -> Option<f32> {
        match self {
            Self::F32(v) => Some(v),
            _ => None,
        }
    }
}

/// Configuration for `AgenticWasmPluginRunner`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgenticWasmRunnerConfig {
    pub require_verified_ebpf_object: bool,
    pub apply_worker_seccomp: bool,
    pub deny_all_network_hosts: bool,
    pub hard_memory_cap_bytes: u64,
}

impl Default for AgenticWasmRunnerConfig {
    fn default() -> Self {
        Self {
            require_verified_ebpf_object: true,
            apply_worker_seccomp: false,
            deny_all_network_hosts: true,
            hard_memory_cap_bytes: 32 * 1024 * 1024,
        }
    }
}

/// Validated plugin descriptor cached in `AgenticWasmPluginRunner`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgenticWasmPlugin {
    pub name: String,
    pub source_path: PathBuf,
    pub blake3_digest: String,
    pub wasm_bytes: Vec<u8>,
    pub capabilities: PluginCapabilityManifest,
    pub wit_source: Option<String>,
}

/// Host bindings backing zero-copy Apache Arrow columns inside a single Wasm invocation.
#[derive(Default)]
pub struct ArrowZeroCopyBindings<'a> {
    pub read_columns: HashMap<i32, &'a [f32]>,
    pub write_columns: HashMap<i32, &'a mut [f32]>,
}

impl<'a> ArrowZeroCopyBindings<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_read_slice(mut self, col_id: i32, slice: &'a [f32]) -> Self {
        self.read_columns.insert(col_id, slice);
        self
    }

    pub fn with_write_slice(mut self, col_id: i32, slice: &'a mut [f32]) -> Self {
        self.write_columns.insert(col_id, slice);
        self
    }

    /// Borrows a Float32 Apache Arrow `ArrowArray` buffer cleanly without copying data.
    pub fn with_arrow_f32_array(mut self, col_id: i32, arr: &'a ArrowArray) -> Result<Self> {
        let slice = borrow_arrow_f32_slice(arr)?;
        self.read_columns.insert(col_id, slice);
        Ok(self)
    }
}

/// Safely borrows a flat non-null Float32 buffer from an Apache Arrow C Data `ArrowArray`.
pub fn borrow_arrow_f32_slice(arr: &ArrowArray) -> Result<&[f32]> {
    if arr.length < 0 || arr.offset < 0 {
        return Err(HgbError::InvalidInput("Negative ArrowArray length or offset".into()));
    }
    if arr.null_count != 0 {
        return Err(HgbError::InvalidInput(
            "Zero-copy Arrow host view requires non-null primitive array".into(),
        ));
    }
    if arr.length == 0 {
        return Ok(&[]);
    }
    if arr.n_buffers < 2 || arr.buffers.is_null() {
        return Err(HgbError::InvalidInput("ArrowArray missing data buffer slot".into()));
    }
    // SAFETY: Caller owns shared `&ArrowArray` whose `buffers[1]` holds `offset + length` f32 elements.
    let data_ptr = unsafe { *arr.buffers.add(1) };
    if data_ptr.is_null() {
        return Err(HgbError::InvalidInput("ArrowArray data buffer pointer is null".into()));
    }
    let ptr_addr = data_ptr as usize + (arr.offset as usize) * std::mem::size_of::<f32>();
    if !ptr_addr.is_multiple_of(std::mem::align_of::<f32>()) {
        return Err(HgbError::InvalidInput("ArrowArray f32 buffer is unaligned".into()));
    }
    // SAFETY: Alignment verified above and `arr` borrow outlives the returned slice.
    Ok(unsafe { std::slice::from_raw_parts(ptr_addr as *const f32, arr.length as usize) })
}

struct ArrowHostState {
    read_cols: HashMap<i32, (*const f32, usize)>,
    write_cols: HashMap<i32, (*mut f32, usize)>,
    allow_write: bool,
    read_ops: u64,
    write_ops: u64,
    limits: wasmtime::StoreLimits,
}

// SAFETY: Pointers inside `ArrowHostState` live strictly within the enclosing synchronous Wasm call.
unsafe impl Send for ArrowHostState {}

/// Structured security + performance receipt returned for every tool execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgenticWasmExecutionReport {
    pub plugin_name: String,
    pub function_name: String,
    pub plugin_blake3: String,
    pub results: Vec<WasmScalarVal>,
    pub fuel_limit: u64,
    pub fuel_consumed: u64,
    pub wasm_memory_bytes: u64,
    pub duration_us: u64,
    pub arrow_zero_copy_reads: u64,
    pub arrow_zero_copy_writes: u64,
    pub ebpf_object_verified: bool,
    pub ebpf_policy_map_hex: String,
    pub seccomp_filter_instructions: usize,
}

/// Validates a plugin's capability manifest against `EbpfSyscallPolicy` and host boundaries.
pub fn validate_plugin_capabilities(
    plugin_name: &str,
    caps: &PluginCapabilityManifest,
    ebpf_policy: &EbpfSyscallPolicy,
    cfg: &AgenticWasmRunnerConfig,
) -> Result<()> {
    if caps.fuel_limit == 0 {
        return Err(HgbError::SandboxViolation(format!(
            "Plugin '{plugin_name}' fuel_limit must be > 0"
        )));
    }
    let effective_cap = cfg.hard_memory_cap_bytes.max(65536);
    if caps.max_memory_bytes == 0 || caps.max_memory_bytes > effective_cap {
        return Err(HgbError::SandboxViolation(format!(
            "Plugin '{plugin_name}' max_memory_bytes {} exceeds hard limit {effective_cap}",
            caps.max_memory_bytes
        )));
    }

    if cfg.deny_all_network_hosts && !caps.allowed_network_hosts.is_empty() {
        return Err(HgbError::SandboxViolation(format!(
            "Plugin '{plugin_name}' requests network hosts {:?} under strict airgapped eBPF policy",
            caps.allowed_network_hosts
        )));
    }

    for host in &caps.allowed_network_hosts {
        let lower = host.trim().to_ascii_lowercase();
        if lower == "*" || lower == "0.0.0.0" {
            return Err(HgbError::SandboxViolation(format!(
                "Wildcard network host '{host}' rejected by security policy"
            )));
        }
        if ebpf_policy.deny_imds_ssrf && BLOCKED_IMDS_HOSTS.iter().any(|b| lower.contains(b)) {
            return Err(HgbError::SandboxViolation(format!(
                "Metadata service SSRF target '{host}' blocked by eBPF policy"
            )));
        }
    }

    for p in caps
        .allowed_read_paths
        .iter()
        .chain(caps.allowed_write_paths.iter())
    {
        if p.contains("..") || SENSITIVE_SYSTEM_PREFIXES.iter().any(|s| p.starts_with(s)) {
            return Err(HgbError::SandboxViolation(format!(
                "Unsafe filesystem capability '{p}' blocked for plugin '{plugin_name}'"
            )));
        }
    }

    Ok(())
}

/// Secure Wasm plugin runner tying Wasmtime fuel/memory bounds to eBPF syscall policies and zero-copy Arrow.
pub struct AgenticWasmPluginRunner {
    config: AgenticWasmRunnerConfig,
    ebpf_sandbox: EbpfSyscallSandbox,
    engine: Engine,
    plugins: Arc<RwLock<HashMap<String, AgenticWasmPlugin>>>,
    modules: Arc<RwLock<HashMap<String, Module>>>,
}

impl AgenticWasmPluginRunner {
    pub fn new(ebpf_policy: EbpfSyscallPolicy, config: AgenticWasmRunnerConfig) -> Result<Self> {
        let mut wt_cfg = Config::new();
        wt_cfg.consume_fuel(true);
        wt_cfg.wasm_memory64(false);
        let engine = Engine::new(&wt_cfg)
            .map_err(|e| HgbError::Execution(format!("Failed to build Wasmtime engine: {e}")))?;

        let ebpf_sandbox = EbpfSyscallSandbox::new(ebpf_policy);
        if config.require_verified_ebpf_object && ebpf_sandbox.bpf_object_path.is_some() {
            let _ = ebpf_sandbox.verify_object()?;
        }

        Ok(Self {
            config,
            ebpf_sandbox,
            engine,
            plugins: Arc::new(RwLock::new(HashMap::new())),
            modules: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub fn ebpf_sandbox(&self) -> &EbpfSyscallSandbox {
        &self.ebpf_sandbox
    }

    /// Scans `plugins_dir` (e.g. `plugins/wasm/`) for `.wasm`/`.wat` plugins and companion manifests.
    pub fn scan_plugins_dir(&self, plugins_dir: impl AsRef<Path>) -> Result<Vec<String>> {
        let dir = plugins_dir.as_ref();
        if !dir.is_dir() {
            return Err(HgbError::NotFound(format!(
                "Wasm plugins directory not found: {}",
                dir.display()
            )));
        }
        let mut loaded = Vec::new();
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .map_err(|e| HgbError::Storage(format!("Failed reading {}: {e}", dir.display())))?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();

        for path in entries {
            if !path.is_file() {
                continue;
            }
            let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
                continue;
            };
            if !matches!(ext, "wat" | "wasm") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };

            // Prefer `.wasm` over `.wat` if both share the same stem
            if ext == "wat" && dir.join(format!("{stem}.wasm")).is_file() {
                continue;
            }

            let raw_bytes = fs::read(&path)
                .map_err(|e| HgbError::Storage(format!("Failed reading plugin {}: {e}", path.display())))?;
            let wasm_bytes = if ext == "wat" {
                wat::parse_bytes(&raw_bytes)
                    .map_err(|e| HgbError::Execution(format!("Invalid WAT in {}: {e}", path.display())))?
            } else {
                raw_bytes
            };

            let cap_path = dir.join(format!("{stem}.capabilities.json"));
            let capabilities = if cap_path.is_file() {
                let raw_cap = fs::read_to_string(&cap_path).map_err(|e| {
                    HgbError::Storage(format!("Failed reading {}: {e}", cap_path.display()))
                })?;
                serde_json::from_str::<PluginCapabilityManifest>(&raw_cap).map_err(|e| {
                    HgbError::InvalidInput(format!("Invalid capability JSON {}: {e}", cap_path.display()))
                })?
            } else {
                PluginCapabilityManifest::default()
            };

            let wit_path = dir.join(format!("{stem}.wit"));
            let wit_source = if wit_path.is_file() {
                fs::read_to_string(&wit_path).ok()
            } else {
                None
            };

            let stem_owned = stem.to_string();
            self.register_plugin_bytes(&stem_owned, path, &wasm_bytes, capabilities, wit_source)?;
            loaded.push(stem_owned);
        }

        Ok(loaded)
    }

    /// Validates capability boundaries, Wasm memory limits, and compiles + registers a plugin module.
    pub fn register_plugin_bytes(
        &self,
        name: &str,
        source_path: PathBuf,
        wasm_bytes: &[u8],
        capabilities: PluginCapabilityManifest,
        wit_source: Option<String>,
    ) -> Result<AgenticWasmPlugin> {
        validate_plugin_capabilities(name, &capabilities, &self.ebpf_sandbox.policy, &self.config)?;

        let limits = inspect_wasm_memory_limits(wasm_bytes)?;
        let allowed_pages = (capabilities.max_memory_bytes / 65536).max(1) as u32;
        if limits.initial_pages > allowed_pages {
            return Err(HgbError::SandboxViolation(format!(
                "Plugin '{name}' initial memory {} pages exceeds capability cap {allowed_pages} pages",
                limits.initial_pages
            )));
        }
        if let Some(max_pages) = limits.maximum_pages {
            if max_pages > allowed_pages {
                return Err(HgbError::SandboxViolation(format!(
                    "Plugin '{name}' max memory {} pages exceeds capability cap {allowed_pages} pages",
                    max_pages
                )));
            }
        }

        let module = Module::new(&self.engine, wasm_bytes)
            .map_err(|e| HgbError::Execution(format!("Wasm compilation failed for '{name}': {e}")))?;

        let blake3_digest = blake3::hash(wasm_bytes).to_hex().to_string();
        let desc = AgenticWasmPlugin {
            name: name.to_string(),
            source_path,
            blake3_digest,
            wasm_bytes: wasm_bytes.to_vec(),
            capabilities,
            wit_source,
        };

        self.plugins
            .write()
            .map_err(|_| HgbError::Execution("Plugins lock poisoned".into()))?
            .insert(name.to_string(), desc.clone());
        self.modules
            .write()
            .map_err(|_| HgbError::Execution("Modules lock poisoned".into()))?
            .insert(name.to_string(), module);

        Ok(desc)
    }

    pub fn list_plugins(&self) -> Vec<String> {
        let Ok(guard) = self.plugins.read() else {
            return Vec::new();
        };
        let mut names: Vec<String> = guard.keys().cloned().collect();
        names.sort();
        names
    }

    pub fn get_plugin(&self, name: &str) -> Option<AgenticWasmPlugin> {
        self.plugins.read().ok()?.get(name).cloned()
    }

    /// Executes `function_name` inside `plugin_name` with fuel/memory bounds, eBPF policy checks,
    /// and zero-copy Apache Arrow buffer bindings.
    pub fn execute_plugin(
        &self,
        plugin_name: &str,
        function_name: &str,
        args: &[WasmScalarVal],
        arrow: ArrowZeroCopyBindings<'_>,
    ) -> Result<AgenticWasmExecutionReport> {
        let start = Instant::now();
        let plugin = self
            .get_plugin(plugin_name)
            .ok_or_else(|| HgbError::NotFound(format!("Wasm plugin '{plugin_name}' not loaded")))?;
        let module = self
            .modules
            .read()
            .map_err(|_| HgbError::Execution("Modules lock poisoned".into()))?
            .get(plugin_name)
            .cloned()
            .ok_or_else(|| HgbError::NotFound(format!("Compiled module '{plugin_name}' missing")))?;

        // 1. Re-verify capability & eBPF policy invariants right before execution
        validate_plugin_capabilities(
            plugin_name,
            &plugin.capabilities,
            &self.ebpf_sandbox.policy,
            &self.config,
        )?;
        let ebpf_object_verified = if self.config.require_verified_ebpf_object {
            let report = self.ebpf_sandbox.verify_object()?;
            report.e_machine == crate::ebpf_syscall_sandbox::ELF_EM_BPF
        } else {
            false
        };
        let policy_bytes = self.ebpf_sandbox.policy.to_bpf_map_value_bytes();
        let policy_hex: String = policy_bytes.iter().map(|b| format!("{b:02x}")).collect();

        // 2. Capture raw Arrow zero-copy slice pointers strictly for this call
        let mut read_ptrs = HashMap::new();
        for (col_id, s) in &arrow.read_columns {
            read_ptrs.insert(*col_id, (s.as_ptr(), s.len()));
        }
        let mut write_ptrs = HashMap::new();
        for (col_id, s) in arrow.write_columns {
            write_ptrs.insert(col_id, (s.as_mut_ptr(), s.len()));
        }

        let max_mem_bytes = usize::try_from(plugin.capabilities.max_memory_bytes)
            .unwrap_or(DEFAULT_PLUGIN_MAX_MEMORY_BYTES as usize);
        let store_limits = wasmtime::StoreLimitsBuilder::new()
            .memory_size(max_mem_bytes)
            .instances(1)
            .tables(4)
            .build();
        let host_state = ArrowHostState {
            read_cols: read_ptrs,
            write_cols: write_ptrs,
            allow_write: plugin.capabilities.allow_arrow_write,
            read_ops: 0,
            write_ops: 0,
            limits: store_limits,
        };

        let engine = self.engine.clone();
        let fuel_limit = plugin.capabilities.fuel_limit;
        let allow_arrow_zero_copy = plugin.capabilities.allow_arrow_zero_copy;
        let policy = self.ebpf_sandbox.policy.clone();
        let apply_seccomp = self.config.apply_worker_seccomp;
        let args_vec: Vec<Val> = args.iter().map(|a| a.to_wasmtime_val()).collect();
        let fn_name = function_name.to_string();
        let blake3_digest = plugin.blake3_digest.clone();

        let run_closure = move || -> Result<(Vec<WasmScalarVal>, u64, u64, u64, u64, usize)> {
            let mut seccomp_insns = 0usize;
            if apply_seccomp && policy.enforce_mode != EbpfEnforcementMode::Disabled {
                let sandbox = EbpfSyscallSandbox::new(policy);
                seccomp_insns = sandbox.apply_kernel_seccomp()?;
            }

            let mut store = Store::new(&engine, host_state);
            store.limiter(|s| &mut s.limits);
            store
                .set_fuel(fuel_limit)
                .map_err(|e| HgbError::Execution(format!("Failed to seed Wasm fuel: {e}")))?;

            let mut linker: Linker<ArrowHostState> = Linker::new(&engine);
            if allow_arrow_zero_copy {
                linker
                    .func_wrap(
                        "hgb_arrow",
                        "read_f32",
                        |mut caller: Caller<'_, ArrowHostState>, col_id: i32, idx: i32| -> wasmtime::Result<f32> {
                            let (ptr, len) = caller
                                .data()
                                .read_cols
                                .get(&col_id)
                                .copied()
                                .ok_or_else(|| wasmtime::Error::msg(format!("Missing Arrow read column {col_id}")))?;
                            let i = usize::try_from(idx)
                                .map_err(|_| wasmtime::Error::msg("Negative Arrow element index"))?;
                            if i >= len || ptr.is_null() {
                                return Err(wasmtime::Error::msg("Zero-copy Arrow read OOB"));
                            }
                            caller.data_mut().read_ops += 1;
                            // SAFETY: Caller verified `i < len` within the synchronous Wasm invocation scope.
                            Ok(unsafe { *ptr.add(i) })
                        },
                    )
                    .map_err(|e| HgbError::Execution(e.to_string()))?;

                linker
                    .func_wrap(
                        "hgb_arrow",
                        "write_f32",
                        |mut caller: Caller<'_, ArrowHostState>, col_id: i32, idx: i32, val: f32| -> wasmtime::Result<i32> {
                            if !caller.data().allow_write {
                                return Err(wasmtime::Error::msg("Arrow write forbidden by plugin capabilities"));
                            }
                            let (ptr, len) = caller
                                .data()
                                .write_cols
                                .get(&col_id)
                                .copied()
                                .ok_or_else(|| wasmtime::Error::msg(format!("Missing Arrow write column {col_id}")))?;
                            let i = usize::try_from(idx)
                                .map_err(|_| wasmtime::Error::msg("Negative Arrow output index"))?;
                            if i >= len || ptr.is_null() {
                                return Err(wasmtime::Error::msg("Zero-copy Arrow write OOB"));
                            }
                            // SAFETY: Exclusive mutable slice was pinned for this synchronous execution.
                            unsafe { *ptr.add(i) = val };
                            caller.data_mut().write_ops += 1;
                            Ok(0)
                        },
                    )
                    .map_err(|e| HgbError::Execution(e.to_string()))?;

                linker
                    .func_wrap(
                        "hgb_arrow",
                        "col_len",
                        |caller: Caller<'_, ArrowHostState>, col_id: i32| -> i32 {
                            caller
                                .data()
                                .read_cols
                                .get(&col_id)
                                .map(|(_, l)| *l as i32)
                                .or_else(|| caller.data().write_cols.get(&col_id).map(|(_, l)| *l as i32))
                                .unwrap_or(-1)
                        },
                    )
                    .map_err(|e| HgbError::Execution(e.to_string()))?;
            }

            let instance = linker.instantiate(&mut store, &module).map_err(|e| {
                HgbError::SandboxViolation(format!("Wasm instantiation denied: {e}"))
            })?;
            let func = instance.get_func(&mut store, &fn_name).ok_or_else(|| {
                HgbError::NotFound(format!("Exported function '{fn_name}' not found in plugin"))
            })?;

            let out_len = func.ty(&store).results().len();
            let mut results_buf = vec![Val::I32(0); out_len];
            func.call(&mut store, &args_vec, &mut results_buf)
                .map_err(|e| HgbError::Execution(format!("Wasm trap/failure in '{fn_name}': {e}")))?;

            let remaining_fuel = store.get_fuel().unwrap_or(0);
            let fuel_consumed = fuel_limit.saturating_sub(remaining_fuel);
            let wasm_mem = instance
                .get_memory(&mut store, "memory")
                .map(|m| m.data_size(&store) as u64)
                .unwrap_or(0);
            let reads = store.data().read_ops;
            let writes = store.data().write_ops;
            let _ = std::mem::take(&mut store.data_mut().read_cols);
            let _ = std::mem::take(&mut store.data_mut().write_cols);

            let parsed_results: Vec<WasmScalarVal> = results_buf
                .iter()
                .map(WasmScalarVal::from_wasmtime_val)
                .collect::<Result<Vec<_>>>()?;

            Ok((
                parsed_results,
                fuel_consumed,
                wasm_mem,
                reads,
                writes,
                seccomp_insns,
            ))
        };

        let (results, fuel_consumed, wasm_memory_bytes, read_ops, write_ops, seccomp_insns) =
            if self.config.apply_worker_seccomp {
                std::thread::scope(|s| {
                    let handle = s.spawn(run_closure);
                    handle
                        .join()
                        .map_err(|_| HgbError::Execution("Seccomp Wasm worker thread panicked".into()))?
                })?
            } else {
                run_closure()?
            };

        Ok(AgenticWasmExecutionReport {
            plugin_name: plugin_name.to_string(),
            function_name: function_name.to_string(),
            plugin_blake3: blake3_digest,
            results,
            fuel_limit,
            fuel_consumed,
            wasm_memory_bytes,
            duration_us: start.elapsed().as_micros() as u64,
            arrow_zero_copy_reads: read_ops,
            arrow_zero_copy_writes: write_ops,
            ebpf_object_verified,
            ebpf_policy_map_hex: policy_hex,
            seccomp_filter_instructions: seccomp_insns,
        })
    }
}
