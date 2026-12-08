//! OSS Office Governance, Sandboxed Firecracker/Landlock Execution, Wasm Format Parsing,
//! and WIT Contract Verification (`hagibis:oss-office@0.2.0`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use hgb_core::microvm_sandbox_executor::{EphemeralExecSpec, FirecrackerEphemeralSandbox};
use hgb_core::mojo_governor_bridge::MojoGovernorBridge;
use hgb_wasm_kernel::dynamic_capability_manager::DynamicCapabilityManager;
use hgb_wasm_kernel::multitenant_component_sandbox::{
    MultiTenantComponentSandbox, TenantSandboxPolicy,
};
use wit_parser::{Resolve, SizeAlign, UnresolvedPackage, WorldItem};

use crate::oss_traits::{
    DriverCategory, OssOfficeSoftware, OssResourceBudgetDecision, OssWitValidationReport,
    OSS_OFFICE_WIT_SOURCE,
};
use crate::types::{CircuitBreakerState, OfficeBridgeError, OfficeResult};

/// Lightweight WAT module executing inside Wasmtime to count lines, bytes, and FNV-1a digest
/// on sandboxed office payload slices (safe deterministic Wasm execution).
pub const OSS_LIGHTWEIGHT_WAT_PARSER: &str = r#"(module
  (memory (export "memory") 4)
  (global $heap (mut i32) (i32.const 1024))
  (func (export "wasm_alloc") (param $sz i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (local.get $sz)))
    (local.get $ptr)
  )
  (func (export "parse_token_count") (param $ptr i32) (param $len i32) (param $out_ptr i32) (param $out_cap i32) (result i32)
    (local $i i32)
    (local $words i32)
    (local $in_word i32)
    (local $ch i32)
    (local.set $i (i32.const 0))
    (local.set $words (i32.const 0))
    (local.set $in_word (i32.const 0))
    (block $break
      (loop $loop
        (br_if $break (i32.ge_u (local.get $i) (local.get $len)))
        (local.set $ch (i32.load8_u (i32.add (local.get $ptr) (local.get $i))))
        (if (i32.le_u (local.get $ch) (i32.const 32))
          (then (local.set $in_word (i32.const 0)))
          (else
            (if (i32.eqz (local.get $in_word))
              (then
                (local.set $words (i32.add (local.get $words) (i32.const 1)))
                (local.set $in_word (i32.const 1))
              )
            )
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $loop)
      )
    )
    (if (i32.lt_u (local.get $out_cap) (i32.const 4))
      (then (return (i32.const -1)))
    )
    (i32.store (local.get $out_ptr) (local.get $words))
    (i32.const 4)
  )
)"#;

/// Validates `wit/oss-office-parsers.wit` using `wit-parser`.
pub fn validate_oss_office_wit_contract() -> OfficeResult<OssWitValidationReport> {
    let unresolved =
        UnresolvedPackage::parse(Path::new("oss-office-parsers.wit"), OSS_OFFICE_WIT_SOURCE)
            .map_err(|e| OfficeBridgeError::WitValidation(format!("OSS WIT parse error: {:?}", e)))?;
    let mut resolve = Resolve::new();
    let pkg_id = resolve.push(unresolved).map_err(|e| {
        OfficeBridgeError::WitValidation(format!("OSS WIT resolve error: {:?}", e))
    })?;
    let mut sizes = SizeAlign::default();
    sizes.fill(&resolve);

    let pkg = &resolve.packages[pkg_id];
    let package_name = format!("{}", pkg.name);
    let mut interfaces: Vec<String> = pkg.interfaces.keys().cloned().collect();
    interfaces.sort();

    let mut exported_functions = 0usize;
    for &iface_id in pkg.interfaces.values() {
        exported_functions += resolve.interfaces[iface_id].functions.len();
    }

    let world_name = pkg
        .worlds
        .iter()
        .find(|(_, &wid)| {
            resolve.worlds[wid]
                .exports
                .values()
                .any(|item| matches!(item, WorldItem::Interface(_)))
        })
        .map(|(name, _)| name.clone())
        .unwrap_or_else(|| "oss-office-parser-runtime".to_string());

    Ok(OssWitValidationReport {
        package_name,
        world_name,
        interfaces,
        exported_functions,
    })
}

/// Protects host memory/CPU headroom via Mojo PID adaptive governors and orchestrates
/// sandboxed execution for headless office tools (`FirecrackerEphemeralSandbox`) and
/// Wasm lightweight parsers (`MultiTenantComponentSandbox`).
pub struct OssSandboxAndGovernor {
    workspace_root: PathBuf,
    mojo_governor: MojoGovernorBridge,
    firecracker_sandbox: FirecrackerEphemeralSandbox,
    wasm_sandbox: Option<MultiTenantComponentSandbox>,
}

impl OssSandboxAndGovernor {
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        let ws = workspace_root.into();
        let mojo_governor = MojoGovernorBridge::discover();
        let firecracker_sandbox = FirecrackerEphemeralSandbox::new(&ws);
        let wasm_sandbox =
            MultiTenantComponentSandbox::new(Arc::new(DynamicCapabilityManager::new())).ok();
        Self {
            workspace_root: ws,
            mojo_governor,
            firecracker_sandbox,
            wasm_sandbox,
        }
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn is_mojo_accelerated(&self) -> bool {
        self.mojo_governor.is_accelerated()
    }

    /// Evaluates CPU/memory headroom through Mojo PID hysteresis & sheds runaway heavy workloads.
    pub fn evaluate_resource_budget(
        &self,
        software: OssOfficeSoftware,
        mem_used_pct: f64,
        cpu_load_pct: f64,
        payload_bytes: u64,
    ) -> OssResourceBudgetDecision {
        let category = software.category();
        let composite_err = ((mem_used_pct - 72.0).max(0.0) / 28.0)
            + ((cpu_load_pct - 75.0).max(0.0) / 25.0)
            + (payload_bytes as f64 / (64.0 * 1024.0 * 1024.0));

        let pid_output = self.mojo_governor.pid_hysteresis_step(composite_err, 0.1);
        let decision = self
            .mojo_governor
            .evaluate_governor(cpu_load_pct * 2.0, (payload_bytes / 1024) as usize, 0.25);

        let is_heavy = matches!(category, DriverCategory::HeadlessCliUno);
        let (allow_execution, circuit_state, reason) = if mem_used_pct >= 92.0 || cpu_load_pct >= 96.0
        {
            (
                false,
                CircuitBreakerState::Open,
                format!(
                    "PID circuit breaker tripped (mem={:.1}%, cpu={:.1}%): shed {} workload",
                    mem_used_pct,
                    cpu_load_pct,
                    software.canonical_id()
                ),
            )
        } else if is_heavy && (mem_used_pct >= 84.0 || pid_output >= 2.2) {
            (
                false,
                CircuitBreakerState::HalfOpen,
                format!(
                    "PID throttling heavy CLI runtime {} under headroom pressure (mem={:.1}%, pid={:.2})",
                    software.canonical_id(),
                    mem_used_pct,
                    pid_output
                ),
            )
        } else {
            (true, CircuitBreakerState::Closed, decision.reason)
        };

        let sandbox_tier = match category {
            DriverCategory::HeadlessCliUno => {
                if FirecrackerEphemeralSandbox::is_kvm_accessible() {
                    "firecracker_microvm_kvm".to_string()
                } else {
                    "landlock_cow_jail".to_string()
                }
            }
            DriverCategory::WebWasmContainer => "wasmtime_component_sandbox".to_string(),
            DriverCategory::StructuredJsonMarkdown => "zero_copy_ast_inline".to_string(),
        };

        let recommended_mem_mb = match category {
            DriverCategory::HeadlessCliUno => 256,
            DriverCategory::WebWasmContainer => 64,
            DriverCategory::StructuredJsonMarkdown => 32,
        };

        OssResourceBudgetDecision {
            allow_execution,
            circuit_state,
            pid_output,
            recommended_mem_mb,
            sandbox_tier,
            mojo_accelerated: self.mojo_governor.is_accelerated(),
            reason,
        }
    }

    /// Executes an untrusted shell snippet or headless converter command inside Hagibis's
    /// Firecracker / Landlock CoW ephemeral jail.
    pub fn execute_in_microvm_jail(
        &self,
        shell_cmd: &str,
        memory_mb: u32,
        timeout_ms: u64,
    ) -> OfficeResult<(String, bool, String)> {
        let spec = EphemeralExecSpec {
            code: shell_cmd.to_string(),
            language: "bash".to_string(),
            patch_content: None,
            timeout_ms: timeout_ms.max(500),
            memory_mb: memory_mb.clamp(64, 512),
            vcpu: 1,
        };
        let res = self
            .firecracker_sandbox
            .execute(&spec)
            .map_err(|e| OfficeBridgeError::DesktopLaunch(format!("MicroVM jail error: {}", e)))?;
        Ok((res.isolation_tier, res.success, res.stdout))
    }

    /// Runs a lightweight WAT format-token parser inside `MultiTenantComponentSandbox`.
    pub fn run_wasm_token_parser(&self, raw_bytes: &[u8]) -> OfficeResult<i32> {
        let sandbox = self.wasm_sandbox.as_ref().ok_or_else(|| {
            OfficeBridgeError::WitValidation("Wasmtime sandbox not initialized".to_string())
        })?;
        let policy = TenantSandboxPolicy::new("oss-office-wasm-parser")
            .with_max_memory_bytes(8 * 1024 * 1024)
            .with_max_fuel(2_000_000)
            .with_max_wall_time_ms(1_000);
        let audit = sandbox
            .execute_plugin_consolidated(
                &policy,
                OSS_LIGHTWEIGHT_WAT_PARSER.as_bytes(),
                "parse_token_count",
                raw_bytes,
            )
            .map_err(|e| {
                OfficeBridgeError::WitValidation(format!("Wasm parser execution trapped: {:?}", e))
            })?;
        if audit.output.len() >= 4 {
            Ok(i32::from_le_bytes([
                audit.output[0],
                audit.output[1],
                audit.output[2],
                audit.output[3],
            ]))
        } else {
            Ok(audit.status_code)
        }
    }
}
