//! # Multi-Tenant Zero-Trust WASI 0.2+ / Component Model Sandbox Coordinator
//!
//! Enforces strict zero-trust capability sandboxing across compiled Zig `wasm32-wasi`
//! modules (`hgb_kernel.wasm`) and arbitrary WAT/WASM guest components without ambient
//! host privileges (`wasi_snapshot_preview1` is intentionally never exposed):
//!
//! 1. **Per-tenant isolated Wasmtime `Store<TenantStoreState>`**: distinct linear memory
//!    address spaces, explicit `StoreLimits`, fuel metering, and epoch-interruption watchdog.
//! 2. **Canonical path-jailed filesystem (`resolve_jailed_path`)**: blocks `..` traversal,
//!    NUL/backslash escapes, host absolute paths outside mounts, dangling symlinks, and
//!    symlink escapes — including verifying deepest canonical ancestor for new files.
//! 3. **SSRF-hardened network allowlists**: explicit `(scheme, host_pattern, port)` match
//!    plus mandatory private-CIDR / link-local `169.254.0.0/16` / RFC1918 / loopback / DNS
//!    resolution SSRF filtering unless `allow_private_loopback = true` (with IMDS link-local
//!    always blocked), and real loopback TCP roundtrip execution (`hgb_cap_net_tcp_roundtrip`).
//! 4. **Environment variable allowlist**: isolated per-tenant map (`hgb_cap_env_get`), zero
//!    inheritance of host `std::env`.
//! 5. **Atomic zero-restart revocation**: integrates directly with `DynamicCapabilityManager`
//!    (`assert_capability_valid`) on every host capability invocation.
//! 6. **Cryptographically signed execution audit**: BLAKE3 digests over module, inputs,
//!    outputs, fuel consumed, memory peak, and denied capability events signed with Ed25519.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Component as PathComponent, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use wasmtime::component::{Component, Linker as ComponentLinker, Type as ComponentType, Val};
use wasmtime::{Caller, Config, Engine, Instance, Linker, Module, Store, StoreContextMut, StoreLimits, StoreLimitsBuilder, Trap};

use crate::canonical_abi_shm_views::AbiError;
use crate::component_abi_ipc::validate_component_model_wit;
use crate::dynamic_capability_manager::DynamicCapabilityManager;

pub const CAP_OK: i32 = 0;
pub const CAP_ERR_DENIED: i32 = -1;
pub const CAP_ERR_INVALID_ARG: i32 = -2;
pub const CAP_ERR_BUFFER_TOO_SMALL: i32 = -3;
pub const CAP_ERR_NOT_FOUND: i32 = -4;
pub const CAP_ERR_IO: i32 = -5;
pub const CAP_ERR_QUOTA_EXCEEDED: i32 = -6;

pub const HGB_EVAL_OP_PING: u32 = 0;
pub const HGB_EVAL_OP_FS_READ: u32 = 1;
pub const HGB_EVAL_OP_FS_WRITE: u32 = 2;
pub const HGB_EVAL_OP_NET_CONNECT: u32 = 3;
pub const HGB_EVAL_OP_ENV_GET: u32 = 4;
pub const HGB_EVAL_OP_CONTROLLED_ALLOC: u32 = 5;

pub const DEFAULT_MAX_FS_READ_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_MAX_NET_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_EPOCH_TICK_MS: u64 = 5;
const IDLE_EPOCH_DEADLINE_TICKS: u64 = 1_000_000_000;
const AUDIT_DOMAIN_SEPARATOR: &[u8] = b"HGB-MULTITENANT-SANDBOX-AUDIT:v1:";

fn now_epoch_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Preopened host filesystem mount jailed strictly under `canonical_host_root`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PathJailedMount {
    /// Optional virtual path prefix inside tenant namespace (e.g. `"tenant_a/rw"`, `"/"`, `""`).
    pub virtual_mount: String,
    /// Host directory root backing this preopened mount.
    pub canonical_host_root: PathBuf,
    /// When `true`, any write operation targeting this mount fails with `PermissionDenied`.
    pub read_only: bool,
    /// Cumulative byte budget allowed across all write operations into this mount.
    pub max_bytes_written: u64,
}

impl PathJailedMount {
    /// Construct a jailed mount, canonicalizing `host_root` if it already exists on disk.
    pub fn new(host_root: impl Into<PathBuf>, read_only: bool, max_bytes_written: u64) -> Self {
        let raw = host_root.into();
        let canonical = fs::canonicalize(&raw).unwrap_or(raw);
        Self {
            virtual_mount: String::new(),
            canonical_host_root: canonical,
            read_only,
            max_bytes_written,
        }
    }

    pub fn read_only(host_root: impl Into<PathBuf>) -> Self {
        Self::new(host_root, true, 0)
    }

    pub fn read_write(host_root: impl Into<PathBuf>, max_bytes_written: u64) -> Self {
        Self::new(host_root, false, max_bytes_written)
    }

    pub fn with_virtual_mount(mut self, virtual_mount: impl Into<String>) -> Self {
        self.virtual_mount = virtual_mount.into();
        self
    }
}

/// Explicit outbound endpoint grant paired with SSRF controls.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllowedNetEndpoint {
    pub scheme: String,
    pub host_pattern: String,
    pub port: u16,
    /// Must remain `false` in production; explicitly enables private RFC1918 & loopback (`127.0.0.1`/`::1`).
    pub allow_private_loopback: bool,
}

impl AllowedNetEndpoint {
    pub fn new(scheme: impl Into<String>, host_pattern: impl Into<String>, port: u16) -> Self {
        Self {
            scheme: scheme.into(),
            host_pattern: host_pattern.into(),
            port,
            allow_private_loopback: false,
        }
    }

    pub fn tcp_loopback(host_pattern: impl Into<String>, port: u16) -> Self {
        Self {
            scheme: "tcp".to_string(),
            host_pattern: host_pattern.into(),
            port,
            allow_private_loopback: true,
        }
    }

    pub fn with_private_loopback(mut self, allow: bool) -> Self {
        self.allow_private_loopback = allow;
        self
    }
}

/// Complete zero-trust capability policy bound to a single tenant execution context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantSandboxPolicy {
    pub tenant_id: String,
    pub max_memory_bytes: usize,
    pub max_fuel: u64,
    pub max_wall_time_ms: u64,
    pub allowed_fs_mounts: Vec<PathJailedMount>,
    pub allowed_net_endpoints: Vec<AllowedNetEndpoint>,
    /// Global tenant override permitting RFC1918/loopback IPs (link-local IMDS `169.254.0.0/16` stays blocked).
    pub allow_private_loopback: bool,
    pub allowed_env_vars: HashMap<String, String>,
    pub capability_token_ids: Vec<u64>,
    /// When true, fails closed if no capability token IDs are attached to this policy.
    #[serde(default)]
    pub require_capability_tokens: bool,
}

impl TenantSandboxPolicy {
    pub fn new(tenant_id: impl Into<String>) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            max_memory_bytes: 32 * 1024 * 1024,
            max_fuel: 50_000_000,
            max_wall_time_ms: 5_000,
            allowed_fs_mounts: Vec::new(),
            allowed_net_endpoints: Vec::new(),
            allow_private_loopback: false,
            allowed_env_vars: HashMap::new(),
            capability_token_ids: Vec::new(),
            require_capability_tokens: false,
        }
    }

    /// Preset strict zero-trust policy requiring explicit capability tokens and tighter limits.
    pub fn zero_trust_strict(tenant_id: impl Into<String>) -> Self {
        let mut policy = Self::new(tenant_id);
        policy.max_memory_bytes = 8 * 1024 * 1024;
        policy.max_fuel = 5_000_000;
        policy.max_wall_time_ms = 1_000;
        policy.require_capability_tokens = true;
        policy
    }

    pub fn with_require_capability_tokens(mut self, require: bool) -> Self {
        self.require_capability_tokens = require;
        self
    }

    pub fn with_max_memory_bytes(mut self, max_memory_bytes: usize) -> Self {
        self.max_memory_bytes = max_memory_bytes;
        self
    }

    pub fn with_max_fuel(mut self, max_fuel: u64) -> Self {
        self.max_fuel = max_fuel;
        self
    }

    pub fn with_max_wall_time_ms(mut self, max_wall_time_ms: u64) -> Self {
        self.max_wall_time_ms = max_wall_time_ms;
        self
    }

    pub fn with_mount(mut self, mount: PathJailedMount) -> Self {
        self.allowed_fs_mounts.push(mount);
        self
    }

    pub fn with_net_endpoint(mut self, endpoint: AllowedNetEndpoint) -> Self {
        self.allowed_net_endpoints.push(endpoint);
        self
    }

    pub fn with_allow_private_loopback(mut self, allow: bool) -> Self {
        self.allow_private_loopback = allow;
        self
    }

    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.allowed_env_vars.insert(key.into(), value.into());
        self
    }

    pub fn with_token_id(mut self, token_id: u64) -> Self {
        self.capability_token_ids.push(token_id);
        self
    }

    pub fn with_token_ids(mut self, token_ids: Vec<u64>) -> Self {
        self.capability_token_ids.extend(token_ids);
        self
    }
}

/// Logged security denial recorded during guest execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeniedCapabilityEvent {
    pub capability: String,
    pub target: String,
    pub reason: String,
    pub timestamp_ns: u64,
}

/// Cryptographically signed audit trail produced for every sandboxed execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SandboxExecutionAudit {
    pub tenant_id: String,
    pub entrypoint: String,
    pub status_code: i32,
    pub output: Vec<u8>,
    pub module_blake3: [u8; 32],
    pub input_blake3: [u8; 32],
    pub output_blake3: [u8; 32],
    pub audit_digest_blake3: [u8; 32],
    pub fuel_budget: u64,
    pub fuel_consumed: u64,
    pub memory_peak_bytes: usize,
    pub wall_time_ms: u64,
    pub trapped: bool,
    pub trap_reason: Option<String>,
    pub denied_capabilities: Vec<DeniedCapabilityEvent>,
    pub signer_verifying_key: [u8; 32],
    pub ed25519_signature: Vec<u8>,
}

impl SandboxExecutionAudit {
    /// Recompute the domain-separated BLAKE3 digest covering all execution telemetry and denials.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_audit_digest(
        tenant_id: &str,
        entrypoint: &str,
        status_code: i32,
        module_blake3: &[u8; 32],
        input_blake3: &[u8; 32],
        output_blake3: &[u8; 32],
        fuel_budget: u64,
        fuel_consumed: u64,
        memory_peak_bytes: usize,
        trapped: bool,
        denied_capabilities: &[DeniedCapabilityEvent],
    ) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(AUDIT_DOMAIN_SEPARATOR);
        h.update(&(tenant_id.len() as u64).to_le_bytes());
        h.update(tenant_id.as_bytes());
        h.update(&(entrypoint.len() as u64).to_le_bytes());
        h.update(entrypoint.as_bytes());
        h.update(&status_code.to_le_bytes());
        h.update(module_blake3);
        h.update(input_blake3);
        h.update(output_blake3);
        h.update(&fuel_budget.to_le_bytes());
        h.update(&fuel_consumed.to_le_bytes());
        h.update(&(memory_peak_bytes as u64).to_le_bytes());
        h.update(&[u8::from(trapped)]);
        h.update(&(denied_capabilities.len() as u64).to_le_bytes());
        for ev in denied_capabilities {
            h.update(&(ev.capability.len() as u64).to_le_bytes());
            h.update(ev.capability.as_bytes());
            h.update(&(ev.target.len() as u64).to_le_bytes());
            h.update(ev.target.as_bytes());
            h.update(&(ev.reason.len() as u64).to_le_bytes());
            h.update(ev.reason.as_bytes());
            h.update(&ev.timestamp_ns.to_le_bytes());
        }
        *h.finalize().as_bytes()
    }

    /// Verify both payload BLAKE3 consistency and the Ed25519 audit signature.
    pub fn verify_signature(&self) -> Result<(), AbiError> {
        let output_hash = *blake3::hash(&self.output).as_bytes();
        if output_hash != self.output_blake3 {
            return Err(AbiError::CryptographicValidationFailed {
                reason: "Audit output BLAKE3 mismatch".to_string(),
            });
        }
        let expected_digest = Self::compute_audit_digest(
            &self.tenant_id,
            &self.entrypoint,
            self.status_code,
            &self.module_blake3,
            &self.input_blake3,
            &self.output_blake3,
            self.fuel_budget,
            self.fuel_consumed,
            self.memory_peak_bytes,
            self.trapped,
            &self.denied_capabilities,
        );
        if expected_digest != self.audit_digest_blake3 {
            return Err(AbiError::CryptographicValidationFailed {
                reason: "Audit canonical BLAKE3 digest mismatch".to_string(),
            });
        }
        let vk = VerifyingKey::from_bytes(&self.signer_verifying_key).map_err(|e| {
            AbiError::CryptographicValidationFailed {
                reason: format!("Invalid Ed25519 verifying key: {}", e),
            }
        })?;
        let sig_bytes: [u8; 64] = self.ed25519_signature.as_slice().try_into().map_err(|_| {
            AbiError::CryptographicValidationFailed {
                reason: format!(
                    "Invalid Ed25519 signature byte length: expected 64, found {}",
                    self.ed25519_signature.len()
                ),
            }
        })?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify(&self.audit_digest_blake3, &sig).map_err(|e| {
            AbiError::CryptographicValidationFailed {
                reason: format!("Ed25519 audit signature verification failed: {}", e),
            }
        })
    }
}

/// Resolve `requested_path` strictly inside `mount_root`, blocking `..` traversal,
/// NUL/backslash injection, outside absolute paths, dangling symlinks, and symlink escapes
/// while canonicalizing the deepest existing ancestor for not-yet-created files.
pub fn resolve_jailed_path(mount_root: &Path, requested_path: &str) -> Result<PathBuf, AbiError> {
    if requested_path.is_empty()
        || requested_path.contains('\0')
        || requested_path.contains('\\')
    {
        return Err(AbiError::PermissionDenied);
    }

    let canonical_root = fs::canonicalize(mount_root).map_err(|_| AbiError::PermissionDenied)?;
    if !canonical_root.is_dir() {
        return Err(AbiError::PermissionDenied);
    }

    let raw_req = Path::new(requested_path);
    for comp in raw_req.components() {
        if matches!(comp, PathComponent::ParentDir | PathComponent::Prefix(_)) {
            return Err(AbiError::PermissionDenied);
        }
    }

    // Reject arbitrary absolute host paths unless explicitly anchored inside mount_root / canonical_root.
    let rel_path: &Path = if raw_req.is_absolute() {
        if let Ok(stripped) = raw_req.strip_prefix(&canonical_root) {
            stripped
        } else if let Ok(stripped) = raw_req.strip_prefix(mount_root) {
            stripped
        } else {
            return Err(AbiError::PermissionDenied);
        }
    } else {
        raw_req
    };

    let mut segments = Vec::new();
    for comp in rel_path.components() {
        match comp {
            PathComponent::Normal(seg) => segments.push(seg),
            PathComponent::CurDir => {}
            PathComponent::ParentDir | PathComponent::RootDir | PathComponent::Prefix(_) => {
                return Err(AbiError::PermissionDenied);
            }
        }
    }

    if segments.is_empty() {
        return Err(AbiError::PermissionDenied);
    }

    let mut canonical_ancestor = canonical_root.clone();
    let mut nonexistent_tail = Vec::new();
    let mut hit_missing = false;

    for seg in segments {
        if hit_missing {
            nonexistent_tail.push(seg);
            continue;
        }
        let candidate = canonical_ancestor.join(seg);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => {
                // Calling canonicalize fails closed on dangling symlinks and resolves any symlink target.
                let resolved = fs::canonicalize(&candidate).map_err(|_| AbiError::PermissionDenied)?;
                if !resolved.starts_with(&canonical_root) {
                    return Err(AbiError::PermissionDenied);
                }
                canonical_ancestor = resolved;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                hit_missing = true;
                nonexistent_tail.push(seg);
            }
            Err(_) => return Err(AbiError::PermissionDenied),
        }
    }

    if !canonical_ancestor.starts_with(&canonical_root) {
        return Err(AbiError::PermissionDenied);
    }

    let mut final_path = canonical_ancestor;
    for tail_seg in nonexistent_tail {
        final_path.push(tail_seg);
    }

    if !final_path.starts_with(&canonical_root) {
        return Err(AbiError::PermissionDenied);
    }

    Ok(final_path)
}

fn resolve_mount_and_path(
    mounts: &[PathJailedMount],
    requested_path: &str,
    require_write: bool,
) -> Result<(usize, PathBuf), AbiError> {
    if mounts.is_empty()
        || requested_path.is_empty()
        || requested_path.contains('\0')
        || requested_path.contains('\\')
    {
        return Err(AbiError::PermissionDenied);
    }

    for comp in Path::new(requested_path).components() {
        if matches!(comp, PathComponent::ParentDir | PathComponent::Prefix(_)) {
            return Err(AbiError::PermissionDenied);
        }
    }

    let is_abs = Path::new(requested_path).is_absolute();

    // 1. Prefer longest matching named virtual_mount prefix first.
    let mut named_matches: Vec<(usize, usize, String)> = Vec::new();
    for (idx, m) in mounts.iter().enumerate() {
        let vm = m.virtual_mount.trim();
        if vm.is_empty() || vm == "/" || vm == "." {
            continue;
        }
        if is_abs {
            let vm_abs = if vm.starts_with('/') {
                vm.trim_end_matches('/').to_string()
            } else {
                continue;
            };
            if let Some(rest) = requested_path.strip_prefix(&vm_abs) {
                if let Some(tail) = rest.strip_prefix('/') {
                    if !tail.is_empty() {
                        named_matches.push((vm_abs.len(), idx, tail.to_string()));
                    }
                }
            }
        } else {
            let vm_rel = vm.trim_matches('/');
            if vm_rel.is_empty() {
                continue;
            }
            if let Some(rest) = requested_path.strip_prefix(vm_rel) {
                if let Some(tail) = rest.strip_prefix('/') {
                    if !tail.is_empty() {
                        named_matches.push((vm_rel.len(), idx, tail.to_string()));
                    }
                }
            }
        }
    }

    named_matches.sort_by(|a, b| b.0.cmp(&a.0));
    if let Some((_, idx, tail)) = named_matches.into_iter().next() {
        if require_write && mounts[idx].read_only {
            return Err(AbiError::PermissionDenied);
        }
        let resolved = resolve_jailed_path(&mounts[idx].canonical_host_root, &tail)?;
        return Ok((idx, resolved));
    }

    // 2. If absolute host path lies strictly inside one of the host roots, use it directly.
    if is_abs {
        let raw_abs = Path::new(requested_path);
        for (idx, m) in mounts.iter().enumerate() {
            let canon_root = match fs::canonicalize(&m.canonical_host_root) {
                Ok(c) => c,
                Err(_) => continue,
            };
            if raw_abs.starts_with(&canon_root) || raw_abs.starts_with(&m.canonical_host_root) {
                if require_write && m.read_only {
                    return Err(AbiError::PermissionDenied);
                }
                let resolved = resolve_jailed_path(&m.canonical_host_root, requested_path)?;
                return Ok((idx, resolved));
            }
        }
        return Err(AbiError::PermissionDenied);
    }

    // 3. Fall back to unnamed/root mounts (`""`, `"/"`, `"."`).
    let mut unnamed_indices = Vec::new();
    for (idx, m) in mounts.iter().enumerate() {
        let vm = m.virtual_mount.trim();
        if vm.is_empty() || vm == "/" || vm == "." {
            unnamed_indices.push(idx);
        }
    }

    if unnamed_indices.is_empty() {
        return Err(AbiError::PermissionDenied);
    }

    if !require_write {
        let mut first_valid = None;
        for idx in unnamed_indices {
            if let Ok(resolved) = resolve_jailed_path(&mounts[idx].canonical_host_root, requested_path) {
                if fs::symlink_metadata(&resolved).is_ok() {
                    return Ok((idx, resolved));
                }
                if first_valid.is_none() {
                    first_valid = Some((idx, resolved));
                }
            }
        }
        return first_valid.ok_or(AbiError::PermissionDenied);
    }

    // On write without named mount prefix, fail closed if an existing read-only mount owns the target.
    for &idx in &unnamed_indices {
        if mounts[idx].read_only {
            if let Ok(resolved) = resolve_jailed_path(&mounts[idx].canonical_host_root, requested_path) {
                if fs::symlink_metadata(&resolved).is_ok() {
                    return Err(AbiError::PermissionDenied);
                }
            }
        }
    }
    for idx in unnamed_indices {
        if !mounts[idx].read_only {
            let resolved = resolve_jailed_path(&mounts[idx].canonical_host_root, requested_path)?;
            return Ok((idx, resolved));
        }
    }

    Err(AbiError::PermissionDenied)
}

/// Evaluate strict SSRF IP rules. Link-local IMDS (`169.254.0.0/16`, `fe80::/10`),
/// unspecified (`0.0.0.0/8`, `::`), multicast, benchmarking (`198.18.0.0/15`), reserved
/// (`240.0.0.0/4`), and IETF protocol assignments (`192.0.0.0/24`) are unconditionally blocked.
/// IPv4-mapped, IPv4-compatible, NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`), and Teredo
/// (`2001:0000::/32`) transition addresses are unwrapped to IPv4 and checked recursively.
/// Private RFC1918/CGNAT/ULA and loopback are blocked unless `allow_private_loopback` is `true`.
pub fn is_ssrf_blocked_ip(ip: IpAddr, allow_private_loopback: bool) -> bool {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_ssrf_blocked_ip(IpAddr::V4(mapped_v4), allow_private_loopback);
            }
            let segs = v6.segments();
            let seg0 = segs[0];
            if v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            // fe80::/10 link-local
            if (seg0 & 0xffc0) == 0xfe80 {
                return true;
            }
            // ::1 loopback checked before IPv4-compatible unwrap (::0.0.0.1)
            if v6.is_loopback() {
                return !allow_private_loopback;
            }
            let octs = v6.octets();
            // IPv4-compatible ::a.b.c.d
            if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0 {
                let compat_v4 = Ipv4Addr::new(octs[12], octs[13], octs[14], octs[15]);
                return is_ssrf_blocked_ip(IpAddr::V4(compat_v4), allow_private_loopback);
            }
            // NAT64 well-known prefix 64:ff9b::/96 -> last 32 bits
            if segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
            {
                let embedded_v4 = Ipv4Addr::new(octs[12], octs[13], octs[14], octs[15]);
                return is_ssrf_blocked_ip(IpAddr::V4(embedded_v4), allow_private_loopback);
            }
            // 6to4 prefix 2002::/16 -> bits 16..48
            if segs[0] == 0x2002 {
                let embedded_v4 = Ipv4Addr::new(octs[2], octs[3], octs[4], octs[5]);
                return is_ssrf_blocked_ip(IpAddr::V4(embedded_v4), allow_private_loopback);
            }
            // Teredo prefix 2001:0000::/32 -> bitwise-NOT of last 32 bits
            if segs[0] == 0x2001 && segs[1] == 0x0000 {
                let embedded_v4 = Ipv4Addr::new(!octs[12], !octs[13], !octs[14], !octs[15]);
                return is_ssrf_blocked_ip(IpAddr::V4(embedded_v4), allow_private_loopback);
            }
            if allow_private_loopback {
                return false;
            }
            // fc00::/7 unique local address
            (seg0 & 0xfe00) == 0xfc00
        }
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_benchmarking = o[0] == 198 && (o[1] == 18 || o[1] == 19);
            let is_reserved = o[0] >= 240;
            let is_ietf_proto = o[0] == 192 && o[1] == 0 && o[2] == 0;
            // Unspecified 0.0.0.0/8, link-local 169.254.0.0/16 (IMDS), multicast/broadcast/doc,
            // benchmarking 198.18.0.0/15, reserved 240.0.0.0/4, IETF proto 192.0.0.0/24
            if o[0] == 0
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || is_benchmarking
                || is_reserved
                || is_ietf_proto
            {
                return true;
            }
            if allow_private_loopback {
                return false;
            }
            let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
            v4.is_loopback() || v4.is_private() || is_cgnat
        }
    }
}

/// Resolve `(host, port)` on a bounded background thread (capped at 2s) and reject any
/// address matching SSRF rules so DNS lookups can never block host threads unboundedly.
pub fn resolve_and_check_dns_bounded(
    host: &str,
    port: u16,
    allow_private: bool,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, i32> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_ssrf_blocked_ip(ip, allow_private) {
            return Err(CAP_ERR_DENIED);
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let capped_timeout = timeout.min(Duration::from_secs(2));
    let host_owned = host.to_string();
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("hgb-wasm-dns-resolve".to_string())
        .spawn(move || {
            let res = (host_owned.as_str(), port)
                .to_socket_addrs()
                .map(|iter| iter.collect::<Vec<SocketAddr>>());
            let _ = tx.send(res);
        })
        .map_err(|_| CAP_ERR_IO)?;

    let addrs = match rx.recv_timeout(capped_timeout) {
        Ok(Ok(list)) => list,
        Ok(Err(_)) | Err(_) => return Err(CAP_ERR_IO),
    };
    if addrs.is_empty() {
        return Err(CAP_ERR_IO);
    }
    for addr in &addrs {
        if is_ssrf_blocked_ip(addr.ip(), allow_private) {
            return Err(CAP_ERR_DENIED);
        }
    }
    Ok(addrs)
}

/// Detect whether `bytes_or_wat` represents a WASI 0.2+ / WIT Component Model binary or text payload.
pub fn is_wasm_component_payload(bytes_or_wat: &[u8]) -> bool {
    if bytes_or_wat.len() >= 8 && &bytes_or_wat[..8] == b"\0asm\x0d\x00\x01\x00" {
        return true;
    }
    if let Ok(s) = std::str::from_utf8(bytes_or_wat) {
        let trimmed = s.trim_start();
        if let Some(rest) = trimmed.strip_prefix("(component") {
            return rest.is_empty()
                || rest.starts_with(char::is_whitespace)
                || rest.starts_with('(')
                || rest.starts_with(';');
        }
    }
    false
}

pub fn is_ssrf_blocked_host(host: &str, allow_private_loopback: bool) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(char::is_whitespace)
    {
        return true;
    }

    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    if let Ok(ip) = bare.parse::<IpAddr>() {
        return is_ssrf_blocked_ip(ip, allow_private_loopback);
    }

    let lower = bare.trim_end_matches('.').to_ascii_lowercase();
    if lower == "metadata.google.internal"
        || lower == "metadata.goog"
        || lower == "instance-data"
        || lower == "metadata"
    {
        return true;
    }

    if !allow_private_loopback
        && (lower == "localhost"
            || lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower == "localhost.localdomain")
    {
        return true;
    }

    false
}

fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let bare_host = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim())
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let bare_pattern = pattern
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(pattern.trim())
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if bare_pattern.is_empty() || bare_host.is_empty() {
        return false;
    }
    if bare_pattern == "*" {
        return true;
    }
    if let Some(suffix) = bare_pattern.strip_prefix('*') {
        if suffix.starts_with('.') {
            return bare_host.ends_with(suffix) && bare_host.len() > suffix.len();
        }
    }
    bare_host == bare_pattern
}

fn parse_scheme_and_host(raw_host: &str) -> (Option<&str>, &str) {
    if let Some(idx) = raw_host.find("://") {
        let scheme = &raw_host[..idx];
        let rest = &raw_host[idx + 3..];
        (Some(scheme), rest)
    } else {
        (None, raw_host)
    }
}

/// Validate an outbound target against the policy endpoint allowlist and SSRF filters.
pub fn authorize_net_endpoint<'a>(
    policy: &'a TenantSandboxPolicy,
    raw_host: &str,
    port: u16,
) -> Result<(String, bool), AbiError> {
    if port == 0 {
        return Err(AbiError::PermissionDenied);
    }

    let (req_scheme, bare_host_raw) = parse_scheme_and_host(raw_host.trim());
    let bare_host = bare_host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(bare_host_raw);

    let mut matching_allow_private: Option<bool> = None;
    for ep in &policy.allowed_net_endpoints {
        if ep.port != port {
            continue;
        }
        if let Some(scheme) = req_scheme {
            if !ep.scheme.eq_ignore_ascii_case(scheme) {
                continue;
            }
        }
        if host_matches_pattern(bare_host, &ep.host_pattern) {
            let eff_private = ep.allow_private_loopback || policy.allow_private_loopback;
            matching_allow_private = Some(matching_allow_private.unwrap_or(false) || eff_private);
        }
    }

    let effective_allow_private = match matching_allow_private {
        Some(allow) => allow,
        None => return Err(AbiError::PermissionDenied),
    };

    if is_ssrf_blocked_host(bare_host, effective_allow_private) {
        return Err(AbiError::PermissionDenied);
    }

    Ok((bare_host.to_string(), effective_allow_private))
}

/// Per-tenant mutable execution state owned exclusively by one Wasmtime `Store`.
pub struct TenantStoreState {
    pub policy: TenantSandboxPolicy,
    pub cap_mgr: Arc<DynamicCapabilityManager>,
    pub limits: StoreLimits,
    pub bytes_written_per_mount: HashMap<usize, u64>,
    pub memory_peak_bytes: usize,
    pub denied_capabilities: Vec<DeniedCapabilityEvent>,
    pub timed_out: Arc<AtomicBool>,
    pub wall_deadline: Option<Instant>,
}

impl TenantStoreState {
    fn new(
        policy: TenantSandboxPolicy,
        cap_mgr: Arc<DynamicCapabilityManager>,
        timed_out: Arc<AtomicBool>,
    ) -> Self {
        let limits = StoreLimitsBuilder::new()
            .memory_size(policy.max_memory_bytes)
            .table_elements(16_384)
            .instances(16)
            .tables(8)
            .memories(2)
            .build();
        Self {
            policy,
            cap_mgr,
            limits,
            bytes_written_per_mount: HashMap::new(),
            memory_peak_bytes: 0,
            denied_capabilities: Vec::new(),
            timed_out,
            wall_deadline: None,
        }
    }

    fn record_denied(&mut self, capability: &str, target: impl Into<String>, reason: impl Into<String>) {
        self.denied_capabilities.push(DeniedCapabilityEvent {
            capability: capability.to_string(),
            target: target.into(),
            reason: reason.into(),
            timestamp_ns: now_epoch_ns(),
        });
    }

    fn verify_active_tokens(&mut self, capability: &str, target: &str) -> Result<(), i32> {
        let token_ids = self.policy.capability_token_ids.clone();
        if self.policy.require_capability_tokens && token_ids.is_empty() {
            self.record_denied(
                capability,
                target,
                "Strict zero-trust policy requires at least one valid capability token",
            );
            return Err(CAP_ERR_DENIED);
        }
        for tid in token_ids {
            if self.cap_mgr.assert_capability_valid(tid).is_err() {
                self.record_denied(
                    capability,
                    target,
                    format!("Capability token {} has been atomically revoked", tid),
                );
                return Err(CAP_ERR_DENIED);
            }
        }
        Ok(())
    }
}

struct EpochController {
    active_executions: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    wake_pair: Arc<(Mutex<()>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl EpochController {
    fn spawn(engine: Engine) -> Self {
        let active_executions = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let wake_pair = Arc::new((Mutex::new(()), Condvar::new()));

        let active_clone = active_executions.clone();
        let shutdown_clone = shutdown.clone();
        let wake_clone = wake_pair.clone();

        let handle = thread::Builder::new()
            .name("hgb-wasm-epoch-watchdog".to_string())
            .spawn(move || {
                let (lock, cvar) = &*wake_clone;
                let mut guard = match lock.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                loop {
                    if shutdown_clone.load(Ordering::Acquire) {
                        break;
                    }
                    if active_clone.load(Ordering::Acquire) == 0 {
                        guard = match cvar.wait(guard) {
                            Ok(g) => g,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        continue;
                    }
                    let (g, _) = match cvar.wait_timeout(guard, Duration::from_millis(DEFAULT_EPOCH_TICK_MS)) {
                        Ok(res) => res,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    guard = g;
                    if shutdown_clone.load(Ordering::Acquire) {
                        break;
                    }
                    if active_clone.load(Ordering::Acquire) > 0 {
                        engine.increment_epoch();
                    }
                }
            })
            .ok();

        Self {
            active_executions,
            shutdown,
            wake_pair,
            handle,
        }
    }

    fn begin_execution(&self) -> ActiveEpochGuard<'_> {
        self.active_executions.fetch_add(1, Ordering::AcqRel);
        let (lock, cvar) = &*self.wake_pair;
        if let Ok(_guard) = lock.lock() {
            cvar.notify_all();
        }
        ActiveEpochGuard { ctrl: self }
    }
}

impl Drop for EpochController {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let (lock, cvar) = &*self.wake_pair;
        if let Ok(_guard) = lock.lock() {
            cvar.notify_all();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct ActiveEpochGuard<'a> {
    ctrl: &'a EpochController,
}

impl Drop for ActiveEpochGuard<'_> {
    fn drop(&mut self) {
        self.ctrl.active_executions.fetch_sub(1, Ordering::AcqRel);
    }
}

fn read_guest_mem_exact(
    caller: &mut Caller<'_, TenantStoreState>,
    ptr: i32,
    len: i32,
    max_len: usize,
) -> Result<(Vec<u8>, usize), i32> {
    let uptr = usize::try_from(ptr).map_err(|_| CAP_ERR_INVALID_ARG)?;
    let ulen = usize::try_from(len).map_err(|_| CAP_ERR_INVALID_ARG)?;
    if ulen > max_len {
        return Err(CAP_ERR_QUOTA_EXCEEDED);
    }
    let mem = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or(CAP_ERR_IO)?;
    let data = mem.data(caller);
    let mem_len = data.len();
    let end = uptr.checked_add(ulen).ok_or(CAP_ERR_INVALID_ARG)?;
    if end > mem_len {
        return Err(CAP_ERR_INVALID_ARG);
    }
    Ok((data[uptr..end].to_vec(), mem_len))
}

fn read_guest_slice(
    caller: &mut Caller<'_, TenantStoreState>,
    ptr: i32,
    len: i32,
    max_len: usize,
) -> Result<Vec<u8>, i32> {
    let (out, mem_len) = read_guest_mem_exact(caller, ptr, len, max_len)?;
    let peak = &mut caller.data_mut().memory_peak_bytes;
    *peak = (*peak).max(mem_len);
    Ok(out)
}

fn write_guest_mem_exact(
    caller: &mut Caller<'_, TenantStoreState>,
    ptr: i32,
    cap: i32,
    payload: &[u8],
) -> Result<(i32, usize), i32> {
    let uptr = usize::try_from(ptr).map_err(|_| CAP_ERR_INVALID_ARG)?;
    let ucap = usize::try_from(cap).map_err(|_| CAP_ERR_INVALID_ARG)?;
    if payload.len() > ucap {
        return Err(CAP_ERR_BUFFER_TOO_SMALL);
    }
    let mem = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or(CAP_ERR_IO)?;
    let data = mem.data_mut(caller);
    let mem_len = data.len();
    let end = uptr.checked_add(payload.len()).ok_or(CAP_ERR_INVALID_ARG)?;
    if end > mem_len {
        return Err(CAP_ERR_INVALID_ARG);
    }
    data[uptr..end].copy_from_slice(payload);
    let written = i32::try_from(payload.len()).map_err(|_| CAP_ERR_QUOTA_EXCEEDED)?;
    Ok((written, mem_len))
}

fn write_guest_slice(
    caller: &mut Caller<'_, TenantStoreState>,
    ptr: i32,
    cap: i32,
    payload: &[u8],
) -> Result<i32, i32> {
    let (written, mem_len) = write_guest_mem_exact(caller, ptr, cap, payload)?;
    let peak = &mut caller.data_mut().memory_peak_bytes;
    *peak = (*peak).max(mem_len);
    Ok(written)
}

/// Live stateful multi-turn Wasmtime instance bound to a single tenant and `DynamicCapabilityManager`.
/// Enables O(1) atomic live revocation across sequential invocations with zero VM restart.
pub struct TenantRuntimeInstance {
    policy: TenantSandboxPolicy,
    store: Store<TenantStoreState>,
    instance: Instance,
    epoch_ctrl: Arc<EpochController>,
    tenant_write_ledger: Arc<Mutex<HashMap<(String, usize), u64>>>,
    timed_out: Arc<AtomicBool>,
    module_blake3: [u8; 32],
    signing_key: SigningKey,
}

impl Drop for TenantRuntimeInstance {
    fn drop(&mut self) {
        sync_write_ledger_map(
            &self.tenant_write_ledger,
            &self.policy.tenant_id,
            &self.store.data().bytes_written_per_mount,
        );
    }
}

fn seed_write_ledger_map(
    ledger_lock: &Arc<Mutex<HashMap<(String, usize), u64>>>,
    store: &mut Store<TenantStoreState>,
    policy: &TenantSandboxPolicy,
) {
    if let Ok(ledger) = ledger_lock.lock() {
        for idx in 0..policy.allowed_fs_mounts.len() {
            if let Some(&bytes) = ledger.get(&(policy.tenant_id.clone(), idx)) {
                store.data_mut().bytes_written_per_mount.insert(idx, bytes);
            }
        }
    }
}

fn sync_write_ledger_map(
    ledger_lock: &Arc<Mutex<HashMap<(String, usize), u64>>>,
    tenant_id: &str,
    bytes_written: &HashMap<usize, u64>,
) {
    if bytes_written.is_empty() {
        return;
    }
    if let Ok(mut ledger) = ledger_lock.lock() {
        for (&idx, &bytes) in bytes_written {
            let entry = ledger.entry((tenant_id.to_string(), idx)).or_insert(0);
            *entry = (*entry).max(bytes);
        }
    }
}

impl TenantRuntimeInstance {
    /// Synchronize peak memory observation from Wasmtime linear memory.
    fn sync_memory_peak(&mut self) {
        if let Some(mem) = self.instance.get_memory(&mut self.store, "memory") {
            let size = mem.data_size(&self.store);
            let peak = &mut self.store.data_mut().memory_peak_bytes;
            *peak = (*peak).max(size);
        }
    }

    pub fn denied_capabilities(&self) -> &[DeniedCapabilityEvent] {
        &self.store.data().denied_capabilities
    }

    /// Invoke a parameterless `(export name) -> i32` function on the live instance,
    /// resetting per-call fuel & epoch deadlines while retaining state across calls.
    pub fn call_i32_unit(&mut self, entrypoint: &str) -> Result<SandboxExecutionAudit, AbiError> {
        let start = Instant::now();
        self.timed_out.store(false, Ordering::Release);
        self.store
            .set_fuel(self.policy.max_fuel)
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Failed setting fuel: {}", e),
            })?;
        self.store.data_mut().wall_deadline =
            Some(Instant::now() + Duration::from_millis(self.policy.max_wall_time_ms.max(1)));
        self.store.set_epoch_deadline(1);
        let func = self
            .instance
            .get_typed_func::<(), i32>(&mut self.store, entrypoint)
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing/mismatched entrypoint '{}': {}", entrypoint, e),
            })?;

        let call_res = {
            let _epoch_guard = self.epoch_ctrl.begin_execution();
            func.call(&mut self.store, ())
        };
        self.store.data_mut().wall_deadline = None;
        self.store.set_epoch_deadline(IDLE_EPOCH_DEADLINE_TICKS);
        sync_write_ledger_map(
            &self.tenant_write_ledger,
            &self.policy.tenant_id,
            &self.store.data().bytes_written_per_mount,
        );
        self.sync_memory_peak();

        let fuel_rem = self.store.get_fuel().unwrap_or(0);
        let fuel_consumed = self.policy.max_fuel.saturating_sub(fuel_rem);
        let wall_ms = start.elapsed().as_millis() as u64;

        match call_res {
            Ok(status_code) => Ok(build_signed_audit(
                &self.policy,
                entrypoint,
                status_code,
                Vec::new(),
                self.module_blake3,
                *blake3::hash(b"").as_bytes(),
                fuel_consumed,
                self.store.data().memory_peak_bytes,
                wall_ms,
                false,
                None,
                self.store.data().denied_capabilities.clone(),
                &self.signing_key,
            )),
            Err(err) => Err(classify_wasmtime_error(
                &err,
                &self.timed_out,
                fuel_consumed,
                self.policy.max_fuel,
                self.store.data().memory_peak_bytes,
                self.policy.max_memory_bytes,
            )),
        }
    }

    /// Invoke Zig `hgb_tenant_sandbox_eval(op_code, arg_ptr, arg_len, out_ptr, out_cap) -> i32`
    /// on the live instance without restarting the Wasmtime store.
    pub fn eval_zig_sandbox(
        &mut self,
        op_code: u32,
        arg: &[u8],
        out_cap: usize,
    ) -> Result<SandboxExecutionAudit, AbiError> {
        let mut packed = Vec::with_capacity(4 + arg.len());
        packed.extend_from_slice(&op_code.to_le_bytes());
        packed.extend_from_slice(arg);

        let start = Instant::now();
        self.timed_out.store(false, Ordering::Release);
        self.store
            .set_fuel(self.policy.max_fuel)
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Failed setting fuel: {}", e),
            })?;
        self.store.data_mut().wall_deadline =
            Some(Instant::now() + Duration::from_millis(self.policy.max_wall_time_ms.max(1)));
        self.store.set_epoch_deadline(1);
        let eval_res = {
            let _epoch_guard = self.epoch_ctrl.begin_execution();
            invoke_zig_eval_on_instance(
                &mut self.store,
                &self.instance,
                op_code,
                arg,
                out_cap,
                &self.timed_out,
                self.policy.max_fuel,
                self.policy.max_memory_bytes,
            )
        };
        self.store.data_mut().wall_deadline = None;
        self.store.set_epoch_deadline(IDLE_EPOCH_DEADLINE_TICKS);
        sync_write_ledger_map(
            &self.tenant_write_ledger,
            &self.policy.tenant_id,
            &self.store.data().bytes_written_per_mount,
        );
        let (status_code, output) = eval_res?;
        self.sync_memory_peak();

        let fuel_rem = self.store.get_fuel().unwrap_or(0);
        let fuel_consumed = self.policy.max_fuel.saturating_sub(fuel_rem);
        let wall_ms = start.elapsed().as_millis() as u64;

        Ok(build_signed_audit(
            &self.policy,
            "hgb_tenant_sandbox_eval",
            status_code,
            output,
            self.module_blake3,
            *blake3::hash(&packed).as_bytes(),
            fuel_consumed,
            self.store.data().memory_peak_bytes,
            wall_ms,
            false,
            None,
            self.store.data().denied_capabilities.clone(),
            &self.signing_key,
        ))
    }
}

/// Consolidated zero-trust WebAssembly Component / WASI 0.2+ multi-tenant sandbox engine.
pub struct MultiTenantComponentSandbox {
    engine: Engine,
    cap_mgr: Arc<DynamicCapabilityManager>,
    epoch_ctrl: Arc<EpochController>,
    tenant_write_ledger: Arc<Mutex<HashMap<(String, usize), u64>>>,
    signing_key: SigningKey,
}

fn generate_ephemeral_signing_key() -> SigningKey {
    static KEY_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let mut seed = [0u8; 32];
    let mut filled = false;
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        if f.read_exact(&mut seed).is_ok() {
            filled = true;
        }
    }
    if !filled {
        let seq = KEY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut h = blake3::Hasher::new();
        h.update(b"HGB-EPHEMERAL-SANDBOX-SIGNING-KEY:v1:");
        h.update(&now_epoch_ns().to_le_bytes());
        h.update(&std::process::id().to_le_bytes());
        h.update(&seq.to_le_bytes());
        seed.copy_from_slice(h.finalize().as_bytes());
    }
    SigningKey::from_bytes(&seed)
}

impl MultiTenantComponentSandbox {
    /// Initialize Wasmtime engine with fuel metering, epoch interruption, and an ephemeral CSPRNG Ed25519 key.
    pub fn new(cap_mgr: Arc<DynamicCapabilityManager>) -> Result<Self, AbiError> {
        Self::with_signing_key(cap_mgr, generate_ephemeral_signing_key())
    }

    /// Expose the active Ed25519 verifying key bytes for independent audit verification.
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn with_signing_key(
        cap_mgr: Arc<DynamicCapabilityManager>,
        signing_key: SigningKey,
    ) -> Result<Self, AbiError> {
        let mut config = Config::new();
        config.consume_fuel(true);
        config.epoch_interruption(true);
        config.wasm_component_model(true);
        config.wasm_memory64(false);
        config.max_wasm_stack(512 * 1024);

        let engine = Engine::new(&config).map_err(|e| AbiError::ExecutionTrapped {
            message: format!("Failed to create multi-tenant Wasmtime engine: {}", e),
        })?;
        let epoch_ctrl = Arc::new(EpochController::spawn(engine.clone()));

        Ok(Self {
            engine,
            cap_mgr,
            epoch_ctrl,
            tenant_write_ledger: Arc::new(Mutex::new(HashMap::new())),
            signing_key,
        })
    }

    /// Trigger an immediate epoch increment to interrupt any active tenant execution.
    pub fn interrupt_now(&self) {
        self.engine.increment_epoch();
    }

    /// Reset cumulative persistent filesystem write quota counters for `tenant_id`.
    pub fn reset_tenant_write_quota(&self, tenant_id: &str) {
        if let Ok(mut ledger) = self.tenant_write_ledger.lock() {
            ledger.retain(|(tid, _), _| tid != tenant_id);
        }
    }

    pub fn capability_manager(&self) -> &Arc<DynamicCapabilityManager> {
        &self.cap_mgr
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    fn decode_module_bytes(wasm_or_wat: &[u8]) -> Result<Vec<u8>, AbiError> {
        if wasm_or_wat.is_empty() {
            return Err(AbiError::ExecutionTrapped {
                message: "Empty WASM/WAT payload rejected".to_string(),
            });
        }
        if wasm_or_wat.starts_with(b"\0asm") {
            return Ok(wasm_or_wat.to_vec());
        }
        wat::parse_bytes(wasm_or_wat).map_err(|e| AbiError::ExecutionTrapped {
            message: format!("WAT parse error: {}", e),
        })
    }

    fn build_linker(&self) -> Result<Linker<TenantStoreState>, AbiError> {
        let mut linker = Linker::new(&self.engine);

        linker
            .func_wrap(
                "env",
                "hgb_cap_fs_read",
                |mut caller: Caller<'_, TenantStoreState>,
                 path_ptr: i32,
                 path_len: i32,
                 out_ptr: i32,
                 out_cap: i32|
                 -> i32 {
                    let path_bytes = match read_guest_slice(&mut caller, path_ptr, path_len, 4096) {
                        Ok(b) => b,
                        Err(code) => return code,
                    };
                    let req_path = match std::str::from_utf8(&path_bytes) {
                        Ok(s) => s.to_string(),
                        Err(_) => return CAP_ERR_INVALID_ARG,
                    };

                    if let Err(code) = caller.data_mut().verify_active_tokens("fs_read", &req_path) {
                        return code;
                    }

                    let mounts = caller.data().policy.allowed_fs_mounts.clone();
                    let resolved = match resolve_mount_and_path(&mounts, &req_path, false) {
                        Ok((_, p)) => p,
                        Err(_) => {
                            caller.data_mut().record_denied(
                                "fs_read",
                                &req_path,
                                "Path escape, symlink jail break, or ungranted mount",
                            );
                            return CAP_ERR_DENIED;
                        }
                    };

                    // Open with O_NOFOLLOW | O_CLOEXEC on Unix to eliminate symlink-swap TOCTOU races.
                    let mut opts = OpenOptions::new();
                    opts.read(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
                    }
                    let mut file = match opts.open(&resolved) {
                        Ok(f) => f,
                        Err(e) if e.kind() == ErrorKind::NotFound => return CAP_ERR_NOT_FOUND,
                        Err(_) => {
                            caller.data_mut().record_denied(
                                "fs_read",
                                &req_path,
                                "Blocked symlink-swap or unreadable target",
                            );
                            return CAP_ERR_DENIED;
                        }
                    };
                    if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
                        caller.data_mut().record_denied(
                            "fs_read",
                            &req_path,
                            "Refused non-regular file (FIFO/device/socket)",
                        );
                        return CAP_ERR_DENIED;
                    }
                    let mut buf = Vec::new();
                    let mut limited = (&mut file).take((DEFAULT_MAX_FS_READ_BYTES as u64) + 1);
                    if limited.read_to_end(&mut buf).is_err() {
                        return CAP_ERR_IO;
                    }
                    if buf.len() > DEFAULT_MAX_FS_READ_BYTES {
                        return CAP_ERR_QUOTA_EXCEEDED;
                    }

                    match write_guest_slice(&mut caller, out_ptr, out_cap, &buf) {
                        Ok(written) => written,
                        Err(code) => code,
                    }
                },
            )
            .map_err(link_err)?;

        linker
            .func_wrap(
                "env",
                "hgb_cap_fs_write",
                |mut caller: Caller<'_, TenantStoreState>,
                 path_ptr: i32,
                 path_len: i32,
                 data_ptr: i32,
                 data_len: i32|
                 -> i32 {
                    let path_bytes = match read_guest_slice(&mut caller, path_ptr, path_len, 4096) {
                        Ok(b) => b,
                        Err(code) => return code,
                    };
                    let req_path = match std::str::from_utf8(&path_bytes) {
                        Ok(s) => s.to_string(),
                        Err(_) => return CAP_ERR_INVALID_ARG,
                    };

                    if let Err(code) = caller.data_mut().verify_active_tokens("fs_write", &req_path) {
                        return code;
                    }

                    let mounts = caller.data().policy.allowed_fs_mounts.clone();
                    let (mount_idx, resolved) = match resolve_mount_and_path(&mounts, &req_path, true) {
                        Ok(res) => res,
                        Err(_) => {
                            caller.data_mut().record_denied(
                                "fs_write",
                                &req_path,
                                "Read-only mount write attempt, traversal, or ungranted mount",
                            );
                            return CAP_ERR_DENIED;
                        }
                    };

                    let data_bytes = match read_guest_slice(
                        &mut caller,
                        data_ptr,
                        data_len,
                        DEFAULT_MAX_FS_READ_BYTES,
                    ) {
                        Ok(b) => b,
                        Err(code) => return code,
                    };

                    let write_len = data_bytes.len() as u64;
                    let max_bytes = mounts[mount_idx].max_bytes_written;
                    let already_written = caller
                        .data()
                        .bytes_written_per_mount
                        .get(&mount_idx)
                        .copied()
                        .unwrap_or(0);
                    if already_written.saturating_add(write_len) > max_bytes {
                        caller.data_mut().record_denied(
                            "fs_write_quota",
                            &req_path,
                            format!(
                                "Write quota exceeded ({} + {} > {})",
                                already_written, write_len, max_bytes
                            ),
                        );
                        return CAP_ERR_QUOTA_EXCEEDED;
                    }

                    if let Some(parent) = resolved.parent() {
                        if fs::create_dir_all(parent).is_err() {
                            return CAP_ERR_IO;
                        }
                        // Re-verify parent & target after directory creation before opening target.
                        let canon_parent = match fs::canonicalize(parent) {
                            Ok(c) => c,
                            Err(_) => return CAP_ERR_DENIED,
                        };
                        let canon_root = match fs::canonicalize(&mounts[mount_idx].canonical_host_root) {
                            Ok(r) => r,
                            Err(_) => return CAP_ERR_DENIED,
                        };
                        if !canon_parent.starts_with(&canon_root) {
                            caller.data_mut().record_denied(
                                "fs_write",
                                &req_path,
                                "Canonical parent directory escaped mount jail",
                            );
                            return CAP_ERR_DENIED;
                        }
                    }

                    let mut opts = OpenOptions::new();
                    opts.create(true).write(true).truncate(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
                    }
                    let mut file = match opts.open(&resolved) {
                        Ok(f) => f,
                        Err(_) => {
                            caller.data_mut().record_denied(
                                "fs_write",
                                &req_path,
                                "Blocked symlink-swap or unwritable target",
                            );
                            return CAP_ERR_DENIED;
                        }
                    };
                    if file.write_all(&data_bytes).is_err() || file.flush().is_err() {
                        return CAP_ERR_IO;
                    }

                    caller
                        .data_mut()
                        .bytes_written_per_mount
                        .insert(mount_idx, already_written.saturating_add(write_len));

                    i32::try_from(data_bytes.len()).unwrap_or(CAP_ERR_QUOTA_EXCEEDED)
                },
            )
            .map_err(link_err)?;

        linker
            .func_wrap(
                "env",
                "hgb_cap_net_connect",
                |mut caller: Caller<'_, TenantStoreState>, host_ptr: i32, host_len: i32, port: i32| -> i32 {
                    let host_bytes = match read_guest_slice(&mut caller, host_ptr, host_len, 1024) {
                        Ok(b) => b,
                        Err(code) => return code,
                    };
                    let raw_host = match std::str::from_utf8(&host_bytes) {
                        Ok(s) => s.to_string(),
                        Err(_) => return CAP_ERR_INVALID_ARG,
                    };
                    let port_u16 = match u16::try_from(port) {
                        Ok(p) if p > 0 => p,
                        _ => return CAP_ERR_INVALID_ARG,
                    };
                    let target_label = format!("{}:{}", raw_host, port_u16);

                    if let Err(code) = caller.data_mut().verify_active_tokens("net_connect", &target_label) {
                        return code;
                    }

                    let policy_snapshot = caller.data().policy.clone();
                    let (bare_host, allow_private) =
                        match authorize_net_endpoint(&policy_snapshot, &raw_host, port_u16) {
                            Ok(v) => v,
                            Err(_) => {
                                caller.data_mut().record_denied(
                                    "net_connect",
                                    &target_label,
                                    "Blocked by outbound allowlist or SSRF private/link-local filter",
                                );
                                return CAP_ERR_DENIED;
                            }
                        };
                    let dns_timeout = Duration::from_millis(policy_snapshot.max_wall_time_ms.clamp(250, 2_000));
                    match resolve_and_check_dns_bounded(&bare_host, port_u16, allow_private, dns_timeout) {
                        Ok(_) => CAP_OK,
                        Err(CAP_ERR_DENIED) => {
                            caller.data_mut().record_denied(
                                "net_connect",
                                &target_label,
                                "Resolved IP failed post-DNS SSRF check",
                            );
                            CAP_ERR_DENIED
                        }
                        // `hgb_cap_net_connect` is a policy-preflight hostcall (no socket opened);
                        // offline synthetic allowlisted hostnames may return NXDOMAIN after
                        // `authorize_net_endpoint` already passed.
                        Err(_) => CAP_OK,
                    }
                },
            )
            .map_err(link_err)?;

        linker
            .func_wrap(
                "env",
                "hgb_cap_net_tcp_roundtrip",
                |mut caller: Caller<'_, TenantStoreState>,
                 host_ptr: i32,
                 host_len: i32,
                 port: i32,
                 req_ptr: i32,
                 req_len: i32,
                 resp_ptr: i32,
                 resp_cap: i32|
                 -> i32 {
                    let host_bytes = match read_guest_slice(&mut caller, host_ptr, host_len, 1024) {
                        Ok(b) => b,
                        Err(code) => return code,
                    };
                    let raw_host = match std::str::from_utf8(&host_bytes) {
                        Ok(s) => s.to_string(),
                        Err(_) => return CAP_ERR_INVALID_ARG,
                    };
                    let port_u16 = match u16::try_from(port) {
                        Ok(p) if p > 0 => p,
                        _ => return CAP_ERR_INVALID_ARG,
                    };
                    let target_label = format!("{}:{}", raw_host, port_u16);

                    if let Err(code) = caller
                        .data_mut()
                        .verify_active_tokens("net_tcp_roundtrip", &target_label)
                    {
                        return code;
                    }

                    let policy_snapshot = caller.data().policy.clone();
                    let (bare_host, allow_private) =
                        match authorize_net_endpoint(&policy_snapshot, &raw_host, port_u16) {
                            Ok(v) => v,
                            Err(_) => {
                                caller.data_mut().record_denied(
                                    "net_tcp_roundtrip",
                                    &target_label,
                                    "Blocked by outbound allowlist or SSRF private/link-local filter",
                                );
                                return CAP_ERR_DENIED;
                            }
                        };

                    let req_bytes = match read_guest_slice(
                        &mut caller,
                        req_ptr,
                        req_len,
                        DEFAULT_MAX_NET_PAYLOAD_BYTES,
                    ) {
                        Ok(b) => b,
                        Err(code) => return code,
                    };
                    let max_resp = match usize::try_from(resp_cap) {
                        Ok(c) => c.min(DEFAULT_MAX_NET_PAYLOAD_BYTES),
                        Err(_) => return CAP_ERR_INVALID_ARG,
                    };

                    // Resolve addresses on a bounded thread and re-check EVERY IP against SSRF policy before connecting (DNS-rebinding safe).
                    let timeout_ms = policy_snapshot.max_wall_time_ms.clamp(250, 2_000);
                    let io_timeout = Duration::from_millis(timeout_ms);
                    let addrs: Vec<SocketAddr> = match resolve_and_check_dns_bounded(
                        &bare_host,
                        port_u16,
                        allow_private,
                        io_timeout,
                    ) {
                        Ok(list) => list,
                        Err(CAP_ERR_DENIED) => {
                            caller.data_mut().record_denied(
                                "net_tcp_roundtrip",
                                &target_label,
                                "Resolved IP failed post-DNS SSRF check",
                            );
                            return CAP_ERR_DENIED;
                        }
                        Err(code) => return code,
                    };
                    let mut stream = match TcpStream::connect_timeout(&addrs[0], io_timeout) {
                        Ok(s) => s,
                        Err(_) => return CAP_ERR_IO,
                    };
                    let _ = stream.set_read_timeout(Some(io_timeout));
                    let _ = stream.set_write_timeout(Some(io_timeout));
                    if stream.write_all(&req_bytes).is_err() || stream.flush().is_err() {
                        return CAP_ERR_IO;
                    }
                    let _ = stream.shutdown(Shutdown::Write);

                    let mut resp = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while resp.len() < max_resp {
                        let remaining = max_resp - resp.len();
                        let n_max = remaining.min(chunk.len());
                        let read_slice = &mut chunk[..n_max];
                        match stream.read(read_slice) {
                            Ok(0) => break,
                            Ok(n) => resp.extend_from_slice(&read_slice[..n]),
                            Err(e)
                                if (e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut)
                                    && !resp.is_empty() =>
                            {
                                break;
                            }
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => return CAP_ERR_IO,
                        }
                    }

                    match write_guest_slice(&mut caller, resp_ptr, resp_cap, &resp) {
                        Ok(written) => written,
                        Err(code) => code,
                    }
                },
            )
            .map_err(link_err)?;

        linker
            .func_wrap(
                "env",
                "hgb_cap_env_get",
                |mut caller: Caller<'_, TenantStoreState>,
                 key_ptr: i32,
                 key_len: i32,
                 out_ptr: i32,
                 out_cap: i32|
                 -> i32 {
                    let key_bytes = match read_guest_slice(&mut caller, key_ptr, key_len, 1024) {
                        Ok(b) => b,
                        Err(code) => return code,
                    };
                    let key = match std::str::from_utf8(&key_bytes) {
                        Ok(s) if !s.is_empty() => s.to_string(),
                        _ => return CAP_ERR_INVALID_ARG,
                    };

                    if let Err(code) = caller.data_mut().verify_active_tokens("env_get", &key) {
                        return code;
                    }

                    let val = caller.data().policy.allowed_env_vars.get(&key).cloned();
                    match val {
                        Some(v) => match write_guest_slice(&mut caller, out_ptr, out_cap, v.as_bytes()) {
                            Ok(written) => written,
                            Err(code) => code,
                        },
                        None => {
                            caller.data_mut().record_denied(
                                "env_get",
                                &key,
                                "Environment variable not present in tenant allowlist",
                            );
                            CAP_ERR_DENIED
                        }
                    }
                },
            )
            .map_err(link_err)?;

        linker
            .func_wrap(
                "env",
                "hgb_cap_component_wit_validate",
                |mut caller: Caller<'_, TenantStoreState>,
                 wit_ptr: i32,
                 wit_len: i32,
                 out_ptr: i32,
                 out_cap: i32|
                 -> i32 {
                    let wit_bytes = match read_guest_slice(&mut caller, wit_ptr, wit_len, 512 * 1024) {
                        Ok(b) => b,
                        Err(code) => return code,
                    };
                    let wit_src = match std::str::from_utf8(&wit_bytes) {
                        Ok(s) => s.to_string(),
                        Err(_) => return CAP_ERR_INVALID_ARG,
                    };

                    if let Err(code) = caller
                        .data_mut()
                        .verify_active_tokens("wit_validate", "component-model.wit")
                    {
                        return code;
                    }

                    let report = match validate_component_model_wit(&wit_src) {
                        Ok(r) => r,
                        Err(_) => return CAP_ERR_INVALID_ARG,
                    };

                    let summary = format!(
                        "{}|interfaces={}|exports={}",
                        report.package_name,
                        report.interfaces.len(),
                        report.world_exports.len()
                    );
                    if out_cap == 0 {
                        return i32::try_from(report.interfaces.len()).unwrap_or(CAP_OK);
                    }
                    match write_guest_slice(&mut caller, out_ptr, out_cap, summary.as_bytes()) {
                        Ok(written) => written,
                        Err(code) => code,
                    }
                },
            )
            .map_err(link_err)?;

        // Bind fail-closed stubs for Zig kernel `wasi_ephemeral_nn` imports (9 = WASI-NN security error).
        linker
            .func_wrap(
                "wasi_ephemeral_nn",
                "load",
                |mut caller: Caller<'_, TenantStoreState>, _: i32, _: i32, _: i32, _: i32| -> i32 {
                    caller.data_mut().record_denied(
                        "wasi_nn",
                        "wasi_ephemeral_nn.load",
                        "WASI-NN model load disabled under zero-trust sandbox",
                    );
                    9
                },
            )
            .map_err(link_err)?;
        linker
            .func_wrap(
                "wasi_ephemeral_nn",
                "init_execution_context",
                |mut caller: Caller<'_, TenantStoreState>, _: i32, _: i32| -> i32 {
                    caller.data_mut().record_denied(
                        "wasi_nn",
                        "wasi_ephemeral_nn.init_execution_context",
                        "WASI-NN init_execution_context disabled under zero-trust sandbox",
                    );
                    9
                },
            )
            .map_err(link_err)?;
        linker
            .func_wrap(
                "wasi_ephemeral_nn",
                "set_input",
                |mut caller: Caller<'_, TenantStoreState>, _: i32, _: i32, _: i32| -> i32 {
                    caller.data_mut().record_denied(
                        "wasi_nn",
                        "wasi_ephemeral_nn.set_input",
                        "WASI-NN set_input disabled under zero-trust sandbox",
                    );
                    9
                },
            )
            .map_err(link_err)?;
        linker
            .func_wrap(
                "wasi_ephemeral_nn",
                "compute",
                |mut caller: Caller<'_, TenantStoreState>, _: i32| -> i32 {
                    caller.data_mut().record_denied(
                        "wasi_nn",
                        "wasi_ephemeral_nn.compute",
                        "WASI-NN compute disabled under zero-trust sandbox",
                    );
                    9
                },
            )
            .map_err(link_err)?;
        linker
            .func_wrap(
                "wasi_ephemeral_nn",
                "get_output",
                |mut caller: Caller<'_, TenantStoreState>, _: i32, _: i32, _: i32, _: i32, _: i32| -> i32 {
                    caller.data_mut().record_denied(
                        "wasi_nn",
                        "wasi_ephemeral_nn.get_output",
                        "WASI-NN get_output disabled under zero-trust sandbox",
                    );
                    9
                },
            )
            .map_err(link_err)?;

        Ok(linker)
    }

    fn prepare_store_and_instance(
        &self,
        policy: &TenantSandboxPolicy,
        wasm_or_wat: &[u8],
    ) -> Result<(Store<TenantStoreState>, Instance, [u8; 32], Arc<AtomicBool>), AbiError> {
        let wasm_bytes = Self::decode_module_bytes(wasm_or_wat)?;
        let module_blake3 = *blake3::hash(&wasm_bytes).as_bytes();

        let module = Module::new(&self.engine, &wasm_bytes).map_err(|e| AbiError::ExecutionTrapped {
            message: format!("WASM validation/compilation failed: {}", e),
        })?;

        let timed_out = Arc::new(AtomicBool::new(false));
        let host_state = TenantStoreState::new(policy.clone(), self.cap_mgr.clone(), timed_out.clone());
        let mut store = Store::new(&self.engine, host_state);
        seed_write_ledger_map(&self.tenant_write_ledger, &mut store, policy);
        store.limiter(|state| &mut state.limits);
        store
            .set_fuel(policy.max_fuel)
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Failed setting fuel limit: {}", e),
            })?;

        let flag_clone = timed_out.clone();
        store.data_mut().wall_deadline =
            Some(Instant::now() + Duration::from_millis(policy.max_wall_time_ms.max(1)));
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(move |ctx| {
            let state = ctx.data();
            for &tid in &state.policy.capability_token_ids {
                if state.cap_mgr.assert_capability_valid(tid).is_err() {
                    flag_clone.store(true, Ordering::Release);
                    return Err(anyhow::anyhow!(
                        "Tenant capability token {} revoked during execution",
                        tid
                    ));
                }
            }
            if let Some(deadline) = state.wall_deadline {
                if Instant::now() >= deadline {
                    flag_clone.store(true, Ordering::Release);
                    return Err(anyhow::anyhow!("Tenant wall-time epoch deadline exceeded"));
                }
            }
            Ok(wasmtime::UpdateDeadline::Continue(1))
        });

        let linker = self.build_linker()?;
        let instance = linker.instantiate(&mut store, &module).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("memory minimum") || msg.contains("memory") && msg.contains("limit") {
                AbiError::LinearMemoryCapExceeded {
                    requested_bytes: policy.max_memory_bytes.saturating_add(1),
                    cap_bytes: policy.max_memory_bytes,
                }
            } else {
                AbiError::ExecutionTrapped {
                    message: format!("Zero-trust sandbox instantiation failed: {}", msg),
                }
            }
        })?;

        if let Some(mem) = instance.get_memory(&mut store, "memory") {
            let size = mem.data_size(&store);
            let peak = &mut store.data_mut().memory_peak_bytes;
            *peak = (*peak).max(size);
        }

        Ok((store, instance, module_blake3, timed_out))
    }

    /// Instantiate a long-lived tenant sandbox instance supporting multiple calls and
    /// O(1) atomic live revocation without VM restart.
    pub fn instantiate_tenant_instance(
        &self,
        policy: &TenantSandboxPolicy,
        wasm_or_wat: &[u8],
    ) -> Result<TenantRuntimeInstance, AbiError> {
        let (mut store, instance, module_blake3, timed_out) =
            self.prepare_store_and_instance(policy, wasm_or_wat)?;
        store.set_epoch_deadline(IDLE_EPOCH_DEADLINE_TICKS);
        Ok(TenantRuntimeInstance {
            policy: policy.clone(),
            store,
            instance,
            epoch_ctrl: self.epoch_ctrl.clone(),
            tenant_write_ledger: self.tenant_write_ledger.clone(),
            timed_out,
            module_blake3,
            signing_key: self.signing_key.clone(),
        })
    }

    fn build_component_linker(&self) -> Result<ComponentLinker<TenantStoreState>, AbiError> {
        let mut linker: ComponentLinker<TenantStoreState> = ComponentLinker::new(&self.engine);
        {
            let mut inst = linker.instance("hgb:caps/host").map_err(link_err)?;
            inst.func_wrap(
                "ping",
                |_store: StoreContextMut<'_, TenantStoreState>, (): ()| -> anyhow::Result<(i32,)> {
                    Ok((CAP_OK,))
                },
            )
            .map_err(link_err)?;
            inst.func_wrap(
                "check-fs-read",
                |mut store: StoreContextMut<'_, TenantStoreState>, (path,): (String,)| -> anyhow::Result<(i32,)> {
                    if let Err(code) = store.data_mut().verify_active_tokens("fs_read", &path) {
                        return Ok((code,));
                    }
                    let mounts = store.data().policy.allowed_fs_mounts.clone();
                    match resolve_mount_and_path(&mounts, &path, false) {
                        Ok(_) => Ok((CAP_OK,)),
                        Err(_) => {
                            store.data_mut().record_denied(
                                "fs_read",
                                &path,
                                "Component path escape, symlink jail break, or ungranted mount",
                            );
                            Ok((CAP_ERR_DENIED,))
                        }
                    }
                },
            )
            .map_err(link_err)?;
        }
        Ok(linker)
    }

    /// Execute a WASI 0.2+ / WIT Component Model binary or WAT `(component ...)` payload
    /// under zero-trust capability isolation (never linking ambient WASI).
    pub fn execute_component_consolidated(
        &self,
        policy: &TenantSandboxPolicy,
        component_or_wat: &[u8],
        entrypoint: &str,
        input: &[u8],
    ) -> Result<SandboxExecutionAudit, AbiError> {
        if component_or_wat.is_empty() {
            return Err(AbiError::ExecutionTrapped {
                message: "Empty WASM component payload rejected".to_string(),
            });
        }
        if input.len() > DEFAULT_MAX_FS_READ_BYTES {
            return Err(AbiError::BufferOverflow {
                needed: input.len(),
                capacity: DEFAULT_MAX_FS_READ_BYTES,
            });
        }

        let start = Instant::now();
        let component_bytes = if component_or_wat.starts_with(b"\0asm") {
            if component_or_wat.len() < 8 || &component_or_wat[..8] != b"\0asm\x0d\x00\x01\x00" {
                return Err(AbiError::ExecutionTrapped {
                    message: "Binary payload is not a valid WebAssembly component preamble".to_string(),
                });
            }
            component_or_wat.to_vec()
        } else {
            let parsed = wat::parse_bytes(component_or_wat).map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Component WAT parse error: {}", e),
            })?;
            if parsed.len() < 8 || &parsed[..8] != b"\0asm\x0d\x00\x01\x00" {
                return Err(AbiError::ExecutionTrapped {
                    message: "Parsed WAT payload did not emit a WebAssembly component binary".to_string(),
                });
            }
            parsed
        };
        let module_blake3 = *blake3::hash(&component_bytes).as_bytes();

        let component = Component::new(&self.engine, &component_bytes).map_err(|e| {
            AbiError::ExecutionTrapped {
                message: format!("Component validation/compilation failed: {}", e),
            }
        })?;

        let timed_out = Arc::new(AtomicBool::new(false));
        let host_state = TenantStoreState::new(policy.clone(), self.cap_mgr.clone(), timed_out.clone());
        let mut store = Store::new(&self.engine, host_state);
        seed_write_ledger_map(&self.tenant_write_ledger, &mut store, policy);
        store.limiter(|state| &mut state.limits);
        store
            .set_fuel(policy.max_fuel)
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Failed setting fuel limit: {}", e),
            })?;

        let flag_clone = timed_out.clone();
        store.data_mut().wall_deadline =
            Some(Instant::now() + Duration::from_millis(policy.max_wall_time_ms.max(1)));
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(move |ctx| {
            let state = ctx.data();
            for &tid in &state.policy.capability_token_ids {
                if state.cap_mgr.assert_capability_valid(tid).is_err() {
                    flag_clone.store(true, Ordering::Release);
                    return Err(anyhow::anyhow!(
                        "Tenant capability token {} revoked during execution",
                        tid
                    ));
                }
            }
            if let Some(deadline) = state.wall_deadline {
                if Instant::now() >= deadline {
                    flag_clone.store(true, Ordering::Release);
                    return Err(anyhow::anyhow!("Tenant wall-time epoch deadline exceeded"));
                }
            }
            Ok(wasmtime::UpdateDeadline::Continue(1))
        });

        let linker = self.build_component_linker()?;
        let exec_res: Result<i32, AbiError> = (|| {
            let instance = linker.instantiate(&mut store, &component).map_err(|e| {
                let msg = e.to_string();
                if msg.contains("memory minimum") || (msg.contains("memory") && msg.contains("limit")) {
                    AbiError::LinearMemoryCapExceeded {
                        requested_bytes: policy.max_memory_bytes.saturating_add(1),
                        cap_bytes: policy.max_memory_bytes,
                    }
                } else {
                    AbiError::ExecutionTrapped {
                        message: format!("Component instantiation failed: {}", msg),
                    }
                }
            })?;

            let func = instance.get_func(&mut store, entrypoint).ok_or_else(|| {
                AbiError::ExecutionTrapped {
                    message: format!("Exported component entrypoint '{}' not found", entrypoint),
                }
            })?;

            let params = func.params(&store);
            let result_types = func.results(&store);
            if !params.is_empty() || result_types.len() > 1 {
                return Err(AbiError::TypeMismatch {
                    expected: "() -> s32 | () -> u32 | () -> ()",
                    found: "unsupported component entrypoint signature",
                });
            }

            let mut results: Vec<Val> = match result_types.as_ref() {
                [] => Vec::new(),
                [ComponentType::S32] => vec![Val::S32(0)],
                [ComponentType::U32] => vec![Val::U32(0)],
                _ => {
                    return Err(AbiError::TypeMismatch {
                        expected: "() -> s32 | () -> u32 | () -> ()",
                        found: "unsupported component entrypoint return type",
                    });
                }
            };

            let _epoch_guard = self.epoch_ctrl.begin_execution();
            func.call(&mut store, &[], &mut results).map_err(|err| {
                let rem = store.get_fuel().unwrap_or(0);
                let used = policy.max_fuel.saturating_sub(rem);
                classify_wasmtime_error(
                    &err,
                    &timed_out,
                    used,
                    policy.max_fuel,
                    store.data().memory_peak_bytes,
                    policy.max_memory_bytes,
                )
            })?;
            func.post_return(&mut store).map_err(|err| {
                let rem = store.get_fuel().unwrap_or(0);
                let used = policy.max_fuel.saturating_sub(rem);
                classify_wasmtime_error(
                    &err,
                    &timed_out,
                    used,
                    policy.max_fuel,
                    store.data().memory_peak_bytes,
                    policy.max_memory_bytes,
                )
            })?;

            match results.as_slice() {
                [] => Ok(CAP_OK),
                [Val::S32(v)] => Ok(*v),
                [Val::U32(v)] => Ok(*v as i32),
                _ => Err(AbiError::TypeMismatch {
                    expected: "() -> s32 | () -> u32 | () -> ()",
                    found: "unexpected component entrypoint return value",
                }),
            }
        })();

        sync_write_ledger_map(
            &self.tenant_write_ledger,
            &policy.tenant_id,
            &store.data().bytes_written_per_mount,
        );
        let status_code = exec_res?;

        let rem_fuel = store.get_fuel().unwrap_or(0);
        let fuel_consumed = policy.max_fuel.saturating_sub(rem_fuel);
        let wall_ms = start.elapsed().as_millis() as u64;
        let data = store.data();

        Ok(build_signed_audit(
            policy,
            entrypoint,
            status_code,
            Vec::new(),
            module_blake3,
            *blake3::hash(input).as_bytes(),
            fuel_consumed,
            data.memory_peak_bytes,
            wall_ms,
            false,
            None,
            data.denied_capabilities.clone(),
            &self.signing_key,
        ))
    }

    /// Unified single entry point routing WASI 0.2+ components, Zig `hgb_kernel.wasm`,
    /// and WAT/WASM plugin modules through per-tenant Wasmtime capability isolation,
    /// fuel/memory/wall-time quotas, and signed BLAKE3 + Ed25519 audit generation.
    pub fn execute_plugin_consolidated(
        &self,
        policy: &TenantSandboxPolicy,
        wasm_or_wat: &[u8],
        entrypoint: &str,
        input: &[u8],
    ) -> Result<SandboxExecutionAudit, AbiError> {
        if is_wasm_component_payload(wasm_or_wat) {
            return self.execute_component_consolidated(policy, wasm_or_wat, entrypoint, input);
        }

        let start = Instant::now();
        let (mut store, instance, module_blake3, timed_out) =
            self.prepare_store_and_instance(policy, wasm_or_wat)?;
        let exec_res: Result<(i32, Vec<u8>), AbiError> = (|| {
            let _epoch_guard = self.epoch_ctrl.begin_execution();

            if instance.get_func(&mut store, entrypoint).is_none() {
                return Err(AbiError::ExecutionTrapped {
                    message: format!("Exported entrypoint '{}' not found in guest module", entrypoint),
                });
            }

            if entrypoint == "hgb_tenant_sandbox_eval" {
                if input.len() < 4 {
                    return Err(AbiError::InvalidDimensions {
                        reason: "hgb_tenant_sandbox_eval input requires 4-byte LE op_code prefix".to_string(),
                    });
                }
                let op_code = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
                let arg = &input[4..];
                invoke_zig_eval_on_instance(
                    &mut store,
                    &instance,
                    op_code,
                    arg,
                    65_536,
                    &timed_out,
                    policy.max_fuel,
                    policy.max_memory_bytes,
                )
            } else if let Ok(f) = instance.get_typed_func::<(), i32>(&mut store, entrypoint) {
                let rc = f.call(&mut store, ()).map_err(|err| {
                    let rem = store.get_fuel().unwrap_or(0);
                    let used = policy.max_fuel.saturating_sub(rem);
                    classify_wasmtime_error(
                        &err,
                        &timed_out,
                        used,
                        policy.max_fuel,
                        store.data().memory_peak_bytes,
                        policy.max_memory_bytes,
                    )
                })?;
                Ok((rc, Vec::new()))
            } else if let Ok(f) = instance.get_typed_func::<(), ()>(&mut store, entrypoint) {
                f.call(&mut store, ()).map_err(|err| {
                    let rem = store.get_fuel().unwrap_or(0);
                    let used = policy.max_fuel.saturating_sub(rem);
                    classify_wasmtime_error(
                        &err,
                        &timed_out,
                        used,
                        policy.max_fuel,
                        store.data().memory_peak_bytes,
                        policy.max_memory_bytes,
                    )
                })?;
                Ok((CAP_OK, Vec::new()))
            } else if let Ok(f) = instance.get_typed_func::<(u32, u32, u32, u32), i32>(&mut store, entrypoint) {
                invoke_4arg_io_on_instance(
                    &mut store,
                    &instance,
                    &f,
                    input,
                    65_536,
                    &timed_out,
                    policy.max_fuel,
                    policy.max_memory_bytes,
                )
            } else if instance
                .get_typed_func::<(u32, u32, u32, u32, u32), i32>(&mut store, entrypoint)
                .is_ok()
            {
                if input.len() < 4 {
                    return Err(AbiError::InvalidDimensions {
                        reason: format!(
                            "Entrypoint '{}' expects (op_code, arg_ptr, arg_len, out_ptr, out_cap) with >= 4B op_code header",
                            entrypoint
                        ),
                    });
                }
                let op_code = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
                let arg = &input[4..];
                invoke_zig_eval_named(
                    &mut store,
                    &instance,
                    entrypoint,
                    op_code,
                    arg,
                    65_536,
                    &timed_out,
                    policy.max_fuel,
                    policy.max_memory_bytes,
                )
            } else {
                Err(AbiError::TypeMismatch {
                    expected: "() -> i32 | () -> () | (i32,i32,i32,i32) -> i32 | (i32,i32,i32,i32,i32) -> i32",
                    found: "unsupported guest entrypoint signature",
                })
            }
        })();

        // Always sync cumulative write ledger even if the guest trapped after writing.
        sync_write_ledger_map(
            &self.tenant_write_ledger,
            &policy.tenant_id,
            &store.data().bytes_written_per_mount,
        );
        let (status_code, output) = exec_res?;

        if let Some(mem) = instance.get_memory(&mut store, "memory") {
            let size = mem.data_size(&store);
            let peak = &mut store.data_mut().memory_peak_bytes;
            *peak = (*peak).max(size);
        }

        let rem_fuel = store.get_fuel().unwrap_or(0);
        let fuel_consumed = policy.max_fuel.saturating_sub(rem_fuel);
        let wall_ms = start.elapsed().as_millis() as u64;
        let data = store.data();

        Ok(build_signed_audit(
            policy,
            entrypoint,
            status_code,
            output,
            module_blake3,
            *blake3::hash(input).as_bytes(),
            fuel_consumed,
            data.memory_peak_bytes,
            wall_ms,
            false,
            None,
            data.denied_capabilities.clone(),
            &self.signing_key,
        ))
    }

    /// Typed convenience wrapper invoking `hgb_tenant_sandbox_eval(op_code, arg, out_cap)`
    /// inside the consolidated multi-tenant sandbox.
    pub fn execute_zig_kernel_eval(
        &self,
        policy: &TenantSandboxPolicy,
        wasm_or_wat: &[u8],
        op_code: u32,
        arg: &[u8],
    ) -> Result<SandboxExecutionAudit, AbiError> {
        let mut packed = Vec::with_capacity(4 + arg.len());
        packed.extend_from_slice(&op_code.to_le_bytes());
        packed.extend_from_slice(arg);
        self.execute_plugin_consolidated(policy, wasm_or_wat, "hgb_tenant_sandbox_eval", &packed)
    }
}

fn link_err(e: anyhow::Error) -> AbiError {
    AbiError::ExecutionTrapped {
        message: format!("Wasmtime host capability link failed: {}", e),
    }
}

fn classify_wasmtime_error(
    err: &anyhow::Error,
    timed_out: &AtomicBool,
    fuel_consumed: u64,
    fuel_budget: u64,
    memory_peak_bytes: usize,
    memory_cap_bytes: usize,
) -> AbiError {
    if timed_out.load(Ordering::Acquire)
        || err.downcast_ref::<Trap>() == Some(&Trap::Interrupt)
        || err.to_string().contains("epoch deadline")
    {
        return AbiError::EpochInterruption {
            reason: err.to_string(),
        };
    }
    if err.downcast_ref::<Trap>() == Some(&Trap::OutOfFuel) {
        return AbiError::FuelExhausted {
            consumed: fuel_consumed,
            limit: fuel_budget,
        };
    }
    if err.downcast_ref::<Trap>() == Some(&Trap::MemoryOutOfBounds) && memory_peak_bytes >= memory_cap_bytes {
        return AbiError::LinearMemoryCapExceeded {
            requested_bytes: memory_cap_bytes.saturating_add(1),
            cap_bytes: memory_cap_bytes,
        };
    }
    AbiError::ExecutionTrapped {
        message: err.to_string(),
    }
}

fn guest_alloc_bytes(
    store: &mut Store<TenantStoreState>,
    instance: &Instance,
    size: u32,
    timed_out: &AtomicBool,
    fuel_budget: u64,
    memory_cap_bytes: usize,
) -> Result<u32, AbiError> {
    if size == 0 {
        return Ok(0);
    }
    if let Ok(alloc_fn) = instance.get_typed_func::<u32, u32>(&mut *store, "wasm_alloc") {
        let ptr = alloc_fn.call(&mut *store, size).map_err(|err| {
            let rem = store.get_fuel().unwrap_or(0);
            classify_wasmtime_error(
                &err,
                timed_out,
                fuel_budget.saturating_sub(rem),
                fuel_budget,
                store.data().memory_peak_bytes,
                memory_cap_bytes,
            )
        })?;
        return if ptr == 0 {
            Err(AbiError::LinearMemoryCapExceeded {
                requested_bytes: size as usize,
                cap_bytes: memory_cap_bytes,
            })
        } else {
            Ok(ptr)
        };
    }
    if let Ok(realloc_fn) = instance.get_typed_func::<(u32, u32, u32, u32), u32>(&mut *store, "cabi_realloc") {
        let ptr = realloc_fn.call(&mut *store, (0, 0, 1, size)).map_err(|err| {
            let rem = store.get_fuel().unwrap_or(0);
            classify_wasmtime_error(
                &err,
                timed_out,
                fuel_budget.saturating_sub(rem),
                fuel_budget,
                store.data().memory_peak_bytes,
                memory_cap_bytes,
            )
        })?;
        return if ptr == 0 {
            Err(AbiError::LinearMemoryCapExceeded {
                requested_bytes: size as usize,
                cap_bytes: memory_cap_bytes,
            })
        } else {
            Ok(ptr)
        };
    }
    if let Ok(alloc_fn) = instance.get_typed_func::<u32, u32>(&mut *store, "alloc") {
        let ptr = alloc_fn.call(&mut *store, size).map_err(|err| {
            let rem = store.get_fuel().unwrap_or(0);
            classify_wasmtime_error(
                &err,
                timed_out,
                fuel_budget.saturating_sub(rem),
                fuel_budget,
                store.data().memory_peak_bytes,
                memory_cap_bytes,
            )
        })?;
        return if ptr == 0 {
            Err(AbiError::LinearMemoryCapExceeded {
                requested_bytes: size as usize,
                cap_bytes: memory_cap_bytes,
            })
        } else {
            Ok(ptr)
        };
    }
    Err(AbiError::ExecutionTrapped {
        message: "Guest module missing exported allocator ('wasm_alloc', 'cabi_realloc', or 'alloc')".to_string(),
    })
}

fn guest_free_bytes(store: &mut Store<TenantStoreState>, instance: &Instance, ptr: u32, size: u32) {
    if ptr == 0 || size == 0 {
        return;
    }
    if let Ok(free_fn) = instance.get_typed_func::<(u32, u32), ()>(&mut *store, "wasm_free") {
        let _ = free_fn.call(&mut *store, (ptr, size));
    }
}

#[allow(clippy::too_many_arguments)]
fn invoke_4arg_io_on_instance(
    store: &mut Store<TenantStoreState>,
    instance: &Instance,
    func: &wasmtime::TypedFunc<(u32, u32, u32, u32), i32>,
    input: &[u8],
    out_cap: usize,
    timed_out: &AtomicBool,
    fuel_budget: u64,
    memory_cap_bytes: usize,
) -> Result<(i32, Vec<u8>), AbiError> {
    let in_len_u32 = u32::try_from(input.len()).map_err(|_| AbiError::BufferOverflow {
        needed: input.len(),
        capacity: u32::MAX as usize,
    })?;
    let out_cap_u32 = u32::try_from(out_cap).map_err(|_| AbiError::BufferOverflow {
        needed: out_cap,
        capacity: u32::MAX as usize,
    })?;

    let in_ptr = if in_len_u32 > 0 {
        guest_alloc_bytes(store, instance, in_len_u32, timed_out, fuel_budget, memory_cap_bytes)?
    } else {
        0
    };
    let out_ptr = if out_cap_u32 > 0 {
        guest_alloc_bytes(store, instance, out_cap_u32, timed_out, fuel_budget, memory_cap_bytes)?
    } else {
        0
    };

    if in_len_u32 > 0 {
        let mem = instance.get_memory(&mut *store, "memory").ok_or_else(|| AbiError::ExecutionTrapped {
            message: "Guest missing linear memory".to_string(),
        })?;
        let data = mem.data_mut(&mut *store);
        let start = in_ptr as usize;
        let end = start + input.len();
        if end > data.len() {
            return Err(AbiError::OutOfBounds {
                offset: start,
                len: input.len(),
                capacity: data.len(),
            });
        }
        data[start..end].copy_from_slice(input);
    }

    let rc = func
        .call(&mut *store, (in_ptr, in_len_u32, out_ptr, out_cap_u32))
        .map_err(|err| {
            let rem = store.get_fuel().unwrap_or(0);
            classify_wasmtime_error(
                &err,
                timed_out,
                fuel_budget.saturating_sub(rem),
                fuel_budget,
                store.data().memory_peak_bytes,
                memory_cap_bytes,
            )
        })?;

    let output = read_guest_output(store, instance, out_ptr, out_cap, rc)?;
    guest_free_bytes(store, instance, out_ptr, out_cap_u32);
    guest_free_bytes(store, instance, in_ptr, in_len_u32);
    Ok((rc, output))
}

#[allow(clippy::too_many_arguments)]
fn invoke_zig_eval_on_instance(
    store: &mut Store<TenantStoreState>,
    instance: &Instance,
    op_code: u32,
    arg: &[u8],
    out_cap: usize,
    timed_out: &AtomicBool,
    fuel_budget: u64,
    memory_cap_bytes: usize,
) -> Result<(i32, Vec<u8>), AbiError> {
    invoke_zig_eval_named(
        store,
        instance,
        "hgb_tenant_sandbox_eval",
        op_code,
        arg,
        out_cap,
        timed_out,
        fuel_budget,
        memory_cap_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
fn invoke_zig_eval_named(
    store: &mut Store<TenantStoreState>,
    instance: &Instance,
    entrypoint: &str,
    op_code: u32,
    arg: &[u8],
    out_cap: usize,
    timed_out: &AtomicBool,
    fuel_budget: u64,
    memory_cap_bytes: usize,
) -> Result<(i32, Vec<u8>), AbiError> {
    let eval_fn = instance
        .get_typed_func::<(u32, u32, u32, u32, u32), i32>(&mut *store, entrypoint)
        .map_err(|e| AbiError::ExecutionTrapped {
            message: format!("Missing/mismatched entrypoint '{}': {}", entrypoint, e),
        })?;

    let arg_len_u32 = u32::try_from(arg.len()).map_err(|_| AbiError::BufferOverflow {
        needed: arg.len(),
        capacity: u32::MAX as usize,
    })?;
    let out_cap_u32 = u32::try_from(out_cap).map_err(|_| AbiError::BufferOverflow {
        needed: out_cap,
        capacity: u32::MAX as usize,
    })?;

    let arg_ptr = if arg_len_u32 > 0 {
        guest_alloc_bytes(store, instance, arg_len_u32, timed_out, fuel_budget, memory_cap_bytes)?
    } else {
        0
    };
    let out_ptr = if out_cap_u32 > 0 {
        guest_alloc_bytes(store, instance, out_cap_u32, timed_out, fuel_budget, memory_cap_bytes)?
    } else {
        0
    };

    if arg_len_u32 > 0 || out_cap_u32 > 0 {
        let mem = instance.get_memory(&mut *store, "memory").ok_or_else(|| AbiError::ExecutionTrapped {
            message: "Guest missing exported linear memory".to_string(),
        })?;
        let data = mem.data_mut(&mut *store);
        if arg_len_u32 > 0 {
            let start = arg_ptr as usize;
            let end = start + arg.len();
            if end > data.len() {
                return Err(AbiError::OutOfBounds {
                    offset: start,
                    len: arg.len(),
                    capacity: data.len(),
                });
            }
            data[start..end].copy_from_slice(arg);
        }
        if out_cap_u32 > 0 {
            let o_start = out_ptr as usize;
            let o_end = o_start + out_cap;
            if o_end > data.len() {
                return Err(AbiError::OutOfBounds {
                    offset: o_start,
                    len: out_cap,
                    capacity: data.len(),
                });
            }
            data[o_start..o_end].fill(0);
        }
    }

    let rc = eval_fn
        .call(&mut *store, (op_code, arg_ptr, arg_len_u32, out_ptr, out_cap_u32))
        .map_err(|err| {
            let rem = store.get_fuel().unwrap_or(0);
            classify_wasmtime_error(
                &err,
                timed_out,
                fuel_budget.saturating_sub(rem),
                fuel_budget,
                store.data().memory_peak_bytes,
                memory_cap_bytes,
            )
        })?;

    let output = read_guest_output(store, instance, out_ptr, out_cap, rc)?;
    guest_free_bytes(store, instance, out_ptr, out_cap_u32);
    guest_free_bytes(store, instance, arg_ptr, arg_len_u32);
    Ok((rc, output))
}

fn read_guest_output(
    store: &mut Store<TenantStoreState>,
    instance: &Instance,
    out_ptr: u32,
    out_cap: usize,
    rc: i32,
) -> Result<Vec<u8>, AbiError> {
    if rc <= 0 || out_ptr == 0 || out_cap == 0 {
        return Ok(Vec::new());
    }
    let count = (rc as usize).min(out_cap);
    let mem = instance.get_memory(&mut *store, "memory").ok_or_else(|| AbiError::ExecutionTrapped {
        message: "Guest missing linear memory".to_string(),
    })?;
    let data = mem.data(&*store);
    let start = out_ptr as usize;
    let end = start.checked_add(count).ok_or(AbiError::OutOfBounds {
        offset: start,
        len: count,
        capacity: data.len(),
    })?;
    if end > data.len() {
        return Err(AbiError::OutOfBounds {
            offset: start,
            len: count,
            capacity: data.len(),
        });
    }
    Ok(data[start..end].to_vec())
}

#[allow(clippy::too_many_arguments)]
fn build_signed_audit(
    policy: &TenantSandboxPolicy,
    entrypoint: &str,
    status_code: i32,
    output: Vec<u8>,
    module_blake3: [u8; 32],
    input_blake3: [u8; 32],
    fuel_consumed: u64,
    memory_peak_bytes: usize,
    wall_time_ms: u64,
    trapped: bool,
    trap_reason: Option<String>,
    denied_capabilities: Vec<DeniedCapabilityEvent>,
    signing_key: &SigningKey,
) -> SandboxExecutionAudit {
    let output_blake3 = *blake3::hash(&output).as_bytes();
    let audit_digest_blake3 = SandboxExecutionAudit::compute_audit_digest(
        &policy.tenant_id,
        entrypoint,
        status_code,
        &module_blake3,
        &input_blake3,
        &output_blake3,
        policy.max_fuel,
        fuel_consumed,
        memory_peak_bytes,
        trapped,
        &denied_capabilities,
    );
    let sig = signing_key.sign(&audit_digest_blake3);
    SandboxExecutionAudit {
        tenant_id: policy.tenant_id.clone(),
        entrypoint: entrypoint.to_string(),
        status_code,
        output,
        module_blake3,
        input_blake3,
        output_blake3,
        audit_digest_blake3,
        fuel_budget: policy.max_fuel,
        fuel_consumed,
        memory_peak_bytes,
        wall_time_ms,
        trapped,
        trap_reason,
        denied_capabilities,
        signer_verifying_key: signing_key.verifying_key().to_bytes(),
        ed25519_signature: sig.to_bytes().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_jailed_path_blocks_traversal_and_resolves_future_file() {
        let base = std::env::temp_dir().join(format!("hgb_mt_jail_{}", now_epoch_ns()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sub")).unwrap();

        assert_eq!(resolve_jailed_path(&base, "../../etc/passwd"), Err(AbiError::PermissionDenied));
        assert_eq!(resolve_jailed_path(&base, "/etc/passwd"), Err(AbiError::PermissionDenied));
        assert_eq!(resolve_jailed_path(&base, "sub/../../etc/passwd"), Err(AbiError::PermissionDenied));
        assert_eq!(resolve_jailed_path(&base, "bad\0name"), Err(AbiError::PermissionDenied));

        let future = resolve_jailed_path(&base, "sub/new_dir/artifact.txt").unwrap();
        let canon_base = fs::canonicalize(&base).unwrap();
        assert!(future.starts_with(&canon_base));
        assert!(future.ends_with(Path::new("sub/new_dir/artifact.txt")));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ssrf_ip_blocks_imds_and_rfc1918_until_loopback_explicitly_permitted() {
        let imds: IpAddr = "169.254.169.254".parse().unwrap();
        let rfc1918: IpAddr = "10.0.0.42".parse().unwrap();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let mapped_imds: IpAddr = "::ffff:169.254.169.254".parse().unwrap();
        let public_ip: IpAddr = "93.184.216.34".parse().unwrap();

        assert!(is_ssrf_blocked_ip(imds, false));
        assert!(is_ssrf_blocked_ip(imds, true));
        assert!(is_ssrf_blocked_ip(mapped_imds, true));
        assert!(is_ssrf_blocked_ip(rfc1918, false));
        assert!(is_ssrf_blocked_ip(loopback, false));
        assert!(!is_ssrf_blocked_ip(loopback, true));
        assert!(!is_ssrf_blocked_ip(public_ip, false));
    }

    #[test]
    fn ssrf_ip_blocks_extended_ipv4_and_ipv6_transition_ranges() {
        let bench: IpAddr = "198.18.0.1".parse().unwrap();
        let reserved: IpAddr = "240.0.0.1".parse().unwrap();
        let ietf_proto: IpAddr = "192.0.0.1".parse().unwrap();
        let nat64_imds: IpAddr = "64:ff9b::169.254.169.254".parse().unwrap();
        let six_to_four_imds: IpAddr = "2002:a9fe:a9fe::1".parse().unwrap();
        let teredo_imds: IpAddr = "2001:0000::5601:5601".parse().unwrap(); // !0x56015601 == 169.254.169.254
        let nat64_pub: IpAddr = "64:ff9b::93.184.216.34".parse().unwrap();

        assert!(is_ssrf_blocked_ip(bench, false));
        assert!(is_ssrf_blocked_ip(bench, true));
        assert!(is_ssrf_blocked_ip(reserved, false));
        assert!(is_ssrf_blocked_ip(reserved, true));
        assert!(is_ssrf_blocked_ip(ietf_proto, false));
        assert!(is_ssrf_blocked_ip(ietf_proto, true));
        assert!(is_ssrf_blocked_ip(nat64_imds, false));
        assert!(is_ssrf_blocked_ip(nat64_imds, true));
        assert!(is_ssrf_blocked_ip(six_to_four_imds, false));
        assert!(is_ssrf_blocked_ip(six_to_four_imds, true));
        assert!(is_ssrf_blocked_ip(teredo_imds, false));
        assert!(is_ssrf_blocked_ip(teredo_imds, true));
        assert!(!is_ssrf_blocked_ip(nat64_pub, false));
    }

    #[test]
    fn wit_component_auto_routes_and_calls_host_ping() {
        let cap_mgr = Arc::new(DynamicCapabilityManager::new());
        let sandbox = MultiTenantComponentSandbox::new(cap_mgr).unwrap();
        let policy = TenantSandboxPolicy::new("tenant_component_test");

        let component_wat = br#"
        (component
          (import "hgb:caps/host" (instance $host
            (export "ping" (func (result s32)))
          ))
          (alias export $host "ping" (func $ping))
          (core func $ping_lower (canon lower (func $ping)))
          (core module $m
            (import "env" "ping" (func $host_ping (result i32)))
            (func (export "run") (result i32)
              (i32.add (call $host_ping) (i32.const 7))
            )
          )
          (core instance $i (instantiate $m (with "env" (instance (export "ping" (func $ping_lower))))))
          (alias core export $i "run" (core func $run_core))
          (func $run (result s32) (canon lift (core func $run_core)))
          (export "run" (func $run))
        )
        "#;

        assert!(is_wasm_component_payload(component_wat));
        let audit = sandbox
            .execute_plugin_consolidated(&policy, component_wat, "run", b"")
            .unwrap();
        assert_eq!(audit.status_code, 7);
        assert!(audit.verify_signature().is_ok());
    }

    #[test]
    fn persistent_write_quota_enforced_across_invocations_and_reset() {
        let base = std::env::temp_dir().join(format!("hgb_mt_quota_{}", now_epoch_ns()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let cap_mgr = Arc::new(DynamicCapabilityManager::new());
        let sandbox = MultiTenantComponentSandbox::new(cap_mgr).unwrap();
        let policy = TenantSandboxPolicy::new("tenant_quota_test")
            .with_mount(PathJailedMount::read_write(&base, 10));

        // Writes 6 bytes to "f.txt" and returns host status code.
        let writer_wat = br#"
        (module
          (import "env" "hgb_cap_fs_write" (func $fs_write (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "f.txt")
          (data (i32.const 16) "123456")
          (func (export "write_once") (result i32)
            (call $fs_write (i32.const 0) (i32.const 5) (i32.const 16) (i32.const 6))
          )
        )
        "#;

        let a1 = sandbox
            .execute_plugin_consolidated(&policy, writer_wat, "write_once", b"")
            .unwrap();
        assert_eq!(a1.status_code, 6);

        // Second invocation would bring total to 12 > 10 -> CAP_ERR_QUOTA_EXCEEDED (-6).
        let a2 = sandbox
            .execute_plugin_consolidated(&policy, writer_wat, "write_once", b"")
            .unwrap();
        assert_eq!(a2.status_code, CAP_ERR_QUOTA_EXCEEDED);

        // Resetting tenant quota restores the full 10-byte allowance.
        sandbox.reset_tenant_write_quota("tenant_quota_test");
        let a3 = sandbox
            .execute_plugin_consolidated(&policy, writer_wat, "write_once", b"")
            .unwrap();
        assert_eq!(a3.status_code, 6);

        let _ = fs::remove_dir_all(&base);
    }
}
