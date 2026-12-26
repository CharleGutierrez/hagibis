//! Native Linux eBPF Kernel Syscall Sandbox & Seccomp-BPF Enforcer.
//!
//! Couples `integrations/security_sandbox_guard.py` policies and the host's
//! compiled CO-RE / freestanding eBPF ELF object
//! (`deploy/ebpf/hgb_syscall_sandbox.bpf.o`) with Linux kernel enforcement:
//!
//! 1. **ELF64 EM_BPF Verification**: Parses ELF section headers in-process,
//!    verifying `e_machine == 247` (`EM_BPF`), GPL-compatible license, `.maps`,
//!    `tracepoint/raw_syscalls/sys_enter`, `cgroup/connect4`, and
//!    `tracepoint/sched/sched_process_exec`.
//! 2. **Kernel Capability Introspection**: Probes `/sys/kernel/security/lsm`,
//!    `/proc/sys/kernel/unprivileged_bpf_disabled`, `/sys/fs/bpf`, and `Seccomp`
//!    status without invoking un-sandboxed external scripts.
//! 3. **Unprivileged Per-Thread Kernel Seccomp-BPF**: Compiles deterministic
//!    cBPF filter bytecode (`struct sock_fprog`) for denied syscalls (`ptrace`,
//!    `mount`, `umount2`, `unshare`, `setns`, `init_module`, `finit_module`,
//!    `delete_module`, `kexec_load`, `kexec_file_load`) and installs it in
//!    the Linux kernel via `prctl(PR_SET_NO_NEW_PRIVS)` + `PR_SET_SECCOMP`.

use crate::error::{HgbError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// ELF `e_machine` constant for Linux eBPF (`EM_BPF = 247`).
pub const ELF_EM_BPF: u16 = 247;
pub const ELF_CLASS_64: u8 = 2;
pub const DEFAULT_BPF_OBJECT_REL: &str = "deploy/ebpf/hgb_syscall_sandbox.bpf.o";
pub const DEFAULT_BPF_PIN_DIR: &str = "/sys/fs/bpf/hagibis_sandbox";

#[cfg(target_arch = "x86_64")]
pub const AUDIT_ARCH_CURRENT: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
pub const AUDIT_ARCH_CURRENT: u32 = 0xC000_00B7;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub const AUDIT_ARCH_CURRENT: u32 = 0;

/// Default dangerous x86_64 Linux syscall numbers enforced by Hagibis sandboxes.
pub const DEFAULT_PTRACE_SYSCALL_X86_64: u32 = 101;
pub const DEFAULT_KEYCTL_SYSCALL_X86_64: u32 = 250;
pub const DEFAULT_PRIV_MOUNT_SYSCALLS_X86_64: &[u32] = &[
    165, // mount
    166, // umount2
    272, // unshare
    304, // open_by_handle_at (container breakout guard)
    308, // setns
    310, // process_vm_readv
    311, // process_vm_writev
    323, // userfaultfd
];
pub const DEFAULT_KERNEL_MOD_SYSCALLS_X86_64: &[u32] = &[
    175, // init_module
    176, // delete_module
    246, // kexec_load
    298, // perf_event_open
    313, // finit_module
    320, // kexec_file_load
    425, // io_uring_setup
];
pub const DEFAULT_BPF_SYSCALL_X86_64: u32 = 321;

/// Sandbox enforcement severity matching `hgb_syscall_sandbox.bpf.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum EbpfEnforcementMode {
    Disabled = 0,
    Audit = 1,
    EnforceKill = 2,
    EnforceEperm = 3,
}

/// Unified runtime security policy shared across eBPF maps and kernel seccomp-BPF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfSyscallPolicy {
    pub enforce_mode: EbpfEnforcementMode,
    pub deny_imds_ssrf: bool,
    pub deny_ptrace: bool,
    pub deny_priv_mounts: bool,
    pub deny_kernel_mod: bool,
    pub deny_nested_bpf: bool,
    pub audit_all_exec: bool,
    #[serde(default)]
    pub dynamic_map_only: bool,
    #[serde(default)]
    pub edge_case_audit_only: bool,
    #[serde(default)]
    pub custom_allowed_syscalls: Vec<u32>,
    pub custom_denied_syscalls: Vec<u32>,
}

impl Default for EbpfSyscallPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl EbpfSyscallPolicy {
    /// Strict production policy aligned with `integrations/security_sandbox_guard.py`.
    pub fn strict() -> Self {
        Self {
            enforce_mode: EbpfEnforcementMode::EnforceEperm,
            deny_imds_ssrf: true,
            deny_ptrace: true,
            deny_priv_mounts: true,
            deny_kernel_mod: true,
            deny_nested_bpf: false,
            audit_all_exec: true,
            dynamic_map_only: false,
            edge_case_audit_only: false,
            custom_allowed_syscalls: Vec::new(),
            custom_denied_syscalls: Vec::new(),
        }
    }

    /// Audit-only telemetry policy (logs events without killing or returning -EPERM).
    pub fn audit_only() -> Self {
        Self {
            enforce_mode: EbpfEnforcementMode::Audit,
            audit_all_exec: true,
            ..Self::strict()
        }
    }

    /// Packs the policy into the exact 32-byte C ABI `struct hgb_sandbox_policy` layout (`8 x __u32`)
    /// consumed by `hgb_policy_map` in `deploy/ebpf/hgb_syscall_sandbox.bpf.c`.
    pub fn to_bpf_map_value_bytes(&self) -> [u8; 32] {
        let mode_val: u32 = match self.enforce_mode {
            EbpfEnforcementMode::Disabled => 0,
            EbpfEnforcementMode::Audit => 1,
            EbpfEnforcementMode::EnforceKill | EbpfEnforcementMode::EnforceEperm => 2,
        };
        let words = [
            mode_val,
            u32::from(self.deny_imds_ssrf),
            u32::from(self.deny_ptrace),
            u32::from(self.deny_priv_mounts),
            u32::from(self.deny_kernel_mod),
            u32::from(self.audit_all_exec),
            u32::from(self.dynamic_map_only),
            u32::from(self.edge_case_audit_only),
        ];
        let mut out = [0u8; 32];
        for (idx, word) in words.iter().enumerate() {
            out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    /// Returns the sorted deduplicated set of denied Linux syscall numbers for this policy.
    pub fn effective_denied_syscalls(&self) -> Vec<u32> {
        let mut set = BTreeSet::new();
        if self.deny_ptrace {
            set.insert(DEFAULT_PTRACE_SYSCALL_X86_64);
            set.insert(DEFAULT_KEYCTL_SYSCALL_X86_64);
        }
        if self.deny_priv_mounts {
            for &nr in DEFAULT_PRIV_MOUNT_SYSCALLS_X86_64 {
                set.insert(nr);
            }
        }
        if self.deny_kernel_mod {
            for &nr in DEFAULT_KERNEL_MOD_SYSCALLS_X86_64 {
                set.insert(nr);
            }
        }
        if self.deny_nested_bpf {
            set.insert(DEFAULT_BPF_SYSCALL_X86_64);
        }
        for &nr in &self.custom_denied_syscalls {
            set.insert(nr);
        }
        for &nr in &self.custom_allowed_syscalls {
            set.remove(&nr);
        }
        set.into_iter().collect()
    }

    /// Generates kernel-verifiable cBPF (`sock_filter`) instructions for `PR_SET_SECCOMP`.
    #[cfg(target_os = "linux")]
    pub fn to_seccomp_bpf_filter(&self) -> Vec<libc::sock_filter> {
        // cBPF constants from <linux/bpf_common.h> & <linux/seccomp.h>
        const BPF_LD: u16 = 0x00;
        const BPF_JMP: u16 = 0x05;
        const BPF_RET: u16 = 0x06;
        const BPF_W: u16 = 0x00;
        const BPF_ABS: u16 = 0x20;
        const BPF_JEQ: u16 = 0x10;
        const BPF_K: u16 = 0x00;

        const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
        const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32 & 0xFFFF);
        const SECCOMP_RET_LOG: u32 = 0x7FFC_0000;
        const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

        let deny_ret = match self.enforce_mode {
            EbpfEnforcementMode::Disabled => return vec![bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)],
            EbpfEnforcementMode::Audit => SECCOMP_RET_LOG,
            EbpfEnforcementMode::EnforceKill => SECCOMP_RET_KILL_PROCESS,
            EbpfEnforcementMode::EnforceEperm => SECCOMP_RET_ERRNO_EPERM,
        };

        let denied = self.effective_denied_syscalls();
        let mut insns = Vec::with_capacity(denied.len() + 6);

        // Validate seccomp_data.arch (offset 4) == current host architecture
        insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 4));
        insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_CURRENT, 1, 0));
        insns.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

        // Load seccomp_data.nr (offset 0)
        insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0));

        // Match each denied syscall; on hit jump cleanly to deny_ret right after ALLOW
        let count = denied.len();
        if count > u8::MAX as usize - 1 {
            return vec![
                bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 4),
                bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_CURRENT, 1, 0),
                bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
                bpf_stmt(BPF_RET | BPF_K, deny_ret),
            ];
        }
        for (idx, nr) in denied.into_iter().enumerate() {
            let remaining = (count - 1 - idx) as u8;
            // jt = remaining + 1 skips over remaining comparisons and the ALLOW return -> lands on deny_ret
            insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, remaining + 1, 0));
        }
        insns.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        insns.push(bpf_stmt(BPF_RET | BPF_K, deny_ret));
        insns
    }

    /// Exports environment variables synchronizing the kernel eBPF and `execve_shim.so` guards.
    pub fn to_env_pairs(&self, bpf_object_path: Option<&Path>) -> Vec<(String, String)> {
        let mode_str = match self.enforce_mode {
            EbpfEnforcementMode::Disabled => "disabled",
            EbpfEnforcementMode::Audit => "audit",
            EbpfEnforcementMode::EnforceKill => "enforce_kill",
            EbpfEnforcementMode::EnforceEperm => "enforce_eperm",
        };
        let denied_csv = self
            .effective_denied_syscalls()
            .into_iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let mut pairs = vec![
            ("HGB_EBPF_SANDBOX_MODE".to_string(), mode_str.to_string()),
            ("HGB_EBPF_DENIED_SYSCALLS".to_string(), denied_csv),
            (
                "HGB_EBPF_DENY_IMDS_SSRF".to_string(),
                if self.deny_imds_ssrf { "1" } else { "0" }.to_string(),
            ),
        ];
        if let Some(p) = bpf_object_path {
            pairs.push(("HGB_EBPF_SANDBOX_OBJECT".to_string(), p.display().to_string()));
        }
        pairs
    }
}

#[cfg(target_os = "linux")]
#[inline]
fn bpf_stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

#[cfg(target_os = "linux")]
#[inline]
fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// Verified ELF64 eBPF object metadata produced by `verify_bpf_elf_object`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BpfElfVerificationReport {
    pub object_path: String,
    pub size_bytes: usize,
    pub blake3_hex: String,
    pub e_machine: u16,
    pub sections: Vec<String>,
    pub has_sys_enter_tracepoint: bool,
    pub has_connect4_imds_guard: bool,
    pub has_connect6_imds_guard: bool,
    pub has_sched_exec_audit: bool,
    pub has_cgroups_map: bool,
    pub has_homeostatic_map: bool,
    pub has_pid_velocity_map: bool,
    pub has_maps_section: bool,
    pub license_valid: bool,
}

/// 32-byte C-ABI forecast entry matching `struct hgb_homeostatic_forecast` in `hgb_syscall_sandbox.bpf.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeostaticEbpfForecast {
    pub preempt_level: u32,
    pub contention_permille: u32,
    pub mem_friction_permille: u32,
    pub security_anomaly_permille: u32,
    pub forecast_timestamp_ns: u64,
    pub horizon_ns: u64,
}

impl HomeostaticEbpfForecast {
    pub const DEFAULT_HORIZON_NS: u64 = 100_000_000; // 100ms

    pub fn from_governor_forecast(
        forecast: &crate::mojo_governor_bridge::NeuralCausalHomeostaticForecast,
        timestamp_ns: u64,
    ) -> Self {
        let to_permille = |p: f64| -> u32 { (p.clamp(0.0, 1.0) * 1000.0).round() as u32 };
        Self {
            preempt_level: forecast.ebpf_preempt_level.max(0) as u32,
            contention_permille: to_permille(forecast.pred_contention_100ms),
            mem_friction_permille: to_permille(forecast.pred_mem_friction_100ms),
            security_anomaly_permille: to_permille(forecast.pred_security_anomaly_100ms),
            forecast_timestamp_ns: timestamp_ns,
            horizon_ns: Self::DEFAULT_HORIZON_NS,
        }
    }

    pub fn to_bpf_map_value_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&self.preempt_level.to_le_bytes());
        out[4..8].copy_from_slice(&self.contention_permille.to_le_bytes());
        out[8..12].copy_from_slice(&self.mem_friction_permille.to_le_bytes());
        out[12..16].copy_from_slice(&self.security_anomaly_permille.to_le_bytes());
        out[16..24].copy_from_slice(&self.forecast_timestamp_ns.to_le_bytes());
        out[24..32].copy_from_slice(&self.horizon_ns.to_le_bytes());
        out
    }
}

/// Host Linux kernel capability status for eBPF / LSM / Seccomp sandboxing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelEbpfCapabilityProbe {
    pub bpf_lsm_enabled: bool,
    pub landlock_lsm_enabled: bool,
    pub unprivileged_bpf_disabled: Option<u32>,
    pub bpf_fs_mounted: bool,
    pub seccomp_supported: bool,
    pub bpftool_available: bool,
    pub active_lsms: Vec<String>,
}

/// Mirror of `hgb_sandbox_counters[0..11]` in `deploy/ebpf/hgb_syscall_sandbox.bpf.c`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EbpfSandboxCounters {
    pub total_checks: u64,
    pub audit_hits: u64,
    pub kill_hits: u64,
    pub connect4_imds_blocks: u64,
    pub connect6_imds_blocks: u64,
    pub exec_events: u64,
    pub ringbuf_drops: u64,
    pub homeostatic_preemptions: u64,
    pub dynamic_allowlist_hits: u64,
    pub edge_case_audit_fallbacks: u64,
    pub wasm_mem_violations: u64,
}

/// Mirror of `struct hgb_sandbox_event` emitted via `hgb_sandbox_events` ringbuf.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EbpfRingEventDto {
    pub timestamp_ns: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    pub uid: u32,
    pub syscall_nr: u32,
    pub action: u32,
    pub ip4_be: u32,
    pub port_be: u16,
    pub enforce_mode: u16,
    pub comm: String,
    #[serde(default)]
    pub correlated_trace_id: Option<String>,
}

/// Verification and serialization receipt returned after updating `EbpfSyscallPolicy`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EbpfPolicyUpdateReport {
    pub applied_policy: EbpfSyscallPolicy,
    pub denied_syscalls: Vec<u32>,
    pub policy_map_hex: String,
    pub bpf_object_verified: bool,
    pub parity_ok: bool,
}

/// Inspect `/proc/<pid>/maps` for stale `(deleted)` Mojo/Hagibis shared libraries (`hgb_deleted_libs` parity).
pub fn probe_deleted_mojo_mappings(pid: Option<u32>) -> Vec<String> {
    let target = pid.map(|p| p.to_string()).unwrap_or_else(|| "self".to_string());
    let Ok(maps) = std::fs::read_to_string(format!("/proc/{}/maps", target)) else {
        return Vec::new();
    };
    maps.lines()
        .filter(|line| line.contains("libhgb_mojo") && line.contains("(deleted)"))
        .map(|line| line.trim().to_string())
        .collect()
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16> {
    let slice = bytes
        .get(off..off + 2)
        .ok_or_else(|| HgbError::Verification("Truncated ELF header (u16)".into()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64> {
    let slice = bytes
        .get(off..off + 8)
        .ok_or_else(|| HgbError::Verification("Truncated ELF header (u64)".into()))?;
    Ok(u64::from_le_bytes(slice.try_into().unwrap()))
}

/// Verifies an ELF64 little-endian eBPF object on disk without executing external tools.
pub fn verify_bpf_elf_object(path: &Path) -> Result<BpfElfVerificationReport> {
    let bytes = std::fs::read(path).map_err(|e| {
        HgbError::NotFound(format!("eBPF ELF object not readable at {}: {}", path.display(), e))
    })?;
    if bytes.len() < 64 {
        return Err(HgbError::Verification(format!(
            "eBPF ELF too small ({} bytes < 64)",
            bytes.len()
        )));
    }
    if &bytes[0..4] != b"\x7fELF" || bytes[4] != ELF_CLASS_64 || bytes[5] != 1 {
        return Err(HgbError::Verification(
            "Invalid ELF64 little-endian magic in eBPF sandbox object".into(),
        ));
    }

    let e_machine = read_u16_le(&bytes, 18)?;
    if e_machine != ELF_EM_BPF {
        return Err(HgbError::SandboxViolation(format!(
            "Unexpected ELF e_machine={} (expected EM_BPF={})",
            e_machine, ELF_EM_BPF
        )));
    }

    let e_shoff = read_u64_le(&bytes, 40)? as usize;
    let e_shentsize = read_u16_le(&bytes, 58)? as usize;
    let e_shnum = read_u16_le(&bytes, 60)? as usize;
    let e_shstrndx = read_u16_le(&bytes, 62)? as usize;

    if e_shentsize < 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return Err(HgbError::Verification(
            "Malformed ELF section header table in eBPF object".into(),
        ));
    }
    let sh_table_end = e_shoff
        .checked_add(e_shentsize.saturating_mul(e_shnum))
        .ok_or_else(|| HgbError::Verification("ELF section header offset overflow".into()))?;
    if sh_table_end > bytes.len() {
        return Err(HgbError::Verification(
            "ELF section header table exceeds file size".into(),
        ));
    }

    let shstr_hdr = e_shoff + e_shstrndx * e_shentsize;
    let shstr_off = read_u64_le(&bytes, shstr_hdr + 24)? as usize;
    let shstr_sz = read_u64_le(&bytes, shstr_hdr + 32)? as usize;
    let shstr_end = shstr_off
        .checked_add(shstr_sz)
        .ok_or_else(|| HgbError::Verification("ELF shstrtab overflow".into()))?;
    let shstr = bytes
        .get(shstr_off..shstr_end)
        .ok_or_else(|| HgbError::Verification("ELF .shstrtab out of bounds".into()))?;

    let mut sections = Vec::with_capacity(e_shnum);
    let mut license_valid = false;
    for idx in 0..e_shnum {
        let hdr = e_shoff + idx * e_shentsize;
        let name_off = u32::from_le_bytes(bytes[hdr..hdr + 4].try_into().unwrap()) as usize;
        if name_off < shstr.len() {
            let tail = &shstr[name_off..];
            let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            if let Ok(sec_name) = std::str::from_utf8(&tail[..nul]) {
                if !sec_name.is_empty() {
                    if sec_name == "license" {
                        let lic_off = read_u64_le(&bytes, hdr + 24)? as usize;
                        let lic_sz = read_u64_le(&bytes, hdr + 32)? as usize;
                        if let Some(lic_bytes) = bytes.get(lic_off..lic_off.saturating_add(lic_sz)) {
                            let lic_str = String::from_utf8_lossy(lic_bytes);
                            license_valid = lic_str.contains("GPL");
                        }
                    }
                    sections.push(sec_name.to_string());
                }
            }
        }
    }

    let has_sys_enter = sections.iter().any(|s| s == "tracepoint/raw_syscalls/sys_enter");
    let has_connect4 = sections.iter().any(|s| s == "cgroup/connect4");
    let has_connect6 = sections.iter().any(|s| s == "cgroup/connect6");
    let has_exec = sections.iter().any(|s| s == "tracepoint/sched/sched_process_exec");
    let has_maps = sections.iter().any(|s| s == ".maps");
    let has_cgroups_map = bytes.windows(b"hgb_sandboxed_cgroups".len()).any(|w| w == b"hgb_sandboxed_cgroups");
    let has_homeostatic_map = bytes.windows(b"hgb_homeostatic_map".len()).any(|w| w == b"hgb_homeostatic_map");
    let has_pid_velocity_map = bytes.windows(b"hgb_pid_velocity_map".len()).any(|w| w == b"hgb_pid_velocity_map");

    if !license_valid || !has_sys_enter || !has_maps {
        return Err(HgbError::SandboxViolation(format!(
            "eBPF object {} missing required sections/license (sections={:?}, license_valid={})",
            path.display(),
            sections,
            license_valid
        )));
    }

    let blake3_hex = blake3::hash(&bytes).to_hex().to_string();
    Ok(BpfElfVerificationReport {
        object_path: path.display().to_string(),
        size_bytes: bytes.len(),
        blake3_hex,
        e_machine,
        sections,
        has_sys_enter_tracepoint: has_sys_enter,
        has_connect4_imds_guard: has_connect4,
        has_connect6_imds_guard: has_connect6,
        has_sched_exec_audit: has_exec,
        has_cgroups_map,
        has_homeostatic_map,
        has_pid_velocity_map,
        has_maps_section: has_maps,
        license_valid,
    })
}

/// Probes current Linux kernel eBPF, LSM, and Seccomp enforcement readiness.
pub fn probe_kernel_ebpf_capabilities() -> KernelEbpfCapabilityProbe {
    let active_lsms: Vec<String> = std::fs::read_to_string("/sys/kernel/security/lsm")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let bpf_lsm_enabled = active_lsms.iter().any(|s| s == "bpf");
    let landlock_lsm_enabled = active_lsms.iter().any(|s| s == "landlock");

    let unprivileged_bpf_disabled = std::fs::read_to_string("/proc/sys/kernel/unprivileged_bpf_disabled")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());

    let bpf_fs_mounted = std::fs::read_to_string("/proc/mounts")
        .unwrap_or_default()
        .lines()
        .any(|line| line.contains(" /sys/fs/bpf bpf "));

    let seccomp_supported = std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .any(|line| line.starts_with("Seccomp:"));

    let bpftool_available = Path::new("/usr/sbin/bpftool").exists()
        || Path::new("/usr/bin/bpftool").exists();

    KernelEbpfCapabilityProbe {
        bpf_lsm_enabled,
        landlock_lsm_enabled,
        unprivileged_bpf_disabled,
        bpf_fs_mounted,
        seccomp_supported,
        bpftool_available,
        active_lsms,
    }
}

/// Installs the compiled cBPF seccomp syscall filter directly into the Linux kernel
/// for the calling thread (irreversible until exec/exit).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn install_process_seccomp_bpf(policy: &EbpfSyscallPolicy) -> Result<usize> {
    let mut filter = policy.to_seccomp_bpf_filter();
    let len_u16 = u16::try_from(filter.len())
        .map_err(|_| HgbError::InvalidInput("Seccomp BPF program exceeds u16 length".into()))?;
    let prog = libc::sock_fprog {
        len: len_u16,
        filter: filter.as_mut_ptr(),
    };

    // SAFETY: Setting PR_SET_NO_NEW_PRIVS does not dereference pointers and is
    // required by Linux seccomp before unprivileged PR_SET_SECCOMP.
    let nnp_rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if nnp_rc != 0 {
        return Err(HgbError::SandboxViolation(format!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    // SAFETY: `prog` points to live `filter` slice with valid `len_u16` for the
    // synchronous duration of `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)`.
    let sec_rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &prog as *const libc::sock_fprog,
        )
    };
    if sec_rc != 0 {
        return Err(HgbError::SandboxViolation(format!(
            "prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    Ok(filter.len())
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub fn install_process_seccomp_bpf(_policy: &EbpfSyscallPolicy) -> Result<usize> {
    Err(HgbError::System(
        "Kernel seccomp-BPF syscall filter is only supported on Linux x86_64".into(),
    ))
}

/// High-level kernel eBPF + Seccomp sandbox orchestrator for Hagibis runtimes.
#[derive(Debug, Clone)]
pub struct EbpfSyscallSandbox {
    pub policy: EbpfSyscallPolicy,
    pub bpf_object_path: Option<PathBuf>,
    pub pin_dir: PathBuf,
}

impl EbpfSyscallSandbox {
    pub fn new(policy: EbpfSyscallPolicy) -> Self {
        let bpf_object_path = Self::discover_default_bpf_object();
        Self {
            policy,
            bpf_object_path,
            pin_dir: PathBuf::from(DEFAULT_BPF_PIN_DIR),
        }
    }

    pub fn discover_default_bpf_object() -> Option<PathBuf> {
        let mut candidates = Vec::new();
        if let Ok(env_p) = std::env::var("HGB_EBPF_SANDBOX_OBJECT") {
            if !env_p.trim().is_empty() {
                candidates.push(PathBuf::from(env_p));
            }
        }
        candidates.push(PathBuf::from(DEFAULT_BPF_OBJECT_REL));
        candidates.push(PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/ebpf/hgb_syscall_sandbox.bpf.o"
        )));
        candidates.push(PathBuf::from("/media/toshiba/Lexar/hagibis/deploy/ebpf/hgb_syscall_sandbox.bpf.o"));
        candidates.into_iter().find(|p| p.is_file())
    }

    pub fn verify_object(&self) -> Result<BpfElfVerificationReport> {
        let p = self.bpf_object_path.as_ref().ok_or_else(|| {
            HgbError::NotFound("hgb_syscall_sandbox.bpf.o not found in workspace".into())
        })?;
        verify_bpf_elf_object(p)
    }

    /// Returns deterministic `bpftool` load command arguments for privileged systemd hosts.
    pub fn bpftool_load_args(&self) -> Result<Vec<String>> {
        let p = self.bpf_object_path.as_ref().ok_or_else(|| {
            HgbError::NotFound("hgb_syscall_sandbox.bpf.o missing".into())
        })?;
        Ok(vec![
            "prog".to_string(),
            "loadall".to_string(),
            p.display().to_string(),
            self.pin_dir.display().to_string(),
        ])
    }

    pub fn apply_kernel_seccomp(&self) -> Result<usize> {
        install_process_seccomp_bpf(&self.policy)
    }

    pub fn status_json(&self) -> serde_json::Value {
        let caps = probe_kernel_ebpf_capabilities();
        let elf = self.verify_object().ok();
        serde_json::json!({
            "policy": self.policy,
            "denied_syscalls": self.policy.effective_denied_syscalls(),
            "bpf_policy_map_hex": self
                .policy
                .to_bpf_map_value_bytes()
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<String>(),
            "kernel_capabilities": caps,
            "verified_elf": elf,
            "pin_dir": self.pin_dir,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_compiled_bpf_elf_object() {
        let sandbox = EbpfSyscallSandbox::new(EbpfSyscallPolicy::strict());
        let report = sandbox
            .verify_object()
            .expect("deploy/ebpf/hgb_syscall_sandbox.bpf.o must exist and verify as EM_BPF");

        assert_eq!(report.e_machine, ELF_EM_BPF);
        assert!(report.size_bytes > 1024);
        assert!(report.has_sys_enter_tracepoint);
        assert!(report.has_connect4_imds_guard);
        assert!(report.has_connect6_imds_guard);
        assert!(report.has_sched_exec_audit);
        assert!(report.has_cgroups_map);
        assert!(report.has_homeostatic_map);
        assert!(report.has_pid_velocity_map);
        assert!(report.has_maps_section);
        assert!(report.license_valid);
        assert_eq!(report.blake3_hex.len(), 64);

        let policy_bytes = sandbox.policy.to_bpf_map_value_bytes();
        assert_eq!(u32::from_le_bytes(policy_bytes[0..4].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(policy_bytes[4..8].try_into().unwrap()), 1);
    }

    #[test]
    fn test_rejects_non_bpf_or_truncated_elf() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), b"\x7fELFnot-a-valid-bpf-header").unwrap();
        let err = verify_bpf_elf_object(tmp.path()).unwrap_err();
        assert!(err.to_string().contains("too small"));

        // Valid 64-byte header with x86_64 e_machine=62 instead of EM_BPF=247
        let mut fake = [0u8; 128];
        fake[0..4].copy_from_slice(b"\x7fELF");
        fake[4] = ELF_CLASS_64;
        fake[5] = 1;
        fake[18..20].copy_from_slice(&62u16.to_le_bytes());
        std::fs::write(tmp.path(), fake).unwrap();
        let err2 = verify_bpf_elf_object(tmp.path()).unwrap_err();
        assert!(err2.to_string().contains("EM_BPF=247"));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn test_seccomp_bpf_bytecode_enforces_eperm_in_kernel() {
        let policy = EbpfSyscallPolicy::strict();
        let filter = policy.to_seccomp_bpf_filter();
        assert!(filter.len() >= 10);

        // SAFETY: Standard POSIX fork in single-test child to isolate irreversible PR_SET_SECCOMP.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");

        if pid == 0 {
            if install_process_seccomp_bpf(&policy).is_err() {
                unsafe { libc::_exit(10) };
            }
            // Normal allowed syscall must succeed
            let p = unsafe { libc::getpid() };
            if p <= 0 {
                unsafe { libc::_exit(11) };
            }
            // Denied syscall (`unshare` = 272) must fail in kernel with EPERM
            let rc = unsafe { libc::syscall(libc::SYS_unshare, libc::CLONE_NEWUSER) };
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if rc == -1 && err == libc::EPERM {
                unsafe { libc::_exit(0) };
            }
            unsafe { libc::_exit(12) };
        }

        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(waited, pid);
        assert!(libc::WIFEXITED(status), "child died abnormally: {status}");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "seccomp child failed to block unshare with EPERM"
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn test_seccomp_bpf_syscall_overhead_microseconds() {
        let policy = EbpfSyscallPolicy::strict();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");

        if pid == 0 {
            if install_process_seccomp_bpf(&policy).is_err() {
                unsafe { libc::_exit(10) };
            }
            let t0 = std::time::Instant::now();
            for _ in 0..5_000 {
                let p = unsafe { libc::getpid() };
                if p <= 0 {
                    unsafe { libc::_exit(11) };
                }
            }
            let ns_per_syscall = t0.elapsed().as_nanos() / 5_000;
            // Enforces sub-microsecond or low-microsecond per-syscall seccomp filter evaluation (< 10us)
            if ns_per_syscall < 10_000 {
                unsafe { libc::_exit(0) };
            }
            unsafe { libc::_exit(12) };
        }

        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(waited, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "seccomp filtered syscall latency exceeded 10us/call"
        );
    }
}
