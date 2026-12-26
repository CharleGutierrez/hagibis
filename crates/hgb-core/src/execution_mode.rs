//! Honest host capability telemetry distinguishing REAL kernel/hardware enforcement
//! from local software fallbacks and simulated modes.

use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::path::Path;

/// Truthful execution mode reported per subsystem across CLI, daemon, and Web IDE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecutionMode {
    RealKernel,
    RealLocal,
    RemoteMesh,
    SimulatedFallback,
}

impl ExecutionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExecutionMode::RealKernel => "REAL_KERNEL",
            ExecutionMode::RealLocal => "REAL_LOCAL",
            ExecutionMode::RemoteMesh => "REMOTE_MESH",
            ExecutionMode::SimulatedFallback => "SIMULATED_FALLBACK",
        }
    }
}

/// Structured capability probe result for a single Hagibis subsystem.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubsystemCapabilityStatus {
    pub subsystem: String,
    pub mode: ExecutionMode,
    pub available: bool,
    pub evidence: String,
}

/// Raw host probe facts (pure data struct so classification logic is deterministically testable).
#[derive(Debug, Clone, Default)]
pub struct HostCapabilityProbes {
    pub bpf_fs_writable: bool,
    pub euid_is_root: bool,
    pub has_cap_bpf: bool,
    pub dev_kvm_rw: bool,
    pub firecracker_in_path: bool,
    pub landlock_supported: bool,
    pub mojo_neural_accelerated: bool,
    pub perf_event_paranoid: Option<i32>,
    pub npu_or_gpu_device: Option<String>,
}

/// Pure classifier mapping raw host probe facts into truthful `ExecutionMode` badges.
/// Invariant: never reports `RealKernel` when required privileges or kernel devices are missing.
pub fn classify_capabilities(probes: &HostCapabilityProbes) -> Vec<SubsystemCapabilityStatus> {
    let ebpf = if probes.bpf_fs_writable && (probes.euid_is_root || probes.has_cap_bpf) {
        SubsystemCapabilityStatus {
            subsystem: "ebpf_syscall_sandbox".into(),
            mode: ExecutionMode::RealKernel,
            available: true,
            evidence: if probes.euid_is_root {
                "/sys/fs/bpf writable with euid=0".into()
            } else {
                "/sys/fs/bpf writable with CAP_BPF".into()
            },
        }
    } else {
        let reason = if !probes.bpf_fs_writable {
            "/sys/fs/bpf missing or unwritable"
        } else {
            "unprivileged process (requires euid=0 or CAP_BPF)"
        };
        SubsystemCapabilityStatus {
            subsystem: "ebpf_syscall_sandbox".into(),
            mode: ExecutionMode::SimulatedFallback,
            available: false,
            evidence: format!("userspace policy fallback: {reason}"),
        }
    };

    let kvm_fc = if probes.dev_kvm_rw && probes.firecracker_in_path {
        SubsystemCapabilityStatus {
            subsystem: "kvm_firecracker".into(),
            mode: ExecutionMode::RealKernel,
            available: true,
            evidence: "/dev/kvm R/W and firecracker binary found in PATH".into(),
        }
    } else if probes.landlock_supported {
        let missing = match (probes.dev_kvm_rw, probes.firecracker_in_path) {
            (false, false) => "/dev/kvm unavailable and firecracker not in PATH",
            (false, true) => "/dev/kvm unavailable",
            (true, false) => "firecracker binary not in PATH",
            (true, true) => "",
        };
        SubsystemCapabilityStatus {
            subsystem: "kvm_firecracker".into(),
            mode: ExecutionMode::RealLocal,
            available: true,
            evidence: format!("Landlock/path-jail fallback active ({missing})"),
        }
    } else {
        SubsystemCapabilityStatus {
            subsystem: "kvm_firecracker".into(),
            mode: ExecutionMode::SimulatedFallback,
            available: false,
            evidence: "neither /dev/kvm+firecracker nor Landlock ABI available".into(),
        }
    };

    let mojo = if probes.mojo_neural_accelerated {
        SubsystemCapabilityStatus {
            subsystem: "mojo_governor_ffi".into(),
            mode: ExecutionMode::RealLocal,
            available: true,
            evidence: "libhgb_mojo_governor.so loaded with neural GRU/transformer exports".into(),
        }
    } else {
        SubsystemCapabilityStatus {
            subsystem: "mojo_governor_ffi".into(),
            mode: ExecutionMode::SimulatedFallback,
            available: false,
            evidence: "libhgb_mojo_governor.so neural exports unavailable; using Rust heuristic".into(),
        }
    };

    let pmu = match probes.perf_event_paranoid {
        Some(val) if val <= 1 => SubsystemCapabilityStatus {
            subsystem: "hardware_pmu".into(),
            mode: ExecutionMode::RealKernel,
            available: true,
            evidence: format!("perf_event_paranoid={val} (hardware counters readable)"),
        },
        Some(val) => SubsystemCapabilityStatus {
            subsystem: "hardware_pmu".into(),
            mode: ExecutionMode::SimulatedFallback,
            available: false,
            evidence: format!("perf_event_paranoid={val} restricts unprivileged PMU counters"),
        },
        None => SubsystemCapabilityStatus {
            subsystem: "hardware_pmu".into(),
            mode: ExecutionMode::SimulatedFallback,
            available: false,
            evidence: "/proc/sys/kernel/perf_event_paranoid unreadable".into(),
        },
    };

    let npu_gpu = if let Some(ref dev) = probes.npu_or_gpu_device {
        SubsystemCapabilityStatus {
            subsystem: "npu_gpu_accelerator".into(),
            mode: ExecutionMode::RealLocal,
            available: true,
            evidence: format!("device {dev} openable R/W"),
        }
    } else {
        SubsystemCapabilityStatus {
            subsystem: "npu_gpu_accelerator".into(),
            mode: ExecutionMode::SimulatedFallback,
            available: false,
            evidence: "no R/W /dev/accel0, /dev/nvidia0, or /dev/dri/renderD128 device".into(),
        }
    };

    let wasm = SubsystemCapabilityStatus {
        subsystem: "wasm_microkernel".into(),
        mode: ExecutionMode::RealLocal,
        available: true,
        evidence: "in-process Wasmtime sandbox engine linked".into(),
    };

    vec![ebpf, kvm_fc, mojo, pmu, npu_gpu, wasm]
}

fn is_rw_device(path: &str) -> bool {
    let p = Path::new(path);
    if !p.exists() {
        return false;
    }
    OpenOptions::new().read(true).write(true).open(p).is_ok()
}

fn is_dir_writable(path: &str) -> bool {
    let p = Path::new(path);
    if !p.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        if let Ok(c) = CString::new(path) {
            return unsafe { libc::access(c.as_ptr(), libc::W_OK | libc::X_OK) } == 0;
        }
    }
    false
}

fn has_cap_bpf_effective() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(hex_str) = line.strip_prefix("CapEff:") {
            if let Ok(mask) = u64::from_str_radix(hex_str.trim(), 16) {
                // CAP_BPF is capability bit 39 on Linux
                return (mask & (1u64 << 39)) != 0;
            }
        }
    }
    false
}

fn binary_in_path(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        let candidate = dir.join(name);
        candidate.is_file()
    })
}

fn detect_landlock_abi() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SYS_landlock_create_ruleset = 444; flag LANDLOCK_CREATE_RULESET_VERSION = 1
        let ver = unsafe { libc::syscall(444, std::ptr::null::<u8>(), 0usize, 1u32) };
        ver >= 1
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn read_perf_event_paranoid() -> Option<i32> {
    std::fs::read_to_string("/proc/sys/kernel/perf_event_paranoid")
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
}

/// Probes the live host and returns honest per-subsystem capability telemetry.
pub fn probe_host_capabilities() -> Vec<SubsystemCapabilityStatus> {
    #[cfg(unix)]
    let euid_is_root = unsafe { libc::geteuid() } == 0;
    #[cfg(not(unix))]
    let euid_is_root = false;

    let npu_or_gpu_device = ["/dev/accel0", "/dev/nvidia0", "/dev/dri/renderD128"]
        .into_iter()
        .find(|d| is_rw_device(d))
        .map(str::to_string);

    let mojo_neural_accelerated =
        crate::mojo_governor_bridge::MojoGovernorBridge::discover().is_neural_accelerated();

    let probes = HostCapabilityProbes {
        bpf_fs_writable: is_dir_writable("/sys/fs/bpf"),
        euid_is_root,
        has_cap_bpf: has_cap_bpf_effective(),
        dev_kvm_rw: is_rw_device("/dev/kvm"),
        firecracker_in_path: binary_in_path("firecracker"),
        landlock_supported: detect_landlock_abi(),
        mojo_neural_accelerated,
        perf_event_paranoid: read_perf_event_paranoid(),
        npu_or_gpu_device,
    };

    classify_capabilities(&probes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_execution_mode_serde_screaming_snake_case() {
        assert_eq!(serde_json::to_string(&ExecutionMode::RealKernel).unwrap(), "\"REAL_KERNEL\"");
        assert_eq!(serde_json::to_string(&ExecutionMode::RealLocal).unwrap(), "\"REAL_LOCAL\"");
        assert_eq!(serde_json::to_string(&ExecutionMode::RemoteMesh).unwrap(), "\"REMOTE_MESH\"");
        assert_eq!(serde_json::to_string(&ExecutionMode::SimulatedFallback).unwrap(), "\"SIMULATED_FALLBACK\"");
    }

    #[test]
    fn test_unprivileged_without_kvm_never_claims_real_kernel() {
        let probes = HostCapabilityProbes {
            bpf_fs_writable: true,
            euid_is_root: false,
            has_cap_bpf: false,
            dev_kvm_rw: false,
            firecracker_in_path: true,
            landlock_supported: true,
            mojo_neural_accelerated: false,
            perf_event_paranoid: Some(2),
            npu_or_gpu_device: None,
        };
        let caps = classify_capabilities(&probes);
        assert_eq!(caps.len(), 6);
        let find = |name: &str| caps.iter().find(|c| c.subsystem == name).unwrap();
        assert_eq!(find("ebpf_syscall_sandbox").mode, ExecutionMode::SimulatedFallback);
        assert_eq!(find("kvm_firecracker").mode, ExecutionMode::RealLocal);
        assert_eq!(find("mojo_governor_ffi").mode, ExecutionMode::SimulatedFallback);
        assert_eq!(find("hardware_pmu").mode, ExecutionMode::SimulatedFallback);
        assert_eq!(find("npu_gpu_accelerator").mode, ExecutionMode::SimulatedFallback);
        assert_eq!(find("wasm_microkernel").mode, ExecutionMode::RealLocal);
        assert!(!caps.iter().any(|c| c.mode == ExecutionMode::RealKernel));
    }

    #[test]
    fn test_full_privileged_host_reports_real_kernel_and_local() {
        let probes = HostCapabilityProbes {
            bpf_fs_writable: true,
            euid_is_root: false,
            has_cap_bpf: true,
            dev_kvm_rw: true,
            firecracker_in_path: true,
            landlock_supported: true,
            mojo_neural_accelerated: true,
            perf_event_paranoid: Some(1),
            npu_or_gpu_device: Some("/dev/dri/renderD128".into()),
        };
        let caps = classify_capabilities(&probes);
        let find = |name: &str| caps.iter().find(|c| c.subsystem == name).unwrap();
        assert_eq!(find("ebpf_syscall_sandbox").mode, ExecutionMode::RealKernel);
        assert_eq!(find("kvm_firecracker").mode, ExecutionMode::RealKernel);
        assert_eq!(find("mojo_governor_ffi").mode, ExecutionMode::RealLocal);
        assert_eq!(find("hardware_pmu").mode, ExecutionMode::RealKernel);
        assert_eq!(find("npu_gpu_accelerator").mode, ExecutionMode::RealLocal);
        assert_eq!(find("wasm_microkernel").mode, ExecutionMode::RealLocal);
    }
}
