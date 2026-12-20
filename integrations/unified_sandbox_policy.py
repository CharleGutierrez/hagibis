#!/usr/bin/env python3
"""Loader and cross-runtime parity validator for Hagibis unified sandbox policy.

Verifies that native eBPF (`deploy/ebpf/hgb_syscall_sandbox.bpf.c`),
Firecracker (`crates/hgb-core/firecracker.toml`), and WebAssembly
(`crates/hgb-wasm-kernel/src/`) enforce identical fail-closed syscall and
memory restrictions declared in `deploy/policy/unified_sandbox_policy.toml`.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List


_SYSCALL_MACRO_MAP: Dict[str, str] = {
    "ptrace": "HGB_NR_PTRACE",
    "mount": "HGB_NR_MOUNT",
    "umount2": "HGB_NR_UMOUNT2",
    "unshare": "HGB_NR_UNSHARE",
    "setns": "HGB_NR_SETNS",
    "pivot_root": "HGB_NR_PIVOT_ROOT",
    "chroot": "HGB_NR_CHROOT",
    "init_module": "HGB_NR_INIT_MODULE",
    "finit_module": "HGB_NR_FINIT_MODULE",
    "delete_module": "HGB_NR_DELETE_MODULE",
    "kexec_load": "HGB_NR_KEXEC_LOAD",
    "kexec_file_load": "HGB_NR_KEXEC_FILE_LOAD",
    "process_vm_readv": "HGB_NR_PROCESS_VM_READV",
    "process_vm_writev": "HGB_NR_PROCESS_VM_WRITEV",
    "bpf": "HGB_NR_BPF",
    "userfaultfd": "HGB_NR_USERFAULTFD",
    "perf_event_open": "HGB_NR_PERF_EVENT_OPEN",
    "io_uring_setup": "HGB_NR_IO_URING_SETUP",
    "pidfd_getfd": "HGB_NR_PIDFD_GETFD",
}


@dataclass(frozen=True)
class PolicyParityReport:
    ok: bool
    profile: str
    ebpf_ok: bool
    firecracker_ok: bool
    wasm_ok: bool
    plugins_ok: bool
    plugins_checked: int
    violations: List[str]


def load_unified_policy(policy_path: Path | None = None) -> Dict[str, Any]:
    """Loads `deploy/policy/unified_sandbox_policy.toml` (honoring `HGB_SANDBOX_POLICY`)."""
    if policy_path is None:
        env_p = os.environ.get("HGB_SANDBOX_POLICY", "").strip()
        if env_p:
            policy_path = Path(env_p).expanduser()
        else:
            policy_path = Path(__file__).resolve().parents[1] / "deploy" / "policy" / "unified_sandbox_policy.toml"
    with open(policy_path, "rb") as fh:
        return tomllib.load(fh)


def verify_cross_runtime_parity(repo_root: Path | None = None) -> PolicyParityReport:
    """Checks that eBPF, Firecracker, and Wasm agree with the unified declarative policy."""
    root = Path(repo_root) if repo_root else Path(__file__).resolve().parents[1]
    policy = load_unified_policy(root / "deploy" / "policy" / "unified_sandbox_policy.toml")
    violations: List[str] = []

    meta = policy.get("meta", {})
    mem = policy.get("memory", {})
    syscalls = policy.get("syscalls", {})
    fc_pol = policy.get("firecracker", {})
    wasm_pol = policy.get("wasm", {})

    if not meta.get("fail_closed", False):
        violations.append("policy meta.fail_closed must be true")
    if mem.get("allow_wx_pages", True):
        violations.append("policy memory.allow_wx_pages must be false")

    # 1. eBPF parity
    ebpf_violations: List[str] = []
    bpf_path = root / "deploy" / "ebpf" / "hgb_syscall_sandbox.bpf.c"
    if not bpf_path.is_file():
        ebpf_violations.append("missing deploy/ebpf/hgb_syscall_sandbox.bpf.c")
    else:
        bpf_src = bpf_path.read_text(encoding="utf-8")
        if "FAIL-CLOSED" not in bpf_src:
            ebpf_violations.append("eBPF source missing FAIL-CLOSED default guard")
        if syscalls.get("ebpf_enforce_mode") == "ENFORCE_KILL" and "HGB_POLICY_ENFORCE_KILL" not in bpf_src:
            ebpf_violations.append("eBPF source missing HGB_POLICY_ENFORCE_KILL")
        for sc in syscalls.get("denied_syscalls", []):
            macro = _SYSCALL_MACRO_MAP.get(sc)
            if macro and macro not in bpf_src:
                ebpf_violations.append(f"eBPF missing denied syscall macro {macro} ({sc})")
    violations.extend(ebpf_violations)

    # 2. Firecracker parity
    fc_violations: List[str] = []
    fc_path = root / fc_pol.get("config_path", "crates/hgb-core/firecracker.toml")
    if not fc_path.is_file():
        fc_violations.append(f"missing firecracker config: {fc_path}")
    else:
        with open(fc_path, "rb") as fh:
            fc_cfg = tomllib.load(fh)
        machine = fc_cfg.get("machine", {})
        ll = fc_cfg.get("landlock_fallback", {})
        if machine.get("mem_size_mib") != mem.get("firecracker_mem_size_mib"):
            fc_violations.append(
                f"firecracker mem_size_mib mismatch: {machine.get('mem_size_mib')} != {mem.get('firecracker_mem_size_mib')}"
            )
        if machine.get("vcpu_count") != fc_pol.get("vcpu_count"):
            fc_violations.append("firecracker vcpu_count mismatch")
        if machine.get("smt") != fc_pol.get("smt"):
            fc_violations.append("firecracker smt mismatch")
        if fc_pol.get("landlock_strict") and ll.get("isolation_level") != "strict":
            fc_violations.append("firecracker landlock_fallback.isolation_level must be strict")
        if fc_pol.get("ebpf_cgroup_enforced") and not ll.get("ebpf_cgroup_enforced", False):
            fc_violations.append("firecracker landlock_fallback.ebpf_cgroup_enforced must be true")
    violations.extend(fc_violations)

    # 3. Wasm microkernel parity
    wasm_violations: List[str] = []
    guarded_path = root / "crates" / "hgb-wasm-kernel" / "src" / "guarded_vector_dot.rs"
    if not guarded_path.is_file():
        wasm_violations.append("missing crates/hgb-wasm-kernel/src/guarded_vector_dot.rs")
    else:
        g_src = guarded_path.read_text(encoding="utf-8")
        if wasm_pol.get("capability_token_required") and "Capability" not in g_src:
            wasm_violations.append("Wasm guarded_vector_dot.rs missing capability token check")
        if wasm_pol.get("enforce_linear_memory_bounds") and "bounds" not in g_src.lower():
            wasm_violations.append("Wasm guarded_vector_dot.rs missing linear memory bounds check")
    violations.extend(wasm_violations)

    # 4. Wasm plugin capability manifest parity (`plugins/wasm/*.capabilities.json`)
    import json as _json

    plugin_violations: List[str] = []
    plugin_dir = root / "plugins" / "wasm"
    plugins_checked = 0
    max_mem = int(mem.get("wasm_max_linear_memory_bytes", 0))
    max_fuel = int(wasm_pol.get("max_fuel_per_invocation", 0))
    if plugin_dir.is_dir():
        for cap_file in sorted(plugin_dir.glob("*.capabilities.json")):
            plugins_checked += 1
            try:
                manifest = _json.loads(cap_file.read_text(encoding="utf-8"))
            except Exception as exc:
                plugin_violations.append(f"{cap_file.name}: invalid JSON ({exc})")
                continue
            p_mem = int(manifest.get("max_memory_bytes", 0))
            p_fuel = int(manifest.get("fuel_limit", 0))
            if max_mem > 0 and p_mem > max_mem:
                plugin_violations.append(f"{cap_file.name}: max_memory_bytes {p_mem} > policy {max_mem}")
            if max_fuel > 0 and p_fuel > max_fuel:
                plugin_violations.append(f"{cap_file.name}: fuel_limit {p_fuel} > policy {max_fuel}")
            if syscalls.get("deny_imds_ssrf"):
                for host in manifest.get("allowed_network_hosts", []):
                    if "169.254." in str(host):
                        plugin_violations.append(f"{cap_file.name}: forbidden IMDS host {host}")
    violations.extend(plugin_violations)

    return PolicyParityReport(
        ok=len(violations) == 0,
        profile=str(meta.get("profile", "")),
        ebpf_ok=len(ebpf_violations) == 0,
        firecracker_ok=len(fc_violations) == 0,
        wasm_ok=len(wasm_violations) == 0,
        plugins_ok=len(plugin_violations) == 0,
        plugins_checked=plugins_checked,
        violations=violations,
    )
