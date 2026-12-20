#!/usr/bin/env python3
"""Automated Lab Checker & Self-Grader for the Hagibis v2.0.0 Training Suite.

Verifies live installation health, systemd units, ports, cross-runtime sandbox
policy parity, hardened C-FFI ABI contracts, outbox lease safety, zero-trust
MCP signing/replay blocking, and optionally runs the 20-test Python suite.

Usage:
    python3 scripts/workshop_check.py
    python3 scripts/workshop_check.py --run-tests
    python3 scripts/workshop_check.py --json
"""

from __future__ import annotations

import argparse
import ctypes
import json
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _check_binaries() -> Tuple[bool, str]:
    missing = []
    for b in ("hgb", "hgbd", "hgb-otel", "hgb-wasm-kernel"):
        p = Path.home() / ".cargo" / "bin" / b
        if not p.is_file():
            missing.append(b)
    if missing:
        return False, f"Missing binaries in ~/.cargo/bin: {', '.join(missing)}"
    out = subprocess.check_output([str(Path.home() / ".cargo" / "bin" / "hgb"), "--version"], text=True).strip()
    return out.startswith("hgb 2.0"), f"Installed ({out})"


def _check_wasm_runner() -> Tuple[bool, str]:
    bin_p = Path.home() / ".cargo" / "bin" / "hgb-wasm-kernel"
    if not bin_p.is_file():
        return False, "hgb-wasm-kernel missing"
    res = subprocess.run([str(bin_p), "--status"], capture_output=True, text=True, timeout=5, check=False)
    ok = res.returncode == 0 and "SIMD" in res.stdout
    return ok, "Wasm runner healthy (SIMD available)" if ok else f"Unexpected status rc={res.returncode}"


def _check_systemd_units() -> Tuple[bool, str]:
    if not shutil.which("systemctl"):
        return False, "systemctl unavailable"
    units = (
        "hgbd.service",
        "hgb-otel-sink.service",
        "hagibis.service",
        "hgb-build-hygiene.timer",
        "hgb-governor-loop.timer",
    )
    inactive = []
    for u in units:
        res = subprocess.run(["systemctl", "--user", "is-active", u], capture_output=True, text=True, check=False)
        if res.stdout.strip() != "active":
            inactive.append(f"{u}={res.stdout.strip() or 'unknown'}")
    if inactive:
        return False, f"Inactive units: {', '.join(inactive)}"
    return True, "All 5 user units/timers active"


def _check_ports() -> Tuple[bool, str]:
    expected = [("127.0.0.1", 8084), ("127.0.0.1", 8085), ("127.0.0.1", 8970), ("127.0.0.1", 8998)]
    closed = []
    for host, port in expected:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            if s.connect_ex((host, port)) != 0:
                closed.append(f"{host}:{port}")
    if closed:
        return False, f"Unreachable listeners: {', '.join(closed)}"
    return True, "Ports 8084, 8085, 8970, 8998 listening"


def _check_policy_parity() -> Tuple[bool, str]:
    from integrations.unified_sandbox_policy import verify_cross_runtime_parity

    rep = verify_cross_runtime_parity(REPO_ROOT)
    return rep.ok, f"profile={rep.profile}, plugins={rep.plugins_checked}, violations={len(rep.violations)}"


def _check_ebpf_object() -> Tuple[bool, str]:
    obj = REPO_ROOT / "deploy" / "ebpf" / "hgb_syscall_sandbox.bpf.o"
    if not obj.is_file():
        return False, f"Missing {obj}"
    sz = obj.stat().st_size
    return sz > 4096, f"{obj.name} ({sz:,} bytes)"


def _check_ffi_contracts() -> Tuple[bool, str]:
    from integrations.ffi_contracts import HgbFfiError

    so = Path.home() / ".local" / "lib" / "libhgb_mojo_governor.so"
    if not so.is_file():
        return False, f"Missing {so}"
    if ctypes.sizeof(HgbFfiError) != 136:
        return False, f"HgbFfiError size {ctypes.sizeof(HgbFfiError)} != 136"
    lib = ctypes.CDLL(str(so))
    lib.hgb_mojo_status_name.argtypes = [ctypes.c_int32]
    lib.hgb_mojo_status_name.restype = ctypes.c_char_p
    ok = lib.hgb_mojo_status_name(-40) == b"FFI_PANIC_CAUGHT"
    return ok, "FORTIFY C-FFI ABI (136B HgbFfiError) verified" if ok else "Unexpected status name"


def _check_outbox_lease_drill() -> Tuple[bool, str]:
    from integrations.resilient_outbox import PersistentTransactionalOutbox

    with tempfile.TemporaryDirectory(prefix="hgb_chk_") as tmp:
        ob = PersistentTransactionalOutbox(Path(tmp) / "chk.db", strict_acid=True)
        try:
            rec = ob.enqueue("chk-1", "sap", "verify", "E1", {"ok": True})
            b1 = ob.claim_due_batch(max_batch=2, channel="sap", lease_owner="w1")
            b2 = ob.claim_due_batch(max_batch=2, channel="sap", lease_owner="w2")
            lease = ob.get_active_lease(rec.op_id)
            ok = len(b1) == 1 and len(b2) == 0 and lease is not None and not ob.release_lease(rec.op_id, "bad")
            return ok, "SQLite WAL atomic leasing & token check verified"
        finally:
            ob.close()


def _check_zero_trust_mcp() -> Tuple[bool, str]:
    from integrations.zero_trust_mcp import (
        NonceReplayGuard,
        ZeroTrustMcpError,
        compute_policy_sha256,
        issue_mcp_capability_token,
        sign_mcp_payload,
        sign_policy_manifest,
        verify_mcp_invocation_zero_trust,
    )

    secret = b"hagibis-self-check-ephemeral-key"
    policy = REPO_ROOT / "deploy" / "policy" / "unified_sandbox_policy.toml"
    guard = NonceReplayGuard()
    env = sign_mcp_payload(secret, "hagibis_mojo_npu_route", {"k": 1})
    args = {
        "_signed_policy": sign_policy_manifest(policy, secret),
        "_signed_envelope": env,
        "_capability_token": issue_mcp_capability_token(
            secret, "checker", ["hagibis_mojo_npu_route"], compute_policy_sha256(policy)
        ).to_dict(),
    }
    verify_mcp_invocation_zero_trust(
        tool_name="hagibis_mojo_npu_route",
        arguments=args,
        policy_path=policy,
        secret=secret,
        strict=True,
        replay_guard=guard,
    )
    replay_blocked = False
    try:
        verify_mcp_invocation_zero_trust(
            tool_name="hagibis_mojo_npu_route",
            arguments=args,
            policy_path=policy,
            secret=secret,
            strict=True,
            replay_guard=guard,
        )
    except ZeroTrustMcpError:
        replay_blocked = True
    return replay_blocked, "HMAC signing, policy digest, cap token & replay block verified"


def _check_python_test_suite() -> Tuple[bool, str]:
    res = subprocess.run(
        [
            sys.executable,
            "-m",
            "unittest",
            "tests.test_zero_trust_and_realtime_hardening",
            "tests.test_five_pillar_remediation",
            "tests.test_remediation_hardening_v3",
            "tests.test_platform_hardening_suite",
        ],
        cwd=str(REPO_ROOT),
        env={**dict(__import__("os").environ), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO_ROOT)},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    summary = (res.stderr.strip().splitlines() or ["no output"])[-1]
    return res.returncode == 0, summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Hagibis v2.0.0 Automated Training Lab Checker")
    parser.add_argument("--run-tests", action="store_true", help="Also run all 20 Python hardening tests")
    parser.add_argument("--json", action="store_true", help="Emit JSON scorecard")
    args = parser.parse_args()

    checks: List[Tuple[str, Callable[[], Tuple[bool, str]]]] = [
        ("M1: Installed Binaries (hgb/hgbd/hgb-otel/hgb-wasm-kernel)", _check_binaries),
        ("M1: Wasm Kernel Runner Status", _check_wasm_runner),
        ("M4: User Systemd Units & Timers", _check_systemd_units),
        ("M4: Live TCP Listeners (8084/8085/8970/8998)", _check_ports),
        ("M7: Resilient Outbox Lease Locks", _check_outbox_lease_drill),
        ("M9: Hardened C-FFI ABI Contract", _check_ffi_contracts),
        ("M10: Unified Cross-Runtime Policy Parity", _check_policy_parity),
        ("M11: Fail-Closed eBPF Object", _check_ebpf_object),
        ("M12: Zero-Trust MCP & Replay Guard", _check_zero_trust_mcp),
    ]
    if args.run_tests:
        checks.append(("CAP: 20-Test Python Hardening Suite", _check_python_test_suite))

    results: List[Dict[str, Any]] = []
    passed = 0
    for label, fn in checks:
        try:
            ok, detail = fn()
        except Exception as exc:  # noqa: BLE001
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        if ok:
            passed += 1
        results.append({"check": label, "passed": bool(ok), "detail": detail})

    if args.json:
        print(json.dumps({"passed": passed, "total": len(results), "results": results}, indent=2))
    else:
        print("=== HAGIBIS v2.0.0 WORKSHOP SELF-CHECK SCORECARD ===")
        for r in results:
            badge = "PASS" if r["passed"] else "FAIL"
            print(f"[{badge}] {r['check']} -> {r['detail']}")
        print(f"Score: {passed}/{len(results)}")

    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
