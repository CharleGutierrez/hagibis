#!/usr/bin/env python3
"""Read-only Hagibis v2.0.0 Diagnostic & Incident Forensics Bundle Collector.

Captures a clean, shareable snapshot of:
  - Installed binary versions & SHA-256 digests (`~/.cargo/bin/hgb*`)
  - Resident user systemd unit & timer states
  - Live TCP listeners (`8084`, `8085`, `8970`, `8998`)
  - `/proc/<pid>/maps` check for stale `(deleted)` `libhgb_mojo*.so` mappings
  - Unified sandbox policy parity (`verify_cross_runtime_parity()`)
  - Optional recent journal tail (`--journal-lines`) and JSON output (`--out`)

Never modifies services, configs, or repository files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _collect_binaries() -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for name in ("hgb", "hgbd", "hgb-otel", "hgb-wasm-kernel"):
        p = Path.home() / ".cargo" / "bin" / name
        if p.is_file():
            out[name] = {
                "path": str(p),
                "size_bytes": p.stat().st_size,
                "sha256": _sha256_file(p),
            }
        else:
            out[name] = {"present": False}
    return out


def _collect_systemd() -> Dict[str, str]:
    units = (
        "hgbd.service",
        "hgb-otel-sink.service",
        "hagibis.service",
        "hgb-build-hygiene.timer",
        "hgb-governor-loop.timer",
    )
    if not shutil.which("systemctl"):
        return {u: "systemctl_unavailable" for u in units}
    states: Dict[str, str] = {}
    for u in units:
        res = subprocess.run(["systemctl", "--user", "is-active", u], capture_output=True, text=True, check=False)
        states[u] = res.stdout.strip() or "unknown"
    return states


def _collect_ports() -> Dict[str, bool]:
    out: Dict[str, bool] = {}
    for host, port in (("127.0.0.1", 8084), ("127.0.0.1", 8085), ("127.0.0.1", 8970), ("127.0.0.1", 8998)):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.4)
            out[f"{host}:{port}"] = s.connect_ex((host, port)) == 0
    return out


def _collect_hgbd_maps() -> Dict[str, Any]:
    res = subprocess.run(["pgrep", "-x", "hgbd"], capture_output=True, text=True, check=False)
    pids = [ln.strip() for ln in res.stdout.splitlines() if ln.strip().isdigit()]
    if not pids:
        return {"running": False, "deleted_mojo_libs": []}
    pid = pids[0]
    maps_path = Path(f"/proc/{pid}/maps")
    deleted: List[str] = []
    mapped: List[str] = []
    try:
        for ln in maps_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "libhgb_mojo" in ln:
                entry = ln.split(None, 5)[-1] if len(ln.split(None, 5)) >= 6 else ln
                if entry not in mapped:
                    mapped.append(entry)
                if "(deleted)" in entry and entry not in deleted:
                    deleted.append(entry)
    except OSError as exc:
        return {"running": True, "pid": int(pid), "error": str(exc)}
    return {"running": True, "pid": int(pid), "mojo_libs_mapped": mapped, "deleted_mojo_libs": deleted}


def _collect_policy_parity() -> Dict[str, Any]:
    from integrations.unified_sandbox_policy import verify_cross_runtime_parity

    rep = verify_cross_runtime_parity(REPO_ROOT)
    return {
        "ok": rep.ok,
        "profile": rep.profile,
        "ebpf_ok": rep.ebpf_ok,
        "firecracker_ok": rep.firecracker_ok,
        "wasm_ok": rep.wasm_ok,
        "plugins_ok": rep.plugins_ok,
        "plugins_checked": rep.plugins_checked,
        "violations": rep.violations,
    }


def _collect_journal(lines: int) -> List[str]:
    if lines <= 0 or not shutil.which("journalctl"):
        return []
    res = subprocess.run(
        ["journalctl", "--user", "-u", "hgbd.service", "-n", str(lines), "--no-pager"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout.splitlines()


def _collect_git_head() -> str:
    res = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout.strip() or "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only Hagibis v2.0.0 forensics bundle collector")
    parser.add_argument("--out", type=Path, default=None, help="Write JSON bundle to this path")
    parser.add_argument("--journal-lines", type=int, default=20, help="Lines of hgbd.service journal to include")
    parser.add_argument("--markdown", action="store_true", help="Print compact Markdown summary")
    args = parser.parse_args()

    bundle: Dict[str, Any] = {
        "captured_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": platform.node(),
        "kernel": platform.release(),
        "git_head": _collect_git_head(),
        "binaries": _collect_binaries(),
        "systemd": _collect_systemd(),
        "listeners": _collect_ports(),
        "hgbd_maps": _collect_hgbd_maps(),
        "policy_parity": _collect_policy_parity(),
        "journal_tail": _collect_journal(args.journal_lines),
    }

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(bundle, indent=2), encoding="utf-8")

    if args.markdown:
        print(f"# Hagibis Forensics Snapshot ({bundle['captured_at_utc']})")
        print(f"- **Host / Kernel:** `{bundle['host']}` / `{bundle['kernel']}` · **HEAD:** `{bundle['git_head']}`")
        print(f"- **Policy Parity:** `ok={bundle['policy_parity']['ok']}` (`plugins={bundle['policy_parity']['plugins_checked']}`)")
        print(f"- **Deleted Mojo Maps:** `{len(bundle['hgbd_maps'].get('deleted_mojo_libs', []))}`")
        print(f"- **Systemd:** `{bundle['systemd']}`")
        print(f"- **Listeners:** `{bundle['listeners']}`")
    else:
        print(json.dumps(bundle, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
