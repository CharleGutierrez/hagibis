#!/usr/bin/env bash
# ==============================================================================
# Hagibis Syscall Interception, Seccomp-BPF & LSM Integrity Self-Check
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SHIM_SRC="${SCRIPT_DIR}/execve_shim.c"
SHIM_SO="${SCRIPT_DIR}/execve_shim.so"
MANIFEST_PATH="${WORKSPACE_ROOT}/.hgb/security_integrity_manifest.json"

UPDATE_BASELINE=false
EMIT_OTEL=false
JSON_OUTPUT=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --update-baseline) UPDATE_BASELINE=true; shift ;;
    --emit-otel) EMIT_OTEL=true; shift ;;
    --json) JSON_OUTPUT=true; shift ;;
    --help|-h)
      echo "Usage: $0 [--update-baseline] [--emit-otel] [--json]"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

compile_shim_if_needed() {
  if [ ! -f "$SHIM_SO" ] || [ "$SHIM_SRC" -nt "$SHIM_SO" ]; then
    if command -v zig >/dev/null 2>&1; then
      zig cc -target x86_64-linux-gnu -shared -fPIC -O2 -Wall -Wextra -Werror \
        "$SHIM_SRC" -o "$SHIM_SO" -ldl -lpthread
    elif command -v gcc >/dev/null 2>&1; then
      gcc -shared -fPIC -O2 -Wall -Wextra -Werror "$SHIM_SRC" -o "$SHIM_SO" -ldl -lpthread
    else
      echo "No C compiler (zig or gcc) found to compile execve_shim.c" >&2
      return 1
    fi
    chmod 755 "$SHIM_SO"
  fi
}

compile_shim_if_needed

python3 - "$WORKSPACE_ROOT" "$SHIM_SO" "$MANIFEST_PATH" "$UPDATE_BASELINE" "$EMIT_OTEL" "$JSON_OUTPUT" <<'PY'
import ctypes
import errno
import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

workspace = Path(sys.argv[1])
shim_so = Path(sys.argv[2])
manifest_path = Path(sys.argv[3])
update_baseline = sys.argv[4] == "true"
emit_otel = sys.argv[5] == "true"
json_out = sys.argv[6] == "true"

def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

lsm_raw = ""
if Path("/sys/kernel/security/lsm").is_file():
    lsm_raw = Path("/sys/kernel/security/lsm").read_text(encoding="utf-8").strip()
lsm_list = [x.strip() for x in lsm_raw.split(",") if x.strip()]
landlock_active = "landlock" in lsm_list
cgroup_v2 = Path("/sys/fs/cgroup/cgroup.controllers").is_file()

shim_sha = sha256_file(shim_so)
seccomp_json_path = workspace / "firecracker_seccomp_profile.json"
seccomp_json_sha = sha256_file(seccomp_json_path) if seccomp_json_path.is_file() else None

manifest_status = "baseline_not_set"
if update_baseline:
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "execve_shim_so_sha256": shim_sha,
        "firecracker_seccomp_profile_sha256": seccomp_json_sha,
    }
    manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    manifest_status = "updated"
elif manifest_path.is_file():
    saved = json.loads(manifest_path.read_text(encoding="utf-8"))
    if saved.get("execve_shim_so_sha256") == shim_sha:
        manifest_status = "verified"
    else:
        manifest_status = "mismatch"

probe_env = dict(os.environ)
probe_env["LD_PRELOAD"] = str(shim_so)
probe_env["HGB_SHIM_MODE"] = "enforce"
probe_env["HGB_SECCOMP_ENFORCE"] = "1"
probe_env["HGB_SHIM_BLOCK_INLINE_SHELL"] = "1"

probe_code = """
import ctypes, errno, json, subprocess
status = open("/proc/self/status", encoding="utf-8").read()
kv = dict(l.split(":", 1) for l in status.splitlines() if ":" in l)
nnp = kv.get("NoNewPrivs", "").strip() == "1"
seccomp_mode = kv.get("Seccomp", "").strip() == "2"

libc = ctypes.CDLL(None, use_errno=True)
rc = libc.ptrace(0, 0, 0, 0)
ptrace_err = ctypes.get_errno()
ptrace_blocked = (rc == -1 and ptrace_err == errno.EPERM)

nc_blocked = False
try:
    p = subprocess.run(["/bin/nc", "-h"], capture_output=True)
    nc_blocked = p.returncode != 0
except PermissionError:
    nc_blocked = True

ok_proc = subprocess.run(["/bin/true"], capture_output=True)
allow_ok = ok_proc.returncode == 0

shell_escape_blocked = False
try:
    shell_escape_blocked = subprocess.run(
        ["/bin/bash", "-c", "echo x | sh"],
        capture_output=True,
    ).returncode != 0
except PermissionError:
    shell_escape_blocked = True

print(json.dumps({
    "no_new_privs": nnp,
    "seccomp_mode_filter": seccomp_mode,
    "ptrace_blocked_eperm": ptrace_blocked,
    "denylist_exec_blocked": nc_blocked,
    "allowlist_true_ok": allow_ok,
    "inline_shell_escape_blocked": shell_escape_blocked,
}))
"""

proc = subprocess.run(
    ["python3", "-c", probe_code],
    env=probe_env,
    capture_output=True,
    text=True,
    timeout=10,
)
if proc.returncode != 0:
    raise SystemExit(f"Security probe crashed ({proc.returncode}): {proc.stderr}")

probe_res = json.loads(proc.stdout.strip())
all_ok = (
    all(probe_res.values())
    and manifest_status != "mismatch"
)

report = {
    "ok": all_ok,
    "kernel_lsm": lsm_list,
    "landlock_active": landlock_active,
    "cgroup_v2": cgroup_v2,
    "execve_shim_so": str(shim_so),
    "execve_shim_sha256": shim_sha,
    "manifest_status": manifest_status,
    "seccomp_exec_probe": probe_res,
}

if emit_otel or os.environ.get("HGB_OTEL_SINK"):
    sink_path = Path(os.environ.get("HGB_OTEL_SINK", "/tmp/hgb_otel_events.jsonl"))
    now_ms = int(time.time() * 1000)
    ev = {
        "event_id": f"secint-{now_ms}",
        "event_type": "security_incident_event",
        "tenant_id": os.environ.get("HGB_TENANT_ID", "default"),
        "node_id": os.environ.get("HGB_NODE_ID", os.uname().nodename),
        "severity": "INFO" if all_ok else "CRITICAL",
        "timestamp_unix_ms": now_ms,
        "timestamp_iso": datetime.now(timezone.utc).isoformat(),
        "summary": f"Hagibis security integrity check {'PASSED' if all_ok else 'FAILED'}",
        "attributes": report,
    }
    try:
        sink_path.parent.mkdir(parents=True, exist_ok=True)
        with sink_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")
    except OSError:
        pass

if json_out:
    print(json.dumps(report, indent=2))
else:
    print(f"Kernel LSMs: {', '.join(lsm_list)} (landlock={landlock_active}, cgroup_v2={cgroup_v2})")
    print(f"execve_shim.so sha256={shim_sha[:16]}... manifest={manifest_status}")
    for k, v in probe_res.items():
        mark = "PASS" if v else "FAIL"
        print(f"  [{mark}] {k}: {v}")
if not all_ok:
    sys.exit(1)
PY
