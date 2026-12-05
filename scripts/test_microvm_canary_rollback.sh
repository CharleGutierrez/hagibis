#!/usr/bin/env bash
# ==============================================================================
# End-to-End Integration Test: MicroVM Immutable Snapshot & 3s Canary Rollback
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ORCHESTRATOR="${SCRIPT_DIR}/microvm-orchestrator.sh"

TEST_TMP="$(mktemp -d /tmp/hgb_canary_e2e_XXXXXX)"
cleanup() {
    rm -rf "$TEST_TMP"
}
trap cleanup EXIT

export RAM_JAIL_BASE="${TEST_TMP}/fc_jails"
export CANARY_STORE_DIR="${TEST_TMP}/canary_snapshots"

echo "================================================================"
echo "  MicroVM Canary Rollback Integration Test Suite"
echo "================================================================"

# ------------------------------------------------------------------------------
# Helper: Build real wasm32-freestanding kernel via Zig (or canonical WASM bytes)
# ------------------------------------------------------------------------------
build_wasm_kernel() {
    local out_wasm="$1"
    local mode="$2" # "healthy" | "panic_zig" | "corrupt"
    local zig_bin=""
    if command -v zig >/dev/null 2>&1; then
        zig_bin="$(command -v zig)"
    elif [ -x "${HOME}/.cargo/bin/zig" ]; then
        zig_bin="${HOME}/.cargo/bin/zig"
    fi

    if [ "$mode" = "corrupt" ]; then
        # Invalid/truncated WebAssembly binary
        printf '\x00asm\x01\x00\x00\x00\x0a\x10\xff\xff' > "$out_wasm"
        return 0
    fi

    if [ -n "$zig_bin" ]; then
        local zdir="${TEST_TMP}/zig_${mode}_$$"
        mkdir -p "$zdir/local" "$zdir/global"
        if [ "$mode" = "healthy" ]; then
            cat > "$zdir/kernel.zig" <<'ZIG'
export fn hgb_health_check() i32 {
    return 0;
}
export fn canary_step(x: i32) i32 {
    return x +% 1;
}
ZIG
        else
            cat > "$zdir/kernel.zig" <<'ZIG'
export fn hgb_health_check() i32 {
    @trap();
}
ZIG
        fi
        if ZIG_LOCAL_CACHE_DIR="$zdir/local" ZIG_GLOBAL_CACHE_DIR="$zdir/global" \
            "$zig_bin" build-exe -target wasm32-freestanding -O ReleaseSmall -fno-entry -rdynamic \
            -femit-bin="$out_wasm" "$zdir/kernel.zig" >/dev/null 2>&1; then
            rm -rf "$zdir"
            return 0
        fi
        rm -rf "$zdir"
    fi

    # Minimal valid WASM module fallback (export "hgb_health_check" -> i32.const 0)
    printf '\x00asm\x01\x00\x00\x00\x01\x05\x01\x60\x00\x01\x7f\x03\x02\x01\x00\x07\x14\x01\x10hgb_health_check\x00\x00\x0a\x06\x01\x04\x00\x41\x00\x0b' > "$out_wasm"
}

# 1. Initialize Canary Snapshot Store
echo "1. Testing canary-init..."
INIT_JSON="$(bash "$ORCHESTRATOR" canary-init --json)"
python3 - "$INIT_JSON" "$CANARY_STORE_DIR" <<'PY'
import json, os, sys
d = json.loads(sys.argv[1])
store = sys.argv[2]
assert d["status"] == "INITIALIZED", d
assert d["store_dir"] == store
assert os.path.isdir(os.path.join(store, "objects"))
assert os.path.isdir(os.path.join(store, "active"))
assert os.path.isfile(os.path.join(store, "canary_audit.jsonl"))
PY
echo "✔ canary-init verified."

# 2. (a) Healthy canary deploy promotes SHA-256 snapshot
echo "2. Testing healthy canary-deploy promotion..."
KERNEL_V1="${TEST_TMP}/kernel_v1.wasm"
ROOTFS_V1="${TEST_TMP}/rootfs_v1.img"
build_wasm_kernel "$KERNEL_V1" "healthy"
printf 'HAGIBIS_ROOTFS_V1_HEALTHY\n' > "$ROOTFS_V1"

HEALTHY_BOOT_CMD='grep -q "HAGIBIS_ROOTFS_V1_HEALTHY" "$HGB_CANARY_ROOTFS" && python3 -c "import sys; b=open(sys.argv[1],\"rb\").read(4); assert b==b\"\\x00asm\"" "$HGB_CANARY_KERNEL"'

DEPLOY_V1_JSON="$(bash "$ORCHESTRATOR" canary-deploy \
    --kernel "$KERNEL_V1" \
    --rootfs "$ROOTFS_V1" \
    --boot-cmd "$HEALTHY_BOOT_CMD" \
    --window-secs 3 \
    --json)"

SHA_V1="$(python3 - "$DEPLOY_V1_JSON" "$CANARY_STORE_DIR" <<'PY'
import json, os, sys
d = json.loads(sys.argv[1])
store = sys.argv[2]
assert d["status"] == "HEALTHY", d
assert d["promoted"] is True, d
assert d["rolled_back"] is False, d
assert d["symlinks_intact"] is True, d
sha = d["active_sha256"]
assert sha and len(sha) == 64, sha
assert d["last_healthy_sha256"] == sha, d
assert os.path.realpath(os.path.join(store, "active", "kernel")) == os.path.realpath(os.path.join(store, "objects", sha, "kernel.img"))
assert os.path.realpath(os.path.join(store, "active", "rootfs")) == os.path.realpath(os.path.join(store, "objects", sha, "rootfs.img"))
# Verify immutable file mode (read-only)
r_mode = os.stat(os.path.join(store, "objects", sha, "rootfs.img")).st_mode & 0o777
assert (r_mode & 0o222) == 0, f"rootfs object should be read-only, mode={oct(r_mode)}"
print(sha)
PY
)"
echo "✔ Healthy v1 promoted: SHA-256=$SHA_V1"

# Verify standalone canary-verify passes
VERIFY_V1_JSON="$(bash "$ORCHESTRATOR" canary-verify --boot-cmd "$HEALTHY_BOOT_CMD" --window-secs 1 --json)"
python3 - "$VERIFY_V1_JSON" "$SHA_V1" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["status"] == "HEALTHY"
assert d["active_sha256"] == sys.argv[2]
assert d["promoted"] is True
PY
echo "✔ canary-verify on healthy deployment passed."

# 3. (b1) Corrupted WASM kernel triggers instant rollback without --boot-cmd
echo "3. Testing corrupted WASM kernel instant rollback..."
KERNEL_V2_BAD="${TEST_TMP}/kernel_v2_corrupt.wasm"
ROOTFS_V2_BAD="${TEST_TMP}/rootfs_v2_corrupt.img"
build_wasm_kernel "$KERNEL_V2_BAD" "corrupt"
printf 'HAGIBIS_ROOTFS_V2_CORRUPT\n' > "$ROOTFS_V2_BAD"

rc_b1=0
DEPLOY_V2_JSON="$(bash "$ORCHESTRATOR" canary-deploy \
    --kernel "$KERNEL_V2_BAD" \
    --rootfs "$ROOTFS_V2_BAD" \
    --window-secs 3 \
    --json)" || rc_b1=$?

if [ "$rc_b1" -eq 0 ]; then
    echo "ERROR: Corrupted WASM canary deploy unexpectedly succeeded!"
    exit 1
fi

python3 - "$DEPLOY_V2_JSON" "$SHA_V1" "$CANARY_STORE_DIR" <<'PY'
import json, os, sys
d = json.loads(sys.argv[1])
sha_v1 = sys.argv[2]
store = sys.argv[3]
assert d["status"] == "ROLLED_BACK", d
assert d["promoted"] is False, d
assert d["rolled_back"] is True, d
assert d["active_sha256"] == sha_v1, d
assert d["last_healthy_sha256"] == sha_v1, d
assert d["failed_sha256"] and d["failed_sha256"] != sha_v1, d
assert d["symlinks_intact"] is True, d
assert os.path.realpath(os.path.join(store, "active", "rootfs")) == os.path.realpath(os.path.join(store, "objects", sha_v1, "rootfs.img"))
assert "HAGIBIS_ROOTFS_V1_HEALTHY" in open(os.path.join(store, "active", "rootfs")).read()
PY
echo "✔ Corrupted WASM kernel rolled back immediately to $SHA_V1."

# 4. (b2) Panicking WASM kernel boot within 3-second boot window triggers instant rollback
echo "4. Testing panicking WASM kernel inside <= 3s boot window..."
KERNEL_V3_PANIC="${TEST_TMP}/kernel_v3_panic.wasm"
ROOTFS_V3_PANIC="${TEST_TMP}/rootfs_v3_panic.img"
build_wasm_kernel "$KERNEL_V3_PANIC" "panic_zig"
printf 'HAGIBIS_ROOTFS_V3_BROKEN_PANIC\n' > "$ROOTFS_V3_PANIC"

# Simulate boot runtime catching WASM trap/panic at ~0.2s inside 3s window
PANIC_BOOT_CMD='sleep 0.2; echo "WASM kernel trap: unreachable executed" >&2; exit 134'

T0_NS=$(date +%s%N)
rc_b2=0
DEPLOY_V3_JSON="$(bash "$ORCHESTRATOR" canary-deploy \
    --kernel "$KERNEL_V3_PANIC" \
    --rootfs "$ROOTFS_V3_PANIC" \
    --boot-cmd "$PANIC_BOOT_CMD" \
    --window-secs 3 \
    --json)" || rc_b2=$?
T1_NS=$(date +%s%N)
ELAPSED_MS=$(( (T1_NS - T0_NS) / 1000000 ))

if [ "$rc_b2" -eq 0 ]; then
    echo "ERROR: Panicking WASM kernel deploy unexpectedly succeeded!"
    exit 1
fi
if [ "$ELAPSED_MS" -gt 3000 ]; then
    echo "ERROR: Canary panic rollback took ${ELAPSED_MS}ms (> 3000ms window!)"
    exit 1
fi

SHA_V3_FAILED="$(python3 - "$DEPLOY_V3_JSON" "$SHA_V1" "$CANARY_STORE_DIR" "$ELAPSED_MS" <<'PY'
import json, os, sys
d = json.loads(sys.argv[1])
sha_v1 = sys.argv[2]
store = sys.argv[3]
elapsed_ms = int(sys.argv[4])
assert d["status"] == "ROLLED_BACK", d
assert d["promoted"] is False, d
assert d["rolled_back"] is True, d
assert d["active_sha256"] == sha_v1, d
assert d["last_healthy_sha256"] == sha_v1, d
assert d["rollback_count"] == 2, d
assert d["boot_exit_code"] == 134, d
assert d["last_boot_duration_ms"] < 3000, d
assert d["symlinks_intact"] is True, d
active_rootfs_content = open(os.path.join(store, "active", "rootfs")).read()
assert "HAGIBIS_ROOTFS_V1_HEALTHY" in active_rootfs_content, active_rootfs_content
assert "V3_BROKEN" not in active_rootfs_content
print(d["failed_sha256"])
PY
)"
echo "✔ Panicking v3 WASM kernel rolled back in ${ELAPSED_MS} ms (<= 3000 ms) to $SHA_V1."

# 5. (c) Verify canary-status --json and audit log match exactly
echo "5. Testing canary-status --json consistency..."
STATUS_JSON="$(bash "$ORCHESTRATOR" canary-status --json)"
python3 - "$STATUS_JSON" "$SHA_V1" "$SHA_V3_FAILED" "$CANARY_STORE_DIR" <<'PY'
import json, os, sys
s = json.loads(sys.argv[1])
sha_v1 = sys.argv[2]
sha_v3 = sys.argv[3]
store = sys.argv[4]
assert s["status"] == "ROLLED_BACK", s
assert s["active_sha256"] == sha_v1, s
assert s["last_healthy_sha256"] == sha_v1, s
assert s["failed_sha256"] == sha_v3, s
assert s["rollback_count"] == 2, s
assert s["symlinks_intact"] is True, s
assert os.path.realpath(s["active_kernel_target"]) == os.path.realpath(os.path.join(store, "objects", sha_v1, "kernel.img"))
assert os.path.realpath(s["active_rootfs_target"]) == os.path.realpath(os.path.join(store, "objects", sha_v1, "rootfs.img"))

audit_lines = [json.loads(line) for line in open(os.path.join(store, "canary_audit.jsonl")) if line.strip()]
events = [e["event"] for e in audit_lines]
assert "CANARY_INIT" in events
assert "SNAPSHOT_SEALED" in events
assert "CANARY_PROMOTED" in events
assert events.count("CANARY_ROLLBACK") == 2, events
PY
echo "✔ canary-status --json and canary_audit.jsonl verified."

# 6. Test promoting v4 then manual canary-rollback back to v1
echo "6. Testing v4 promotion & manual canary-rollback..."
KERNEL_V4="${TEST_TMP}/kernel_v4.wasm"
ROOTFS_V4="${TEST_TMP}/rootfs_v4.img"
build_wasm_kernel "$KERNEL_V4" "healthy"
printf 'HAGIBIS_ROOTFS_V4_HEALTHY\n' > "$ROOTFS_V4"

DEPLOY_V4_JSON="$(bash "$ORCHESTRATOR" canary-deploy \
    --kernel "$KERNEL_V4" \
    --rootfs "$ROOTFS_V4" \
    --boot-cmd 'grep -q "HAGIBIS_ROOTFS_V4_HEALTHY" "$HGB_CANARY_ROOTFS"' \
    --window-secs 2 \
    --json)"
SHA_V4="$(python3 - "$DEPLOY_V4_JSON" "$SHA_V1" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["status"] == "HEALTHY" and d["promoted"] is True
assert d["previous_healthy_sha256"] == sys.argv[2]
print(d["active_sha256"])
PY
)"

MANUAL_RB_JSON="$(bash "$ORCHESTRATOR" canary-rollback --reason "operator_canary_abort" --json)"
python3 - "$MANUAL_RB_JSON" "$SHA_V1" "$SHA_V4" "$CANARY_STORE_DIR" <<'PY'
import json, os, sys
d = json.loads(sys.argv[1])
sha_v1, sha_v4, store = sys.argv[2], sys.argv[3], sys.argv[4]
assert d["status"] == "ROLLED_BACK", d
assert d["rolled_back"] is True, d
assert d["active_sha256"] == sha_v1, d
assert d["failed_sha256"] == sha_v4, d
assert d["last_rollback_reason"] == "operator_canary_abort", d
assert "HAGIBIS_ROOTFS_V1_HEALTHY" in open(os.path.join(store, "active", "rootfs")).read()
PY
echo "✔ Manual canary-rollback from v4 ($SHA_V4) -> v1 ($SHA_V1) verified."

echo "================================================================"
echo "✔ ALL MicroVM Canary Rollback Tests Passed!"
echo "================================================================"
