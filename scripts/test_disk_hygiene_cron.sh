#!/usr/bin/env bash
# ==============================================================================
# scripts/test_disk_hygiene_cron.sh
# End-to-End Integration Test Suite for Autonomous Disk Hygiene & Offload Cron
#
# Tests:
#   1. Live '/' check + build-hygiene.sh --auto-prune --dry-run --json
#      verifying threshold trigger behavior, offload-non-transient-artifacts.sh
#      --dry-run integration, valid JSON output, and non-mutation of live state.
#   2. Below-threshold tests (HGB_ROOT_USAGE_OVERRIDE=72 and 82) verifying
#      auto_prune_85_triggered == false, offload_script_invoked == false, and
#      0 files deleted or offloaded.
#   3. Hermetic isolated temp workspace + temp target dir + temp aux mount
#      (HGB_ROOT_USAGE_OVERRIDE=91) running build-hygiene.sh --auto-prune --apply
#      across release/build/*/out, old .o/.profraw, old .fingerprint/incremental,
#      retired LanceDB fragments, and failing_ast_snapshots; verifying SHA256
#      archive + --verify + lossless --restore + idempotent --print-cron /
#      --setup-cron --cron-file / XDG_CONFIG_HOME=... --setup-systemd.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_HYGIENE="${SCRIPT_DIR}/build-hygiene.sh"
OFFLOAD_SCRIPT="${SCRIPT_DIR}/offload-non-transient-artifacts.sh"

BOLD="\033[1m"
GREEN="\033[0;32m"
RED="\033[0;31m"
YELLOW="\033[0;33m"
CYAN="\033[0;36m"
RESET="\033[0m"

PASS_COUNT=0
FAIL_COUNT=0

SANDBOX_ROOT="$(mktemp -d /tmp/hagibis_disk_hygiene_test.XXXXXX)"
cleanup() {
    rm -rf "$SANDBOX_ROOT"
}
trap cleanup EXIT

pass() {
    local msg="$1"
    echo -e "  [${GREEN}${BOLD}PASS${RESET}] $msg"
    PASS_COUNT=$((PASS_COUNT + 1))
}

fail() {
    local msg="$1"
    echo -e "  [${RED}${BOLD}FAIL${RESET}] $msg" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
    exit 1
}

assert_file_sha256() {
    local expected_sha="$1"
    local path="$2"
    local label="$3"
    if [ ! -f "$path" ]; then
        fail "${label}: missing file '$path'"
    fi
    local actual_sha
    actual_sha="$(sha256sum "$path" | awk '{print $1}')"
    if [ "$actual_sha" != "$expected_sha" ]; then
        fail "${label}: SHA256 mismatch at '$path' (expected $expected_sha, got $actual_sha)"
    fi
}

echo -e "${CYAN}${BOLD}==============================================================================${RESET}"
echo -e "${CYAN}${BOLD} Hagibis Autonomous Disk Hygiene & Cron Integration Test Suite (0 Mocks)      ${RESET}"
echo -e "${CYAN}${BOLD}==============================================================================${RESET}"
echo "  Sandbox: $SANDBOX_ROOT"

SCRIPT_FS_TYPE="$(stat -f -c %T "$SCRIPT_DIR" 2>/dev/null || echo unknown)"
check_script_runnable() {
    local p="$1"
    local label="$2"
    if [ ! -f "$p" ] || [ ! -r "$p" ]; then
        fail "$label is missing or unreadable: $p"
    fi
    case "$SCRIPT_FS_TYPE" in
        msdos|vfat|exfat|fuse*) ;; # External FAT/exFAT volumes mount without per-file +x bits
        *)
            if [ ! -x "$p" ]; then
                fail "$label is not executable (0755) on $SCRIPT_FS_TYPE: $p"
            fi
            ;;
    esac
}
check_script_runnable "$BUILD_HYGIENE" "build-hygiene.sh"
check_script_runnable "$OFFLOAD_SCRIPT" "offload-non-transient-artifacts.sh"
pass "Scripts present and runnable on ${SCRIPT_FS_TYPE} ($BUILD_HYGIENE, $OFFLOAD_SCRIPT)"

# ==============================================================================
# TEST 1: Live '/' check + build-hygiene.sh --auto-prune --dry-run --json
# ==============================================================================
echo ""
echo -e "${BOLD}[Test 1] Live '/' Check + --auto-prune --dry-run --json${RESET}"

LIVE_ROOT_PCT="$(df -P / | awk 'NR==2 {gsub("%","",$5); print $5}')"
if ! [[ "$LIVE_ROOT_PCT" =~ ^[0-9]+$ ]]; then
    fail "Failed to read live '/' percentage from df -P /"
fi
echo "  Live '/' utilization (df -P /): ${LIVE_ROOT_PCT}%"

LIVE_AUX_LEDGER="/media/toshiba/Lexar/hagibis/target/aux_offload_ledger.jsonl"
PRE_LEDGER_LINES=0
if [ -f "$LIVE_AUX_LEDGER" ]; then
    PRE_LEDGER_LINES="$(wc -l < "$LIVE_AUX_LEDGER")"
fi
PRE_WS_GIT_STATUS="$(git -C /home/toshiba/hagibis status --porcelain -- scripts/ 2>/dev/null || true)"

T1_LIVE_JSON="$(env -u HGB_ROOT_USAGE_OVERRIDE -u ROOT_USAGE_OVERRIDE bash "$BUILD_HYGIENE" --auto-prune --dry-run --json)"
python3 - "$T1_LIVE_JSON" "$LIVE_ROOT_PCT" <<'PYEOF'
import json, sys

data = json.loads(sys.argv[1])
live_pct = int(sys.argv[2])
expected_trig = live_pct >= 85

required_keys = [
    "status", "root_percent", "alarm_triggered", "alarm_threshold",
    "auto_prune_threshold", "auto_prune_85_triggered",
    "offload_script_invoked", "offload_candidates", "offload_reclaimed_bytes",
    "offload_dry_run", "mode",
]
for k in required_keys:
    assert k in data, f"Missing JSON key: {k}"

assert data["status"] == "success", f"Unexpected status: {data['status']}"
assert int(data["root_percent"]) == live_pct, f"root_percent {data['root_percent']} != live {live_pct}"
assert int(data["auto_prune_threshold"]) == 85
assert data["offload_dry_run"] is True
assert data["auto_prune_85_triggered"] is expected_trig, f"triggered={data['auto_prune_85_triggered']} != {expected_trig}"
assert data["offload_script_invoked"] is expected_trig, f"invoked={data['offload_script_invoked']} != {expected_trig}"
if expected_trig:
    assert data["offload_report"]["triggered"] is True
    assert data["offload_report"]["dry_run"] is True
PYEOF
pass "Live '/' telemetry JSON valid (root=${LIVE_ROOT_PCT}%, auto_prune_85_triggered=$([ "$LIVE_ROOT_PCT" -ge 85 ] && echo true || echo false))"

# Verify offload_script_invoked == true in dry-run on live workspace & target without mutating disk:
# If live '/' >= 85%, Test 1 above already invoked it; if live '/' < 85%, test both dynamic
# threshold crossing on live '/' and simulated 93% dry-run trigger on live workspace/target.
if [ "$LIVE_ROOT_PCT" -ge 85 ]; then
    T1_TRIG_JSON="$T1_LIVE_JSON"
else
    echo "  Live '/' (${LIVE_ROOT_PCT}%) < 85%; verifying live dry-run offload invocation at simulated 93% and real sub-threshold crossing..."
    LOW_THRESH=$(( LIVE_ROOT_PCT > 10 ? LIVE_ROOT_PCT - 5 : 1 ))
    T1_REAL_TRIG_JSON="$(env -u HGB_ROOT_USAGE_OVERRIDE -u ROOT_USAGE_OVERRIDE bash "$BUILD_HYGIENE" --auto-prune --auto-prune-threshold "$LOW_THRESH" --dry-run --json)"
    python3 - "$T1_REAL_TRIG_JSON" "$LOW_THRESH" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
thresh = int(sys.argv[2])
assert d["auto_prune_threshold"] == thresh
assert d["auto_prune_85_triggered"] is True
assert d["offload_script_invoked"] is True
assert d["offload_dry_run"] is True
assert d["offload_report"]["status"] == "ok"
assert d["offload_report"]["triggered"] is True
assert d["offload_report"]["dry_run"] is True
PYEOF
    T1_TRIG_JSON="$(HGB_ROOT_USAGE_OVERRIDE=93 bash "$BUILD_HYGIENE" --auto-prune --dry-run --json)"
fi

python3 - "$T1_TRIG_JSON" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert d["status"] == "success"
assert d["auto_prune_85_triggered"] is True
assert d["offload_script_invoked"] is True
assert d["offload_dry_run"] is True
assert d["offload_offloaded_count"] == 0
assert d["offload_reclaimed_bytes"] == 0
assert d["offload_report"]["status"] == "ok"
assert d["offload_report"]["triggered"] is True
assert d["offload_report"]["dry_run"] is True
PYEOF

POST_LEDGER_LINES=0
if [ -f "$LIVE_AUX_LEDGER" ]; then
    POST_LEDGER_LINES="$(wc -l < "$LIVE_AUX_LEDGER")"
fi
if [ "$PRE_LEDGER_LINES" != "$POST_LEDGER_LINES" ]; then
    fail "Dry-run mutated live aux ledger lines ($PRE_LEDGER_LINES -> $POST_LEDGER_LINES)"
fi
POST_WS_GIT_STATUS="$(git -C /home/toshiba/hagibis status --porcelain -- scripts/ 2>/dev/null || true)"
if [ "$PRE_WS_GIT_STATUS" != "$POST_WS_GIT_STATUS" ]; then
    fail "Dry-run altered live workspace scripts git status"
fi
pass "Test 1 passed: offload_script_invoked == true in dry-run, valid JSON emitted, live state untouched"

# ==============================================================================
# TEST 2: Below-threshold test (HGB_ROOT_USAGE_OVERRIDE=72 and 82)
# ==============================================================================
echo ""
echo -e "${BOLD}[Test 2] Below-Threshold Non-Destructive Guard (72% & 82%)${RESET}"

T2_ROOT="${SANDBOX_ROOT}/test2"
T2_WS="${T2_ROOT}/workspace"
T2_TARGET="${T2_ROOT}/target"
T2_AUX="${T2_ROOT}/aux"
T2_SCCACHE="${T2_ROOT}/sccache"
mkdir -p "$T2_WS/src" "$T2_WS/skills/vector-lancedb/failing_ast_snapshots" \
         "$T2_TARGET/release/build/demo-111/out" "$T2_TARGET/debug/deps" \
         "$T2_TARGET/pgo" "$T2_AUX" "$T2_SCCACHE"
ln -s "$T2_TARGET" "$T2_WS/target"

printf 'fn main() {}\n' > "$T2_WS/src/main.rs"
printf 'snapshot_payload\n' > "$T2_WS/skills/vector-lancedb/failing_ast_snapshots/snap.json"
printf 'generated_out\n' > "$T2_TARGET/release/build/demo-111/out/gen.bin"
printf 'stale_obj\n' > "$T2_TARGET/debug/deps/old.o"
printf 'stale_profraw\n' > "$T2_TARGET/pgo/old.profraw"
touch -d "72 hours ago" "$T2_TARGET/debug/deps/old.o" "$T2_TARGET/pgo/old.profraw"

T2_PRE_FILES="$(find "$T2_WS" "$T2_TARGET" -type f | sort | xargs sha256sum)"

T2_JSON_72="$(HGB_ROOT_USAGE_OVERRIDE=72 SCCACHE_DIR="$T2_SCCACHE" bash "$BUILD_HYGIENE" \
    --workspace "$T2_WS" --target-dir "$T2_TARGET" --aux-root "$T2_AUX" --auto-prune --json)"

python3 - "$T2_JSON_72" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert d["status"] == "success"
assert int(d["root_percent"]) == 72
assert d["alarm_triggered"] is False
assert d["auto_prune_85_triggered"] is False
assert d["offload_script_invoked"] is False
assert d["offload_candidates"] == 0
assert d["offload_offloaded_count"] == 0
assert d["offload_reclaimed_bytes"] == 0
PYEOF

T2_POST_FILES_72="$(find "$T2_WS" "$T2_TARGET" -type f | sort | xargs sha256sum)"
if [ "$T2_PRE_FILES" != "$T2_POST_FILES_72" ]; then
    fail "Files were modified/deleted under HGB_ROOT_USAGE_OVERRIDE=72"
fi
if [ -e "$T2_AUX/hagibis/target/aux_offload_ledger.jsonl" ]; then
    fail "Offload ledger created unexpectedly at 72%"
fi
pass "HGB_ROOT_USAGE_OVERRIDE=72: auto_prune_85_triggered=false, alarm_triggered=false, 0 files deleted/offloaded"

T2_JSON_82="$(HGB_ROOT_USAGE_OVERRIDE=82 SCCACHE_DIR="$T2_SCCACHE" bash "$BUILD_HYGIENE" \
    --workspace "$T2_WS" --target-dir "$T2_TARGET" --aux-root "$T2_AUX" --auto-prune --json)"

python3 - "$T2_JSON_82" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert d["status"] == "success"
assert int(d["root_percent"]) == 82
assert d["alarm_triggered"] is True
assert d["auto_prune_85_triggered"] is False
assert d["offload_script_invoked"] is False
assert d["offload_reclaimed_bytes"] == 0
PYEOF

T2_POST_FILES_82="$(find "$T2_WS" "$T2_TARGET" -type f | sort | xargs sha256sum)"
if [ "$T2_PRE_FILES" != "$T2_POST_FILES_82" ]; then
    fail "Files were modified/deleted under HGB_ROOT_USAGE_OVERRIDE=82"
fi
pass "HGB_ROOT_USAGE_OVERRIDE=82: alarm_triggered=true (80% preserved), auto_prune_85_triggered=false, 0 files deleted/offloaded"

# ==============================================================================
# TEST 3: Full Hermetic End-to-End Auto-Prune (--apply), Offload, Restore, Cron & Systemd
# ==============================================================================
echo ""
echo -e "${BOLD}[Test 3] Hermetic Auto-Prune --apply + SHA256 Offload/Restore + Cron & Systemd${RESET}"

T3_ROOT="${SANDBOX_ROOT}/test3"
T3_WS="${T3_ROOT}/workspace"
T3_TARGET="${T3_ROOT}/target"
T3_AUX="${T3_ROOT}/aux_mount"
T3_SCCACHE="${T3_ROOT}/sccache"
mkdir -p \
    "$T3_WS/src" \
    "$T3_WS/skills/vector-lancedb/failing_ast_snapshots" \
    "$T3_WS/.hgb/vectors/tbl_alpha/_versions" \
    "$T3_WS/.hgb/vectors/tbl_alpha/_commits" \
    "$T3_TARGET/release/build/hgb_gen-abc123/out" \
    "$T3_TARGET/release/.fingerprint/old_pkg-001" \
    "$T3_TARGET/release/.fingerprint/fresh_pkg-002" \
    "$T3_TARGET/debug/deps" \
    "$T3_TARGET/debug/incremental/old_inc_crate" \
    "$T3_TARGET/pgo" \
    "$T3_AUX" \
    "$T3_SCCACHE"
ln -s "$T3_TARGET" "$T3_WS/target"

# Protected source & release assets (must NEVER be deleted or offloaded)
printf 'pub fn hagibis_keep() -> u64 { 42 }\n' > "$T3_WS/src/lib.rs"
printf '[package]\nname = "hagibis_test"\nversion = "0.1.0"\n' > "$T3_WS/Cargo.toml"
printf 'ELF_RELEASE_SO_KEEP_INTACT_PAYLOAD\n' > "$T3_TARGET/release/libhgb_kept.so"
printf 'fresh_fp_marker\n' > "$T3_TARGET/release/.fingerprint/fresh_pkg-002/lib-fresh"
printf 'fresh_pgo_bytes\n' > "$T3_TARGET/pgo/fresh_run.profraw"
touch -d "10 minutes ago" "$T3_TARGET/pgo/fresh_run.profraw" "$T3_TARGET/release/.fingerprint/fresh_pkg-002/lib-fresh"

# LanceDB active vs retired fragments
printf '{"fragments":[{"fragment_id":0}]}\n' > "$T3_WS/.hgb/vectors/tbl_alpha/_versions/version_1.json"
printf 'active_fragment_data\n' > "$T3_WS/.hgb/vectors/tbl_alpha/fragment_0.dat"
printf 'retired_fragment_data_to_gc\n' > "$T3_WS/.hgb/vectors/tbl_alpha/fragment_99.dat"

# Offloadable non-transient artifacts
printf '{"ast":"node_fail_1","err":"panic"}\n' > "$T3_WS/skills/vector-lancedb/failing_ast_snapshots/snap_01.json"
printf 'ast trace line 2\n' > "$T3_WS/skills/vector-lancedb/failing_ast_snapshots/snap_02.txt"
chmod 0444 "$T3_WS/skills/vector-lancedb/failing_ast_snapshots/snap_01.json"

dd if=/dev/urandom bs=4096 count=8 status=none of="$T3_TARGET/release/build/hgb_gen-abc123/out/generated.bin"
printf 'pub const GENERATED: usize = 4096;\n' > "$T3_TARGET/release/build/hgb_gen-abc123/out/constants.rs"

dd if=/dev/urandom bs=4096 count=4 status=none of="$T3_TARGET/pgo/stale_run.profraw"
touch -d "120 minutes ago" "$T3_TARGET/pgo/stale_run.profraw"

# Prunable stale debug/fingerprint/incremental artifacts
printf 'old_debug_obj_bytes\n' > "$T3_TARGET/debug/deps/stale_obj.o"
printf 'old_inc_bytes\n' > "$T3_TARGET/debug/incremental/old_inc_crate/s-001.bin"
printf 'old_fp_bytes\n' > "$T3_TARGET/release/.fingerprint/old_pkg-001/lib-old"
touch -d "72 hours ago" \
    "$T3_TARGET/debug/deps/stale_obj.o" \
    "$T3_TARGET/debug/incremental/old_inc_crate/s-001.bin" \
    "$T3_TARGET/debug/incremental/old_inc_crate" \
    "$T3_TARGET/release/.fingerprint/old_pkg-001/lib-old"

# Record pre-offload SHA256 digests
SHA_KEEP_LIB="$(sha256sum "$T3_WS/src/lib.rs" | awk '{print $1}')"
SHA_KEEP_CARGO="$(sha256sum "$T3_WS/Cargo.toml" | awk '{print $1}')"
SHA_KEEP_SO="$(sha256sum "$T3_TARGET/release/libhgb_kept.so" | awk '{print $1}')"
SHA_SNAP_1="$(sha256sum "$T3_WS/skills/vector-lancedb/failing_ast_snapshots/snap_01.json" | awk '{print $1}')"
SHA_SNAP_2="$(sha256sum "$T3_WS/skills/vector-lancedb/failing_ast_snapshots/snap_02.txt" | awk '{print $1}')"
SHA_OUT_BIN="$(sha256sum "$T3_TARGET/release/build/hgb_gen-abc123/out/generated.bin" | awk '{print $1}')"
SHA_OUT_RS="$(sha256sum "$T3_TARGET/release/build/hgb_gen-abc123/out/constants.rs" | awk '{print $1}')"
SHA_PROFRAW="$(sha256sum "$T3_TARGET/pgo/stale_run.profraw" | awk '{print $1}')"

T3_JSON="$(HGB_ROOT_USAGE_OVERRIDE=91 SCCACHE_DIR="$T3_SCCACHE" bash "$BUILD_HYGIENE" \
    --workspace "$T3_WS" --target-dir "$T3_TARGET" --aux-root "$T3_AUX" --auto-prune --apply --json)"

python3 - "$T3_JSON" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert d["status"] == "success", d
assert int(d["root_percent"]) == 91
assert d["alarm_triggered"] is True
assert int(d["auto_prune_threshold"]) == 85
assert d["auto_prune_85_triggered"] is True
assert d["offload_script_invoked"] is True
assert int(d["offload_candidates"]) >= 3, d
assert int(d["offload_offloaded_count"]) >= 3, d
assert int(d["offload_reclaimed_bytes"]) > 0, d
assert d["offload_dry_run"] is False
rep = d["offload_report"]
assert rep is not None
assert rep["status"] == "ok"
assert rep["triggered"] is True
assert rep["dry_run"] is False
assert int(rep["offloaded_count"]) == int(d["offload_offloaded_count"])
assert int(rep["reclaimed_bytes"]) == int(d["offload_reclaimed_bytes"])
PYEOF
pass "build-hygiene.sh --auto-prune --apply (override=91%) invoked offload-non-transient-artifacts.sh --apply & returned valid JSON"

# Verify offloaded sources unlinked & archives/ledger exist in temp aux mount
T3_LEDGER="$T3_AUX/hagibis/target/aux_offload_ledger.jsonl"
[ -f "$T3_LEDGER" ] || fail "Missing aux offload ledger: $T3_LEDGER"
[ ! -e "$T3_WS/skills/vector-lancedb/failing_ast_snapshots" ] || fail "failing_ast_snapshots still exists after offload"
[ ! -e "$T3_TARGET/release/build/hgb_gen-abc123/out" ] || fail "release/build/*/out still exists after offload"
[ ! -e "$T3_TARGET/pgo/stale_run.profraw" ] || fail "stale_run.profraw still exists after offload"
ARCHIVE_COUNT="$(find "$T3_AUX/hagibis/target/archives" -type f \( -name '*.tar.zst' -o -name '*.tar.gz' \) | wc -l)"
if [ "$ARCHIVE_COUNT" -lt 3 ]; then
    fail "Expected >= 3 verified archives in $T3_AUX/hagibis/target/archives, got $ARCHIVE_COUNT"
fi
pass "Offload archived and unlinked 3 non-transient artifact groups ($ARCHIVE_COUNT archives verified)"

# Verify debug/stale GC & release preservation
assert_file_sha256 "$SHA_KEEP_LIB" "$T3_WS/src/lib.rs" "Protected src/lib.rs"
assert_file_sha256 "$SHA_KEEP_CARGO" "$T3_WS/Cargo.toml" "Protected Cargo.toml"
assert_file_sha256 "$SHA_KEEP_SO" "$T3_TARGET/release/libhgb_kept.so" "Protected release/*.so"
[ -f "$T3_TARGET/pgo/fresh_run.profraw" ] || fail "Fresh .profraw (<60m) was unexpectedly pruned"
[ -f "$T3_TARGET/release/.fingerprint/fresh_pkg-002/lib-fresh" ] || fail "Fresh .fingerprint was unexpectedly pruned"
[ -f "$T3_WS/.hgb/vectors/tbl_alpha/fragment_0.dat" ] || fail "Active LanceDB fragment_0.dat was deleted"

[ ! -e "$T3_TARGET/debug/deps/stale_obj.o" ] || fail "Stale debug .o was NOT pruned"
[ ! -e "$T3_TARGET/debug/incremental/old_inc_crate" ] || fail "Stale debug incremental dir was NOT pruned"
[ ! -e "$T3_TARGET/release/.fingerprint/old_pkg-001/lib-old" ] || fail "Stale >48h .fingerprint file was NOT pruned"
[ ! -e "$T3_WS/.hgb/vectors/tbl_alpha/fragment_99.dat" ] || fail "Retired LanceDB fragment_99.dat was NOT compacted"
pass "Stale debug .o / incremental / >48h .fingerprint / retired LanceDB compacted while release/*.so & sources preserved"

# Verify offload ledger & SHA256 integrity
bash "$OFFLOAD_SCRIPT" --workspace "$T3_WS" --target-dir "$T3_TARGET" --aux-root "$T3_AUX" --verify --quiet
pass "offload-non-transient-artifacts.sh --verify passed against temp aux ledger & archives"

# Lossless --restore across all 3 archived assets + SHA256 comparison
bash "$OFFLOAD_SCRIPT" --workspace "$T3_WS" --target-dir "$T3_TARGET" --aux-root "$T3_AUX" --quiet \
    --restore "$T3_WS/skills/vector-lancedb/failing_ast_snapshots"
bash "$OFFLOAD_SCRIPT" --workspace "$T3_WS" --target-dir "$T3_TARGET" --aux-root "$T3_AUX" --quiet \
    --restore "$T3_TARGET/release/build/hgb_gen-abc123/out"
bash "$OFFLOAD_SCRIPT" --workspace "$T3_WS" --target-dir "$T3_TARGET" --aux-root "$T3_AUX" --quiet \
    --restore "$T3_TARGET/pgo/stale_run.profraw"

assert_file_sha256 "$SHA_SNAP_1" "$T3_WS/skills/vector-lancedb/failing_ast_snapshots/snap_01.json" "Restored snap_01.json"
assert_file_sha256 "$SHA_SNAP_2" "$T3_WS/skills/vector-lancedb/failing_ast_snapshots/snap_02.txt" "Restored snap_02.txt"
assert_file_sha256 "$SHA_OUT_BIN" "$T3_TARGET/release/build/hgb_gen-abc123/out/generated.bin" "Restored generated.bin"
assert_file_sha256 "$SHA_OUT_RS" "$T3_TARGET/release/build/hgb_gen-abc123/out/constants.rs" "Restored constants.rs"
assert_file_sha256 "$SHA_PROFRAW" "$T3_TARGET/pgo/stale_run.profraw" "Restored stale_run.profraw"

bash "$OFFLOAD_SCRIPT" --workspace "$T3_WS" --target-dir "$T3_TARGET" --aux-root "$T3_AUX" --verify --quiet
pass "Lossless --restore + post-restore --verify succeeded with identical SHA256 checksums"

# Cron & Systemd Timer Unit Generation + Idempotency Checks
PRINT_CRON_OUT="$(bash "$BUILD_HYGIENE" --print-cron)"
echo "$PRINT_CRON_OUT" | grep -q "# HAGIBIS-AUTONOMOUS-DISK-HYGIENE" || fail "--print-cron missing marker"
echo "$PRINT_CRON_OUT" | grep -q "build-hygiene.sh --auto-prune --auto-prune-threshold 85 --quiet" || fail "--print-cron missing build-hygiene entry"
echo "$PRINT_CRON_OUT" | grep -q "offload-non-transient-artifacts.sh" || fail "--print-cron missing offload check entry"
pass "--print-cron emits valid production crontab entries"

T3_CRON_FILE="${T3_ROOT}/test_crontab"
printf '# Pre-existing user cron job\n0 2 * * * /usr/bin/true\n' > "$T3_CRON_FILE"
bash "$BUILD_HYGIENE" --setup-cron --cron-file "$T3_CRON_FILE" --quiet
CRON_HASH_1="$(sha256sum "$T3_CRON_FILE" | awk '{print $1}')"
grep -q "0 2 \* \* \* /usr/bin/true" "$T3_CRON_FILE" || fail "--setup-cron clobbered existing crontab line"
[ "$(grep -c '^# HAGIBIS-AUTONOMOUS-DISK-HYGIENE$' "$T3_CRON_FILE")" -eq 1 ] || fail "Expected exactly 1 marker block"

bash "$BUILD_HYGIENE" --setup-cron --cron-file "$T3_CRON_FILE" --quiet
CRON_HASH_2="$(sha256sum "$T3_CRON_FILE" | awk '{print $1}')"
if [ "$CRON_HASH_1" != "$CRON_HASH_2" ]; then
    fail "--setup-cron --cron-file is not idempotent ($CRON_HASH_1 != $CRON_HASH_2)"
fi
pass "--setup-cron --cron-file preserves existing jobs and is 100% idempotent"

T3_XDG="${T3_ROOT}/xdg_config"
XDG_CONFIG_HOME="$T3_XDG" bash "$BUILD_HYGIENE" --setup-systemd --quiet
SVC_UNIT="${T3_XDG}/systemd/user/hagibis-build-hygiene.service"
TMR_UNIT="${T3_XDG}/systemd/user/hagibis-build-hygiene.timer"
TMR_LINK="${T3_XDG}/systemd/user/timers.target.wants/hagibis-build-hygiene.timer"

[ -f "$SVC_UNIT" ] || fail "Missing systemd service unit: $SVC_UNIT"
[ -f "$TMR_UNIT" ] || fail "Missing systemd timer unit: $TMR_UNIT"
[ -L "$TMR_LINK" ] || fail "Missing systemd timer wants symlink: $TMR_LINK"
grep -q -- "--auto-prune --auto-prune-threshold 85" "$SVC_UNIT" || fail "Service unit missing --auto-prune --auto-prune-threshold 85"
grep -q "OnUnitActiveSec=1h" "$TMR_UNIT" || fail "Timer unit missing hourly monotonic OnUnitActiveSec=1h"
grep -q "OnBootSec=" "$TMR_UNIT" || fail "Timer unit missing monotonic OnBootSec"

if command -v systemd-analyze >/dev/null 2>&1; then
    systemd-analyze --user verify "$SVC_UNIT" "$TMR_UNIT" >/dev/null 2>&1 || fail "systemd-analyze --user verify failed on generated units"
fi

SVC_HASH_1="$(sha256sum "$SVC_UNIT" | awk '{print $1}')"
TMR_HASH_1="$(sha256sum "$TMR_UNIT" | awk '{print $1}')"
XDG_CONFIG_HOME="$T3_XDG" bash "$BUILD_HYGIENE" --setup-systemd --quiet
SVC_HASH_2="$(sha256sum "$SVC_UNIT" | awk '{print $1}')"
TMR_HASH_2="$(sha256sum "$TMR_UNIT" | awk '{print $1}')"
if [ "$SVC_HASH_1" != "$SVC_HASH_2" ] || [ "$TMR_HASH_1" != "$TMR_HASH_2" ]; then
    fail "--setup-systemd is not idempotent"
fi
pass "XDG_CONFIG_HOME=... --setup-systemd creates valid, idempotent hourly monotonic timer & service units"

echo ""
echo -e "${GREEN}${BOLD}✓ ALL DISK HYGIENE CRON INTEGRATION TESTS PASSED (${PASS_COUNT} checks, 0 failures)${RESET}"
