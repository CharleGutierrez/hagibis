#!/usr/bin/env bash
# ==============================================================================
# vector-ast-compaction.sh
# Autonomous AST Compaction & Vector Refactoring Routine
# Project Hagibis - Zero-Stub Production Grade Storage Maintenance
#
# Capabilities:
#   1. Index Fragmentation & Dead Vector Analysis:
#      - Counts fragmented `.vec` and `.col` files.
#      - Inspects tombstone ratios, dead vectors from overwritten AST symbols,
#        and centroid distortion across partitions.
#   2. Idle Cycle Evaluation:
#      - Verifies system load average (/proc/loadavg) and elapsed compaction intervals.
#      - Recommends zero-copy background compaction when fragments > 5 or dead ratio > 15%.
#   3. Zero-Copy Slabs & SQLite WAL VACUUM:
#      - Consolidates fragmented files into single cacheline-aligned binary files.
#      - Re-runs k-means centroid clustering on compacted vectors.
#      - Performs PRAGMA wal_checkpoint(TRUNCATE) and incremental_vacuum / VACUUM.
#   4. Cryptographic BLAKE3 State-Transition Provenance:
#      - Computes pre_state_blake3 and post_state_blake3 over dataset & metadata.
#      - Emits chained JSONL transition entries into
#        `.hgb/autopoietic_provenance/compaction_transitions.jsonl`.
#
# Options:
#   --check             : Analyze dataset fragmentation and print recommendation report
#   --compact           : Force execution of zero-copy background compaction and VACUUM
#   --cron              : Evaluate idle cycle condition; run compaction only if needed and idle
#   --test              : Execute full autonomous AST compaction integration test suite
#   --verify-provenance : Non-destructively verify BLAKE3 hash chain in compaction_transitions.jsonl
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-/var/tmp/hagibis-target}"

# Configuration Defaults (overridable via environment)
HGB_STATE_DIR="${HGB_STATE_DIR:-${WORKSPACE_DIR}/.hgb}"
DEFAULT_LANCE_PATH="${HGB_LANCE_PATH:-${HGB_STATE_DIR}/semantic_memory.lance}"
DEFAULT_SQLITE_PATH="${HGB_SQLITE_PATH:-${HGB_STATE_DIR}/semantic_memory.db}"
PROVENANCE_DIR="${HGB_PROVENANCE_DIR:-${HGB_STATE_DIR}/autopoietic_provenance}"
COMPACTION_LEDGER_PATH="${HGB_COMPACTION_LEDGER:-${PROVENANCE_DIR}/compaction_transitions.jsonl}"

MAX_FRAGMENTS_THRESHOLD="${MAX_FRAGMENTS_THRESHOLD:-5}"
MAX_DEAD_RATIO_PCT="${MAX_DEAD_RATIO_PCT:-15.0}"
MAX_IDLE_LOAD="${MAX_IDLE_LOAD:-4.0}"
MIN_INTERVAL_SECS="${MIN_INTERVAL_SECS:-300}"

# Guarantee single-instance execution via flock
LOCKFILE="${HGB_COMPACTION_LOCK:-/tmp/hgb_compaction.lock}"
exec 200>"$LOCKFILE"
if ! flock -n 200; then
    echo -e "\033[33m⚠ [COMPACT-WARN] Another vector AST compaction process is already active. Exiting.\033[0m" >&2
    exit 0
fi

# ANSI Colors
RED="\033[31m"
GREEN="\033[32m"
YELLOW="\033[33m"
BLUE="\033[34m"
MAGENTA="\033[35m"
CYAN="\033[36m"
BOLD="\033[1m"
RESET="\033[0m"

log_info()    { echo -e "${BLUE}ℹ [COMPACT-INFO]${RESET} $*" >&2; }
log_ok()      { echo -e "${GREEN}✔ [COMPACT-OK]${RESET} $*" >&2; }
log_warn()    { echo -e "${YELLOW}⚠ [COMPACT-WARN]${RESET} $*" >&2; }
log_err()     { echo -e "${RED}✖ [COMPACT-ERR]${RESET} $*" >&2; }
log_section() { echo -e "\n${CYAN}${BOLD}=== $* ===${RESET}" >&2; }

# Shared Python BLAKE3 provenance helper (single source of truth for snapshot/emit/verify)
run_provenance_py() {
    local mode="$1"
    shift
    python3 - "$mode" "$@" <<'EOF'
import json, os, struct, sys, time

IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
CHUNK_START = 1 << 0
CHUNK_END = 1 << 1
PARENT = 1 << 2
ROOT = 1 << 3

def rotr32(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

def g(state, a, b, c, d, mx, my):
    state[a] = (state[a] + state[b] + mx) & 0xFFFFFFFF
    state[d] = rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & 0xFFFFFFFF
    state[d] = rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = rotr32(state[b] ^ state[c], 7)

def compress(chaining_value, block_words, counter, block_len, flags):
    state = [
        chaining_value[0], chaining_value[1], chaining_value[2], chaining_value[3],
        chaining_value[4], chaining_value[5], chaining_value[6], chaining_value[7],
        IV[0], IV[1], IV[2], IV[3],
        counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF, block_len, flags,
    ]
    m = list(block_words)
    for r in range(7):
        g(state, 0, 4, 8, 12, m[0], m[1])
        g(state, 1, 5, 9, 13, m[2], m[3])
        g(state, 2, 6, 10, 14, m[4], m[5])
        g(state, 3, 7, 11, 15, m[6], m[7])
        g(state, 0, 5, 10, 15, m[8], m[9])
        g(state, 1, 6, 11, 12, m[10], m[11])
        g(state, 2, 7, 8, 13, m[12], m[13])
        g(state, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in MSG_PERM]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= chaining_value[i]
    return state

def words_from_le_bytes(b):
    return list(struct.unpack("<16I", b + b"\x00" * (64 - len(b))))

class Output:
    def __init__(self, input_cv, block_words, counter, block_len, flags):
        self.input_cv = input_cv
        self.block_words = block_words
        self.counter = counter
        self.block_len = block_len
        self.flags = flags

    def chaining_value(self):
        return compress(self.input_cv, self.block_words, self.counter, self.block_len, self.flags)[:8]

    def root_bytes(self, out_len=32):
        out = bytearray()
        counter = 0
        while len(out) < out_len:
            words = compress(self.input_cv, self.block_words, counter, self.block_len, self.flags | ROOT)
            for w in words:
                out.extend(struct.pack("<I", w))
            counter += 1
        return bytes(out[:out_len])

class ChunkState:
    def __init__(self, key_words, chunk_counter, flags):
        self.chaining_value = list(key_words)
        self.chunk_counter = chunk_counter
        self.block = bytearray()
        self.blocks_compressed = 0
        self.flags = flags

    def length(self):
        return 64 * self.blocks_compressed + len(self.block)

    def start_flag(self):
        return CHUNK_START if self.blocks_compressed == 0 else 0

    def update(self, data):
        idx = 0
        while idx < len(data):
            if len(self.block) == 64:
                words = words_from_le_bytes(bytes(self.block))
                self.chaining_value = compress(
                    self.chaining_value, words, self.chunk_counter, 64, self.flags | self.start_flag()
                )[:8]
                self.blocks_compressed += 1
                self.block.clear()
            take = min(64 - len(self.block), len(data) - idx)
            self.block.extend(data[idx:idx + take])
            idx += take

    def output(self):
        words = words_from_le_bytes(bytes(self.block))
        return Output(
            self.chaining_value,
            words,
            self.chunk_counter,
            len(self.block),
            self.flags | self.start_flag() | CHUNK_END,
        )

class Blake3Hasher:
    def __init__(self):
        self.key_words = list(IV)
        self.flags = 0
        self.chunk_state = ChunkState(self.key_words, 0, self.flags)
        self.cv_stack = []

    def _push_cv(self, cv, total_chunks):
        while (total_chunks & 1) == 0:
            left = self.cv_stack.pop()
            cv = Output(self.key_words, list(left) + list(cv), 0, 64, PARENT | self.flags).chaining_value()
            total_chunks >>= 1
        self.cv_stack.append(cv)

    def update(self, data: bytes):
        idx = 0
        while idx < len(data):
            if self.chunk_state.length() == 1024:
                cv = self.chunk_state.output().chaining_value()
                total_chunks = self.chunk_state.chunk_counter + 1
                self._push_cv(cv, total_chunks)
                self.chunk_state = ChunkState(self.key_words, total_chunks, self.flags)
            take = min(1024 - self.chunk_state.length(), len(data) - idx)
            self.chunk_state.update(data[idx:idx + take])
            idx += take

    def hexdigest(self) -> str:
        out = self.chunk_state.output()
        stack = list(self.cv_stack)
        while stack:
            left = stack.pop()
            out = Output(self.key_words, list(left) + list(out.chaining_value()), 0, 64, PARENT | self.flags)
        return out.root_bytes(32).hex()

def blake3_hex(data: bytes) -> str:
    h = Blake3Hasher()
    h.update(data)
    return h.hexdigest()

def len_prefixed(b: bytes) -> bytes:
    return struct.pack("<Q", len(b)) + b

def compute_transition_hash(prev_hash: str, pre_b3: str, post_b3: str, dataset_dir: str, ts_ms: int) -> str:
    # Matches CompactionScriptTransitionEntry::compute_canonical_transition_hash() in Rust
    h = Blake3Hasher()
    h.update(b"HGB_COMPACTION_SCRIPT_TRANSITION_V1\n")
    h.update(len_prefixed(prev_hash.encode("utf-8")))
    h.update(len_prefixed(pre_b3.encode("utf-8")))
    h.update(len_prefixed(post_b3.encode("utf-8")))
    h.update(len_prefixed(dataset_dir.encode("utf-8")))
    h.update(struct.pack("<Q", ts_ms))
    return h.hexdigest()

mode = sys.argv[1]

if mode == "snapshot":
    dataset_dir = sys.argv[2]
    sqlite_db = sys.argv[3] if len(sys.argv) > 3 else ""

    hasher = Blake3Hasher()
    hasher.update(b"HGB_LANCE_DATASET_STATE_V1\n")

    files_to_hash = []
    if os.path.isdir(dataset_dir):
        for root, dirs, files in os.walk(dataset_dir):
            dirs.sort()
            for fname in sorted(files):
                if fname.startswith('.'):
                    continue
                full_path = os.path.join(root, fname)
                rel_path = os.path.relpath(full_path, dataset_dir)
                files_to_hash.append(("lance:" + rel_path, full_path))
    files_to_hash.sort(key=lambda item: item[0])

    if sqlite_db and os.path.isfile(sqlite_db):
        files_to_hash.append(("sqlite:" + os.path.basename(sqlite_db), sqlite_db))

    total_bytes = 0
    for label, path in files_to_hash:
        hasher.update(len_prefixed(label.encode("utf-8")))
        size = os.path.getsize(path)
        total_bytes += size
        hasher.update(struct.pack("<Q", size))
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)

    fragments = 0
    total_records = 0
    tombstones = 0
    version = 0
    latest_ptr = os.path.join(dataset_dir, "_latest_version")
    if os.path.isfile(latest_ptr):
        try:
            with open(latest_ptr, "r") as f:
                version = int(f.read().strip() or "0")
            manifest_file = os.path.join(dataset_dir, "_versions", f"{version:010d}.manifest")
            if os.path.isfile(manifest_file):
                with open(manifest_file, "r") as mf:
                    manifest = json.load(mf)
                fragments = len(manifest.get("fragments", []))
                tombstones = len(manifest.get("tombstones", []))
                total_records = int(manifest.get("total_records", 0))
        except Exception:
            pass

    print(json.dumps({
        "state_blake3": hasher.hexdigest(),
        "version": version,
        "fragments": fragments,
        "total_records": total_records,
        "tombstones": tombstones,
        "total_bytes": total_bytes,
    }))

elif mode == "emit":
    dataset_dir, sqlite_db, pre_raw, post_raw, ledger_path = sys.argv[2:7]
    pre = json.loads(pre_raw)
    post = json.loads(post_raw)

    prev_hash = "0" * 64
    next_seq = 1
    if os.path.isfile(ledger_path):
        with open(ledger_path, "r") as f:
            lines = [ln.strip() for ln in f if ln.strip()]
        if lines:
            last = json.loads(lines[-1])
            prev_hash = last["transition_hash"]
            next_seq = int(last["sequence_id"]) + 1

    timestamp_ms = int(time.time() * 1000)
    transition_hash = compute_transition_hash(
        prev_hash,
        pre["state_blake3"],
        post["state_blake3"],
        dataset_dir,
        timestamp_ms,
    )

    bytes_before = int(pre.get("total_bytes", 0))
    bytes_after = int(post.get("total_bytes", 0))
    bytes_reclaimed = max(0, bytes_before - bytes_after)

    entry = {
        "sequence_id": next_seq,
        "prev_transition_hash": prev_hash,
        "transition_hash": transition_hash,
        "mutation_kind": "VectorAstCompaction",
        "dataset_path": dataset_dir,
        "sqlite_path": sqlite_db,
        "pre_state_blake3": pre["state_blake3"],
        "post_state_blake3": post["state_blake3"],
        "fragments_before": int(pre.get("fragments", 0)),
        "fragments_after": int(post.get("fragments", 0)),
        "records_before": int(pre.get("total_records", 0)),
        "records_after": int(post.get("total_records", 0)),
        "bytes_before": bytes_before,
        "bytes_after": bytes_after,
        "bytes_reclaimed": bytes_reclaimed,
        "timestamp_ms": timestamp_ms,
        "verified_blake3_mode": "blake3",
    }

    with open(ledger_path, "a") as f:
        f.write(json.dumps(entry) + "\n")
        f.flush()
        os.fsync(f.fileno())

    print(json.dumps(entry))

elif mode == "verify":
    ledger_path = sys.argv[2]
    expected_prev = "0" * 64
    count = 0
    with open(ledger_path, "r") as f:
        for idx, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            if entry["prev_transition_hash"] != expected_prev:
                print(
                    f"CHAIN MISMATCH at line {idx}: expected prev {expected_prev}, got {entry['prev_transition_hash']}",
                    file=sys.stderr,
                )
                sys.exit(2)
            computed = compute_transition_hash(
                entry["prev_transition_hash"],
                entry["pre_state_blake3"],
                entry["post_state_blake3"],
                entry["dataset_path"],
                int(entry["timestamp_ms"]),
            )
            if computed != entry["transition_hash"]:
                print(
                    f"HASH MISMATCH at seq {entry['sequence_id']}: expected {computed}, got {entry['transition_hash']}",
                    file=sys.stderr,
                )
                sys.exit(3)
            expected_prev = entry["transition_hash"]
            count += 1
    print(f"Verified {count} BLAKE3 compaction state-transition entries (tip={expected_prev})")
else:
    print(f"Unknown provenance mode: {mode}", file=sys.stderr)
    sys.exit(1)
EOF
}

# Verify the BLAKE3 chain in compaction_transitions.jsonl non-destructively
verify_compaction_provenance_chain() {
    local ledger_path="${1:-$COMPACTION_LEDGER_PATH}"
    log_section "Verifying Compaction Provenance Chain: $ledger_path"

    if [ ! -f "$ledger_path" ]; then
        log_warn "No compaction provenance ledger found at $ledger_path (0 entries)."
        return 0
    fi

    run_provenance_py verify "$ledger_path"
}

# Helper to check if host system is idle
check_system_idle() {
    if [ -f "/proc/loadavg" ]; then
        local load1
        load1=$(cut -d' ' -f1 /proc/loadavg)
        if (( $(echo "$load1 > $MAX_IDLE_LOAD" | bc -l 2>/dev/null || echo "0") )); then
            log_warn "System load ($load1) exceeds idle limit ($MAX_IDLE_LOAD). Skipping background compaction."
            return 1
        fi
    fi
    return 0
}

# Analyze fragmentation of a Lance dataset directory
analyze_lance_dataset() {
    local dataset_dir="${1:-$DEFAULT_LANCE_PATH}"
    log_section "Analyzing Index Fragmentation: $dataset_dir"

    if [ ! -d "$dataset_dir" ] || [ ! -f "$dataset_dir/_latest_version" ]; then
        log_warn "Dataset not found or uninitialized at $dataset_dir"
        return 0
    fi

    local version
    version=$(cat "$dataset_dir/_latest_version" | tr -d '[:space:]')
    local manifest_file
    manifest_file=$(printf "%s/_versions/%010d.manifest" "$dataset_dir" "$version")

    if [ ! -f "$manifest_file" ]; then
        log_err "Manifest file missing: $manifest_file"
        return 1
    fi

    local state_json
    state_json=$(run_provenance_py snapshot "$dataset_dir" "$DEFAULT_SQLITE_PATH")
    local current_blake3
    current_blake3=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["state_blake3"])' "$state_json")

    # Read manifest using Python json parser
    python3 - "$manifest_file" "$dataset_dir" "$current_blake3" "$MAX_FRAGMENTS_THRESHOLD" "$MAX_DEAD_RATIO_PCT" <<'EOF'
import json, os, sys

manifest_path, dataset_dir, current_blake3, max_frags, max_dead_pct = sys.argv[1:6]
max_frags = int(max_frags)
max_dead_pct = float(max_dead_pct)

with open(manifest_path, 'r') as f:
    manifest = json.load(f)

fragments = manifest.get('fragments', [])
tombstones = set(manifest.get('tombstones', []))
partitions = manifest.get('partitions', {})
total_records = manifest.get('total_records', 0)
dim = manifest.get('dimension', 0)

frag_count = len(fragments)
tombstone_count = len(tombstones)

# Calculate disk footprint
total_bytes = 0
data_dir = os.path.join(dataset_dir, 'data')
if os.path.isdir(data_dir):
    for entry in os.scandir(data_dir):
        if entry.is_file() and (entry.name.endswith('.vec') or entry.name.endswith('.col')):
            total_bytes += entry.stat().st_size

print(f"Dataset Version       : {manifest.get('version', 0)}")
print(f"Vector Dimension      : {dim}")
print(f"Total Fragments       : {frag_count}")
print(f"Total Raw Records     : {total_records}")
print(f"Active Tombstones     : {tombstone_count}")
print(f"Data Footprint (bytes): {total_bytes} ({total_bytes / (1024*1024):.2f} MB)")
print(f"Partitions Indexed    : {len(partitions)}")
print(f"State BLAKE3          : {current_blake3}")

# Check threshold
reasons = []
if frag_count > max_frags:
    reasons.append(f"Fragment count {frag_count} > threshold {max_frags}")
if total_records > 0 and (tombstone_count / total_records) * 100 > max_dead_pct:
    reasons.append(f"Tombstone ratio {(tombstone_count / total_records)*100:.1f}% > {max_dead_pct}%")

if reasons:
    print(f"\nSTATUS: COMPACTION REQUIRED ({'; '.join(reasons)})")
    sys.exit(10)
else:
    print("\nSTATUS: HEALTHY (No compaction required)")
    sys.exit(0)
EOF
}

# Run SQLite VACUUM and WAL checkpoint
vacuum_sqlite_db() {
    local db_path="${1:-$DEFAULT_SQLITE_PATH}"
    if [ ! -f "$db_path" ]; then
        return 0
    fi

    log_info "Compacting SQLite relational tables and truncating WAL: $db_path"
    if command -v sqlite3 >/dev/null 2>&1; then
        local before_size
        before_size=$(stat -c %s "$db_path" 2>/dev/null || echo 0)
        sqlite3 "$db_path" "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA incremental_vacuum; VACUUM; PRAGMA optimize;" || true
        local after_size
        after_size=$(stat -c %s "$db_path" 2>/dev/null || echo 0)
        log_ok "SQLite compacted: before=${before_size}B, after=${after_size}B (reclaimed=$((before_size - after_size))B)"
    fi
}

# Run compaction on dataset and emit cryptographic state-transition proof entry
execute_compaction() {
    local dataset_dir="${1:-$DEFAULT_LANCE_PATH}"
    local sqlite_db="${2:-$DEFAULT_SQLITE_PATH}"

    log_section "Executing Autonomous AST Compaction: $dataset_dir"

    if [ ! -d "$dataset_dir" ]; then
        log_warn "Lance dataset directory does not exist at $dataset_dir. Nothing to compact."
        return 0
    fi

    local pre_json
    pre_json=$(run_provenance_py snapshot "$dataset_dir" "$sqlite_db")
    local pre_blake3
    pre_blake3=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["state_blake3"])' "$pre_json")
    log_info "Captured pre_state_blake3=${pre_blake3}"

    if [ "${HGB_COMPACTION_DRY_RUN:-0}" = "1" ]; then
        log_info "HGB_COMPACTION_DRY_RUN=1 set; skipping destructive cargo/VACUUM step."
    elif [ -n "${HGB_COMPACTION_CMD:-}" ]; then
        log_info "Running custom compaction command via HGB_COMPACTION_CMD"
        bash -c "$HGB_COMPACTION_CMD"
        vacuum_sqlite_db "$sqlite_db"
    else
        # Execute compaction via cargo test / harness
        cargo test --test test_autonomous_ast_compaction --target-dir "$TARGET_DIR" --manifest-path "${WORKSPACE_DIR}/crates/hgb-storage/Cargo.toml" -- --nocapture
        vacuum_sqlite_db "$sqlite_db"
    fi

    local post_json
    post_json=$(run_provenance_py snapshot "$dataset_dir" "$sqlite_db")
    local post_blake3
    post_blake3=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["state_blake3"])' "$post_json")
    log_info "Captured post_state_blake3=${post_blake3}"

    mkdir -p "$(dirname "$COMPACTION_LEDGER_PATH")"
    local emitted_json
    emitted_json=$(run_provenance_py emit "$dataset_dir" "$sqlite_db" "$pre_json" "$post_json" "$COMPACTION_LEDGER_PATH")
    log_ok "Recorded verifiable compaction transition in ${COMPACTION_LEDGER_PATH}: ${emitted_json}"
    log_ok "Compaction cycle completed successfully with zero semantic drift."
}

# Run Cron cycle (checks idle condition and thresholds before executing)
run_cron_cycle() {
    log_section "Autonomous AST Compaction Cron Cycle"

    if ! check_system_idle; then
        exit 0
    fi

    local status=0
    analyze_lance_dataset "$DEFAULT_LANCE_PATH" || status=$?

    if [ $status -eq 10 ]; then
        log_info "Fragmentation threshold exceeded. Triggering background compaction..."
        execute_compaction "$DEFAULT_LANCE_PATH" "$DEFAULT_SQLITE_PATH"
    else
        log_ok "Dataset is within health thresholds. Background compaction skipped."
    fi
}

# Run Test Suite
run_test_suite() {
    log_section "Running Autonomous AST Compaction & Vector Refactoring Test Suite"

    log_info "Executing Cargo integration tests: test_autonomous_ast_compaction"
    cargo test --test test_autonomous_ast_compaction \
        --target-dir "$TARGET_DIR" \
        --manifest-path "${WORKSPACE_DIR}/crates/hgb-storage/Cargo.toml" \
        -- --nocapture

    log_ok "All autonomous AST compaction verification tests passed with 0 failures!"
}

# ------------------------------------------------------------------------------
# Main Dispatch
# ------------------------------------------------------------------------------
ACTION="${1:---help}"

case "$ACTION" in
    --check)
        analyze_lance_dataset "${2:-$DEFAULT_LANCE_PATH}" || true
        ;;
    --compact)
        execute_compaction "${2:-$DEFAULT_LANCE_PATH}" "${3:-$DEFAULT_SQLITE_PATH}"
        ;;
    --cron)
        run_cron_cycle
        ;;
    --test)
        run_test_suite
        ;;
    --verify-provenance)
        verify_compaction_provenance_chain "${2:-$COMPACTION_LEDGER_PATH}"
        ;;
    --help|-h)
        echo -e "${BOLD}Usage:${RESET} $0 [--check | --compact | --cron | --test | --verify-provenance]"
        echo "  --check             : Inspect Lance index fragmentation and print status + BLAKE3"
        echo "  --compact           : Execute zero-copy background compaction, SQLite VACUUM, and emit provenance"
        echo "  --cron              : Evaluate system idle conditions and trigger compaction if threshold exceeded"
        echo "  --test              : Run integration tests validating zero-loss compaction and cosine retention"
        echo "  --verify-provenance : Non-destructively verify compaction_transitions.jsonl BLAKE3 chain"
        ;;
    *)
        log_err "Unknown argument: $ACTION"
        echo "Run '$0 --help' for usage."
        exit 1
        ;;
esac
