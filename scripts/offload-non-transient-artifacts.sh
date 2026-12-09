#!/usr/bin/env bash
# ==============================================================================
# scripts/offload-non-transient-artifacts.sh
# Hagibis Automated Auxiliary Migration, Tiering & Symlink Relocation Manager
#
# Pillar 1: Storage Hygiene & Root Partition Pressure Mitigation
#
# Capabilities:
#   1. Monitors root partition '/' disk pressure (`df -P /`) against `--threshold`
#      (default: 80%) before offloading artifacts.
#   2. Verifies auxiliary external media (`--aux-root`, default `/media/toshiba/Lexar`)
#      is genuinely mounted read-write and writable before mutating any state.
#   3. Offloads heavy non-transient artifacts:
#        - `release/build/*/out` and `debug/build/*/out`
#        - `target/doc`
#        - Stale `.profraw` / `.profdata` PGO files (`--stale-mins`, default 60)
#        - Stale build cache archives (`.tar.zst`, `.tar.gz`, `.tgz`, `.tar.xz`, `.tar`)
#        - Vector/AST snapshots (`skills/vector-lancedb/failing_ast_snapshots`, `*.lance`)
#   4. Never offloads active locks or source code (`.rustc_info.json`, `.cargo-lock`,
#      `.cargo-artifact-lock`, `.cargo-build-lock`, `.fingerprint`, `*.rs`, `*.mojo`,
#      `*.py`, `*.sh`, `*.toml`, `Cargo.lock`, `.git`, live SQLite `.db*`).
#   5. Supports:
#        --apply             Create compressed `.tar.zst` (fallback `.tar.gz`) archives
#                            with full extraction + per-file `sha256sum` verification
#                            before unlinking source bytes.
#        --symlink-relocate  Move non-transient subtrees to `--aux-target` with full
#                            per-file `sha256sum` verification and replace `/` subdirs
#                            with real POSIX symlinks pointing to `--aux-target/...`.
#        --restore <PATH>    Losslessly restore an archived or symlink-relocated asset
#                            back to `<PATH>`, verifying `sha256sum` & POSIX modes.
#        --verify            Validate aux mount, ledger integrity, symlinks & hashes.
#        --dry-run           Inspect & report planned actions without mutating disk.
#   6. Records every migration in an atomic JSONL ledger (`aux_offload_ledger.jsonl`)
#      protected by `flock` + `os.replace` metadata sidecars.
# ==============================================================================
set -euo pipefail

BOLD="\033[1m"
GREEN="\033[0;32m"
RED="\033[0;31m"
YELLOW="\033[0;33m"
CYAN="\033[0;36m"
DIM="\033[2m"
RESET="\033[0m"

WORKSPACE_DIR="/home/toshiba/hagibis"
WORKSPACE_EXPLICIT=false
TARGET_DIR="${CARGO_TARGET_DIR:-/var/tmp/hagibis-target}"
TARGET_EXPLICIT=false
AUX_ROOT="/media/toshiba/Lexar"
AUX_TARGET=""
AUX_TARGET_EXPLICIT=false
LEDGER_FILE=""
LEDGER_EXPLICIT=false

THRESHOLD=80
STALE_MINS=60
DRY_RUN=true
DRY_RUN_EXPLICIT=false
APPLY_MODE=false
SYMLINK_RELOCATE=false
FORCE_OFFLOAD=false
RESTORE_PATH=""
VERIFY_MODE=false
QUIET_MODE=false
JSON_SUMMARY=false

PASS_COUNT=0
FAIL_COUNT=0

usage() {
    cat <<EOF
Hagibis Automated Auxiliary Artifact Offloading & Tiering Manager

Usage: $(basename "$0") [OPTIONS]

Options:
  --aux-root <DIR>        Auxiliary external media mountpoint (default: /media/toshiba/Lexar)
  --aux-target <DIR>      Auxiliary target root (default: <aux-root>/hagibis/target)
  --workspace <DIR>       Hagibis POSIX workspace root (default: /home/toshiba/hagibis)
  --target-dir <DIR>      Cargo target root (default: \$CARGO_TARGET_DIR or /var/tmp/hagibis-target)
  --ledger <PATH>         JSONL ledger path (default: <aux-target>/aux_offload_ledger.jsonl)
  --threshold <PCT>       Root '/' disk usage % threshold to trigger offload (default: 80)
  --stale-mins <N>        Minimum age in minutes for stale PGO/cache archives (default: 60)
  --dry-run               Report candidates & actions without modifying filesystem (default)
  --apply                 Archive eligible artifacts (.tar.zst / .tar.gz) & unlink after sha256sum
  --symlink-relocate      Relocate non-transient subtrees to aux-target & replace with POSIX symlinks
  --restore <ORIG_PATH>   Restore an offloaded archive or symlink-relocated subtree to <ORIG_PATH>
  --verify                Verify aux mount, ledger schema, symlinks, and sha256sum integrity
  --force                 Bypass root '/' threshold check (for explicit manual runs)
  --quiet                 Suppress verbose per-file and banner logs
  --json-summary          Emit clean machine-readable JSON summary to stdout
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --aux-root)
            AUX_ROOT="$2"
            shift 2
            ;;
        --aux-target)
            AUX_TARGET="$2"
            AUX_TARGET_EXPLICIT=true
            shift 2
            ;;
        --workspace)
            WORKSPACE_DIR="$2"
            WORKSPACE_EXPLICIT=true
            shift 2
            ;;
        --target-dir)
            TARGET_DIR="$2"
            TARGET_EXPLICIT=true
            shift 2
            ;;
        --ledger)
            LEDGER_FILE="$2"
            LEDGER_EXPLICIT=true
            shift 2
            ;;
        --threshold)
            THRESHOLD="$2"
            shift 2
            ;;
        --stale-mins)
            STALE_MINS="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=true
            DRY_RUN_EXPLICIT=true
            shift
            ;;
        --apply)
            APPLY_MODE=true
            if [ "$DRY_RUN_EXPLICIT" = false ]; then
                DRY_RUN=false
            fi
            shift
            ;;
        --symlink-relocate)
            SYMLINK_RELOCATE=true
            if [ "$DRY_RUN_EXPLICIT" = false ]; then
                DRY_RUN=false
            fi
            shift
            ;;
        --restore)
            RESTORE_PATH="$2"
            shift 2
            ;;
        --verify)
            VERIFY_MODE=true
            shift
            ;;
        --force)
            FORCE_OFFLOAD=true
            shift
            ;;
        --quiet|-q)
            QUIET_MODE=true
            shift
            ;;
        --json-summary)
            JSON_SUMMARY=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo -e "${RED}Unknown argument: $1${RESET}" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$QUIET_MODE" = true ] || [ "$JSON_SUMMARY" = true ]; then
    BOLD=""
    GREEN=""
    RED=""
    YELLOW=""
    CYAN=""
    DIM=""
    RESET=""
fi

if ! [[ "$THRESHOLD" =~ ^[0-9]+$ ]] || [ "$THRESHOLD" -gt 100 ]; then
    echo -e "${RED}Error: --threshold must be an integer percentage 0..100, got '$THRESHOLD'${RESET}" >&2
    exit 2
fi
if ! [[ "$STALE_MINS" =~ ^[0-9]+$ ]]; then
    echo -e "${RED}Error: --stale-mins must be a non-negative integer, got '$STALE_MINS'${RESET}" >&2
    exit 2
fi

if [ "$WORKSPACE_EXPLICIT" = true ] && [ "$TARGET_EXPLICIT" = false ]; then
    TARGET_DIR="${WORKSPACE_DIR}/target"
fi
if [ "$AUX_TARGET_EXPLICIT" = false ]; then
    AUX_TARGET="${AUX_ROOT%/}/hagibis/target"
fi
if [ "$LEDGER_EXPLICIT" = false ]; then
    LEDGER_FILE="${AUX_TARGET%/}/aux_offload_ledger.jsonl"
fi

log_info() {
    if [ "$QUIET_MODE" = true ]; then
        return 0
    fi
    if [ "$JSON_SUMMARY" = true ]; then
        echo -e "  ${CYAN}ℹ${RESET} $*" >&2
    else
        echo -e "  ${CYAN}ℹ${RESET} $*"
    fi
}
log_warn()  { echo -e "  ${YELLOW}⚠${RESET} $*" >&2; }
log_err()   { echo -e "  ${RED}✖${RESET} $*" >&2; }
log_pass() {
    local name="$1"
    local detail="$2"
    PASS_COUNT=$((PASS_COUNT + 1))
    if [ "$QUIET_MODE" = true ]; then
        return 0
    fi
    if [ "$JSON_SUMMARY" = true ]; then
        echo -e "  [${GREEN}${BOLD}PASS${RESET}] ${BOLD}${name}${RESET}" >&2
        echo -e "         ${DIM}↳ ${detail}${RESET}" >&2
    else
        echo -e "  [${GREEN}${BOLD}PASS${RESET}] ${BOLD}${name}${RESET}"
        echo -e "         ${DIM}↳ ${detail}${RESET}"
    fi
}
log_fail() {
    local name="$1"
    local detail="$2"
    FAIL_COUNT=$((FAIL_COUNT + 1))
    echo -e "  [${RED}${BOLD}FAIL${RESET}] ${BOLD}${name}${RESET}" >&2
    echo -e "         ${RED}↳ ${detail}${RESET}" >&2
}

emit_offload_json_summary() {
    local status="$1"
    local root_used_pct="$2"
    local threshold_pct="$3"
    local triggered="$4"
    local candidates="$5"
    local offloaded_count="$6"
    local reclaimed_bytes="$7"
    python3 - "$status" "$root_used_pct" "$threshold_pct" "$triggered" "$candidates" "$offloaded_count" "$reclaimed_bytes" "$AUX_TARGET" "$LEDGER_FILE" "$DRY_RUN" <<'PYEOF'
import json
import sys

(
    status,
    root_pct,
    thresh_pct,
    triggered,
    candidates,
    offloaded,
    reclaimed,
    aux_target,
    ledger_path,
    dry_run,
) = sys.argv[1:]

payload = {
    "status": status,
    "root_usage_pct": int(root_pct),
    "threshold_pct": int(thresh_pct),
    "triggered": triggered.lower() == "true",
    "candidates": int(candidates),
    "offloaded_count": int(offloaded),
    "reclaimed_bytes": int(reclaimed),
    "aux_target": aux_target,
    "ledger_path": ledger_path,
    "dry_run": dry_run.lower() == "true",
}
print(json.dumps(payload))
PYEOF
}

detect_fstype() {
    local path="$1"
    local probe="$path"
    while [ ! -e "$probe" ] && [ "$probe" != "/" ]; do
        probe="$(dirname "$probe")"
    done
    local fstype=""
    if command -v findmnt >/dev/null 2>&1; then
        fstype="$(findmnt -T "$probe" -o FSTYPE -n 2>/dev/null | head -n 1 || true)"
    fi
    if [ -z "$fstype" ]; then
        fstype="$(df -T "$probe" 2>/dev/null | awk 'NR==2 {print $2}' || true)"
    fi
    if [ -z "$fstype" ]; then
        fstype="$(stat -f -c %T "$probe" 2>/dev/null || echo "unknown")"
    fi
    echo "$fstype"
}

detect_mount_info() {
    local path="$1"
    local probe="$path"
    while [ ! -e "$probe" ] && [ "$probe" != "/" ]; do
        probe="$(dirname "$probe")"
    done
    if command -v findmnt >/dev/null 2>&1; then
        findmnt -T "$probe" -o SOURCE,TARGET,FSTYPE,OPTIONS -n 2>/dev/null | head -n 1 || true
    else
        df -PT "$probe" 2>/dev/null | awk 'NR==2 {print $1, $7, $2, "unknown"}' || true
    fi
}

get_root_usage_pct() {
    if [ -n "${HGB_ROOT_USAGE_OVERRIDE:-}" ] && [[ "${HGB_ROOT_USAGE_OVERRIDE}" =~ ^[0-9]+$ ]]; then
        echo "${HGB_ROOT_USAGE_OVERRIDE}"
        return 0
    fi
    df -P / 2>/dev/null | awk 'NR==2 {gsub("%", "", $5); print $5}' || echo "0"
}

# Verify auxiliary media is genuinely mounted read-write and writable.
# Args: $1 = perform_write_probe ("true" or "false")
verify_aux_mounted_and_writable() {
    local do_probe="${1:-false}"

    if [ ! -d "$AUX_ROOT" ]; then
        log_err "Auxiliary root directory does not exist: '$AUX_ROOT'"
        return 1
    fi

    local aux_real
    aux_real="$(readlink -f "$AUX_ROOT" 2>/dev/null || echo "$AUX_ROOT")"

    local mount_target="" mount_fs="" mount_opts=""
    if command -v findmnt >/dev/null 2>&1; then
        mount_target="$(findmnt -T "$aux_real" -o TARGET -n 2>/dev/null | head -n 1 || true)"
        mount_fs="$(findmnt -T "$aux_real" -o FSTYPE -n 2>/dev/null | head -n 1 || true)"
        mount_opts="$(findmnt -T "$aux_real" -o OPTIONS -n 2>/dev/null | head -n 1 || true)"
    else
        mount_target="$(df -P "$aux_real" 2>/dev/null | awk 'NR==2 {print $6}' || true)"
        mount_fs="$(detect_fstype "$aux_real")"
    fi

    if [ -z "$mount_target" ]; then
        log_err "Unable to resolve mountpoint for auxiliary root '$AUX_ROOT'"
        return 1
    fi

    # Guard against unmounted removable media directories under /media or /mnt falling back to '/'
    case "$aux_real" in
        /media/*|/mnt/*)
            if [ "$mount_target" = "/" ] || [ "$mount_target" != "$aux_real" ]; then
                if command -v mountpoint >/dev/null 2>&1; then
                    if ! mountpoint -q "$aux_real"; then
                        log_err "Auxiliary media '$AUX_ROOT' is NOT mounted (resolves to mountpoint '$mount_target'); refusing to offload onto '/'."
                        return 1
                    fi
                else
                    log_err "Auxiliary media '$AUX_ROOT' resolves to '$mount_target' instead of dedicated mountpoint; aborting."
                    return 1
                fi
            fi
            ;;
    esac

    if [ -n "$mount_opts" ]; then
        case ",${mount_opts}," in
            *,ro,*)
                log_err "Auxiliary mount '$mount_target' ($mount_fs) is mounted read-only ($mount_opts)"
                return 1
                ;;
        esac
    fi

    if [ ! -w "$AUX_ROOT" ]; then
        log_err "Auxiliary root '$AUX_ROOT' is not writable by current user ($(id -un))"
        return 1
    fi

    if [ "$do_probe" = true ]; then
        mkdir -p "$AUX_TARGET"
        local probe_file="${AUX_TARGET}/.aux_write_probe.$$.${RANDOM}"
        if ! printf 'HGB_AUX_PROBE_%s\n' "$$" > "$probe_file" 2>/dev/null; then
            rm -f "$probe_file" 2>/dev/null || true
            log_err "Write probe failed inside auxiliary target '$AUX_TARGET'"
            return 1
        fi
        rm -f "$probe_file"
    fi

    log_info "Auxiliary storage verified: aux_root='${AUX_ROOT}' (mount='${mount_target}', fs='${mount_fs}', writable=true)"
    return 0
}

# Hard safety exclusions: never offload active locks, recent fingerprints, or source files.
is_protected_path() {
    local p="$1"
    local base_name
    base_name="$(basename "$p")"

    case "$p" in
        */.git|*/.git/*) return 0 ;;
        */.fingerprint|*/.fingerprint/*) return 0 ;;
    esac

    local aux_root_real aux_target_real p_real
    aux_root_real="$(readlink -f "$AUX_ROOT" 2>/dev/null || echo "$AUX_ROOT")"
    aux_target_real="$(readlink -f "$AUX_TARGET" 2>/dev/null || echo "$AUX_TARGET")"
    p_real="$(readlink -f "$p" 2>/dev/null || echo "$p")"
    case "$p_real" in
        "$aux_target_real"|"$aux_target_real"/*) return 0 ;;
    esac

    case "$base_name" in
        .rustc_info.json|.cargo-lock|.cargo-artifact-lock|.cargo-build-lock|*.lock|CACHEDIR.TAG)
            return 0
            ;;
        Cargo.toml|Cargo.lock)
            return 0
            ;;
        *.rs|*.mojo|*.py|*.sh|*.toml|*.wit|*.md)
            return 0
            ;;
        *.db|*.db-wal|*.db-shm|*.db-journal|*.sqlite|*.sqlite3)
            return 0
            ;;
    esac

    return 1
}

# Returns 0 if the Cargo lock file for a profile appears actively held by another process.
is_cargo_profile_locked() {
    local lock_file="$1"
    if [ ! -e "$lock_file" ]; then
        return 1
    fi
    if ! command -v flock >/dev/null 2>&1; then
        return 1
    fi
    if (
        exec 209<"$lock_file"
        flock -n 209
    ) 2>/dev/null; then
        return 1
    fi
    return 0
}

# Safe path guard before any rm -rf
assert_safe_unlink_target() {
    local target="$1"
    if [ -z "$target" ] || [ "$target" = "/" ] || [ "$target" = "$HOME" ] || \
       [ "$target" = "$WORKSPACE_DIR" ] || [ "$target" = "$TARGET_DIR" ] || \
       [ "$target" = "$AUX_ROOT" ] || [ "$target" = "$AUX_TARGET" ]; then
        log_err "Refusing unsafe unlink of protected root path: '$target'"
        return 1
    fi
    return 0
}

# Build a canonical per-file manifest using real `sha256sum` for any file or directory.
# Outputs JSON metadata to stdout: {is_dir, file_count, total_bytes, manifest_sha256, files: [{rel_path, sha256, bytes, mode}]}
compute_tree_sha256_manifest() {
    local src_path="$1"
    python3 - "$src_path" <<'PYEOF'
import hashlib
import json
import os
import stat
import subprocess
import sys

src = sys.argv[1]
if not os.path.exists(src):
    sys.stderr.write(f"Source path missing: {src}\n")
    sys.exit(1)

is_dir = os.path.isdir(src) and not os.path.islink(src)
file_entries = []

if not is_dir:
    st = os.stat(src)
    out = subprocess.check_output(["sha256sum", src], text=True)
    digest = out.split()[0]
    mode = f"{stat.S_IMODE(st.st_mode):04o}"
    file_entries.append({
        "rel_path": os.path.basename(src),
        "sha256": digest,
        "bytes": st.st_size,
        "mode": mode,
    })
else:
    abs_list = []
    for root, dirs, files in os.walk(src):
        dirs.sort()
        files.sort()
        for fn in files:
            full = os.path.join(root, fn)
            if os.path.islink(full):
                continue
            abs_list.append(full)
    abs_list.sort(key=lambda p: os.path.relpath(p, src))
    # Batch through sha256sum
    if abs_list:
        proc = subprocess.run(["sha256sum", *abs_list], capture_output=True, text=True, check=True)
        lines = proc.stdout.splitlines()
        if len(lines) != len(abs_list):
            raise RuntimeError("sha256sum output count mismatch")
        for full, line in zip(abs_list, lines):
            digest = line.split()[0]
            st = os.stat(full)
            rel = os.path.relpath(full, src).replace(os.sep, "/")
            mode = f"{stat.S_IMODE(st.st_mode):04o}"
            file_entries.append({
                "rel_path": rel,
                "sha256": digest,
                "bytes": st.st_size,
                "mode": mode,
            })

manifest_lines = [f"{e['sha256']}  {e['rel_path']}  {e['bytes']}" for e in file_entries]
manifest_payload = ("\n".join(manifest_lines) + ("\n" if manifest_lines else "")).encode("utf-8")
manifest_sha256 = hashlib.sha256(manifest_payload).hexdigest()

result = {
    "is_dir": is_dir,
    "file_count": len(file_entries),
    "total_bytes": sum(e["bytes"] for e in file_entries),
    "manifest_sha256": manifest_sha256,
    "files": file_entries,
}
print(json.dumps(result))
PYEOF
}

# Verify every file inside `candidate_dir_or_file` matches the JSON manifest produced by `compute_tree_sha256_manifest`.
verify_tree_against_manifest() {
    local target_path="$1"
    local manifest_json="$2"
    python3 - "$target_path" "$manifest_json" <<'PYEOF'
import hashlib
import json
import os
import subprocess
import sys

target_path = sys.argv[1]
expected = json.loads(sys.argv[2])

if not os.path.exists(target_path):
    sys.stderr.write(f"Verification target missing: {target_path}\n")
    sys.exit(1)

expected_files = expected.get("files", [])
is_dir = expected.get("is_dir", expected.get("kind") == "dir")

actual_entries = []
if not is_dir:
    st = os.stat(target_path)
    out = subprocess.check_output(["sha256sum", target_path], text=True)
    digest = out.split()[0]
    actual_entries.append({
        "rel_path": os.path.basename(target_path),
        "sha256": digest,
        "bytes": st.st_size,
    })
else:
    abs_list = []
    for root, dirs, files in os.walk(target_path):
        dirs.sort()
        files.sort()
        for fn in files:
            full = os.path.join(root, fn)
            if os.path.islink(full):
                continue
            abs_list.append(full)
    abs_list.sort(key=lambda p: os.path.relpath(p, target_path))
    if abs_list:
        proc = subprocess.run(["sha256sum", *abs_list], capture_output=True, text=True, check=True)
        lines = proc.stdout.splitlines()
        if len(lines) != len(abs_list):
            sys.stderr.write("sha256sum line count mismatch\n")
            sys.exit(1)
        for full, line in zip(abs_list, lines):
            digest = line.split()[0]
            st = os.stat(full)
            rel = os.path.relpath(full, target_path).replace(os.sep, "/")
            actual_entries.append({
                "rel_path": rel,
                "sha256": digest,
                "bytes": st.st_size,
            })

if len(actual_entries) != len(expected_files):
    sys.stderr.write(f"File count mismatch: expected {len(expected_files)}, got {len(actual_entries)}\n")
    sys.exit(1)

for exp, act in zip(expected_files, actual_entries):
    if exp["rel_path"] != act["rel_path"] or exp["sha256"] != act["sha256"] or exp["bytes"] != act["bytes"]:
        sys.stderr.write(f"Integrity mismatch at {exp['rel_path']}: expected {exp}, got {act}\n")
        sys.exit(1)

manifest_lines = [f"{e['sha256']}  {e['rel_path']}  {e['bytes']}" for e in actual_entries]
manifest_payload = ("\n".join(manifest_lines) + ("\n" if manifest_lines else "")).encode("utf-8")
actual_manifest_sha = hashlib.sha256(manifest_payload).hexdigest()
if actual_manifest_sha != expected["manifest_sha256"]:
    sys.stderr.write("Overall manifest SHA256 mismatch\n")
    sys.exit(1)
PYEOF
}

# Atomically write sidecar `.meta.json` and append JSONL record to LEDGER_FILE under flock.
append_ledger_and_sidecar() {
    local entry_json="$1"
    local sidecar_path="$2"
    local ledger_path="$3"

    python3 - "$entry_json" "$sidecar_path" "$ledger_path" <<'PYEOF'
import fcntl
import json
import os
import sys

entry = json.loads(sys.argv[1])
sidecar_path = sys.argv[2]
ledger_path = sys.argv[3]

if sidecar_path:
    os.makedirs(os.path.dirname(os.path.abspath(sidecar_path)), exist_ok=True)
    tmp_sidecar = f"{sidecar_path}.tmp.{os.getpid()}"
    with open(tmp_sidecar, "w", encoding="utf-8") as sfh:
        json.dump(entry, sfh, indent=2)
        sfh.write("\n")
        sfh.flush()
        os.fsync(sfh.fileno())
    os.replace(tmp_sidecar, sidecar_path)

os.makedirs(os.path.dirname(os.path.abspath(ledger_path)), exist_ok=True)
lock_path = f"{ledger_path}.lock"
with open(lock_path, "w", encoding="utf-8") as lock_fh:
    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
    try:
        with open(ledger_path, "a", encoding="utf-8") as lfh:
            lfh.write(json.dumps(entry) + "\n")
            lfh.flush()
            os.fsync(lfh.fileno())
    finally:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
PYEOF
}

# Discover offloadable artifacts (emitting "<category>|<kind>|<path>" lines, NUL-delimited).
# kind is "dir" or "file"
discover_candidates() {
    local now_secs stale_secs
    now_secs="$(date +%s)"
    stale_secs="$((STALE_MINS * 60))"

    local -A seen=()

    emit_candidate() {
        local category="$1"
        local kind="$2"
        local cand="$3"
        if [ ! -e "$cand" ] || [ -L "$cand" ]; then
            return 0
        fi
        if is_protected_path "$cand"; then
            return 0
        fi
        local real_p
        real_p="$(readlink -f "$cand" 2>/dev/null || echo "$cand")"
        if [ -n "${seen[$real_p]+x}" ]; then
            return 0
        fi
        seen["$real_p"]=1
        printf '%s|%s|%s\0' "$category" "$kind" "$cand"
    }

    if [ -d "$TARGET_DIR" ]; then
        local debug_locked=false
        local release_locked=false
        if is_cargo_profile_locked "${TARGET_DIR}/debug/.cargo-lock"; then
            debug_locked=true
            log_warn "Active Cargo lock detected at ${TARGET_DIR}/debug/.cargo-lock; skipping debug/build/*/out."
        fi
        if is_cargo_profile_locked "${TARGET_DIR}/release/.cargo-lock"; then
            release_locked=true
            log_warn "Active Cargo lock detected at ${TARGET_DIR}/release/.cargo-lock; skipping release/build/*/out."
        fi

        if [ "$release_locked" = false ] && [ -d "${TARGET_DIR}/release/build" ]; then
            while IFS= read -r -d '' d; do
                if [ -n "$(find "$d" -type f -print -quit 2>/dev/null || true)" ]; then
                    emit_candidate "cargo_release_build_out" "dir" "$d"
                fi
            done < <(find "${TARGET_DIR}/release/build" -mindepth 2 -maxdepth 2 -type d -name "out" -print0 2>/dev/null)
        fi

        if [ "$debug_locked" = false ] && [ -d "${TARGET_DIR}/debug/build" ]; then
            while IFS= read -r -d '' d; do
                if [ -n "$(find "$d" -type f -print -quit 2>/dev/null || true)" ]; then
                    emit_candidate "cargo_debug_build_out" "dir" "$d"
                fi
            done < <(find "${TARGET_DIR}/debug/build" -mindepth 2 -maxdepth 2 -type d -name "out" -print0 2>/dev/null)
        fi

        if [ -d "${TARGET_DIR}/doc" ] && [ ! -L "${TARGET_DIR}/doc" ]; then
            if [ -n "$(find "${TARGET_DIR}/doc" -type f -print -quit 2>/dev/null || true)" ]; then
                emit_candidate "cargo_target_doc" "dir" "${TARGET_DIR}/doc"
            fi
        fi

        # Stale PGO profiles and stale build cache archives in TARGET_DIR
        while IFS= read -r -d '' f; do
            local mtime_secs age_secs
            mtime_secs="$(stat -c %Y "$f" 2>/dev/null || echo "$now_secs")"
            age_secs="$((now_secs - mtime_secs))"
            if [ "$age_secs" -ge "$stale_secs" ]; then
                case "$(basename "$f")" in
                    *.profraw|*.profdata) emit_candidate "pgo_profiles" "file" "$f" ;;
                    *) emit_candidate "build_cache_archives" "file" "$f" ;;
                esac
            fi
        done < <(find "$TARGET_DIR" \( -path '*/.fingerprint' -o -path '*/incremental' -o -path '*/.git' -o -path '*/build' \) -prune -o -type f \( -name '*.profraw' -o -name '*.profdata' -o -name '*.tar.zst' -o -name '*.tar.gz' -o -name '*.tgz' -o -name '*.tar.xz' -o -name '*.tar' \) -print0 2>/dev/null)
    fi

    if [ -d "$WORKSPACE_DIR" ]; then
        local snap_dir="${WORKSPACE_DIR}/skills/vector-lancedb/failing_ast_snapshots"
        if [ -d "$snap_dir" ] && [ ! -L "$snap_dir" ]; then
            if [ -n "$(find "$snap_dir" -type f -print -quit 2>/dev/null || true)" ]; then
                emit_candidate "failing_ast_snapshots" "dir" "$snap_dir"
            fi
        fi

        # LanceDB vector datasets (*.lance directories or files), excluding target/ and .git/
        while IFS= read -r -d '' lance_item; do
            if [ -d "$lance_item" ]; then
                if [ -n "$(find "$lance_item" -type f -print -quit 2>/dev/null || true)" ]; then
                    emit_candidate "lancedb_vectors" "dir" "$lance_item"
                fi
            elif [ -f "$lance_item" ]; then
                emit_candidate "lancedb_vectors" "file" "$lance_item"
            fi
        done < <(find -P "$WORKSPACE_DIR" \( -path '*/.git' -o -path "${WORKSPACE_DIR}/target" \) -prune -o -name '*.lance' -print0 2>/dev/null)

        # Stale PGO profiles and cache archives under WORKSPACE_DIR (excluding target symlink and .git)
        while IFS= read -r -d '' f; do
            local mtime_secs age_secs
            mtime_secs="$(stat -c %Y "$f" 2>/dev/null || echo "$now_secs")"
            age_secs="$((now_secs - mtime_secs))"
            if [ "$age_secs" -ge "$stale_secs" ]; then
                case "$(basename "$f")" in
                    *.profraw|*.profdata) emit_candidate "pgo_profiles" "file" "$f" ;;
                    *) emit_candidate "build_cache_archives" "file" "$f" ;;
                esac
            fi
        done < <(find -P "$WORKSPACE_DIR" \( -path '*/.git' -o -path "${WORKSPACE_DIR}/target" -o -path "${AUX_TARGET}" \) -prune -o -type f \( -name '*.profraw' -o -name '*.profdata' -o -name '*.tar.zst' -o -name '*.tar.gz' -o -name '*.tgz' -o -name '*.tar.xz' -o -name '*.tar' \) -print0 2>/dev/null)
    fi
}

compute_rel_subpath() {
    local orig_path="$1"
    local orig_real target_real ws_real
    orig_real="$(readlink -f "$orig_path" 2>/dev/null || echo "$orig_path")"
    target_real="$(readlink -f "$TARGET_DIR" 2>/dev/null || echo "$TARGET_DIR")"
    ws_real="$(readlink -f "$WORKSPACE_DIR" 2>/dev/null || echo "$WORKSPACE_DIR")"

    case "$orig_real" in
        "${target_real}/"*)
            printf 'target/%s' "${orig_real#${target_real}/}"
            ;;
        "${ws_real}/"*)
            printf '%s' "${orig_real#${ws_real}/}"
            ;;
        *)
            printf 'external/%s' "$(basename "$orig_real")"
            ;;
    esac
}

offload_via_archive() {
    local category="$1"
    local kind="$2"
    local orig_path="$3"

    assert_safe_unlink_target "$orig_path"

    local manifest_json file_count total_bytes manifest_sha256
    manifest_json="$(compute_tree_sha256_manifest "$orig_path")"
    file_count="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["file_count"])' "$manifest_json")"
    total_bytes="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["total_bytes"])' "$manifest_json")"
    manifest_sha256="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["manifest_sha256"])' "$manifest_json")"

    if [ "$file_count" -eq 0 ]; then
        log_warn "Skipping empty directory '$orig_path'"
        return 0
    fi

    local path_sha256 asset_id archive_dir codec ext tmp_archive final_archive
    path_sha256="$(printf '%s' "$orig_path" | sha256sum | awk '{print $1}')"
    asset_id="${manifest_sha256:0:16}_${path_sha256:0:8}"
    archive_dir="${AUX_TARGET}/archives/${category}"
    mkdir -p "$archive_dir"

    local parent_dir base_name
    parent_dir="$(dirname "$orig_path")"
    base_name="$(basename "$orig_path")"

    if command -v zstd >/dev/null 2>&1; then
        codec="zstd"
        ext="tar.zst"
        tmp_archive="${archive_dir}/.${asset_id}.tmp.$$.${RANDOM}.${ext}"
        final_archive="${archive_dir}/${asset_id}.${ext}"
        tar -C "$parent_dir" -cf - "$base_name" | zstd -q -T0 -3 -o "$tmp_archive"
    else
        codec="gzip"
        ext="tar.gz"
        tmp_archive="${archive_dir}/.${asset_id}.tmp.$$.${RANDOM}.${ext}"
        final_archive="${archive_dir}/${asset_id}.${ext}"
        tar -C "$parent_dir" -czf "$tmp_archive" "$base_name"
    fi

    # Mandatory end-to-end decompression & per-file sha256sum verification BEFORE unlinking source
    local verify_dir="${AUX_TARGET}/.verify_tmp.$$.${RANDOM}"
    mkdir -p "$verify_dir"
    if [ "$codec" = "zstd" ]; then
        zstd -dc "$tmp_archive" | tar -C "$verify_dir" -xf -
    else
        tar -C "$verify_dir" -xzf "$tmp_archive"
    fi

    if ! verify_tree_against_manifest "${verify_dir}/${base_name}" "$manifest_json"; then
        rm -rf "$verify_dir" "$tmp_archive"
        log_err "Archive SHA256 verification failed for '$orig_path'; source preserved untouched."
        return 1
    fi
    rm -rf "$verify_dir"

    local archive_sha256 comp_bytes
    archive_sha256="$(sha256sum "$tmp_archive" | awk '{print $1}')"
    mv -f "$tmp_archive" "$final_archive"
    printf '%s  %s\n' "$archive_sha256" "$(basename "$final_archive")" > "${final_archive}.sha256"
    comp_bytes="$(stat -c %s "$final_archive")"

    local meta_dir="${AUX_TARGET}/metadata"
    local sidecar_path="${meta_dir}/${asset_id}.meta.json"
    local rel_subpath now_secs
    rel_subpath="$(compute_rel_subpath "$orig_path")"
    now_secs="$(date +%s)"

    local entry_json
    entry_json="$(python3 - "$asset_id" "$orig_path" "$rel_subpath" "$category" "$kind" "$codec" "$final_archive" "$archive_sha256" "$comp_bytes" "$now_secs" "$manifest_json" "$sidecar_path" <<'PYEOF'
import json
import os
import sys

(
    asset_id,
    orig_path,
    rel_subpath,
    category,
    kind,
    codec,
    final_archive,
    archive_sha256,
    comp_bytes,
    now_secs,
    manifest_json,
    sidecar_path,
) = sys.argv[1:]

manifest = json.loads(manifest_json)
entry = {
    "asset_id": asset_id,
    "mode": "ARCHIVE",
    "status": "OFFLOADED",
    "category": category,
    "kind": kind,
    "is_dir": manifest["is_dir"],
    "original_path": orig_path,
    "original_realpath": os.path.realpath(orig_path),
    "relative_subpath": rel_subpath,
    "codec": codec,
    "archive_path": final_archive,
    "archive_sha256": archive_sha256,
    "compressed_bytes": int(comp_bytes),
    "original_bytes": manifest["total_bytes"],
    "file_count": manifest["file_count"],
    "manifest_sha256": manifest["manifest_sha256"],
    "files": manifest["files"],
    "sidecar_meta_path": sidecar_path,
    "timestamp_secs": int(now_secs),
}
print(json.dumps(entry))
PYEOF
)"

    append_ledger_and_sidecar "$entry_json" "$sidecar_path" "$LEDGER_FILE"

    # Unlink source only after verified archive + atomic ledger commit
    rm -rf "$orig_path"

    # Keep Cargo target directory consistent: if OUT_DIR was archived & unlinked,
    # drop the matching .fingerprint/<pkg-hash> entry so Cargo regenerates OUT_DIR cleanly.
    if [ "$category" = "cargo_debug_build_out" ] || [ "$category" = "cargo_release_build_out" ]; then
        local pkg_build_dir profile_dir fp_dir
        pkg_build_dir="$(dirname "$orig_path")"
        profile_dir="$(dirname "$(dirname "$pkg_build_dir")")"
        fp_dir="${profile_dir}/.fingerprint/$(basename "$pkg_build_dir")"
        if [ -d "$fp_dir" ]; then
            rm -rf "$fp_dir"
        fi
    fi

    log_info "Archived [${category}] '${orig_path}' (${total_bytes}B -> ${comp_bytes}B ${codec}, sha256=${manifest_sha256:0:12}...) -> '${final_archive}'"
    return 0
}

offload_via_symlink_relocate() {
    local category="$1"
    local kind="$2"
    local orig_path="$3"

    if [ "$kind" != "dir" ]; then
        # Standalone stale files (e.g. .profraw/.profdata) are archived cleanly
        offload_via_archive "$category" "$kind" "$orig_path"
        return $?
    fi

    assert_safe_unlink_target "$orig_path"

    local manifest_json file_count total_bytes manifest_sha256
    manifest_json="$(compute_tree_sha256_manifest "$orig_path")"
    file_count="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["file_count"])' "$manifest_json")"
    total_bytes="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["total_bytes"])' "$manifest_json")"
    manifest_sha256="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["manifest_sha256"])' "$manifest_json")"

    if [ "$file_count" -eq 0 ]; then
        log_warn "Skipping empty directory '$orig_path'"
        return 0
    fi

    local rel_subpath path_sha256 asset_id staging_dir final_dest
    rel_subpath="$(compute_rel_subpath "$orig_path")"
    path_sha256="$(printf '%s' "$orig_path" | sha256sum | awk '{print $1}')"
    asset_id="${manifest_sha256:0:16}_${path_sha256:0:8}"

    final_dest="${AUX_TARGET}/relocated/${rel_subpath}"
    staging_dir="${AUX_TARGET}/.relocate_stage.$$.${RANDOM}"
    mkdir -p "$staging_dir" "$(dirname "$final_dest")"

    # Copy subtree preserving content & timestamps cleanly across both ext4 and VFAT
    if command -v rsync >/dev/null 2>&1; then
        rsync -rtO --no-perms --no-owner --no-group "${orig_path}/" "${staging_dir}/"
    else
        cp -r "${orig_path}/." "${staging_dir}/"
    fi

    # Mandatory per-file sha256sum verification on auxiliary destination BEFORE touching source
    if ! verify_tree_against_manifest "$staging_dir" "$manifest_json"; then
        rm -rf "$staging_dir"
        log_err "Symlink-relocate SHA256 verification failed for '$orig_path'; source preserved untouched."
        return 1
    fi

    if [ -e "$final_dest" ] || [ -L "$final_dest" ]; then
        rm -rf "$final_dest"
    fi
    mv "$staging_dir" "$final_dest"

    local meta_dir="${AUX_TARGET}/metadata"
    local sidecar_path="${meta_dir}/${asset_id}.meta.json"
    local now_secs
    now_secs="$(date +%s)"

    local entry_json
    entry_json="$(python3 - "$asset_id" "$orig_path" "$rel_subpath" "$category" "$kind" "$final_dest" "$now_secs" "$manifest_json" "$sidecar_path" <<'PYEOF'
import json
import os
import sys

(
    asset_id,
    orig_path,
    rel_subpath,
    category,
    kind,
    final_dest,
    now_secs,
    manifest_json,
    sidecar_path,
) = sys.argv[1:]

manifest = json.loads(manifest_json)
entry = {
    "asset_id": asset_id,
    "mode": "SYMLINK_RELOCATE",
    "status": "OFFLOADED",
    "category": category,
    "kind": kind,
    "is_dir": manifest["is_dir"],
    "original_path": orig_path,
    "original_realpath": os.path.realpath(orig_path),
    "relative_subpath": rel_subpath,
    "relocated_path": final_dest,
    "original_bytes": manifest["total_bytes"],
    "file_count": manifest["file_count"],
    "manifest_sha256": manifest["manifest_sha256"],
    "files": manifest["files"],
    "sidecar_meta_path": sidecar_path,
    "timestamp_secs": int(now_secs),
}
print(json.dumps(entry))
PYEOF
)"

    # Atomic swap of source directory -> POSIX symlink pointing to final_dest
    local backup_orig="${orig_path}.offload_backup.$$.${RANDOM}"
    mv "$orig_path" "$backup_orig"
    if ln -s "$final_dest" "$orig_path"; then
        local resolved_link resolved_dest
        resolved_link="$(readlink -f "$orig_path" 2>/dev/null || true)"
        resolved_dest="$(readlink -f "$final_dest" 2>/dev/null || true)"
        if [ -L "$orig_path" ] && [ -n "$resolved_link" ] && [ "$resolved_link" = "$resolved_dest" ]; then
            append_ledger_and_sidecar "$entry_json" "$sidecar_path" "$LEDGER_FILE"
            rm -rf "$backup_orig"
            log_info "Symlink-relocated [${category}] '${orig_path}' (${total_bytes}B, ${file_count} files, sha256=${manifest_sha256:0:12}...) -> '${final_dest}'"
            return 0
        fi
        rm -f "$orig_path"
    fi

    mv "$backup_orig" "$orig_path"
    rm -rf "$final_dest"
    log_err "Failed to create verified POSIX symlink '${orig_path}' -> '${final_dest}'; rolled back."
    return 1
}

run_offload() {
    local root_used_pct
    root_used_pct="$(get_root_usage_pct)"
    if ! [[ "$root_used_pct" =~ ^[0-9]+$ ]]; then
        root_used_pct=0
    fi

    local mode_label="ARCHIVE"
    if [ "$SYMLINK_RELOCATE" = true ]; then
        mode_label="SYMLINK_RELOCATE"
    fi

    if [ "$QUIET_MODE" != true ]; then
        if [ "$JSON_SUMMARY" = true ]; then
            {
                echo -e "${CYAN}${BOLD}╔═══════════════════════════════════════════════════════════════════════════╗${RESET}"
                echo -e "${CYAN}${BOLD}║   HAGIBIS AUXILIARY ARTIFACT OFFLOAD & TIERING (${mode_label})              ║${RESET}"
                echo -e "${CYAN}${BOLD}╚═══════════════════════════════════════════════════════════════════════════╝${RESET}"
            } >&2
        else
            echo -e "${CYAN}${BOLD}╔═══════════════════════════════════════════════════════════════════════════╗${RESET}"
            echo -e "${CYAN}${BOLD}║   HAGIBIS AUXILIARY ARTIFACT OFFLOAD & TIERING (${mode_label})              ║${RESET}"
            echo -e "${CYAN}${BOLD}╚═══════════════════════════════════════════════════════════════════════════╝${RESET}"
        fi
    fi
    log_info "Workspace:   ${WORKSPACE_DIR}"
    log_info "Target Dir:  ${TARGET_DIR}"
    log_info "Aux Root:    ${AUX_ROOT}"
    log_info "Aux Target:  ${AUX_TARGET}"
    log_info "Ledger:      ${LEDGER_FILE}"
    log_info "Disk Usage:  '/'=${root_used_pct}% (threshold=${THRESHOLD}%, stale_mins=${STALE_MINS}, dry_run=${DRY_RUN}, force=${FORCE_OFFLOAD})"

    local do_probe=true
    if [ "$DRY_RUN" = true ]; then
        do_probe=false
    fi
    if ! verify_aux_mounted_and_writable "$do_probe"; then
        if [ "$JSON_SUMMARY" = true ]; then
            emit_offload_json_summary "error" "$root_used_pct" "$THRESHOLD" "false" "0" "0" "0"
        fi
        return 1
    fi

    if [ "$root_used_pct" -lt "$THRESHOLD" ] && [ "$FORCE_OFFLOAD" = false ]; then
        log_info "Root '/' usage (${root_used_pct}%) is below threshold (${THRESHOLD}%); no offload triggered."
        if [ "$JSON_SUMMARY" = true ]; then
            emit_offload_json_summary "ok" "$root_used_pct" "$THRESHOLD" "false" "0" "0" "0"
        fi
        return 0
    fi

    local candidate_count=0
    local processed_count=0
    local total_reclaimed=0
    local estimated_reclaimed=0

    while IFS= read -r -d '' record; do
        local category kind cand_path
        IFS='|' read -r category kind cand_path <<< "$record"
        if [ -z "${category:-}" ] || [ -z "${kind:-}" ] || [ -z "${cand_path:-}" ]; then
            continue
        fi
        candidate_count=$((candidate_count + 1))

        local bytes=0
        if [ "$kind" = "dir" ]; then
            bytes="$(du -sb "$cand_path" 2>/dev/null | awk '{print $1}' || echo 0)"
        else
            bytes="$(stat -c %s "$cand_path" 2>/dev/null || echo 0)"
        fi

        if [ "$DRY_RUN" = true ]; then
            local dest_preview
            if [ "$SYMLINK_RELOCATE" = true ] && [ "$kind" = "dir" ]; then
                dest_preview="${AUX_TARGET}/relocated/$(compute_rel_subpath "$cand_path")"
                log_info "[dry-run] Would symlink-relocate [${category}] '${cand_path}' (${bytes}B) -> '${dest_preview}'"
            else
                dest_preview="${AUX_TARGET}/archives/${category}/"
                log_info "[dry-run] Would archive [${category}] '${cand_path}' (${bytes}B) -> '${dest_preview}'"
            fi
            estimated_reclaimed=$((estimated_reclaimed + bytes))
            continue
        fi

        if [ "$SYMLINK_RELOCATE" = true ]; then
            if ! offload_via_symlink_relocate "$category" "$kind" "$cand_path"; then
                if [ "$JSON_SUMMARY" = true ]; then
                    emit_offload_json_summary "error" "$root_used_pct" "$THRESHOLD" "true" "$candidate_count" "$processed_count" "$total_reclaimed"
                fi
                return 1
            fi
        else
            if ! offload_via_archive "$category" "$kind" "$cand_path"; then
                if [ "$JSON_SUMMARY" = true ]; then
                    emit_offload_json_summary "error" "$root_used_pct" "$THRESHOLD" "true" "$candidate_count" "$processed_count" "$total_reclaimed"
                fi
                return 1
            fi
        fi
        processed_count=$((processed_count + 1))
        total_reclaimed=$((total_reclaimed + bytes))
    done < <(discover_candidates)

    if [ "$DRY_RUN" = true ]; then
        log_info "Dry-run summary: candidates=${candidate_count}, estimated_offload_bytes=${estimated_reclaimed}"
    else
        log_info "Offload summary: candidates=${candidate_count}, offloaded=${processed_count}, reclaimed_bytes=${total_reclaimed}"
    fi
    if [ "$JSON_SUMMARY" = true ]; then
        emit_offload_json_summary "ok" "$root_used_pct" "$THRESHOLD" "true" "$candidate_count" "$processed_count" "$total_reclaimed"
    fi
    return 0
}

run_restore() {
    local query_path="$1"

    if ! verify_aux_mounted_and_writable false; then
        return 1
    fi
    if [ ! -f "$LEDGER_FILE" ]; then
        log_err "Ledger file not found at '$LEDGER_FILE'"
        return 1
    fi

    local lookup_json
    if ! lookup_json="$(python3 - "$LEDGER_FILE" "$query_path" <<'PYEOF'
import json
import os
import sys

ledger_path, query = sys.argv[1], sys.argv[2]
query_norm = os.path.normpath(query)
query_real = os.path.realpath(query)

latest_by_orig = {}
with open(ledger_path, "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        orig = os.path.normpath(rec.get("original_path", ""))
        latest_by_orig[orig] = rec

matched = None
for orig, rec in latest_by_orig.items():
    orig_real = rec.get("original_realpath", "")
    if orig == query_norm or (orig_real and os.path.normpath(orig_real) == query_norm) or os.path.realpath(orig) == query_real:
        matched = rec
        break

if matched is None:
    sys.stderr.write(f"No ledger entry matching '{query}'\n")
    sys.exit(3)

if matched.get("status") != "OFFLOADED":
    sys.stderr.write(f"Latest status for '{query}' is '{matched.get('status')}', expected 'OFFLOADED'\n")
    sys.exit(4)

print(json.dumps(matched))
PYEOF
)"; then
        log_err "Failed to locate OFFLOADED ledger record for '$query_path'"
        return 1
    fi

    local asset_id mode orig_path kind sidecar_meta
    asset_id="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["asset_id"])' "$lookup_json")"
    mode="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["mode"])' "$lookup_json")"
    orig_path="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["original_path"])' "$lookup_json")"
    kind="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["kind"])' "$lookup_json")"
    sidecar_meta="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("sidecar_meta_path",""))' "$lookup_json")"

    # Load full file manifest (prefer sidecar if present, else ledger record)
    local manifest_json="$lookup_json"
    if [ -n "$sidecar_meta" ] && [ -f "$sidecar_meta" ]; then
        manifest_json="$(cat "$sidecar_meta")"
    fi

    local parent_dir base_name restore_stage
    parent_dir="$(dirname "$orig_path")"
    base_name="$(basename "$orig_path")"
    mkdir -p "$parent_dir"
    restore_stage="${parent_dir}/.${base_name}.restore_stage.$$.${RANDOM}"

    if [ "$mode" = "ARCHIVE" ]; then
        if [ -e "$orig_path" ] || [ -L "$orig_path" ]; then
            log_err "Cannot restore archive to '$orig_path': destination already exists"
            return 1
        fi
        local archive_path expected_archive_sha codec actual_archive_sha
        archive_path="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["archive_path"])' "$lookup_json")"
        expected_archive_sha="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["archive_sha256"])' "$lookup_json")"
        codec="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["codec"])' "$lookup_json")"

        if [ ! -f "$archive_path" ]; then
            log_err "Archive missing at '$archive_path'"
            return 1
        fi
        actual_archive_sha="$(sha256sum "$archive_path" | awk '{print $1}')"
        if [ "$actual_archive_sha" != "$expected_archive_sha" ]; then
            log_err "Archive SHA256 mismatch for '$archive_path' (expected $expected_archive_sha, got $actual_archive_sha)"
            return 1
        fi

        mkdir -p "$restore_stage"
        if [ "$codec" = "zstd" ]; then
            zstd -dc "$archive_path" | tar -C "$restore_stage" -xf -
        elif [ "$codec" = "gzip" ]; then
            tar -C "$restore_stage" -xzf "$archive_path"
        else
            rm -rf "$restore_stage"
            log_err "Unsupported archive codec '$codec'"
            return 1
        fi

        local extracted_target="${restore_stage}/${base_name}"
        if ! verify_tree_against_manifest "$extracted_target" "$manifest_json"; then
            rm -rf "$restore_stage"
            log_err "Restored payload SHA256 verification failed for '$orig_path'"
            return 1
        fi

        mv "$extracted_target" "$orig_path"
        rm -rf "$restore_stage"

    elif [ "$mode" = "SYMLINK_RELOCATE" ]; then
        local relocated_path
        relocated_path="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["relocated_path"])' "$lookup_json")"
        if [ ! -e "$relocated_path" ]; then
            log_err "Relocated source missing at '$relocated_path'"
            return 1
        fi
        if [ -e "$orig_path" ] && [ ! -L "$orig_path" ]; then
            log_err "Destination '$orig_path' exists as a non-symlink; refusing to overwrite during symlink restore"
            return 1
        fi

        if ! verify_tree_against_manifest "$relocated_path" "$manifest_json"; then
            log_err "Auxiliary subtree SHA256 mismatch at '$relocated_path'"
            return 1
        fi

        mkdir -p "$restore_stage"
        if command -v rsync >/dev/null 2>&1; then
            rsync -rtO "${relocated_path}/" "${restore_stage}/"
        else
            cp -r "${relocated_path}/." "${restore_stage}/"
        fi

        # Restore original POSIX file modes (e.g. 0444 snapshot receipts)
        python3 - "$restore_stage" "$manifest_json" <<'PYEOF'
import json
import os
import sys

root_dir = sys.argv[1]
manifest = json.loads(sys.argv[2])
for entry in manifest.get("files", []):
    rel = entry["rel_path"]
    mode_str = entry.get("mode")
    if mode_str:
        full = os.path.join(root_dir, rel)
        if os.path.exists(full):
            os.chmod(full, int(mode_str, 8))
PYEOF

        if ! verify_tree_against_manifest "$restore_stage" "$manifest_json"; then
            rm -rf "$restore_stage"
            log_err "Staged restored tree SHA256 verification failed for '$orig_path'"
            return 1
        fi

        if [ -L "$orig_path" ]; then
            rm -f "$orig_path"
        fi
        mv "$restore_stage" "$orig_path"
        rm -rf "$relocated_path"
    else
        log_err "Unknown offload mode '$mode' in ledger"
        return 1
    fi

    local now_secs restore_entry
    now_secs="$(date +%s)"
    restore_entry="$(python3 - "$lookup_json" "$now_secs" <<'PYEOF'
import json
import os
import sys

rec = json.loads(sys.argv[1])
ts = int(sys.argv[2])
out = dict(rec)
out["status"] = "RESTORED"
out["restored_at_secs"] = ts
out["original_realpath"] = os.path.realpath(rec["original_path"])
print(json.dumps(out))
PYEOF
)"
    append_ledger_and_sidecar "$restore_entry" "$sidecar_meta" "$LEDGER_FILE"
    log_info "Restored [${mode}] '${orig_path}' with full SHA256 verification."
    return 0
}

run_verify() {
    PASS_COUNT=0
    FAIL_COUNT=0

    if [ "$QUIET_MODE" != true ]; then
        if [ "$JSON_SUMMARY" = true ]; then
            {
                echo -e "${CYAN}${BOLD}╔═══════════════════════════════════════════════════════════════════════════╗${RESET}"
                echo -e "${CYAN}${BOLD}║   HAGIBIS AUXILIARY OFFLOAD & LEDGER VERIFICATION                         ║${RESET}"
                echo -e "${CYAN}${BOLD}╚═══════════════════════════════════════════════════════════════════════════╝${RESET}"
            } >&2
        else
            echo -e "${CYAN}${BOLD}╔═══════════════════════════════════════════════════════════════════════════╗${RESET}"
            echo -e "${CYAN}${BOLD}║   HAGIBIS AUXILIARY OFFLOAD & LEDGER VERIFICATION                         ║${RESET}"
            echo -e "${CYAN}${BOLD}╚═══════════════════════════════════════════════════════════════════════════╝${RESET}"
        fi
    fi

    # 1. Verify root usage telemetry & aux mount
    local root_pct
    root_pct="$(get_root_usage_pct)"
    if verify_aux_mounted_and_writable true; then
        log_pass "Aux Mount & Writability" "'/'=${root_pct}%, aux_root='${AUX_ROOT}', aux_target='${AUX_TARGET}' writable"
    else
        log_fail "Aux Mount & Writability" "Auxiliary root '${AUX_ROOT}' failed mount/writability check"
        if [ "$JSON_SUMMARY" = true ]; then
            emit_offload_json_summary "error" "$root_pct" "$THRESHOLD" "false" "0" "0" "0"
        fi
        return 1
    fi

    # 2. Verify ledger entries & sha256sum integrity
    if [ ! -f "$LEDGER_FILE" ]; then
        log_pass "Offload Ledger" "No offload ledger yet at '${LEDGER_FILE}' (clean initial state)"
        if [ "$JSON_SUMMARY" = true ]; then
            emit_offload_json_summary "ok" "$root_pct" "$THRESHOLD" "false" "0" "0" "0"
        fi
        return 0
    fi

    local verify_py_out
    if verify_py_out="$(python3 - "$LEDGER_FILE" <<'PYEOF'
import hashlib
import json
import os
import subprocess
import sys

ledger_path = sys.argv[1]
latest_by_orig = {}
total_records = 0

with open(ledger_path, "r", encoding="utf-8") as fh:
    for line_no, raw in enumerate(fh, 1):
        raw = raw.strip()
        if not raw:
            continue
        rec = json.loads(raw)
        total_records += 1
        orig = os.path.normpath(rec["original_path"])
        base = os.path.basename(orig)
        if base in (".rustc_info.json", ".cargo-lock", ".cargo-artifact-lock", ".cargo-build-lock") or base.endswith((".rs", ".mojo")):
            raise AssertionError(f"Protected artifact found in ledger line {line_no}: {orig}")
        latest_by_orig[orig] = rec

def verify_manifest(target_path, rec):
    expected_files = rec.get("files", [])
    is_dir = rec.get("kind") == "dir"
    if not is_dir:
        out = subprocess.check_output(["sha256sum", target_path], text=True)
        digest = out.split()[0]
        if len(expected_files) != 1 or expected_files[0]["sha256"] != digest:
            raise AssertionError(f"File sha256 mismatch at {target_path}")
        return
    abs_list = []
    for root, dirs, files in os.walk(target_path):
        dirs.sort()
        files.sort()
        for fn in files:
            full = os.path.join(root, fn)
            if not os.path.islink(full):
                abs_list.append(full)
    abs_list.sort(key=lambda p: os.path.relpath(p, target_path))
    if len(abs_list) != len(expected_files):
        raise AssertionError(f"File count mismatch at {target_path}: {len(abs_list)} != {len(expected_files)}")
    if abs_list:
        proc = subprocess.run(["sha256sum", *abs_list], capture_output=True, text=True, check=True)
        for full, line, exp in zip(abs_list, proc.stdout.splitlines(), expected_files):
            digest = line.split()[0]
            rel = os.path.relpath(full, target_path).replace(os.sep, "/")
            if rel != exp["rel_path"] or digest != exp["sha256"]:
                raise AssertionError(f"SHA256 mismatch for {full}: {digest} != {exp['sha256']}")

verified_offloaded = 0
verified_restored = 0
for orig, rec in latest_by_orig.items():
    status = rec.get("status")
    mode = rec.get("mode")
    if status == "OFFLOADED":
        if mode == "ARCHIVE":
            arch = rec["archive_path"]
            if not os.path.isfile(arch):
                raise AssertionError(f"Missing archive: {arch}")
            arch_sha = subprocess.check_output(["sha256sum", arch], text=True).split()[0]
            if arch_sha != rec["archive_sha256"]:
                raise AssertionError(f"Archive hash mismatch for {arch}")
            if os.path.lexists(orig):
                raise AssertionError(f"Source still exists after archive offload: {orig}")
        elif mode == "SYMLINK_RELOCATE":
            reloc = rec["relocated_path"]
            if not os.path.islink(orig):
                raise AssertionError(f"Expected POSIX symlink at {orig}")
            if os.path.realpath(orig) != os.path.realpath(reloc):
                raise AssertionError(f"Symlink target mismatch: {orig} -> {os.path.realpath(orig)} != {os.path.realpath(reloc)}")
            verify_manifest(reloc, rec)
        verified_offloaded += 1
    elif status == "RESTORED":
        if os.path.islink(orig) or not os.path.exists(orig):
            raise AssertionError(f"Restored path missing or still symlink: {orig}")
        verify_manifest(orig, rec)
        verified_restored += 1

print(f"records={total_records}, assets={len(latest_by_orig)}, offloaded={verified_offloaded}, restored={verified_restored}")
PYEOF
)"; then
        log_pass "Ledger & SHA256 Integrity" "$verify_py_out"
    else
        log_fail "Ledger & SHA256 Integrity" "Verification failed: $verify_py_out"
        if [ "$JSON_SUMMARY" = true ]; then
            emit_offload_json_summary "error" "$root_pct" "$THRESHOLD" "false" "0" "0" "0"
        fi
        return 1
    fi

    if [ "$QUIET_MODE" != true ]; then
        if [ "$JSON_SUMMARY" = true ]; then
            echo -e "${GREEN}${BOLD}✓ VERIFICATION PASSED (${PASS_COUNT} checks)${RESET}" >&2
        else
            echo -e "${GREEN}${BOLD}✓ VERIFICATION PASSED (${PASS_COUNT} checks)${RESET}"
        fi
    fi
    if [ "$JSON_SUMMARY" = true ]; then
        emit_offload_json_summary "ok" "$root_pct" "$THRESHOLD" "false" "0" "0" "0"
    fi
    return 0
}

if [ -n "$RESTORE_PATH" ]; then
    run_restore "$RESTORE_PATH"
elif [ "$VERIFY_MODE" = true ]; then
    run_verify
else
    run_offload
fi
