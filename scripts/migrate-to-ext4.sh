#!/usr/bin/env bash
# ==============================================================================
# scripts/migrate-to-ext4.sh
# Hagibis Storage Migration & Native POSIX Ext4/ZFS Build Environment Manager
#
# Capabilities:
#   1. Native POSIX filesystem detection (ext4, zfs, xfs, btrfs), supporting
#      optional --zfs-dataset <pool/ds> or --dest <dir> (default /home/toshiba/hagibis)
#      and --target-dir <dir> (default /var/tmp/hagibis-target).
#   2. Safe delta rsync merge from VFAT source (/media/toshiba/Lexar/hagibis)
#      excluding stale .cargo-lock, VFAT target/, .git/, and .hgb/ state while
#      preserving native POSIX permissions on ext4/ZFS.
#   3. Preserves target/wasm32-wasi and release/libhgb_mojo_{npu,governor}.so
#      into /var/tmp/hagibis-target, then converts <dest>/target into a true
#      POSIX symlink -> /var/tmp/hagibis-target.
#   4. Creates .hgb/runtime -> /run/user/$(id -u)/hagibis symlink when writable.
#   5. Verifies Cargo incremental caching, .cargo/config.toml, atomic flock
#      concurrency, POSIX symlink resolution, hardlinks, and 0755 execve mode.
#   6. --verify mode checks all 6 POSIX/migration invariants with telemetry.
# ==============================================================================
set -euo pipefail

BOLD="\033[1m"
GREEN="\033[0;32m"
RED="\033[0;31m"
YELLOW="\033[0;33m"
CYAN="\033[0;36m"
DIM="\033[2m"
RESET="\033[0m"

SOURCE_DIR="/media/toshiba/Lexar/hagibis"
DEST_DIR="/home/toshiba/hagibis"
DEST_EXPLICIT=false
TARGET_DIR="${CARGO_TARGET_DIR:-/var/tmp/hagibis-target}"
TARGET_EXPLICIT=false
ZFS_DATASET=""
VERIFY_ONLY=false
SKIP_RSYNC=false
DRY_RUN=false
EVICT_STALE_ONLY=false
EVICT_THRESHOLD=80
COLD_TIER_DIR="/media/toshiba/Lexar/hagibis-cold-tier"
STALE_MINS=60
HYDRATE_PATH=""

PASS_COUNT=0
TOTAL_CHECKS=6

usage() {
    cat <<EOF
Hagibis Storage Migration & POSIX Verification Tool

Usage: $(basename "$0") [OPTIONS]

Options:
  --dest <dir>            Destination POSIX workspace (default: /home/toshiba/hagibis)
  --target-dir <dir>      Cargo target directory on POSIX storage (default: /var/tmp/hagibis-target)
  --source <dir>          Source directory to merge deltas from (default: /media/toshiba/Lexar/hagibis)
  --zfs-dataset <pool/ds> Resolve destination mountpoint from a ZFS dataset
  --verify                Run all 6 POSIX & migration invariant checks without mutating workspace
  --skip-rsync            Skip rsync delta merge from VFAT source during migration
  --dry-run               Print migration actions without making changes
  --evict-stale           Run tiered partition offloading for stale PGO/vector/AST artifacts and exit
  --evict-threshold <PCT> Root '/' usage % threshold to trigger eviction (default: 80)
  --cold-tier <DIR>       Secondary cold-tier storage root (default: /media/toshiba/Lexar/hagibis-cold-tier)
  --stale-mins <N>        Minimum age in minutes before an eligible asset is stale (default: 60)
  --hydrate <PATH>        Losslessly re-hydrate an offloaded asset back to <PATH>
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dest)
            DEST_DIR="$2"
            DEST_EXPLICIT=true
            shift 2
            ;;
        --target-dir)
            TARGET_DIR="$2"
            TARGET_EXPLICIT=true
            shift 2
            ;;
        --source)
            SOURCE_DIR="$2"
            shift 2
            ;;
        --zfs-dataset)
            ZFS_DATASET="$2"
            shift 2
            ;;
        --verify)
            VERIFY_ONLY=true
            shift
            ;;
        --skip-rsync)
            SKIP_RSYNC=true
            shift
            ;;
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        --evict-stale)
            EVICT_STALE_ONLY=true
            shift
            ;;
        --evict-threshold)
            EVICT_THRESHOLD="$2"
            shift 2
            ;;
        --cold-tier)
            COLD_TIER_DIR="$2"
            shift 2
            ;;
        --stale-mins)
            STALE_MINS="$2"
            shift 2
            ;;
        --hydrate)
            HYDRATE_PATH="$2"
            shift 2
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

if ! [[ "$EVICT_THRESHOLD" =~ ^[0-9]+$ ]]; then
    echo -e "${RED}Error: --evict-threshold must be an integer percentage, got '$EVICT_THRESHOLD'${RESET}" >&2
    exit 2
fi
if ! [[ "$STALE_MINS" =~ ^[0-9]+$ ]]; then
    echo -e "${RED}Error: --stale-mins must be a non-negative integer, got '$STALE_MINS'${RESET}" >&2
    exit 2
fi

log_info()  { echo -e "  ${CYAN}ℹ${RESET} $*"; }
log_warn()  { echo -e "  ${YELLOW}⚠${RESET} $*"; }
log_pass()  {
    local name="$1"
    local detail="$2"
    echo -e "  [${GREEN}${BOLD}PASS${RESET}] ${BOLD}${name}${RESET}"
    echo -e "         ${DIM}↳ ${detail}${RESET}"
    PASS_COUNT=$((PASS_COUNT + 1))
}
log_fail()  {
    local name="$1"
    local detail="$2"
    echo -e "  [${RED}${BOLD}FAIL${RESET}] ${BOLD}${name}${RESET}"
    echo -e "         ${RED}↳ ${detail}${RESET}"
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
        findmnt -T "$probe" -o SOURCE,TARGET,FSTYPE -n 2>/dev/null | head -n 1 || true
    else
        df -T "$probe" 2>/dev/null | awk 'NR==2 {print $1, $7, $2}' || true
    fi
}

is_native_posix_fs() {
    local fs="$1"
    local allow_tmpfs="${2:-false}"
    case "$fs" in
        ext4|ext3|ext2|zfs|xfs|btrfs) return 0 ;;
        tmpfs)
            if [ "$allow_tmpfs" = true ]; then
                return 0
            fi
            return 1
            ;;
        *) return 1 ;;
    esac
}

# Resolve optional ZFS dataset mountpoint
if [ -n "$ZFS_DATASET" ]; then
    if ! command -v zfs >/dev/null 2>&1; then
        echo -e "${RED}Error: --zfs-dataset specified ('$ZFS_DATASET'), but 'zfs' CLI is not installed.${RESET}" >&2
        exit 1
    fi
    ZFS_MOUNT="$(zfs get -H -o value mountpoint "$ZFS_DATASET" 2>/dev/null || true)"
    if [ -z "$ZFS_MOUNT" ] || [ "$ZFS_MOUNT" = "none" ] || [ "$ZFS_MOUNT" = "-" ]; then
        echo -e "${RED}Error: ZFS dataset '$ZFS_DATASET' does not exist or has no valid mountpoint.${RESET}" >&2
        exit 1
    fi
    if [ "$DEST_EXPLICIT" = false ]; then
        DEST_DIR="$ZFS_MOUNT"
    fi
fi

UID_NUM="$(id -u)"
RUNTIME_BASE="/run/user/${UID_NUM}"
RUNTIME_DIR="${RUNTIME_BASE}/hagibis"

run_migration() {
    echo -e "${CYAN}${BOLD}╔═══════════════════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${CYAN}${BOLD}║   HAGIBIS STORAGE MIGRATION -> NATIVE POSIX EXT4 / ZFS & SYMLINK TARGET  ║${RESET}"
    echo -e "${CYAN}${BOLD}╚═══════════════════════════════════════════════════════════════════════════╝${RESET}"
    echo ""
    log_info "Source (VFAT cold/delta): ${SOURCE_DIR}"
    log_info "Destination (POSIX):      ${DEST_DIR}"
    log_info "Target (POSIX):           ${TARGET_DIR}"
    log_info "Runtime (tmpfs):          ${RUNTIME_DIR}"
    echo ""

    # 1. Validate native POSIX destination and target filesystems
    local dest_fs target_fs
    dest_fs="$(detect_fstype "$DEST_DIR")"
    if ! is_native_posix_fs "$dest_fs" false; then
        echo -e "${RED}Aborting: Destination '$DEST_DIR' is on non-POSIX filesystem '$dest_fs'.${RESET}" >&2
        exit 1
    fi

    if [ "$DRY_RUN" = false ]; then
        mkdir -p "$DEST_DIR" "$TARGET_DIR" "$TARGET_DIR/release" "$TARGET_DIR/wasm32-wasi"
    fi
    target_fs="$(detect_fstype "$TARGET_DIR")"
    if ! is_native_posix_fs "$target_fs" false; then
        echo -e "${RED}Aborting: Target directory '$TARGET_DIR' is on non-POSIX filesystem '$target_fs'.${RESET}" >&2
        exit 1
    fi
    log_info "Detected POSIX filesystems: dest=${dest_fs}, target=${target_fs}"

    # 2. Merge delta source changes from VFAT if present (excluding stale locks/target)
    if [ "$SKIP_RSYNC" = false ] && [ -d "$SOURCE_DIR" ]; then
        local src_real dst_real
        src_real="$(readlink -f "$SOURCE_DIR" 2>/dev/null || echo "$SOURCE_DIR")"
        dst_real="$(readlink -f "$DEST_DIR" 2>/dev/null || echo "$DEST_DIR")"
        if [ "$src_real" != "$dst_real" ]; then
            log_info "Merging newer source deltas from '$SOURCE_DIR' -> '$DEST_DIR' via rsync..."
            local rsync_flags=(-rtuO --no-perms --no-owner --no-group --modify-window=1)
            if [ "$DRY_RUN" = true ]; then
                rsync_flags+=(-n -v)
            fi
            rsync "${rsync_flags[@]}" \
                --exclude 'target/' \
                --exclude '.git/' \
                --exclude '.hgb/' \
                --exclude '.cargo-lock' \
                --exclude '.cargo-artifact-lock' \
                --exclude '.cargo-build-lock' \
                --exclude '.cargo-target*/' \
                --exclude '*.sock' \
                "$SOURCE_DIR/" "$DEST_DIR/"
        else
            log_info "Source and destination resolve to the same path; skipping rsync."
        fi
    else
        log_info "Skipping VFAT rsync merge (source absent or --skip-rsync set)."
    fi

    # 3. Preserve wasm32-wasi & Mojo .so artifacts and convert <dest>/target to symlink
    local dest_target="${DEST_DIR}/target"
    if [ -L "$dest_target" ]; then
        local current_link
        current_link="$(readlink -f "$dest_target" 2>/dev/null || true)"
        local wanted_link
        wanted_link="$(readlink -f "$TARGET_DIR" 2>/dev/null || echo "$TARGET_DIR")"
        if [ "$current_link" != "$wanted_link" ]; then
            log_info "Updating existing symlink $dest_target -> $TARGET_DIR"
            if [ "$DRY_RUN" = false ]; then
                ln -sfn "$TARGET_DIR" "$dest_target"
            fi
        else
            log_info "Symlink already configured: $dest_target -> $(readlink "$dest_target")"
        fi
    elif [ -d "$dest_target" ]; then
        log_info "Preserving artifacts from '$dest_target' into '$TARGET_DIR'..."
        if [ "$DRY_RUN" = false ]; then
            if [ -d "$dest_target/wasm32-wasi" ]; then
                mkdir -p "$TARGET_DIR/wasm32-wasi"
                rsync -a "$dest_target/wasm32-wasi/" "$TARGET_DIR/wasm32-wasi/"
                log_info "Preserved wasm32-wasi artifacts into $TARGET_DIR/wasm32-wasi"
            fi

            if [ -d "$dest_target/release" ]; then
                mkdir -p "$TARGET_DIR/release"
                for mojo_so in libhgb_mojo_npu.so libhgb_mojo_governor.so; do
                    if [ -f "$dest_target/release/$mojo_so" ]; then
                        if [ ! -f "$TARGET_DIR/release/$mojo_so" ] || [ "$dest_target/release/$mojo_so" -nt "$TARGET_DIR/release/$mojo_so" ]; then
                            cp -pf "$dest_target/release/$mojo_so" "$TARGET_DIR/release/$mojo_so"
                        fi
                        chmod 0755 "$TARGET_DIR/release/$mojo_so"
                    fi
                done
                rsync -au "$dest_target/release/" "$TARGET_DIR/release/"
                log_info "Preserved release artifacts (including Mojo .so libraries) into $TARGET_DIR/release"
            fi

            # Verify preserved files exist in TARGET_DIR before replacing directory
            for required_rel in \
                "release/libhgb_mojo_npu.so" \
                "release/libhgb_mojo_governor.so" \
                "wasm32-wasi/release/hgb_kernel.wasm"; do
                if [ -e "$dest_target/$required_rel" ] && [ ! -s "$TARGET_DIR/$required_rel" ]; then
                    echo -e "${RED}Error: Failed to preserve $required_rel in $TARGET_DIR! Aborting target replacement.${RESET}" >&2
                    exit 1
                fi
            done

            local backup_target="${DEST_DIR}/.target.pre_symlink_backup.$$"
            mv "$dest_target" "$backup_target"
            if ln -s "$TARGET_DIR" "$dest_target"; then
                if [ "$(readlink -f "$dest_target")" = "$(readlink -f "$TARGET_DIR")" ]; then
                    rm -rf "$backup_target"
                    log_info "Converted '$dest_target' into true POSIX symlink -> '$TARGET_DIR'"
                else
                    rm -f "$dest_target"
                    mv "$backup_target" "$dest_target"
                    echo -e "${RED}Error: Symlink resolution mismatch; restored original target directory.${RESET}" >&2
                    exit 1
                fi
            else
                mv "$backup_target" "$dest_target"
                echo -e "${RED}Error: Failed to create symlink $dest_target -> $TARGET_DIR.${RESET}" >&2
                exit 1
            fi
        else
            log_info "[dry-run] Would merge wasm32-wasi & release/*.so into $TARGET_DIR and symlink $dest_target -> $TARGET_DIR"
        fi
    else
        log_info "Creating POSIX symlink $dest_target -> $TARGET_DIR"
        if [ "$DRY_RUN" = false ]; then
            ln -s "$TARGET_DIR" "$dest_target"
        fi
    fi

    # 4. Configure .hgb/runtime -> /run/user/$(id -u)/hagibis if writable
    if [ -d "$RUNTIME_BASE" ] && [ -w "$RUNTIME_BASE" ]; then
        if [ "$DRY_RUN" = false ]; then
            mkdir -p "$RUNTIME_DIR" "$DEST_DIR/.hgb"
            chmod 0700 "$RUNTIME_DIR"
            local hgb_runtime="${DEST_DIR}/.hgb/runtime"
            if [ -d "$hgb_runtime" ] && [ ! -L "$hgb_runtime" ]; then
                rsync -a "$hgb_runtime/" "$RUNTIME_DIR/"
                rm -rf "$hgb_runtime"
            fi
            ln -sfn "$RUNTIME_DIR" "$hgb_runtime"
            log_info "Configured runtime symlink: $hgb_runtime -> $RUNTIME_DIR"
        else
            log_info "[dry-run] Would symlink ${DEST_DIR}/.hgb/runtime -> ${RUNTIME_DIR}"
        fi
    else
        log_warn "Runtime base '$RUNTIME_BASE' is not writable; skipping .hgb/runtime symlink."
    fi

    # 5. Ensure .cargo/config.toml & incremental cache directories exist
    if [ "$DRY_RUN" = false ]; then
        mkdir -p "$DEST_DIR/.cargo" "$TARGET_DIR/debug/incremental" "$TARGET_DIR/release/incremental"
        local cargo_cfg="$DEST_DIR/.cargo/config.toml"
        if [ ! -f "$cargo_cfg" ] || ! grep -q "target-dir" "$cargo_cfg" 2>/dev/null; then
            cat > "$cargo_cfg" <<EOF
# Hagibis Cargo Configuration
# Pillar 5: Storage & Build Hygiene
# Redirects build target artifacts to ${TARGET_DIR} on local native POSIX storage.

[build]
target-dir = "${TARGET_DIR}"
EOF
            log_info "Wrote Cargo target-dir configuration to $cargo_cfg"
        else
            log_info "Verified existing Cargo config at $cargo_cfg"
        fi
    fi

    # 6. Check primary partition pressure & offload stale PGO / vector / AST artifacts
    check_partition_offload

    echo ""
}

get_root_usage_pct() {
    df -P / 2>/dev/null | awk 'NR==2 {gsub("%", "", $5); print $5}' || echo "0"
}

is_excluded_offload_file() {
    local file_path="$1"
    local cold_real="$2"
    local file_real
    file_real="$(readlink -f "$file_path" 2>/dev/null || echo "$file_path")"

    if [ -n "$cold_real" ]; then
        case "$file_real" in
            "$cold_real"|"$cold_real"/*) return 0 ;;
        esac
    fi

    case "$file_path" in
        */.git/*|*/.git) return 0 ;;
    esac

    local base_name
    base_name="$(basename "$file_path")"
    case "$base_name" in
        Cargo.*) return 0 ;;
        *.rs|*.mojo|*.db|*.db-wal|*.db-shm|*.db-journal|*.sqlite|*.sqlite3|*.hgbzst|*.hgbgz|*.hgb.offloaded)
            return 0
            ;;
    esac

    return 1
}

classify_offload_category() {
    local file_path="$1"
    local base_name
    base_name="$(basename "$file_path")"
    case "$base_name" in
        *.profraw|*.profdata)
            echo "pgo_profiles"
            return 0
            ;;
        *.snapshot.json|*.lance)
            echo "vector_ast_snapshots"
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

check_partition_offload() {
    local root_used_pct
    root_used_pct="$(get_root_usage_pct)"
    if ! [[ "$root_used_pct" =~ ^[0-9]+$ ]]; then
        root_used_pct=0
    fi

    log_info "Partition offload check: '/' usage=${root_used_pct}% (threshold=${EVICT_THRESHOLD}%, stale_mins=${STALE_MINS}, cold_tier=${COLD_TIER_DIR})"

    if [ "$root_used_pct" -lt "$EVICT_THRESHOLD" ]; then
        log_info "Root '/' usage (${root_used_pct}%) is below threshold (${EVICT_THRESHOLD}%); skipping stale artifact offload."
        return 0
    fi

    local cold_real
    cold_real="$(readlink -f "$COLD_TIER_DIR" 2>/dev/null || echo "$COLD_TIER_DIR")"
    local ledger_file="${COLD_TIER_DIR}/eviction_ledger.jsonl"

    local -a candidate_roots=()
    if [ -d "$DEST_DIR" ]; then
        candidate_roots+=("$DEST_DIR")
    fi
    if [ "$DEST_EXPLICIT" = false ] || [ "$TARGET_EXPLICIT" = true ]; then
        if [ -d "$TARGET_DIR" ]; then
            local dest_real target_real
            dest_real="$(readlink -f "$DEST_DIR" 2>/dev/null || echo "$DEST_DIR")"
            target_real="$(readlink -f "$TARGET_DIR" 2>/dev/null || echo "$TARGET_DIR")"
            if [ "$dest_real" != "$target_real" ]; then
                candidate_roots+=("$TARGET_DIR")
            fi
        fi
    fi

    if [ "${#candidate_roots[@]}" -eq 0 ]; then
        log_info "No existing scan directories for partition offload; skipping."
        return 0
    fi

    local now_secs stale_secs
    now_secs="$(date +%s)"
    stale_secs="$((STALE_MINS * 60))"

    local scanned=0
    local offloaded=0
    local skipped_fresh=0
    local reclaimed_bytes=0
    local -A seen_real=()

    for root in "${candidate_roots[@]}"; do
        while IFS= read -r -d '' file; do
            local file_real
            file_real="$(readlink -f "$file" 2>/dev/null || echo "$file")"
            if [ -n "${seen_real[$file_real]+x}" ]; then
                continue
            fi
            seen_real["$file_real"]=1

            if is_excluded_offload_file "$file" "$cold_real"; then
                continue
            fi

            local category
            if ! category="$(classify_offload_category "$file")"; then
                continue
            fi

            scanned=$((scanned + 1))

            local mtime_secs age_secs orig_bytes
            mtime_secs="$(stat -c %Y "$file" 2>/dev/null || echo "$now_secs")"
            age_secs="$((now_secs - mtime_secs))"
            if [ "$age_secs" -lt "$stale_secs" ]; then
                skipped_fresh=$((skipped_fresh + 1))
                continue
            fi

            orig_bytes="$(stat -c %s "$file" 2>/dev/null || echo 0)"
            if [ "$DRY_RUN" = true ]; then
                log_info "[dry-run] Would offload stale ${category}: ${file} (${orig_bytes}B, age=${age_secs}s)"
                continue
            fi

            local orig_sha256 path_sha256 asset_id category_dir codec ext tmp_archive final_archive sidecar_path verified_sha256 comp_bytes
            orig_sha256="$(sha256sum "$file" | awk '{print $1}')"
            path_sha256="$(printf '%s' "$file" | sha256sum | awk '{print $1}')"
            asset_id="${orig_sha256:0:16}_${path_sha256:0:8}"

            category_dir="${COLD_TIER_DIR}/${category}"
            mkdir -p "$category_dir"

            if command -v zstd >/dev/null 2>&1; then
                codec="zstd"
                ext="hgbzst"
                tmp_archive="${category_dir}/.${asset_id}.tmp.$$.${RANDOM}"
                final_archive="${category_dir}/${asset_id}.${ext}"
                zstd -q -f -3 "$file" -o "$tmp_archive"
                verified_sha256="$(zstd -dc "$tmp_archive" | sha256sum | awk '{print $1}')"
            else
                codec="gzip"
                ext="hgbgz"
                tmp_archive="${category_dir}/.${asset_id}.tmp.$$.${RANDOM}"
                final_archive="${category_dir}/${asset_id}.${ext}"
                gzip -c "$file" > "$tmp_archive"
                verified_sha256="$(gzip -dc "$tmp_archive" | sha256sum | awk '{print $1}')"
            fi

            if [ "$verified_sha256" != "$orig_sha256" ]; then
                rm -f "$tmp_archive"
                echo -e "${RED}Error: SHA256 mismatch during cold offload verification for '$file' (expected ${orig_sha256}, got ${verified_sha256}); original preserved.${RESET}" >&2
                return 1
            fi

            mv -f "$tmp_archive" "$final_archive"
            comp_bytes="$(stat -c %s "$final_archive")"
            sidecar_path="${category_dir}/${asset_id}.meta.json"

            python3 - "$asset_id" "$file" "$category" "$orig_sha256" "$codec" "$orig_bytes" "$comp_bytes" "$mtime_secs" "$final_archive" "$sidecar_path" "$ledger_file" "$now_secs" <<'PYEOF'
import json
import os
import sys

(
    asset_id,
    orig_path,
    category,
    sha256,
    codec,
    orig_bytes,
    comp_bytes,
    mtime_secs,
    cold_archive,
    sidecar_path,
    ledger_path,
    offloaded_at,
) = sys.argv[1:]

entry = {
    "asset_id": asset_id,
    "original_path": orig_path,
    "original_realpath": os.path.realpath(orig_path),
    "category": category,
    "sha256": sha256,
    "codec": codec,
    "original_bytes": int(orig_bytes),
    "compressed_bytes": int(comp_bytes),
    "mtime_secs": int(mtime_secs),
    "cold_archive_path": cold_archive,
    "sidecar_meta_path": sidecar_path,
    "status": "OFFLOADED",
    "offloaded_at_secs": int(offloaded_at),
}

tmp_sidecar = f"{sidecar_path}.tmp.{os.getpid()}"
with open(tmp_sidecar, "w", encoding="utf-8") as fh:
    json.dump(entry, fh, indent=2)
    fh.write("\n")
os.replace(tmp_sidecar, sidecar_path)

os.makedirs(os.path.dirname(os.path.abspath(ledger_path)), exist_ok=True)
with open(ledger_path, "a", encoding="utf-8") as lfh:
    lfh.write(json.dumps(entry) + "\n")
PYEOF

            rm -f "$file"
            offloaded=$((offloaded + 1))
            reclaimed_bytes=$((reclaimed_bytes + orig_bytes))
            log_info "Offloaded [${category}] '${file}' (${orig_bytes}B -> ${comp_bytes}B, sha256=${orig_sha256:0:12}...) -> '${final_archive}'"
        done < <(find "$root" -path '*/.git' -prune -o -type f \( -name '*.profraw' -o -name '*.profdata' -o -name '*.snapshot.json' -o -name '*.lance' \) -print0 2>/dev/null)
    done

    log_info "Partition offload summary: candidates=${scanned}, offloaded=${offloaded}, skipped_non_stale=${skipped_fresh}, reclaimed_bytes=${reclaimed_bytes}"
    return 0
}

hydrate_from_ledger() {
    local target_orig="$1"
    local ledger_file="${COLD_TIER_DIR}/eviction_ledger.jsonl"
    if [ ! -f "$ledger_file" ]; then
        echo -e "${RED}Error: Eviction ledger not found at '${ledger_file}'${RESET}" >&2
        return 1
    fi

    local lookup_out
    if ! lookup_out="$(python3 - "$ledger_file" "$target_orig" <<'PYEOF'
import json
import os
import sys

ledger_path, query_path = sys.argv[1], sys.argv[2]
query_real = os.path.realpath(query_path)
latest = None

with open(ledger_path, "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        orig = rec.get("original_path", "")
        orig_real = rec.get("original_realpath", "")
        if orig == query_path or (orig_real and orig_real == query_real):
            if rec.get("status") == "OFFLOADED":
                latest = rec

if latest is None:
    sys.exit(3)

print(latest["asset_id"])
print(latest["original_path"])
print(latest["cold_archive_path"])
print(latest["sha256"])
print(latest["codec"])
print(latest["original_bytes"])
PYEOF
)"; then
        echo -e "${RED}Error: No OFFLOADED entry found in '${ledger_file}' for '${target_orig}'${RESET}" >&2
        return 1
    fi

    local asset_id orig_path cold_archive expected_sha256 codec expected_bytes
    {
        IFS= read -r asset_id
        IFS= read -r orig_path
        IFS= read -r cold_archive
        IFS= read -r expected_sha256
        IFS= read -r codec
        IFS= read -r expected_bytes
    } <<< "$lookup_out"

    if [ ! -f "$cold_archive" ]; then
        echo -e "${RED}Error: Cold archive missing at '${cold_archive}'${RESET}" >&2
        return 1
    fi

    local restore_dest="$target_orig"
    local restore_dir
    restore_dir="$(dirname "$restore_dest")"
    mkdir -p "$restore_dir"

    local tmp_restore="${restore_dir}/.$(basename "$restore_dest").hydrate.$$.${RANDOM}"
    if [ "$codec" = "zstd" ]; then
        zstd -dc "$cold_archive" > "$tmp_restore"
    elif [ "$codec" = "gzip" ]; then
        gzip -dc "$cold_archive" > "$tmp_restore"
    else
        rm -f "$tmp_restore"
        echo -e "${RED}Error: Unsupported codec '${codec}' in ledger${RESET}" >&2
        return 1
    fi

    local actual_sha256 actual_bytes
    actual_sha256="$(sha256sum "$tmp_restore" | awk '{print $1}')"
    actual_bytes="$(stat -c %s "$tmp_restore")"

    if [ "$actual_sha256" != "$expected_sha256" ] || [ "$actual_bytes" != "$expected_bytes" ]; then
        rm -f "$tmp_restore"
        echo -e "${RED}Error: Hydration checksum/size mismatch for '${restore_dest}' (expected ${expected_sha256}/${expected_bytes}B, got ${actual_sha256}/${actual_bytes}B)${RESET}" >&2
        return 1
    fi

    mv -f "$tmp_restore" "$restore_dest"

    local now_secs
    now_secs="$(date +%s)"
    python3 - "$ledger_file" "$asset_id" "$restore_dest" "$actual_sha256" "$actual_bytes" "$cold_archive" "$now_secs" <<'PYEOF'
import json
import os
import sys

ledger_path, asset_id, restored_path, sha256, bytes_cnt, cold_archive, ts = sys.argv[1:]
entry = {
    "asset_id": asset_id,
    "original_path": restored_path,
    "original_realpath": os.path.realpath(restored_path),
    "sha256": sha256,
    "original_bytes": int(bytes_cnt),
    "cold_archive_path": cold_archive,
    "status": "HYDRATED",
    "hydrated_at_secs": int(ts),
}
with open(ledger_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(entry) + "\n")
PYEOF

    log_info "Hydrated '${restore_dest}' (${actual_bytes}B, sha256=${actual_sha256:0:12}...) from '${cold_archive}'"
    return 0
}

run_verify() {
    echo -e "${CYAN}${BOLD}╔═══════════════════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${CYAN}${BOLD}║   HAGIBIS POSIX MIGRATION & STORAGE INVARIANT VERIFICATION (6 CHECKS)    ║${RESET}"
    echo -e "${CYAN}${BOLD}╚═══════════════════════════════════════════════════════════════════════════╝${RESET}"
    echo ""

    PASS_COUNT=0

    # --------------------------------------------------------------------------
    # Check 1: Native POSIX Filesystem Detection (ext4 / zfs / xfs / btrfs)
    # --------------------------------------------------------------------------
    echo -e "${BOLD}[1/${TOTAL_CHECKS}] Native POSIX Filesystem Detection & Telemetry...${RESET}"
    local dest_fs target_fs dest_mount target_mount dest_avail_kb target_avail_kb
    dest_fs="$(detect_fstype "$DEST_DIR")"
    target_fs="$(detect_fstype "$TARGET_DIR")"
    dest_mount="$(detect_mount_info "$DEST_DIR")"
    target_mount="$(detect_mount_info "$TARGET_DIR")"
    dest_avail_kb="$(df -Pk "$DEST_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)"
    target_avail_kb="$(df -Pk "$TARGET_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)"

    if is_native_posix_fs "$dest_fs" false && is_native_posix_fs "$target_fs" false; then
        local zfs_note=""
        if [ -n "$ZFS_DATASET" ]; then
            zfs_note="; zfs_dataset=${ZFS_DATASET}"
        fi
        local dest_gib target_gib
        dest_gib="$(awk "BEGIN {printf \"%.2f\", ${dest_avail_kb}/1048576}")"
        target_gib="$(awk "BEGIN {printf \"%.2f\", ${target_avail_kb}/1048576}")"
        log_pass "Native POSIX Filesystems" "dest='$DEST_DIR' (${dest_fs}, ${dest_gib} GiB free, [${dest_mount}]); target='$TARGET_DIR' (${target_fs}, ${target_gib} GiB free, [${target_mount}])${zfs_note}"
    else
        log_fail "Native POSIX Filesystems" "Non-POSIX filesystem detected: dest_fs='${dest_fs}', target_fs='${target_fs}'"
        return 1
    fi
    echo ""

    # --------------------------------------------------------------------------
    # Check 2: True POSIX Symlinks (target, .hgb/runtime) & Preserved Artifacts
    # --------------------------------------------------------------------------
    echo -e "${BOLD}[2/${TOTAL_CHECKS}] Verifying True POSIX Symlinks & Preserved Target Artifacts...${RESET}"
    local dest_target="${DEST_DIR}/target"
    local expected_target
    expected_target="$(readlink -f "$TARGET_DIR" 2>/dev/null || echo "$TARGET_DIR")"
    local actual_target=""
    if [ -L "$dest_target" ]; then
        actual_target="$(readlink -f "$dest_target" 2>/dev/null || true)"
    fi

    local npu_so="${dest_target}/release/libhgb_mojo_npu.so"
    local gov_so="${dest_target}/release/libhgb_mojo_governor.so"
    local wasm_bin="${dest_target}/wasm32-wasi/release/hgb_kernel.wasm"

    local symlinks_ok=true
    local missing_items=()
    if [ ! -L "$dest_target" ] || [ "$actual_target" != "$expected_target" ]; then
        symlinks_ok=false
        missing_items+=("target_symlink($dest_target -> '$actual_target' != '$expected_target')")
    fi
    for artifact in "$npu_so" "$gov_so" "$wasm_bin"; do
        if [ ! -s "$artifact" ]; then
            symlinks_ok=false
            missing_items+=("missing_or_empty($artifact)")
        fi
    done

    local runtime_detail="runtime_base_unwritable"
    if [ -d "$RUNTIME_BASE" ] && [ -w "$RUNTIME_BASE" ]; then
        local hgb_runtime="${DEST_DIR}/.hgb/runtime"
        local expected_rt
        expected_rt="$(readlink -f "$RUNTIME_DIR" 2>/dev/null || echo "$RUNTIME_DIR")"
        local actual_rt=""
        if [ -L "$hgb_runtime" ]; then
            actual_rt="$(readlink -f "$hgb_runtime" 2>/dev/null || true)"
        fi
        if [ ! -L "$hgb_runtime" ] || [ "$actual_rt" != "$expected_rt" ]; then
            symlinks_ok=false
            missing_items+=("runtime_symlink($hgb_runtime -> '$actual_rt' != '$expected_rt')")
        else
            local rt_fs
            rt_fs="$(detect_fstype "$expected_rt")"
            runtime_detail=".hgb/runtime -> ${expected_rt} (${rt_fs})"
        fi
    fi

    # Live temporary symlink creation & readlink resolution probe
    local sym_probe_dir="${DEST_DIR}/.hgb"
    mkdir -p "$sym_probe_dir"
    local sym_src="${sym_probe_dir}/.posix_sym_src.$$"
    local sym_lnk="${sym_probe_dir}/.posix_sym_lnk.$$"
    printf 'HAGIBIS_SYMLINK_PROBE\n' > "$sym_src"
    ln -sfn "$sym_src" "$sym_lnk"
    local resolved_probe
    resolved_probe="$(readlink -f "$sym_lnk" 2>/dev/null || true)"
    local probe_match=false
    if [ -L "$sym_lnk" ] && [ "$resolved_probe" = "$(readlink -f "$sym_src")" ]; then
        probe_match=true
    fi
    rm -f "$sym_lnk" "$sym_src"

    if [ "$symlinks_ok" = true ] && [ "$probe_match" = true ]; then
        local npu_sz gov_sz wasm_sz
        npu_sz="$(stat -c %s "$npu_so")"
        gov_sz="$(stat -c %s "$gov_so")"
        wasm_sz="$(stat -c %s "$wasm_bin")"
        log_pass "POSIX Symlinks & Preserved Artifacts" "target -> ${actual_target}; ${runtime_detail}; libhgb_mojo_npu.so=${npu_sz}B, libhgb_mojo_governor.so=${gov_sz}B, hgb_kernel.wasm=${wasm_sz}B"
    else
        log_fail "POSIX Symlinks & Preserved Artifacts" "Validation error(s): ${missing_items[*]} (probe_match=${probe_match})"
        return 1
    fi
    echo ""

    # --------------------------------------------------------------------------
    # Check 3: Atomic Locking (flock) Concurrency Check
    # --------------------------------------------------------------------------
    echo -e "${BOLD}[3/${TOTAL_CHECKS}] Testing Atomic Kernel File Locking (flock) Concurrency...${RESET}"
    local lock_file="${TARGET_DIR}/.migrate_flock_verify.$$.lock"
    rm -f "$lock_file"
    touch "$lock_file"

    local t0_ns t1_ns elapsed_us
    t0_ns="$(date +%s%N)"
    exec 205>"$lock_file"
    if flock -n 205; then
        local child_rc=0
        (
            exec 206>"$lock_file"
            if flock -n 206; then
                exit 42
            else
                exit 0
            fi
        ) && child_rc=$? || child_rc=$?

        flock -u 205
        exec 205>&-

        if [ "$child_rc" -eq 0 ]; then
            exec 207>"$lock_file"
            if flock -n 207; then
                flock -u 207
                exec 207>&-
                t1_ns="$(date +%s%N)"
                elapsed_us="$(( (t1_ns - t0_ns) / 1000 ))"
                rm -f "$lock_file"
                log_pass "Atomic flock Concurrency" "Exclusive flock contention & re-acquisition verified on '$TARGET_DIR' (${elapsed_us}µs)"
            else
                exec 207>&-
                rm -f "$lock_file"
                log_fail "Atomic flock Concurrency" "Failed to re-acquire lock after parent release"
                return 1
            fi
        else
            rm -f "$lock_file"
            log_fail "Atomic flock Concurrency" "Child bypassed exclusive flock (rc=$child_rc)"
            return 1
        fi
    else
        exec 205>&-
        rm -f "$lock_file"
        log_fail "Atomic flock Concurrency" "Failed to acquire initial exclusive flock on $lock_file"
        return 1
    fi
    echo ""

    # --------------------------------------------------------------------------
    # Check 4: POSIX Hardlink & Inode Atomicity Test
    # --------------------------------------------------------------------------
    echo -e "${BOLD}[4/${TOTAL_CHECKS}] Testing POSIX Hardlinks & Inode Atomicity...${RESET}"
    local hl_a="${DEST_DIR}/.hgb/.hardlink_a.$$"
    local hl_b="${DEST_DIR}/.hgb/.hardlink_b.$$"
    local hl_ta="${TARGET_DIR}/.hardlink_ta.$$"
    local hl_tb="${TARGET_DIR}/.hardlink_tb.$$"
    rm -f "$hl_a" "$hl_b" "$hl_ta" "$hl_tb"

    printf 'HAGIBIS_HARDLINK_INODE_TEST\n' > "$hl_a"
    ln "$hl_a" "$hl_b"
    local ino_a ino_b nlink_a
    ino_a="$(stat -c %i "$hl_a")"
    ino_b="$(stat -c %i "$hl_b")"
    nlink_a="$(stat -c %h "$hl_a")"

    printf 'HAGIBIS_TARGET_HARDLINK_TEST\n' > "$hl_ta"
    ln "$hl_ta" "$hl_tb"
    local ino_ta ino_tb nlink_ta
    ino_ta="$(stat -c %i "$hl_ta")"
    ino_tb="$(stat -c %i "$hl_tb")"
    nlink_ta="$(stat -c %h "$hl_ta")"

    rm -f "$hl_a" "$hl_b" "$hl_ta" "$hl_tb"

    if [ "$ino_a" = "$ino_b" ] && [ "$nlink_a" = "2" ] && [ "$ino_ta" = "$ino_tb" ] && [ "$nlink_ta" = "2" ]; then
        log_pass "POSIX Hardlink & Inode Atomicity" "dest inode=${ino_a} (nlink=${nlink_a}); target inode=${ino_ta} (nlink=${nlink_ta})"
    else
        log_fail "POSIX Hardlink & Inode Atomicity" "Hardlink mismatch (dest=${ino_a}/${ino_b} nlink=${nlink_a}, target=${ino_ta}/${ino_tb} nlink=${nlink_ta})"
        return 1
    fi
    echo ""

    # --------------------------------------------------------------------------
    # Check 5: POSIX Executable Mode (0755) & execve Verification
    # --------------------------------------------------------------------------
    echo -e "${BOLD}[5/${TOTAL_CHECKS}] Verifying POSIX Executable Mode (0755) & execve...${RESET}"
    local self_mode
    self_mode="$(stat -c %a "${BASH_SOURCE[0]}" 2>/dev/null || echo "000")"
    local exec_probe="${DEST_DIR}/.hgb/.posix_exec_probe.$$.sh"
    rm -f "$exec_probe"
    cat > "$exec_probe" <<'EOS'
#!/usr/bin/env bash
echo "POSIX_EXEC_0755_OK"
exit 0
EOS
    chmod 0644 "$exec_probe"
    local before_exec=false
    if "$exec_probe" >/dev/null 2>&1; then
        before_exec=true
    fi
    chmod 0755 "$exec_probe"
    local probe_mode probe_out
    probe_mode="$(stat -c %a "$exec_probe" 2>/dev/null || echo "000")"
    probe_out="$("$exec_probe" 2>/dev/null || echo "FAIL")"
    rm -f "$exec_probe"

    if [ "$self_mode" = "755" ] && [ "$before_exec" = false ] && [ "$probe_mode" = "755" ] && [ "$probe_out" = "POSIX_EXEC_0755_OK" ]; then
        log_pass "POSIX Executable Mode (0755)" "migrate-to-ext4.sh mode=${self_mode}; 0644 blocked & 0755 execve verified"
    else
        log_fail "POSIX Executable Mode (0755)" "self_mode=${self_mode}, before_exec=${before_exec}, probe_mode=${probe_mode}, probe_out=${probe_out}"
        return 1
    fi
    echo ""

    # --------------------------------------------------------------------------
    # Check 6: .cargo/config.toml & Cargo Incremental Cache Verification
    # --------------------------------------------------------------------------
    echo -e "${BOLD}[6/${TOTAL_CHECKS}] Verifying .cargo/config.toml & Cargo Incremental Caching...${RESET}"
    local cargo_cfg="${DEST_DIR}/.cargo/config.toml"
    local cfg_ok=false
    local cfg_target=""
    if [ -f "$cargo_cfg" ]; then
        cfg_target="$(sed -n 's/^[[:space:]]*target-dir[[:space:]]*=[[:space:]]*"\(.*\)"/\1/p' "$cargo_cfg" | head -n 1 || true)"
        if [ -n "$cfg_target" ] && [ "$(readlink -f "$cfg_target" 2>/dev/null || echo "$cfg_target")" = "$expected_target" ]; then
            cfg_ok=true
        fi
    fi

    local incr_dir="${TARGET_DIR}/debug/incremental"
    mkdir -p "$incr_dir" 2>/dev/null || true
    local incr_probe="${incr_dir}/.hgb_incr_probe.$$"
    local incr_writable=false
    if printf 'ok\n' > "$incr_probe" 2>/dev/null; then
        incr_writable=true
        rm -f "$incr_probe"
    fi
    local fp_count incr_count
    fp_count="$(find "${TARGET_DIR}" -maxdepth 3 -type d -name ".fingerprint" 2>/dev/null | wc -l || echo 0)"
    incr_count="$(find "${TARGET_DIR}" -maxdepth 3 -type d -name "incremental" 2>/dev/null | wc -l || echo 0)"

    if [ "$cfg_ok" = true ] && [ "$incr_writable" = true ]; then
        log_pass "Cargo Config & Incremental Cache" ".cargo/config.toml target-dir='${cfg_target}'; incremental cache writable (${incr_count} incremental dirs, ${fp_count} .fingerprint dirs)"
    else
        log_fail "Cargo Config & Incremental Cache" "cfg_ok=${cfg_ok} (target-dir='${cfg_target}'), incr_writable=${incr_writable}"
        return 1
    fi
    echo ""

    echo -e "${CYAN}═════════════════════════════════════════════════════════════════════════════${RESET}"
    echo -e "${GREEN}${BOLD}✓ MIGRATION & POSIX VERIFICATION PASSED: ${PASS_COUNT}/${TOTAL_CHECKS} INVARIANTS VERIFIED${RESET}"
    echo -e "${DIM}  Workspace:   ${DEST_DIR} (${dest_fs})"
    echo -e "  Target Link: ${DEST_DIR}/target -> ${actual_target} (${target_fs})"
    echo -e "  Runtime:     ${RUNTIME_DIR}"
    echo -e "${CYAN}═════════════════════════════════════════════════════════════════════════════${RESET}"
    return 0
}

if [ -n "$HYDRATE_PATH" ]; then
    hydrate_from_ledger "$HYDRATE_PATH"
elif [ "$EVICT_STALE_ONLY" = true ]; then
    check_partition_offload
elif [ "$VERIFY_ONLY" = true ]; then
    run_verify
else
    run_migration
    if [ "$DRY_RUN" = false ]; then
        run_verify
    fi
fi
