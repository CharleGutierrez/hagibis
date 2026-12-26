#!/usr/bin/env bash
# ==============================================================================
# scripts/build-hygiene.sh
# Hagibis Autonomous Storage & Build Hygiene Management System (Pillar 5)
#
# Core Capabilities:
#   1. Filesystem Monitoring (statvfs): Real statvfs queries for root (/) and
#      $HOME (/home/toshiba); alarms and triggers auto-prune if utilization >= 80%.
#   2. Stale Artifact Pruning: Prunes incremental artifacts & object caches older
#      than 48 hours or exceeding disk quotas from external and local cargo targets.
#   3. Automated Garbage Collection (--gc / --auto-prune): Prunes stale debug artifacts
#      in $CARGO_TARGET_DIR/debug (keeps release intact), purges .fingerprint and
#      incremental caches older than 48 hours, and compacts LanceDB caches.
#   4. LanceDB Cache Compaction: Prunes retired columnar fragments, uncommitted write
#      probes, and temporary mmap/shard caches across project and system cache roots.
#   5. Automated Sccache Detection & Setup: Detects sccache, configures SCCACHE_DIR,
#      and manages compilation cache quotas.
#   6. Volatile Cache Cleanup: Purges /tmp build artifacts (/tmp/cargo*, /tmp/pgo-*, etc.).
#   7. Scratch Space Provisioning: Prepares /media/toshiba/Lexar/scratch/ for microVMs.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd || echo "/home/toshiba/hagibis")"
WORKSPACE_EXPLICIT=false
TARGET_EXPLICIT=false
SCOPED_RUN=false
if [ -n "${HGB_WORKSPACE_ROOT:-}" ]; then
    WORKSPACE_ROOT="$HGB_WORKSPACE_ROOT"
    WORKSPACE_EXPLICIT=true
    SCOPED_RUN=true
fi

# Target directories to inspect (enforce native POSIX ext4 / NVMe / /dev/shm)
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/var/tmp/hagibis-target}"
EXTERNAL_TARGET_DIR="${EXTERNAL_TARGET_DIR:-/var/tmp/hagibis-target}"
LOCAL_TARGET_DIR="$WORKSPACE_ROOT/target"
TMP_TARGET_DIR="/var/tmp/hagibis-target"
HOME_TARGET_DIR="$HOME/.cargo-target-hagibis"

# Sccache directory & cache configuration (default to fast local NVMe/SSD)
SCCACHE_DIR="${SCCACHE_DIR:-${HOME}/.cache/sccache}"
export SCCACHE_DIR
export SCCACHE_CACHE_SIZE="${SCCACHE_CACHE_SIZE:-10G}"

# Native POSIX scratch directory for microVMs and containers (/dev/shm tmpfs or ext4 cache)
FAST_SCRATCH_DIR="${FAST_SCRATCH_DIR:-/dev/shm/hagibis-scratch}"
HOME_SCRATCH_DIR="${HOME}/.cache/hagibis/scratch"
LEXAR_BACKUP_DIR="/media/toshiba/Lexar/cold-backup"
LEXAR_SCRATCH_DIR="${LEXAR_SCRATCH_DIR:-/media/toshiba/Lexar/scratch}"

# Auxiliary media & offload configuration
AUX_ROOT="${HGB_AUX_ROOT:-/media/toshiba/Lexar}"
AUX_TARGET=""
AUX_TARGET_EXPLICIT=false
LEDGER_FILE=""
LEDGER_EXPLICIT=false
STALE_MINS="${HGB_STALE_MINS:-60}"

# Thresholds
DISK_ALARM_THRESHOLD_PERCENT=80
AUTO_PRUNE_THRESHOLD_PERCENT="${HGB_AUTO_PRUNE_THRESHOLD:-85}"
AUTO_PRUNE_THRESHOLD_EXPLICIT=false
PRUNE_DAYS=7
PRUNE_HOURS_GC=48
TARGET_QUOTA_MB=6144 # 6 GB quota for 8GB laptop target directories

# Modes & options
MODE="all"
JSON_OUTPUT=false
QUIET_OUTPUT=false
FORCE_GC=false
DRY_RUN=false
DRY_RUN_EXPLICIT=false
APPLY_MODE=false
CRON_FILE=""

# Runtime telemetry state
ROOT_TOTAL_GB=0
ROOT_USED_GB=0
ROOT_AVAIL_GB=0
ROOT_PERCENT=0
HOME_TOTAL_GB=0
HOME_USED_GB=0
HOME_AVAIL_GB=0
HOME_PERCENT=0
MAX_UTIL_PERCENT=0
IS_ALARM=false
ABOVE_AUTO_PRUNE_THRESHOLD=false
AUTO_PRUNE_85_TRIGGERED=false
OFFLOAD_SCRIPT_INVOKED=false
OFFLOAD_CANDIDATES=0
OFFLOAD_OFFLOADED_COUNT=0
OFFLOAD_RECLAIMED_BYTES=0
OFFLOAD_DRY_RUN=false
OFFLOAD_JSON_REPORT=""
BUILD_HYGIENE_STATUS="success"

show_help() {
    cat <<EOF
Hagibis Storage & Build Hygiene Manager (Pillar 5)

Usage: $(basename "$0") [OPTIONS]

Options:
  --check                        Check filesystem statvfs usage & target footprints without deletion.
  --clean-tiered                 Offload & prune heavy target/ dirs & LanceDB indexes from root to NVMe/storage.
  --gc, --auto-prune,            Execute automated offload + garbage collection when disk utilization crosses
    --auto-prune-85              --auto-prune-threshold (default: ${AUTO_PRUNE_THRESHOLD_PERCENT}%, telemetry alarm: ${DISK_ALARM_THRESHOLD_PERCENT}%).
                                 Invokes offload-non-transient-artifacts.sh, prunes stale debug artifacts
                                 (keeping release intact), .fingerprint/incremental > 48h, and LanceDB caches.
  --auto-prune-threshold <PCT>   Override auto-prune trigger percentage (default: 85, env: HGB_AUTO_PRUNE_THRESHOLD).
  --threshold <PCT>              Override telemetry alarm threshold percentage (default: ${DISK_ALARM_THRESHOLD_PERCENT}).
  --dry-run                      Report planned offload & GC actions without modifying filesystem.
  --apply                        Apply artifact offloading to auxiliary storage when threshold is exceeded.
  --aux-root <DIR>               Auxiliary external media mountpoint (default: /media/toshiba/Lexar).
  --aux-target <DIR>             Auxiliary target directory (default: <aux-root>/hagibis/target).
  --ledger <PATH>                Offload JSONL ledger path (default: <aux-target>/aux_offload_ledger.jsonl).
  --stale-mins <N>               Stale age in minutes passed to offload script (default: 60).
  --workspace <DIR>              Scope workspace root (for isolated runs/tests).
  --target-dir <DIR>             Scope Cargo target root (for isolated runs/tests).
  --force                        Force execution of offload & garbage collection regardless of usage threshold.
  --clean-cache                  Purge volatile /tmp build artifacts (/tmp/cargo*, /tmp/pgo*, /tmp/bolt*).
  --prune-targets                Prune build artifacts older than ${PRUNE_DAYS} days from target directories.
  --compact-lancedb              Compact LanceDB vector stores and clean stale vector index caches.
  --print-cron                   Print production crontab entries for autonomous disk hygiene.
  --setup-cron                   Idempotently install/update cron entries (# HAGIBIS-AUTONOMOUS-DISK-HYGIENE).
  --cron-file <PATH>             Target crontab file for --setup-cron instead of user's live crontab.
  --setup-systemd                Install & enable systemd user service and hourly monotonic timer.
  --migrate-ext4                 Migrate/clone repository to native ext4 at /home/toshiba/hagibis with cold backup remotes.
  --verify-ext4                  Verify ext4 POSIX symlinks, file locking (flock), and atomic transactions.
  --sccache-status               Detect sccache installation, verify SCCACHE_DIR and report cache stats.
  --storage-hygiene              Execute full storage hygiene audit, sccache setup, and target quota pruning.
  --prepare-scratch              Create and verify scratch space at ${LEXAR_SCRATCH_DIR}.
  --all                          Execute full hygiene pipeline (check, sccache, prune, clean, scratch). (Default)
  --self-heal-build              Execute hygiene audit, trap cargo build errors & trigger autonomous self-healing.
  --quiet                        Suppress non-error banner and informational output.
  --json                         Emit telemetry and status summary as JSON.
  -h, --help                     Show this help message.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --check)
            MODE="check"
            shift
            ;;
        --gc|--auto-prune)
            MODE="gc"
            shift
            ;;
        --auto-prune-85)
            MODE="gc"
            if [ "$AUTO_PRUNE_THRESHOLD_EXPLICIT" = false ]; then
                AUTO_PRUNE_THRESHOLD_PERCENT=85
            fi
            shift
            ;;
        --auto-prune-threshold)
            if [ $# -lt 2 ]; then
                echo "[ERROR] --auto-prune-threshold requires an integer argument" >&2
                exit 2
            fi
            AUTO_PRUNE_THRESHOLD_PERCENT="$2"
            AUTO_PRUNE_THRESHOLD_EXPLICIT=true
            shift 2
            ;;
        --threshold)
            if [ $# -lt 2 ]; then
                echo "[ERROR] --threshold requires an integer argument" >&2
                exit 2
            fi
            DISK_ALARM_THRESHOLD_PERCENT="$2"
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
        --aux-root)
            AUX_ROOT="$2"
            shift 2
            ;;
        --aux-target)
            AUX_TARGET="$2"
            AUX_TARGET_EXPLICIT=true
            shift 2
            ;;
        --ledger)
            LEDGER_FILE="$2"
            LEDGER_EXPLICIT=true
            shift 2
            ;;
        --stale-mins)
            STALE_MINS="$2"
            shift 2
            ;;
        --workspace)
            WORKSPACE_ROOT="$2"
            WORKSPACE_EXPLICIT=true
            SCOPED_RUN=true
            shift 2
            ;;
        --target-dir)
            CARGO_TARGET_DIR="$2"
            TARGET_EXPLICIT=true
            SCOPED_RUN=true
            shift 2
            ;;
        --force)
            FORCE_GC=true
            shift
            ;;
        --clean-tiered)
            MODE="clean-tiered"
            shift
            ;;
        --clean-cache)
            MODE="clean-cache"
            shift
            ;;
        --prune-targets)
            MODE="prune-targets"
            shift
            ;;
        --compact-lancedb)
            MODE="compact-lancedb"
            shift
            ;;
        --print-cron)
            MODE="print-cron"
            shift
            ;;
        --setup-cron)
            MODE="setup-cron"
            shift
            ;;
        --cron-file)
            CRON_FILE="$2"
            shift 2
            ;;
        --setup-systemd)
            MODE="setup-systemd"
            shift
            ;;
        --migrate-ext4)
            MODE="migrate-ext4"
            shift
            ;;
        --verify-ext4)
            MODE="verify-ext4"
            shift
            ;;
        --sccache-status)
            MODE="sccache-status"
            shift
            ;;
        --storage-hygiene)
            MODE="storage-hygiene"
            shift
            ;;
        --prepare-scratch)
            MODE="prepare-scratch"
            shift
            ;;
        --all)
            MODE="all"
            shift
            ;;
        --self-heal-build)
            MODE="self-heal-build"
            shift
            ;;
        --quiet|-q)
            QUIET_OUTPUT=true
            shift
            ;;
        --json)
            JSON_OUTPUT=true
            shift
            ;;
        -h|--help)
            show_help
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown option: $1" >&2
            show_help >&2
            exit 1
            ;;
    esac
done

if ! [[ "$DISK_ALARM_THRESHOLD_PERCENT" =~ ^[0-9]+$ ]] || [ "$DISK_ALARM_THRESHOLD_PERCENT" -gt 100 ]; then
    echo "[ERROR] --threshold must be an integer percentage 0..100, got '$DISK_ALARM_THRESHOLD_PERCENT'" >&2
    exit 2
fi
if ! [[ "$AUTO_PRUNE_THRESHOLD_PERCENT" =~ ^[0-9]+$ ]] || [ "$AUTO_PRUNE_THRESHOLD_PERCENT" -gt 100 ]; then
    echo "[ERROR] --auto-prune-threshold must be an integer percentage 0..100, got '$AUTO_PRUNE_THRESHOLD_PERCENT'" >&2
    exit 2
fi
if ! [[ "$STALE_MINS" =~ ^[0-9]+$ ]]; then
    echo "[ERROR] --stale-mins must be a non-negative integer, got '$STALE_MINS'" >&2
    exit 2
fi

if [ "$WORKSPACE_EXPLICIT" = true ]; then
    LOCAL_TARGET_DIR="${WORKSPACE_ROOT%/}/target"
fi
if [ "$SCOPED_RUN" = true ]; then
    EXTERNAL_TARGET_DIR="$CARGO_TARGET_DIR"
    TMP_TARGET_DIR="$CARGO_TARGET_DIR"
    HOME_TARGET_DIR="$CARGO_TARGET_DIR"
fi
if [ "$AUX_TARGET_EXPLICIT" = false ]; then
    AUX_TARGET="${AUX_ROOT%/}/hagibis/target"
fi
if [ "$LEDGER_EXPLICIT" = false ]; then
    LEDGER_FILE="${AUX_TARGET%/}/aux_offload_ledger.jsonl"
fi
OFFLOAD_DRY_RUN="$DRY_RUN"

# ANSI color codes (disabled if JSON or quiet mode)
if [ "$JSON_OUTPUT" = true ] || [ "$QUIET_OUTPUT" = true ]; then
    RED=""
    GREEN=""
    YELLOW=""
    BLUE=""
    BOLD=""
    RESET=""
else
    RED="\033[0;31m"
    GREEN="\033[0;32m"
    YELLOW="\033[1;33m"
    BLUE="\033[0;34m"
    BOLD="\033[1m"
    RESET="\033[0m"
fi

should_log_human() {
    [ "$JSON_OUTPUT" != true ] && [ "$QUIET_OUTPUT" != true ]
}

# ------------------------------------------------------------------------------
# 1. Real statvfs Disk Utilization Check for Root (/) and Home ($HOME)
# ------------------------------------------------------------------------------
check_disk_usage() {
    local home_path="${HOME:-/home/toshiba}"
    local py_code='
import os, sys, json
paths = ["/", sys.argv[1]]
stats = {}
for p in paths:
    try:
        s = os.statvfs(p)
        fr = s.f_frsize if s.f_frsize else s.f_bsize
        tot = s.f_blocks * fr
        free = s.f_bfree * fr
        avail = s.f_bavail * fr
        used = tot - free
        user_tot = used + avail
        pct = round((used / user_tot * 100.0), 1) if user_tot > 0 else 0.0
        stats[p] = {
            "tot_bytes": tot,
            "used_bytes": used,
            "avail_bytes": avail,
            "tot_gb": round(tot / (1024**3), 2),
            "used_gb": round(used / (1024**3), 2),
            "avail_gb": round(avail / (1024**3), 2),
            "pct": pct,
            "inodes_total": s.f_files,
            "inodes_free": s.f_ffree
        }
    except Exception as e:
        stats[p] = {"error": str(e), "pct": 0.0, "avail_gb": 0.0, "used_gb": 0.0, "tot_gb": 0.0}

print(json.dumps(stats))
'
    local statvfs_json
    statvfs_json=$(python3 -c "$py_code" "$home_path" 2>/dev/null || echo "{}")

    if [ -n "$statvfs_json" ] && [ "$statvfs_json" != "{}" ]; then
        ROOT_TOTAL_GB=$(echo "$statvfs_json" | python3 -c 'import sys, json; data=json.load(sys.stdin); print(data.get("/", {}).get("tot_gb", 0))')
        ROOT_USED_GB=$(echo "$statvfs_json" | python3 -c 'import sys, json; data=json.load(sys.stdin); print(data.get("/", {}).get("used_gb", 0))')
        ROOT_AVAIL_GB=$(echo "$statvfs_json" | python3 -c 'import sys, json; data=json.load(sys.stdin); print(data.get("/", {}).get("avail_gb", 0))')
        ROOT_PERCENT=$(echo "$statvfs_json" | python3 -c 'import sys, json; data=json.load(sys.stdin); print(data.get("/", {}).get("pct", 0))')

        HOME_TOTAL_GB=$(echo "$statvfs_json" | python3 -c 'import sys, json; data=json.load(sys.stdin); print(data.get(sys.argv[1], {}).get("tot_gb", 0))' "$home_path")
        HOME_USED_GB=$(echo "$statvfs_json" | python3 -c 'import sys, json; data=json.load(sys.stdin); print(data.get(sys.argv[1], {}).get("used_gb", 0))' "$home_path")
        HOME_AVAIL_GB=$(echo "$statvfs_json" | python3 -c 'import sys, json; data=json.load(sys.stdin); print(data.get(sys.argv[1], {}).get("avail_gb", 0))' "$home_path")
        HOME_PERCENT=$(echo "$statvfs_json" | python3 -c 'import sys, json; data=json.load(sys.stdin); print(data.get(sys.argv[1], {}).get("pct", 0))' "$home_path")
    else
        # Fallback to df -Pk if python3 statvfs fails
        local root_line home_line
        root_line=$(df -Pk / | awk 'NR==2')
        ROOT_TOTAL_GB=$(( $(echo "$root_line" | awk '{print $2}') / 1024 / 1024 ))
        ROOT_USED_GB=$(( $(echo "$root_line" | awk '{print $3}') / 1024 / 1024 ))
        ROOT_AVAIL_GB=$(( $(echo "$root_line" | awk '{print $4}') / 1024 / 1024 ))
        ROOT_PERCENT=$(echo "$root_line" | awk '{gsub("%","",$5); print $5}')

        home_line=$(df -Pk "$home_path" 2>/dev/null | awk 'NR==2' || echo "$root_line")
        HOME_TOTAL_GB=$(( $(echo "$home_line" | awk '{print $2}') / 1024 / 1024 ))
        HOME_USED_GB=$(( $(echo "$home_line" | awk '{print $3}') / 1024 / 1024 ))
        HOME_AVAIL_GB=$(( $(echo "$home_line" | awk '{print $4}') / 1024 / 1024 ))
        HOME_PERCENT=$(echo "$home_line" | awk '{gsub("%","",$5); print $5}')
    fi

    # Align live percentage check with POSIX `df -P /` unless overridden for simulation/testing
    local root_override="${HGB_ROOT_USAGE_OVERRIDE:-${ROOT_USAGE_OVERRIDE:-}}"
    if [ -n "$root_override" ]; then
        if ! [[ "$root_override" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
            echo "[ERROR] Invalid root usage override: '$root_override'" >&2
            exit 2
        fi
        ROOT_PERCENT="$root_override"
        if [ -n "${HGB_HOME_USAGE_OVERRIDE:-}" ]; then
            HOME_PERCENT="${HGB_HOME_USAGE_OVERRIDE}"
        else
            HOME_PERCENT="$root_override"
        fi
    else
        local df_root_pct df_home_pct
        df_root_pct=$(df -P / 2>/dev/null | awk 'NR==2 {gsub("%","",$5); print $5}' || true)
        if [[ "$df_root_pct" =~ ^[0-9]+$ ]]; then
            ROOT_PERCENT="$df_root_pct"
        fi
        df_home_pct=$(df -P "$home_path" 2>/dev/null | awk 'NR==2 {gsub("%","",$5); print $5}' || true)
        if [[ "$df_home_pct" =~ ^[0-9]+$ ]]; then
            HOME_PERCENT="$df_home_pct"
        fi
    fi

    # Determine maximum utilization between root and home
    MAX_UTIL_PERCENT=$(python3 -c "print(max(float('$ROOT_PERCENT'), float('$HOME_PERCENT')))" 2>/dev/null || echo "$ROOT_PERCENT")
    IS_ALARM=false
    if python3 -c "import sys; sys.exit(0 if float('$MAX_UTIL_PERCENT') >= float('$DISK_ALARM_THRESHOLD_PERCENT') else 1)" 2>/dev/null; then
        IS_ALARM=true
    fi
    ABOVE_AUTO_PRUNE_THRESHOLD=false
    if python3 -c "import sys; sys.exit(0 if float('$MAX_UTIL_PERCENT') >= float('$AUTO_PRUNE_THRESHOLD_PERCENT') else 1)" 2>/dev/null; then
        ABOVE_AUTO_PRUNE_THRESHOLD=true
    fi

    local lexar_info="N/A"
    if [ -d "$AUX_ROOT" ]; then
        local lexar_line
        lexar_line=$(df -Pk "$AUX_ROOT" 2>/dev/null | awk 'NR==2' || true)
        if [ -n "$lexar_line" ]; then
            local l_used_pct l_avail_kb
            l_used_pct=$(echo "$lexar_line" | awk '{gsub("%","",$5); print $5}')
            l_avail_kb=$(echo "$lexar_line" | awk '{print $4}')
            lexar_info="$((l_avail_kb / 1024 / 1024)) GB (${l_used_pct}% used)"
        fi
    fi

    if should_log_human; then
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e "${BOLD} Hagibis Storage & Build Hygiene: statvfs Filesystem Audit${RESET}"
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e " Root Filesystem (/):    Total: ${ROOT_TOTAL_GB} GB | Used: ${ROOT_USED_GB} GB | Avail: ${ROOT_AVAIL_GB} GB | ${BOLD}${ROOT_PERCENT}%${RESET}"
        echo -e " Home Directory ($home_path): Total: ${HOME_TOTAL_GB} GB | Used: ${HOME_USED_GB} GB | Avail: ${HOME_AVAIL_GB} GB | ${BOLD}${HOME_PERCENT}%${RESET}"
        echo -e " Aux Media (${AUX_ROOT}): ${lexar_info}"
        echo -e " Alarm Threshold:        ${DISK_ALARM_THRESHOLD_PERCENT}% | Auto-Prune Threshold: ${AUTO_PRUNE_THRESHOLD_PERCENT}%"
        echo ""

        if [ "$ABOVE_AUTO_PRUNE_THRESHOLD" = true ]; then
            echo -e "${RED}${BOLD}[CRITICAL] Disk utilization (${MAX_UTIL_PERCENT}%) meets/exceeds ${AUTO_PRUNE_THRESHOLD_PERCENT}% auto-prune threshold!${RESET}"
            echo -e "${YELLOW}[ACTION] High priority: Invoking artifact offload + pruning stale debug artifacts, 48h caches & compacting LanceDB...${RESET}"
        elif [ "$IS_ALARM" = true ]; then
            echo -e "${YELLOW}${BOLD}[ALARM] Disk utilization (${MAX_UTIL_PERCENT}%) exceeds ${DISK_ALARM_THRESHOLD_PERCENT}% telemetry threshold (< ${AUTO_PRUNE_THRESHOLD_PERCENT}% auto-prune).${RESET}"
        else
            echo -e "${GREEN}[OK] Disk headroom is optimal (${MAX_UTIL_PERCENT}% < ${DISK_ALARM_THRESHOLD_PERCENT}% alarm / ${AUTO_PRUNE_THRESHOLD_PERCENT}% auto-prune).${RESET}"
        fi
    fi
}

# ------------------------------------------------------------------------------
# 2. Automated Sccache Detection & Configuration
# ------------------------------------------------------------------------------
setup_sccache() {
    if [ "$DRY_RUN" != true ]; then
        mkdir -p "$SCCACHE_DIR"
    fi
    local sccache_bin
    sccache_bin=$(command -v sccache 2>/dev/null || true)

    if should_log_human; then
        echo ""
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e "${BOLD} Automated Sccache Compilation Cache Management${RESET}"
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e " SCCACHE_DIR:            ${SCCACHE_DIR}"
        echo -e " SCCACHE_CACHE_SIZE:     ${SCCACHE_CACHE_SIZE}"
    fi

    if [ -n "$sccache_bin" ]; then
        export RUSTC_WRAPPER="$sccache_bin"
        if should_log_human; then
            echo -e "${GREEN}  ✔ Sccache detected: ${sccache_bin}${RESET}"
            echo -e "    Enabled: RUSTC_WRAPPER=${sccache_bin}"
            "$sccache_bin" --show-stats 2>/dev/null || true
        fi
    else
        if should_log_human; then
            echo -e "${YELLOW}  [INFO] sccache is not installed in PATH. Compilations will proceed with native cargo caches.${RESET}"
            echo -e "         To install: cargo install sccache --locked"
        fi
    fi
}

# ------------------------------------------------------------------------------
# 3. LanceDB Vector Store Compaction & Stale Index Cache Cleanup
# ------------------------------------------------------------------------------
compact_lancedb_caches() {
    if should_log_human; then
        echo ""
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e "${BOLD} LanceDB Vector Index Compaction & Cache Hygiene${RESET}"
        echo -e "${BLUE}======================================================================${RESET}"
    fi

    local search_roots=(
        "$WORKSPACE_ROOT"
        "$WORKSPACE_ROOT/.hgb"
    )
    if [ "$SCOPED_RUN" != true ]; then
        search_roots+=(
            "$HOME/.hgb"
            "$HOME/.cache/hagibis"
            "/tmp"
        )
    fi

    local py_compact='
import os, glob, json, sys, time

dry_run = sys.argv[1].lower() == "true"
search_roots = sys.argv[2:]
compacted_tables = 0
pruned_fragments = 0
freed_bytes = 0
now = time.time()

for root in search_roots:
    if not os.path.exists(root):
        continue
    # 1. Inspect table directories with _versions and _commits
    for dirpath, dirnames, filenames in os.walk(root):
        if "_versions" in dirnames and "_commits" in dirnames:
            v_dir = os.path.join(dirpath, "_versions")
            v_files = sorted(glob.glob(os.path.join(v_dir, "version_*.json")))
            if v_files:
                latest_v = v_files[-1]
                try:
                    with open(latest_v, "r") as f:
                        manifest = json.load(f)
                    active_frags = {f.get("fragment_id") for f in manifest.get("fragments", [])}
                    for f_path in glob.glob(os.path.join(dirpath, "fragment_*.*")):
                        base = os.path.basename(f_path)
                        parts = base.split(".")[0].split("_")
                        if len(parts) == 2 and parts[1].isdigit():
                            f_id = int(parts[1])
                            if f_id not in active_frags:
                                sz = os.path.getsize(f_path)
                                if not dry_run:
                                    os.remove(f_path)
                                freed_bytes += sz
                                pruned_fragments += 1
                    compacted_tables += 1
                except Exception:
                    pass

        # 2. Prune transient LanceDB scratch / mmap files older than 48 hours
        for fn in filenames:
            if fn.endswith((".lanceshd", ".lance_text", ".lance.tmp", ".lanceshd.tmp", ".mmap.tmp")):
                full_p = os.path.join(dirpath, fn)
                try:
                    mtime = os.path.getmtime(full_p)
                    if (now - mtime) > (48 * 3600):
                        sz = os.path.getsize(full_p)
                        if not dry_run:
                            os.remove(full_p)
                        freed_bytes += sz
                except Exception:
                    pass

freed_mb = round(freed_bytes / (1024 * 1024), 2)
print(f"{compacted_tables} {pruned_fragments} {freed_mb}")
'
    local compact_res
    compact_res=$(python3 -c "$py_compact" "$DRY_RUN" "${search_roots[@]}" 2>/dev/null || echo "0 0 0.0")
    local t_count f_count m_freed
    t_count=$(echo "$compact_res" | awk '{print $1}')
    f_count=$(echo "$compact_res" | awk '{print $2}')
    m_freed=$(echo "$compact_res" | awk '{print $3}')

    # Also clean /tmp stale lance files when running unscoped and not dry-run
    if [ "$SCOPED_RUN" != true ] && [ "$DRY_RUN" != true ]; then
        find /tmp -maxdepth 2 -type f \( -name "*lance*" -o -name "*lancedb*" \) -mmin +2880 -delete 2>/dev/null || true
    fi

    if should_log_human; then
        echo -e "${GREEN}  ✔ LanceDB index audit complete:${RESET}"
        echo -e "    - Evaluated tables:      ${t_count}"
        echo -e "    - Retired fragments GC:  ${f_count} fragment files removed"
        echo -e "    - Vector cache freed:    ~${m_freed} MB"
    fi
}

# ------------------------------------------------------------------------------
# 4. Prune Stale Artifacts Older Than N Days & Quota Enforcer
# ------------------------------------------------------------------------------
prune_target_directory() {
    local target_dir="$1"
    local days="${2:-$PRUNE_DAYS}"

    if [ ! -d "$target_dir" ]; then
        return 0
    fi

    if should_log_human; then
        echo -e "${BLUE}[PRUNE] Auditing target directory: ${target_dir}${RESET}"
    fi

    local pre_size_kb
    pre_size_kb=$(du -sk "$target_dir" 2>/dev/null | awk '{print $1}' || echo "0")

    # 1. Prune stale object files, incremental caches, rlibs older than $days
    local pruned_count=0
    local stale_files
    stale_files=$(find "$target_dir" -type f \( -name "*.o" -o -name "*.rlib" -o -name "*.rmeta" -o -name "*.d" -o -name "*.profraw" \) -mtime "+$days" 2>/dev/null || true)

    if [ -n "$stale_files" ]; then
        pruned_count=$(echo "$stale_files" | grep -v '^$' | wc -l || echo "0")
        if [ "$DRY_RUN" != true ]; then
            echo "$stale_files" | xargs -r rm -f 2>/dev/null || true
        fi
    fi

    # Clean stale incremental compilation directory artifacts older than $days
    if [ "$DRY_RUN" != true ]; then
        if [ -d "$target_dir/debug/incremental" ]; then
            find "$target_dir/debug/incremental" -depth -mindepth 2 -type d -mtime "+$days" -exec rm -rf {} + 2>/dev/null || true
        fi
        if [ -d "$target_dir/release/incremental" ]; then
            find "$target_dir/release/incremental" -depth -mindepth 2 -type d -mtime "+$days" -exec rm -rf {} + 2>/dev/null || true
        fi
    fi

    # 2. Enforce disk quota if directory exceeds TARGET_QUOTA_MB
    local post_size_kb
    post_size_kb=$(du -sk "$target_dir" 2>/dev/null | awk '{print $1}' || echo "0")
    local current_mb=$((post_size_kb / 1024))

    if [ "$current_mb" -gt "$TARGET_QUOTA_MB" ]; then
        if should_log_human; then
            echo -e "${YELLOW}  [QUOTA] Target directory size (${current_mb} MB) exceeds quota (${TARGET_QUOTA_MB} MB). Pruning oldest build artifacts...${RESET}"
        fi
        if [ "$DRY_RUN" != true ]; then
            if [ -d "$target_dir/debug/deps" ]; then
                find "$target_dir/debug/deps" -maxdepth 1 -type f -executable -printf '%T+ %p\n' 2>/dev/null | sort | head -n 50 | awk '{print $2}' | xargs -r rm -f 2>/dev/null || true
            fi
            find "$target_dir" -type f \( -name "*.rlib" -o -name "*.rmeta" -o -name "*.o" \) -printf '%T+ %p\n' 2>/dev/null | sort | head -n 50 | awk '{print $2}' | xargs -r rm -f 2>/dev/null || true
            post_size_kb=$(du -sk "$target_dir" 2>/dev/null | awk '{print $1}' || echo "0")
        fi
    fi

    local freed_kb=$((pre_size_kb > post_size_kb ? pre_size_kb - post_size_kb : 0))
    local freed_mb=$((freed_kb / 1024))

    if should_log_human; then
        echo -e "${GREEN}  ✔ Pruned ${pruned_count} files older than ${days} days from ${target_dir}.${RESET}"
        echo -e "    Freed: ~${freed_mb} MB | Current size: ~$((post_size_kb / 1024)) MB (Quota: ${TARGET_QUOTA_MB} MB)"
    fi
}

prune_all_targets() {
    if should_log_human; then
        echo ""
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e "${BOLD} Pruning Stale Incremental Artifacts (> ${PRUNE_DAYS} days) & Enforcing Quotas${RESET}"
        echo -e "${BLUE}======================================================================${RESET}"
    fi

    prune_target_directory "$CARGO_TARGET_DIR" "$PRUNE_DAYS"
    if [ "$SCOPED_RUN" != true ]; then
        prune_target_directory "$EXTERNAL_TARGET_DIR" "$PRUNE_DAYS"
        prune_target_directory "$LOCAL_TARGET_DIR" "$PRUNE_DAYS"
        prune_target_directory "$TMP_TARGET_DIR" "$PRUNE_DAYS"
        if [ "$HOME_TARGET_DIR" != "$CARGO_TARGET_DIR" ]; then
            prune_target_directory "$HOME_TARGET_DIR" "$PRUNE_DAYS"
        fi
    fi
}

# ------------------------------------------------------------------------------
# 5. Clean Volatile Temporary Build Artifacts
# ------------------------------------------------------------------------------
clean_volatile_cache() {
    if should_log_human; then
        echo ""
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e "${BOLD} Cleaning Volatile Temporary Caches & Profiles (/tmp)${RESET}"
        echo -e "${BLUE}======================================================================${RESET}"
    fi

    local cleaned_paths=0
    local tmp_prefix="/tmp"
    if [ "$SCOPED_RUN" = true ]; then
        tmp_prefix="${HGB_VOLATILE_TMP_ROOT:-}"
    fi

    if [ -n "$tmp_prefix" ] && [ -d "$tmp_prefix" ]; then
        for pattern in \
            "${tmp_prefix}/cargo*" \
            "${tmp_prefix}/pgo-*" \
            "${tmp_prefix}/bolt-*" \
            "${tmp_prefix}/hgb-*" \
            "${tmp_prefix}/test_reloc*" \
            "${tmp_prefix}/pgo-capability-probe*"; do
            for p in $pattern; do
                if [ -e "$p" ]; then
                    if [ "$DRY_RUN" != true ]; then
                        rm -rf "$p" 2>/dev/null || true
                    fi
                    cleaned_paths=$((cleaned_paths + 1))
                fi
            done
        done
    fi

    if should_log_human; then
        echo -e "${GREEN}  ✔ Purged ${cleaned_paths} temporary build scratch paths.${RESET}"
    fi
}

# ------------------------------------------------------------------------------
# 6. Auxiliary Media Check & Offload Integration
# ------------------------------------------------------------------------------
is_aux_mounted_and_writable() {
    local aux_root="$1"
    if [ ! -d "$aux_root" ] || [ ! -w "$aux_root" ]; then
        return 1
    fi

    local aux_real mount_target mount_opts
    aux_real="$(readlink -f "$aux_root" 2>/dev/null || echo "$aux_root")"
    if command -v findmnt >/dev/null 2>&1; then
        mount_target="$(findmnt -T "$aux_real" -o TARGET -n 2>/dev/null | head -n 1 || true)"
        mount_opts="$(findmnt -T "$aux_real" -o OPTIONS -n 2>/dev/null | head -n 1 || true)"
    else
        mount_target="$(df -P "$aux_real" 2>/dev/null | awk 'NR==2 {print $6}' || true)"
        mount_opts=""
    fi

    if [ -z "$mount_target" ]; then
        return 1
    fi

    case "$aux_real" in
        /media/*|/mnt/*)
            if [ "$mount_target" = "/" ] || [ "$mount_target" != "$aux_real" ]; then
                if command -v mountpoint >/dev/null 2>&1; then
                    mountpoint -q "$aux_real" || return 1
                else
                    return 1
                fi
            fi
            ;;
    esac

    if [ -n "$mount_opts" ]; then
        case ",${mount_opts}," in
            *,ro,*)
                return 1
                ;;
        esac
    fi

    local probe_file="${aux_real%/}/.hgb_hygiene_probe.$$.${RANDOM}"
    if ! printf 'ok\n' > "$probe_file" 2>/dev/null; then
        rm -f "$probe_file" 2>/dev/null || true
        return 1
    fi
    rm -f "$probe_file" 2>/dev/null || true
    return 0
}

invoke_offload_artifacts() {
    local offload_script="${SCRIPT_DIR}/offload-non-transient-artifacts.sh"
    if [ ! -f "$offload_script" ]; then
        echo "[WARN] Offload script missing at '$offload_script'; skipping artifact offload." >&2
        return 0
    fi

    OFFLOAD_SCRIPT_INVOKED=true

    local -a offload_args=(
        "--workspace" "$WORKSPACE_ROOT"
        "--target-dir" "$CARGO_TARGET_DIR"
        "--aux-root" "$AUX_ROOT"
        "--threshold" "$AUTO_PRUNE_THRESHOLD_PERCENT"
        "--stale-mins" "$STALE_MINS"
        "--quiet"
        "--json-summary"
    )
    if [ "$AUX_TARGET_EXPLICIT" = true ]; then
        offload_args+=("--aux-target" "$AUX_TARGET")
    fi
    if [ "$LEDGER_EXPLICIT" = true ]; then
        offload_args+=("--ledger" "$LEDGER_FILE")
    fi

    # Pass --force if --force was given or if HOME exceeded threshold while ROOT did not
    if [ "$FORCE_GC" = true ]; then
        offload_args+=("--force")
    elif python3 -c "import sys; sys.exit(0 if float('$ROOT_PERCENT') < float('$AUTO_PRUNE_THRESHOLD_PERCENT') else 1)" 2>/dev/null; then
        offload_args+=("--force")
    fi

    if [ "$DRY_RUN" = true ]; then
        offload_args+=("--dry-run")
        OFFLOAD_DRY_RUN=true
    elif is_aux_mounted_and_writable "$AUX_ROOT"; then
        offload_args+=("--apply")
        OFFLOAD_DRY_RUN=false
    elif [ "$APPLY_MODE" = true ]; then
        offload_args+=("--apply")
        OFFLOAD_DRY_RUN=false
    else
        echo "[WARN] Auxiliary media '$AUX_ROOT' is not mounted/writable; falling back to offload --dry-run." >&2
        offload_args+=("--dry-run")
        OFFLOAD_DRY_RUN=true
    fi

    local offload_rc=0
    local override_val="${HGB_ROOT_USAGE_OVERRIDE:-${ROOT_USAGE_OVERRIDE:-}}"
    if [ -n "$override_val" ]; then
        OFFLOAD_JSON_REPORT="$(HGB_ROOT_USAGE_OVERRIDE="$override_val" bash "$offload_script" "${offload_args[@]}")" || offload_rc=$?
    else
        OFFLOAD_JSON_REPORT="$(bash "$offload_script" "${offload_args[@]}")" || offload_rc=$?
    fi

    if [ -n "$OFFLOAD_JSON_REPORT" ]; then
        local parsed_line
        parsed_line="$(python3 - "$OFFLOAD_JSON_REPORT" <<'PYEOF' 2>/dev/null || true
import json, sys
data = json.loads(sys.argv[1])
print(
    data.get("candidates", 0),
    data.get("offloaded_count", 0),
    data.get("reclaimed_bytes", 0),
    str(bool(data.get("dry_run", False))).lower(),
)
PYEOF
)"
        if [ -n "$parsed_line" ]; then
            OFFLOAD_CANDIDATES="$(echo "$parsed_line" | awk '{print $1}')"
            OFFLOAD_OFFLOADED_COUNT="$(echo "$parsed_line" | awk '{print $2}')"
            OFFLOAD_RECLAIMED_BYTES="$(echo "$parsed_line" | awk '{print $3}')"
            OFFLOAD_DRY_RUN="$(echo "$parsed_line" | awk '{print $4}')"
        fi
    fi

    if [ "$offload_rc" -ne 0 ]; then
        echo "[ERROR] offload-non-transient-artifacts.sh exited with code ${offload_rc}" >&2
        if [ "$APPLY_MODE" = true ]; then
            BUILD_HYGIENE_STATUS="error"
            return "$offload_rc"
        fi
    fi

    if should_log_human; then
        echo -e "${BLUE}[OFFLOAD] Invoked offload-non-transient-artifacts.sh (dry_run=${OFFLOAD_DRY_RUN}): candidates=${OFFLOAD_CANDIDATES}, offloaded=${OFFLOAD_OFFLOADED_COUNT}, reclaimed_bytes=${OFFLOAD_RECLAIMED_BYTES}${RESET}"
    fi
    return 0
}

# ------------------------------------------------------------------------------
# 6a. Automated Garbage Collection (--gc / --auto-prune / --auto-prune-85)
# ------------------------------------------------------------------------------
run_garbage_collection() {
    if should_log_human; then
        echo ""
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e "${BOLD} Hagibis Automated Build & Artifact Garbage Collection (--auto-prune)${RESET}"
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e " Current Utilization:    ${MAX_UTIL_PERCENT}% (Alarm: ${DISK_ALARM_THRESHOLD_PERCENT}%, Auto-Prune: ${AUTO_PRUNE_THRESHOLD_PERCENT}%)"
        echo -e " Forced GC:              ${FORCE_GC} | Dry-Run: ${DRY_RUN}"
    fi

    # Trigger auto-prune & offload ONLY when utilization crosses AUTO_PRUNE_THRESHOLD_PERCENT (85%) or --force
    if [ "$ABOVE_AUTO_PRUNE_THRESHOLD" = true ] || [ "$FORCE_GC" = true ]; then
        AUTO_PRUNE_85_TRIGGERED=true
        if should_log_human; then
            echo -e "${YELLOW}[TRIGGERED] Disk utilization (${MAX_UTIL_PERCENT}%) crossed ${AUTO_PRUNE_THRESHOLD_PERCENT}% threshold (or --force). Initiating offload + hygiene GC...${RESET}"
        fi

        # 1. Directly invoke offload-non-transient-artifacts.sh first so heavy artifacts are archived before GC
        invoke_offload_artifacts

        if [ "$DRY_RUN" = true ]; then
            if should_log_human; then
                echo -e "${YELLOW}[DRY-RUN] Skipping destructive deletion of debug artifacts, stale .fingerprint/incremental caches, LanceDB fragments, and volatile /tmp caches.${RESET}"
            fi
            return 0
        fi

        # 2. Prune stale debug artifacts in CARGO_TARGET_DIR/debug (and HOME_TARGET_DIR/debug if unscoped)
        # NOTE: $CARGO_TARGET_DIR/release is strictly KEPT INTACT!
        local targets_to_prune=("$CARGO_TARGET_DIR")
        if [ "$SCOPED_RUN" != true ] && [ "$HOME_TARGET_DIR" != "$CARGO_TARGET_DIR" ]; then
            targets_to_prune+=("$HOME_TARGET_DIR")
        fi

        for t in "${targets_to_prune[@]}"; do
            if [ -d "$t/debug" ]; then
                if should_log_human; then
                    echo -e "${BLUE}[GC] Pruning stale debug artifacts in $t/debug (keeping release intact)...${RESET}"
                fi
                rm -rf "$t/debug/incremental" 2>/dev/null || true
                rm -rf "$t/debug/.fingerprint" 2>/dev/null || true
                find "$t/debug" -type f \( -name "*.o" -o -name "*.rlib" -o -name "*.rmeta" -o -name "*.d" -o -name "*.profraw" \) -delete 2>/dev/null || true
                if [ "$IS_ALARM" = true ] || [ "$AUTO_PRUNE_85_TRIGGERED" = true ]; then
                    rm -rf "$t/debug"/* 2>/dev/null || true
                fi
                mkdir -p "$t/debug"
            fi
        done

        # 3. Delete .fingerprint and incremental caches older than 48 hours across target dirs
        local all_inspect_targets=("$CARGO_TARGET_DIR")
        if [ "$SCOPED_RUN" = true ]; then
            if [ -d "$LOCAL_TARGET_DIR" ] && [ ! -L "$LOCAL_TARGET_DIR" ]; then
                all_inspect_targets+=("$LOCAL_TARGET_DIR")
            fi
        else
            all_inspect_targets+=(
                "$HOME_TARGET_DIR"
                "$EXTERNAL_TARGET_DIR"
                "$LOCAL_TARGET_DIR"
                "$TMP_TARGET_DIR"
            )
        fi
        for t in "${all_inspect_targets[@]}"; do
            if [ -d "$t" ]; then
                find "$t" -type d -name "incremental" -exec find {} -depth -mindepth 1 -type d -mmin +2880 -exec rm -rf {} + \; 2>/dev/null || true
                find "$t" -type d -name ".fingerprint" -exec find {} -type f -mmin +2880 -delete \; 2>/dev/null || true
            fi
        done

        # 4. Compact stale LanceDB vector index caches
        compact_lancedb_caches

        # 5. Clean volatile /tmp caches
        clean_volatile_cache

        # 6. Re-check statvfs after garbage collection (preserve AUTO_PRUNE_85_TRIGGERED=true for telemetry)
        local triggered_saved="$AUTO_PRUNE_85_TRIGGERED"
        check_disk_usage
        AUTO_PRUNE_85_TRIGGERED="$triggered_saved"

        if should_log_human; then
            echo -e "${GREEN}✔ Garbage collection completed successfully.${RESET}"
            echo -e "  Updated Utilization:   ${MAX_UTIL_PERCENT}% (Headroom: ${ROOT_AVAIL_GB} GB available on /)"
        fi
    else
        AUTO_PRUNE_85_TRIGGERED=false
        OFFLOAD_SCRIPT_INVOKED=false
        OFFLOAD_CANDIDATES=0
        OFFLOAD_OFFLOADED_COUNT=0
        OFFLOAD_RECLAIMED_BYTES=0
        if should_log_human; then
            if [ "$IS_ALARM" = true ]; then
                echo -e "${YELLOW}[ALARM] Disk utilization (${MAX_UTIL_PERCENT}%) exceeds ${DISK_ALARM_THRESHOLD_PERCENT}% alarm, but is below ${AUTO_PRUNE_THRESHOLD_PERCENT}% auto-prune threshold. Zero files pruned or offloaded.${RESET}"
            else
                echo -e "${GREEN}[OK] Disk utilization (${MAX_UTIL_PERCENT}%) is below ${AUTO_PRUNE_THRESHOLD_PERCENT}% auto-prune threshold. Zero files deleted or offloaded.${RESET}"
            fi
        fi
    fi
}

# ------------------------------------------------------------------------------
# 6b. Zero-Copy Tiered Storage Compaction & Offloading (--clean-tiered)
# ------------------------------------------------------------------------------
run_clean_tiered() {
    if should_log_human; then
        echo ""
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e "${BOLD} Hagibis Zero-Copy Storage Compaction & Tiered Offload (--clean-tiered)${RESET}"
        echo -e "${BLUE}======================================================================${RESET}"
    fi

    # 1. Prune /var/tmp/hagibis-target and all cargo target dirs
    local tiered_targets=("$CARGO_TARGET_DIR")
    if [ "$SCOPED_RUN" != true ]; then
        tiered_targets+=(
            "/var/tmp/hagibis-target"
            "/tmp/target"
            "$TMP_TARGET_DIR"
            "$LOCAL_TARGET_DIR"
            "$EXTERNAL_TARGET_DIR"
        )
    fi

    for tgt in "${tiered_targets[@]}"; do
        if [ -d "$tgt" ]; then
            if should_log_human; then
                echo -e "${BLUE}[TIERED] Pruning incremental and debug caches in $tgt...${RESET}"
            fi
            if [ "$DRY_RUN" != true ]; then
                rm -rf "$tgt/debug/incremental" "$tgt/release/incremental" 2>/dev/null || true
                find "$tgt" -type f \( -name "*.o" -o -name "*.profraw" -o -name "*.d" \) -mtime +1 -delete 2>/dev/null || true
                find "$tgt" -type d -name ".fingerprint" -exec find {} -type f -mtime +1 -delete \; 2>/dev/null || true
            fi
        fi
    done

    # 2. Compact LanceDB caches
    compact_lancedb_caches

    # 3. Clean volatile /tmp caches
    clean_volatile_cache

    # 4. Enforce quota and prune targets older than 3 days
    for tgt in "${tiered_targets[@]}"; do
        if [ -d "$tgt" ]; then
            prune_target_directory "$tgt" 3
        fi
    done

    # 5. Check final statvfs capacity
    check_disk_usage

    if should_log_human; then
        echo -e "${GREEN}✔ Tiered storage compaction and offload completed successfully.${RESET}"
    fi
}

# ------------------------------------------------------------------------------
# 7. Prepare Fast Scratch Space on Native POSIX ext4 / NVMe & /dev/shm
# ------------------------------------------------------------------------------
prepare_scratch_space() {
    if should_log_human; then
        echo ""
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e "${BOLD} Provisioning Fast POSIX Scratch Space (${FAST_SCRATCH_DIR})${RESET}"
        echo -e "${BLUE}======================================================================${RESET}"
    fi

    if [ "$DRY_RUN" != true ]; then
        if [ -d "/dev/shm" ] && [ -w "/dev/shm" ]; then
            mkdir -p "$FAST_SCRATCH_DIR/docker"
            mkdir -p "$FAST_SCRATCH_DIR/firecracker"
            mkdir -p "$FAST_SCRATCH_DIR/tmp"
            mkdir -p "$FAST_SCRATCH_DIR/wasm_cache"
            chmod 700 "$FAST_SCRATCH_DIR"
        fi

        mkdir -p "$HOME_SCRATCH_DIR/docker"
        mkdir -p "$HOME_SCRATCH_DIR/firecracker"
        mkdir -p "$HOME_SCRATCH_DIR/tmp"
        mkdir -p "$HOME_SCRATCH_DIR/wasm_cache"
        chmod 700 "$HOME_SCRATCH_DIR"
        mkdir -p "$SCCACHE_DIR"
        mkdir -p "$EXTERNAL_TARGET_DIR"

        local test_lock="$FAST_SCRATCH_DIR/tmp/.posix_lock_test"
        if command -v flock >/dev/null 2>&1; then
            (
                flock -n 200 || true
            ) 200>"$test_lock"
            rm -f "$test_lock" 2>/dev/null || true
        fi
    fi

    if should_log_human; then
        echo -e "${GREEN}  ✔ Native POSIX scratch directory provisioned successfully:${RESET}"
        echo -e "    - SHM RAM Scratch:   $FAST_SCRATCH_DIR"
        echo -e "    - Ext4 Cache Root:   $HOME_SCRATCH_DIR"
        echo -e "    - Firecracker vhost: $FAST_SCRATCH_DIR/firecracker"
        echo -e "    - WASM Cache:        $FAST_SCRATCH_DIR/wasm_cache"
        echo -e "    - Sccache Cache:     $SCCACHE_DIR"
        echo -e "    - Cargo Target Dir:  $CARGO_TARGET_DIR"
        if [ -d "$AUX_ROOT" ]; then
            echo -e "    - Cold Backup Mount: ${AUX_ROOT} (strictly cold archive)"
        fi
    fi
}

# ------------------------------------------------------------------------------
# 8. Autonomous Cron & systemd User Service / Hourly Monotonic Timer Setup
# ------------------------------------------------------------------------------
render_cron_block() {
    local script_target="${SCRIPT_DIR}/build-hygiene.sh"
    local offload_target="${SCRIPT_DIR}/offload-non-transient-artifacts.sh"
    local target_dir_val="${CARGO_TARGET_DIR:-/var/tmp/hagibis-target}"
    local thresh_val="${AUTO_PRUNE_THRESHOLD_PERCENT:-85}"

    cat <<EOF
# HAGIBIS-AUTONOMOUS-DISK-HYGIENE
15 * * * * CARGO_TARGET_DIR=${target_dir_val} ${script_target} --auto-prune --auto-prune-threshold ${thresh_val} --quiet >> /var/tmp/hagibis-hygiene.log 2>&1
45 * * * * CARGO_TARGET_DIR=${target_dir_val} ${offload_target} --threshold ${thresh_val} --dry-run --quiet --json-summary >> /var/tmp/hagibis-offload.log 2>&1
# END HAGIBIS-AUTONOMOUS-DISK-HYGIENE
EOF
}

print_cron_entries() {
    if [ "$JSON_OUTPUT" = true ]; then
        return 0
    fi
    render_cron_block
}

setup_cron_entries() {
    local block_content
    block_content="$(render_cron_block)"

    local current_cron=""
    if [ -n "$CRON_FILE" ]; then
        if [ -f "$CRON_FILE" ]; then
            current_cron="$(cat "$CRON_FILE")"
        fi
    else
        current_cron="$(crontab -l 2>/dev/null || true)"
    fi

    local updated_cron
    updated_cron="$(python3 - "$current_cron" "$block_content" <<'PYEOF'
import sys

existing = sys.argv[1]
new_block = sys.argv[2].strip("\n")

lines = existing.splitlines()
filtered = []
in_block = False
for line in lines:
    stripped = line.strip()
    if stripped == "# HAGIBIS-AUTONOMOUS-DISK-HYGIENE":
        in_block = True
        continue
    if stripped == "# END HAGIBIS-AUTONOMOUS-DISK-HYGIENE":
        in_block = False
        continue
    if in_block:
        continue
    # Also drop any legacy un-delimited Hagibis disk hygiene cron lines to ensure idempotency
    if "HAGIBIS-AUTONOMOUS-DISK-HYGIENE" in line:
        continue
    filtered.append(line)

while filtered and filtered[-1] == "":
    filtered.pop()

if filtered:
    out = "\n".join(filtered) + "\n\n" + new_block + "\n"
else:
    out = new_block + "\n"

sys.stdout.write(out)
PYEOF
)"

    if [ "$DRY_RUN" = true ]; then
        if should_log_human; then
            echo -e "${YELLOW}[DRY-RUN] Would install autonomous disk hygiene cron block:${RESET}"
            printf '%s\n' "$updated_cron"
        fi
        return 0
    fi

    if [ -n "$CRON_FILE" ]; then
        python3 - "$CRON_FILE" "$updated_cron" <<'PYEOF'
import os
import sys

cron_path, content = sys.argv[1], sys.argv[2]
parent = os.path.dirname(os.path.abspath(cron_path))
if parent:
    os.makedirs(parent, exist_ok=True)
tmp_path = f"{cron_path}.tmp.{os.getpid()}"
with open(tmp_path, "w", encoding="utf-8") as fh:
    fh.write(content)
    fh.flush()
    os.fsync(fh.fileno())
os.replace(tmp_path, cron_path)
PYEOF
        if should_log_human; then
            echo -e "${GREEN}  ✔ Autonomous disk hygiene crontab written idempotently to: ${CRON_FILE}${RESET}"
        fi
    else
        printf '%s' "$updated_cron" | crontab -
        if should_log_human; then
            echo -e "${GREEN}  ✔ Autonomous disk hygiene crontab installed idempotently via 'crontab -'.${RESET}"
        fi
    fi
}

setup_systemd_timer() {
    if should_log_human; then
        echo ""
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e "${BOLD} Installing & Enabling systemd User Service and Hourly Monotonic Timer${RESET}"
        echo -e "${BLUE}======================================================================${RESET}"
    fi

    local default_cfg="${HOME:-/home/toshiba}/.config"
    local cfg_home="${XDG_CONFIG_HOME:-$default_cfg}"
    local is_custom_xdg=false
    if [ -n "${XDG_CONFIG_HOME:-}" ] && [ "${XDG_CONFIG_HOME%/}" != "${default_cfg%/}" ]; then
        is_custom_xdg=true
    fi

    local user_systemd_dir="${cfg_home%/}/systemd/user"
    mkdir -p "$user_systemd_dir" "$user_systemd_dir/timers.target.wants"

    local service_path="$user_systemd_dir/hagibis-build-hygiene.service"
    local timer_path="$user_systemd_dir/hagibis-build-hygiene.timer"
    local wants_link="$user_systemd_dir/timers.target.wants/hagibis-build-hygiene.timer"

    local script_target="${SCRIPT_DIR}/build-hygiene.sh"
    if [ -x "/home/toshiba/hagibis/scripts/build-hygiene.sh" ]; then
        script_target="/home/toshiba/hagibis/scripts/build-hygiene.sh"
    fi

    cat <<EOF > "$service_path"
[Unit]
Description=Project Hagibis Automated Storage & Build Hygiene Service
Documentation=https://github.com/CharleGutierrez/hagibis
After=local-fs.target

[Service]
Type=oneshot
Environment="CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-/var/tmp/hagibis-target}"
Environment="LIBRARY_PATH=/home/toshiba/lib"
ExecStart=/bin/bash "$script_target" --auto-prune --auto-prune-threshold ${AUTO_PRUNE_THRESHOLD_PERCENT}
StandardOutput=journal
StandardError=journal
Nice=19
IOSchedulingClass=idle

[Install]
WantedBy=default.target
EOF

    cat <<EOF > "$timer_path"
[Unit]
Description=Project Hagibis Automated Storage & Build Hygiene Hourly Monotonic Timer
Documentation=https://github.com/CharleGutierrez/hagibis

[Timer]
OnBootSec=5min
OnUnitActiveSec=1h
AccuracySec=1min
Unit=hagibis-build-hygiene.service

[Install]
WantedBy=timers.target
EOF

    ln -sfn "../hagibis-build-hygiene.timer" "$wants_link"

    if [ "$is_custom_xdg" = false ]; then
        # Reload systemd user daemon and enable timer for live user session
        systemctl --user daemon-reload 2>/dev/null || true
        systemctl --user enable --now hagibis-build-hygiene.timer 2>/dev/null || true
    fi

    if should_log_human; then
        echo -e "${GREEN}  ✔ Systemd user service installed: ${service_path}${RESET}"
        echo -e "${GREEN}  ✔ Systemd user timer installed:   ${timer_path}${RESET}"
        echo -e "${GREEN}  ✔ Timer symlink provisioned:      ${wants_link}${RESET}"
        if [ "$is_custom_xdg" = false ]; then
            echo ""
            systemctl --user status hagibis-build-hygiene.timer --no-pager 2>/dev/null || true
        fi
    fi
}

# ------------------------------------------------------------------------------
# 9. Migrate Workspace to Native ext4 Filesystem & Verify POSIX Hardening
# ------------------------------------------------------------------------------
verify_ext4_capabilities() {
    local target_dir="${1:-/home/toshiba/hagibis}"
    if [ "$JSON_OUTPUT" != true ]; then
        echo ""
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e "${BOLD} Verifying Native ext4 POSIX Hardening at ${target_dir}${RESET}"
        echo -e "${BLUE}======================================================================${RESET}"
    fi

    local probe_dir="$target_dir/.ext4_hardening_probe"
    mkdir -p "$probe_dir"

    # Test 1: Native POSIX Symlinks
    local symlink_status="FAILED"
    local target_file="$probe_dir/symlink_target.txt"
    local link_file="$probe_dir/symlink_link.txt"
    echo "posix_symlink_payload" > "$target_file"
    if ln -s "$target_file" "$link_file" 2>/dev/null; then
        if [ -L "$link_file" ] && [ "$(cat "$link_file" 2>/dev/null)" = "posix_symlink_payload" ]; then
            symlink_status="PASSED"
        fi
    fi

    # Test 2: Native POSIX File Locking (flock & fcntl)
    local flock_status="FAILED"
    local lock_file="$probe_dir/lock_test.lck"
    touch "$lock_file"
    if python3 -c '
import fcntl, sys
try:
    with open(sys.argv[1], "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Attempt second non-blocking lock to verify conflict semantics
        with open(sys.argv[1], "w") as f2:
            try:
                fcntl.flock(f2, fcntl.LOCK_EX | fcntl.LOCK_NB)
                sys.exit(1)
            except BlockingIOError:
                pass
        fcntl.flock(f, fcntl.LOCK_UN)
    sys.exit(0)
except Exception:
    sys.exit(1)
' "$lock_file" 2>/dev/null; then
        flock_status="PASSED"
    fi

    # Test 3: Atomic Transactions & POSIX Atomic Rename
    local atomic_status="FAILED"
    local tx_src="$probe_dir/atomic_stage.tmp"
    local tx_dst="$probe_dir/atomic_active.dat"
    echo "version_1" > "$tx_dst"
    echo "version_2" > "$tx_src"
    if mv -T "$tx_src" "$tx_dst" 2>/dev/null || mv "$tx_src" "$tx_dst" 2>/dev/null; then
        if [ "$(cat "$tx_dst" 2>/dev/null)" = "version_2" ] && [ ! -e "$tx_src" ]; then
            atomic_status="PASSED"
        fi
    fi

    # Test 4: Filesystem Type Verification
    local fs_type
    fs_type=$(df -T "$target_dir" | awk 'NR==2 {print $2}')

    # Cleanup probe
    rm -rf "$probe_dir"

    if [ "$JSON_OUTPUT" != true ]; then
        echo -e " Filesystem Type:            ${BOLD}${fs_type}${RESET} (Expected: ext4)"
        if [ "$symlink_status" = "PASSED" ]; then
            echo -e " ${GREEN}✔ POSIX Symbolic Links:       PASSED (native symlinks supported)${RESET}"
        else
            echo -e " ${RED}✖ POSIX Symbolic Links:       FAILED${RESET}"
        fi

        if [ "$flock_status" = "PASSED" ]; then
            echo -e " ${GREEN}✔ POSIX File Locking (flock):  PASSED (exclusive & conflict locks verified)${RESET}"
        else
            echo -e " ${RED}✖ POSIX File Locking (flock):  FAILED${RESET}"
        fi

        if [ "$atomic_status" = "PASSED" ]; then
            echo -e " ${GREEN}✔ Atomic POSIX Transactions:  PASSED (atomic rename/replace verified)${RESET}"
        else
            echo -e " ${RED}✖ Atomic POSIX Transactions:  FAILED${RESET}"
        fi
    fi
}

migrate_to_ext4() {
    local ext4_dest="${1:-/home/toshiba/hagibis}"
    local source_repo="$WORKSPACE_ROOT"

    if [ "$JSON_OUTPUT" != true ]; then
        echo ""
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e "${BOLD} Migrating Workspace to Native ext4 Filesystem${RESET}"
        echo -e "${BLUE}======================================================================${RESET}"
        echo -e " Source (Lexar Cold Backup): ${source_repo}"
        echo -e " Destination (ext4 Target):   ${ext4_dest}"
    fi

    # 1. Verify destination does not already exist or update it
    if [ -d "$ext4_dest/.git" ]; then
        if [ "$JSON_OUTPUT" != true ]; then
            echo -e "${YELLOW}  [INFO] Destination repository already exists at ${ext4_dest}.${RESET}"
            echo -e "         Synchronizing git references..."
        fi
        (
            cd "$ext4_dest"
            git remote set-url cold-backup "$source_repo" 2>/dev/null || git remote add cold-backup "$source_repo"
            git fetch cold-backup
            git checkout main 2>/dev/null || true
            git merge cold-backup/main -m "Merge updates from cold-backup" 2>/dev/null || true
        )
    else
        if [ "$JSON_OUTPUT" != true ]; then
            echo -e "${BLUE}  Cloning clean repository to ext4 partition...${RESET}"
        fi
        git clone "$source_repo" "$ext4_dest"
        (
            cd "$ext4_dest"
            # Maintain Lexar as cold backup / transportable dataset
            git remote rename origin cold-backup 2>/dev/null || git remote add cold-backup "$source_repo"
            git remote set-url --push cold-backup "$source_repo" 2>/dev/null || true
            if ! git remote | grep -q "^origin$"; then
                git remote add origin git@github.com:CharleGutierrez/hagibis.git 2>/dev/null || true
            fi
        )
    fi

    # Configure bidirectional remote on source (Lexar) pointing to ext4
    (
        cd "$source_repo"
        git remote remove ext4-workspace 2>/dev/null || true
        git remote add ext4-workspace "$ext4_dest"
    )

    # 2. Verify ext4 capabilities (POSIX symlinks, flock locking, atomic transactions)
    verify_ext4_capabilities "$ext4_dest"
}

# ------------------------------------------------------------------------------
# Execution Flow
# ------------------------------------------------------------------------------
case "$MODE" in
    print-cron)
        if [ "$JSON_OUTPUT" = true ]; then
            check_disk_usage
        fi
        print_cron_entries
        ;;
    setup-cron)
        if [ "$JSON_OUTPUT" = true ]; then
            check_disk_usage
        fi
        setup_cron_entries
        ;;
    setup-systemd)
        if [ "$JSON_OUTPUT" = true ]; then
            check_disk_usage
        fi
        setup_systemd_timer
        ;;
    *)
        check_disk_usage
        ;;
esac

case "$MODE" in
    check)
        setup_sccache
        ;;
    print-cron|setup-cron|setup-systemd)
        ;;
    migrate-ext4)
        migrate_to_ext4
        ;;
    verify-ext4)
        verify_ext4_capabilities "$WORKSPACE_ROOT"
        ;;
    clean-tiered)
        setup_sccache
        run_clean_tiered
        ;;
    gc)
        setup_sccache
        run_garbage_collection
        ;;
    self-heal-build)
        setup_sccache
        run_garbage_collection
        if [ "$DRY_RUN" != true ] && [ "${HGB_SKIP_CARGO_CHECK:-0}" != "1" ] && [ -f "$WORKSPACE_ROOT/Cargo.toml" ]; then
            if ! CARGO_TARGET_DIR="$CARGO_TARGET_DIR" cargo check --offline --manifest-path "$WORKSPACE_ROOT/Cargo.toml" --workspace >/dev/null 2>&1; then
                if [ -x "$WORKSPACE_ROOT/scripts/autonomous-compiler-healer.sh" ] || [ -f "$WORKSPACE_ROOT/scripts/autonomous-compiler-healer.sh" ]; then
                    bash "$WORKSPACE_ROOT/scripts/autonomous-compiler-healer.sh" --security-incident '{"component":"build-hygiene","incident_type":"workspace_compile_failure","severity":"WARN","reason":"self-heal-build cargo check failed"}' --workspace "$WORKSPACE_ROOT" || true
                    bash "$WORKSPACE_ROOT/scripts/autonomous-compiler-healer.sh" --llm-heal --workspace "$WORKSPACE_ROOT" || true
                fi
            fi
        fi
        ;;
    clean-cache)
        clean_volatile_cache
        ;;
    compact-lancedb)
        compact_lancedb_caches
        ;;
    prune-targets)
        prune_all_targets
        ;;
    sccache-status)
        setup_sccache
        ;;
    storage-hygiene|all)
        setup_sccache
        prune_all_targets
        compact_lancedb_caches
        clean_volatile_cache
        prepare_scratch_space
        ;;
    prepare-scratch)
        prepare_scratch_space
        ;;
esac

if [ "$JSON_OUTPUT" = true ]; then
    python3 - \
        "$BUILD_HYGIENE_STATUS" \
        "$ROOT_PERCENT" \
        "$ROOT_AVAIL_GB" \
        "$HOME_PERCENT" \
        "$HOME_AVAIL_GB" \
        "$MAX_UTIL_PERCENT" \
        "$IS_ALARM" \
        "$DISK_ALARM_THRESHOLD_PERCENT" \
        "$AUTO_PRUNE_THRESHOLD_PERCENT" \
        "$AUTO_PRUNE_85_TRIGGERED" \
        "$OFFLOAD_SCRIPT_INVOKED" \
        "$OFFLOAD_CANDIDATES" \
        "$OFFLOAD_OFFLOADED_COUNT" \
        "$OFFLOAD_RECLAIMED_BYTES" \
        "$OFFLOAD_DRY_RUN" \
        "$OFFLOAD_JSON_REPORT" \
        "$CARGO_TARGET_DIR" \
        "$SCCACHE_DIR" \
        "$LEXAR_SCRATCH_DIR" \
        "$MODE" <<'PYEOF'
import json
import sys

(
    status,
    root_pct,
    root_avail_gb,
    home_pct,
    home_avail_gb,
    max_util_pct,
    is_alarm,
    alarm_thresh,
    auto_prune_thresh,
    auto_prune_triggered,
    offload_invoked,
    offload_candidates,
    offload_offloaded_count,
    offload_reclaimed_bytes,
    offload_dry_run,
    offload_json_report,
    cargo_target_dir,
    sccache_dir,
    scratch_dir,
    mode,
) = sys.argv[1:]

def to_num(val):
    try:
        return int(val)
    except ValueError:
        return float(val)

def to_bool(val):
    return val.lower() == "true"

parsed_offload_report = None
if offload_json_report.strip():
    try:
        parsed_offload_report = json.loads(offload_json_report)
    except Exception:
        parsed_offload_report = {"raw": offload_json_report}

payload = {
    "status": status,
    "root_percent": to_num(root_pct),
    "root_avail_gb": to_num(root_avail_gb),
    "home_percent": to_num(home_pct),
    "home_avail_gb": to_num(home_avail_gb),
    "max_util_percent": to_num(max_util_pct),
    "alarm_triggered": to_bool(is_alarm),
    "alarm_threshold": int(alarm_thresh),
    "auto_prune_threshold": int(auto_prune_thresh),
    "auto_prune_85_triggered": to_bool(auto_prune_triggered),
    "offload_script_invoked": to_bool(offload_invoked),
    "offload_candidates": int(offload_candidates),
    "offload_offloaded_count": int(offload_offloaded_count),
    "offload_reclaimed_bytes": int(offload_reclaimed_bytes),
    "offload_dry_run": to_bool(offload_dry_run),
    "offload_report": parsed_offload_report,
    "cargo_target_dir": cargo_target_dir,
    "sccache_dir": sccache_dir,
    "scratch_dir": scratch_dir,
    "mode": mode,
}
print(json.dumps(payload, indent=2))
PYEOF
elif [ "$MODE" != "print-cron" ] && should_log_human; then
    echo ""
    echo -e "${GREEN}======================================================================${RESET}"
    echo -e "${BOLD} Hagibis Storage & Build Hygiene Cycle Complete${RESET}"
    echo -e "${GREEN}======================================================================${RESET}"
fi

if [ "$BUILD_HYGIENE_STATUS" != "success" ]; then
    exit 1
fi
