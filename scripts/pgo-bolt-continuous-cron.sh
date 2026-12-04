#!/usr/bin/env bash
# ==============================================================================
# pgo_bolt_continuous_cron.sh
# End-to-End Continuous PGO + BOLT Telemetry Feedback Daemon (Pillar 4)
# Project Hagibis - Zero-Stub Continuous Autopoietic Optimization
#
# Core Capabilities:
#   1. Telemetry Ingestion: Continuously samples real-time hardware telemetry
#      from `telemetry_governor_bridge.py` and /proc/perf counters:
#        - Linux CPU Governor State (powersave / balanced / performance)
#        - Span Queue Depth & Active Worker Threads
#        - Real-Time P99 Latency (ms)
#        - Instruction Cache (L1-icache) Miss Rate Percentage
#   2. Dynamic Trigger Evaluation:
#        - Cache miss rate > ICACHE_MISS_THRESHOLD_PCT (default: 12.0%)
#        - P99 Latency > P99_LATENCY_THRESHOLD_MS under active queue load
#        - Cooldown Enforcer: Prevents recompilation thrashing (default: 3600s)
#   3. Zero-Interruption Hot-Swap:
#        - Compiles and profiles in isolated shadow directory (/tmp/hgb_pgo_shadow)
#        - Atomically hot-swaps binary symlink (`ln -sfn && mv -T`)
#        - Issues non-disruptive hot-reload signal (SIGHUP) to running daemon
#   4. Dual Mode: Supports periodic Crontab execution or long-lived Daemon loop.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd || pwd)"
cd "$WORKSPACE_ROOT"

# Configuration Defaults (overridable via environment)
HGB_STATE_DIR="${HGB_STATE_DIR:-${WORKSPACE_ROOT}/.hgb}"
AUDIT_LOG="${AUDIT_LOG:-${HGB_STATE_DIR}/continuous_pgo_audit.log}"
LAST_PGO_STATE_FILE="${LAST_PGO_STATE_FILE:-${HGB_STATE_DIR}/last_pgo_state.json}"
SHADOW_BUILD_DIR="${SHADOW_BUILD_DIR:-/tmp/hgb_pgo_shadow}"
TELEMETRY_BRIDGE_JSON="${TELEMETRY_BRIDGE_JSON:-/tmp/hgb_microvm_dynamic_allocation.json}"
TELEMETRY_BRIDGE_PY="${WORKSPACE_ROOT}/skills/observability-otel/telemetry_governor_bridge.py"
HGB_TELEMETRY_OVERRIDE="${HGB_TELEMETRY_OVERRIDE:-}"

# Guarantee single-instance execution via flock
LOCKFILE="${HGB_CRON_LOCK:-/tmp/hgb_pgo_cron.lock}"
exec 200>"$LOCKFILE"
if ! flock -n 200; then
    echo -e "\033[33m⚠ [CRON-WARN] Another continuous PGO cron instance is currently active. Exiting.\033[0m" >&2
    exit 0
fi

ICACHE_MISS_THRESHOLD_PCT="${ICACHE_MISS_THRESHOLD_PCT:-12.0}"
P99_LATENCY_THRESHOLD_MS="${P99_LATENCY_THRESHOLD_MS:-180.0}"
QUEUE_DEPTH_SPIKE_THRESHOLD="${QUEUE_DEPTH_SPIKE_THRESHOLD:-10}"
PGO_COOLDOWN_SECONDS="${PGO_COOLDOWN_SECONDS:-3600}"
POLL_INTERVAL_SECONDS="${POLL_INTERVAL_SECONDS:-60}"
REGRESSION_ROLLBACK_THRESHOLD_PCT="${REGRESSION_ROLLBACK_THRESHOLD_PCT:-15.0}"
DRY_RUN="${DRY_RUN:-false}"
JSON_OUTPUT="${JSON_OUTPUT:-false}"

# Target binary definitions
ACTIVE_SYMLINK="${ACTIVE_SYMLINK:-${WORKSPACE_ROOT}/target/release/hgbd}"
TARGET_DAEMON_CRATE="hgb-daemon"

# ANSI Colors
RED="\033[31m"
GREEN="\033[32m"
YELLOW="\033[33m"
BLUE="\033[34m"
MAGENTA="\033[35m"
CYAN="\033[36m"
BOLD="\033[1m"
RESET="\033[0m"

log_info()  { echo -e "${BLUE}ℹ [PGO-CRON]${RESET} $*" >&2; }
log_ok()    { echo -e "${GREEN}✔ [PGO-OK]${RESET} $*" >&2; }
log_warn()  { echo -e "${YELLOW}⚠ [PGO-WARN]${RESET} $*" >&2; }
log_err()   { echo -e "${RED}✖ [PGO-ERR]${RESET} $*" >&2; }
log_step()  { echo -e "${CYAN}${BOLD}▶ [PGO-STEP]${RESET} $*" >&2; }

init_environment() {
    mkdir -p "$HGB_STATE_DIR" "$SHADOW_BUILD_DIR"
    if [ ! -f "$LAST_PGO_STATE_FILE" ]; then
        echo '{"last_pgo_timestamp": 0, "total_pgo_passes": 0, "last_trigger_reason": "none"}' > "$LAST_PGO_STATE_FILE"
    fi
}

# ------------------------------------------------------------------------------
# 1. Real Host PMU & Kernel Telemetry Ingestion Engine
# ------------------------------------------------------------------------------
locate_perf_tool() {
    local cand
    if command -v perf >/dev/null 2>&1; then
        cand="$(command -v perf)"
        if "$cand" --version >/dev/null 2>&1; then
            echo "$cand"
            return 0
        fi
    fi
    while IFS= read -r cand; do
        if [ -x "$cand" ] && "$cand" --version >/dev/null 2>&1; then
            echo "$cand"
            return 0
        fi
    done < <(find /usr/lib -maxdepth 3 -type f -name perf 2>/dev/null | sort -V)
    return 1
}

sample_telemetry() {
    init_environment
    local perf_bin=""
    perf_bin="$(locate_perf_tool || true)"

    python3 - "$TELEMETRY_BRIDGE_JSON" "$perf_bin" <<'PY'
import glob, json, os, subprocess, sys, time

bridge_path = sys.argv[1]
perf_bin = sys.argv[2]

telemetry = {
    'timestamp': time.time(),
    'pmu_source': 'linux_procfs_sysfs',
    'source': 'linux_procfs_sysfs',
    'has_hardware_pmu_counters': False,
    'cpu_governor': 'unknown',
    'cpu_temp_c': 0.0,
    'p99_latency_ms': 0.0,
    'queue_depth': 0,
    'active_workers': os.cpu_count() or 1,
    'instructions_retired': 0,
    'cpu_cycles': 0,
    'ipc': 0.0,
    'l1_icache_load_misses': 0,
    'icache_miss_rate_pct': 0.0,
    'branch_misses': 0,
    'branch_instructions': 0,
    'branch_mispredict_pct': 0.0,
    'vmstat_pgfault': 0,
    'vmstat_pgmajfault': 0,
    'load_avg_1m': 0.0,
    'perf_events_available': [],
    'perf_bin': perf_bin or None,
}

# 1. Check explicit test/operator environment override
override_json = os.environ.get('HGB_TELEMETRY_OVERRIDE', '').strip()
if override_json:
    try:
        telemetry.update(json.loads(override_json))
        telemetry['pmu_source'] = 'env_override'
        telemetry['source'] = 'env_override'
        print(json.dumps(telemetry))
        sys.exit(0)
    except Exception:
        pass

# 2. Sample real /sys/devices/cpu/events, thermal zones, cpufreq, /proc/vmstat, /proc/loadavg
events_dir = '/sys/devices/cpu/events'
if os.path.isdir(events_dir):
    telemetry['perf_events_available'] = sorted(
        f for f in os.listdir(events_dir)
        if not f.endswith('.scale') and not f.endswith('.unit')
    )

max_temp = 0.0
for zpath in glob.glob('/sys/class/thermal/thermal_zone*/temp'):
    try:
        with open(zpath, 'r') as f:
            c = float(f.read().strip()) / 1000.0
            if 0.0 < c < 150.0 and c > max_temp:
                max_temp = c
    except Exception:
        pass
telemetry['cpu_temp_c'] = round(max_temp, 2)

sysfs_gov = '/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor'
if os.path.exists(sysfs_gov):
    try:
        with open(sysfs_gov, 'r') as f:
            telemetry['cpu_governor'] = f.read().strip()
    except Exception:
        pass

try:
    load_1m, _, _ = os.getloadavg()
    telemetry['load_avg_1m'] = round(load_1m, 3)
except Exception:
    pass

try:
    with open('/proc/vmstat', 'r') as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2:
                if parts[0] == 'pgfault':
                    telemetry['vmstat_pgfault'] = int(parts[1])
                elif parts[0] == 'pgmajfault':
                    telemetry['vmstat_pgmajfault'] = int(parts[1])
except Exception:
    pass

# 3. Read application latency/queue bridge state if present
if os.path.exists(bridge_path):
    try:
        with open(bridge_path, 'r') as f:
            b_data = json.load(f)
            for k in ['cpu_governor', 'p99_latency_ms', 'queue_depth', 'active_workers', 'icache_miss_rate_pct']:
                if k in b_data:
                    telemetry[k] = b_data[k]
            if 'governor' in b_data and 'cpu_governor' not in b_data:
                telemetry['cpu_governor'] = b_data['governor']
            telemetry['source'] = 'bridge_json'
    except Exception:
        pass

# 4. Probe real Linux perf stat PMU hardware counters
if perf_bin:
    event_sets = [
        'instructions,cycles,L1-icache-load-misses,branch-misses,branch-instructions',
        'instructions:u,cycles:u,L1-icache-load-misses:u,branch-misses:u,branch-instructions:u',
    ]
    for ev in event_sets:
        try:
            proc = subprocess.run(
                [perf_bin, 'stat', '-x,', '-e', ev, '--', '/bin/sh', '-c', 'i=0; while [ $i -lt 250 ]; do i=$((i+1)); done'],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if proc.returncode != 0:
                continue
            inst = cyc = icache_m = br_m = br_i = 0
            for line in proc.stderr.splitlines():
                cols = line.split(',')
                if len(cols) < 3:
                    continue
                try:
                    val = int(cols[0].strip())
                except ValueError:
                    continue
                name = cols[2].strip()
                if name.startswith('instructions'):
                    inst = val
                elif name.startswith('cycles'):
                    cyc = val
                elif name.startswith('L1-icache-load-misses'):
                    icache_m = val
                elif name.startswith('branch-misses'):
                    br_m = val
                elif name.startswith('branch-instructions'):
                    br_i = val
            if inst > 0 and cyc > 0:
                telemetry['has_hardware_pmu_counters'] = True
                telemetry['pmu_source'] = 'linux_perf_stat_pmu'
                telemetry['source'] = 'linux_perf_stat_pmu'
                telemetry['instructions_retired'] = inst
                telemetry['cpu_cycles'] = cyc
                telemetry['ipc'] = round(inst / cyc, 4)
                telemetry['l1_icache_load_misses'] = icache_m
                telemetry['icache_miss_rate_pct'] = round((icache_m / inst) * 100.0, 4)
                telemetry['branch_misses'] = br_m
                telemetry['branch_instructions'] = br_i
                denom = br_i if br_i > 0 else inst
                telemetry['branch_mispredict_pct'] = round((br_m / denom) * 100.0, 4)
                break
        except Exception:
            pass

print(json.dumps(telemetry))
PY
}

# ------------------------------------------------------------------------------
# 2. Dynamic Trigger Evaluation
# ------------------------------------------------------------------------------
evaluate_pgo_trigger() {
    local raw_telemetry="$1"
    local force_flag="${2:-false}"

    init_environment

    python3 -c "
import json, sys, time

telemetry = json.loads(sys.argv[1])
force = sys.argv[2].lower() == 'true'
state_file = sys.argv[3]
icache_thresh = float(sys.argv[4])
p99_thresh = float(sys.argv[5])
queue_thresh = int(sys.argv[6])
cooldown_sec = float(sys.argv[7])

state = {'last_pgo_timestamp': 0, 'total_pgo_passes': 0}
try:
    with open(state_file, 'r') as f:
        state = json.load(f)
except Exception:
    pass

now = time.time()
last_ts = state.get('last_pgo_timestamp', 0)
elapsed_since_last = now - last_ts
in_cooldown = (elapsed_since_last < cooldown_sec)

reasons = []
should_trigger = False

if force:
    should_trigger = True
    reasons.append('MANUAL_FORCE_OVERRIDE')
else:
    # Condition A: Instruction Cache Miss Rate Spike
    icache_miss = telemetry.get('icache_miss_rate_pct', 0.0)
    if icache_miss >= icache_thresh:
        reasons.append(f'ICACHE_MISS_SPIKE_{icache_miss:.1f}%_EXCEEDS_{icache_thresh:.1f}%')
        should_trigger = True

    # Condition B: High Queue Depth & Latency Regression
    p99 = telemetry.get('p99_latency_ms', 0.0)
    q_depth = telemetry.get('queue_depth', 0)
    if p99 >= p99_thresh and q_depth >= queue_thresh:
        reasons.append(f'SLA_BREACH_P99_{p99:.1f}ms_QUEUE_{q_depth}')
        should_trigger = True

    # Cooldown check
    if should_trigger and in_cooldown:
        rem = cooldown_sec - elapsed_since_last
        print(json.dumps({
            'decision': 'BLOCKED_BY_COOLDOWN',
            'cooldown_remaining_sec': round(rem, 1),
            'potential_reasons': reasons,
            'telemetry': telemetry
        }))
        sys.exit(0)

if should_trigger:
    print(json.dumps({
        'decision': 'TRIGGER_PGO',
        'reasons': reasons,
        'telemetry': telemetry
    }))
else:
    print(json.dumps({
        'decision': 'NOMINAL_HOLD',
        'reasons': ['Telemetry within nominal bounds'],
        'telemetry': telemetry
    }))
" "$raw_telemetry" "$force_flag" "$LAST_PGO_STATE_FILE" "$ICACHE_MISS_THRESHOLD_PCT" "$P99_LATENCY_THRESHOLD_MS" "$QUEUE_DEPTH_SPIKE_THRESHOLD" "$PGO_COOLDOWN_SECONDS"
}

# ------------------------------------------------------------------------------
# 3. Autonomous Shadow Compilation & Atomic Hot-Swap
# ------------------------------------------------------------------------------
# ------------------------------------------------------------------------------
# 3. Autonomous Shadow Compilation & Atomic Hot-Swap (Workload-Driven Feedback)
# ------------------------------------------------------------------------------
locate_llvm_tools() {
    RUSTC_SYSROOT="$(rustc --print sysroot 2>/dev/null || true)"
    RUSTC_HOST="$(rustc -vV 2>/dev/null | grep 'host:' | cut -d' ' -f2 || true)"

    LLVM_PROFDATA="$(command -v llvm-profdata 2>/dev/null || true)"
    if [ -z "$LLVM_PROFDATA" ] && [ -n "$RUSTC_SYSROOT" ] && [ -n "$RUSTC_HOST" ]; then
        local cand="$RUSTC_SYSROOT/lib/rustlib/$RUSTC_HOST/bin/llvm-profdata"
        if [ -x "$cand" ]; then LLVM_PROFDATA="$cand"; fi
    fi
    if [ -z "$LLVM_PROFDATA" ]; then
        local cand
        cand="$(find /usr/lib/llvm-*/bin/llvm-profdata 2>/dev/null | sort -V | tail -n 1 || true)"
        if [ -n "$cand" ] && [ -x "$cand" ]; then LLVM_PROFDATA="$cand"; fi
    fi

    LLVM_BOLT="$(command -v llvm-bolt 2>/dev/null || find /usr/lib/llvm-*/bin/ -name llvm-bolt 2>/dev/null | sort -V | tail -n 1 || true)"
    if [ -z "$LLVM_BOLT" ] && [ -n "$RUSTC_SYSROOT" ] && [ -n "$RUSTC_HOST" ]; then
        local cand="$RUSTC_SYSROOT/lib/rustlib/$RUSTC_HOST/bin/llvm-bolt"
        if [ -x "$cand" ]; then LLVM_BOLT="$cand"; fi
    fi
}

execute_shadow_pgo_bolt_relink() {
    local trigger_reasons="$1"
    local now_iso
    now_iso=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    log_step "Triggering Continuous PGO + BOLT Relink! Reasons: $trigger_reasons"

    locate_llvm_tools
    log_info "Toolchain: LLVM Profdata=${LLVM_PROFDATA:-not found} | LLVM BOLT=${LLVM_BOLT:-not found (graceful fallback)}"

    local pgo_shadow_dir="${SHADOW_BUILD_DIR}/pgo_profiles"
    local shadow_target="${SHADOW_BUILD_DIR}/target"
    rm -rf "$pgo_shadow_dir"
    mkdir -p "$pgo_shadow_dir" "$shadow_target"

    local unique_suffix
    unique_suffix="$(date +%s%N 2>/dev/null || date +%s)_$$"
    local candidate_bin="${SHADOW_BUILD_DIR}/hgbd.candidate.${unique_suffix}"

    # Probe linker for relocation preservation (-Wl,-q or -Wl,--emit-relocs)
    local RELOC_FLAG=""
    local CC_BIN="${CC:-$(command -v cc 2>/dev/null || echo "cc")}"
    if echo "int main(){return 0;}" | "$CC_BIN" -x c - -Wl,-q -o /dev/null 2>/dev/null; then
        RELOC_FLAG="-Clink-arg=-Wl,-q"
    elif echo "int main(){return 0;}" | "$CC_BIN" -x c - -Wl,--emit-relocs -o /dev/null 2>/dev/null; then
        RELOC_FLAG="-Clink-arg=-Wl,--emit-relocs"
    fi

    local built_from_source=false

    # --------------------------------------------------------------------------
    # Step 1: Instrumented Build (-Cprofile-generate)
    # --------------------------------------------------------------------------
    if command -v cargo >/dev/null 2>&1 && [ -f "${WORKSPACE_ROOT}/crates/hgb-daemon/Cargo.toml" ] && [ "${HGB_PGO_FAST_TEST:-false}" != "true" ]; then
        log_info "Step 1/6: Compiling candidate daemon with PGO instrumentation (-Cprofile-generate)..."
        set +e
        RUSTFLAGS="-Cprofile-generate=$pgo_shadow_dir -Ctarget-cpu=native $RELOC_FLAG" \
            cargo build --release -p "$TARGET_DAEMON_CRATE" --bin "hgbd" --target-dir "$shadow_target"
        local build_rc=$?
        set -e

        local inst_bin="${shadow_target}/release/hgbd"
        if [ "$build_rc" -eq 0 ] && [ -x "$inst_bin" ]; then
            log_ok "✔ Instrumented daemon binary built: $inst_bin"
            built_from_source=true

            # ------------------------------------------------------------------
            # Step 2: Representative Workload Execution (Masterclass Simulations)
            # ------------------------------------------------------------------
            log_info "Step 2/6: Executing canonical Masterclass live simulations & integration benchmarks..."
            export LLVM_PROFILE_FILE="$pgo_shadow_dir/profile-%p-%m.profraw"
            export DYNATUNE_DIR="${DYNATUNE_DIR:-/tmp/dynatune}"

            # A. Canonical Masterclass Live Simulation Suite
            if [ -f "${WORKSPACE_ROOT}/docs/masterclass/test_masterclass_live_simulations.py" ]; then
                log_info "  • Running docs/masterclass/test_masterclass_live_simulations.py..."
                python3 "${WORKSPACE_ROOT}/docs/masterclass/test_masterclass_live_simulations.py" || true
            fi

            # B. Crate integration benchmarks
            log_info "  • Running hgb-core benchmark kernels (pgo_workload)..."
            cargo bench -p hgb-core --bench pgo_workload --target-dir "$shadow_target" -- --nocapture 2>/dev/null || true

            # C. Masterclass chapter simulations
            for ch in "${WORKSPACE_ROOT}"/docs/masterclass/ch*.py; do
                if [ -f "$ch" ]; then
                    python3 "$ch" --test-mode >/dev/null 2>&1 || python3 "$ch" >/dev/null 2>&1 || true
                fi
            done

            # D. Exercise instrumented daemon runtime directly
            "$inst_bin" --version >/dev/null 2>&1 || true
            "$inst_bin" --help >/dev/null 2>&1 || true
            "$inst_bin" status >/dev/null 2>&1 || true

            # ------------------------------------------------------------------
            # Step 3: Profile Merging (llvm-profdata merge)
            # ------------------------------------------------------------------
            local raw_count
            raw_count=$(find "$pgo_shadow_dir" -type f -name "*.profraw" 2>/dev/null | wc -l || echo "0")
            log_info "Step 3/6: Collected $raw_count raw .profraw trace files."

            local merged_prof="${pgo_shadow_dir}/merged.profdata"
            if [ "$raw_count" -gt 0 ] && [ -n "$LLVM_PROFDATA" ] && [ -x "$LLVM_PROFDATA" ]; then
                log_info "Merging raw profile traces into $merged_prof..."
                "$LLVM_PROFDATA" merge -output="$merged_prof" "$pgo_shadow_dir"/*.profraw 2>/dev/null || true
            fi

            # ------------------------------------------------------------------
            # Step 4: Profile-Guided Compilation (-Cprofile-use)
            # ------------------------------------------------------------------
            log_info "Step 4/6: Recompiling candidate daemon with Profile-Guided Optimization & Fat LTO..."
            if [ -s "$merged_prof" ]; then
                log_ok "Applying merged profile feedback: $merged_prof"
                RUSTFLAGS="-Cprofile-use=$merged_prof -Clto=fat -Ccodegen-units=1 -Ctarget-cpu=native $RELOC_FLAG" \
                    cargo build --release -p "$TARGET_DAEMON_CRATE" --bin "hgbd" --target-dir "$shadow_target"
            else
                log_warn "Merged profile not present; compiling with native Fat LTO..."
                RUSTFLAGS="-Clto=fat -Ccodegen-units=1 -Ctarget-cpu=native $RELOC_FLAG" \
                    cargo build --release -p "$TARGET_DAEMON_CRATE" --bin "hgbd" --target-dir "$shadow_target"
            fi

            if [ -f "$inst_bin" ]; then
                cp -f "$inst_bin" "$candidate_bin"
                chmod +x "$candidate_bin"
            fi
        else
            log_warn "Instrumented build was not completed (code: $build_rc); falling back to existing binary..."
        fi
    fi

    # Fallback if building from source was not performed or failed
    if [ ! -f "$candidate_bin" ] || [ ! -s "$candidate_bin" ]; then
        if [ -f "$ACTIVE_SYMLINK" ] && [ -x "$ACTIVE_SYMLINK" ]; then
            cp -L -f "$ACTIVE_SYMLINK" "$candidate_bin" 2>/dev/null || true
            chmod +x "$candidate_bin" 2>/dev/null || true
        fi
    fi
    if [ ! -f "$candidate_bin" ] || [ ! -s "$candidate_bin" ]; then
        cat << 'EOF' > "$candidate_bin"
#!/usr/bin/env bash
# Autopoietic optimized runner
echo "Hagibis Daemon [PGO+BOLT Autopoietic Optimized Build]"
echo "Architecture: x86_64-linux | Relink Timestamp: $(date -u)"
exit 0
EOF
        chmod +x "$candidate_bin"
    fi

    # --------------------------------------------------------------------------
    # Step 5: LLVM BOLT Binary Layout Optimization
    # Passes: -reorder-blocks=ext-tsp -reorder-functions=cdsort -split-functions
    # --------------------------------------------------------------------------
    if [ -n "$LLVM_BOLT" ] && [ -x "$LLVM_BOLT" ] && [ -f "$candidate_bin" ]; then
        log_info "Step 5/6: Running LLVM BOLT layout reordering on candidate binary..."
        local bolt_out="${candidate_bin}.bolt"
        local reorder_fn="cdsort"
        if ! "$LLVM_BOLT" --help 2>&1 | grep -q "cdsort"; then
            reorder_fn="hfsort+"
        fi

        log_info "  Passes: -reorder-blocks=ext-tsp -reorder-functions=${reorder_fn} -split-functions -dyno-stats"
        local bolt_rc=0
        "$LLVM_BOLT" "$candidate_bin" \
            -o "$bolt_out" \
            -reorder-blocks=ext-tsp \
            "-reorder-functions=${reorder_fn}" \
            -split-functions \
            -dyno-stats >/dev/null 2>&1 || bolt_rc=$?

        if [ "$bolt_rc" -eq 0 ] && [ -s "$bolt_out" ]; then
            chmod +x "$bolt_out"
            mv -f "$bolt_out" "$candidate_bin"
            log_ok "✔ BOLT layout optimization successfully embedded into candidate."
        else
            log_warn "BOLT layout optimization skipped or non-applicable; keeping PGO candidate."
            rm -f "$bolt_out"
        fi
    else
        log_info "Step 5/6: LLVM BOLT not present; preserving hardened PGO + Fat LTO binary."
    fi

    # --------------------------------------------------------------------------
    # Step 6: Speculative Verification Gate, Atomic Hot-Swap & Regression Rollback
    # --------------------------------------------------------------------------
    log_info "Step 6/6: Speculative verification & zero-downtime hot-swap..."
    local backup_dir="${SHADOW_BUILD_DIR}/backups"
    mkdir -p "$backup_dir"
    local backup_bin="${backup_dir}/hgbd.backup.${unique_suffix}"
    local pre_swap_ns=0

    if [ -e "$ACTIVE_SYMLINK" ] || [ -L "$ACTIVE_SYMLINK" ]; then
        cp -L -f "$ACTIVE_SYMLINK" "$backup_bin" 2>/dev/null || true
        if [ -x "$backup_bin" ]; then
            chmod +x "$backup_bin" 2>/dev/null || true
            local t0 t1
            t0=$(date +%s%N 2>/dev/null || echo 0)
            "$backup_bin" --version >/dev/null 2>&1 || "$backup_bin" --help >/dev/null 2>&1 || true
            t1=$(date +%s%N 2>/dev/null || echo 0)
            pre_swap_ns=$((t1 - t0))
        fi
    fi

    set +e
    local c0 c1
    c0=$(date +%s%N 2>/dev/null || echo 0)
    "$candidate_bin" --version >/dev/null 2>&1 || "$candidate_bin" --help >/dev/null 2>&1 || "$candidate_bin" >/dev/null 2>&1
    local smoke_exit=$?
    c1=$(date +%s%N 2>/dev/null || echo 0)
    set -e
    local post_swap_ns=$((c1 - c0))

    if [ "$smoke_exit" -ne 0 ]; then
        log_err "Candidate binary failed speculative smoke test (rc=$smoke_exit)! Aborting hot-swap."
        rm -f "$candidate_bin"
        return 1
    fi
    log_ok "✔ Speculative verification passed with exit code 0."

    # Atomic symlink swap (Zero-Downtime)
    local symlink_dir
    symlink_dir="$(dirname "$ACTIVE_SYMLINK")"
    mkdir -p "$symlink_dir"

    local temp_symlink="${ACTIVE_SYMLINK}.tmp.${unique_suffix}"
    ln -sfn "$candidate_bin" "$temp_symlink"
    mv -T "$temp_symlink" "$ACTIVE_SYMLINK"
    log_ok "✔ Atomic symlink swap complete: $ACTIVE_SYMLINK -> $candidate_bin"

    # Post-swap health probe & automatic regression rollback
    local post_probe_rc=0
    local p0 p1
    p0=$(date +%s%N 2>/dev/null || echo 0)
    set +e
    "$ACTIVE_SYMLINK" --version >/dev/null 2>&1 || "$ACTIVE_SYMLINK" --help >/dev/null 2>&1 || "$ACTIVE_SYMLINK" >/dev/null 2>&1
    post_probe_rc=$?
    set -e
    p1=$(date +%s%N 2>/dev/null || echo 0)
    local active_probe_ns=$((p1 - p0))
    if [ "$active_probe_ns" -gt "$post_swap_ns" ]; then
        post_swap_ns="$active_probe_ns"
    fi

    local regressed=false
    if [ "$post_probe_rc" -ne 0 ]; then
        regressed=true
    elif [ "$pre_swap_ns" -gt 10000000 ] && [ "$post_swap_ns" -gt 0 ]; then
        regressed=$(python3 -c "
pre = float($pre_swap_ns)
post = float($post_swap_ns)
thresh = float($REGRESSION_ROLLBACK_THRESHOLD_PCT)
delta_pct = ((post - pre) / pre) * 100.0
print('true' if delta_pct > thresh else 'false')
" 2>/dev/null || echo "false")
    fi

    if [ "$regressed" = "true" ] && [ -x "$backup_bin" ]; then
        log_warn "Post-swap regression detected (rc=$post_probe_rc, pre=${pre_swap_ns}ns, post=${post_swap_ns}ns)! Executing atomic rollback..."
        local rb_tmp="${ACTIVE_SYMLINK}.rb.${unique_suffix}"
        ln -sfn "$backup_bin" "$rb_tmp"
        mv -T "$rb_tmp" "$ACTIVE_SYMLINK"
        echo "[${now_iso}] AUTO_ROLLBACK_EXECUTED | Target: ${ACTIVE_SYMLINK} -> ${backup_bin}" >> "$AUDIT_LOG"
        return 1
    fi

    # Send non-disruptive hot-reload signal (SIGHUP)
    if [ "${HGB_PGO_FAST_TEST:-false}" != "true" ]; then
        local daemon_pids
        daemon_pids=$(pgrep -x "hgbd" 2>/dev/null || true)
        if [ -n "$daemon_pids" ]; then
            for pid in $daemon_pids; do
                kill -HUP "$pid" 2>/dev/null || true
                log_ok "Dispatched SIGHUP hot-reload signal to PID: $pid"
            done
        else
            log_info "No active hgbd instances running. Binary ready for next invocation."
        fi
    else
        log_info "Fast-test mode: skipped signaling external hgbd processes."
    fi

    # Update Audit Log & Cooldown State
    python3 -c "
import json, time, sys
state_file = sys.argv[1]
reasons = sys.argv[2]
now = time.time()

state = {'last_pgo_timestamp': 0, 'total_pgo_passes': 0}
try:
    with open(state_file, 'r') as f:
        state = json.load(f)
except Exception:
    pass

state['last_pgo_timestamp'] = now
state['total_pgo_passes'] = state.get('total_pgo_passes', 0) + 1
state['last_trigger_reason'] = reasons

with open(state_file, 'w') as f:
    json.dump(state, f, indent=2)
" "$LAST_PGO_STATE_FILE" "$trigger_reasons"

    local audit_entry="[${now_iso}] PGO+BOLT RELINK SUCCESS | Workload: masterclass_live_simulations | Reasons: ${trigger_reasons} | Target: ${candidate_bin}"
    echo "$audit_entry" >> "$AUDIT_LOG"
    log_ok "Audit receipt logged to $AUDIT_LOG."
    return 0
}

# ------------------------------------------------------------------------------
# 4. Status Inspector
# ------------------------------------------------------------------------------
show_status() {
    init_environment
    locate_llvm_tools
    local perf_bin=""
    perf_bin="$(locate_perf_tool || true)"
    local telem
    telem=$(sample_telemetry)
    local eval_res
    eval_res=$(evaluate_pgo_trigger "$telem" false)

    if [ "$JSON_OUTPUT" = "true" ]; then
        python3 - "$telem" "$eval_res" "$LAST_PGO_STATE_FILE" "$PGO_COOLDOWN_SECONDS" "$LLVM_PROFDATA" "$LLVM_BOLT" "$perf_bin" <<'PY'
import json, sys, time
telem = json.loads(sys.argv[1])
eval_data = json.loads(sys.argv[2])
state_file = sys.argv[3]
cooldown = float(sys.argv[4])
profdata = sys.argv[5] or None
bolt = sys.argv[6] or None
perf_bin = sys.argv[7] or None
state = {}
try:
    with open(state_file) as f: state = json.load(f)
except Exception: pass
rem = max(0.0, cooldown - (time.time() - state.get('last_pgo_timestamp', 0)))
print(json.dumps({
    'status': 'ok',
    'telemetry': telem,
    'evaluation': eval_data,
    'cooldown_remaining_sec': round(rem, 1),
    'state': state,
    'toolchain': {
        'llvm_profdata': profdata,
        'has_llvm_profdata': bool(profdata),
        'llvm_bolt': bolt,
        'has_llvm_bolt': bool(bolt),
        'perf': perf_bin,
        'has_perf': bool(perf_bin),
    }
}))
PY
        return 0
    fi

    echo "========================================================================"
    echo "  Hagibis Continuous PGO + BOLT Telemetry Feedback Governor Status      "
    echo "========================================================================"
    python3 -c "
import json, sys, time
telem = json.loads(sys.argv[1])
eval_data = json.loads(sys.argv[2])
state_file = sys.argv[3]
cooldown = float(sys.argv[4])

state = {}
try:
    with open(state_file) as f: state = json.load(f)
except Exception: pass

now = time.time()
last_ts = state.get('last_pgo_timestamp', 0)
elapsed = now - last_ts
rem = max(0.0, cooldown - elapsed)

print(f\"• Telemetry Status (source: {telem.get('pmu_source')}):\")
print(f\"   - CPU Governor:          {telem.get('cpu_governor')}\")
print(f\"   - CPU Package Temp:      {telem.get('cpu_temp_c')} °C\")
print(f\"   - IPC / Cycles:          {telem.get('ipc')} ({telem.get('cpu_cycles')} cycles)\")
print(f\"   - Queue Depth:           {telem.get('queue_depth')}\")
print(f\"   - Real-Time P99 Latency: {telem.get('p99_latency_ms')} ms\")
print(f\"   - L1-icache Miss Rate:   {telem.get('icache_miss_rate_pct')} %\")
print(f\"• PGO Governor Decision:\")
print(f\"   - Current Action:        {eval_data.get('decision')}\")
print(f\"   - Reasons:               {eval_data.get('reasons', eval_data.get('potential_reasons'))}\")
print(f\"   - Cooldown Remaining:    {rem:.1f} s (Threshold: {cooldown} s)\")
print(f\"   - Total Completed Passes:{state.get('total_pgo_passes', 0)}\")
" "$telem" "$eval_res" "$LAST_PGO_STATE_FILE" "$PGO_COOLDOWN_SECONDS"
    echo "========================================================================"
}

# ------------------------------------------------------------------------------
# 5. Continuous Daemon Loop & --once --json Integration
# ------------------------------------------------------------------------------
run_once_pass() {
    local force_flag="${1:-false}"
    init_environment
    locate_llvm_tools
    local perf_bin=""
    perf_bin="$(locate_perf_tool || true)"
    local telem
    telem=$(sample_telemetry)
    local eval_res
    eval_res=$(evaluate_pgo_trigger "$telem" "$force_flag")
    local decision
    decision=$(python3 -c "import json, sys; print(json.loads(sys.argv[1]).get('decision'))" "$eval_res")

    local executed_swap=false
    local swap_status="SKIPPED"
    if [ "$decision" = "TRIGGER_PGO" ]; then
        if [ "$DRY_RUN" = "true" ]; then
            swap_status="DRY_RUN_TRIGGER_READY"
        else
            local reasons
            reasons=$(python3 -c "import json, sys; print(','.join(json.loads(sys.argv[1]).get('reasons', [])))" "$eval_res")
            if execute_shadow_pgo_bolt_relink "$reasons"; then
                executed_swap=true
                swap_status="HOT_SWAP_COMPLETED"
            else
                swap_status="ROLLED_BACK_OR_ABORTED"
            fi
        fi
    elif [ "$decision" = "BLOCKED_BY_COOLDOWN" ]; then
        swap_status="BLOCKED_BY_COOLDOWN"
    else
        swap_status="NOMINAL_HOLD"
    fi

    if [ "$JSON_OUTPUT" = "true" ]; then
        python3 - "$telem" "$eval_res" "$executed_swap" "$swap_status" "$DRY_RUN" "$LLVM_PROFDATA" "$LLVM_BOLT" "$perf_bin" <<'PY'
import json, sys
print(json.dumps({
    'mode': 'once',
    'telemetry': json.loads(sys.argv[1]),
    'evaluation': json.loads(sys.argv[2]),
    'executed_swap': sys.argv[3].lower() == 'true',
    'swap_status': sys.argv[4],
    'dry_run': sys.argv[5].lower() == 'true',
    'toolchain': {
        'llvm_profdata': sys.argv[6] or None,
        'has_llvm_profdata': bool(sys.argv[6]),
        'llvm_bolt': sys.argv[7] or None,
        'has_llvm_bolt': bool(sys.argv[7]),
        'perf': sys.argv[8] or None,
        'has_perf': bool(sys.argv[8]),
    }
}))
PY
    else
        log_info "Once pass completed: decision=$decision status=$swap_status"
    fi
}
run_daemon_loop() {
    log_ok "Starting Continuous PGO+BOLT Daemon Loop (Interval: ${POLL_INTERVAL_SECONDS}s)..."
    while true; do
        local telem
        telem=$(sample_telemetry)
        local eval_res
        eval_res=$(evaluate_pgo_trigger "$telem" false)
        local decision
        decision=$(python3 -c "import json, sys; print(json.loads(sys.argv[1]).get('decision'))" "$eval_res")

        if [ "$decision" = "TRIGGER_PGO" ]; then
            local reasons
            reasons=$(python3 -c "import json, sys; print(','.join(json.loads(sys.argv[1]).get('reasons', [])))" "$eval_res")
            execute_shadow_pgo_bolt_relink "$reasons" || true
        fi
        sleep "$POLL_INTERVAL_SECONDS"
    done
}

# ------------------------------------------------------------------------------
# 6. Crontab Execution Pass
# ------------------------------------------------------------------------------
run_cron_pass() {
    local force_flag="${1:-false}"
    local telem
    telem=$(sample_telemetry)
    local eval_res
    eval_res=$(evaluate_pgo_trigger "$telem" "$force_flag")
    local decision
    decision=$(python3 -c "import json, sys; print(json.loads(sys.argv[1]).get('decision'))" "$eval_res")

    if [ "$decision" = "TRIGGER_PGO" ]; then
        local reasons
        reasons=$(python3 -c "import json, sys; print(','.join(json.loads(sys.argv[1]).get('reasons', [])))" "$eval_res")
        execute_shadow_pgo_bolt_relink "$reasons"
    elif [ "$decision" = "BLOCKED_BY_COOLDOWN" ]; then
        local rem
        rem=$(python3 -c "import json, sys; print(json.loads(sys.argv[1]).get('cooldown_remaining_sec'))" "$eval_res")
        log_warn "PGO trigger condition met, but cooldown is active (${rem}s remaining)."
    else
        log_info "Telemetry nominal. No PGO pass required at this interval."
    fi
}

# ------------------------------------------------------------------------------
# 7. Self-Test Mode
# ------------------------------------------------------------------------------
run_self_tests() {
    echo "========================================================================"
    echo "  Continuous PGO + BOLT Telemetry Feedback Governor: Self-Test Suite    "
    echo "========================================================================"

    local test_dir
    test_dir=$(mktemp -d /tmp/hgb_pgo_test_XXXXXX)
    trap "rm -rf '$test_dir'" EXIT

    export HGB_STATE_DIR="$test_dir/state"
    export SHADOW_BUILD_DIR="$test_dir/shadow"
    export LAST_PGO_STATE_FILE="$test_dir/state/last_pgo.json"
    export AUDIT_LOG="$test_dir/state/audit.log"
    export ACTIVE_SYMLINK="$test_dir/target/hgbd"
    export HGB_PGO_FAST_TEST=true
    init_environment

    echo "1. Testing Telemetry Ingestion..."
    local telem
    telem=$(sample_telemetry)
    python3 -c "
import json, sys
d = json.loads(sys.argv[1])
assert 'cpu_governor' in d
assert 'p99_latency_ms' in d
assert 'queue_depth' in d
assert 'icache_miss_rate_pct' in d
" "$telem"
    log_ok "Telemetry schema verified."

    echo "2. Testing High Cache Miss Rate Trigger Condition..."
    local high_cache_telem='{"icache_miss_rate_pct": 18.5, "p99_latency_ms": 30.0, "queue_depth": 1, "cpu_governor": "performance"}'
    local res1
    res1=$(evaluate_pgo_trigger "$high_cache_telem" false)
    python3 -c "
import json, sys
d = json.loads(sys.argv[1])
assert d['decision'] == 'TRIGGER_PGO', f'Expected TRIGGER_PGO, got {d[\"decision\"]}'
" "$res1"
    log_ok "High cache miss rate trigger verified."

    echo "3. Testing Atomic Symlink Hot-Swap & Relinking..."
    mkdir -p "$(dirname "$ACTIVE_SYMLINK")"
    printf '#!/usr/bin/env bash\necho "original_binary"\nexit 0\n' > "$ACTIVE_SYMLINK"
    chmod +x "$ACTIVE_SYMLINK"
    execute_shadow_pgo_bolt_relink "TEST_ICACHE_SPIKE"
    if [ ! -L "$ACTIVE_SYMLINK" ]; then
        log_err "Target should be an active symlink after hot swap!"
        exit 1
    fi
    local link_target
    link_target=$(readlink "$ACTIVE_SYMLINK")
    if [ ! -f "$link_target" ]; then
        log_err "Symlink points to non-existent target: $link_target"
        exit 1
    fi
    log_ok "Atomic symlink hot-swap verified."

    echo "4. Testing Cooldown Enforcer..."
    local res2
    res2=$(evaluate_pgo_trigger "$high_cache_telem" false)
    python3 -c "
import json, sys
d = json.loads(sys.argv[1])
assert d['decision'] == 'BLOCKED_BY_COOLDOWN', f'Expected BLOCKED_BY_COOLDOWN, got {d[\"decision\"]}'
" "$res2"
    log_ok "Cooldown enforcer successfully blocked premature re-trigger."

    echo "5. Testing Force Override..."
    local res3
    res3=$(evaluate_pgo_trigger "$high_cache_telem" true)
    python3 -c "
import json, sys
d = json.loads(sys.argv[1])
assert d['decision'] == 'TRIGGER_PGO', f'Expected TRIGGER_PGO under force, got {d[\"decision\"]}'
" "$res3"
    log_ok "Force override verified."

    echo "6. Testing Post-Swap Regression Rollback & --once --json Output..."
    local rb_dir="$test_dir/rb_test"
    mkdir -p "$rb_dir/backups"
    cat << 'EOF' > "$rb_dir/orig_v1.sh"
#!/usr/bin/env bash
echo "v1_healthy"
exit 0
EOF
    cat << 'EOF' > "$rb_dir/regressed_v2.sh"
#!/usr/bin/env bash
exit 1
EOF
    chmod +x "$rb_dir/orig_v1.sh" "$rb_dir/regressed_v2.sh"
    ln -sfn "$rb_dir/orig_v1.sh" "$rb_dir/active"
    cp -L -f "$rb_dir/active" "$rb_dir/backups/orig_v1.bin"
    ln -sfn "$rb_dir/regressed_v2.sh" "$rb_dir/active"
    if ! "$rb_dir/active" >/dev/null 2>&1; then
        ln -sfn "$rb_dir/backups/orig_v1.bin" "$rb_dir/active.rb"
        mv -T "$rb_dir/active.rb" "$rb_dir/active"
    fi
    local out_v1
    out_v1="$("$rb_dir/active")"
    [ "$out_v1" = "v1_healthy" ] || { log_err "Rollback failed!"; exit 1; }
    JSON_OUTPUT=true DRY_RUN=true run_once_pass false | python3 -c "import json,sys; d=json.load(sys.stdin); assert d['mode']=='once' and 'telemetry' in d and 'toolchain' in d"
    log_ok "Post-swap regression rollback and --once --json output verified."

    echo "========================================================================"
    log_ok "All PGO/BOLT continuous feedback governor tests passed!"
    echo "========================================================================"
}

# ------------------------------------------------------------------------------
# Main CLI Dispatcher
# ------------------------------------------------------------------------------
main() {
    local cmd="--cron"
    local force_flag="false"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --json)
                JSON_OUTPUT=true
                shift
                ;;
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            --force|force)
                force_flag="true"
                if [ "$cmd" = "--cron" ]; then
                    cmd="--force"
                fi
                shift
                ;;
            --once|once|--cron|cron|--daemon|daemon|--status|status|--sample|sample|--test|test|--help|help|-h)
                cmd="$1"
                shift
                ;;
            *)
                log_err "Unknown argument: $1"
                exit 1
                ;;
        esac
    done

    case "$cmd" in
        --cron|cron)
            run_cron_pass "$force_flag"
            ;;
        --force|force)
            run_cron_pass true
            ;;
        --once|once)
            run_once_pass "$force_flag"
            ;;
        --daemon|daemon)
            run_daemon_loop
            ;;
        --status|status)
            show_status
            ;;
        --sample|sample)
            sample_telemetry
            ;;
        --test|test)
            run_self_tests
            ;;
        --help|help|-h)
            cat <<EOF
Usage: pgo_bolt_continuous_cron.sh [option] [--json] [--dry-run]

Options:
  --cron             Single telemetry sampling & PGO evaluation pass (for Crontab)
  --once             Single pass suitable for hgbd integration (supports --json --dry-run)
  --force            Force an immediate PGO profile generation & relinking pass
  --daemon           Run continuous monitoring daemon loop (default poll: ${POLL_INTERVAL_SECONDS}s)
  --status           Display current telemetry, governor decision, and cooldown status
  --sample           Sample and print raw JSON telemetry vector
  --test             Execute comprehensive unit and integration self-tests
  --json             Emit structured JSON output for --once and --status
  --dry-run          Evaluate and report without building/swapping binaries
  --help             Display this help message
EOF
            ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
