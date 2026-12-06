# ==============================================================================
# power_apex_bridge_kernel.mojo - Mojo C-ABI Partition & Telemetry Bridge Kernel
# Project Hagibis - MS Power Platform <-> Oracle APEX ORDS Enterprise Control
# ==============================================================================
# Exports zero-overhead C-ABI kernels for cross-cloud resilience & telemetry:
#   - hgb_mojo_apex_fibonacci_backoff_ms
#   - hgb_mojo_apex_batch_latency_stats
#   - hgb_mojo_apex_partition_health_score
# ==============================================================================

from std.memory import Pointer

# Mojo 1.2.0 external C-FFI pointer origin alias
comptime MutExternalOrigin = MutUntrackedOrigin

comptime PARTITION_HEALTHY_BIDIRECTIONAL: Int32 = 0
comptime PARTITION_DEGRADED_APEX: Int32 = 1
comptime PARTITION_DEGRADED_CLOUD: Int32 = 2
comptime PARTITION_ISOLATED_LOCAL_SPOOL: Int32 = 3


@export("hgb_mojo_apex_fibonacci_backoff_ms")
def hgb_mojo_apex_fibonacci_backoff_ms(
    attempt: Int32,
    base_ms: Float64,
    max_ms: Float64,
    jitter_unit: Float64,
) abi("C") -> Float64:
    """Computes bounded Fibonacci backoff with jitter for Power Platform <-> ORDS retries."""
    var n = Int(attempt)
    if n < 1:
        n = 1
    elif n > 20:
        n = 20

    var prev: Int64 = 0
    var curr: Int64 = 1
    var step = 1
    while step < n:
        var nxt = prev + curr
        prev = curr
        curr = nxt
        step += 1

    var eff_base = base_ms
    if eff_base < 10.0:
        eff_base = 10.0

    var cap = max_ms
    if cap < eff_base:
        cap = eff_base

    var j = jitter_unit
    if j < 0.0:
        j = 0.0
    elif j > 1.0:
        j = 1.0

    var delay_ms = Float64(curr) * eff_base * (1.0 + 0.25 * j)
    if delay_ms > cap:
        return cap
    return delay_ms


@export("hgb_mojo_apex_batch_latency_stats")
def hgb_mojo_apex_batch_latency_stats(
    latencies_ptr: Pointer[Float64, MutExternalOrigin],
    count: Int32,
    out_mean: Pointer[Float64, MutExternalOrigin],
    out_p95: Pointer[Float64, MutExternalOrigin],
    out_max: Pointer[Float64, MutExternalOrigin],
) abi("C") -> Int32:
    """Computes mean, P95, and max latency over contiguous Float64 span durations."""
    if Int(latencies_ptr) == 0 or count <= 0:
        return -1

    var n = Int(count)
    if n > 4096:
        n = 4096

    var total: Float64 = 0.0
    var max_val = latencies_ptr[unsafe_offset=0]
    for i in range(n):
        var v = latencies_ptr[unsafe_offset=i]
        total += v
        if v > max_val:
            max_val = v

    var mean_val = total / Float64(n)

    # Order-statistic selection for P95 (exact nearest-rank on up to 4096 spans)
    var target_rank = (95 * (n - 1)) // 100
    var best_candidate = max_val
    for i in range(n):
        var candidate = latencies_ptr[unsafe_offset=i]
        var less_eq = 0
        for j in range(n):
            if latencies_ptr[unsafe_offset=j] <= candidate:
                less_eq += 1
        if (less_eq - 1) >= target_rank and candidate < best_candidate:
            best_candidate = candidate
    var p95_val = best_candidate

    if Int(out_mean) != 0:
        out_mean[unsafe_offset=0] = mean_val
    if Int(out_p95) != 0:
        out_p95[unsafe_offset=0] = p95_val
    if Int(out_max) != 0:
        out_max[unsafe_offset=0] = max_val
    return 0


@export("hgb_mojo_apex_partition_health_score")
def hgb_mojo_apex_partition_health_score(
    apex_fail_rate: Float64,
    cloud_fail_rate: Float64,
    temp_c: Float64,
    mem_pct: Float64,
) abi("C") -> Int32:
    """Classifies bridge partition fallback state across Power Platform and Oracle APEX."""
    if temp_c >= 82.0 or mem_pct >= 92.0:
        return PARTITION_ISOLATED_LOCAL_SPOOL

    var apex_down = apex_fail_rate >= 0.5
    var cloud_down = cloud_fail_rate >= 0.5

    if apex_down and cloud_down:
        return PARTITION_ISOLATED_LOCAL_SPOOL
    if apex_down:
        return PARTITION_DEGRADED_APEX
    if cloud_down:
        return PARTITION_DEGRADED_CLOUD
    return PARTITION_HEALTHY_BIDIRECTIONAL
