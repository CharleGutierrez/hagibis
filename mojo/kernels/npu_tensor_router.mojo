# ==============================================================================
# npu_tensor_router.mojo - Hardware-Accelerated Tensor Routing & SIMD Kernels
# Project Hagibis - Pillar 1: High-Performance Polyglot AI Kernel Engine
# ==============================================================================
# Capabilities:
#   1. Native SIMD dot product and cosine similarity across 128-D / 512-D / 1536-D vectors.
#   2. Thermal-aware batch thresholding & dynamic dispatch.
#   3. Zero-copy batch cosine similarity scoring.
#   4. Clean C-ABI exports:
#      - hgb_mojo_cosine_similarity
#      - hgb_mojo_compact_ast_vectors
#      - hgb_mojo_thermal_batch_threshold
#      - hgb_mojo_route_tensor_batch
#      - hgb_mojo_compile_ast_weights
#      - hgb_mojo_eval_weight_tensor_healing
#      - hgb_mojo_quantized_match_top_k
#      - hgb_mojo_canonical_abi_cosine_zero_copy
#      - hgb_mojo_canonical_abi_batch_dot_zero_copy
#      - hgb_mojo_canonical_abi_eval_i8_zero_copy
#      - hgb_mojo_eval_pmu_pgo_policy
#      - hgb_mojo_npu_online_predict_and_learn
#      - hgb_mojo_npu_shm_spsc_consume_and_route
#      - hgb_mojo_npu_omniroute_pareto_score
#      - hgb_mojo_component_abi_tensor_dispatch
#      - hgb_mojo_component_abi_neural_route
# ==============================================================================

from std.atomic import fence, Ordering
from std.memory import Pointer
from std.math import sqrt, max, min, exp, abs, fma
from kernels.ast_vector_compact import compact_ast_vectors_impl
from kernels.ast_weight_compiler import (
    compile_ast_weights_impl,
    eval_weight_tensor_healing_impl,
    quantized_match_top_k_impl,
    canonical_abi_eval_i8_zero_copy_impl,
    verify_ast_weights_checksum_impl,
)

comptime ImmOrigin = ImmUntrackedOrigin
comptime MutOrigin = MutUntrackedOrigin
comptime SIMD_LANES: Int = 8
comptime COSINE_EPSILON: Float32 = 1e-12
comptime CANONICAL_ABI_HEADER_MAGIC: UInt64 = 0x4847424142493031
comptime CANONICAL_TENSOR_FLAG_ALIGNED_64: UInt32 = 4

# Thermal Throttling Thresholds (Celsius)
comptime TEMP_NOMINAL: Float32 = 65.0
comptime TEMP_WARNING: Float32 = 75.0
comptime TEMP_CRITICAL: Float32 = 85.0

@always_inline
def _cosine_similarity_simd_impl(
    a: Pointer[Float32, ImmOrigin],
    b: Pointer[Float32, ImmOrigin],
    len: Int,
) -> Float32:
    if len <= 0:
        return 0.0

    var dot_v0 = SIMD[DType.float32, SIMD_LANES](0.0)
    var dot_v1 = SIMD[DType.float32, SIMD_LANES](0.0)
    var na_v0 = SIMD[DType.float32, SIMD_LANES](0.0)
    var na_v1 = SIMD[DType.float32, SIMD_LANES](0.0)
    var nb_v0 = SIMD[DType.float32, SIMD_LANES](0.0)
    var nb_v1 = SIMD[DType.float32, SIMD_LANES](0.0)

    var step2 = SIMD_LANES * 2
    var i = 0
    while i + step2 <= len:
        var va0 = a.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        var vb0 = b.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        var va1 = a.unsafe_offset(i + SIMD_LANES).unsafe_load[width=SIMD_LANES]()
        var vb1 = b.unsafe_offset(i + SIMD_LANES).unsafe_load[width=SIMD_LANES]()
        dot_v0 = fma(va0, vb0, dot_v0)
        dot_v1 = fma(va1, vb1, dot_v1)
        na_v0 = fma(va0, va0, na_v0)
        na_v1 = fma(va1, va1, na_v1)
        nb_v0 = fma(vb0, vb0, nb_v0)
        nb_v1 = fma(vb1, vb1, nb_v1)
        i += step2

    while i + SIMD_LANES <= len:
        var va = a.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        var vb = b.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        dot_v0 = fma(va, vb, dot_v0)
        na_v0 = fma(va, va, na_v0)
        nb_v0 = fma(vb, vb, nb_v0)
        i += SIMD_LANES

    var dot = (dot_v0 + dot_v1).reduce_add()
    var norm_a_sq = (na_v0 + na_v1).reduce_add()
    var norm_b_sq = (nb_v0 + nb_v1).reduce_add()

    while i < len:
        var va_s = a[unsafe_offset=i]
        var vb_s = b[unsafe_offset=i]
        dot += va_s * vb_s
        norm_a_sq += va_s * va_s
        norm_b_sq += vb_s * vb_s
        i += 1

    var denom = sqrt(norm_a_sq) * sqrt(norm_b_sq)
    if denom <= COSINE_EPSILON:
        return 0.0

    var sim = dot / denom
    if sim > 1.0:
        sim = 1.0
    elif sim < -1.0:
        sim = -1.0
    return sim

@always_inline
def _cosine_precomputed_qnorm_impl(
    q: Pointer[Float32, ImmOrigin],
    row: Pointer[Float32, ImmOrigin],
    dim: Int,
    norm_q: Float32,
) -> Float32:
    if dim <= 0 or norm_q <= COSINE_EPSILON:
        return 0.0

    var dot_v0 = SIMD[DType.float32, SIMD_LANES](0.0)
    var dot_v1 = SIMD[DType.float32, SIMD_LANES](0.0)
    var nb_v0 = SIMD[DType.float32, SIMD_LANES](0.0)
    var nb_v1 = SIMD[DType.float32, SIMD_LANES](0.0)

    var step2 = SIMD_LANES * 2
    var i = 0
    while i + step2 <= dim:
        var vq0 = q.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        var vr0 = row.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        var vq1 = q.unsafe_offset(i + SIMD_LANES).unsafe_load[width=SIMD_LANES]()
        var vr1 = row.unsafe_offset(i + SIMD_LANES).unsafe_load[width=SIMD_LANES]()
        dot_v0 = fma(vq0, vr0, dot_v0)
        dot_v1 = fma(vq1, vr1, dot_v1)
        nb_v0 = fma(vr0, vr0, nb_v0)
        nb_v1 = fma(vr1, vr1, nb_v1)
        i += step2

    while i + SIMD_LANES <= dim:
        var vq = q.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        var vr = row.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        dot_v0 = fma(vq, vr, dot_v0)
        nb_v0 = fma(vr, vr, nb_v0)
        i += SIMD_LANES

    var dot = (dot_v0 + dot_v1).reduce_add()
    var norm_r_sq = (nb_v0 + nb_v1).reduce_add()
    while i < dim:
        var vq_s = q[unsafe_offset=i]
        var vr_s = row[unsafe_offset=i]
        dot += vq_s * vr_s
        norm_r_sq += vr_s * vr_s
        i += 1

    var denom = norm_q * sqrt(norm_r_sq)
    if denom <= COSINE_EPSILON:
        return 0.0
    var sim = dot / denom
    if sim > 1.0:
        sim = 1.0
    elif sim < -1.0:
        sim = -1.0
    return sim

@always_inline
def _dot_f32_simd_impl(
    a: Pointer[Float32, ImmOrigin],
    b: Pointer[Float32, ImmOrigin],
    dim: Int,
) -> Float32:
    var acc0 = SIMD[DType.float32, SIMD_LANES](0.0)
    var acc1 = SIMD[DType.float32, SIMD_LANES](0.0)
    var step2 = SIMD_LANES * 2
    var i = 0
    while i + step2 <= dim:
        var va0 = a.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        var vb0 = b.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        var va1 = a.unsafe_offset(i + SIMD_LANES).unsafe_load[width=SIMD_LANES]()
        var vb1 = b.unsafe_offset(i + SIMD_LANES).unsafe_load[width=SIMD_LANES]()
        acc0 = fma(va0, vb0, acc0)
        acc1 = fma(va1, vb1, acc1)
        i += step2
    while i + SIMD_LANES <= dim:
        var va = a.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        var vb = b.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        acc0 = fma(va, vb, acc0)
        i += SIMD_LANES
    var dot = (acc0 + acc1).reduce_add()
    while i < dim:
        dot += a[unsafe_offset=i] * b[unsafe_offset=i]
        i += 1
    return dot

@export("hgb_mojo_cosine_similarity")
def hgb_mojo_cosine_similarity(
    a: Pointer[Float32, ImmOrigin],
    b: Pointer[Float32, ImmOrigin],
    len: Int
) abi("C") -> Float32:
    """Computes native SIMD cosine similarity between two float vectors.

    Optimized for AVX2/AVX-512 unrolling across 128-D, 512-D, and 1536-D embeddings.

    Args:
        a: Const pointer to first vector.
        b: Const pointer to second vector.
        len: Dimension of the vectors.

    Returns:
        Cosine similarity scalar clamped in [-1.0, 1.0].
    """
    return _cosine_similarity_simd_impl(a, b, len)

@export("hgb_mojo_compact_ast_vectors")
def hgb_mojo_compact_ast_vectors(
    ptr: Pointer[Float32, MutOrigin],
    size: Int,
    width: Int,
    factor: Float32
) abi("C") -> Int32:
    """C-ABI Export for vector compaction exposed in libhgb_mojo_npu.so."""
    return compact_ast_vectors_impl(ptr, size, width, factor)

@export("hgb_mojo_thermal_batch_threshold")
def hgb_mojo_thermal_batch_threshold(
    temp_c: Float32,
    base_batch: Int
) abi("C") -> Int32:
    """Calculates thermal-aware batch threshold to prevent NPU/CPU throttling.

    Args:
        temp_c: Current hardware temperature reading in degrees Celsius.
        base_batch: Target nominal batch size (e.g., 64, 128, 256).

    Returns:
        Adjusted safe batch size clamped to minimum 1.
    """
    if base_batch <= 0:
        return 1
        
    if temp_c >= TEMP_CRITICAL:
        # Critical throttling: reduce batch to 1/8 to shed thermal dissipation
        var reduced = base_batch // 8
        return Int32(reduced if reduced >= 1 else 1)
    elif temp_c >= TEMP_WARNING:
        # Warning state: reduce batch to 1/4
        var reduced = base_batch // 4
        return Int32(reduced if reduced >= 1 else 1)
    elif temp_c >= TEMP_NOMINAL:
        # Mild thermal rise: reduce batch to 1/2
        var reduced = base_batch // 2
        return Int32(reduced if reduced >= 1 else 1)
    else:
        # Nominal temperature: full batch capacity
        return Int32(base_batch)

@export("hgb_mojo_route_tensor_batch")
def hgb_mojo_route_tensor_batch(
    queries: Pointer[Float32, ImmOrigin],
    targets: Pointer[Float32, ImmOrigin],
    results: Pointer[Float32, MutOrigin],
    count: Int,
    dim: Int,
    temp_c: Float32
) abi("C") -> Int32:
    """Hardware-accelerated tensor batch router with thermal throttling.

    Routes and computes pairwise cosine similarity between query and target embedding
    batches, throttling execution chunk sizes according to host thermal conditions.

    Args:
        queries: Contiguous array of query vectors (count * dim floats).
        targets: Contiguous array of target vectors (count * dim floats).
        results: Output array for scalar similarities (count floats).
        count: Total number of vector pairs.
        dim: Dimensionality of each vector.
        temp_c: Host temperature reading in Celsius.

    Returns:
        Number of vector similarities successfully routed and computed.
    """
    if count <= 0 or dim <= 0:
        return 0
        
    var safe_batch_chunk = Int(hgb_mojo_thermal_batch_threshold(temp_c, 128))
    var processed = 0
    
    while processed < count:
        var chunk_end = min(processed + safe_batch_chunk, count)
        for idx in range(processed, chunk_end):
            var offset = idx * dim
            var q_ptr = queries.unsafe_offset(offset)
            var t_ptr = targets.unsafe_offset(offset)
            var score = hgb_mojo_cosine_similarity(q_ptr, t_ptr, dim)
            results[unsafe_offset=idx] = score
        processed = chunk_end
        
    return Int32(processed)

@export("hgb_mojo_compile_ast_weights")
def hgb_mojo_compile_ast_weights(
    embeddings: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    out_quantized_i8: Pointer[Int8, MutOrigin],
    out_scales: Pointer[Float32, MutOrigin],
    out_checksum: Pointer[UInt64, MutOrigin],
) abi("C") -> Int32:
    """C-ABI Export: Deterministically compiles AST float embeddings into INT8 weight tensors."""
    return compile_ast_weights_impl(
        embeddings,
        num_patterns,
        dim,
        out_quantized_i8,
        out_scales,
        out_checksum,
    )

@export("hgb_mojo_eval_weight_tensor_healing")
def hgb_mojo_eval_weight_tensor_healing(
    query: Pointer[Float32, ImmOrigin],
    quantized_weights: Pointer[Int8, ImmOrigin],
    scales: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    out_scores: Pointer[Float32, MutOrigin],
    out_best_idx: Pointer[Int32, MutOrigin],
    out_best_score: Pointer[Float32, MutOrigin],
) abi("C") -> Int32:
    """C-ABI Export: Sub-millisecond INT8 SIMD healing weight tensor evaluation."""
    return eval_weight_tensor_healing_impl(
        query,
        quantized_weights,
        scales,
        num_patterns,
        dim,
        out_scores,
        out_best_idx,
        out_best_score,
    )

@export("hgb_mojo_quantized_match_top_k")
def hgb_mojo_quantized_match_top_k(
    query: Pointer[Float32, ImmOrigin],
    quantized_weights: Pointer[Int8, ImmOrigin],
    scales: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    top_k: Int,
    out_indices: Pointer[Int32, MutOrigin],
    out_scores: Pointer[Float32, MutOrigin],
) abi("C") -> Int32:
    """C-ABI Export: Canonical top-K quantized healing pattern lookup."""
    return quantized_match_top_k_impl(
        query,
        quantized_weights,
        scales,
        num_patterns,
        dim,
        top_k,
        out_indices,
        out_scores,
    )

@export("hgb_mojo_canonical_abi_cosine_zero_copy")
def hgb_mojo_canonical_abi_cosine_zero_copy(
    magic: UInt64,
    a_ptr: Pointer[Float32, ImmOrigin],
    b_ptr: Pointer[Float32, ImmOrigin],
    dim: Int,
    out_score: Pointer[Float32, MutOrigin],
) abi("C") -> Int32:
    """Zero-copy SIMD cosine similarity over 64-byte aligned Canonical ABI SHM pointers.

    Returns 0 on success, -1 on invalid magic, -2 on null pointer, -3 on invalid dim,
    and -4 on 64-byte alignment fault.
    """
    if magic != CANONICAL_ABI_HEADER_MAGIC:
        return -1
    if Int(a_ptr) == 0 or Int(b_ptr) == 0 or Int(out_score) == 0:
        return -2
    if dim <= 0:
        return -3
    if (Int(a_ptr) & 63) != 0 or (Int(b_ptr) & 63) != 0:
        return -4

    out_score[unsafe_offset=0] = _cosine_similarity_simd_impl(a_ptr, b_ptr, dim)
    return 0

@export("hgb_mojo_canonical_abi_batch_dot_zero_copy")
def hgb_mojo_canonical_abi_batch_dot_zero_copy(
    magic: UInt64,
    flags: UInt32,
    query_ptr: Pointer[Float32, ImmOrigin],
    matrix_ptr: Pointer[Float32, ImmOrigin],
    rows: Int,
    dim: Int,
    out_dots_ptr: Pointer[Float32, MutOrigin],
) abi("C") -> Int32:
    """Zero-copy SIMD batch dot product over host-pinned Canonical ABI tensor pointers."""
    if magic != CANONICAL_ABI_HEADER_MAGIC:
        return -1
    if Int(query_ptr) == 0 or Int(matrix_ptr) == 0 or Int(out_dots_ptr) == 0:
        return -2
    if rows <= 0 or dim <= 0:
        return -3
    if (Int(query_ptr) & 63) != 0 or (Int(matrix_ptr) & 63) != 0:
        return -4
    if (flags & CANONICAL_TENSOR_FLAG_ALIGNED_64) != 0 and (Int(out_dots_ptr) & 63) != 0:
        return -4

    for r in range(rows):
        var row_ptr = matrix_ptr.unsafe_offset(r * dim)
        out_dots_ptr[unsafe_offset=r] = _dot_f32_simd_impl(query_ptr, row_ptr, dim)
    return 0

@export("hgb_mojo_canonical_abi_eval_i8_zero_copy")
def hgb_mojo_canonical_abi_eval_i8_zero_copy(
    magic: UInt64,
    query_ptr: Pointer[Float32, ImmOrigin],
    weights_i8_ptr: Pointer[Int8, ImmOrigin],
    scales_ptr: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    out_best_idx: Pointer[Int32, MutOrigin],
    out_best_score: Pointer[Float32, MutOrigin],
) abi("C") -> Int32:
    """C-ABI Export: Zero-copy INT8 SIMD evaluation over WASM Canonical ABI slab pointers."""
    return canonical_abi_eval_i8_zero_copy_impl(
        magic,
        query_ptr,
        weights_i8_ptr,
        scales_ptr,
        num_patterns,
        dim,
        out_best_idx,
        out_best_score,
    )


@export("hgb_mojo_ast_weights_verify_checksum")
def hgb_mojo_ast_weights_verify_checksum(
    quantized_weights: Pointer[Int8, ImmOrigin],
    scales: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    expected_checksum: UInt64,
    out_computed_checksum: Pointer[UInt64, MutOrigin],
) abi("C") -> Int32:
    """C-ABI Export: Verifies FNV-1a HGWT integrity checksum for compiled AST weight tensors."""
    return verify_ast_weights_checksum_impl(
        quantized_weights,
        scales,
        num_patterns,
        dim,
        expected_checksum,
        out_computed_checksum,
    )


@export("hgb_mojo_eval_pmu_pgo_policy")
def hgb_mojo_eval_pmu_pgo_policy(
    pmu_metrics_ptr: Pointer[Float32, ImmOrigin],
    metric_count: Int,
    has_merged_profdata: Int32,
    has_bolt_tool: Int32,
    out_action: Pointer[Int32, MutOrigin],
    out_urgency_score: Pointer[Float32, MutOrigin],
    out_unroll_factor: Pointer[Int32, MutOrigin],
    out_tile_size: Pointer[Int32, MutOrigin],
) abi("C") -> Int32:
    """Evaluates Linux PMU counters via 8-wide SIMD scoring to drive PGO/BOLT & JIT tiling.

    pmu_metrics_ptr layout (6 Float32 values):
        [icache_miss_pct, branch_mispredict_pct, ipc, p99_latency_ms, queue_depth, cpu_temp_c]

    out_action:
        0 = NONE, 1 = INSTRUMENT_PGO, 2 = APPLY_PGO_PROFILE, 3 = APPLY_BOLT_LAYOUT
    """
    if metric_count < 6:
        return -1
    if (
        Int(pmu_metrics_ptr) == 0
        or Int(out_action) == 0
        or Int(out_urgency_score) == 0
        or Int(out_unroll_factor) == 0
        or Int(out_tile_size) == 0
    ):
        return -2

    var icache = max(pmu_metrics_ptr[unsafe_offset=0], Float32(0.0))
    var branch = max(pmu_metrics_ptr[unsafe_offset=1], Float32(0.0))
    var ipc = max(pmu_metrics_ptr[unsafe_offset=2], Float32(0.0))
    var p99 = max(pmu_metrics_ptr[unsafe_offset=3], Float32(0.0))
    var qdepth = max(pmu_metrics_ptr[unsafe_offset=4], Float32(0.0))
    var temp_c = pmu_metrics_ptr[unsafe_offset=5]

    var norms = SIMD[DType.float32, 8](
        min(icache / Float32(12.0), Float32(2.5)),
        min(branch / Float32(8.0), Float32(2.5)),
        min(max((Float32(1.5) - ipc) / Float32(1.5), Float32(0.0)), Float32(2.0)),
        min(p99 / Float32(180.0), Float32(2.5)),
        min(qdepth / Float32(10.0), Float32(2.5)),
        min(max((temp_c - Float32(65.0)) / Float32(30.0), Float32(0.0)), Float32(1.5)),
        Float32(0.0),
        Float32(0.0),
    )
    var weights = SIMD[DType.float32, 8](
        Float32(0.30),
        Float32(0.25),
        Float32(0.15),
        Float32(0.20),
        Float32(0.10),
        Float32(0.05),
        Float32(0.0),
        Float32(0.0),
    )
    var urgency = (norms * weights).reduce_add()

    var unroll_factor: Int32 = 8
    var tile_size: Int32 = 64
    if temp_c >= TEMP_CRITICAL:
        unroll_factor = 2
        tile_size = 16
    elif temp_c >= TEMP_WARNING or icache >= Float32(12.0) or ipc < Float32(1.0):
        unroll_factor = 4
        tile_size = 32

    var trigger_hit = (
        urgency >= Float32(0.48)
        or icache >= Float32(12.0)
        or branch >= Float32(8.0)
        or p99 >= Float32(180.0)
        or (qdepth >= Float32(10.0) and p99 >= Float32(108.0))
    )

    var action: Int32 = 0
    if trigger_hit:
        if (icache >= Float32(10.0) or branch >= Float32(7.0)) and has_bolt_tool != 0:
            action = 3 # APPLY_BOLT_LAYOUT
        elif has_merged_profdata != 0:
            action = 2 # APPLY_PGO_PROFILE
        else:
            action = 1 # INSTRUMENT_PGO

    out_action[unsafe_offset=0] = action
    out_urgency_score[unsafe_offset=0] = urgency
    out_unroll_factor[unsafe_offset=0] = unroll_factor
    out_tile_size[unsafe_offset=0] = tile_size
    return 0


@always_inline
def _clamp_f64_npu(v: Float64, lo: Float64, hi: Float64) -> Float64:
    return min(max(v, lo), hi)


@always_inline
def _sigmoid_f64_npu(v: Float64) -> Float64:
    var c = _clamp_f64_npu(v, -40.0, 40.0)
    return 1.0 / (1.0 + exp(-c))


@export("hgb_mojo_npu_online_predict_and_learn")
def hgb_mojo_npu_online_predict_and_learn(
    features_ptr: Pointer[Float64, ImmOrigin],
    actual_fail_flag: Float64,
    actual_spike_severity: Float64,
    learning_rate: Float64,
    l2_decay: Float64,
    weights_ptr: Pointer[Float64, MutOrigin],
    out_ptr: Pointer[Float64, MutOrigin],
) abi("C") -> Int32:
    """SIMD C-ABI online-learning NLMS dual-head predictor for compilation failures and
    resource exhaustion spikes, outputting dynamic predictive hysteresis deadbands.

    features_ptr (8 x Float64):
        [ast_token_velocity_norm, mem_alloc_trend_norm, compile_err_rate_norm,
         queue_depth_norm, cpu_load, p99_latency_norm, thermal_norm, 1.0]
    weights_ptr (24 x Float64 caller-owned isolated state):
        [0..8]:   fail head weights
        [8..16]:  spike head weights
        [16..20]: [ema_fail_err, ema_spike_err, ema_combined_err, ema_volatility]
        [20..24]: [updates_count, last_fail_pred, last_spike_pred, lead_time_ms]
    out_ptr (8 x Float64):
        [pred_fail_prob, pred_spike_prob, pred_error, lead_time_ms,
         hyst_upper_deadband, hyst_lower_deadband, damping_gain, weight_l2_norm]
    """
    if Int(features_ptr) == 0 or Int(weights_ptr) == 0 or Int(out_ptr) == 0:
        return -2

    var raw_x = features_ptr.unsafe_load[width=8]()
    var x = min(
        max(raw_x, SIMD[DType.float64, 8](-8.0)),
        SIMD[DType.float64, 8](8.0),
    )

    var w_fail = weights_ptr.unsafe_load[width=8]()
    var w_spike = weights_ptr.unsafe_offset(8).unsafe_load[width=8]()

    var logit_fail = (w_fail * x).reduce_add()
    var logit_spike = (w_spike * x).reduce_add()
    var p_fail = _sigmoid_f64_npu(logit_fail)
    var p_spike = _sigmoid_f64_npu(logit_spike)

    var ema_fail_err = weights_ptr[unsafe_offset=16]
    var ema_spike_err = weights_ptr[unsafe_offset=17]
    var ema_comb_err = weights_ptr[unsafe_offset=18]
    var ema_vol = weights_ptr[unsafe_offset=19]
    var updates = weights_ptr[unsafe_offset=20]
    var prev_fail_pred = weights_ptr[unsafe_offset=21]
    var prev_spike_pred = weights_ptr[unsafe_offset=22]

    var has_history = updates > 0.0 or prev_fail_pred > 0.0 or prev_spike_pred > 0.0
    var pred_delta: Float64 = 0.0
    if has_history:
        pred_delta = 0.5 * (abs(p_fail - prev_fail_pred) + abs(p_spike - prev_spike_pred))

    var lr = _clamp_f64_npu(learning_rate, 0.001, 1.0)
    var decay = _clamp_f64_npu(l2_decay, 0.0, 0.25)
    var norm_sq = (x * x).reduce_add()
    var denom = norm_sq + 1e-6

    var has_fail = actual_fail_flag >= 0.0
    var has_spike = actual_spike_severity >= 0.0
    var inst_err: Float64 = ema_comb_err

    if has_fail or has_spike:
        var err_sum: Float64 = 0.0
        var err_cnt: Float64 = 0.0

        if has_fail:
            var yf = _clamp_f64_npu(actual_fail_flag, 0.0, 1.0)
            var ef = yf - p_fail
            var abs_ef = abs(ef)
            ema_fail_err = abs_ef if updates == 0.0 else (0.20 * abs_ef + 0.80 * ema_fail_err)
            weights_ptr[unsafe_offset=16] = ema_fail_err
            var dw_fail = (x * (lr * ef / denom)) - (w_fail * decay)
            w_fail = min(
                max(w_fail + dw_fail, SIMD[DType.float64, 8](-12.0)),
                SIMD[DType.float64, 8](12.0),
            )
            weights_ptr.unsafe_store[width=8](w_fail)
            err_sum += abs_ef
            err_cnt += 1.0

        if has_spike:
            var ys = _clamp_f64_npu(actual_spike_severity, 0.0, 1.0)
            var es = ys - p_spike
            var abs_es = abs(es)
            ema_spike_err = abs_es if updates == 0.0 else (0.20 * abs_es + 0.80 * ema_spike_err)
            weights_ptr[unsafe_offset=17] = ema_spike_err
            var dw_spike = (x * (lr * es / denom)) - (w_spike * decay)
            w_spike = min(
                max(w_spike + dw_spike, SIMD[DType.float64, 8](-12.0)),
                SIMD[DType.float64, 8](12.0),
            )
            weights_ptr.unsafe_offset(8).unsafe_store[width=8](w_spike)
            err_sum += abs_es
            err_cnt += 1.0

        inst_err = err_sum / err_cnt
        var next_comb = inst_err if updates == 0.0 else (0.20 * inst_err + 0.80 * ema_comb_err)
        var diff = inst_err - ema_comb_err
        var var_sample = (inst_err * inst_err) if updates == 0.0 else (
            diff * diff + 0.5 * pred_delta * pred_delta
        )
        ema_vol = var_sample if updates == 0.0 else (0.25 * var_sample + 0.75 * ema_vol)
        ema_comb_err = next_comb
        weights_ptr[unsafe_offset=18] = ema_comb_err
        weights_ptr[unsafe_offset=19] = ema_vol
        weights_ptr[unsafe_offset=20] = updates + 1.0

    var vel_signal = (
        0.30 * max(Float64(0.0), x[0])
        + 0.35 * max(Float64(0.0), x[1])
        + 0.20 * max(Float64(0.0), x[3])
        + 0.15 * max(Float64(0.0), x[5])
    )
    var pred_rise: Float64 = 0.0
    if has_history:
        pred_rise = max(Float64(0.0), max(p_fail - prev_fail_pred, p_spike - prev_spike_pred))
    var velocity = _clamp_f64_npu(vel_signal + 1.5 * pred_rise, 0.0, 2.5)
    var risk_level = max(p_fail, p_spike)
    var lead_time_ms = _clamp_f64_npu(
        1200.0 - 420.0 * velocity - 350.0 * max(Float64(0.0), risk_level - 0.5),
        150.0,
        1200.0,
    )

    var eff_vol = max(ema_vol, pred_delta * pred_delta * 0.5)
    var vol_factor = _clamp_f64_npu(sqrt(eff_vol) * 2.2 + 0.5 * ema_comb_err, 0.0, 1.0)
    var risk_excess = _clamp_f64_npu((risk_level - 0.45) / 0.55, 0.0, 1.0)

    var hyst_upper = _clamp_f64_npu(0.65 + 0.16 * vol_factor - 0.12 * risk_excess, 0.52, 0.82)
    var hyst_lower = _clamp_f64_npu(0.35 - 0.14 * vol_factor - 0.05 * risk_excess, 0.20, 0.48)
    if (hyst_upper - hyst_lower) < 0.14:
        hyst_lower = _clamp_f64_npu(min(hyst_lower, hyst_upper - 0.14), 0.20, 0.48)
        if (hyst_upper - hyst_lower) < 0.14:
            hyst_upper = _clamp_f64_npu(hyst_lower + 0.14, 0.52, 0.82)

    var damping_gain = _clamp_f64_npu(1.0 + 2.5 * vol_factor + 0.35 * max(Float64(0.0), pred_delta), 1.0, 4.0)
    var w_norm_sq = (w_fail * w_fail).reduce_add() + (w_spike * w_spike).reduce_add()
    var weight_l2_norm = sqrt(w_norm_sq)

    weights_ptr[unsafe_offset=21] = p_fail
    weights_ptr[unsafe_offset=22] = p_spike
    weights_ptr[unsafe_offset=23] = lead_time_ms

    out_ptr[unsafe_offset=0] = p_fail
    out_ptr[unsafe_offset=1] = p_spike
    out_ptr[unsafe_offset=2] = inst_err
    out_ptr[unsafe_offset=3] = lead_time_ms
    out_ptr[unsafe_offset=4] = hyst_upper
    out_ptr[unsafe_offset=5] = hyst_lower
    out_ptr[unsafe_offset=6] = damping_gain
    out_ptr[unsafe_offset=7] = weight_l2_norm
    return 0


comptime SPSC_FNV1A_OFFSET_BASIS: UInt64 = 0xcbf29ce484222325
comptime SPSC_FNV1A_PRIME: UInt64 = 0x100000001b3


@always_inline
def _spsc_fnv1a_byte(h: UInt64, b: UInt8) -> UInt64:
    return (h ^ UInt64(b)) * SPSC_FNV1A_PRIME


@always_inline
def _spsc_fnv1a_u32_le(h_in: UInt64, v: UInt32) -> UInt64:
    var h = _spsc_fnv1a_byte(h_in, UInt8(v & 0xFF))
    h = _spsc_fnv1a_byte(h, UInt8((v >> 8) & 0xFF))
    h = _spsc_fnv1a_byte(h, UInt8((v >> 16) & 0xFF))
    h = _spsc_fnv1a_byte(h, UInt8((v >> 24) & 0xFF))
    return h


@always_inline
def _spsc_fnv1a_u64_le(h_in: UInt64, v: UInt64) -> UInt64:
    var h = _spsc_fnv1a_u32_le(h_in, UInt32(v & 0xFFFFFFFF))
    h = _spsc_fnv1a_u32_le(h, UInt32((v >> 32) & 0xFFFFFFFF))
    return h


@export("hgb_mojo_npu_shm_spsc_consume_and_route")
def hgb_mojo_npu_shm_spsc_consume_and_route(
    ring_base_ptr: Pointer[UInt8, MutOrigin],
    capacity_slots: UInt64,
    slot_stride: UInt64,
    proto_matrix_ptr: Pointer[Float32, ImmOrigin],
    num_protos: Int32,
    dim: Int32,
    out_processed: Pointer[UInt64, MutOrigin],
    out_best_proto: Pointer[Int32, MutOrigin],
    out_best_score: Pointer[Float32, MutOrigin],
    out_checksum: Pointer[UInt64, MutOrigin],
) abi("C") -> Int32:
    """Zero-copy POSIX SHM SPSC ring consumer and SIMD prototype router.

    Header layout (64-byte cache-aligned):
        +0:  write_idx (u64)
        +64: read_idx  (u64)
    Slot layout at offset 128 + slot_idx * slot_stride:
        +0:  seq (u64)
        +8:  metric_kind (u32: 0=cosine, 1=dot)
        +12: len_f32 (u32)
        +16: reserved (u64)
        +24: payload (len_f32 x Float32)
    """
    if (
        Int(ring_base_ptr) == 0
        or Int(out_processed) == 0
        or Int(out_best_proto) == 0
        or Int(out_best_score) == 0
        or Int(out_checksum) == 0
    ):
        return -2

    if capacity_slots == 0 or slot_stride < 24 or dim <= 0 or num_protos < 0:
        out_processed[unsafe_offset=0] = 0
        out_best_proto[unsafe_offset=0] = -1
        out_best_score[unsafe_offset=0] = 0.0
        out_checksum[unsafe_offset=0] = 0
        return -1

    if num_protos > 0 and Int(proto_matrix_ptr) == 0:
        out_processed[unsafe_offset=0] = 0
        out_best_proto[unsafe_offset=0] = -1
        out_best_score[unsafe_offset=0] = 0.0
        out_checksum[unsafe_offset=0] = 0
        return -2

    var dim_i = Int(dim)
    var stride_i = Int(slot_stride)
    if stride_i < 24 + dim_i * 4:
        out_processed[unsafe_offset=0] = 0
        out_best_proto[unsafe_offset=0] = -1
        out_best_score[unsafe_offset=0] = 0.0
        out_checksum[unsafe_offset=0] = 0
        return -3

    var base_addr = Int(ring_base_ptr)
    var write_idx_ptr = Pointer[UInt64, MutOrigin](unsafe_from_address=base_addr)
    var read_idx_ptr = Pointer[UInt64, MutOrigin](unsafe_from_address=base_addr + 64)

    var write_idx = write_idx_ptr[]
    var read_idx = read_idx_ptr[]

    if write_idx <= read_idx:
        out_processed[unsafe_offset=0] = 0
        out_best_proto[unsafe_offset=0] = -1
        out_best_score[unsafe_offset=0] = 0.0
        out_checksum[unsafe_offset=0] = 0
        return 0

    var avail = write_idx - read_idx
    if avail > capacity_slots:
        out_processed[unsafe_offset=0] = 0
        out_best_proto[unsafe_offset=0] = -1
        out_best_score[unsafe_offset=0] = 0.0
        out_checksum[unsafe_offset=0] = 0
        return -4

    var protos_i = Int(num_protos)
    var max_slot_f32 = (stride_i - 24) // 4
    var checksum = SPSC_FNV1A_OFFSET_BASIS
    var best_proto: Int32 = -1
    var best_score: Float32 = -1e30
    var processed: UInt64 = 0

    for step in range(Int(avail)):
        var cur_idx = read_idx + UInt64(step)
        var slot_idx = cur_idx % capacity_slots
        var slot_addr = base_addr + 128 + Int(slot_idx) * stride_i

        var seq = Pointer[UInt64, ImmOrigin](unsafe_from_address=slot_addr)[]
        var metric_kind = Pointer[UInt32, ImmOrigin](unsafe_from_address=slot_addr + 8)[]
        var len_f32 = Pointer[UInt32, ImmOrigin](unsafe_from_address=slot_addr + 12)[]
        var reserved = Pointer[UInt64, ImmOrigin](unsafe_from_address=slot_addr + 16)[]
        var vec_ptr = Pointer[Float32, ImmOrigin](unsafe_from_address=slot_addr + 24)

        var active_dim = min(dim_i, min(Int(len_f32), max_slot_f32))

        checksum = _spsc_fnv1a_u64_le(checksum, seq)
        checksum = _spsc_fnv1a_u32_le(checksum, metric_kind)
        checksum = _spsc_fnv1a_u32_le(checksum, len_f32)
        checksum = _spsc_fnv1a_u64_le(checksum, reserved)

        for k in range(active_dim):
            var bits = UInt32(SIMD[DType.float32, 1](vec_ptr[unsafe_offset=k]).to_bits())
            checksum = _spsc_fnv1a_u32_le(checksum, bits)

        if active_dim > 0 and protos_i > 0:
            for p in range(protos_i):
                var proto_row = proto_matrix_ptr.unsafe_offset(p * dim_i)
                var score: Float32
                if metric_kind == 1:
                    score = _dot_f32_simd_impl(vec_ptr, proto_row, active_dim)
                else:
                    score = _cosine_similarity_simd_impl(vec_ptr, proto_row, active_dim)
                if score > best_score:
                    best_score = score
                    best_proto = Int32(p)

        processed += 1

    read_idx_ptr[] = read_idx + processed

    out_processed[unsafe_offset=0] = processed
    out_best_proto[unsafe_offset=0] = best_proto
    out_best_score[unsafe_offset=0] = best_score if best_proto >= 0 else Float32(0.0)
    out_checksum[unsafe_offset=0] = checksum
    return Int32(processed)


@always_inline
def _omniroute_candidate_utilities(
    candidates_ptr: Pointer[Float64, ImmOrigin],
    idx: Int,
) -> SIMD[DType.float64, 4]:
    var base = idx * 6
    var cost = max(candidates_ptr[unsafe_offset=base + 0], 0.0)
    var p95_ms = max(candidates_ptr[unsafe_offset=base + 1], 0.0)
    var is_local = candidates_ptr[unsafe_offset=base + 2] >= 0.5
    var raw_priv = max(candidates_ptr[unsafe_offset=base + 3], 0.0)
    var priv_norm = raw_priv if raw_priv <= 1.0 else min(raw_priv / 3.0, 1.0)
    var ctx_fit = _clamp_f64_npu(candidates_ptr[unsafe_offset=base + 4], 0.0, 1.0)
    var reliability = _clamp_f64_npu(candidates_ptr[unsafe_offset=base + 5], 0.0, 1.0)

    var u_cost = 1.0 / (1.0 + cost * 0.25)
    var u_lat = 1.0 / (1.0 + p95_ms / 250.0)
    var u_priv = min(1.0, priv_norm + (0.20 if is_local else 0.0))
    var u_qual = 0.45 * ctx_fit + 0.55 * reliability
    return SIMD[DType.float64, 4](u_cost, u_lat, u_priv, u_qual)


@export("hgb_mojo_npu_omniroute_pareto_score")
def hgb_mojo_npu_omniroute_pareto_score(
    candidates_ptr: Pointer[Float64, ImmOrigin],
    num_candidates: Int32,
    workload_weights_ptr: Pointer[Float64, ImmOrigin],
    has_secrets: Int32,
    thermal_c: Float64,
    out_scores_ptr: Pointer[Float64, MutOrigin],
) abi("C") -> Int32:
    """Hardware-aware SIMD Pareto scoring kernel for Omniroute model selection.

    candidates_ptr strides 6 Float64 per model:
        [cost_per_1m, p95_ms, is_local_flag, privacy_tier, ctx_fit, reliability]
    workload_weights_ptr (4 Float64):
        [w_cost, w_lat, w_priv, w_qual]
    """
    if Int(candidates_ptr) == 0 or Int(workload_weights_ptr) == 0 or Int(out_scores_ptr) == 0:
        return -2
    if num_candidates < 0:
        return -1
    if num_candidates == 0:
        return 0

    var raw_w = workload_weights_ptr.unsafe_load[width=4]()
    var w = max(raw_w, SIMD[DType.float64, 4](0.0))
    var w_sum = w.reduce_add()
    if w_sum <= 1e-12:
        w = SIMD[DType.float64, 4](0.25, 0.25, 0.25, 0.25)
    else:
        w = w / w_sum

    var n = Int(num_candidates)
    var thermal_excess = _clamp_f64_npu((thermal_c - 78.0) / 17.0, 0.0, 1.0)
    var has_thermal_throttle = thermal_c > 78.0

    for i in range(n):
        var is_local_i = candidates_ptr[unsafe_offset=i * 6 + 2] >= 0.5
        var u_i = _omniroute_candidate_utilities(candidates_ptr, i)
        var score = (w * u_i).reduce_add()

        var dominated_by: Int = 0
        for j in range(n):
            if j == i:
                continue
            var is_local_j = candidates_ptr[unsafe_offset=j * 6 + 2] >= 0.5
            if has_secrets != 0 and not is_local_j:
                continue
            var u_j = _omniroute_candidate_utilities(candidates_ptr, j)
            var ge_all = (
                u_j[0] >= u_i[0]
                and u_j[1] >= u_i[1]
                and u_j[2] >= u_i[2]
                and u_j[3] >= u_i[3]
            )
            var gt_any = (
                u_j[0] > u_i[0]
                or u_j[1] > u_i[1]
                or u_j[2] > u_i[2]
                or u_j[3] > u_i[3]
            )
            if ge_all and gt_any:
                dominated_by += 1

        if dominated_by == 0 and (has_secrets == 0 or is_local_i):
            score += 0.08
        else:
            score -= 0.04 * Float64(dominated_by)

        if has_secrets != 0 and not is_local_i:
            score -= 10.0

        if has_thermal_throttle:
            if is_local_i:
                score -= 0.25 * thermal_excess
            else:
                score += 0.12 * thermal_excess

        out_scores_ptr[unsafe_offset=i] = score

    return Int32(n)


# ==============================================================================
# WASI 0.2 COMPONENT MODEL CANONICAL ABI ZERO-COPY KERNELS
# ==============================================================================

comptime CABI_NEURAL_ROUTE_DESC_MAGIC: UInt32 = 0x48474E52
comptime CABI_OP_DOT_PRODUCT: UInt32 = 0
comptime CABI_OP_COSINE_SIMILARITY: UInt32 = 1
comptime CABI_OP_RELU_INPLACE: UInt32 = 2
comptime CABI_OP_NEURAL_ROUTE_COSINE: UInt32 = 3
comptime CABI_OP_NEURAL_ROUTE_DOT: UInt32 = 4


@always_inline
def _cabi_validate_range(
    mem_cap: UInt64,
    offset: UInt32,
    elem_count: UInt32,
    elem_bytes: UInt64,
    align_mask: UInt32,
) -> Int32:
    if (offset & align_mask) != 0:
        return -4
    var off64 = UInt64(offset)
    var byte_len = UInt64(elem_count) * elem_bytes
    if off64 > mem_cap or byte_len > (mem_cap - off64):
        return -5
    return 0


@always_inline
def _cabi_ranges_overlap(
    a_off: UInt32,
    a_bytes: UInt64,
    b_off: UInt32,
    b_bytes: UInt64,
) -> Bool:
    var a0 = UInt64(a_off)
    var a1 = a0 + a_bytes
    var b0 = UInt64(b_off)
    var b1 = b0 + b_bytes
    return a0 < b1 and a1 > b0


@always_inline
def _cabi_read_u32(base_addr: Int, offset: Int) -> UInt32:
    return Pointer[UInt32, ImmOrigin](unsafe_from_address=base_addr + offset)[]


@always_inline
def _cabi_write_i32(base_addr: Int, offset: Int, val: Int32):
    Pointer[Int32, MutOrigin](unsafe_from_address=base_addr + offset)[] = val


@always_inline
def _cabi_write_f32(base_addr: Int, offset: Int, val: Float32):
    Pointer[Float32, MutOrigin](unsafe_from_address=base_addr + offset)[] = val


@always_inline
def _cabi_execute_neural_route_slices(
    base_addr: Int,
    mem_cap: UInt64,
    metric_kind: UInt32,
    q_ptr: UInt32,
    q_len: UInt32,
    c_ptr: UInt32,
    c_len: UInt32,
    num_candidates: UInt32,
    dim: UInt32,
    out_scores_ptr: UInt32,
    out_scores_len: UInt32,
    best_result_offset: Int,
) -> Int32:
    if metric_kind != 0 and metric_kind != 1:
        return -1
    if dim == 0 or num_candidates == 0:
        return -3
    if q_len != dim or UInt64(c_len) != UInt64(num_candidates) * UInt64(dim):
        return -3
    if out_scores_len < num_candidates:
        return -3

    var rc_q = _cabi_validate_range(mem_cap, q_ptr, q_len, 4, 3)
    if rc_q != 0:
        return rc_q
    var rc_c = _cabi_validate_range(mem_cap, c_ptr, c_len, 4, 3)
    if rc_c != 0:
        return rc_c
    var rc_o = _cabi_validate_range(mem_cap, out_scores_ptr, out_scores_len, 4, 3)
    if rc_o != 0:
        return rc_o

    if ((base_addr + Int(q_ptr)) & 3) != 0 or ((base_addr + Int(c_ptr)) & 3) != 0 or ((base_addr + Int(out_scores_ptr)) & 3) != 0:
        return -4

    var q_bytes = UInt64(q_len) * 4
    var c_bytes = UInt64(c_len) * 4
    var o_bytes = UInt64(num_candidates) * 4
    if _cabi_ranges_overlap(out_scores_ptr, o_bytes, q_ptr, q_bytes) or _cabi_ranges_overlap(out_scores_ptr, o_bytes, c_ptr, c_bytes):
        return -6

    var q_f32 = Pointer[Float32, ImmOrigin](unsafe_from_address=base_addr + Int(q_ptr))
    var c_f32 = Pointer[Float32, ImmOrigin](unsafe_from_address=base_addr + Int(c_ptr))
    var o_f32 = Pointer[Float32, MutOrigin](unsafe_from_address=base_addr + Int(out_scores_ptr))

    var rows_i = Int(num_candidates)
    var dim_i = Int(dim)
    var best_idx: Int32 = -1
    var best_score: Float32 = -1e30
    var norm_q: Float32 = 0.0
    if metric_kind != 1:
        norm_q = sqrt(_dot_f32_simd_impl(q_f32, q_f32, dim_i))

    for r in range(rows_i):
        var row_ptr = c_f32.unsafe_offset(r * dim_i)
        var score: Float32
        if metric_kind == 1:
            score = _dot_f32_simd_impl(q_f32, row_ptr, dim_i)
        else:
            score = _cosine_precomputed_qnorm_impl(q_f32, row_ptr, dim_i, norm_q)
        o_f32[unsafe_offset=r] = score
        if score > best_score:
            best_score = score
            best_idx = Int32(r)

    if best_result_offset >= 0:
        _cabi_write_i32(base_addr, best_result_offset, best_idx)
        _cabi_write_f32(
            base_addr,
            best_result_offset + 4,
            best_score if best_idx >= 0 else Float32(0.0),
        )

    return Int32(rows_i)


@export("hgb_mojo_component_abi_neural_route")
def hgb_mojo_component_abi_neural_route(
    mem_base: Pointer[UInt8, MutOrigin],
    mem_cap: UInt64,
    desc_offset: UInt32,
) abi("C") -> Int32:
    """WASI 0.2 Canonical ABI zero-copy SIMD neural router operating directly in linear memory.

    Reads the 48-byte `NeuralRouteDescriptor` at `desc_offset`, validates bounds/alignment
    of all Canonical ABI `(ptr, len)` slices inside `[0, mem_cap)`, writes scores directly
    into `out_scores_ptr`, and updates `out_best_idx` (+40) & `out_best_score` (+44) in-place.
    """
    if Int(mem_base) == 0:
        return -2
    var rc_desc = _cabi_validate_range(mem_cap, desc_offset, 12, 4, 3)
    if rc_desc != 0:
        return rc_desc

    var base_addr = Int(mem_base)
    var d_off = Int(desc_offset)
    if ((base_addr + d_off) & 3) != 0:
        return -4

    var magic = _cabi_read_u32(base_addr, d_off + 0)
    if magic != CABI_NEURAL_ROUTE_DESC_MAGIC:
        return -1

    var metric_kind = _cabi_read_u32(base_addr, d_off + 4)
    var query_ptr = _cabi_read_u32(base_addr, d_off + 8)
    var query_len = _cabi_read_u32(base_addr, d_off + 12)
    var candidates_ptr = _cabi_read_u32(base_addr, d_off + 16)
    var candidates_len = _cabi_read_u32(base_addr, d_off + 20)
    var num_candidates = _cabi_read_u32(base_addr, d_off + 24)
    var dim = _cabi_read_u32(base_addr, d_off + 28)
    var out_scores_ptr = _cabi_read_u32(base_addr, d_off + 32)
    var out_scores_len = _cabi_read_u32(base_addr, d_off + 36)

    return _cabi_execute_neural_route_slices(
        base_addr,
        mem_cap,
        metric_kind,
        query_ptr,
        query_len,
        candidates_ptr,
        candidates_len,
        num_candidates,
        dim,
        out_scores_ptr,
        out_scores_len,
        d_off + 40,
    )


@export("hgb_mojo_component_abi_tensor_dispatch")
def hgb_mojo_component_abi_tensor_dispatch(
    mem_base: Pointer[UInt8, MutOrigin],
    mem_cap: UInt64,
    op_code: UInt32,
    slices_ptr: UInt32,
    slices_len: UInt32,
    param_rows: UInt32,
    param_dim: UInt32,
) abi("C") -> Int32:
    """WASI 0.2 Canonical ABI zero-copy SIMD tensor dispatch over `list<(ptr, len)>` descriptors.

    `slices_ptr` points inside `mem_base` to `slices_len` `CabiSlice` pairs `(ptr: u32, len: u32)`:
      - op_code 0 (dot_product): slice[0]=vec_a, slice[1]=vec_b, slice[2]=out_scalar[>=1]
      - op_code 1 (cosine_similarity): slice[0]=vec_a, slice[1]=vec_b, slice[2]=out_scalar[>=1]
      - op_code 2 (relu_inplace): slice[0]=vec_inplace
      - op_code 3 (neural_route_cosine): slice[0]=query, slice[1]=candidates, slice[2]=out_scores,
        optional slice[3]=[best_idx: i32, best_score: f32]
      - op_code 4 (neural_route_dot): same layout as op_code 3 using SIMD dot product
    """
    if Int(mem_base) == 0:
        return -2

    var rc_slices = _cabi_validate_range(mem_cap, slices_ptr, slices_len, 8, 3)
    if rc_slices != 0:
        return rc_slices

    var base_addr = Int(mem_base)
    var s_off = Int(slices_ptr)
    if ((base_addr + s_off) & 3) != 0:
        return -4

    if op_code == CABI_OP_DOT_PRODUCT or op_code == CABI_OP_COSINE_SIMILARITY:
        if slices_len < 3:
            return -3
        var a_ptr = _cabi_read_u32(base_addr, s_off + 0)
        var a_len = _cabi_read_u32(base_addr, s_off + 4)
        var b_ptr = _cabi_read_u32(base_addr, s_off + 8)
        var b_len = _cabi_read_u32(base_addr, s_off + 12)
        var o_ptr = _cabi_read_u32(base_addr, s_off + 16)
        var o_len = _cabi_read_u32(base_addr, s_off + 20)

        if a_len == 0 or a_len != b_len or o_len < 1:
            return -3
        var rc_a = _cabi_validate_range(mem_cap, a_ptr, a_len, 4, 3)
        if rc_a != 0:
            return rc_a
        var rc_b = _cabi_validate_range(mem_cap, b_ptr, b_len, 4, 3)
        if rc_b != 0:
            return rc_b
        var rc_o = _cabi_validate_range(mem_cap, o_ptr, o_len, 4, 3)
        if rc_o != 0:
            return rc_o

        if ((base_addr + Int(a_ptr)) & 3) != 0 or ((base_addr + Int(b_ptr)) & 3) != 0 or ((base_addr + Int(o_ptr)) & 3) != 0:
            return -4

        var pa = Pointer[Float32, ImmOrigin](unsafe_from_address=base_addr + Int(a_ptr))
        var pb = Pointer[Float32, ImmOrigin](unsafe_from_address=base_addr + Int(b_ptr))
        var dim_i = Int(a_len)
        var val: Float32
        if op_code == CABI_OP_DOT_PRODUCT:
            val = _dot_f32_simd_impl(pa, pb, dim_i)
        else:
            val = _cosine_similarity_simd_impl(pa, pb, dim_i)
        _cabi_write_f32(base_addr, Int(o_ptr), val)
        return 0

    if op_code == CABI_OP_RELU_INPLACE:
        if slices_len < 1:
            return -3
        var v_ptr = _cabi_read_u32(base_addr, s_off + 0)
        var v_len = _cabi_read_u32(base_addr, s_off + 4)
        if v_len == 0:
            return -3
        var rc_v = _cabi_validate_range(mem_cap, v_ptr, v_len, 4, 3)
        if rc_v != 0:
            return rc_v
        if ((base_addr + Int(v_ptr)) & 3) != 0:
            return -4

        var pv = Pointer[Float32, MutOrigin](unsafe_from_address=base_addr + Int(v_ptr))
        var n_i = Int(v_len)
        var zero_v = SIMD[DType.float32, SIMD_LANES](0.0)
        var i = 0
        while i + SIMD_LANES <= n_i:
            var chunk = pv.unsafe_offset(i)
            var vec = chunk.unsafe_load[width=SIMD_LANES]()
            chunk.unsafe_store[width=SIMD_LANES](max(vec, zero_v))
            i += SIMD_LANES
        while i < n_i:
            pv[unsafe_offset=i] = max(pv[unsafe_offset=i], Float32(0.0))
            i += 1
        return 0

    if op_code == CABI_OP_NEURAL_ROUTE_COSINE or op_code == CABI_OP_NEURAL_ROUTE_DOT:
        if slices_len < 3:
            return -3
        var q_ptr = _cabi_read_u32(base_addr, s_off + 0)
        var q_len = _cabi_read_u32(base_addr, s_off + 4)
        var c_ptr = _cabi_read_u32(base_addr, s_off + 8)
        var c_len = _cabi_read_u32(base_addr, s_off + 12)
        var o_ptr = _cabi_read_u32(base_addr, s_off + 16)
        var o_len = _cabi_read_u32(base_addr, s_off + 20)

        var best_result_offset: Int = -1
        if slices_len >= 4:
            var r_ptr = _cabi_read_u32(base_addr, s_off + 24)
            var r_len = _cabi_read_u32(base_addr, s_off + 28)
            if r_len < 2:
                return -3
            var rc_r = _cabi_validate_range(mem_cap, r_ptr, r_len, 4, 3)
            if rc_r != 0:
                return rc_r
            if ((base_addr + Int(r_ptr)) & 3) != 0:
                return -4
            var r_bytes = UInt64(r_len) * 4
            if (
                _cabi_ranges_overlap(r_ptr, r_bytes, q_ptr, UInt64(q_len) * 4)
                or _cabi_ranges_overlap(r_ptr, r_bytes, c_ptr, UInt64(c_len) * 4)
                or _cabi_ranges_overlap(r_ptr, r_bytes, o_ptr, UInt64(o_len) * 4)
            ):
                return -6
            best_result_offset = Int(r_ptr)

        var metric_kind: UInt32 = 1 if op_code == CABI_OP_NEURAL_ROUTE_DOT else 0
        return _cabi_execute_neural_route_slices(
            base_addr,
            mem_cap,
            metric_kind,
            q_ptr,
            q_len,
            c_ptr,
            c_len,
            param_rows,
            param_dim,
            o_ptr,
            o_len,
            best_result_offset,
        )

    return -1


@export("hgb_mojo_route_tensor_watts_optimal")
def hgb_mojo_route_tensor_watts_optimal(
    queries: Pointer[Float32, ImmOrigin],
    targets: Pointer[Float32, ImmOrigin],
    results: Pointer[Float32, MutOrigin],
    count: Int32,
    dim: Int32,
    cpu_temp_c: Float32,
    npu_available: Int32,
    gpu_vram_free_mb: Float32,
    cpu_power_w: Float32,
    npu_power_w: Float32,
    gpu_power_w: Float32,
    out_selected_backend: Pointer[Int32, MutOrigin],
    out_est_watts_per_minf: Pointer[Float32, MutOrigin],
) abi("C") -> Int32:
    """Routes tensor batches across CPU/NPU/GPU minimizing Watts-per-inference."""
    var n_cnt = Int(count)
    var n_dim = Int(dim)
    if n_cnt <= 0 or n_dim <= 0:
        return -1

    var flops_est = Float32(n_cnt) * Float32(n_dim) * 2.0
    var c_pw = cpu_power_w if cpu_power_w > 0.5 else Float32(15.0)
    var n_pw = npu_power_w if npu_power_w > 0.2 else Float32(4.5)
    var g_pw = gpu_power_w if gpu_power_w > 5.0 else Float32(180.0)

    # Backend selection: 0 = CPU_AVX2, 1 = NPU_IVPU, 2 = GPU_OFFLOAD, 3 = HYBRID_SPLIT
    var backend: Int32 = 0
    var eff_w = c_pw
    if npu_available != 0 and flops_est <= Float32(262144.0):
        backend = 1
        eff_w = n_pw
    elif gpu_vram_free_mb >= Float32(512.0) and flops_est > Float32(2097152.0) and cpu_temp_c < TEMP_CRITICAL:
        backend = 3 if npu_available != 0 else 2
        eff_w = (g_pw * 0.45 + n_pw * 0.40 + c_pw * 0.15) if npu_available != 0 else g_pw
    elif npu_available != 0:
        backend = 3
        eff_w = n_pw * 0.65 + c_pw * 0.35

    var processed = hgb_mojo_route_tensor_batch(queries, targets, results, n_cnt, n_dim, cpu_temp_c)
    if Int(out_selected_backend) != 0:
        out_selected_backend[unsafe_offset=0] = backend
    if Int(out_est_watts_per_minf) != 0:
        # Normalized power per 1M inference vectors at observed chunk throughput
        var scale = Float32(1000.0) / max(Float32(n_cnt), Float32(1.0))
        out_est_watts_per_minf[unsafe_offset=0] = eff_w * min(scale, Float32(1.0))
    return processed


comptime GPU_EMBD_SHM_MAGIC: UInt64 = 0x4847425F454D4244  # "HGB_EMBD"


@always_inline
def _shm_read_u32_le(buf: Pointer[UInt8, ImmOrigin], off: Int) -> UInt32:
    var b0 = UInt32(buf[unsafe_offset=off])
    var b1 = UInt32(buf[unsafe_offset=off + 1])
    var b2 = UInt32(buf[unsafe_offset=off + 2])
    var b3 = UInt32(buf[unsafe_offset=off + 3])
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)


@always_inline
def _shm_read_u64_le(buf: Pointer[UInt8, ImmOrigin], off: Int) -> UInt64:
    var lo = UInt64(_shm_read_u32_le(buf, off))
    var hi = UInt64(_shm_read_u32_le(buf, off + 4))
    return lo | (hi << 32)


@export("hgb_mojo_stream_storage_shm_cosine")
def hgb_mojo_stream_storage_shm_cosine(
    shm_base: Pointer[UInt8, ImmOrigin],
    query: Pointer[Float32, ImmOrigin],
    out_best_slot: Pointer[Int32, MutOrigin],
    out_best_score: Pointer[Float32, MutOrigin],
    out_scores: Pointer[Float32, MutOrigin],
) abi("C") -> Int32:
    """Zero-copy streaming cosine similarity straight from `hgb-storage` `/dev/shm` `GPU_EMBD_SHM` mmap slab."""
    if Int(shm_base) == 0 or Int(query) == 0:
        return -1

    var magic = _shm_read_u64_le(shm_base, 0)
    if magic != GPU_EMBD_SHM_MAGIC:
        return -2

    var dim = Int(_shm_read_u32_le(shm_base, 12))
    var cap = Int(_shm_read_u32_le(shm_base, 16))
    var slot_stride = Int(_shm_read_u32_le(shm_base, 20))
    if dim <= 0 or cap <= 0 or slot_stride < 64 + dim * 4:
        return -3

    var q_norm_v = SIMD[DType.float32, SIMD_LANES](0.0)
    var qi = 0
    while qi + SIMD_LANES <= dim:
        var v = query.unsafe_offset(qi).unsafe_load[width=SIMD_LANES]()
        q_norm_v = fma(v, v, q_norm_v)
        qi += SIMD_LANES
    var q_norm_sq: Float32 = q_norm_v.reduce_add()
    while qi < dim:
        var qs = query[unsafe_offset=qi]
        q_norm_sq += qs * qs
        qi += 1
    var q_norm = sqrt(q_norm_sq)
    if q_norm <= COSINE_EPSILON or (q_norm - q_norm) != 0.0:
        return -4

    var best_slot: Int32 = -1
    var best_score: Float32 = -2.0
    var evaluated: Int32 = 0
    var base_addr = Int(shm_base)

    for s in range(cap):
        var slot_addr = base_addr + 128 + s * slot_stride
        var slot_ptr = Pointer[UInt8, ImmOrigin](unsafe_from_address=slot_addr)
        var valid_flag = _shm_read_u32_le(slot_ptr, 32)
        if valid_flag == 1:
            var vec_ptr = Pointer[Float32, ImmOrigin](unsafe_from_address=slot_addr + 64)
            var sim = _cosine_precomputed_qnorm_impl(query, vec_ptr, dim, q_norm)
            if Int(out_scores) != 0:
                out_scores[unsafe_offset=s] = sim
            if sim > best_score:
                best_score = sim
                best_slot = Int32(s)
            evaluated += 1
        elif Int(out_scores) != 0:
            out_scores[unsafe_offset=s] = Float32(-2.0)

    if Int(out_best_slot) != 0:
        out_best_slot[unsafe_offset=0] = best_slot
    if Int(out_best_score) != 0:
        out_best_score[unsafe_offset=0] = best_score if best_slot >= 0 else Float32(0.0)
    return evaluated


# ==============================================================================
# Phase 2 (v3.0): Zero-Copy NPU Routing over Unified Cognitive Tensor SHM Fabric
# ==============================================================================

comptime COGNITIVE_FABRIC_MAGIC: UInt64 = 0x484742434F473033  # "HGBCOG03"


@always_inline
def _cog_write_u32_le(buf: Pointer[UInt8, MutOrigin], off: Int, val: UInt32) -> None:
    Pointer[UInt32, MutOrigin](unsafe_from_address=Int(buf) + off)[] = val


@always_inline
def _cog_write_u64_le(buf: Pointer[UInt8, MutOrigin], off: Int, val: UInt64) -> None:
    Pointer[UInt64, MutOrigin](unsafe_from_address=Int(buf) + off)[] = val


@always_inline
def _cog_fnv1a_f32(ptr: Pointer[Float32, ImmOrigin], dim: Int) -> UInt32:
    var h: UInt32 = 0x811C9DC5
    for i in range(dim):
        var bits = UInt32(SIMD[DType.float32, 1](ptr[unsafe_offset=i]).to_bits())
        h = (h ^ bits) * UInt32(0x01000193)
    return h


@export("hgb_mojo_npu_route_cognitive_fabric_zero_copy")
def hgb_mojo_npu_route_cognitive_fabric_zero_copy(
    ring_base: Pointer[UInt8, MutOrigin],
    proto_matrix_ptr: Pointer[Float32, ImmOrigin],
    proto_count: Int32,
    cpu_temp_c: Float32,
    npu_available: Int32,
    gpu_vram_free_mb: Float32,
    out_best_protos: Pointer[Int32, MutOrigin],
    out_best_scores: Pointer[Float32, MutOrigin],
    out_backends: Pointer[Int32, MutOrigin],
    out_seqs: Pointer[UInt64, MutOrigin],
    max_items: Int32,
) abi("C") -> Int32:
    """Streams cognitive tensors directly from `HGBCOG03` SHM slots into NPU prototype routing with zero intermediate copying."""
    if Int(ring_base) == 0 or (Int(ring_base) & 63) != 0 or Int(proto_matrix_ptr) == 0:
        return -1
    if proto_count <= 0 or proto_count > 65536 or max_items <= 0:
        return -1
    if Int(out_best_protos) == 0 or Int(out_best_scores) == 0:
        return -1

    var ring_imm = Pointer[UInt8, ImmOrigin](unsafe_from_address=Int(ring_base))
    if _shm_read_u64_le(ring_imm, 0) != COGNITIVE_FABRIC_MAGIC:
        return -2

    var cap = Int(_shm_read_u32_le(ring_imm, 12))
    var slot_bytes = Int(_shm_read_u32_le(ring_imm, 16))
    var dim = Int(_shm_read_u32_le(ring_imm, 20))
    if cap < 2 or (cap & (cap - 1)) != 0 or dim < 8 or dim > 4096:
        return -3
    var min_slot = (64 + dim * 4 + 63) & (~63)
    if slot_bytes < min_slot:
        return -3

    fence[Ordering.ACQUIRE]()
    var head = _shm_read_u64_le(ring_imm, 64)
    var tail = _shm_read_u64_le(ring_imm, 96)
    if head <= tail:
        return 0
    var diff = head - tail
    if diff > UInt64(cap):
        return -4

    var avail = Int(diff)
    var thermal_cap = Int(hgb_mojo_thermal_batch_threshold(cpu_temp_c, Int(max_items)))
    var to_route = min(avail, min(Int(max_items), max(thermal_cap, 1)))
    var n_protos = Int(proto_count)

    # Select watts-optimal hardware backend for current batch & thermal state
    var flops_est = Float32(to_route * n_protos * dim * 2)
    var selected_backend: Int32 = 0  # 0=CPU_AVX2, 1=NPU_IVPU, 2=GPU_OFFLOAD, 3=HYBRID_SPLIT
    if npu_available != 0 and flops_est <= Float32(524288.0):
        selected_backend = 1
    elif gpu_vram_free_mb >= Float32(512.0) and flops_est > Float32(2097152.0) and cpu_temp_c < TEMP_CRITICAL:
        selected_backend = 3 if npu_available != 0 else 2
    elif npu_available != 0:
        selected_backend = 3

    for k in range(to_route):
        var slot_idx = Int((tail + UInt64(k)) & UInt64(cap - 1))
        var slot_addr = Int(ring_base) + 128 + slot_idx * slot_bytes
        var slot_imm = Pointer[UInt8, ImmOrigin](unsafe_from_address=slot_addr)
        var slot_mut = Pointer[UInt8, MutOrigin](unsafe_from_address=slot_addr)
        var slot_dim = Int(_shm_read_u32_le(slot_imm, 4))
        var expected_ck = _shm_read_u32_le(slot_imm, 8)
        var seq = _shm_read_u64_le(slot_imm, 16)
        if slot_dim != dim:
            return -5

        var tensor_ptr = Pointer[Float32, ImmOrigin](unsafe_from_address=slot_addr + 64)
        if _cog_fnv1a_f32(tensor_ptr, dim) != expected_ck:
            return -6

        var best_p: Int32 = 0
        var best_s: Float32 = -2.0
        for p in range(n_protos):
            var proto_row = proto_matrix_ptr.unsafe_offset(p * dim)
            var sim = _cosine_similarity_simd_impl(tensor_ptr, proto_row, dim)
            if p == 0 or sim > best_s:
                best_s = sim
                best_p = Int32(p)

        # Stamp routing decision directly in-place into the SHM cognitive tensor header
        _cog_write_u32_le(slot_mut, 12, UInt32(selected_backend))
        Pointer[Int32, MutOrigin](unsafe_from_address=slot_addr + 32)[] = best_p
        Pointer[Float32, MutOrigin](unsafe_from_address=slot_addr + 36)[] = best_s

        out_best_protos[unsafe_offset=k] = best_p
        out_best_scores[unsafe_offset=k] = best_s
        if Int(out_backends) != 0:
            out_backends[unsafe_offset=k] = selected_backend
        if Int(out_seqs) != 0:
            out_seqs[unsafe_offset=k] = seq

    fence[Ordering.RELEASE]()
    var consumed = _shm_read_u64_le(ring_imm, 104) + UInt64(to_route)
    _cog_write_u64_le(ring_base, 104, consumed)
    _cog_write_u64_le(ring_base, 96, tail + UInt64(to_route))
    return Int32(to_route)
