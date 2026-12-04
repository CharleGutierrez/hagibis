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
# ==============================================================================

from std.memory import Pointer
from std.math import sqrt, max, min
from kernels.ast_vector_compact import compact_ast_vectors_impl
from kernels.ast_weight_compiler import (
    compile_ast_weights_impl,
    eval_weight_tensor_healing_impl,
    quantized_match_top_k_impl,
    canonical_abi_eval_i8_zero_copy_impl,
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

    var dot: Float32 = 0.0
    var norm_a_sq: Float32 = 0.0
    var norm_b_sq: Float32 = 0.0

    var i = 0
    while i + SIMD_LANES <= len:
        var va = a.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        var vb = b.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        dot += (va * vb).reduce_add()
        norm_a_sq += (va * va).reduce_add()
        norm_b_sq += (vb * vb).reduce_add()
        i += SIMD_LANES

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
def _dot_f32_simd_impl(
    a: Pointer[Float32, ImmOrigin],
    b: Pointer[Float32, ImmOrigin],
    dim: Int,
) -> Float32:
    var acc = SIMD[DType.float32, SIMD_LANES](0.0)
    var i = 0
    while i + SIMD_LANES <= dim:
        var va = a.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        var vb = b.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        acc += va * vb
        i += SIMD_LANES
    var dot = acc.reduce_add()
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
