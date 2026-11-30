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
# ==============================================================================

from std.memory import Pointer
from std.math import sqrt, max, min
from kernels.ast_vector_compact import compact_ast_vectors_impl
from kernels.ast_weight_compiler import (
    compile_ast_weights_impl,
    eval_weight_tensor_healing_impl,
    quantized_match_top_k_impl,
)

comptime ImmOrigin = ImmUntrackedOrigin
comptime MutOrigin = MutUntrackedOrigin
comptime SIMD_LANES: Int = 8
comptime COSINE_EPSILON: Float32 = 1e-12

# Thermal Throttling Thresholds (Celsius)
comptime TEMP_NOMINAL: Float32 = 65.0
comptime TEMP_WARNING: Float32 = 75.0
comptime TEMP_CRITICAL: Float32 = 85.0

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
