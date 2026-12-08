# ==============================================================================
# ast_vector_compact.mojo - Native SIMD Vector Compaction Kernel
# Project Hagibis - Pillar 1: High-Performance Polyglot AI Kernel Engine
# ==============================================================================
# Capabilities:
#   1. Native SIMD vector compaction across contiguous vector slabs.
#   2. Nonlinear compression filter: dead-band noise elimination and gradient scaling.
#   3. High-throughput vectorized in-place L2 normalization with epsilon stability.
#   4. Clean C-ABI export: hgb_mojo_compact_ast_vectors
# ==============================================================================

from std.memory import Pointer
from std.math import sqrt, abs, fma

comptime MutOrigin = MutUntrackedOrigin
comptime ImmOrigin = ImmUntrackedOrigin
comptime SIMD_LANES: Int = 8
comptime NORM_EPSILON: Float32 = 1e-12

def compact_ast_vectors_impl(
    ptr: Pointer[Float32, MutOrigin],
    size: Int,
    width: Int,
    factor: Float32
) -> Int32:
    """Internal implementation for AST vector compaction and L2 normalization."""
    if size <= 0 or width <= 0 or factor <= 0.0:
        return -1
    
    var num_vectors = size // width
    if num_vectors <= 0:
        return -2

    # Noise filter threshold derived from scaling factor
    var deadband_threshold = 0.01 * factor

    for v_idx in range(num_vectors):
        var v_offset = v_idx * width
        
        # ----------------------------------------------------------------------
        # Pass 1: Nonlinear compression filter (branchless SIMD deadband + scale)
        # ----------------------------------------------------------------------
        var i = 0
        var zero_vec = SIMD[DType.float32, SIMD_LANES](0.0)
        var deadband_vec = SIMD[DType.float32, SIMD_LANES](deadband_threshold)
        var factor_vec = SIMD[DType.float32, SIMD_LANES](factor)
        while i + SIMD_LANES <= width:
            var idx = v_offset + i
            var simd_v = ptr.unsafe_offset(idx).unsafe_load[width=SIMD_LANES]()
            var keep = abs(simd_v).ge(deadband_vec)
            simd_v = keep.select(simd_v * factor_vec, zero_vec)
            ptr.unsafe_offset(idx).unsafe_store[width=SIMD_LANES](simd_v)
            i += SIMD_LANES
            
        while i < width:
            var idx = v_offset + i
            var val = ptr[unsafe_offset=idx]
            if abs(val) < deadband_threshold:
                ptr[unsafe_offset=idx] = 0.0
            else:
                ptr[unsafe_offset=idx] = val * factor
            i += 1
            
        # ----------------------------------------------------------------------
        # Pass 2: In-place L2 normalization (single reduction after FMA loop)
        # ----------------------------------------------------------------------
        var sum_sq_vec = SIMD[DType.float32, SIMD_LANES](0.0)
        i = 0
        while i + SIMD_LANES <= width:
            var idx = v_offset + i
            var simd_v = ptr.unsafe_offset(idx).unsafe_load[width=SIMD_LANES]()
            sum_sq_vec = fma(simd_v, simd_v, sum_sq_vec)
            i += SIMD_LANES

        var sum_sq = sum_sq_vec.reduce_add()
            
        while i < width:
            var idx = v_offset + i
            var val = ptr[unsafe_offset=idx]
            sum_sq += val * val
            i += 1
            
        var norm = sqrt(sum_sq + NORM_EPSILON)
        var inv_norm = 1.0 / norm
        
        i = 0
        while i + SIMD_LANES <= width:
            var idx = v_offset + i
            var simd_v = ptr.unsafe_offset(idx).unsafe_load[width=SIMD_LANES]()
            simd_v = simd_v * inv_norm
            ptr.unsafe_offset(idx).unsafe_store[width=SIMD_LANES](simd_v)
            i += SIMD_LANES
            
        while i < width:
            var idx = v_offset + i
            ptr[unsafe_offset=idx] = ptr[unsafe_offset=idx] * inv_norm
            i += 1

    return Int32(num_vectors)

@export("hgb_mojo_compact_ast_vectors")
def hgb_mojo_compact_ast_vectors(
    ptr: Pointer[Float32, MutOrigin],
    size: Int,
    width: Int,
    factor: Float32
) abi("C") -> Int32:
    """C-ABI Export: Compacts AST embedding vectors in-place using SIMD filter + L2 normalization.
    
    Args:
        ptr: Pointer to contiguous float32 vector memory block.
        size: Total number of float32 elements in memory block.
        width: Dimensionality of each vector (e.g., 128, 512, 1536).
        factor: Compression scaling factor (e.g., 1.0 or 0.85).
        
    Returns:
        Number of successfully processed vectors, or negative error code.
    """
    return compact_ast_vectors_impl(ptr, size, width, factor)
