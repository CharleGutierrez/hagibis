# ==============================================================================
# Hagibis Mojo High-Performance SIMD NPU Accelerator Kernel
# Provides SIMD AST vector compaction and cosine similarity
# ==============================================================================

from math import sqrt
from sys.info import has_avx2

fn hgb_mojo_npu_version() -> String:
    return "1.0.0-mojo-simd"

fn hgb_mojo_npu_status() -> Int32:
    return 1

fn hgb_mojo_compact_ast_vectors_simd(data: DTypePointer[DType.float32], length: Int) -> Int32:
    if length <= 0:
        return 0
    let threshold: Float32 = 0.0001
    var sum_sq: Float64 = 0.0

    for i in range(length):
        var val = data.load(i)
        if val < threshold and val > -threshold:
            val = 0.0
            data.store(i, 0.0)
        sum_sq += Float64(val) * Float64(val)

    if sum_sq > 1e-16:
        let inv_norm = Float32(1.0 / sqrt(sum_sq))
        for j in range(length):
            data.store(j, data.load(j) * inv_norm)

    return 0

fn hgb_mojo_cosine_similarity_simd(
    a: DTypePointer[DType.float32],
    b: DTypePointer[DType.float32],
    length: Int,
    out_sim: DTypePointer[DType.float32]
) -> Int32:
    if length <= 0:
        out_sim.store(0, 0.0)
        return 0

    var dot: Float64 = 0.0
    var na_sq: Float64 = 0.0
    var nb_sq: Float64 = 0.0

    for i in range(length):
        let va = Float64(a.load(i))
        let vb = Float64(b.load(i))
        dot += va * vb
        na_sq += va * va
        nb_sq += vb * vb

    let denom = sqrt(na_sq * nb_sq)
    if denom <= 1e-12:
        out_sim.store(0, 0.0)
    else:
        var sim = dot / denom
        if sim > 1.0:
            sim = 1.0
        elif sim < -1.0:
            sim = -1.0
        out_sim.store(0, Float32(sim))
    return 0
