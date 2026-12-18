# ==============================================================================
# ast_weight_compiler.mojo - Deterministic Neural Compaction & INT8 Weight Tensors
# Project Hagibis - Pillar 1: High-Performance Polyglot AI Kernel Engine
# ==============================================================================
# Capabilities:
#   1. Deterministic noise pruning (< 1e-4), 8-wide SIMD L2 hypersphere projection,
#      and symmetric per-row INT8 quantization (scale = max(|v|) / 127.0).
#   2. Canonical 64-bit FNV-1a checksum over compiled tensor header, weights, & scales.
#   3. Sub-millisecond INT8 SIMD dot-product healing evaluation (SIMD[DType.int32, 8])
#      with deterministic strict-> tie-breaking (lowest canonical index wins).
#   4. Canonical top-K quantized pattern matching for autonomous healing lookup.
# ==============================================================================

from std.memory import Pointer, stack_allocation
from std.math import sqrt, abs, round, min, fma

comptime ImmOrigin = ImmUntrackedOrigin
comptime MutOrigin = MutUntrackedOrigin
comptime SIMD_LANES: Int = 8
comptime STACK_QBUF_MAX_DIM: Int = 4096

comptime NOISE_THRESHOLD: Float32 = 1e-4
comptime NORM_SQ_EPSILON: Float32 = 1e-24
comptime QUANT_MAX: Float32 = 127.0
comptime QUANT_MIN: Float32 = -127.0

# Canonical FNV-1a 64-bit constants
comptime FNV1A_OFFSET_BASIS: UInt64 = 0xcbf29ce484222325
comptime FNV1A_PRIME: UInt64 = 0x100000001b3

# Canonical ABI Header Magic ("HGBABI01") & Zero-Copy Mmap Weight Slab v2 ("HGBWT002")
comptime CANONICAL_ABI_HEADER_MAGIC: UInt64 = 0x4847424142493031
comptime HGWT_V2_MAGIC: UInt64 = 0x3230305457424748
comptime HGWT_V2_HEADER_BYTES: Int = 64


@always_inline
def _fnv1a_byte(h: UInt64, b: UInt8) -> UInt64:
    return (h ^ UInt64(b)) * FNV1A_PRIME


@always_inline
def _fnv1a_u32_le(h_in: UInt64, v: UInt32) -> UInt64:
    var h = _fnv1a_byte(h_in, UInt8(v & 0xFF))
    h = _fnv1a_byte(h, UInt8((v >> 8) & 0xFF))
    h = _fnv1a_byte(h, UInt8((v >> 16) & 0xFF))
    h = _fnv1a_byte(h, UInt8((v >> 24) & 0xFF))
    return h


@always_inline
def _fnv1a_u64_le(h_in: UInt64, v: UInt64) -> UInt64:
    var h = _fnv1a_u32_le(h_in, UInt32(v & 0xFFFFFFFF))
    h = _fnv1a_u32_le(h, UInt32((v >> 32) & 0xFFFFFFFF))
    return h


def _fnv1a_init_header(num_patterns: Int, dim: Int) -> UInt64:
    """Initializes FNV-1a 64-bit checksum with canonical HGWT header and shape."""
    var h = FNV1A_OFFSET_BASIS
    h = _fnv1a_byte(h, UInt8(0x48)) # 'H'
    h = _fnv1a_byte(h, UInt8(0x47)) # 'G'
    h = _fnv1a_byte(h, UInt8(0x57)) # 'W'
    h = _fnv1a_byte(h, UInt8(0x54)) # 'T'
    h = _fnv1a_u64_le(h, UInt64(num_patterns))
    h = _fnv1a_u64_le(h, UInt64(dim))
    return h


@always_inline
def _clamp_round_i8(val: Float32) -> Int8:
    var c = val
    if c > QUANT_MAX:
        c = QUANT_MAX
    elif c < QUANT_MIN:
        c = QUANT_MIN
    return Int8(Int(round(c)))


def compile_ast_weights_impl(
    embeddings: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    out_quantized_i8: Pointer[Int8, MutOrigin],
    out_scales: Pointer[Float32, MutOrigin],
    out_checksum: Pointer[UInt64, MutOrigin],
) -> Int32:
    """Deterministically compiles float32 AST embeddings into INT8 weight tensors."""
    if num_patterns < 0 or dim <= 0:
        if Int(out_checksum) != 0:
            out_checksum[unsafe_offset=0] = 0
        return -1

    if num_patterns == 0:
        if Int(out_checksum) != 0:
            out_checksum[unsafe_offset=0] = _fnv1a_init_header(0, dim)
        return 0

    if Int(embeddings) == 0 or Int(out_quantized_i8) == 0 or Int(out_scales) == 0 or Int(out_checksum) == 0:
        return -2
    if Int64(num_patterns) * Int64(dim) > Int64(2147483647):
        return -3

    var h = _fnv1a_init_header(num_patterns, dim)

    for r in range(num_patterns):
        var row_offset = r * dim
        var row_in = embeddings.unsafe_offset(row_offset)
        var row_out = out_quantized_i8.unsafe_offset(row_offset)

        # Pass 1: Prune sub-threshold noise (< 1e-4) and reject NaN/Inf cleanly
        var sum_sq: Float32 = 0.0
        var max_abs_raw: Float32 = 0.0
        var i = 0

        while i + SIMD_LANES <= dim:
            var v = row_in.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
            var av = abs(v)
            var finite = (v - v).eq(SIMD[DType.float32, SIMD_LANES](0.0))
            var keep = av.ge(NOISE_THRESHOLD) & finite
            var vp = keep.select(v, SIMD[DType.float32, SIMD_LANES](0.0))
            var vp_av = keep.select(av, SIMD[DType.float32, SIMD_LANES](0.0))
            var sq = vp * vp
            sum_sq += ((sq[0] + sq[1]) + (sq[2] + sq[3])) + ((sq[4] + sq[5]) + (sq[6] + sq[7]))
            var chunk_max = vp_av.reduce_max()
            if chunk_max > max_abs_raw:
                max_abs_raw = chunk_max
            i += SIMD_LANES

        while i < dim:
            var v = row_in[unsafe_offset=i]
            var av = abs(v)
            if (v - v) == 0.0 and av >= NOISE_THRESHOLD:
                sum_sq = fma(v, v, sum_sq)
                if av > max_abs_raw:
                    max_abs_raw = av
            i += 1

        if (sum_sq - sum_sq) != 0.0 or sum_sq <= NORM_SQ_EPSILON or max_abs_raw <= 0.0:
            out_scales[unsafe_offset=r] = 0.0
            var zero_simd = SIMD[DType.int8, SIMD_LANES](0)
            var j = 0
            while j + SIMD_LANES <= dim:
                row_out.unsafe_offset(j).unsafe_store[width=SIMD_LANES](zero_simd)
                j += SIMD_LANES
            while j < dim:
                row_out[unsafe_offset=j] = Int8(0)
                j += 1
            for _ in range(dim):
                h = _fnv1a_byte(h, UInt8(0))
            h = _fnv1a_u32_le(h, UInt32(0))
            continue

        # Pass 2: L2 unit hypersphere projection + symmetric INT8 quantization
        var norm = sqrt(sum_sq)
        var inv_norm: Float32 = 1.0 / norm
        var max_abs_norm: Float32 = max_abs_raw * inv_norm
        var scale: Float32 = max_abs_norm / QUANT_MAX
        if scale <= 0.0:
            scale = 1e-12
        out_scales[unsafe_offset=r] = scale

        var j = 0
        while j + SIMD_LANES <= dim:
            var v = row_in.unsafe_offset(j).unsafe_load[width=SIMD_LANES]()
            var av = abs(v)
            var finite = (v - v).eq(SIMD[DType.float32, SIMD_LANES](0.0))
            var keep = av.ge(NOISE_THRESHOLD) & finite
            var vp = keep.select(v, SIMD[DType.float32, SIMD_LANES](0.0))
            var v_norm = vp * inv_norm
            var scaled = (v_norm / scale).clamp(QUANT_MIN, QUANT_MAX)
            var q_i8 = round(scaled).cast[DType.int8]()
            row_out.unsafe_offset(j).unsafe_store[width=SIMD_LANES](q_i8)
            j += SIMD_LANES

        while j < dim:
            var v = row_in[unsafe_offset=j]
            var vp: Float32 = v if ((v - v) == 0.0 and abs(v) >= NOISE_THRESHOLD) else 0.0
            var v_norm = vp * inv_norm
            row_out[unsafe_offset=j] = _clamp_round_i8(v_norm / scale)
            j += 1

        # Hash compiled row bytes and IEEE-754 scale bits
        for j2 in range(dim):
            h = _fnv1a_byte(h, UInt8(row_out[unsafe_offset=j2]))
        var scale_bits = SIMD[DType.float32, 1](scale).to_bits()
        h = _fnv1a_u32_le(h, UInt32(scale_bits))

    out_checksum[unsafe_offset=0] = h
    return Int32(num_patterns)


def _quantize_query_i8(
    query: Pointer[Float32, ImmOrigin],
    dim: Int,
    q_buf: Pointer[Int8, MutOrigin],
) -> Float32:
    """L2-normalizes and symmetrically quantizes a query vector into q_buf."""
    var sum_sq: Float32 = 0.0
    var max_abs_raw: Float32 = 0.0
    var i = 0

    while i + SIMD_LANES <= dim:
        var v = query.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        var av = abs(v)
        var valid = (v - v).eq(SIMD[DType.float32, SIMD_LANES](0.0))
        var vc = valid.select(v, SIMD[DType.float32, SIMD_LANES](0.0))
        var vac = valid.select(av, SIMD[DType.float32, SIMD_LANES](0.0))
        var sq = vc * vc
        sum_sq += ((sq[0] + sq[1]) + (sq[2] + sq[3])) + ((sq[4] + sq[5]) + (sq[6] + sq[7]))
        var chunk_max = vac.reduce_max()
        if chunk_max > max_abs_raw:
            max_abs_raw = chunk_max
        i += SIMD_LANES

    while i < dim:
        var v = query[unsafe_offset=i]
        var av = abs(v)
        if (v - v) == 0.0:
            sum_sq = fma(v, v, sum_sq)
            if av > max_abs_raw:
                max_abs_raw = av
        i += 1

    if (sum_sq - sum_sq) != 0.0 or sum_sq <= NORM_SQ_EPSILON or max_abs_raw <= 0.0:
        var zero_simd = SIMD[DType.int8, SIMD_LANES](0)
        var j = 0
        while j + SIMD_LANES <= dim:
            q_buf.unsafe_offset(j).unsafe_store[width=SIMD_LANES](zero_simd)
            j += SIMD_LANES
        while j < dim:
            q_buf[unsafe_offset=j] = Int8(0)
            j += 1
        return 0.0

    var norm = sqrt(sum_sq)
    var inv_norm: Float32 = 1.0 / norm
    var q_scale: Float32 = (max_abs_raw * inv_norm) / QUANT_MAX
    if q_scale <= 0.0:
        q_scale = 1e-12

    var j = 0
    while j + SIMD_LANES <= dim:
        var v = query.unsafe_offset(j).unsafe_load[width=SIMD_LANES]()
        var valid = (v - v).eq(SIMD[DType.float32, SIMD_LANES](0.0))
        var vc = valid.select(v, SIMD[DType.float32, SIMD_LANES](0.0))
        var v_norm = vc * inv_norm
        var scaled = (v_norm / q_scale).clamp(QUANT_MIN, QUANT_MAX)
        var q_i8 = round(scaled).cast[DType.int8]()
        q_buf.unsafe_offset(j).unsafe_store[width=SIMD_LANES](q_i8)
        j += SIMD_LANES

    while j < dim:
        var v = query[unsafe_offset=j]
        var vc: Float32 = v if (v - v) == 0.0 else 0.0
        var v_norm = vc * inv_norm
        q_buf[unsafe_offset=j] = _clamp_round_i8(v_norm / q_scale)
        j += 1

    return q_scale


@always_inline
def _dot_i8_simd(
    q_buf: Pointer[Int8, MutOrigin],
    w_row: Pointer[Int8, ImmOrigin],
    dim: Int,
) -> Int32:
    """Computes exact integer dot product using 8-wide SIMD Int32 accumulation."""
    var acc = SIMD[DType.int32, SIMD_LANES](0)
    var j = 0
    while j + SIMD_LANES <= dim:
        var qv = q_buf.unsafe_offset(j).unsafe_load[width=SIMD_LANES]().cast[DType.int32]()
        var wv = w_row.unsafe_offset(j).unsafe_load[width=SIMD_LANES]().cast[DType.int32]()
        acc += qv * wv
        j += SIMD_LANES

    var dot_i32 = Int32(acc.reduce_add())
    while j < dim:
        dot_i32 += Int32(q_buf[unsafe_offset=j]) * Int32(w_row[unsafe_offset=j])
        j += 1
    return dot_i32


@always_inline
def _dequantized_cosine_score(dot_i32: Int32, q_scale: Float32, row_scale: Float32) -> Float32:
    var score = Float32(dot_i32) * (q_scale * row_scale)
    if score > 1.0:
        score = 1.0
    elif score < -1.0:
        score = -1.0
    return score


def _eval_healing_with_qbuf_core(
    query: Pointer[Float32, ImmOrigin],
    quantized_weights: Pointer[Int8, ImmOrigin],
    scales: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    q_buf: Pointer[Int8, MutOrigin],
    write_scores: Bool,
    out_scores: Pointer[Float32, MutOrigin],
    out_best_idx: Pointer[Int32, MutOrigin],
    out_best_score: Pointer[Float32, MutOrigin],
) -> Int32:
    var q_scale = _quantize_query_i8(query, dim, q_buf)

    var best_idx: Int32 = -1
    var best_score: Float32 = -2.0

    for r in range(num_patterns):
        var row_scale = scales[unsafe_offset=r]
        var score: Float32 = 0.0
        if (row_scale - row_scale) == 0.0 and q_scale > 0.0 and row_scale > 0.0:
            var w_row = quantized_weights.unsafe_offset(r * dim)
            var dot_i32 = _dot_i8_simd(q_buf, w_row, dim)
            score = _dequantized_cosine_score(dot_i32, q_scale, row_scale)

        if write_scores:
            out_scores[unsafe_offset=r] = score

        # Deterministic tie-breaking: strict > preserves lowest canonical index
        if score > best_score:
            best_score = score
            best_idx = Int32(r)

    if Int(out_best_idx) != 0:
        out_best_idx[unsafe_offset=0] = best_idx
    if Int(out_best_score) != 0:
        out_best_score[unsafe_offset=0] = best_score if best_idx >= 0 else 0.0

    return Int32(num_patterns)


def _eval_healing_with_qbuf(
    query: Pointer[Float32, ImmOrigin],
    quantized_weights: Pointer[Int8, ImmOrigin],
    scales: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    q_buf: Pointer[Int8, MutOrigin],
    out_scores: Pointer[Float32, MutOrigin],
    out_best_idx: Pointer[Int32, MutOrigin],
    out_best_score: Pointer[Float32, MutOrigin],
) -> Int32:
    return _eval_healing_with_qbuf_core(
        query,
        quantized_weights,
        scales,
        num_patterns,
        dim,
        q_buf,
        Int(out_scores) != 0,
        out_scores,
        out_best_idx,
        out_best_score,
    )


def eval_weight_tensor_healing_impl(
    query: Pointer[Float32, ImmOrigin],
    quantized_weights: Pointer[Int8, ImmOrigin],
    scales: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    out_scores: Pointer[Float32, MutOrigin],
    out_best_idx: Pointer[Int32, MutOrigin],
    out_best_score: Pointer[Float32, MutOrigin],
) -> Int32:
    """Evaluates query against pre-compiled INT8 weight tensors with SIMD Int32 accumulation."""
    if num_patterns < 0 or dim <= 0:
        if Int(out_best_idx) != 0:
            out_best_idx[unsafe_offset=0] = -1
        if Int(out_best_score) != 0:
            out_best_score[unsafe_offset=0] = 0.0
        return -1

    if num_patterns == 0:
        if Int(out_best_idx) != 0:
            out_best_idx[unsafe_offset=0] = -1
        if Int(out_best_score) != 0:
            out_best_score[unsafe_offset=0] = 0.0
        return 0

    if Int(query) == 0 or Int(quantized_weights) == 0 or Int(scales) == 0:
        return -2

    if dim <= STACK_QBUF_MAX_DIM:
        var stack_buf = stack_allocation[STACK_QBUF_MAX_DIM, Int8]()
        return _eval_healing_with_qbuf(
            query,
            quantized_weights,
            scales,
            num_patterns,
            dim,
            stack_buf,
            out_scores,
            out_best_idx,
            out_best_score,
        )
    else:
        _ = _eval_healing_streaming_no_alloc(
            query,
            quantized_weights,
            scales,
            num_patterns,
            dim,
            True,
            out_scores,
            out_best_idx,
            out_best_score,
        )
        return Int32(num_patterns)


def _match_top_k_with_qbuf(
    query: Pointer[Float32, ImmOrigin],
    quantized_weights: Pointer[Int8, ImmOrigin],
    scales: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    k: Int,
    q_buf: Pointer[Int8, MutOrigin],
    out_indices: Pointer[Int32, MutOrigin],
    out_scores: Pointer[Float32, MutOrigin],
) -> Int32:
    var q_scale = _quantize_query_i8(query, dim, q_buf)

    for slot in range(k):
        out_indices[unsafe_offset=slot] = -1
        out_scores[unsafe_offset=slot] = -2.0

    for r in range(num_patterns):
        var row_scale = scales[unsafe_offset=r]
        var score: Float32 = 0.0
        if (row_scale - row_scale) == 0.0 and q_scale > 0.0 and row_scale > 0.0:
            var w_row = quantized_weights.unsafe_offset(r * dim)
            var dot_i32 = _dot_i8_simd(q_buf, w_row, dim)
            score = _dequantized_cosine_score(dot_i32, q_scale, row_scale)

        # Since r increases monotonically, strict > ensures canonical index tie-breaking
        if score > out_scores[unsafe_offset=k - 1]:
            var pos = k - 1
            while pos > 0 and score > out_scores[unsafe_offset=pos - 1]:
                out_scores[unsafe_offset=pos] = out_scores[unsafe_offset=pos - 1]
                out_indices[unsafe_offset=pos] = out_indices[unsafe_offset=pos - 1]
                pos -= 1
            out_scores[unsafe_offset=pos] = score
            out_indices[unsafe_offset=pos] = Int32(r)

    return Int32(k)


def quantized_match_top_k_impl(
    query: Pointer[Float32, ImmOrigin],
    quantized_weights: Pointer[Int8, ImmOrigin],
    scales: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    top_k: Int,
    out_indices: Pointer[Int32, MutOrigin],
    out_scores: Pointer[Float32, MutOrigin],
) -> Int32:
    """Returns canonical top-K sorted indices and cosine similarity scores."""
    if num_patterns < 0 or dim <= 0 or top_k < 0:
        return -1

    if num_patterns == 0 or top_k == 0:
        return 0

    if (
        Int(query) == 0
        or Int(quantized_weights) == 0
        or Int(scales) == 0
        or Int(out_indices) == 0
        or Int(out_scores) == 0
    ):
        return -2

    var k = min(top_k, num_patterns)

    if dim <= STACK_QBUF_MAX_DIM:
        var stack_buf = stack_allocation[STACK_QBUF_MAX_DIM, Int8]()
        return _match_top_k_with_qbuf(
            query,
            quantized_weights,
            scales,
            num_patterns,
            dim,
            k,
            stack_buf,
            out_indices,
            out_scores,
        )
    else:
        return _match_top_k_streaming_no_alloc(
            query,
            quantized_weights,
            scales,
            num_patterns,
            dim,
            k,
            out_indices,
            out_scores,
        )


@export("hgb_mojo_compile_ast_weights")
def hgb_mojo_compile_ast_weights(
    embeddings: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    out_quantized_i8: Pointer[Int8, MutOrigin],
    out_scales: Pointer[Float32, MutOrigin],
    out_checksum: Pointer[UInt64, MutOrigin],
) abi("C") -> Int32:
    """C-ABI export for deterministic AST weight tensor compilation."""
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
    """C-ABI export for sub-millisecond INT8 weight tensor healing evaluation."""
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
    """C-ABI export for canonical top-K quantized healing pattern lookup."""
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


@always_inline
def _dot_i8_streaming_no_alloc(
    query: Pointer[Float32, ImmOrigin],
    w_row: Pointer[Int8, ImmOrigin],
    dim: Int,
    inv_norm: Float32,
    q_scale: Float32,
) -> Int32:
    """Computes quantized INT8 dot product in-place using SIMD registers with zero heap allocations."""
    var acc = SIMD[DType.int32, SIMD_LANES](0)
    var j = 0
    while j + SIMD_LANES <= dim:
        var v = query.unsafe_offset(j).unsafe_load[width=SIMD_LANES]()
        var valid = (v - v).eq(SIMD[DType.float32, SIMD_LANES](0.0))
        var vc = valid.select(v, SIMD[DType.float32, SIMD_LANES](0.0))
        var v_norm = vc * inv_norm
        var scaled = (v_norm / q_scale).clamp(QUANT_MIN, QUANT_MAX)
        var qv = round(scaled).cast[DType.int8]().cast[DType.int32]()
        var wv = w_row.unsafe_offset(j).unsafe_load[width=SIMD_LANES]().cast[DType.int32]()
        acc += qv * wv
        j += SIMD_LANES

    var dot_i32 = Int32(acc.reduce_add())
    while j < dim:
        var v = query[unsafe_offset=j]
        var vc: Float32 = v if (v - v) == 0.0 else 0.0
        var v_norm = vc * inv_norm
        var q_s = _clamp_round_i8(v_norm / q_scale)
        dot_i32 += Int32(q_s) * Int32(w_row[unsafe_offset=j])
        j += 1
    return dot_i32


def _compute_query_norm_and_scale(
    query: Pointer[Float32, ImmOrigin],
    dim: Int,
) -> Tuple[Float32, Float32]:
    var sum_sq: Float32 = 0.0
    var max_abs_raw: Float32 = 0.0
    var i = 0
    while i + SIMD_LANES <= dim:
        var v = query.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        var av = abs(v)
        var valid = (v - v).eq(SIMD[DType.float32, SIMD_LANES](0.0))
        var vc = valid.select(v, SIMD[DType.float32, SIMD_LANES](0.0))
        var vac = valid.select(av, SIMD[DType.float32, SIMD_LANES](0.0))
        var sq = vc * vc
        sum_sq += ((sq[0] + sq[1]) + (sq[2] + sq[3])) + ((sq[4] + sq[5]) + (sq[6] + sq[7]))
        var chunk_max = vac.reduce_max()
        if chunk_max > max_abs_raw:
            max_abs_raw = chunk_max
        i += SIMD_LANES

    while i < dim:
        var v = query[unsafe_offset=i]
        var av = abs(v)
        if (v - v) == 0.0:
            sum_sq = fma(v, v, sum_sq)
            if av > max_abs_raw:
                max_abs_raw = av
        i += 1

    if (sum_sq - sum_sq) != 0.0 or sum_sq <= NORM_SQ_EPSILON or max_abs_raw <= 0.0:
        return (Float32(0.0), Float32(0.0))

    var inv_norm: Float32 = 1.0 / sqrt(sum_sq)
    var q_scale: Float32 = (max_abs_raw * inv_norm) / QUANT_MAX
    if q_scale <= 0.0:
        q_scale = 1e-12
    return (inv_norm, q_scale)


def _eval_healing_streaming_no_alloc(
    query: Pointer[Float32, ImmOrigin],
    quantized_weights: Pointer[Int8, ImmOrigin],
    scales: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    write_scores: Bool,
    out_scores: Pointer[Float32, MutOrigin],
    out_best_idx: Pointer[Int32, MutOrigin],
    out_best_score: Pointer[Float32, MutOrigin],
) -> Int32:
    """Evaluates large-dim queries strictly in-place with zero heap/stack dynamic buffer allocations."""
    var params = _compute_query_norm_and_scale(query, dim)
    var inv_norm = params[0]
    var q_scale = params[1]

    var best_idx: Int32 = -1
    var best_score: Float32 = -2.0
    for r in range(num_patterns):
        var row_scale = scales[unsafe_offset=r]
        var score: Float32 = 0.0
        if (row_scale - row_scale) == 0.0 and q_scale > 0.0 and row_scale > 0.0:
            var w_row = quantized_weights.unsafe_offset(r * dim)
            var dot_i32 = _dot_i8_streaming_no_alloc(query, w_row, dim, inv_norm, q_scale)
            score = _dequantized_cosine_score(dot_i32, q_scale, row_scale)
        if write_scores and Int(out_scores) != 0:
            out_scores[unsafe_offset=r] = score
        if score > best_score:
            best_score = score
            best_idx = Int32(r)

    if Int(out_best_idx) != 0:
        out_best_idx[unsafe_offset=0] = best_idx
    if Int(out_best_score) != 0:
        out_best_score[unsafe_offset=0] = best_score if best_idx >= 0 else 0.0
    return 0


def _match_top_k_streaming_no_alloc(
    query: Pointer[Float32, ImmOrigin],
    quantized_weights: Pointer[Int8, ImmOrigin],
    scales: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    k: Int,
    out_indices: Pointer[Int32, MutOrigin],
    out_scores: Pointer[Float32, MutOrigin],
) -> Int32:
    """Top-K quantized matching for arbitrary dim with zero heap allocations."""
    var params = _compute_query_norm_and_scale(query, dim)
    var inv_norm = params[0]
    var q_scale = params[1]

    for slot in range(k):
        out_indices[unsafe_offset=slot] = -1
        out_scores[unsafe_offset=slot] = -2.0

    for r in range(num_patterns):
        var row_scale = scales[unsafe_offset=r]
        var score: Float32 = 0.0
        if (row_scale - row_scale) == 0.0 and q_scale > 0.0 and row_scale > 0.0:
            var w_row = quantized_weights.unsafe_offset(r * dim)
            var dot_i32 = _dot_i8_streaming_no_alloc(query, w_row, dim, inv_norm, q_scale)
            score = _dequantized_cosine_score(dot_i32, q_scale, row_scale)
        if score > out_scores[unsafe_offset=k - 1]:
            var pos = k - 1
            while pos > 0 and score > out_scores[unsafe_offset=pos - 1]:
                out_scores[unsafe_offset=pos] = out_scores[unsafe_offset=pos - 1]
                out_indices[unsafe_offset=pos] = out_indices[unsafe_offset=pos - 1]
                pos -= 1
            out_scores[unsafe_offset=pos] = score
            out_indices[unsafe_offset=pos] = Int32(r)
    return Int32(k)


def canonical_abi_eval_i8_zero_copy_impl(
    magic: UInt64,
    query_ptr: Pointer[Float32, ImmOrigin],
    weights_i8_ptr: Pointer[Int8, ImmOrigin],
    scales_ptr: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    out_best_idx: Pointer[Int32, MutOrigin],
    out_best_score: Pointer[Float32, MutOrigin],
) -> Int32:
    """Evaluates INT8 Canonical ABI slabs strictly in-place over 64-byte aligned pointers.

    Returns 0 on success, -1 on invalid magic, -2 on null pointers, -3 on invalid bounds,
    and -4 on pointer alignment fault.
    """
    if magic != CANONICAL_ABI_HEADER_MAGIC:
        return -1

    if (
        Int(query_ptr) == 0
        or Int(weights_i8_ptr) == 0
        or Int(scales_ptr) == 0
        or Int(out_best_idx) == 0
        or Int(out_best_score) == 0
    ):
        return -2

    if num_patterns <= 0 or dim <= 0:
        out_best_idx[unsafe_offset=0] = -1
        out_best_score[unsafe_offset=0] = 0.0
        return -3

    if (Int(query_ptr) & 63) != 0 or (Int(weights_i8_ptr) & 63) != 0 or (Int(scales_ptr) & 3) != 0:
        out_best_idx[unsafe_offset=0] = -1
        out_best_score[unsafe_offset=0] = 0.0
        return -4

    if dim <= STACK_QBUF_MAX_DIM:
        var stack_buf = stack_allocation[STACK_QBUF_MAX_DIM, Int8]()
        _ = _eval_healing_with_qbuf_core(
            query_ptr,
            weights_i8_ptr,
            scales_ptr,
            num_patterns,
            dim,
            stack_buf,
            False,
            out_best_score,
            out_best_idx,
            out_best_score,
        )
        return 0
    else:
        return _eval_healing_streaming_no_alloc(
            query_ptr,
            weights_i8_ptr,
            scales_ptr,
            num_patterns,
            dim,
            False,
            out_best_score,
            out_best_idx,
            out_best_score,
        )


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
    """C-ABI export for zero-copy Canonical ABI INT8 slab evaluation."""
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


def verify_ast_weights_checksum_impl(
    quantized_weights: Pointer[Int8, ImmOrigin],
    scales: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    expected_checksum: UInt64,
    out_computed_checksum: Pointer[UInt64, MutOrigin],
) -> Int32:
    """Verifies FNV-1a HGWT integrity checksum over compiled INT8 AST weight tensors."""
    if num_patterns < 0 or dim <= 0:
        return -1
    if Int64(num_patterns) * Int64(dim) > Int64(2147483647):
        return -3
    var h = _fnv1a_init_header(num_patterns, dim)
    if num_patterns > 0:
        if Int(quantized_weights) == 0 or Int(scales) == 0:
            return -2
        for r in range(num_patterns):
            var row_scale = scales[unsafe_offset=r]
            if (row_scale - row_scale) != 0.0:
                return -4
            var row_out = quantized_weights.unsafe_offset(r * dim)
            for j in range(dim):
                h = _fnv1a_byte(h, UInt8(row_out[unsafe_offset=j]))
            var scale_bits = SIMD[DType.float32, 1](row_scale).to_bits()
            h = _fnv1a_u32_le(h, UInt32(scale_bits))
    if Int(out_computed_checksum) != 0:
        out_computed_checksum[unsafe_offset=0] = h
    if h != expected_checksum:
        return -5
    return 0


@export("hgb_mojo_ast_weights_verify_checksum")
def hgb_mojo_ast_weights_verify_checksum(
    quantized_weights: Pointer[Int8, ImmOrigin],
    scales: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    expected_checksum: UInt64,
    out_computed_checksum: Pointer[UInt64, MutOrigin],
) abi("C") -> Int32:
    """C-ABI export verifying FNV-1a HGWT checksum over INT8 AST weights."""
    return verify_ast_weights_checksum_impl(
        quantized_weights,
        scales,
        num_patterns,
        dim,
        expected_checksum,
        out_computed_checksum,
    )


@always_inline
def _align64(v: Int) -> Int:
    return (v + 63) & (~63)


@always_inline
def _slab_write_u32(base: Pointer[UInt8, MutOrigin], off: Int, val: UInt32):
    Pointer[UInt32, MutOrigin](unsafe_from_address=Int(base) + off)[] = val


@always_inline
def _slab_write_u64(base: Pointer[UInt8, MutOrigin], off: Int, val: UInt64):
    Pointer[UInt64, MutOrigin](unsafe_from_address=Int(base) + off)[] = val


@always_inline
def _slab_read_u32(base: Pointer[UInt8, ImmOrigin], off: Int) -> UInt32:
    return Pointer[UInt32, ImmOrigin](unsafe_from_address=Int(base) + off)[]


@always_inline
def _slab_read_u64(base: Pointer[UInt8, ImmOrigin], off: Int) -> UInt64:
    return Pointer[UInt64, ImmOrigin](unsafe_from_address=Int(base) + off)[]


@export("hgb_mojo_ast_weights_compile_mmap_v2")
def hgb_mojo_ast_weights_compile_mmap_v2(
    embeddings: Pointer[Float32, ImmOrigin],
    num_patterns: Int32,
    dim: Int32,
    slab_ptr: Pointer[UInt8, MutOrigin],
    slab_cap_bytes: Int64,
    out_checksum: Pointer[UInt64, MutOrigin],
) abi("C") -> Int64:
    """Compiles float32 embeddings directly into a 64B-aligned HGBWT002 mmap slab."""
    var n_p = Int(num_patterns)
    var d = Int(dim)
    if n_p < 0 or d <= 0:
        return -1
    var scales_off = HGWT_V2_HEADER_BYTES
    var scales_bytes = _align64(max(1, n_p) * 4)
    var weights_off = scales_off + scales_bytes
    var weights_bytes = _align64(max(1, n_p * d))
    var total_bytes = weights_off + weights_bytes

    if Int64(slab_cap_bytes) < Int64(total_bytes):
        return -8
    if Int(slab_ptr) == 0 or (Int(slab_ptr) & 63) != 0:
        return -2
    if n_p > 0 and Int(embeddings) == 0:
        return -2

    for i in range(HGWT_V2_HEADER_BYTES):
        slab_ptr[unsafe_offset=i] = 0

    var scales_ptr = Pointer[Float32, MutOrigin](unsafe_from_address=Int(slab_ptr) + scales_off)
    var weights_ptr = Pointer[Int8, MutOrigin](unsafe_from_address=Int(slab_ptr) + weights_off)
    var checksum: UInt64 = 0
    var ck_ptr = Pointer[UInt64, MutOrigin](unsafe_from_address=Int(Pointer(to=checksum)))
    var rc = compile_ast_weights_impl(embeddings, n_p, d, weights_ptr, scales_ptr, ck_ptr)
    if rc < 0:
        return Int64(rc)

    _slab_write_u64(slab_ptr, 0, HGWT_V2_MAGIC)
    _slab_write_u32(slab_ptr, 8, UInt32(2))
    _slab_write_u32(slab_ptr, 12, UInt32(1))
    _slab_write_u32(slab_ptr, 16, UInt32(n_p))
    _slab_write_u32(slab_ptr, 20, UInt32(d))
    _slab_write_u64(slab_ptr, 24, UInt64(scales_off))
    _slab_write_u64(slab_ptr, 32, UInt64(weights_off))
    _slab_write_u64(slab_ptr, 40, checksum)
    _slab_write_u64(slab_ptr, 48, UInt64(total_bytes))

    if Int(out_checksum) != 0:
        out_checksum[unsafe_offset=0] = checksum
    return Int64(total_bytes)


@export("hgb_mojo_ast_weights_attach_mmap_v2")
def hgb_mojo_ast_weights_attach_mmap_v2(
    slab_ptr: Pointer[UInt8, ImmOrigin],
    slab_bytes: Int64,
    verify_checksum: Int32,
    out_num_patterns: Pointer[Int32, MutOrigin],
    out_dim: Pointer[Int32, MutOrigin],
    out_weights_off: Pointer[UInt64, MutOrigin],
    out_scales_off: Pointer[UInt64, MutOrigin],
    out_checksum: Pointer[UInt64, MutOrigin],
) abi("C") -> Int32:
    """Near-zero startup O(1) attach for pre-compiled HGBWT002 mmap weight slabs."""
    if Int(slab_ptr) == 0 or (Int(slab_ptr) & 63) != 0 or slab_bytes < Int64(HGWT_V2_HEADER_BYTES):
        return -1
    if _slab_read_u64(slab_ptr, 0) != HGWT_V2_MAGIC:
        return -2
    if _slab_read_u32(slab_ptr, 8) != UInt32(2):
        return -3

    var n_p = Int(_slab_read_u32(slab_ptr, 16))
    var d = Int(_slab_read_u32(slab_ptr, 20))
    var scales_off = _slab_read_u64(slab_ptr, 24)
    var weights_off = _slab_read_u64(slab_ptr, 32)
    var expected_ck = _slab_read_u64(slab_ptr, 40)
    var total_bytes = _slab_read_u64(slab_ptr, 48)
    if d <= 0 or total_bytes > UInt64(slab_bytes) or scales_off < UInt64(HGWT_V2_HEADER_BYTES):
        return -4
    if weights_off < scales_off or Int64(weights_off) + Int64(n_p) * Int64(d) > slab_bytes:
        return -5

    if verify_checksum != 0:
        var scales_p = Pointer[Float32, ImmOrigin](unsafe_from_address=Int(slab_ptr) + Int(scales_off))
        var weights_p = Pointer[Int8, ImmOrigin](unsafe_from_address=Int(slab_ptr) + Int(weights_off))
        var actual_ck: UInt64 = 0
        var ck_out = Pointer[UInt64, MutOrigin](unsafe_from_address=Int(Pointer(to=actual_ck)))
        var vrc = verify_ast_weights_checksum_impl(weights_p, scales_p, n_p, d, expected_ck, ck_out)
        if vrc != 0:
            return vrc

    if Int(out_num_patterns) != 0:
        out_num_patterns[unsafe_offset=0] = Int32(n_p)
    if Int(out_dim) != 0:
        out_dim[unsafe_offset=0] = Int32(d)
    if Int(out_weights_off) != 0:
        out_weights_off[unsafe_offset=0] = weights_off
    if Int(out_scales_off) != 0:
        out_scales_off[unsafe_offset=0] = scales_off
    if Int(out_checksum) != 0:
        out_checksum[unsafe_offset=0] = expected_ck
    return 0


comptime INT4_MAX_Q: Int32 = 7
comptime INT4_BIAS: Int32 = 8


@export("hgb_mojo_ast_weights_compile_int4_packed")
def hgb_mojo_ast_weights_compile_int4_packed(
    embeddings: Pointer[Float32, ImmOrigin],
    num_patterns: Int32,
    dim: Int32,
    out_packed_u8: Pointer[UInt8, MutOrigin],
    out_scales: Pointer[Float32, MutOrigin],
    out_checksum: Pointer[UInt64, MutOrigin],
) abi("C") -> Int64:
    """Compiles float32 embeddings into symmetric 4-bit sub-byte packed weights (2 weights/byte = 8x compression)."""
    var n_p = Int(num_patterns)
    var d = Int(dim)
    if n_p < 0 or d <= 0 or (d & 1) != 0:
        return -1
    if n_p == 0:
        if Int(out_checksum) != 0:
            out_checksum[unsafe_offset=0] = FNV1A_OFFSET_BASIS
        return 0
    if Int(embeddings) == 0 or Int(out_packed_u8) == 0 or Int(out_scales) == 0:
        return -2

    var half_d = d >> 1
    var h = FNV1A_OFFSET_BASIS
    h = _fnv1a_u32_le(h, UInt32(0x494E5434)) # "INT4"
    h = _fnv1a_u32_le(h, UInt32(n_p))
    h = _fnv1a_u32_le(h, UInt32(d))

    for r in range(n_p):
        var row_in = embeddings.unsafe_offset(r * d)
        var row_out = out_packed_u8.unsafe_offset(r * half_d)

        var sum_sq: Float32 = 0.0
        var max_abs_raw: Float32 = 0.0
        var i = 0
        while i + SIMD_LANES <= d:
            var v = row_in.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
            var valid = (v - v).eq(SIMD[DType.float32, SIMD_LANES](0.0))
            var vc = valid.select(v, SIMD[DType.float32, SIMD_LANES](0.0))
            var av = abs(vc)
            sum_sq += (vc * vc).reduce_add()
            var cmax = av.reduce_max()
            if cmax > max_abs_raw:
                max_abs_raw = cmax
            i += SIMD_LANES
        while i < d:
            var v = row_in[unsafe_offset=i]
            if (v - v) == 0.0:
                sum_sq = fma(v, v, sum_sq)
                var av = abs(v)
                if av > max_abs_raw:
                    max_abs_raw = av
            i += 1

        var inv_norm: Float32 = 0.0
        var scale: Float32 = 0.0
        if (sum_sq - sum_sq) == 0.0 and sum_sq > NORM_SQ_EPSILON and max_abs_raw > 0.0:
            inv_norm = 1.0 / sqrt(sum_sq)
            scale = (max_abs_raw * inv_norm) / Float32(INT4_MAX_Q)
            if scale <= 0.0:
                scale = 1e-12
        out_scales[unsafe_offset=r] = scale

        for p in range(half_d):
            var e0 = row_in[unsafe_offset=p * 2]
            var e1 = row_in[unsafe_offset=p * 2 + 1]
            var q0: Int32 = 0
            var q1: Int32 = 0
            if scale > 0.0:
                if (e0 - e0) == 0.0:
                    var s0 = round((e0 * inv_norm) / scale).clamp(Float32(-INT4_MAX_Q), Float32(INT4_MAX_Q))
                    q0 = Int32(s0)
                if (e1 - e1) == 0.0:
                    var s1 = round((e1 * inv_norm) / scale).clamp(Float32(-INT4_MAX_Q), Float32(INT4_MAX_Q))
                    q1 = Int32(s1)
            var packed = UInt8((q0 + INT4_BIAS) & 0x0F) | (UInt8((q1 + INT4_BIAS) & 0x0F) << 4)
            row_out[unsafe_offset=p] = packed
            h = _fnv1a_byte(h, packed)

        var scale_bits = SIMD[DType.float32, 1](scale).to_bits()
        h = _fnv1a_u32_le(h, UInt32(scale_bits))

    if Int(out_checksum) != 0:
        out_checksum[unsafe_offset=0] = h
    return Int64(n_p * half_d)


@export("hgb_mojo_eval_int4_packed_cosine")
def hgb_mojo_eval_int4_packed_cosine(
    query: Pointer[Float32, ImmOrigin],
    packed_u8: Pointer[UInt8, ImmOrigin],
    scales: Pointer[Float32, ImmOrigin],
    num_patterns: Int32,
    dim: Int32,
    out_best_idx: Pointer[Int32, MutOrigin],
    out_best_score: Pointer[Float32, MutOrigin],
) abi("C") -> Int32:
    """Evaluates packed 4-bit weights directly in-place with zero heap allocations."""
    var n_p = Int(num_patterns)
    var d = Int(dim)
    if n_p <= 0 or d <= 0 or (d & 1) != 0:
        return -1
    if Int(query) == 0 or Int(packed_u8) == 0 or Int(scales) == 0:
        return -2

    var params = _compute_query_norm_and_scale(query, d)
    var inv_norm = params[0]
    var half_d = d >> 1
    var best_idx: Int32 = -1
    var best_score: Float32 = -2.0

    for r in range(n_p):
        var r_scale = scales[unsafe_offset=r]
        var score: Float32 = 0.0
        if inv_norm > 0.0 and r_scale > 0.0 and (r_scale - r_scale) == 0.0:
            var row_p = packed_u8.unsafe_offset(r * half_d)
            var dot0: Float32 = 0.0
            var dot1: Float32 = 0.0
            var p = 0
            while p + 4 <= half_d:
                var b0 = Int32(row_p[unsafe_offset=p])
                var b1 = Int32(row_p[unsafe_offset=p + 1])
                var b2 = Int32(row_p[unsafe_offset=p + 2])
                var b3 = Int32(row_p[unsafe_offset=p + 3])
                var q_off = p * 2
                dot0 = fma(query[unsafe_offset=q_off], Float32((b0 & 0x0F) - INT4_BIAS), dot0)
                dot1 = fma(query[unsafe_offset=q_off + 1], Float32(((b0 >> 4) & 0x0F) - INT4_BIAS), dot1)
                dot0 = fma(query[unsafe_offset=q_off + 2], Float32((b1 & 0x0F) - INT4_BIAS), dot0)
                dot1 = fma(query[unsafe_offset=q_off + 3], Float32(((b1 >> 4) & 0x0F) - INT4_BIAS), dot1)
                dot0 = fma(query[unsafe_offset=q_off + 4], Float32((b2 & 0x0F) - INT4_BIAS), dot0)
                dot1 = fma(query[unsafe_offset=q_off + 5], Float32(((b2 >> 4) & 0x0F) - INT4_BIAS), dot1)
                dot0 = fma(query[unsafe_offset=q_off + 6], Float32((b3 & 0x0F) - INT4_BIAS), dot0)
                dot1 = fma(query[unsafe_offset=q_off + 7], Float32(((b3 >> 4) & 0x0F) - INT4_BIAS), dot1)
                p += 4
            while p < half_d:
                var byte_val = Int32(row_p[unsafe_offset=p])
                dot0 = fma(query[unsafe_offset=p * 2], Float32((byte_val & 0x0F) - INT4_BIAS), dot0)
                dot1 = fma(query[unsafe_offset=p * 2 + 1], Float32(((byte_val >> 4) & 0x0F) - INT4_BIAS), dot1)
                p += 1
            score = (dot0 + dot1) * (inv_norm * r_scale)
            if score > 1.0:
                score = 1.0
            elif score < -1.0:
                score = -1.0
        if score > best_score:
            best_score = score
            best_idx = Int32(r)

    if Int(out_best_idx) != 0:
        out_best_idx[unsafe_offset=0] = best_idx
    if Int(out_best_score) != 0:
        out_best_score[unsafe_offset=0] = best_score if best_idx >= 0 else Float32(0.0)
    return 0


# ==============================================================================
# Phase 3 (v3.0): Autopoietic Execution Profile -> AST Mutation Strategy Kernel
# ==============================================================================
# Feature layout (`profile_features_ptr`, 8 Float32 channels):
#   [0] call_freq_khz
#   [1] fuel_per_call
#   [2] icache_miss_pct
#   [3] branch_mispredict_pct
#   [4] avg_loop_trips
#   [5] thermal_c
#   [6] chaos_resilience_pct
#   [7] mem_pressure_pct
#
# Strategies:
#   0 = STEADY_NOOP
#   1 = HOT_INLINE_AND_UNROLL
#   2 = SIMD_VECTORIZE_TILE
#   3 = THERMAL_BATCH_CLAMP
#   4 = BRANCHLESS_SELECT_REWRITE
# ==============================================================================

@export("hgb_mojo_autopoietic_profile_to_ast_mutation")
def hgb_mojo_autopoietic_profile_to_ast_mutation(
    profile_features_ptr: Pointer[Float32, ImmOrigin],
    feature_len: Int32,
    out_mutation_strategy: Pointer[Int32, MutOrigin],
    out_unroll_factor: Pointer[Int32, MutOrigin],
    out_simd_lanes: Pointer[Int32, MutOrigin],
    out_target_tier: Pointer[Int32, MutOrigin],
    out_confidence_score: Pointer[Float32, MutOrigin],
) abi("C") -> Int32:
    """Scores runtime execution telemetry in SIMD to synthesize optimal AST & Wasm/Native mutation parameters."""
    if Int(profile_features_ptr) == 0 or Int(feature_len) < 8:
        return -1
    if (
        Int(out_mutation_strategy) == 0
        or Int(out_unroll_factor) == 0
        or Int(out_simd_lanes) == 0
        or Int(out_target_tier) == 0
        or Int(out_confidence_score) == 0
    ):
        return -2

    var fv = profile_features_ptr.unsafe_load[width=8]()
    var finite_mask = (fv - fv).eq(SIMD[DType.float32, 8](0.0))
    if not finite_mask.reduce_and():
        out_mutation_strategy[unsafe_offset=0] = 0
        out_unroll_factor[unsafe_offset=0] = 1
        out_simd_lanes[unsafe_offset=0] = 1
        out_target_tier[unsafe_offset=0] = 0
        out_confidence_score[unsafe_offset=0] = 0.0
        return -3

    var call_khz = fv[0]
    var fuel = fv[1]
    var icache_miss = fv[2]
    var branch_miss = fv[3]
    var loop_trips = fv[4]
    var thermal_c = fv[5]
    var chaos_pct = fv[6]
    var mem_pct = fv[7]

    # Safety gate: never mutate AST toward aggressive optimization if chaos resilience < 95%
    if chaos_pct < Float32(95.0):
        out_mutation_strategy[unsafe_offset=0] = 0
        out_unroll_factor[unsafe_offset=0] = 1
        out_simd_lanes[unsafe_offset=0] = 4
        out_target_tier[unsafe_offset=0] = 1
        out_confidence_score[unsafe_offset=0] = Float32(0.25)
        return 0

    var strategy: Int32
    var unroll: Int32
    var lanes: Int32
    var tier: Int32
    var confidence: Float32

    if thermal_c >= Float32(80.0) or mem_pct >= Float32(88.0):
        strategy = 3  # THERMAL_BATCH_CLAMP
        unroll = 1
        lanes = 4
        tier = 1
        confidence = min(Float32(0.99), Float32(0.75) + (thermal_c - Float32(75.0)) * Float32(0.02))
    elif branch_miss >= Float32(5.5) and call_khz >= Float32(1.0):
        strategy = 4  # BRANCHLESS_SELECT_REWRITE
        unroll = 4
        lanes = 8
        tier = 2
        confidence = min(Float32(0.98), Float32(0.78) + branch_miss * Float32(0.02))
    elif loop_trips >= Float32(32.0) and fuel >= Float32(250.0):
        strategy = 2  # SIMD_VECTORIZE_TILE
        unroll = 8 if (loop_trips >= Float32(128.0) and icache_miss < Float32(4.5)) else 4
        lanes = 8
        tier = 2
        confidence = min(Float32(0.99), Float32(0.82) + min(loop_trips / Float32(1024.0), Float32(0.16)))
    elif call_khz >= Float32(2.5) or icache_miss >= Float32(3.5):
        strategy = 1  # HOT_INLINE_AND_UNROLL
        unroll = 2 if icache_miss >= Float32(6.0) else 4
        lanes = 8
        tier = 2
        confidence = min(Float32(0.97), Float32(0.80) + min(call_khz / Float32(100.0), Float32(0.15)))
    else:
        strategy = 0
        unroll = 1
        lanes = 4
        tier = 0 if call_khz < Float32(0.2) else 1
        confidence = Float32(0.90)

    out_mutation_strategy[unsafe_offset=0] = strategy
    out_unroll_factor[unsafe_offset=0] = unroll
    out_simd_lanes[unsafe_offset=0] = lanes
    out_target_tier[unsafe_offset=0] = tier
    out_confidence_score[unsafe_offset=0] = confidence
    return strategy


@export("hgb_mojo_ast_weights_mutate_online")
def hgb_mojo_ast_weights_mutate_online(
    quantized_weights: Pointer[Int8, MutOrigin],
    scales: Pointer[Float32, MutOrigin],
    num_patterns: Int32,
    dim: Int32,
    target_pattern_idx: Int32,
    feedback_embedding: Pointer[Float32, ImmOrigin],
    reward_signal: Float32,
    learning_rate: Float32,
    out_new_checksum: Pointer[UInt64, MutOrigin],
) abi("C") -> Int32:
    """Autopoietically mutates an INT8 AST weight pattern row in-place via reward-guided
    online Hebbian update and re-seals the tensor with a deterministic FNV-1a checksum."""
    var np = Int(num_patterns)
    var d = Int(dim)
    var pidx = Int(target_pattern_idx)
    if (
        Int(quantized_weights) == 0
        or Int(scales) == 0
        or Int(feedback_embedding) == 0
        or np <= 0
        or d <= 0
        or pidx < 0
        or pidx >= np
    ):
        return -1

    var lr = learning_rate
    if (lr - lr) != Float32(0.0) or lr <= Float32(0.0):
        lr = Float32(0.15)
    elif lr > Float32(0.75):
        lr = Float32(0.75)

    var rew = reward_signal
    if (rew - rew) != Float32(0.0):
        return -2
    if rew > Float32(2.0):
        rew = Float32(2.0)
    elif rew < Float32(-2.0):
        rew = Float32(-2.0)

    var row_off = pidx * d
    var cur_scale = scales[unsafe_offset=pidx]
    if cur_scale < Float32(1e-6) or (cur_scale - cur_scale) != Float32(0.0):
        cur_scale = Float32(1.0 / 127.0)

    var step_gain = lr * rew
    var max_abs: Float32 = Float32(1e-6)
    for j in range(d):
        var w_f32 = Float32(Int(quantized_weights[unsafe_offset=row_off + j])) * cur_scale
        var fb = feedback_embedding[unsafe_offset=j]
        if (fb - fb) != Float32(0.0):
            fb = Float32(0.0)
        var updated = w_f32 + step_gain * (fb - w_f32)
        var a = updated if updated >= Float32(0.0) else -updated
        if a > max_abs:
            max_abs = a

    var new_scale = max_abs / Float32(127.0)
    if new_scale < Float32(1e-6):
        new_scale = Float32(1e-6)
    var inv_new_scale = Float32(1.0) / new_scale

    var mutated_elements: Int32 = 0
    for j in range(d):
        var old_q = quantized_weights[unsafe_offset=row_off + j]
        var w_f32 = Float32(Int(old_q)) * cur_scale
        var fb = feedback_embedding[unsafe_offset=j]
        if (fb - fb) != Float32(0.0):
            fb = Float32(0.0)
        var updated = w_f32 + step_gain * (fb - w_f32)
        var scaled = updated * inv_new_scale
        var q_int: Int
        if scaled >= Float32(127.0):
            q_int = 127
        elif scaled <= Float32(-127.0):
            q_int = -127
        elif scaled >= Float32(0.0):
            q_int = Int(scaled + Float32(0.5))
        else:
            q_int = Int(scaled - Float32(0.5))
        var new_q = Int8(q_int)
        if new_q != old_q:
            mutated_elements += 1
        quantized_weights[unsafe_offset=row_off + j] = new_q

    scales[unsafe_offset=pidx] = new_scale

    # Recompute FNV-1a 64-bit checksum across all quantized AST weights
    var h: UInt64 = 14695981039346656037
    var total_elems = np * d
    for i in range(total_elems):
        var b = UInt64(UInt8(quantized_weights[unsafe_offset=i]))
        h = (h ^ b) * UInt64(1099511628211)
    if Int(out_new_checksum) != 0:
        out_new_checksum[unsafe_offset=0] = h
    return mutated_elements
