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
comptime STACK_QBUF_MAX_DIM: Int = 2048

comptime NOISE_THRESHOLD: Float32 = 1e-4
comptime NORM_SQ_EPSILON: Float32 = 1e-24
comptime QUANT_MAX: Float32 = 127.0
comptime QUANT_MIN: Float32 = -127.0

# Canonical FNV-1a 64-bit constants
comptime FNV1A_OFFSET_BASIS: UInt64 = 0xcbf29ce484222325
comptime FNV1A_PRIME: UInt64 = 0x100000001b3

# Canonical ABI Header Magic ("HGBABI01")
comptime CANONICAL_ABI_HEADER_MAGIC: UInt64 = 0x4847424142493031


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
        var heap_buf = List[Int8](length=dim, fill=Int8(0))
        var heap_ptr = Pointer[Int8, MutOrigin](unsafe_from_address=Int(heap_buf.unsafe_ptr()))
        return _eval_healing_with_qbuf(
            query,
            quantized_weights,
            scales,
            num_patterns,
            dim,
            heap_ptr,
            out_scores,
            out_best_idx,
            out_best_score,
        )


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
        var heap_buf = List[Int8](length=dim, fill=Int8(0))
        var heap_ptr = Pointer[Int8, MutOrigin](unsafe_from_address=Int(heap_buf.unsafe_ptr()))
        return _match_top_k_with_qbuf(
            query,
            quantized_weights,
            scales,
            num_patterns,
            dim,
            k,
            heap_ptr,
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


def _eval_healing_streaming_no_alloc(
    query: Pointer[Float32, ImmOrigin],
    quantized_weights: Pointer[Int8, ImmOrigin],
    scales: Pointer[Float32, ImmOrigin],
    num_patterns: Int,
    dim: Int,
    out_best_idx: Pointer[Int32, MutOrigin],
    out_best_score: Pointer[Float32, MutOrigin],
) -> Int32:
    """Evaluates large-dim queries strictly in-place with zero heap/stack dynamic buffer allocations."""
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

    var inv_norm: Float32 = 0.0
    var q_scale: Float32 = 0.0
    if (sum_sq - sum_sq) == 0.0 and sum_sq > NORM_SQ_EPSILON and max_abs_raw > 0.0:
        inv_norm = 1.0 / sqrt(sum_sq)
        q_scale = (max_abs_raw * inv_norm) / QUANT_MAX
        if q_scale <= 0.0:
            q_scale = 1e-12

    var best_idx: Int32 = -1
    var best_score: Float32 = -2.0
    for r in range(num_patterns):
        var row_scale = scales[unsafe_offset=r]
        var score: Float32 = 0.0
        if (row_scale - row_scale) == 0.0 and q_scale > 0.0 and row_scale > 0.0:
            var w_row = quantized_weights.unsafe_offset(r * dim)
            var dot_i32 = _dot_i8_streaming_no_alloc(query, w_row, dim, inv_norm, q_scale)
            score = _dequantized_cosine_score(dot_i32, q_scale, row_scale)
        if score > best_score:
            best_score = score
            best_idx = Int32(r)

    out_best_idx[unsafe_offset=0] = best_idx
    out_best_score[unsafe_offset=0] = best_score if best_idx >= 0 else 0.0
    return 0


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
