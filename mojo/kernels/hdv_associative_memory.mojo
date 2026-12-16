# ==============================================================================
# hdv_associative_memory.mojo - SIMD Hyper-Dimensional Vector (HDV) Engine
# Project Hagibis - Planetary Holographic Hyperdimensional Associative Memory
# ==============================================================================
# Exports C-ABI SIMD kernels on bit-packed UInt64 hypervectors:
#   - hgb_mojo_hdv_xor_bind
#   - hgb_mojo_hdv_permute_shift
#   - hgb_mojo_hdv_bundle_majority
#   - hgb_mojo_hdv_associative_lookup
#   - hgb_mojo_hdv_holographic_triple_bind
#   - hgb_mojo_hdv_holographic_unbind_object
#   - hgb_mojo_hdv_zeroslop_semantic_prune
# ==============================================================================

from std.memory import Pointer

comptime ImmOrigin = ImmUntrackedOrigin
comptime MutOrigin = MutUntrackedOrigin
comptime HDV_SIMD_WORDS: Int = 4
comptime HOLOGRAPHIC_REL_SHIFT: Int = 13
comptime HOLOGRAPHIC_OBJ_SHIFT: Int = 29
comptime SWAR_M1: UInt64 = 0x5555555555555555
comptime SWAR_M2: UInt64 = 0x3333333333333333
comptime SWAR_M4: UInt64 = 0x0F0F0F0F0F0F0F0F
comptime SWAR_H01: UInt64 = 0x0101010101010101


@always_inline
def _popcnt_simd4(x_in: SIMD[DType.uint64, HDV_SIMD_WORDS]) -> UInt64:
    """Computes parallel bit population count across 4x uint64 (256 bits) in registers."""
    var m1 = SIMD[DType.uint64, HDV_SIMD_WORDS](SWAR_M1)
    var m2 = SIMD[DType.uint64, HDV_SIMD_WORDS](SWAR_M2)
    var m4 = SIMD[DType.uint64, HDV_SIMD_WORDS](SWAR_M4)
    var h01 = SIMD[DType.uint64, HDV_SIMD_WORDS](SWAR_H01)
    var x = x_in - ((x_in >> 1) & m1)
    x = (x & m2) + ((x >> 2) & m2)
    x = (x + (x >> 4)) & m4
    var counts = (x * h01) >> 56
    return counts.reduce_add()


@always_inline
def _popcnt_scalar(x_in: UInt64) -> UInt64:
    var x = x_in - ((x_in >> 1) & SWAR_M1)
    x = (x & SWAR_M2) + ((x >> 2) & SWAR_M2)
    x = (x + (x >> 4)) & SWAR_M4
    return ((x * SWAR_H01) >> 56) & 0xFF


@export("hgb_mojo_hdv_xor_bind")
def hgb_mojo_hdv_xor_bind(
    a_words: Pointer[UInt64, ImmOrigin],
    b_words: Pointer[UInt64, ImmOrigin],
    out_words: Pointer[UInt64, MutOrigin],
    n_words: Int32,
) abi("C") -> Int32:
    """SIMD XOR-binds two binary hypervectors (role ^ filler)."""
    var nw = Int(n_words)
    if Int(a_words) == 0 or Int(b_words) == 0 or Int(out_words) == 0 or nw <= 0:
        return -1

    var i = 0
    while i + HDV_SIMD_WORDS <= nw:
        var va = a_words.unsafe_offset(i).unsafe_load[width=HDV_SIMD_WORDS]()
        var vb = b_words.unsafe_offset(i).unsafe_load[width=HDV_SIMD_WORDS]()
        out_words.unsafe_offset(i).unsafe_store[width=HDV_SIMD_WORDS](va ^ vb)
        i += HDV_SIMD_WORDS
    while i < nw:
        out_words[unsafe_offset=i] = a_words[unsafe_offset=i] ^ b_words[unsafe_offset=i]
        i += 1
    return 0


@export("hgb_mojo_hdv_permute_shift")
def hgb_mojo_hdv_permute_shift(
    in_words: Pointer[UInt64, ImmOrigin],
    out_words: Pointer[UInt64, MutOrigin],
    n_words: Int32,
    shift_bits: Int32,
) abi("C") -> Int32:
    """Circularly rotates a multi-word hypervector by `shift_bits` across `n_words * 64` bits."""
    var nw = Int(n_words)
    if Int(in_words) == 0 or Int(out_words) == 0 or nw <= 0:
        return -1

    var total_bits = nw * 64
    var raw_s = Int(shift_bits) % total_bits
    if raw_s < 0:
        raw_s += total_bits

    if raw_s == 0:
        for i in range(nw):
            out_words[unsafe_offset=i] = in_words[unsafe_offset=i]
        return 0

    var word_shift = raw_s // 64
    var bit_shift = raw_s % 64
    for i in range(nw):
        var src0 = (i - word_shift + nw) % nw
        if bit_shift == 0:
            out_words[unsafe_offset=i] = in_words[unsafe_offset=src0]
        else:
            var src1 = (src0 - 1 + nw) % nw
            var hi = in_words[unsafe_offset=src0] << UInt64(bit_shift)
            var lo = in_words[unsafe_offset=src1] >> UInt64(64 - bit_shift)
            out_words[unsafe_offset=i] = hi | lo
    return 0


@export("hgb_mojo_hdv_bundle_majority")
def hgb_mojo_hdv_bundle_majority(
    vectors_flat: Pointer[UInt64, ImmOrigin],
    n_vecs: Int32,
    n_words: Int32,
    out_words: Pointer[UInt64, MutOrigin],
) abi("C") -> Int32:
    """Bundles `n_vecs` hypervectors into one normalized binary prototype via bitwise majority."""
    var nv = Int(n_vecs)
    var nw = Int(n_words)
    if Int(vectors_flat) == 0 or Int(out_words) == 0 or nv <= 0 or nw <= 0:
        return -1

    var majority_thresh = nv // 2
    for w in range(nw):
        var out_word: UInt64 = 0
        for b in range(64):
            var mask: UInt64 = UInt64(1) << UInt64(b)
            var ones = 0
            for v in range(nv):
                if (vectors_flat[unsafe_offset=v * nw + w] & mask) != 0:
                    ones += 1
            # Break exact ties deterministically using alternating parity so bundle avoids bias
            if ones > majority_thresh or ((nv & 1) == 0 and ones == majority_thresh and ((w + b) & 1) == 0):
                out_word |= mask
        out_words[unsafe_offset=w] = out_word
    return 0


@export("hgb_mojo_hdv_associative_lookup")
def hgb_mojo_hdv_associative_lookup(
    query_words: Pointer[UInt64, ImmOrigin],
    codebook_words: Pointer[UInt64, ImmOrigin],
    n_entries: Int32,
    n_words: Int32,
    out_best_idx: Pointer[Int32, MutOrigin],
    out_best_sim: Pointer[Float32, MutOrigin],
    out_sims: Pointer[Float32, MutOrigin],
) abi("C") -> Int32:
    """Computes SIMD Hamming similarity across `n_entries` hypervectors and returns best index."""
    var ne = Int(n_entries)
    var nw = Int(n_words)
    if Int(query_words) == 0 or Int(codebook_words) == 0 or ne <= 0 or nw <= 0:
        return -1

    var total_bits = Float32(nw * 64)
    var inv_half_bits: Float32 = 2.0 / total_bits
    var best_idx: Int32 = 0
    var best_sim: Float32 = -2.0

    for idx in range(ne):
        var row_ptr = codebook_words.unsafe_offset(idx * nw)
        var hamming: UInt64 = 0
        var w = 0
        while w + HDV_SIMD_WORDS <= nw:
            var qv = query_words.unsafe_offset(w).unsafe_load[width=HDV_SIMD_WORDS]()
            var rv = row_ptr.unsafe_offset(w).unsafe_load[width=HDV_SIMD_WORDS]()
            hamming += _popcnt_simd4(qv ^ rv)
            w += HDV_SIMD_WORDS
        while w < nw:
            hamming += _popcnt_scalar(query_words[unsafe_offset=w] ^ row_ptr[unsafe_offset=w])
            w += 1

        var sim = Float32(1.0) - Float32(hamming) * inv_half_bits
        if sim > Float32(1.0):
            sim = Float32(1.0)
        elif sim < Float32(-1.0):
            sim = Float32(-1.0)

        if Int(out_sims) != 0:
            out_sims[unsafe_offset=idx] = sim
        if idx == 0 or sim > best_sim:
            best_sim = sim
            best_idx = Int32(idx)

    if Int(out_best_idx) != 0:
        out_best_idx[unsafe_offset=0] = best_idx
    if Int(out_best_sim) != 0:
        out_best_sim[unsafe_offset=0] = best_sim
    return best_idx


@always_inline
def _rotated_word_at(
    in_words: Pointer[UInt64, ImmOrigin],
    nw: Int,
    idx: Int,
    word_shift: Int,
    bit_shift: Int,
) -> UInt64:
    var src0 = (idx - word_shift + nw) % nw
    if bit_shift == 0:
        return in_words[unsafe_offset=src0]
    var src1 = (src0 - 1 + nw) % nw
    var hi = in_words[unsafe_offset=src0] << UInt64(bit_shift)
    var lo = in_words[unsafe_offset=src1] >> UInt64(64 - bit_shift)
    return hi | lo


@always_inline
def _normalize_shift(shift_bits: Int, total_bits: Int) -> Int:
    var s = shift_bits % total_bits
    if s < 0:
        s += total_bits
    return s


@always_inline
def _row_popcnt(row_ptr: Pointer[UInt64, ImmOrigin], nw: Int) -> UInt64:
    var total: UInt64 = 0
    var w = 0
    while w + HDV_SIMD_WORDS <= nw:
        var v = row_ptr.unsafe_offset(w).unsafe_load[width=HDV_SIMD_WORDS]()
        total += _popcnt_simd4(v)
        w += HDV_SIMD_WORDS
    while w < nw:
        total += _popcnt_scalar(row_ptr[unsafe_offset=w])
        w += 1
    return total


@always_inline
def _hamming_rows(
    a_ptr: Pointer[UInt64, ImmOrigin],
    b_ptr: Pointer[UInt64, ImmOrigin],
    nw: Int,
) -> UInt64:
    var hamming: UInt64 = 0
    var w = 0
    while w + HDV_SIMD_WORDS <= nw:
        var va = a_ptr.unsafe_offset(w).unsafe_load[width=HDV_SIMD_WORDS]()
        var vb = b_ptr.unsafe_offset(w).unsafe_load[width=HDV_SIMD_WORDS]()
        hamming += _popcnt_simd4(va ^ vb)
        w += HDV_SIMD_WORDS
    while w < nw:
        hamming += _popcnt_scalar(a_ptr[unsafe_offset=w] ^ b_ptr[unsafe_offset=w])
        w += 1
    return hamming


@export("hgb_mojo_hdv_holographic_triple_bind")
def hgb_mojo_hdv_holographic_triple_bind(
    subj_words: Pointer[UInt64, ImmOrigin],
    rel_words: Pointer[UInt64, ImmOrigin],
    obj_words: Pointer[UInt64, ImmOrigin],
    out_words: Pointer[UInt64, MutOrigin],
    n_words: Int32,
) abi("C") -> Int32:
    """Binds a non-commutative holographic ontology triple `S ^ perm(R, 13) ^ perm(O, 29)` in SIMD."""
    var nw = Int(n_words)
    if (
        Int(subj_words) == 0
        or Int(rel_words) == 0
        or Int(obj_words) == 0
        or Int(out_words) == 0
        or nw <= 0
    ):
        return -1

    var total_bits = nw * 64
    var s_rel = _normalize_shift(HOLOGRAPHIC_REL_SHIFT, total_bits)
    var s_obj = _normalize_shift(HOLOGRAPHIC_OBJ_SHIFT, total_bits)
    var ws_rel = s_rel // 64
    var bs_rel = s_rel % 64
    var ws_obj = s_obj // 64
    var bs_obj = s_obj % 64

    var i = 0
    while i + HDV_SIMD_WORDS <= nw:
        var vs = subj_words.unsafe_offset(i).unsafe_load[width=HDV_SIMD_WORDS]()
        var vr = SIMD[DType.uint64, HDV_SIMD_WORDS](0)
        var vo = SIMD[DType.uint64, HDV_SIMD_WORDS](0)
        for lane in range(HDV_SIMD_WORDS):
            vr[lane] = _rotated_word_at(rel_words, nw, i + lane, ws_rel, bs_rel)
            vo[lane] = _rotated_word_at(obj_words, nw, i + lane, ws_obj, bs_obj)
        out_words.unsafe_offset(i).unsafe_store[width=HDV_SIMD_WORDS](vs ^ vr ^ vo)
        i += HDV_SIMD_WORDS
    while i < nw:
        var r_w = _rotated_word_at(rel_words, nw, i, ws_rel, bs_rel)
        var o_w = _rotated_word_at(obj_words, nw, i, ws_obj, bs_obj)
        out_words[unsafe_offset=i] = subj_words[unsafe_offset=i] ^ r_w ^ o_w
        i += 1
    return 0


@export("hgb_mojo_hdv_holographic_unbind_object")
def hgb_mojo_hdv_holographic_unbind_object(
    trace_words: Pointer[UInt64, ImmOrigin],
    subj_words: Pointer[UInt64, ImmOrigin],
    rel_words: Pointer[UInt64, ImmOrigin],
    out_obj_words: Pointer[UInt64, MutOrigin],
    n_words: Int32,
) abi("C") -> Int32:
    """Algebraically unbinds `O = perm(T ^ S ^ perm(R, 13), -29)` in O(1) SIMD pass."""
    var nw = Int(n_words)
    if (
        Int(trace_words) == 0
        or Int(subj_words) == 0
        or Int(rel_words) == 0
        or Int(out_obj_words) == 0
        or nw <= 0
    ):
        return -1

    var total_bits = nw * 64
    var s_inv_obj = _normalize_shift(-HOLOGRAPHIC_OBJ_SHIFT, total_bits)
    var s_rel_inv = _normalize_shift(HOLOGRAPHIC_REL_SHIFT - HOLOGRAPHIC_OBJ_SHIFT, total_bits)
    var ws_ts = s_inv_obj // 64
    var bs_ts = s_inv_obj % 64
    var ws_r = s_rel_inv // 64
    var bs_r = s_rel_inv % 64

    var i = 0
    while i + HDV_SIMD_WORDS <= nw:
        var vt = SIMD[DType.uint64, HDV_SIMD_WORDS](0)
        var vs = SIMD[DType.uint64, HDV_SIMD_WORDS](0)
        var vr = SIMD[DType.uint64, HDV_SIMD_WORDS](0)
        for lane in range(HDV_SIMD_WORDS):
            vt[lane] = _rotated_word_at(trace_words, nw, i + lane, ws_ts, bs_ts)
            vs[lane] = _rotated_word_at(subj_words, nw, i + lane, ws_ts, bs_ts)
            vr[lane] = _rotated_word_at(rel_words, nw, i + lane, ws_r, bs_r)
        out_obj_words.unsafe_offset(i).unsafe_store[width=HDV_SIMD_WORDS](vt ^ vs ^ vr)
        i += HDV_SIMD_WORDS
    while i < nw:
        var t_w = _rotated_word_at(trace_words, nw, i, ws_ts, bs_ts)
        var s_w = _rotated_word_at(subj_words, nw, i, ws_ts, bs_ts)
        var r_w = _rotated_word_at(rel_words, nw, i, ws_r, bs_r)
        out_obj_words[unsafe_offset=i] = t_w ^ s_w ^ r_w
        i += 1
    return 0


@export("hgb_mojo_hdv_zeroslop_semantic_prune")
def hgb_mojo_hdv_zeroslop_semantic_prune(
    codebook_words: Pointer[UInt64, ImmOrigin],
    n_entries: Int32,
    n_words: Int32,
    redundancy_sim_threshold: Float32,
    out_keep_mask: Pointer[UInt8, MutOrigin],
    out_representative_idx: Pointer[Int32, MutOrigin],
) abi("C") -> Int32:
    """Detects low-entropy degenerate slop and near-duplicate hypervectors in SIMD POPCNT."""
    var ne = Int(n_entries)
    var nw = Int(n_words)
    if (
        Int(codebook_words) == 0
        or Int(out_keep_mask) == 0
        or Int(out_representative_idx) == 0
        or ne <= 0
        or nw <= 0
    ):
        return -1

    var thresh = redundancy_sim_threshold
    if thresh <= Float32(0.0):
        thresh = Float32(0.90)
    elif thresh > Float32(1.0):
        thresh = Float32(1.0)

    var total_bits = Float32(nw * 64)
    var inv_half_bits: Float32 = Float32(2.0) / total_bits
    var pruned_count: Int32 = 0

    for i in range(ne):
        var row_i = codebook_words.unsafe_offset(i * nw)
        var ones_i = _row_popcnt(row_i, nw)
        var density = Float32(ones_i) / total_bits

        # 1. Evict degenerate low-entropy slop hypervectors (nearly all-zero or all-one)
        if density < Float32(0.05) or density > Float32(0.95):
            out_keep_mask[unsafe_offset=i] = UInt8(0)
            out_representative_idx[unsafe_offset=i] = Int32(-1)
            pruned_count += 1
            continue

        # 2. Scan surviving orthogonal prototypes for semantic redundancy
        var best_rep: Int32 = -1
        var best_sim: Float32 = -2.0
        for j in range(i):
            if out_keep_mask[unsafe_offset=j] == UInt8(0):
                continue
            var row_j = codebook_words.unsafe_offset(j * nw)
            var hamming = _hamming_rows(row_i, row_j, nw)
            var sim = Float32(1.0) - Float32(hamming) * inv_half_bits
            if sim > best_sim:
                best_sim = sim
                best_rep = Int32(j)

        if best_rep >= 0 and best_sim >= thresh:
            out_keep_mask[unsafe_offset=i] = UInt8(0)
            out_representative_idx[unsafe_offset=i] = best_rep
            pruned_count += 1
        else:
            out_keep_mask[unsafe_offset=i] = UInt8(1)
            out_representative_idx[unsafe_offset=i] = Int32(i)

    return pruned_count
