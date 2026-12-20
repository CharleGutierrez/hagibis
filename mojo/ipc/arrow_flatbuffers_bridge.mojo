# ==============================================================================
# arrow_flatbuffers_bridge.mojo - Zero-Copy Arrow C Data & FlatBuffers Bridge
# Project Hagibis - Pillar 1/3: Cross-Language Zero-Copy IPC Kernels
# ==============================================================================
# Exports official Apache Arrow C Data Interface ABI structs (`ArrowSchema`,
# `ArrowArray`) and zero-copy SIMD C-ABI kernels operating directly on Arrow
# `buffers` pointers and `"HGBF"` FlatBuffers binary payloads in POSIX `mmap`:
#   - hgb_mojo_arrow_cosine_batch
#   - hgb_mojo_arrow_int8_dequant_dot
#   - hgb_mojo_flatbuf_verify_and_sum_f32
#   - hgb_mojo_arrow_abi_sizes
# ==============================================================================

from std.atomic import fence, Ordering
from std.memory import Pointer, bitcast
from std.ffi import c_char
from std.math import fma, sqrt

# Mojo 1.2.0 external C-FFI pointer origin alias (non-deprecated Pointer API)
comptime MutExternalOrigin = MutUntrackedOrigin

comptime SIMD_LANES: Int = 8
comptime COSINE_EPSILON: Float32 = 1e-12
comptime ARROW_RING_MAGIC: UInt64 = 0x4847424152494E47 # "HGBARING"
comptime ARROW_MM_RING_MAGIC: UInt64 = 0x4847424D4D524E47 # "HGBMMRNG"
comptime ARROW_RING_HEADER_BYTES: Int = 128
comptime ARROW_RING_SLOT_HEADER_BYTES: Int = 64

comptime MODALITY_VIDEO_RGB_U8: UInt32 = 1
comptime MODALITY_VIDEO_RGBA_U8: UInt32 = 2
comptime MODALITY_AUDIO_PCM_F32: UInt32 = 3

# FlatBuffers `"HGBF"` file identifier bytes
comptime HGBF_B0: UInt8 = 0x48  # 'H'
comptime HGBF_B1: UInt8 = 0x47  # 'G'
comptime HGBF_B2: UInt8 = 0x42  # 'B'
comptime HGBF_B3: UInt8 = 0x46  # 'F'
comptime HGBF_VECTOR_FIELD_VTABLE_OFFSET: Int = 12  # field 4: 4 + 2 * 4


@fieldwise_init
struct ArrowSchema(TrivialRegisterPassable):
    """Official Apache Arrow C Data Interface `ArrowSchema` ABI struct (72 bytes)."""

    var format: Pointer[c_char, MutExternalOrigin]
    var name: Pointer[c_char, MutExternalOrigin]
    var metadata: Pointer[c_char, MutExternalOrigin]
    var flags: Int64
    var n_children: Int64
    var children: Pointer[Pointer[ArrowSchema, MutExternalOrigin], MutExternalOrigin]
    var dictionary: Pointer[ArrowSchema, MutExternalOrigin]
    var release: Pointer[UInt8, MutExternalOrigin]
    var private_data: Pointer[UInt8, MutExternalOrigin]


@fieldwise_init
struct ArrowArray(TrivialRegisterPassable):
    """Official Apache Arrow C Data Interface `ArrowArray` ABI struct (80 bytes)."""

    var length: Int64
    var null_count: Int64
    var offset: Int64
    var n_buffers: Int64
    var n_children: Int64
    var buffers: Pointer[Int, MutExternalOrigin]
    var children: Pointer[Pointer[ArrowArray, MutExternalOrigin], MutExternalOrigin]
    var dictionary: Pointer[ArrowArray, MutExternalOrigin]
    var release: Pointer[UInt8, MutExternalOrigin]
    var private_data: Pointer[UInt8, MutExternalOrigin]


@fieldwise_init
struct _ResolvedF32Buffer(TrivialRegisterPassable):
    var addr: Int
    var err: Int32


@fieldwise_init
struct _ResolvedI8Buffer(TrivialRegisterPassable):
    var addr: Int
    var rows: Int64
    var is_fixed_list: Bool
    var err: Int32


@fieldwise_init
struct _ValidatedRingHeader(TrivialRegisterPassable):
    var cap: Int
    var slot_bytes: Int
    var dim: Int
    var err: Int32


def _validate_arrow_ring_header(
    ring_base: Pointer[UInt8, MutExternalOrigin],
    expected_magic: UInt64,
    min_dim: Int,
    max_dim: Int,
) -> _ValidatedRingHeader:
    if Int(ring_base) == 0 or (Int(ring_base) & 63) != 0:
        return _ValidatedRingHeader(0, 0, 0, -1)
    if _ring_read_u64(ring_base, 0) != expected_magic:
        return _ValidatedRingHeader(0, 0, 0, -2)

    var cap = Int(_read_u32_le(ring_base, 12))
    var slot_bytes = Int(_read_u32_le(ring_base, 16))
    var dim = Int(_read_u32_le(ring_base, 20))
    if cap < 2 or cap > 1048576 or (cap & (cap - 1)) != 0:
        return _ValidatedRingHeader(0, 0, 0, -3)
    if dim < min_dim or dim > max_dim:
        return _ValidatedRingHeader(0, 0, 0, -3)
    var min_slot_bytes = (ARROW_RING_SLOT_HEADER_BYTES + dim * 4 + 63) & (~63)
    if slot_bytes < min_slot_bytes or slot_bytes > 1048576:
        return _ValidatedRingHeader(0, 0, 0, -3)
    return _ValidatedRingHeader(cap, slot_bytes, dim, 0)


@always_inline
def _read_u16_le(buf: Pointer[UInt8, MutExternalOrigin], off: Int) -> UInt16:
    var b0 = UInt16(buf[unsafe_offset=off])
    var b1 = UInt16(buf[unsafe_offset=off + 1])
    return b0 | (b1 << 8)


@always_inline
def _read_u32_le(buf: Pointer[UInt8, MutExternalOrigin], off: Int) -> UInt32:
    var b0 = UInt32(buf[unsafe_offset=off])
    var b1 = UInt32(buf[unsafe_offset=off + 1])
    var b2 = UInt32(buf[unsafe_offset=off + 2])
    var b3 = UInt32(buf[unsafe_offset=off + 3])
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)


@always_inline
def _read_i32_le(buf: Pointer[UInt8, MutExternalOrigin], off: Int) -> Int32:
    return Int32(_read_u32_le(buf, off))


@always_inline
def _read_f32_le_unaligned(buf: Pointer[UInt8, MutExternalOrigin], off: Int) -> Float32:
    var bits = _read_u32_le(buf, off)
    return bitcast[DType.float32](bits)


@always_inline
def _is_finite_f32(val: Float32) -> Bool:
    return (val - val) == 0.0


@always_inline
def _is_valid_utf8_slice(buf: Pointer[UInt8, MutExternalOrigin], start: Int, length: Int) -> Bool:
    var i = 0
    while i < length:
        var b0 = Int(buf[unsafe_offset=start + i])
        if b0 == 0:
            return False
        if b0 < 0x80:
            i += 1
        elif (b0 & 0xE0) == 0xC0:
            if i + 1 >= length or b0 < 0xC2:
                return False
            var b1 = Int(buf[unsafe_offset=start + i + 1])
            if (b1 & 0xC0) != 0x80:
                return False
            i += 2
        elif (b0 & 0xF0) == 0xE0:
            if i + 2 >= length:
                return False
            var b1 = Int(buf[unsafe_offset=start + i + 1])
            var b2 = Int(buf[unsafe_offset=start + i + 2])
            if (b1 & 0xC0) != 0x80 or (b2 & 0xC0) != 0x80:
                return False
            if (b0 == 0xE0 and b1 < 0xA0) or (b0 == 0xED and b1 >= 0xA0):
                return False
            i += 3
        elif (b0 & 0xF8) == 0xF0:
            if i + 3 >= length or b0 > 0xF4:
                return False
            var b1 = Int(buf[unsafe_offset=start + i + 1])
            var b2 = Int(buf[unsafe_offset=start + i + 2])
            var b3 = Int(buf[unsafe_offset=start + i + 3])
            if (b1 & 0xC0) != 0x80 or (b2 & 0xC0) != 0x80 or (b3 & 0xC0) != 0x80:
                return False
            if (b0 == 0xF0 and b1 < 0x90) or (b0 == 0xF4 and b1 > 0x8F):
                return False
            i += 4
        else:
            return False
    return True


@always_inline
def _validity_bitmap_has_nulls(
    bitmap_addr: Int,
    offset: Int64,
    length: Int64,
) -> Bool:
    """Checks Arrow LSB-first validity bitmap across [offset, offset + length)."""
    if bitmap_addr == 0 or length <= 0:
        return False
    var bitmap = Pointer[UInt8, MutExternalOrigin](unsafe_from_address=bitmap_addr)
    var i: Int64 = 0
    while i < length:
        var bit_idx = offset + i
        var byte_idx = Int(bit_idx >> 3)
        var bit_mask = UInt8(1) << UInt8(bit_idx & 7)
        if (bitmap[unsafe_offset=byte_idx] & bit_mask) == 0:
            return True
        i += 1
    return False


@always_inline
def _check_array_non_null(arr: ArrowArray) -> Int32:
    if arr.null_count > 0:
        return -3
    if arr.null_count < 0:
        if arr.n_buffers >= 1 and Int(arr.buffers) != 0:
            var validity_addr = arr.buffers[unsafe_offset=0]
            if validity_addr != 0:
                if _validity_bitmap_has_nulls(validity_addr, arr.offset, arr.length):
                    return -3
    return 0


def _resolve_f32_arrow_buffer(
    arr_ptr: Pointer[ArrowArray, MutExternalOrigin],
    required_elems: Int64,
    expected_dim: Int64,
) -> _ResolvedF32Buffer:
    if Int(arr_ptr) == 0:
        return _ResolvedF32Buffer(0, -1)

    var arr = arr_ptr[]
    if arr.length < 0 or arr.offset < 0:
        return _ResolvedF32Buffer(0, -2)

    var null_rc = _check_array_non_null(arr)
    if null_rc != 0:
        return _ResolvedF32Buffer(0, null_rc)

    if arr.n_children == 0:
        if arr.length < required_elems:
            return _ResolvedF32Buffer(0, -4)
        if arr.n_buffers < 2 or Int(arr.buffers) == 0:
            return _ResolvedF32Buffer(0, -5)
        var data_raw = arr.buffers[unsafe_offset=1]
        if required_elems > 0 and data_raw == 0:
            return _ResolvedF32Buffer(0, -6)
        var addr = data_raw + Int(arr.offset) * 4
        if required_elems > 0 and (addr & 3) != 0:
            return _ResolvedF32Buffer(0, -7)
        return _ResolvedF32Buffer(addr, 0)

    if arr.n_children == 1 and expected_dim > 0:
        if arr.length > (Int64(2147483647) // expected_dim):
            return _ResolvedF32Buffer(0, -4)
        if arr.offset > (Int64(2147483647) // expected_dim):
            return _ResolvedF32Buffer(0, -2)
        if arr.length * expected_dim < required_elems:
            return _ResolvedF32Buffer(0, -4)
        if Int(arr.children) == 0:
            return _ResolvedF32Buffer(0, -5)
        var child_ptr = arr.children[unsafe_offset=0]
        if Int(child_ptr) == 0:
            return _ResolvedF32Buffer(0, -5)
        var child = child_ptr[]
        if child.length < 0 or child.offset < 0:
            return _ResolvedF32Buffer(0, -2)
        var child_null_rc = _check_array_non_null(child)
        if child_null_rc != 0:
            return _ResolvedF32Buffer(0, child_null_rc)
        var base_child_off = arr.offset * expected_dim + child.offset
        if base_child_off < 0 or child.length < (base_child_off + required_elems):
            return _ResolvedF32Buffer(0, -4)
        if child.n_buffers < 2 or Int(child.buffers) == 0:
            return _ResolvedF32Buffer(0, -5)
        var data_raw = child.buffers[unsafe_offset=1]
        if required_elems > 0 and data_raw == 0:
            return _ResolvedF32Buffer(0, -6)
        var elem_offset = Int(base_child_off)
        var addr = data_raw + elem_offset * 4
        if required_elems > 0 and (addr & 3) != 0:
            return _ResolvedF32Buffer(0, -7)
        return _ResolvedF32Buffer(addr, 0)

    return _ResolvedF32Buffer(0, -8)


def _resolve_i8_arrow_buffer(
    arr_ptr: Pointer[ArrowArray, MutExternalOrigin],
    required_elems: Int64,
) -> _ResolvedI8Buffer:
    if Int(arr_ptr) == 0:
        return _ResolvedI8Buffer(0, 0, False, -1)

    var arr = arr_ptr[]
    if arr.length < 0 or arr.offset < 0:
        return _ResolvedI8Buffer(0, 0, False, -2)

    var null_rc = _check_array_non_null(arr)
    if null_rc != 0:
        return _ResolvedI8Buffer(0, 0, False, null_rc)

    if arr.n_children == 0:
        if arr.length < required_elems:
            return _ResolvedI8Buffer(0, 0, False, -4)
        if arr.n_buffers < 2 or Int(arr.buffers) == 0:
            return _ResolvedI8Buffer(0, 0, False, -5)
        var data_raw = arr.buffers[unsafe_offset=1]
        if required_elems > 0 and data_raw == 0:
            return _ResolvedI8Buffer(0, 0, False, -6)
        var addr = data_raw + Int(arr.offset)
        return _ResolvedI8Buffer(addr, 1, False, 0)

    if arr.n_children == 1:
        if arr.length <= 0 or (required_elems > 0 and (required_elems % arr.length) != 0):
            return _ResolvedI8Buffer(0, 0, True, -4)
        var row_dim = required_elems // arr.length
        if row_dim > 0 and arr.offset > (Int64(2147483647) // row_dim):
            return _ResolvedI8Buffer(0, 0, True, -2)
        if Int(arr.children) == 0:
            return _ResolvedI8Buffer(0, 0, True, -5)
        var child_ptr = arr.children[unsafe_offset=0]
        if Int(child_ptr) == 0:
            return _ResolvedI8Buffer(0, 0, True, -5)
        var child = child_ptr[]
        if child.length < 0 or child.offset < 0:
            return _ResolvedI8Buffer(0, 0, True, -2)
        var child_null_rc = _check_array_non_null(child)
        if child_null_rc != 0:
            return _ResolvedI8Buffer(0, 0, True, child_null_rc)
        var base_child_off = arr.offset * row_dim + child.offset
        if base_child_off < 0 or child.length < (base_child_off + required_elems):
            return _ResolvedI8Buffer(0, 0, True, -4)
        if child.n_buffers < 2 or Int(child.buffers) == 0:
            return _ResolvedI8Buffer(0, 0, True, -5)
        var data_raw = child.buffers[unsafe_offset=1]
        if required_elems > 0 and data_raw == 0:
            return _ResolvedI8Buffer(0, 0, True, -6)
        var elem_offset = Int(base_child_off)
        var addr = data_raw + elem_offset
        return _ResolvedI8Buffer(addr, arr.length, True, 0)

    return _ResolvedI8Buffer(0, 0, False, -8)


@export("hgb_mojo_arrow_abi_sizes")
def hgb_mojo_arrow_abi_sizes(
    out_schema_bytes: Pointer[Int32, MutExternalOrigin],
    out_array_bytes: Pointer[Int32, MutExternalOrigin],
) abi("C") -> Int32:
    """Exports sizeof(ArrowSchema) and sizeof(ArrowArray) for ABI parity checks."""
    if Int(out_schema_bytes) == 0 or Int(out_array_bytes) == 0:
        return -1
    out_schema_bytes[] = Int32(72)
    out_array_bytes[] = Int32(80)
    return 0


@export("hgb_mojo_arrow_cosine_batch")
def hgb_mojo_arrow_cosine_batch(
    query_array: Pointer[ArrowArray, MutExternalOrigin],
    keys_array: Pointer[ArrowArray, MutExternalOrigin],
    out_scores: Pointer[Float32, MutExternalOrigin],
    num_rows: Int32,
    dim: Int32,
) abi("C") -> Int32:
    """Zero-copy batch cosine similarity directly over Arrow C Data `ArrowArray` buffers.

    Supports both flat `Float32` Arrow arrays and `FixedSizeList<Float32, dim>` arrays.
    Validates `null_count`, `offset`, `length`, and `buffers` pointers without copying.
    Returns `num_rows` on success, or negative status code on validation failure.
    """
    if num_rows < 0 or dim <= 0:
        return -1
    if Int64(num_rows) * Int64(dim) > Int64(2147483647):
        return -1
    if num_rows > 0 and Int(out_scores) == 0:
        return -1

    var d = Int(dim)
    var rows = Int(num_rows)

    var q_res = _resolve_f32_arrow_buffer(query_array, Int64(d), Int64(d))
    if q_res.err != 0:
        return q_res.err

    var k_res = _resolve_f32_arrow_buffer(keys_array, Int64(rows) * Int64(d), Int64(d))
    if k_res.err != 0:
        return k_res.err

    if rows == 0:
        return 0
    if q_res.addr == 0 or k_res.addr == 0:
        return -6

    var q_ptr = Pointer[Float32, MutExternalOrigin](unsafe_from_address=q_res.addr)
    var k_ptr = Pointer[Float32, MutExternalOrigin](unsafe_from_address=k_res.addr)

    # Pre-compute query L2 norm once in 8-wide SIMD
    var q_norm_acc = SIMD[DType.float32, SIMD_LANES](0.0)
    var i = 0
    while i + SIMD_LANES <= d:
        var qv = q_ptr.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        q_norm_acc += qv * qv
        i += SIMD_LANES
    var q_norm_sq: Float32 = q_norm_acc.reduce_add()
    while i < d:
        var qs = q_ptr[unsafe_offset=i]
        q_norm_sq += qs * qs
        i += 1
    var q_norm = sqrt(q_norm_sq)
    if (q_norm - q_norm) != 0.0:
        return -9

    for r in range(rows):
        var k_row = k_ptr.unsafe_offset(r * d)
        var dot_acc = SIMD[DType.float32, SIMD_LANES](0.0)
        var k_norm_acc = SIMD[DType.float32, SIMD_LANES](0.0)

        var j = 0
        while j + SIMD_LANES <= d:
            var qv = q_ptr.unsafe_offset(j).unsafe_load[width=SIMD_LANES]()
            var kv = k_row.unsafe_offset(j).unsafe_load[width=SIMD_LANES]()
            dot_acc += qv * kv
            k_norm_acc += kv * kv
            j += SIMD_LANES

        var dot: Float32 = dot_acc.reduce_add()
        var k_norm_sq: Float32 = k_norm_acc.reduce_add()
        while j < d:
            var qs = q_ptr[unsafe_offset=j]
            var ks = k_row[unsafe_offset=j]
            dot += qs * ks
            k_norm_sq += ks * ks
            j += 1

        var k_norm = sqrt(k_norm_sq)
        if (k_norm - k_norm) != 0.0 or (dot - dot) != 0.0:
            return -9
        var denom = q_norm * k_norm
        var score: Float32 = 0.0
        if denom > COSINE_EPSILON:
            score = dot / denom
            if score > 1.0:
                score = 1.0
            elif score < -1.0:
                score = -1.0
        out_scores[unsafe_offset=r] = score

    return Int32(rows)


@always_inline
def _ptr_is_aligned(addr: Int, align_bytes: Int) -> Bool:
    return addr != 0 and (addr & (align_bytes - 1)) == 0


@always_inline
def _ring_check_push_state(
    ring_base: Pointer[UInt8, MutExternalOrigin],
    cap: Int,
    slot_bytes: Int,
    dim: Int,
) -> Int32:
    var min_slot = (ARROW_RING_SLOT_HEADER_BYTES + dim * 4 + 63) & (~63)
    if dim <= 0 or slot_bytes < min_slot:
        return -5
    var head = _ring_read_u64(ring_base, 64)
    fence[Ordering.ACQUIRE]()
    var tail = _ring_read_u64(ring_base, 96)
    if head < tail:
        return -12
    if head - tail >= UInt64(cap):
        _ring_write_u64(ring_base, 72, _ring_read_u64(ring_base, 72) + 1)
        return -8
    return 0


@export("hgb_mojo_arrow_int8_dequant_dot")
def hgb_mojo_arrow_int8_dequant_dot(
    weights_array: Pointer[ArrowArray, MutExternalOrigin],
    scales_ptr: Pointer[Float32, MutExternalOrigin],
    input_ptr: Pointer[Float32, MutExternalOrigin],
    out_val: Pointer[Float64, MutExternalOrigin],
    len: Int32,
) abi("C") -> Int32:
    """Zero-copy INT8 dequantized dot product over an Arrow C Data `ArrowArray`.

    - For flat `Int8` `ArrowArray` (`n_children == 0`), `scales_ptr` supplies `len`
      per-element scales: sum_i (Float64(w[i]) * Float64(scales[i]) * Float64(input[i])).
    - For `FixedSizeList<Int8, row_dim>` (`n_children == 1`), `scales_ptr` supplies
      `weights_array.length` per-row scales applied to each contiguous row slice.
    """
    if len < 0 or Int(out_val) == 0:
        return -1
    if not _ptr_is_aligned(Int(out_val), 8):
        return -14

    var n = Int(len)
    var w_res = _resolve_i8_arrow_buffer(weights_array, Int64(n))
    if w_res.err != 0:
        return w_res.err

    if n == 0:
        out_val[] = 0.0
        return 0

    if w_res.addr == 0 or Int(scales_ptr) == 0 or Int(input_ptr) == 0:
        return -6
    if not _ptr_is_aligned(Int(scales_ptr), 4) or not _ptr_is_aligned(Int(input_ptr), 4):
        return -14

    var w_ptr = Pointer[Int8, MutExternalOrigin](unsafe_from_address=w_res.addr)
    var total_acc: Float64 = 0.0

    if not w_res.is_fixed_list:
        var acc_simd = SIMD[DType.float64, SIMD_LANES](0.0)
        var i = 0
        while i + SIMD_LANES <= n:
            var wv = w_ptr.unsafe_offset(i).unsafe_load[width=SIMD_LANES]().cast[DType.float32]()
            var sv = scales_ptr.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
            var xv = input_ptr.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
            acc_simd += (wv * sv * xv).cast[DType.float64]()
            i += SIMD_LANES
        total_acc = acc_simd.reduce_add()
        while i < n:
            total_acc += (
                Float64(w_ptr[unsafe_offset=i])
                * Float64(scales_ptr[unsafe_offset=i])
                * Float64(input_ptr[unsafe_offset=i])
            )
            i += 1
    else:
        var rows = Int(w_res.rows)
        if rows <= 0 or (n % rows) != 0:
            return -5
        var row_dim = n // rows
        for r in range(rows):
            var row_scale = Float64(scales_ptr[unsafe_offset=r])
            var w_row = w_ptr.unsafe_offset(r * row_dim)
            var x_row = input_ptr.unsafe_offset(r * row_dim)
            var row_acc = SIMD[DType.float64, SIMD_LANES](0.0)
            var j = 0
            while j + SIMD_LANES <= row_dim:
                var wv = w_row.unsafe_offset(j).unsafe_load[width=SIMD_LANES]().cast[DType.float32]()
                var xv = x_row.unsafe_offset(j).unsafe_load[width=SIMD_LANES]()
                row_acc += (wv * xv).cast[DType.float64]()
                j += SIMD_LANES
            var row_dot = row_acc.reduce_add()
            while j < row_dim:
                row_dot += Float64(w_row[unsafe_offset=j]) * Float64(x_row[unsafe_offset=j])
                j += 1
            total_acc += row_dot * row_scale

    if (total_acc - total_acc) != 0.0:
        return -9
    out_val[] = total_acc
    return Int32(n)


@export("hgb_mojo_flatbuf_verify_and_sum_f32")
def hgb_mojo_flatbuf_verify_and_sum_f32(
    buf: Pointer[UInt8, MutExternalOrigin],
    buf_len: Int32,
    out_sum: Pointer[Float64, MutExternalOrigin],
) abi("C") -> Int32:
    """Strictly verifies `"HGBF"` FlatBuffers root/vtable/vector bounds and sums Float32 field 4 in SIMD.

    Supports both positive and negative `i32` vtable `soffset`, enforces vtable/table
    non-overlap, alignment, and buffer bounds before touching the vector payload.
    Returns element count (>= 0) on success, or negative error code on corruption/truncation.
    """
    if Int(buf) == 0 or Int(out_sum) == 0 or buf_len < 12:
        return -1

    var n = Int64(buf_len)

    # Verify FlatBuffers 4-byte file identifier "HGBF" at bytes [4..8)
    if (
        buf[unsafe_offset=4] != HGBF_B0
        or buf[unsafe_offset=5] != HGBF_B1
        or buf[unsafe_offset=6] != HGBF_B2
        or buf[unsafe_offset=7] != HGBF_B3
    ):
        return -2

    # Root table uoffset32
    var root_off = Int64(_read_u32_le(buf, 0))
    if root_off < 8 or root_off + 4 > n or (root_off & 3) != 0:
        return -3

    # Signed i32 vtable soffset: vtable_pos = root_off - vtable_soff
    var vtable_soff = Int64(_read_i32_le(buf, Int(root_off)))
    if vtable_soff == 0:
        return -4

    var vtable_pos = root_off - vtable_soff
    if vtable_pos < 8 or vtable_pos + 4 > n or (vtable_pos & 1) != 0:
        return -5

    var vtable_len = Int64(_read_u16_le(buf, Int(vtable_pos)))
    var table_len = Int64(_read_u16_le(buf, Int(vtable_pos) + 2))
    if vtable_len < 4 or (vtable_len & 1) != 0 or vtable_pos + vtable_len > n:
        return -6
    if table_len < 4 or root_off + table_len > n:
        return -7

    # VTable must not overlap the table body
    if not (vtable_pos + vtable_len <= root_off or vtable_pos >= root_off + table_len):
        return -8

    # Verify every field entry in the vtable points inside [4, table_len) or is 0
    var slot_off: Int64 = 4
    while slot_off < vtable_len:
        var f_off = Int64(_read_u16_le(buf, Int(vtable_pos + slot_off)))
        if f_off != 0 and (f_off < 4 or f_off >= table_len):
            return -9
        slot_off += 2

    # Verify required primary string field 0 (`symbol_name` / `layer_name` / `span_name`)
    if vtable_len > 4:
        var s0_off = Int64(_read_u16_le(buf, Int(vtable_pos) + 4))
        if s0_off != 0:
            if s0_off < 4 or s0_off + 4 > table_len:
                return -14
            var s0_fpos = root_off + s0_off
            var s0_rel = Int64(_read_u32_le(buf, Int(s0_fpos)))
            if s0_rel < 4:
                return -15
            var s0_pos = s0_fpos + s0_rel
            if s0_pos + 4 > n or (s0_pos & 3) != 0:
                return -16
            var s0_len = Int64(_read_u32_le(buf, Int(s0_pos)))
            var s0_end = s0_pos + 4 + s0_len + 1
            if s0_len < 0 or s0_end > n or buf[unsafe_offset=Int(s0_pos + 4 + s0_len)] != 0:
                return -17
            if not _is_valid_utf8_slice(buf, Int(s0_pos + 4), Int(s0_len)):
                return -17

    # In `AstVectorEnvelope` (8 fields => vtable_len == 20), field 1 is `file_path` string
    if vtable_len >= 20:
        var s1_off = Int64(_read_u16_le(buf, Int(vtable_pos) + 6))
        if s1_off != 0:
            if s1_off < 4 or s1_off + 4 > table_len:
                return -18
            var s1_fpos = root_off + s1_off
            var s1_rel = Int64(_read_u32_le(buf, Int(s1_fpos)))
            if s1_rel < 4:
                return -19
            var s1_pos = s1_fpos + s1_rel
            if s1_pos + 4 > n or (s1_pos & 3) != 0:
                return -20
            var s1_len = Int64(_read_u32_le(buf, Int(s1_pos)))
            var s1_end = s1_pos + 4 + s1_len + 1
            if s1_len < 0 or s1_end > n or buf[unsafe_offset=Int(s1_pos + 4 + s1_len)] != 0:
                return -21
            if not _is_valid_utf8_slice(buf, Int(s1_pos + 4), Int(s1_len)):
                return -21

    # Field 4 (vtable byte offset 12) holds the [Float32] vector across AstVectorEnvelope /
    # TensorWeightFrame / TelemetryFrame
    if not _ptr_is_aligned(Int(out_sum), 8):
        return -14
    if vtable_len <= Int64(HGBF_VECTOR_FIELD_VTABLE_OFFSET):
        out_sum[] = 0.0
        return 0

    var vec_field_off = Int64(_read_u16_le(buf, Int(vtable_pos) + HGBF_VECTOR_FIELD_VTABLE_OFFSET))
    if vec_field_off == 0:
        out_sum[] = 0.0
        return 0
    if vec_field_off < 4 or vec_field_off + 4 > table_len:
        return -10

    var field_pos = root_off + vec_field_off
    var vec_rel = Int64(_read_u32_le(buf, Int(field_pos)))
    if vec_rel < 4:
        return -11

    var vec_pos = field_pos + vec_rel
    if vec_pos + 4 > n or (vec_pos & 3) != 0:
        return -12

    var vec_len = Int64(_read_u32_le(buf, Int(vec_pos)))
    if vec_len < 0 or vec_len > 16777216:
        return -13
    var data_pos = vec_pos + 4
    var byte_len = vec_len * 4
    if data_pos + byte_len > n:
        return -13

    var count = Int(vec_len)
    if count == 0:
        out_sum[] = 0.0
        return 0

    var data_addr = Int(buf) + Int(data_pos)
    var total_sum: Float64 = 0.0

    if (data_addr & 3) == 0:
        var f32_ptr = Pointer[Float32, MutExternalOrigin](unsafe_from_address=data_addr)
        var acc_simd = SIMD[DType.float64, SIMD_LANES](0.0)
        var i = 0
        while i + SIMD_LANES <= count:
            var v = f32_ptr.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
            acc_simd += v.cast[DType.float64]()
            i += SIMD_LANES
        total_sum = acc_simd.reduce_add()
        while i < count:
            total_sum += Float64(f32_ptr[unsafe_offset=i])
            i += 1
    else:
        var byte_off = Int(data_pos)
        for _ in range(count):
            total_sum += Float64(_read_f32_le_unaligned(buf, byte_off))
            byte_off += 4

    if (total_sum - total_sum) != 0.0:
        return -22
    out_sum[] = total_sum
    return Int32(count)


@always_inline
def _ring_read_u64(base: Pointer[UInt8, MutExternalOrigin], off: Int) -> UInt64:
    return Pointer[UInt64, MutExternalOrigin](unsafe_from_address=Int(base) + off)[]


@always_inline
def _ring_write_u64(base: Pointer[UInt8, MutExternalOrigin], off: Int, val: UInt64) -> None:
    Pointer[UInt64, MutExternalOrigin](unsafe_from_address=Int(base) + off)[] = val


@always_inline
def _ring_write_u32(base: Pointer[UInt8, MutExternalOrigin], off: Int, val: UInt32) -> None:
    Pointer[UInt32, MutExternalOrigin](unsafe_from_address=Int(base) + off)[] = val


@always_inline
def _ring_fnv1a_f32_checksum(ptr: Pointer[Float32, MutExternalOrigin], dim: Int) -> UInt32:
    var h: UInt32 = 0x811C9DC5
    for i in range(dim):
        var bits = UInt32(SIMD[DType.float32, 1](ptr[unsafe_offset=i]).to_bits())
        h = (h ^ bits) * UInt32(0x01000193)
    return h


@export("hgb_mojo_arrow_ring_init")
def hgb_mojo_arrow_ring_init(
    ring_base: Pointer[UInt8, MutExternalOrigin],
    total_bytes: Int64,
    capacity_slots: Int32,
    element_dim: Int32,
) abi("C") -> Int32:
    """Initializes a zero-copy, cache-line padded Apache Arrow IPC SPSC ring buffer."""
    if Int(ring_base) == 0 or (Int(ring_base) & 63) != 0:
        return -1
    if capacity_slots < 2 or (capacity_slots & (capacity_slots - 1)) != 0:
        return -2
    if element_dim <= 0 or element_dim > 65536:
        return -3

    var raw_slot = ARROW_RING_SLOT_HEADER_BYTES + Int(element_dim) * 4
    var slot_bytes = (raw_slot + 63) & (~63)
    var need_bytes = Int64(ARROW_RING_HEADER_BYTES) + Int64(capacity_slots) * Int64(slot_bytes)
    if total_bytes < need_bytes:
        return -4

    for i in range(ARROW_RING_HEADER_BYTES):
        ring_base[unsafe_offset=i] = 0

    _ring_write_u64(ring_base, 0, ARROW_RING_MAGIC)
    _ring_write_u32(ring_base, 8, UInt32(2))
    _ring_write_u32(ring_base, 12, UInt32(capacity_slots))
    _ring_write_u32(ring_base, 16, UInt32(slot_bytes))
    _ring_write_u32(ring_base, 20, UInt32(element_dim))
    fence[Ordering.RELEASE]()
    return Int32(need_bytes)


@export("hgb_mojo_arrow_ring_push_f32")
def hgb_mojo_arrow_ring_push_f32(
    ring_base: Pointer[UInt8, MutExternalOrigin],
    src_array: Pointer[ArrowArray, MutExternalOrigin],
    seq: UInt64,
) abi("C") -> Int32:
    """Locklessly pushes a Float32 Apache Arrow `ArrowArray` vector into the SPSC ring."""
    var hdr = _validate_arrow_ring_header(ring_base, ARROW_RING_MAGIC, 1, 65536)
    if hdr.err != 0:
        return hdr.err
    var cap = hdr.cap
    var slot_bytes = hdr.slot_bytes
    var elem_dim = hdr.dim

    var s_res = _resolve_f32_arrow_buffer(src_array, Int64(elem_dim), Int64(elem_dim))
    if s_res.err != 0:
        return s_res.err
    if s_res.addr == 0:
        return -6
    if not _ptr_is_aligned(s_res.addr, 4):
        return -14

    var push_rc = _ring_check_push_state(ring_base, cap, slot_bytes, elem_dim)
    if push_rc != 0:
        return push_rc
    var head = _ring_read_u64(ring_base, 64)

    var slot_idx = Int(head & UInt64(cap - 1))
    var slot_addr = Int(ring_base) + ARROW_RING_HEADER_BYTES + slot_idx * slot_bytes
    var slot_u8 = Pointer[UInt8, MutExternalOrigin](unsafe_from_address=slot_addr)
    var src_f32 = Pointer[Float32, MutExternalOrigin](unsafe_from_address=s_res.addr)
    var dst_f32 = Pointer[Float32, MutExternalOrigin](
        unsafe_from_address=slot_addr + ARROW_RING_SLOT_HEADER_BYTES
    )

    var step2 = SIMD_LANES * 2
    var i = 0
    while i + step2 <= elem_dim:
        var chunk0 = src_f32.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        var chunk1 = src_f32.unsafe_offset(i + SIMD_LANES).unsafe_load[width=SIMD_LANES]()
        dst_f32.unsafe_offset(i).unsafe_store[width=SIMD_LANES](chunk0)
        dst_f32.unsafe_offset(i + SIMD_LANES).unsafe_store[width=SIMD_LANES](chunk1)
        i += step2
    while i + SIMD_LANES <= elem_dim:
        var chunk = src_f32.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        dst_f32.unsafe_offset(i).unsafe_store[width=SIMD_LANES](chunk)
        i += SIMD_LANES
    while i < elem_dim:
        dst_f32[unsafe_offset=i] = src_f32[unsafe_offset=i]
        i += 1

    var ck = _ring_fnv1a_f32_checksum(dst_f32, elem_dim)
    _ring_write_u32(slot_u8, 0, UInt32(elem_dim))
    _ring_write_u32(slot_u8, 4, UInt32(elem_dim * 4))
    _ring_write_u32(slot_u8, 8, ck)
    _ring_write_u32(slot_u8, 12, UInt32(1))
    _ring_write_u64(slot_u8, 16, seq)

    fence[Ordering.RELEASE]()
    _ring_write_u64(ring_base, 64, head + 1)
    return 0


@export("hgb_mojo_arrow_ring_pop_cosine")
def hgb_mojo_arrow_ring_pop_cosine(
    ring_base: Pointer[UInt8, MutExternalOrigin],
    query_array: Pointer[ArrowArray, MutExternalOrigin],
    out_scores: Pointer[Float32, MutExternalOrigin],
    out_seqs: Pointer[UInt64, MutExternalOrigin],
    max_items: Int32,
) abi("C") -> Int32:
    """Locklessly consumes Arrow vectors from the SPSC ring and computes SIMD cosine scores."""
    if Int(out_scores) == 0 or max_items <= 0:
        return -1
    if not _ptr_is_aligned(Int(out_scores), 4):
        return -14
    if Int(out_seqs) != 0 and not _ptr_is_aligned(Int(out_seqs), 8):
        return -14
    var hdr = _validate_arrow_ring_header(ring_base, ARROW_RING_MAGIC, 1, 65536)
    if hdr.err != 0:
        return hdr.err
    var cap = hdr.cap
    var slot_bytes = hdr.slot_bytes
    var elem_dim = hdr.dim
    var min_slot = (ARROW_RING_SLOT_HEADER_BYTES + elem_dim * 4 + 63) & (~63)
    if slot_bytes < min_slot:
        return -5

    var q_res = _resolve_f32_arrow_buffer(query_array, Int64(elem_dim), Int64(elem_dim))
    if q_res.err != 0:
        return q_res.err
    if q_res.addr == 0:
        return -6
    if not _ptr_is_aligned(q_res.addr, 4):
        return -14

    var q_ptr = Pointer[Float32, MutExternalOrigin](unsafe_from_address=q_res.addr)
    var q_norm_acc = SIMD[DType.float32, SIMD_LANES](0.0)
    var i = 0
    while i + SIMD_LANES <= elem_dim:
        var qv = q_ptr.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        q_norm_acc += qv * qv
        i += SIMD_LANES
    var q_norm_sq: Float32 = q_norm_acc.reduce_add()
    while i < elem_dim:
        var qs = q_ptr[unsafe_offset=i]
        q_norm_sq += qs * qs
        i += 1
    var q_norm = sqrt(q_norm_sq)
    if (q_norm - q_norm) != 0.0:
        return -9

    fence[Ordering.ACQUIRE]()
    var head = _ring_read_u64(ring_base, 64)
    var tail = _ring_read_u64(ring_base, 96)
    if head <= tail:
        return 0
    var diff_u64 = head - tail
    if diff_u64 > UInt64(cap):
        return -12

    var avail = Int(diff_u64)
    var to_pop = avail if avail < Int(max_items) else Int(max_items)
    var popped = 0

    for k in range(to_pop):
        var slot_idx = Int((tail + UInt64(k)) & UInt64(cap - 1))
        var slot_addr = Int(ring_base) + ARROW_RING_HEADER_BYTES + slot_idx * slot_bytes
        var slot_u8 = Pointer[UInt8, MutExternalOrigin](unsafe_from_address=slot_addr)
        var slot_dim = Int(_read_u32_le(slot_u8, 0))
        var stored_ck = _read_u32_le(slot_u8, 8)
        var seq = _ring_read_u64(slot_u8, 16)
        if slot_dim != elem_dim:
            return -10

        var v_ptr = Pointer[Float32, MutExternalOrigin](
            unsafe_from_address=slot_addr + ARROW_RING_SLOT_HEADER_BYTES
        )
        if _ring_fnv1a_f32_checksum(v_ptr, elem_dim) != stored_ck:
            return -11

        var dot_v0 = SIMD[DType.float32, SIMD_LANES](0.0)
        var dot_v1 = SIMD[DType.float32, SIMD_LANES](0.0)
        var v_norm0 = SIMD[DType.float32, SIMD_LANES](0.0)
        var v_norm1 = SIMD[DType.float32, SIMD_LANES](0.0)
        var step2 = SIMD_LANES * 2
        var j = 0
        while j + step2 <= elem_dim:
            var qv0 = q_ptr.unsafe_offset(j).unsafe_load[width=SIMD_LANES]()
            var vv0 = v_ptr.unsafe_offset(j).unsafe_load[width=SIMD_LANES]()
            var qv1 = q_ptr.unsafe_offset(j + SIMD_LANES).unsafe_load[width=SIMD_LANES]()
            var vv1 = v_ptr.unsafe_offset(j + SIMD_LANES).unsafe_load[width=SIMD_LANES]()
            dot_v0 = fma(qv0, vv0, dot_v0)
            dot_v1 = fma(qv1, vv1, dot_v1)
            v_norm0 = fma(vv0, vv0, v_norm0)
            v_norm1 = fma(vv1, vv1, v_norm1)
            j += step2
        while j + SIMD_LANES <= elem_dim:
            var qv = q_ptr.unsafe_offset(j).unsafe_load[width=SIMD_LANES]()
            var vv = v_ptr.unsafe_offset(j).unsafe_load[width=SIMD_LANES]()
            dot_v0 = fma(qv, vv, dot_v0)
            v_norm0 = fma(vv, vv, v_norm0)
            j += SIMD_LANES
        var dot: Float32 = (dot_v0 + dot_v1).reduce_add()
        var v_norm_sq: Float32 = (v_norm0 + v_norm1).reduce_add()
        while j < elem_dim:
            var qs = q_ptr[unsafe_offset=j]
            var vs = v_ptr[unsafe_offset=j]
            dot += qs * vs
            v_norm_sq += vs * vs
            j += 1

        var v_norm = sqrt(v_norm_sq)
        if (v_norm - v_norm) != 0.0:
            return -9
        if (v_norm - v_norm) != 0.0 or (dot - dot) != 0.0:
            return -9
        var denom = q_norm * v_norm
        var score: Float32 = 0.0
        if denom > COSINE_EPSILON:
            score = dot / denom
            if score > 1.0:
                score = 1.0
            elif score < -1.0:
                score = -1.0
        out_scores[unsafe_offset=k] = score
        if Int(out_seqs) != 0:
            out_seqs[unsafe_offset=k] = seq
        popped += 1

    fence[Ordering.RELEASE]()
    var total_consumed = _ring_read_u64(ring_base, 104) + UInt64(popped)
    _ring_write_u64(ring_base, 104, total_consumed)
    _ring_write_u64(ring_base, 96, tail + UInt64(popped))
    return Int32(popped)


@always_inline
def _mm_l2_normalize_and_commit(
    ring_base: Pointer[UInt8, MutExternalOrigin],
    head: UInt64,
    slot_u8: Pointer[UInt8, MutExternalOrigin],
    dst_f32: Pointer[Float32, MutExternalOrigin],
    out_dim: Int,
    modality: UInt32,
    width_or_samples: Int32,
    height_or_channels: Int32,
    energy_val: Float32,
    seq: UInt64,
) -> Int32:
    """L2-normalizes the projected feature vector in-place using SIMD and commits slot metadata."""
    var acc_sq = SIMD[DType.float32, SIMD_LANES](0.0)
    var i = 0
    while i + SIMD_LANES <= out_dim:
        var v = dst_f32.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        acc_sq = fma(v, v, acc_sq)
        i += SIMD_LANES
    var norm_sq: Float32 = acc_sq.reduce_add()
    while i < out_dim:
        var s = dst_f32[unsafe_offset=i]
        norm_sq += s * s
        i += 1

    if norm_sq > COSINE_EPSILON:
        var inv_norm = Float32(1.0) / sqrt(norm_sq)
        var inv_vec = SIMD[DType.float32, SIMD_LANES](inv_norm)
        i = 0
        while i + SIMD_LANES <= out_dim:
            var v = dst_f32.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
            dst_f32.unsafe_offset(i).unsafe_store[width=SIMD_LANES](v * inv_vec)
            i += SIMD_LANES
        while i < out_dim:
            dst_f32[unsafe_offset=i] = dst_f32[unsafe_offset=i] * inv_norm
            i += 1

    var ck = _ring_fnv1a_f32_checksum(dst_f32, out_dim)
    var energy_bits = UInt32(SIMD[DType.float32, 1](energy_val).to_bits())
    _ring_write_u32(slot_u8, 0, modality)
    _ring_write_u32(slot_u8, 4, UInt32(out_dim))
    _ring_write_u32(slot_u8, 8, ck)
    _ring_write_u32(slot_u8, 12, UInt32(width_or_samples))
    _ring_write_u64(slot_u8, 16, seq)
    _ring_write_u32(slot_u8, 24, UInt32(height_or_channels))
    _ring_write_u32(slot_u8, 28, energy_bits)

    fence[Ordering.RELEASE]()
    _ring_write_u64(ring_base, 64, head + 1)
    return 0


@export("hgb_mojo_arrow_multimodal_ring_init")
def hgb_mojo_arrow_multimodal_ring_init(
    ring_base: Pointer[UInt8, MutExternalOrigin],
    total_bytes: Int64,
    capacity_slots: Int32,
    output_dim: Int32,
) abi("C") -> Int32:
    """Initializes a zero-copy cacheline-aligned multi-modal Arrow IPC SPSC ring buffer."""
    if Int(ring_base) == 0 or (Int(ring_base) & 63) != 0:
        return -1
    if capacity_slots < 2 or (capacity_slots & (capacity_slots - 1)) != 0:
        return -2
    if output_dim < 8 or output_dim > 4096:
        return -3

    var raw_slot = ARROW_RING_SLOT_HEADER_BYTES + Int(output_dim) * 4
    var slot_bytes = (raw_slot + 63) & (~63)
    var need_bytes = Int64(ARROW_RING_HEADER_BYTES) + Int64(capacity_slots) * Int64(slot_bytes)
    if total_bytes < need_bytes:
        return -4

    for i in range(ARROW_RING_HEADER_BYTES):
        ring_base[unsafe_offset=i] = 0

    _ring_write_u64(ring_base, 0, ARROW_MM_RING_MAGIC)
    _ring_write_u32(ring_base, 8, UInt32(1))
    _ring_write_u32(ring_base, 12, UInt32(capacity_slots))
    _ring_write_u32(ring_base, 16, UInt32(slot_bytes))
    _ring_write_u32(ring_base, 20, UInt32(output_dim))
    fence[Ordering.RELEASE]()
    return Int32(need_bytes)


@export("hgb_mojo_arrow_multimodal_push_video_u8")
def hgb_mojo_arrow_multimodal_push_video_u8(
    ring_base: Pointer[UInt8, MutExternalOrigin],
    pixel_array: Pointer[ArrowArray, MutExternalOrigin],
    width: Int32,
    height: Int32,
    channels: Int32,
    seq: UInt64,
) abi("C") -> Int32:
    """Zero-copy projects host RGB/RGBA video Arrow pixel buffers into normalized NPU ring vectors."""
    if width <= 0 or height <= 0 or (channels != 3 and channels != 4):
        return -3
    var pixel_count = Int64(width) * Int64(height)
    if pixel_count <= 0 or pixel_count > 67108864:
        return -3
    var hdr = _validate_arrow_ring_header(ring_base, ARROW_MM_RING_MAGIC, 8, 4096)
    if hdr.err != 0:
        return hdr.err
    var cap = hdr.cap
    var slot_bytes = hdr.slot_bytes
    var out_dim = hdr.dim
    var byte_len = pixel_count * Int64(channels)
    var buf_res = _resolve_i8_arrow_buffer(pixel_array, byte_len)
    if buf_res.err != 0:
        return buf_res.err
    if buf_res.addr == 0:
        return -6

    var push_rc = _ring_check_push_state(ring_base, cap, slot_bytes, out_dim)
    if push_rc != 0:
        return push_rc
    var head = _ring_read_u64(ring_base, 64)

    var slot_idx = Int(head & UInt64(cap - 1))
    var slot_addr = Int(ring_base) + ARROW_RING_HEADER_BYTES + slot_idx * slot_bytes
    var slot_u8 = Pointer[UInt8, MutExternalOrigin](unsafe_from_address=slot_addr)
    var dst_f32 = Pointer[Float32, MutExternalOrigin](
        unsafe_from_address=slot_addr + ARROW_RING_SLOT_HEADER_BYTES
    )
    var px_u8 = Pointer[UInt8, MutExternalOrigin](unsafe_from_address=buf_res.addr)

    var d = 0
    while d + SIMD_LANES <= out_dim:
        dst_f32.unsafe_offset(d).unsafe_store[width=SIMD_LANES](SIMD[DType.float32, SIMD_LANES](0.0))
        d += SIMD_LANES
    while d < out_dim:
        dst_f32[unsafe_offset=d] = 0.0
        d += 1

    var n_px = Int(pixel_count)
    var ch = Int(channels)
    var total_luma: Float32 = 0.0
    var scale = Float32(1.0 / 255.0)
    # Deterministic spatial binning directly in-place without heap allocation
    for p_idx in range(n_px):
        var off = p_idx * ch
        var r = Float32(px_u8[unsafe_offset=off]) * scale
        var g = Float32(px_u8[unsafe_offset=off + 1]) * scale
        var b = Float32(px_u8[unsafe_offset=off + 2]) * scale
        var luma: Float32 = 0.299 * r + 0.587 * g + 0.114 * b
        total_luma += luma
        var bin_base = (p_idx * out_dim) // n_px
        var r_bin = bin_base % out_dim
        var g_bin = (bin_base + 1) % out_dim
        var b_bin = (bin_base + 2) % out_dim
        dst_f32[unsafe_offset=r_bin] = dst_f32[unsafe_offset=r_bin] + r
        dst_f32[unsafe_offset=g_bin] = dst_f32[unsafe_offset=g_bin] + g
        dst_f32[unsafe_offset=b_bin] = dst_f32[unsafe_offset=b_bin] + b

    var avg_luma = total_luma / Float32(n_px)
    var modality = MODALITY_VIDEO_RGB_U8 if ch == 3 else MODALITY_VIDEO_RGBA_U8
    return _mm_l2_normalize_and_commit(
        ring_base,
        head,
        slot_u8,
        dst_f32,
        out_dim,
        modality,
        width,
        height,
        avg_luma,
        seq,
    )


@export("hgb_mojo_arrow_multimodal_push_audio_f32")
def hgb_mojo_arrow_multimodal_push_audio_f32(
    ring_base: Pointer[UInt8, MutExternalOrigin],
    pcm_array: Pointer[ArrowArray, MutExternalOrigin],
    num_samples: Int32,
    channels: Int32,
    seq: UInt64,
) abi("C") -> Int32:
    """Zero-copy projects host Float32 PCM Arrow buffers into normalized NPU spectral-envelope vectors."""
    if num_samples <= 0 or num_samples > 16777216 or channels <= 0 or channels > 64:
        return -3
    var hdr = _validate_arrow_ring_header(ring_base, ARROW_MM_RING_MAGIC, 8, 4096)
    if hdr.err != 0:
        return hdr.err
    var cap = hdr.cap
    var slot_bytes = hdr.slot_bytes
    var out_dim = hdr.dim

    var total_floats = Int64(num_samples) * Int64(channels)
    var s_res = _resolve_f32_arrow_buffer(pcm_array, total_floats, total_floats)
    if s_res.err != 0:
        return s_res.err
    if s_res.addr == 0:
        return -6
    if not _ptr_is_aligned(s_res.addr, 4):
        return -14

    var push_rc = _ring_check_push_state(ring_base, cap, slot_bytes, out_dim)
    if push_rc != 0:
        return push_rc
    var head = _ring_read_u64(ring_base, 64)

    var slot_idx = Int(head & UInt64(cap - 1))
    var slot_addr = Int(ring_base) + ARROW_RING_HEADER_BYTES + slot_idx * slot_bytes
    var slot_u8 = Pointer[UInt8, MutExternalOrigin](unsafe_from_address=slot_addr)
    var dst_f32 = Pointer[Float32, MutExternalOrigin](
        unsafe_from_address=slot_addr + ARROW_RING_SLOT_HEADER_BYTES
    )
    var pcm_f32 = Pointer[Float32, MutExternalOrigin](unsafe_from_address=s_res.addr)

    var d = 0
    while d + SIMD_LANES <= out_dim:
        dst_f32.unsafe_offset(d).unsafe_store[width=SIMD_LANES](SIMD[DType.float32, SIMD_LANES](0.0))
        d += SIMD_LANES
    while d < out_dim:
        dst_f32[unsafe_offset=d] = 0.0
        d += 1

    var n_total = Int(total_floats)
    var acc_sq = SIMD[DType.float32, SIMD_LANES](0.0)
    var i = 0
    while i + SIMD_LANES <= n_total:
        var v = pcm_f32.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
        acc_sq = fma(v, v, acc_sq)
        for lane in range(SIMD_LANES):
            var idx = i + lane
            var b_idx = (idx * out_dim) // n_total
            var sample = pcm_f32[unsafe_offset=idx]
            dst_f32[unsafe_offset=b_idx] = dst_f32[unsafe_offset=b_idx] + sample
        i += SIMD_LANES
    var rms_sq: Float32 = acc_sq.reduce_add()
    while i < n_total:
        var sample = pcm_f32[unsafe_offset=i]
        rms_sq += sample * sample
        var b_idx = (i * out_dim) // n_total
        dst_f32[unsafe_offset=b_idx] = dst_f32[unsafe_offset=b_idx] + sample
        i += 1

    var rms = sqrt(rms_sq / Float32(n_total))
    if (rms - rms) != 0.0:
        return -9
    return _mm_l2_normalize_and_commit(
        ring_base,
        head,
        slot_u8,
        dst_f32,
        out_dim,
        MODALITY_AUDIO_PCM_F32,
        num_samples,
        channels,
        rms,
        seq,
    )


@export("hgb_mojo_arrow_multimodal_pop_npu_batch")
def hgb_mojo_arrow_multimodal_pop_npu_batch(
    ring_base: Pointer[UInt8, MutExternalOrigin],
    proto_array: Pointer[ArrowArray, MutExternalOrigin],
    proto_count: Int32,
    out_best_protos: Pointer[Int32, MutExternalOrigin],
    out_best_scores: Pointer[Float32, MutExternalOrigin],
    out_modalities: Pointer[UInt32, MutExternalOrigin],
    out_seqs: Pointer[UInt64, MutExternalOrigin],
    max_items: Int32,
) abi("C") -> Int32:
    """Consumes multi-modal Arrow slots and routes each vector against NPU prototypes zero-copy."""
    if proto_count <= 0 or proto_count > 65536 or max_items <= 0:
        return -1
    if Int(out_best_protos) == 0 or Int(out_best_scores) == 0:
        return -1
    if not _ptr_is_aligned(Int(out_best_protos), 4) or not _ptr_is_aligned(Int(out_best_scores), 4):
        return -14
    if Int(out_modalities) != 0 and not _ptr_is_aligned(Int(out_modalities), 4):
        return -14
    if Int(out_seqs) != 0 and not _ptr_is_aligned(Int(out_seqs), 8):
        return -14
    var hdr = _validate_arrow_ring_header(ring_base, ARROW_MM_RING_MAGIC, 8, 4096)
    if hdr.err != 0:
        return hdr.err
    var cap = hdr.cap
    var slot_bytes = hdr.slot_bytes
    var out_dim = hdr.dim
    var min_slot = (ARROW_RING_SLOT_HEADER_BYTES + out_dim * 4 + 63) & (~63)
    if slot_bytes < min_slot:
        return -5

    var total_proto_elems = Int64(proto_count) * Int64(out_dim)
    var p_res = _resolve_f32_arrow_buffer(proto_array, total_proto_elems, Int64(out_dim))
    if p_res.err != 0:
        return p_res.err
    if p_res.addr == 0:
        return -6
    if not _ptr_is_aligned(p_res.addr, 4):
        return -14

    var protos_f32 = Pointer[Float32, MutExternalOrigin](unsafe_from_address=p_res.addr)
    fence[Ordering.ACQUIRE]()
    var head = _ring_read_u64(ring_base, 64)
    var tail = _ring_read_u64(ring_base, 96)
    if head <= tail:
        return 0
    var diff_u64 = head - tail
    if diff_u64 > UInt64(cap):
        return -12

    var avail = Int(diff_u64)
    var to_pop = avail if avail < Int(max_items) else Int(max_items)
    var n_protos = Int(proto_count)
    var popped = 0

    for k in range(to_pop):
        var slot_idx = Int((tail + UInt64(k)) & UInt64(cap - 1))
        var slot_addr = Int(ring_base) + ARROW_RING_HEADER_BYTES + slot_idx * slot_bytes
        var slot_u8 = Pointer[UInt8, MutExternalOrigin](unsafe_from_address=slot_addr)
        var modality = _read_u32_le(slot_u8, 0)
        var slot_dim = Int(_read_u32_le(slot_u8, 4))
        var stored_ck = _read_u32_le(slot_u8, 8)
        var seq = _ring_read_u64(slot_u8, 16)
        if slot_dim != out_dim:
            return -10

        var v_ptr = Pointer[Float32, MutExternalOrigin](
            unsafe_from_address=slot_addr + ARROW_RING_SLOT_HEADER_BYTES
        )
        if _ring_fnv1a_f32_checksum(v_ptr, out_dim) != stored_ck:
            return -11

        var v_norm_acc = SIMD[DType.float32, SIMD_LANES](0.0)
        var j = 0
        while j + SIMD_LANES <= out_dim:
            var vv = v_ptr.unsafe_offset(j).unsafe_load[width=SIMD_LANES]()
            v_norm_acc = fma(vv, vv, v_norm_acc)
            j += SIMD_LANES
        var v_norm_sq: Float32 = v_norm_acc.reduce_add()
        while j < out_dim:
            var vs = v_ptr[unsafe_offset=j]
            v_norm_sq += vs * vs
            j += 1
        var v_norm = sqrt(v_norm_sq)
        if (v_norm - v_norm) != 0.0:
            return -9

        var best_idx: Int32 = 0
        var best_score: Float32 = -2.0
        for p in range(n_protos):
            var p_ptr = protos_f32.unsafe_offset(p * out_dim)
            var dot_acc = SIMD[DType.float32, SIMD_LANES](0.0)
            var p_acc = SIMD[DType.float32, SIMD_LANES](0.0)
            var d = 0
            while d + SIMD_LANES <= out_dim:
                var vv = v_ptr.unsafe_offset(d).unsafe_load[width=SIMD_LANES]()
                var pv = p_ptr.unsafe_offset(d).unsafe_load[width=SIMD_LANES]()
                dot_acc = fma(vv, pv, dot_acc)
                p_acc = fma(pv, pv, p_acc)
                d += SIMD_LANES
            var dot: Float32 = dot_acc.reduce_add()
            var p_norm_sq: Float32 = p_acc.reduce_add()
            while d < out_dim:
                var vs = v_ptr[unsafe_offset=d]
                var ps = p_ptr[unsafe_offset=d]
                dot += vs * ps
                p_norm_sq += ps * ps
                d += 1
            var denom = v_norm * sqrt(p_norm_sq)
            var score: Float32 = 0.0
            if denom > COSINE_EPSILON:
                score = dot / denom
                if score > 1.0:
                    score = 1.0
                elif score < -1.0:
                    score = -1.0
            if p == 0 or score > best_score:
                best_score = score
                best_idx = Int32(p)

        out_best_protos[unsafe_offset=k] = best_idx
        out_best_scores[unsafe_offset=k] = best_score
        if Int(out_modalities) != 0:
            out_modalities[unsafe_offset=k] = modality
        if Int(out_seqs) != 0:
            out_seqs[unsafe_offset=k] = seq
        popped += 1

    fence[Ordering.RELEASE]()
    var total_consumed = _ring_read_u64(ring_base, 104) + UInt64(popped)
    _ring_write_u64(ring_base, 104, total_consumed)
    _ring_write_u64(ring_base, 96, tail + UInt64(popped))
    return Int32(popped)


# ==============================================================================
# Phase 2 (v3.0): Zero-Copy Unified Cognitive Tensor Shared Memory Fabric
# ==============================================================================
# Eliminates cross-language serialization between Python OTel collectors,
# Rust cognitive engines, and Mojo NPU tensor routers via 64-byte aligned
# `MAP_SHARED` Arrow C Data slots (`"HGBCOG03"` = 0x484742434F473033).
# ==============================================================================

comptime COGNITIVE_FABRIC_MAGIC: UInt64 = 0x484742434F473033  # "HGBCOG03"
comptime MAX_COGNITIVE_RING_SLOTS: Int = 65536


@export("hgb_mojo_cognitive_fabric_init")
def hgb_mojo_cognitive_fabric_init(
    ring_base: Pointer[UInt8, MutExternalOrigin],
    total_bytes: Int64,
    capacity_slots: Int32,
    tensor_dim: Int32,
) abi("C") -> Int32:
    """Initializes a 64-byte cache-line aligned Unified Cognitive Tensor SHM Fabric."""
    if Int(ring_base) == 0 or (Int(ring_base) & 63) != 0:
        return -1
    if (
        capacity_slots < 2
        or Int(capacity_slots) > MAX_COGNITIVE_RING_SLOTS
        or (capacity_slots & (capacity_slots - 1)) != 0
    ):
        return -2
    if tensor_dim < 8 or tensor_dim > 4096:
        return -3

    var raw_slot = ARROW_RING_SLOT_HEADER_BYTES + Int(tensor_dim) * 4
    var slot_bytes = (raw_slot + 63) & (~63)
    var need_bytes = Int64(ARROW_RING_HEADER_BYTES) + Int64(capacity_slots) * Int64(slot_bytes)
    if need_bytes > Int64(2147483647) or total_bytes < need_bytes:
        return -4

    for i in range(ARROW_RING_HEADER_BYTES):
        ring_base[unsafe_offset=i] = 0

    _ring_write_u64(ring_base, 0, COGNITIVE_FABRIC_MAGIC)
    _ring_write_u32(ring_base, 8, UInt32(3))
    _ring_write_u32(ring_base, 12, UInt32(capacity_slots))
    _ring_write_u32(ring_base, 16, UInt32(slot_bytes))
    _ring_write_u32(ring_base, 20, UInt32(tensor_dim))
    fence[Ordering.RELEASE]()
    return Int32(need_bytes)


@export("hgb_mojo_cognitive_fabric_ingest_otel_f32")
def hgb_mojo_cognitive_fabric_ingest_otel_f32(
    ring_base: Pointer[UInt8, MutExternalOrigin],
    raw_metrics_array: Pointer[ArrowArray, MutExternalOrigin],
    raw_count: Int32,
    source_kind: UInt32,
    seq: UInt64,
    timestamp_ns: UInt64,
) abi("C") -> Int32:
    """Streams an OTel `ArrowArray` Float32 telemetry slice directly into a unified cognitive tensor slot."""
    if raw_count <= 0 or raw_count > 65536:
        return -3
    var hdr = _validate_arrow_ring_header(ring_base, COGNITIVE_FABRIC_MAGIC, 8, 4096)
    if hdr.err != 0:
        return hdr.err
    var cap = hdr.cap
    var slot_bytes = hdr.slot_bytes
    var out_dim = hdr.dim

    var s_res = _resolve_f32_arrow_buffer(raw_metrics_array, Int64(raw_count), Int64(raw_count))
    if s_res.err != 0:
        return s_res.err
    if s_res.addr == 0:
        return -6
    if not _ptr_is_aligned(s_res.addr, 4):
        return -14

    var push_rc = _ring_check_push_state(ring_base, cap, slot_bytes, out_dim)
    if push_rc != 0:
        return push_rc
    var head = _ring_read_u64(ring_base, 64)

    var slot_idx = Int(head & UInt64(cap - 1))
    var slot_addr = Int(ring_base) + ARROW_RING_HEADER_BYTES + slot_idx * slot_bytes
    var slot_u8 = Pointer[UInt8, MutExternalOrigin](unsafe_from_address=slot_addr)
    var dst_f32 = Pointer[Float32, MutExternalOrigin](
        unsafe_from_address=slot_addr + ARROW_RING_SLOT_HEADER_BYTES
    )
    var src_f32 = Pointer[Float32, MutExternalOrigin](unsafe_from_address=s_res.addr)

    # Zero destination cognitive tensor in 8-wide SIMD
    var z = 0
    while z + SIMD_LANES <= out_dim:
        dst_f32.unsafe_offset(z).unsafe_store[width=SIMD_LANES](SIMD[DType.float32, SIMD_LANES](0.0))
        z += SIMD_LANES
    while z < out_dim:
        dst_f32[unsafe_offset=z] = 0.0
        z += 1

    # Project raw telemetry channels into unified cognitive tensor dimensions without allocation
    var n_in = Int(raw_count)
    if n_in == out_dim:
        var c = 0
        while c + SIMD_LANES <= out_dim:
            var v = src_f32.unsafe_offset(c).unsafe_load[width=SIMD_LANES]()
            var finite = (v - v).eq(SIMD[DType.float32, SIMD_LANES](0.0))
            dst_f32.unsafe_offset(c).unsafe_store[width=SIMD_LANES](
                finite.select(v, SIMD[DType.float32, SIMD_LANES](0.0))
            )
            c += SIMD_LANES
        while c < out_dim:
            var sv = src_f32[unsafe_offset=c]
            dst_f32[unsafe_offset=c] = sv if _is_finite_f32(sv) else Float32(0.0)
            c += 1
    else:
        for idx in range(out_dim):
            var src_idx = idx % n_in
            var raw_v = src_f32[unsafe_offset=src_idx]
            var safe_v = raw_v if _is_finite_f32(raw_v) else Float32(0.0)
            var harmonic = Float32(1.0) if idx < n_in else (Float32(0.5) if ((idx // n_in) & 1) == 1 else Float32(-0.5))
            dst_f32[unsafe_offset=idx] = dst_f32[unsafe_offset=idx] + safe_v * harmonic

    # In-place 8-wide SIMD L2 normalization onto cognitive unit hypersphere
    var norm_acc = SIMD[DType.float32, SIMD_LANES](0.0)
    var k = 0
    while k + SIMD_LANES <= out_dim:
        var dv = dst_f32.unsafe_offset(k).unsafe_load[width=SIMD_LANES]()
        norm_acc = fma(dv, dv, norm_acc)
        k += SIMD_LANES
    var norm_sq: Float32 = norm_acc.reduce_add()
    while k < out_dim:
        var ds = dst_f32[unsafe_offset=k]
        norm_sq += ds * ds
        k += 1

    var norm = sqrt(norm_sq)
    if norm > COSINE_EPSILON and _is_finite_f32(norm):
        var inv_vec = SIMD[DType.float32, SIMD_LANES](Float32(1.0) / norm)
        var inv_s = Float32(1.0) / norm
        var m = 0
        while m + SIMD_LANES <= out_dim:
            var dv = dst_f32.unsafe_offset(m).unsafe_load[width=SIMD_LANES]()
            dst_f32.unsafe_offset(m).unsafe_store[width=SIMD_LANES](dv * inv_vec)
            m += SIMD_LANES
        while m < out_dim:
            dst_f32[unsafe_offset=m] = dst_f32[unsafe_offset=m] * inv_s
            m += 1

    var ck = _ring_fnv1a_f32_checksum(dst_f32, out_dim)
    for h_off in range(ARROW_RING_SLOT_HEADER_BYTES):
        slot_u8[unsafe_offset=h_off] = 0
    _ring_write_u32(slot_u8, 0, source_kind)
    _ring_write_u32(slot_u8, 4, UInt32(out_dim))
    _ring_write_u32(slot_u8, 8, ck)
    _ring_write_u32(slot_u8, 12, UInt32(0))
    _ring_write_u64(slot_u8, 16, seq)
    _ring_write_u64(slot_u8, 24, timestamp_ns)
    Pointer[Int32, MutExternalOrigin](unsafe_from_address=slot_addr + 32)[] = Int32(-1)

    fence[Ordering.RELEASE]()
    _ring_write_u64(ring_base, 64, head + 1)
    return Int32(slot_idx)


@export("hgb_mojo_cognitive_fabric_bind_slot_arrow")
def hgb_mojo_cognitive_fabric_bind_slot_arrow(
    ring_base: Pointer[UInt8, MutExternalOrigin],
    slot_cursor: UInt64,
    out_arrow_array: Pointer[ArrowArray, MutExternalOrigin],
    out_buffers_pair: Pointer[Int, MutExternalOrigin],
) abi("C") -> Int32:
    """Zero-copy binds an official 80-byte `ArrowArray` directly to an `HGBCOG03` SHM tensor slot."""
    if Int(out_arrow_array) == 0 or Int(out_buffers_pair) == 0:
        return -1
    var hdr = _validate_arrow_ring_header(ring_base, COGNITIVE_FABRIC_MAGIC, 8, 4096)
    if hdr.err != 0:
        return hdr.err

    fence[Ordering.ACQUIRE]()
    var head = _ring_read_u64(ring_base, 64)
    var tail = _ring_read_u64(ring_base, 96)
    if slot_cursor >= head or slot_cursor < tail or (head - slot_cursor) > UInt64(hdr.cap):
        return -7

    var slot_idx = Int(slot_cursor & UInt64(hdr.cap - 1))
    var slot_addr = Int(ring_base) + ARROW_RING_HEADER_BYTES + slot_idx * hdr.slot_bytes
    var slot_u8 = Pointer[UInt8, MutExternalOrigin](unsafe_from_address=slot_addr)
    var slot_dim = Int(_read_u32_le(slot_u8, 4))
    var stored_ck = _read_u32_le(slot_u8, 8)
    if slot_dim != hdr.dim:
        return -10
    var data_addr = slot_addr + ARROW_RING_SLOT_HEADER_BYTES
    var data_f32 = Pointer[Float32, MutExternalOrigin](unsafe_from_address=data_addr)
    if _ring_fnv1a_f32_checksum(data_f32, hdr.dim) != stored_ck:
        return -11

    out_buffers_pair[unsafe_offset=0] = 0
    out_buffers_pair[unsafe_offset=1] = data_addr

    var arr_i64 = Pointer[Int64, MutExternalOrigin](unsafe_from_address=Int(out_arrow_array))
    arr_i64[unsafe_offset=0] = Int64(hdr.dim)
    arr_i64[unsafe_offset=1] = Int64(0)
    arr_i64[unsafe_offset=2] = Int64(0)
    arr_i64[unsafe_offset=3] = Int64(2)
    arr_i64[unsafe_offset=4] = Int64(0)
    arr_i64[unsafe_offset=5] = Int64(Int(out_buffers_pair))
    arr_i64[unsafe_offset=6] = Int64(0)
    arr_i64[unsafe_offset=7] = Int64(0)
    arr_i64[unsafe_offset=8] = Int64(0)
    arr_i64[unsafe_offset=9] = Int64(0)
    return Int32(hdr.dim)


@export("hgb_mojo_flatbuf_validate_bounded")
def hgb_mojo_flatbuf_validate_bounded(
    buf_ptr: Pointer[UInt8, MutExternalOrigin],
    buf_len: Int64,
    min_elems: Int32,
    max_elems: Int32,
    out_elem_count: Pointer[Int32, MutExternalOrigin],
) abi("C") -> Int32:
    """Bounds-checked zero-copy FlatBuffers (`HGBF`) header/vtable/vector verifier.

    Ownership: Borrowed immutable view valid for call duration only.
    Returns 0 on success with `*out_elem_count` populated, negative code on error.
    """
    if Int(buf_ptr) == 0 or buf_len < 16 or buf_len > 268435456:
        return -1
    if Int(out_elem_count) == 0:
        return -1
    if (
        buf_ptr[unsafe_offset=4] != HGBF_B0
        or buf_ptr[unsafe_offset=5] != HGBF_B1
        or buf_ptr[unsafe_offset=6] != HGBF_B2
        or buf_ptr[unsafe_offset=7] != HGBF_B3
    ):
        return -10

    var blen = Int(buf_len)
    var root_off = Int(_read_u32_le(buf_ptr, 0))
    if root_off < 8 or root_off + 8 > blen:
        return -11

    var vtable_rel = Int(_read_i32_le(buf_ptr, root_off))
    var vtable_pos = root_off - vtable_rel
    if vtable_pos < 8 or vtable_pos + 4 > blen:
        return -12

    var vtable_len = Int(_read_u16_le(buf_ptr, vtable_pos))
    if vtable_len < 6 or vtable_pos + vtable_len > blen:
        return -13

    var field_off = Int(_read_u16_le(buf_ptr, vtable_pos + 4))
    if field_off == 0 or root_off + field_off + 4 > blen:
        return -14

    var vec_rel = Int(_read_u32_le(buf_ptr, root_off + field_off))
    var vec_pos = root_off + field_off + vec_rel
    if vec_pos < root_off or vec_pos + 4 > blen:
        return -15

    var elem_count = Int(_read_u32_le(buf_ptr, vec_pos))
    if elem_count < Int(min_elems) or (max_elems > 0 and elem_count > Int(max_elems)):
        return -16
    if elem_count * 4 > blen - (vec_pos + 4):
        return -17

    out_elem_count[] = Int32(elem_count)
    return 0


comptime HGB_HOST_PAGE_SIZE: Int = 4096


@export("hgb_mojo_validate_page_aligned_buffer")
def hgb_mojo_validate_page_aligned_buffer(
    buf_ptr: Pointer[UInt8, MutExternalOrigin],
    buf_len: Int64,
    is_external_mount_backing: Int32,
) abi("C") -> Int32:
    """Validates pinned, 4096-byte page-aligned host RAM buffer contracts.

    Rejects unaligned pointers, oversized/zero buffers, and direct `vfat` external-mount
    backed mappings (`is_external_mount_backing != 0`) to prevent I/O stalls on `/media/toshiba/Lexar`.
    """
    if is_external_mount_backing != 0:
        return -20
    var addr = Int(buf_ptr)
    if addr == 0 or buf_len <= 0 or buf_len > 268435456:
        return -1
    if (addr & (HGB_HOST_PAGE_SIZE - 1)) != 0:
        return -21
    if (Int(buf_len) & (HGB_HOST_PAGE_SIZE - 1)) != 0:
        return -22
    return 0


@export("hgb_mojo_arrow_batch_prefetch_dot")
def hgb_mojo_arrow_batch_prefetch_dot(
    query_ptr: Pointer[Float32, MutExternalOrigin],
    matrix_ptr: Pointer[Float32, MutExternalOrigin],
    out_dots_ptr: Pointer[Float32, MutExternalOrigin],
    rows: Int32,
    dim: Int32,
    prefetch_stride_rows: Int32,
) abi("C") -> Int32:
    """Page-aligned pipelined batch dot-product with bounded prefetch lookahead.

    Streams contiguous `rows x dim` f32 slabs in SIMD-width chunks without stalling on
    external storage I/O. Ownership: borrowed views valid for call duration only.
    """
    if Int(query_ptr) == 0 or Int(matrix_ptr) == 0 or Int(out_dots_ptr) == 0:
        return -1
    if rows <= 0 or dim <= 0 or rows > 1048576 or dim > 16384:
        return -2
    var r_count = Int(rows)
    var d_count = Int(dim)
    var stride = Int(prefetch_stride_rows)
    if stride <= 0 or stride > 64:
        stride = 4

    var processed = 0
    for r in range(r_count):
        var row_base = r * d_count
        # Software cache-line warm hint (read-ahead into L1) for upcoming row batch
        var next_r = r + stride
        if next_r < r_count:
            var _warm = matrix_ptr[unsafe_offset=next_r * d_count]
            _ = _warm

        var acc_vec = SIMD[DType.float32, SIMD_LANES](0.0)
        var i = 0
        while i + SIMD_LANES <= d_count:
            var qv = query_ptr.unsafe_offset(i).unsafe_load[width=SIMD_LANES]()
            var mv = matrix_ptr.unsafe_offset(row_base + i).unsafe_load[width=SIMD_LANES]()
            acc_vec = fma(qv, mv, acc_vec)
            i += SIMD_LANES
        var acc = acc_vec.reduce_add()
        while i < d_count:
            acc += query_ptr[unsafe_offset=i] * matrix_ptr[unsafe_offset=row_base + i]
            i += 1
        if not _is_finite_f32(acc):
            out_dots_ptr[unsafe_offset=r] = 0.0
            return -3
        out_dots_ptr[unsafe_offset=r] = acc
        processed += 1
    return Int32(processed)
