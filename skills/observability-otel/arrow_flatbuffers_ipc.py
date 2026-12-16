#!/usr/bin/env python3
"""
arrow_flatbuffers_ipc.py

Production Zero-Copy Apache Arrow C Data Interface, Apache Arrow IPC Encapsulated
Streaming, and FlatBuffers ("HGBF") Cross-Language IPC Client over POSIX `MAP_SHARED` `mmap`.

Provides bit-exact binary layout parity with:
  - `crates/hgb-core/src/arrow_flatbuffers_ipc.rs`
  - `mojo/ipc/arrow_flatbuffers_bridge.mojo` (`libhgb_mojo_arrow_ipc.so`)
"""

from __future__ import annotations

import array
import ctypes
from dataclasses import dataclass
import math
import mmap
import os
import struct
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


# ============================================================================
# OFFICIAL APACHE ARROW & FLATBUFFERS CONSTANTS
# ============================================================================

ARROW_IPC_CONTINUATION_TOKEN = (-1).to_bytes(4, "little", signed=True)  # 0xFFFFFFFF
ARROW_IPC_EOS_MARKER = ARROW_IPC_CONTINUATION_TOKEN + b"\x00\x00\x00\x00"
ARROW_IPC_ALIGNMENT = 64

ARROW_FLAG_DICTIONARY_ORDERED = 1
ARROW_FLAG_NULLABLE = 2
ARROW_FLAG_MAP_KEYS_SORTED = 4

# Apache Arrow FlatBuffers enums (Message.fbs / Schema.fbs)
ARROW_METADATA_VERSION_V5 = 4
ARROW_MESSAGE_HEADER_NONE = 0
ARROW_MESSAGE_HEADER_SCHEMA = 1
ARROW_MESSAGE_HEADER_DICTIONARY_BATCH = 2
ARROW_MESSAGE_HEADER_RECORD_BATCH = 3

ARROW_ENDIANNESS_LITTLE = 0

ARROW_TYPE_NONE = 0
ARROW_TYPE_INT = 2
ARROW_TYPE_FLOATING_POINT = 3
ARROW_TYPE_BINARY = 4
ARROW_TYPE_UTF8 = 5
ARROW_TYPE_FIXED_SIZE_LIST = 16

ARROW_PRECISION_HALF = 0
ARROW_PRECISION_SINGLE = 1
ARROW_PRECISION_DOUBLE = 2

HGB_FLATBUF_FILE_IDENTIFIER = b"HGBF"
HGB_COGNITIVE_FABRIC_MAGIC = 0x484742434F473033  # "HGBCOG03"
HGB_FRAME_KIND_AST_VECTOR = 1
HGB_FRAME_KIND_TENSOR_WEIGHT = 2
HGB_FRAME_KIND_TELEMETRY = 3


def align_up(value: int, alignment: int = ARROW_IPC_ALIGNMENT) -> int:
    if alignment <= 0 or (alignment & (alignment - 1)) != 0:
        raise ValueError(f"Alignment must be a non-zero power of two, got {alignment}")
    mask = alignment - 1
    return (value + mask) & ~mask


def default_posix_shm_dir() -> str:
    if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK):
        return "/dev/shm"
    return "/tmp"


# ============================================================================
# OFFICIAL APACHE ARROW C DATA INTERFACE ABI STRUCTS (72B & 80B)
# ============================================================================

class ArrowSchema(ctypes.Structure):
    pass


class ArrowArray(ctypes.Structure):
    pass


ArrowSchemaReleaseCallback = ctypes.CFUNCTYPE(None, ctypes.POINTER(ArrowSchema))
ArrowArrayReleaseCallback = ctypes.CFUNCTYPE(None, ctypes.POINTER(ArrowArray))

ArrowSchema._fields_ = [
    ("format", ctypes.c_char_p),
    ("name", ctypes.c_char_p),
    ("metadata", ctypes.c_char_p),
    ("flags", ctypes.c_int64),
    ("n_children", ctypes.c_int64),
    ("children", ctypes.POINTER(ctypes.POINTER(ArrowSchema))),
    ("dictionary", ctypes.POINTER(ArrowSchema)),
    ("release", ctypes.c_void_p),
    ("private_data", ctypes.c_void_p),
]

ArrowArray._fields_ = [
    ("length", ctypes.c_int64),
    ("null_count", ctypes.c_int64),
    ("offset", ctypes.c_int64),
    ("n_buffers", ctypes.c_int64),
    ("n_children", ctypes.c_int64),
    ("buffers", ctypes.POINTER(ctypes.c_void_p)),
    ("children", ctypes.POINTER(ctypes.POINTER(ArrowArray))),
    ("dictionary", ctypes.POINTER(ArrowArray)),
    ("release", ctypes.c_void_p),
    ("private_data", ctypes.c_void_p),
]

assert ctypes.sizeof(ArrowSchema) == 72
assert ctypes.sizeof(ArrowArray) == 80

# Registry keeping pinned C backing objects & CFUNCTYPE callbacks alive until release()
_PINNED_ARROW_BACKINGS: Dict[int, Any] = {}
_NEXT_ARROW_TOKEN = 1


def _alloc_arrow_token(payload: Any) -> int:
    global _NEXT_ARROW_TOKEN
    tok = _NEXT_ARROW_TOKEN
    _NEXT_ARROW_TOKEN += 1
    _PINNED_ARROW_BACKINGS[tok] = payload
    return tok


@ArrowSchemaReleaseCallback
def _py_release_arrow_schema(schema_ptr: ctypes.POINTER(ArrowSchema)) -> None:
    if not schema_ptr:
        return
    schema = schema_ptr.contents
    if not schema.release:
        return
    if schema.n_children > 0 and schema.children:
        for i in range(schema.n_children):
            child_ptr = schema.children[i]
            if child_ptr and child_ptr.contents.release:
                rel_fn = ArrowSchemaReleaseCallback(child_ptr.contents.release)
                rel_fn(child_ptr)
    if schema.dictionary and schema.dictionary.contents.release:
        rel_fn = ArrowSchemaReleaseCallback(schema.dictionary.contents.release)
        rel_fn(schema.dictionary)
    token = schema.private_data
    schema.release = None
    schema.private_data = None
    if token:
        _PINNED_ARROW_BACKINGS.pop(int(token), None)


@ArrowArrayReleaseCallback
def _py_release_arrow_array(array_ptr: ctypes.POINTER(ArrowArray)) -> None:
    if not array_ptr:
        return
    arr = array_ptr.contents
    if not arr.release:
        return
    if arr.n_children > 0 and arr.children:
        for i in range(arr.n_children):
            child_ptr = arr.children[i]
            if child_ptr and child_ptr.contents.release:
                rel_fn = ArrowArrayReleaseCallback(child_ptr.contents.release)
                rel_fn(child_ptr)
    if arr.dictionary and arr.dictionary.contents.release:
        rel_fn = ArrowArrayReleaseCallback(arr.dictionary.contents.release)
        rel_fn(arr.dictionary)
    token = arr.private_data
    arr.release = None
    arr.private_data = None
    if token:
        _PINNED_ARROW_BACKINGS.pop(int(token), None)


_SCHEMA_RELEASE_ADDR = ctypes.cast(_py_release_arrow_schema, ctypes.c_void_p).value
_ARRAY_RELEASE_ADDR = ctypes.cast(_py_release_arrow_array, ctypes.c_void_p).value


def release_arrow_schema(schema: ArrowSchema) -> None:
    if schema.release:
        fn = ArrowSchemaReleaseCallback(schema.release)
        fn(ctypes.byref(schema))


def release_arrow_array(arr: ArrowArray) -> None:
    if arr.release:
        fn = ArrowArrayReleaseCallback(arr.release)
        fn(ctypes.byref(arr))


def make_arrow_schema(
    fmt: str,
    name: str = "",
    *,
    flags: int = 0,
    children: Optional[List[ArrowSchema]] = None,
) -> ArrowSchema:
    fmt_b = fmt.encode("utf-8")
    name_b = name.encode("utf-8") if name else b""
    schema = ArrowSchema()
    schema.format = fmt_b
    schema.name = name_b
    schema.metadata = None
    schema.flags = flags
    child_list = children or []
    schema.n_children = len(child_list)
    if child_list:
        child_ptrs = (ctypes.POINTER(ArrowSchema) * len(child_list))(
            *[ctypes.pointer(c) for c in child_list]
        )
        schema.children = child_ptrs
    else:
        child_ptrs = None
        schema.children = None
    schema.dictionary = None
    schema.release = _SCHEMA_RELEASE_ADDR
    schema.private_data = _alloc_arrow_token((fmt_b, name_b, child_list, child_ptrs))
    return schema


def make_arrow_array_from_buffer_addrs(
    length: int,
    buffer_addrs: Sequence[int],
    *,
    null_count: int = 0,
    offset: int = 0,
    children: Optional[List[ArrowArray]] = None,
    keep_alive: Any = None,
) -> ArrowArray:
    """Constructs a zero-copy `ArrowArray` pointing directly to raw memory/mmap addresses."""
    arr = ArrowArray()
    arr.length = int(length)
    arr.null_count = int(null_count)
    arr.offset = int(offset)
    arr.n_buffers = len(buffer_addrs)
    if buffer_addrs:
        buf_ptrs = (ctypes.c_void_p * len(buffer_addrs))(*[int(a) for a in buffer_addrs])
        arr.buffers = ctypes.cast(buf_ptrs, ctypes.POINTER(ctypes.c_void_p))
    else:
        buf_ptrs = None
        arr.buffers = None
    child_list = children or []
    arr.n_children = len(child_list)
    if child_list:
        child_ptrs = (ctypes.POINTER(ArrowArray) * len(child_list))(
            *[ctypes.pointer(c) for c in child_list]
        )
        arr.children = child_ptrs
    else:
        child_ptrs = None
        arr.children = None
    arr.dictionary = None
    arr.release = _ARRAY_RELEASE_ADDR
    arr.private_data = _alloc_arrow_token((buf_ptrs, child_list, child_ptrs, keep_alive))
    return arr


def mmap_address(mm: Union[mmap.mmap, bytearray, memoryview], byte_offset: int = 0) -> int:
    """Returns the native process virtual address of `mm[byte_offset]` without copying."""
    if isinstance(mm, memoryview):
        c_buf = (ctypes.c_uint8 * 1).from_buffer(mm, byte_offset)
        addr = ctypes.addressof(c_buf)
        del c_buf
        return addr
    mv = memoryview(mm)
    c_buf = (ctypes.c_uint8 * 1).from_buffer(mv, byte_offset)
    try:
        return ctypes.addressof(c_buf)
    finally:
        del c_buf
        mv.release()


def make_arrow_f32_array_from_values(values: Sequence[float], *, offset: int = 0) -> ArrowArray:
    arr_f32 = array.array("f", values)
    addr, _count = arr_f32.buffer_info()
    return make_arrow_array_from_buffer_addrs(
        length=len(arr_f32) - offset,
        buffer_addrs=[0, addr],
        null_count=0,
        offset=offset,
        keep_alive=arr_f32,
    )


def make_arrow_i8_array_from_values(values: Sequence[int], *, offset: int = 0) -> ArrowArray:
    arr_i8 = array.array("b", values)
    addr, _count = arr_i8.buffer_info()
    return make_arrow_array_from_buffer_addrs(
        length=len(arr_i8) - offset,
        buffer_addrs=[0, addr],
        null_count=0,
        offset=offset,
        keep_alive=arr_i8,
    )


def make_arrow_u8_array_from_bytes(
    raw_bytes: Union[bytes, bytearray, Sequence[int]], *, offset: int = 0
) -> ArrowArray:
    arr_u8 = array.array("B", raw_bytes)
    addr, _count = arr_u8.buffer_info()
    return make_arrow_array_from_buffer_addrs(
        length=len(arr_u8) - offset,
        buffer_addrs=[0, addr],
        null_count=0,
        offset=offset,
        keep_alive=arr_u8,
    )


def make_arrow_fixed_size_list_f32(
    values: Sequence[float],
    num_rows: int,
    dim: int,
    *,
    parent_offset: int = 0,
    child_offset: int = 0,
) -> ArrowArray:
    arr_f32 = array.array("f", values)
    addr, _count = arr_f32.buffer_info()
    child = make_arrow_array_from_buffer_addrs(
        length=len(arr_f32) - child_offset,
        buffer_addrs=[0, addr],
        null_count=0,
        offset=child_offset,
        keep_alive=arr_f32,
    )
    return make_arrow_array_from_buffer_addrs(
        length=num_rows - parent_offset,
        buffer_addrs=[0],
        null_count=0,
        offset=parent_offset,
        children=[child],
        keep_alive=child,
    )


# ============================================================================
# REAL FLATBUFFERS BINARY BUILDER, VERIFIER & ZERO-COPY READER
# ============================================================================

class FlatBufferVerificationError(ValueError):
    """Raised when FlatBuffers binary verification fails any bounds/alignment check."""


class FlatBufferBuilder:
    """Standard backwards-growing FlatBuffers binary builder."""

    def __init__(self, initial_size: int = 256) -> None:
        self._buf = bytearray(max(64, initial_size))
        self._space = len(self._buf)
        self._min_align = 1
        self._vtables: List[int] = []
        self._object_start = 0
        self._slots: List[int] = []
        self._nested = False

    def _grow(self, needed: int) -> None:
        old_len = len(self._buf)
        used = old_len - self._space
        new_len = old_len
        while new_len - used < needed:
            new_len *= 2
        grown = bytearray(new_len)
        grown[new_len - used :] = self._buf[self._space :]
        self._buf = grown
        self._space = new_len - used

    def head(self) -> int:
        return len(self._buf) - self._space

    def _prep(self, size: int, additional_bytes: int) -> None:
        if size > self._min_align:
            self._min_align = size
        align_size = ((~(len(self._buf) - self._space + additional_bytes)) + 1) & (size - 1)
        needed = align_size + size + additional_bytes
        if self._space < needed:
            self._grow(needed)
        if align_size > 0:
            self._space -= align_size
            self._buf[self._space : self._space + align_size] = b"\x00" * align_size

    def _place_bytes(self, data: bytes) -> int:
        n = len(data)
        if self._space < n:
            self._grow(n)
        self._space -= n
        self._buf[self._space : self._space + n] = data
        return self.head()

    def _place_u8(self, v: int) -> None:
        self._prep(1, 0)
        self._space -= 1
        self._buf[self._space] = v & 0xFF

    def _place_i8(self, v: int) -> None:
        self._prep(1, 0)
        self._space -= 1
        struct.pack_into("<b", self._buf, self._space, v)

    def _place_u16(self, v: int) -> None:
        self._prep(2, 0)
        self._space -= 2
        struct.pack_into("<H", self._buf, self._space, v)

    def _place_i16(self, v: int) -> None:
        self._prep(2, 0)
        self._space -= 2
        struct.pack_into("<h", self._buf, self._space, v)

    def _place_u32(self, v: int) -> None:
        self._prep(4, 0)
        self._space -= 4
        struct.pack_into("<I", self._buf, self._space, v)

    def _place_i32(self, v: int) -> None:
        self._prep(4, 0)
        self._space -= 4
        struct.pack_into("<i", self._buf, self._space, v)

    def _place_u64(self, v: int) -> None:
        self._prep(8, 0)
        self._space -= 8
        struct.pack_into("<Q", self._buf, self._space, v)

    def _place_i64(self, v: int) -> None:
        self._prep(8, 0)
        self._space -= 8
        struct.pack_into("<q", self._buf, self._space, v)

    def _place_f32(self, v: float) -> None:
        self._prep(4, 0)
        self._space -= 4
        struct.pack_into("<f", self._buf, self._space, float(v))

    def _place_offset(self, target_head: int) -> None:
        self._prep(4, 0)
        rel = self.head() - target_head + 4
        self._space -= 4
        struct.pack_into("<I", self._buf, self._space, rel)

    def create_string(self, s: Union[str, bytes]) -> int:
        if self._nested:
            raise RuntimeError("Cannot create string while building table")
        raw = s.encode("utf-8") if isinstance(s, str) else bytes(s)
        self._prep(4, len(raw) + 1)
        self._place_bytes(b"\x00")
        self._place_bytes(raw)
        self._place_u32(len(raw))
        return self.head()

    def create_f32_vector(self, values: Sequence[float]) -> int:
        if self._nested:
            raise RuntimeError("Cannot create vector while building table")
        n = len(values)
        self._prep(4, n * 4)
        if n > 0:
            packed = array.array("f", values).tobytes()
            self._place_bytes(packed)
        self._place_u32(n)
        return self.head()

    def create_i8_vector(self, values: Sequence[int]) -> int:
        if self._nested:
            raise RuntimeError("Cannot create vector while building table")
        n = len(values)
        self._prep(4, n)
        if n > 0:
            packed = array.array("b", values).tobytes()
            self._place_bytes(packed)
        self._place_u32(n)
        return self.head()

    def create_u32_vector(self, values: Sequence[int]) -> int:
        if self._nested:
            raise RuntimeError("Cannot create vector while building table")
        n = len(values)
        self._prep(4, n * 4)
        if n > 0:
            packed = array.array("I", values).tobytes()
            self._place_bytes(packed)
        self._place_u32(n)
        return self.head()

    def create_offset_vector(self, offsets: Sequence[int]) -> int:
        if self._nested:
            raise RuntimeError("Cannot create offset vector while building table")
        n = len(offsets)
        self._prep(4, n * 4)
        for off in reversed(offsets):
            self._place_offset(off)
        self._place_u32(n)
        return self.head()

    def create_struct_vector(
        self, struct_bytes_list: Sequence[bytes], elem_size: int, elem_align: int
    ) -> int:
        if self._nested:
            raise RuntimeError("Cannot create struct vector while building table")
        n = len(struct_bytes_list)
        total = n * elem_size
        self._prep(max(4, elem_align), total)
        if elem_align > 4 and total > 0:
            # Ensure data area starts aligned to elem_align before writing length u32
            cur_after_data = self.head() + total
            pad = ((-cur_after_data) & (elem_align - 1))
            if pad > 0:
                if self._space < pad:
                    self._grow(pad)
                self._space -= pad
                self._buf[self._space : self._space + pad] = b"\x00" * pad
        for raw in reversed(struct_bytes_list):
            if len(raw) != elem_size:
                raise ValueError(f"Expected {elem_size} bytes per struct, got {len(raw)}")
            self._place_bytes(raw)
        self._place_u32(n)
        return self.head()

    def start_table(self, num_fields: int) -> None:
        if self._nested:
            raise RuntimeError("Nested start_table not allowed")
        self._nested = True
        self._slots = [0] * num_fields
        self._object_start = self.head()

    def add_u8(self, slot: int, val: int, default: int = 0) -> None:
        if val != default:
            self._place_u8(val)
            self._slots[slot] = self.head()

    def add_i16(self, slot: int, val: int, default: int = 0) -> None:
        if val != default:
            self._place_i16(val)
            self._slots[slot] = self.head()

    def add_u16(self, slot: int, val: int, default: int = 0) -> None:
        if val != default:
            self._place_u16(val)
            self._slots[slot] = self.head()

    def add_i32(self, slot: int, val: int, default: int = 0) -> None:
        if val != default:
            self._place_i32(val)
            self._slots[slot] = self.head()

    def add_u32(self, slot: int, val: int, default: int = 0) -> None:
        if val != default:
            self._place_u32(val)
            self._slots[slot] = self.head()

    def add_i64(self, slot: int, val: int, default: int = 0) -> None:
        if val != default:
            self._place_i64(val)
            self._slots[slot] = self.head()

    def add_u64(self, slot: int, val: int, default: int = 0) -> None:
        if val != default:
            self._place_u64(val)
            self._slots[slot] = self.head()

    def add_offset(self, slot: int, off: Optional[int]) -> None:
        if off:
            self._place_offset(off)
            self._slots[slot] = self.head()

    def end_table(self, *, vtable_after_table: bool = False) -> int:
        if not self._nested:
            raise RuntimeError("end_table without start_table")
        # Write placeholder soffset
        self._place_i32(0)
        table_head = self.head()
        table_size = table_head - self._object_start

        # Trim trailing empty vtable slots
        used_slots = len(self._slots)
        while used_slots > 0 and self._slots[used_slots - 1] == 0:
            used_slots -= 1

        vtable_entries = [0] * used_slots
        for i in range(used_slots):
            if self._slots[i] != 0:
                vtable_entries[i] = table_head - self._slots[i]

        vtable_len = 4 + 2 * used_slots
        if not vtable_after_table:
            # Standard FlatBuffers placement: vtable right before table (positive soffset)
            for val in reversed(vtable_entries):
                self._place_u16(val)
            self._place_u16(table_size)
            self._place_u16(vtable_len)
            vtable_head = self.head()
            soffset = vtable_head - table_head
            struct.pack_into(
                "<i", self._buf, len(self._buf) - table_head, soffset
            )
        else:
            # Negative soffset test placement: emit vtable at an address > table_pos
            # In backwards layout, higher buffer address == smaller head().
            # We append vtable bytes at the very end (after existing data) by shifting
            # or emitting after table_head via a temporary suffix only at root finish.
            # Simpler: put a 2-byte aligned vtable AFTER the table in final byte order
            # by placing it BEFORE calling finish with negative soffset marker.
            raise ValueError("Use build_hgbf_with_negative_soffset() for negative vtable layout")

        self._nested = False
        self._slots = []
        return table_head

    def finish(self, root_table: int, file_identifier: Optional[bytes] = None) -> bytes:
        if file_identifier is not None:
            if len(file_identifier) != 4:
                raise ValueError("FlatBuffers file identifier must be 4 bytes")
            self._prep(max(4, self._min_align), 8)
            self._place_bytes(file_identifier)
        else:
            self._prep(max(4, self._min_align), 4)
        self._place_offset(root_table)
        return bytes(self._buf[self._space :])


class HgbFlatBufferTable:
    """Zero-copy FlatBuffers table view backed by `bytes` / `memoryview` / `mmap`."""

    def __init__(self, buf: Union[bytes, bytearray, memoryview, mmap.mmap], table_pos: int) -> None:
        self.buf = buf
        self.table_pos = table_pos
        n = len(buf)
        if table_pos < 0 or table_pos + 4 > n:
            raise FlatBufferVerificationError(f"FlatBuffers table_pos out of bounds: {table_pos}")
        soff = struct.unpack_from("<i", buf, table_pos)[0]
        self.vtable_pos = table_pos - soff
        if self.vtable_pos < 0 or self.vtable_pos + 4 > n:
            raise FlatBufferVerificationError(f"FlatBuffers vtable_pos out of bounds: {self.vtable_pos}")
        self.vtable_len, self.table_len = struct.unpack_from("<HH", buf, self.vtable_pos)
        if self.vtable_len < 4 or (self.vtable_len & 1) != 0 or self.vtable_pos + self.vtable_len > n:
            raise FlatBufferVerificationError(f"Invalid vtable_len {self.vtable_len}")
        if self.table_len < 4 or table_pos + self.table_len > n:
            raise FlatBufferVerificationError(f"Invalid table_len {self.table_len}")

    def field_offset(self, field_id: int) -> int:
        slot = 4 + 2 * field_id
        if slot >= self.vtable_len:
            return 0
        rel = struct.unpack_from("<H", self.buf, self.vtable_pos + slot)[0]
        return 0 if rel == 0 else self.table_pos + rel

    def get_u16(self, field_id: int, default: int = 0) -> int:
        off = self.field_offset(field_id)
        return default if off == 0 else struct.unpack_from("<H", self.buf, off)[0]

    def get_i16(self, field_id: int, default: int = 0) -> int:
        off = self.field_offset(field_id)
        return default if off == 0 else struct.unpack_from("<h", self.buf, off)[0]

    def get_u32(self, field_id: int, default: int = 0) -> int:
        off = self.field_offset(field_id)
        return default if off == 0 else struct.unpack_from("<I", self.buf, off)[0]

    def get_i32(self, field_id: int, default: int = 0) -> int:
        off = self.field_offset(field_id)
        return default if off == 0 else struct.unpack_from("<i", self.buf, off)[0]

    def get_u64(self, field_id: int, default: int = 0) -> int:
        off = self.field_offset(field_id)
        return default if off == 0 else struct.unpack_from("<Q", self.buf, off)[0]

    def get_i64(self, field_id: int, default: int = 0) -> int:
        off = self.field_offset(field_id)
        return default if off == 0 else struct.unpack_from("<q", self.buf, off)[0]

    def get_u8(self, field_id: int, default: int = 0) -> int:
        off = self.field_offset(field_id)
        return default if off == 0 else struct.unpack_from("<B", self.buf, off)[0]

    def get_string(self, field_id: int, default: str = "") -> str:
        off = self.field_offset(field_id)
        if off == 0:
            return default
        rel = struct.unpack_from("<I", self.buf, off)[0]
        str_pos = off + rel
        str_len = struct.unpack_from("<I", self.buf, str_pos)[0]
        raw = bytes(self.buf[str_pos + 4 : str_pos + 4 + str_len])
        return raw.decode("utf-8")

    def get_vector_memoryview(self, field_id: int, fmt: str, elem_size: int) -> Optional[memoryview]:
        """Returns a zero-copy typed `memoryview` over a FlatBuffers vector field."""
        off = self.field_offset(field_id)
        if off == 0:
            return None
        rel = struct.unpack_from("<I", self.buf, off)[0]
        vec_pos = off + rel
        count = struct.unpack_from("<I", self.buf, vec_pos)[0]
        data_start = vec_pos + 4
        data_end = data_start + count * elem_size
        mv = memoryview(self.buf)[data_start:data_end]
        return mv.cast(fmt)

    def get_table(self, field_id: int) -> Optional["HgbFlatBufferTable"]:
        off = self.field_offset(field_id)
        if off == 0:
            return None
        rel = struct.unpack_from("<I", self.buf, off)[0]
        return HgbFlatBufferTable(self.buf, off + rel)

    def get_struct_vector_slices(self, field_id: int, elem_size: int) -> List[bytes]:
        off = self.field_offset(field_id)
        if off == 0:
            return []
        rel = struct.unpack_from("<I", self.buf, off)[0]
        vec_pos = off + rel
        count = struct.unpack_from("<I", self.buf, vec_pos)[0]
        base = vec_pos + 4
        return [
            bytes(self.buf[base + i * elem_size : base + (i + 1) * elem_size])
            for i in range(count)
        ]

    def get_table_vector(self, field_id: int) -> List["HgbFlatBufferTable"]:
        off = self.field_offset(field_id)
        if off == 0:
            return []
        rel = struct.unpack_from("<I", self.buf, off)[0]
        vec_pos = off + rel
        count = struct.unpack_from("<I", self.buf, vec_pos)[0]
        out: List[HgbFlatBufferTable] = []
        for i in range(count):
            elem_off_pos = vec_pos + 4 + i * 4
            elem_rel = struct.unpack_from("<I", self.buf, elem_off_pos)[0]
            out.append(HgbFlatBufferTable(self.buf, elem_off_pos + elem_rel))
        return out


class FlatBufferVerifier:
    """Strict bounds-checked FlatBuffers binary verifier."""

    MAX_DEPTH = 64

    def __init__(
        self,
        buf: Union[bytes, bytearray, memoryview, mmap.mmap],
        *,
        file_identifier: Optional[bytes] = HGB_FLATBUF_FILE_IDENTIFIER,
    ) -> None:
        self.buf = buf
        self.length = len(buf)
        self.file_identifier = file_identifier
        self.min_offset = 8 if file_identifier is not None else 4

    def verify_root(self) -> HgbFlatBufferTable:
        min_hdr = 12 if self.file_identifier is not None else 8
        if self.length < min_hdr:
            raise FlatBufferVerificationError(
                f"FlatBuffer truncated: len={self.length} < {min_hdr}"
            )
        if self.file_identifier is not None:
            ident = bytes(self.buf[4:8])
            if ident != self.file_identifier:
                raise FlatBufferVerificationError(
                    f"FlatBuffer file identifier mismatch: expected {self.file_identifier!r}, got {ident!r}"
                )
        root_off = struct.unpack_from("<I", self.buf, 0)[0]
        if root_off < self.min_offset or root_off + 4 > self.length or (root_off % 4) != 0:
            raise FlatBufferVerificationError(
                f"Invalid root table offset {root_off} for len={self.length}"
            )
        self.verify_table_header(root_off, depth=0)
        return HgbFlatBufferTable(self.buf, root_off)

    def verify_table_header(self, table_pos: int, *, depth: int = 0) -> Tuple[int, int, int]:
        if depth > self.MAX_DEPTH:
            raise FlatBufferVerificationError("FlatBuffer recursion depth exceeded")
        if table_pos < self.min_offset or table_pos + 4 > self.length or (table_pos % 4) != 0:
            raise FlatBufferVerificationError(f"Invalid table offset {table_pos}")

        soff = struct.unpack_from("<i", self.buf, table_pos)[0]
        if soff == 0:
            raise FlatBufferVerificationError("Zero vtable soffset")

        # Supports both positive and negative i32 soffsets!
        vtable_pos = table_pos - soff
        if vtable_pos < self.min_offset or vtable_pos + 4 > self.length or (vtable_pos % 2) != 0:
            raise FlatBufferVerificationError(
                f"Out-of-bounds/unaligned vtable_pos={vtable_pos} (table_pos={table_pos}, soff={soff})"
            )

        vtable_len, table_len = struct.unpack_from("<HH", self.buf, vtable_pos)
        if vtable_len < 4 or (vtable_len % 2) != 0 or vtable_pos + vtable_len > self.length:
            raise FlatBufferVerificationError(
                f"Invalid vtable_len={vtable_len} at {vtable_pos} (buf_len={self.length})"
            )
        if table_len < 4 or table_pos + table_len > self.length:
            raise FlatBufferVerificationError(
                f"Invalid table_len={table_len} at {table_pos} (buf_len={self.length})"
            )
        if not (vtable_pos + vtable_len <= table_pos or vtable_pos >= table_pos + table_len):
            raise FlatBufferVerificationError(
                f"VTable [{vtable_pos}..{vtable_pos+vtable_len}) overlaps table [{table_pos}..{table_pos+table_len})"
            )

        for slot_off in range(4, vtable_len, 2):
            f_off = struct.unpack_from("<H", self.buf, vtable_pos + slot_off)[0]
            if f_off != 0 and (f_off < 4 or f_off >= table_len):
                raise FlatBufferVerificationError(
                    f"VTable slot offset {f_off} out of table bounds [4, {table_len})"
                )

        return vtable_pos, vtable_len, table_len

    def _get_verified_field_pos(
        self, table_pos: int, vtable_pos: int, vtable_len: int, table_len: int, field_id: int, size: int, align: int
    ) -> Optional[int]:
        slot = 4 + 2 * field_id
        if slot >= vtable_len:
            return None
        f_off = struct.unpack_from("<H", self.buf, vtable_pos + slot)[0]
        if f_off == 0:
            return None
        if f_off < 4 or f_off + size > table_len:
            raise FlatBufferVerificationError(
                f"Field {field_id} offset {f_off} size {size} exceeds table_len {table_len}"
            )
        pos = table_pos + f_off
        if (pos % align) != 0:
            raise FlatBufferVerificationError(f"Field {field_id} at {pos} misaligned for {align}")
        return pos

    def verify_scalar(
        self, table_pos: int, vtable_pos: int, vtable_len: int, table_len: int, field_id: int, size: int, align: int
    ) -> None:
        self._get_verified_field_pos(table_pos, vtable_pos, vtable_len, table_len, field_id, size, align)

    def verify_string(
        self, table_pos: int, vtable_pos: int, vtable_len: int, table_len: int, field_id: int
    ) -> None:
        pos = self._get_verified_field_pos(table_pos, vtable_pos, vtable_len, table_len, field_id, 4, 4)
        if pos is None:
            return
        rel = struct.unpack_from("<I", self.buf, pos)[0]
        if rel < 4:
            raise FlatBufferVerificationError(f"String field {field_id} invalid rel={rel}")
        str_pos = pos + rel
        if str_pos + 4 > self.length or (str_pos % 4) != 0:
            raise FlatBufferVerificationError(f"String header out of bounds at {str_pos}")
        str_len = struct.unpack_from("<I", self.buf, str_pos)[0]
        end = str_pos + 4 + str_len + 1
        if end > self.length:
            raise FlatBufferVerificationError(f"String payload truncated: end={end} > {self.length}")
        if self.buf[str_pos + 4 + str_len] != 0:
            raise FlatBufferVerificationError("FlatBuffers string missing trailing NUL byte")
        try:
            bytes(self.buf[str_pos + 4 : str_pos + 4 + str_len]).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FlatBufferVerificationError(f"Invalid UTF-8 string in field {field_id}: {exc}") from exc

    def verify_vector(
        self,
        table_pos: int,
        vtable_pos: int,
        vtable_len: int,
        table_len: int,
        field_id: int,
        elem_size: int,
        elem_align: int,
    ) -> Optional[Tuple[int, int]]:
        pos = self._get_verified_field_pos(table_pos, vtable_pos, vtable_len, table_len, field_id, 4, 4)
        if pos is None:
            return None
        rel = struct.unpack_from("<I", self.buf, pos)[0]
        if rel < 4:
            raise FlatBufferVerificationError(f"Vector field {field_id} invalid rel={rel}")
        vec_pos = pos + rel
        if vec_pos + 4 > self.length or (vec_pos % 4) != 0:
            raise FlatBufferVerificationError(f"Vector header out of bounds at {vec_pos}")
        count = struct.unpack_from("<I", self.buf, vec_pos)[0]
        data_start = vec_pos + 4
        if (data_start % elem_align) != 0:
            raise FlatBufferVerificationError(f"Vector elements misaligned at {data_start} for {elem_align}")
        data_end = data_start + count * elem_size
        if data_end > self.length:
            raise FlatBufferVerificationError(
                f"Vector payload truncated: end={data_end} > {self.length}"
            )
        return data_start, count


@dataclass(frozen=True)
class AstVectorEnvelope:
    symbol_name: str
    file_path: str
    dim: int
    num_vectors: int
    vectors: Sequence[float]
    flags: int = 0
    timestamp_ns: int = 0
    frame_kind: int = HGB_FRAME_KIND_AST_VECTOR


@dataclass(frozen=True)
class TensorWeightFrame:
    layer_name: str
    rows: int
    cols: int
    weights_i8: Sequence[int]
    scales_f32: Sequence[float]
    checksum: int = 0
    quant_mode: int = 1


@dataclass(frozen=True)
class TelemetryFrame:
    span_name: str
    trace_id_hi: int
    trace_id_lo: int
    timestamp_ns: int
    metrics_f32: Sequence[float]
    status_code: int = 0
    service_name: str = "hgb-otel"


def build_ast_vector_envelope(env: AstVectorEnvelope) -> bytes:
    fbb = FlatBufferBuilder(256 + len(env.vectors) * 4)
    sym_off = fbb.create_string(env.symbol_name)
    path_off = fbb.create_string(env.file_path)
    vec_off = fbb.create_f32_vector(env.vectors)
    fbb.start_table(8)
    fbb.add_offset(0, sym_off)
    fbb.add_offset(1, path_off)
    fbb.add_u32(2, env.dim)
    fbb.add_u32(3, env.num_vectors)
    fbb.add_offset(4, vec_off)
    fbb.add_u32(5, env.flags)
    fbb.add_u64(6, env.timestamp_ns)
    fbb.add_u16(7, env.frame_kind)
    root = fbb.end_table()
    return fbb.finish(root, HGB_FLATBUF_FILE_IDENTIFIER)


def build_ast_vector_envelope_negative_soffset(env: AstVectorEnvelope) -> bytes:
    """Builds a valid `"HGBF"` FlatBuffer where the vtable sits AFTER the root table (soffset < 0)."""
    # Build standard buffer first, then relocate root table's vtable to the tail with negative soffset.
    std = bytearray(build_ast_vector_envelope(env))
    root_off = struct.unpack_from("<I", std, 0)[0]
    soff = struct.unpack_from("<i", std, root_off)[0]
    vt_pos = root_off - soff
    vt_len, tbl_len = struct.unpack_from("<HH", std, vt_pos)
    vt_bytes = bytes(std[vt_pos : vt_pos + vt_len])
    # Zero old vtable (proving reader uses new negative soffset) and append vtable at 2-byte aligned tail
    std[vt_pos : vt_pos + vt_len] = b"\x00" * vt_len
    if len(std) % 2 != 0:
        std.append(0)
    new_vt_pos = len(std)
    std.extend(vt_bytes)
    new_soff = root_off - new_vt_pos  # strictly negative!
    assert new_soff < 0
    struct.pack_into("<i", std, root_off, new_soff)
    return bytes(std)


def build_tensor_weight_frame(frame: TensorWeightFrame) -> bytes:
    fbb = FlatBufferBuilder(256 + len(frame.weights_i8) + len(frame.scales_f32) * 4)
    layer_off = fbb.create_string(frame.layer_name)
    w_off = fbb.create_i8_vector(frame.weights_i8)
    s_off = fbb.create_f32_vector(frame.scales_f32)
    fbb.start_table(7)
    fbb.add_offset(0, layer_off)
    fbb.add_u32(1, frame.rows)
    fbb.add_u32(2, frame.cols)
    fbb.add_offset(3, w_off)
    fbb.add_offset(4, s_off)
    fbb.add_u64(5, frame.checksum)
    fbb.add_u32(6, frame.quant_mode)
    root = fbb.end_table()
    return fbb.finish(root, HGB_FLATBUF_FILE_IDENTIFIER)


def build_telemetry_frame(frame: TelemetryFrame) -> bytes:
    fbb = FlatBufferBuilder(256 + len(frame.metrics_f32) * 4)
    span_off = fbb.create_string(frame.span_name)
    vec_off = fbb.create_f32_vector(frame.metrics_f32)
    svc_off = fbb.create_string(frame.service_name)
    fbb.start_table(7)
    fbb.add_offset(0, span_off)
    fbb.add_u64(1, frame.trace_id_hi)
    fbb.add_u64(2, frame.trace_id_lo)
    fbb.add_u64(3, frame.timestamp_ns)
    fbb.add_offset(4, vec_off)
    fbb.add_i32(5, frame.status_code)
    fbb.add_offset(6, svc_off)
    root = fbb.end_table()
    return fbb.finish(root, HGB_FLATBUF_FILE_IDENTIFIER)


def verify_and_read_ast_vector_envelope(
    buf: Union[bytes, bytearray, memoryview, mmap.mmap]
) -> Tuple[AstVectorEnvelope, Optional[memoryview]]:
    verifier = FlatBufferVerifier(buf, file_identifier=HGB_FLATBUF_FILE_IDENTIFIER)
    tbl = verifier.verify_root()
    vt, vl, tl = verifier.verify_table_header(tbl.table_pos)
    verifier.verify_string(tbl.table_pos, vt, vl, tl, 0)
    verifier.verify_string(tbl.table_pos, vt, vl, tl, 1)
    verifier.verify_scalar(tbl.table_pos, vt, vl, tl, 2, 4, 4)
    verifier.verify_scalar(tbl.table_pos, vt, vl, tl, 3, 4, 4)
    verifier.verify_vector(tbl.table_pos, vt, vl, tl, 4, 4, 4)
    verifier.verify_scalar(tbl.table_pos, vt, vl, tl, 5, 4, 4)
    verifier.verify_scalar(tbl.table_pos, vt, vl, tl, 6, 8, 8)
    verifier.verify_scalar(tbl.table_pos, vt, vl, tl, 7, 2, 2)

    mv_f32 = tbl.get_vector_memoryview(4, "f", 4)
    env = AstVectorEnvelope(
        symbol_name=tbl.get_string(0),
        file_path=tbl.get_string(1),
        dim=tbl.get_u32(2),
        num_vectors=tbl.get_u32(3),
        vectors=list(mv_f32) if mv_f32 is not None else [],
        flags=tbl.get_u32(5),
        timestamp_ns=tbl.get_u64(6),
        frame_kind=tbl.get_u16(7, HGB_FRAME_KIND_AST_VECTOR),
    )
    return env, mv_f32


def verify_and_read_tensor_weight_frame(
    buf: Union[bytes, bytearray, memoryview, mmap.mmap]
) -> Tuple[TensorWeightFrame, Optional[memoryview], Optional[memoryview]]:
    verifier = FlatBufferVerifier(buf, file_identifier=HGB_FLATBUF_FILE_IDENTIFIER)
    tbl = verifier.verify_root()
    vt, vl, tl = verifier.verify_table_header(tbl.table_pos)
    verifier.verify_string(tbl.table_pos, vt, vl, tl, 0)
    verifier.verify_scalar(tbl.table_pos, vt, vl, tl, 1, 4, 4)
    verifier.verify_scalar(tbl.table_pos, vt, vl, tl, 2, 4, 4)
    verifier.verify_vector(tbl.table_pos, vt, vl, tl, 3, 1, 1)
    verifier.verify_vector(tbl.table_pos, vt, vl, tl, 4, 4, 4)
    verifier.verify_scalar(tbl.table_pos, vt, vl, tl, 5, 8, 8)
    verifier.verify_scalar(tbl.table_pos, vt, vl, tl, 6, 4, 4)

    mv_w = tbl.get_vector_memoryview(3, "b", 1)
    mv_s = tbl.get_vector_memoryview(4, "f", 4)
    frame = TensorWeightFrame(
        layer_name=tbl.get_string(0),
        rows=tbl.get_u32(1),
        cols=tbl.get_u32(2),
        weights_i8=list(mv_w) if mv_w is not None else [],
        scales_f32=list(mv_s) if mv_s is not None else [],
        checksum=tbl.get_u64(5),
        quant_mode=tbl.get_u32(6, 1),
    )
    return frame, mv_w, mv_s


def verify_and_read_telemetry_frame(
    buf: Union[bytes, bytearray, memoryview, mmap.mmap]
) -> Tuple[TelemetryFrame, Optional[memoryview]]:
    verifier = FlatBufferVerifier(buf, file_identifier=HGB_FLATBUF_FILE_IDENTIFIER)
    tbl = verifier.verify_root()
    vt, vl, tl = verifier.verify_table_header(tbl.table_pos)
    verifier.verify_string(tbl.table_pos, vt, vl, tl, 0)
    verifier.verify_scalar(tbl.table_pos, vt, vl, tl, 1, 8, 8)
    verifier.verify_scalar(tbl.table_pos, vt, vl, tl, 2, 8, 8)
    verifier.verify_scalar(tbl.table_pos, vt, vl, tl, 3, 8, 8)
    verifier.verify_vector(tbl.table_pos, vt, vl, tl, 4, 4, 4)
    verifier.verify_scalar(tbl.table_pos, vt, vl, tl, 5, 4, 4)
    verifier.verify_string(tbl.table_pos, vt, vl, tl, 6)

    mv_f32 = tbl.get_vector_memoryview(4, "f", 4)
    frame = TelemetryFrame(
        span_name=tbl.get_string(0),
        trace_id_hi=tbl.get_u64(1),
        trace_id_lo=tbl.get_u64(2),
        timestamp_ns=tbl.get_u64(3),
        metrics_f32=list(mv_f32) if mv_f32 is not None else [],
        status_code=tbl.get_i32(5),
        service_name=tbl.get_string(6, "hgb-otel"),
    )
    return frame, mv_f32


# ============================================================================
# APACHE ARROW IPC ENCAPSULATED STREAMING BUILDER & ZERO-COPY MMAP READER
# ============================================================================

@dataclass(frozen=True)
class ArrowIpcFieldSpec:
    name: str
    kind: str  # "f32", "i8", "u32", "utf8", "fixed_list_f32", "fixed_list_i8"
    list_size: int = 0
    nullable: bool = False


@dataclass(frozen=True)
class ArrowIpcBufferSlice:
    offset: int
    length: int


@dataclass(frozen=True)
class ArrowIpcFieldNode:
    length: int
    null_count: int


def _build_arrow_field_fb(fbb: FlatBufferBuilder, spec: ArrowIpcFieldSpec) -> int:
    if spec.kind == "f32":
        fbb.start_table(1)
        fbb.add_i16(0, ARROW_PRECISION_SINGLE, default=-1)
        t_off = fbb.end_table()
        t_type = ARROW_TYPE_FLOATING_POINT
        children_vec = None
    elif spec.kind == "i8":
        fbb.start_table(2)
        fbb.add_i32(0, 8, default=0)
        fbb.add_u8(1, 1, default=0)
        t_off = fbb.end_table()
        t_type = ARROW_TYPE_INT
        children_vec = None
    elif spec.kind == "u32":
        fbb.start_table(2)
        fbb.add_i32(0, 32, default=0)
        fbb.add_u8(1, 0, default=1)
        t_off = fbb.end_table()
        t_type = ARROW_TYPE_INT
        children_vec = None
    elif spec.kind == "utf8":
        fbb.start_table(0)
        t_off = fbb.end_table()
        t_type = ARROW_TYPE_UTF8
        children_vec = None
    elif spec.kind in ("fixed_list_f32", "fixed_list_i8"):
        child_kind = "f32" if spec.kind == "fixed_list_f32" else "i8"
        child_off = _build_arrow_field_fb(
            fbb, ArrowIpcFieldSpec("item", child_kind, nullable=False)
        )
        children_vec = fbb.create_offset_vector([child_off])
        fbb.start_table(1)
        fbb.add_i32(0, spec.list_size, default=0)
        t_off = fbb.end_table()
        t_type = ARROW_TYPE_FIXED_SIZE_LIST
    else:
        raise ValueError(f"Unsupported Arrow IPC field kind: {spec.kind}")

    name_off = fbb.create_string(spec.name)
    fbb.start_table(7)
    fbb.add_offset(0, name_off)
    fbb.add_u8(1, 1 if spec.nullable else 0, default=0)
    fbb.add_u8(2, t_type, default=0)
    fbb.add_offset(3, t_off)
    if children_vec is not None:
        fbb.add_offset(5, children_vec)
    return fbb.end_table()


def encode_arrow_ipc_schema_message(fields: Sequence[ArrowIpcFieldSpec]) -> bytes:
    fbb = FlatBufferBuilder(512)
    field_offs = [_build_arrow_field_fb(fbb, f) for f in fields]
    fields_vec = fbb.create_offset_vector(field_offs)
    fbb.start_table(4)
    fbb.add_i16(0, ARROW_ENDIANNESS_LITTLE, default=-1)
    fbb.add_offset(1, fields_vec)
    schema_off = fbb.end_table()

    fbb.start_table(5)
    fbb.add_i16(0, ARROW_METADATA_VERSION_V5, default=-1)
    fbb.add_u8(1, ARROW_MESSAGE_HEADER_SCHEMA, default=0)
    fbb.add_offset(2, schema_off)
    fbb.add_i64(3, 0, default=-1)
    msg_off = fbb.end_table()
    fb = fbb.finish(msg_off, file_identifier=None)

    padded_meta_len = align_up(8 + len(fb), ARROW_IPC_ALIGNMENT) - 8
    pad = padded_meta_len - len(fb)
    return ARROW_IPC_CONTINUATION_TOKEN + struct.pack("<i", padded_meta_len) + fb + (b"\x00" * pad)


def encode_arrow_ipc_record_batch(
    fields: Sequence[ArrowIpcFieldSpec],
    columns: Sequence[Any],
    num_rows: int,
    *,
    validity_bitmaps: Optional[Sequence[Optional[bytes]]] = None,
) -> bytes:
    """Encodes a 64-byte aligned encapsulated Arrow IPC RecordBatch Message + body."""
    if len(fields) != len(columns):
        raise ValueError("Field count must match column count")

    nodes: List[ArrowIpcFieldNode] = []
    body_chunks: List[bytes] = []
    buffers_meta: List[ArrowIpcBufferSlice] = []
    cursor = 0

    def append_buf(raw: bytes) -> None:
        nonlocal cursor
        padded_len = align_up(len(raw), ARROW_IPC_ALIGNMENT) if len(raw) > 0 else 0
        buffers_meta.append(ArrowIpcBufferSlice(offset=cursor, length=len(raw)))
        if len(raw) > 0:
            body_chunks.append(raw)
            pad = padded_len - len(raw)
            if pad > 0:
                body_chunks.append(b"\x00" * pad)
            cursor += padded_len

    for idx, (spec, col) in enumerate(zip(fields, columns)):
        v_bmp = validity_bitmaps[idx] if validity_bitmaps else None
        if v_bmp is not None:
            null_cnt = sum(
                1 for r in range(num_rows) if ((v_bmp[r >> 3] >> (r & 7)) & 1) == 0
            )
            append_buf(v_bmp)
        else:
            null_cnt = 0
            # Emit packed all-valid bitmap when rows > 0 for explicit validity coverage
            if num_rows > 0:
                nbytes = (num_rows + 7) // 8
                bmp = bytearray([0xFF] * nbytes)
                rem = num_rows & 7
                if rem != 0:
                    bmp[-1] = (1 << rem) - 1
                append_buf(bytes(bmp))
            else:
                append_buf(b"")

        if spec.kind == "f32":
            nodes.append(ArrowIpcFieldNode(length=num_rows, null_count=null_cnt))
            raw = array.array("f", col).tobytes()
            append_buf(raw)
        elif spec.kind == "i8":
            nodes.append(ArrowIpcFieldNode(length=num_rows, null_count=null_cnt))
            raw = array.array("b", col).tobytes()
            append_buf(raw)
        elif spec.kind == "u32":
            nodes.append(ArrowIpcFieldNode(length=num_rows, null_count=null_cnt))
            raw = array.array("I", col).tobytes()
            append_buf(raw)
        elif spec.kind == "utf8":
            nodes.append(ArrowIpcFieldNode(length=num_rows, null_count=null_cnt))
            offsets = [0]
            data_parts: List[bytes] = []
            running = 0
            for s in col:
                b = s.encode("utf-8") if isinstance(s, str) else bytes(s)
                data_parts.append(b)
                running += len(b)
                offsets.append(running)
            append_buf(array.array("i", offsets).tobytes())
            append_buf(b"".join(data_parts))
        elif spec.kind in ("fixed_list_f32", "fixed_list_i8"):
            nodes.append(ArrowIpcFieldNode(length=num_rows, null_count=null_cnt))
            child_len = num_rows * spec.list_size
            nodes.append(ArrowIpcFieldNode(length=child_len, null_count=0))
            append_buf(b"")  # child validity bitmap empty (non-null)
            fmt = "f" if spec.kind == "fixed_list_f32" else "b"
            append_buf(array.array(fmt, col).tobytes())
        else:
            raise ValueError(f"Unsupported Arrow IPC column kind: {spec.kind}")

    body = b"".join(body_chunks)

    fbb = FlatBufferBuilder(512 + len(buffers_meta) * 16)
    node_structs = [struct.pack("<qq", n.length, n.null_count) for n in nodes]
    buf_structs = [struct.pack("<qq", b.offset, b.length) for b in buffers_meta]
    nodes_vec = fbb.create_struct_vector(node_structs, 16, 8)
    bufs_vec = fbb.create_struct_vector(buf_structs, 16, 8)

    fbb.start_table(5)
    fbb.add_i64(0, num_rows, default=-1)
    fbb.add_offset(1, nodes_vec)
    fbb.add_offset(2, bufs_vec)
    rb_off = fbb.end_table()

    fbb.start_table(5)
    fbb.add_i16(0, ARROW_METADATA_VERSION_V5, default=-1)
    fbb.add_u8(1, ARROW_MESSAGE_HEADER_RECORD_BATCH, default=0)
    fbb.add_offset(2, rb_off)
    fbb.add_i64(3, len(body), default=-1)
    msg_off = fbb.end_table()
    fb = fbb.finish(msg_off, file_identifier=None)

    padded_meta_len = align_up(8 + len(fb), ARROW_IPC_ALIGNMENT) - 8
    pad = padded_meta_len - len(fb)
    return (
        ARROW_IPC_CONTINUATION_TOKEN
        + struct.pack("<i", padded_meta_len)
        + fb
        + (b"\x00" * pad)
        + body
    )


def build_arrow_ipc_stream(
    fields: Sequence[ArrowIpcFieldSpec],
    columns: Sequence[Any],
    num_rows: int,
    *,
    validity_bitmaps: Optional[Sequence[Optional[bytes]]] = None,
) -> bytes:
    return (
        encode_arrow_ipc_schema_message(fields)
        + encode_arrow_ipc_record_batch(
            fields, columns, num_rows, validity_bitmaps=validity_bitmaps
        )
        + ARROW_IPC_EOS_MARKER
    )


@dataclass
class DecodedArrowIpcBatch:
    num_rows: int
    fields: List[ArrowIpcFieldSpec]
    nodes: List[ArrowIpcFieldNode]
    buffers: List[ArrowIpcBufferSlice]
    body_offset: int
    body_length: int


def parse_arrow_ipc_stream_metadata(
    buf: Union[bytes, bytearray, memoryview, mmap.mmap]
) -> Tuple[List[ArrowIpcFieldSpec], List[DecodedArrowIpcBatch]]:
    """Verifies encapsulated Arrow IPC framing and FlatBuffers headers zero-copy."""
    total_len = len(buf)
    pos = 0
    schema_fields: Optional[List[ArrowIpcFieldSpec]] = None
    batches: List[DecodedArrowIpcBatch] = []

    while pos + 8 <= total_len:
        token = bytes(buf[pos : pos + 4])
        if token != ARROW_IPC_CONTINUATION_TOKEN:
            raise FlatBufferVerificationError(
                f"Missing Arrow IPC continuation token at {pos}: got {token!r}"
            )
        meta_len = struct.unpack_from("<i", buf, pos + 4)[0]
        if meta_len == 0:
            break
        if meta_len < 0 or pos + 8 + meta_len > total_len:
            raise FlatBufferVerificationError(
                f"Invalid Arrow IPC metadata_size={meta_len} at {pos}"
            )

        msg_slice = memoryview(buf)[pos + 8 : pos + 8 + meta_len]
        try:
            verifier = FlatBufferVerifier(msg_slice, file_identifier=None)
            msg_tbl = verifier.verify_root()
            vt, vl, tl = verifier.verify_table_header(msg_tbl.table_pos)
            verifier.verify_scalar(msg_tbl.table_pos, vt, vl, tl, 0, 2, 2)
            verifier.verify_scalar(msg_tbl.table_pos, vt, vl, tl, 1, 1, 1)
            verifier.verify_scalar(msg_tbl.table_pos, vt, vl, tl, 3, 8, 8)

            hdr_type = msg_tbl.get_u8(1)
            body_len = msg_tbl.get_i64(3, 0)
            hdr_tbl = msg_tbl.get_table(2)
            if hdr_tbl is None:
                raise FlatBufferVerificationError("Arrow IPC Message missing header table")
            hvt, hvl, htl = verifier.verify_table_header(hdr_tbl.table_pos, depth=1)

            body_start = pos + 8 + meta_len
            if body_len < 0 or body_start + body_len > total_len:
                raise FlatBufferVerificationError(
                    f"Arrow IPC body out of bounds: start={body_start}, len={body_len}, total={total_len}"
                )

            if hdr_type == ARROW_MESSAGE_HEADER_SCHEMA:
                verifier.verify_vector(hdr_tbl.table_pos, hvt, hvl, htl, 1, 4, 4)
                parsed_fields: List[ArrowIpcFieldSpec] = []
                for f_tbl in hdr_tbl.get_table_vector(1):
                    fvt, fvl, ftl = verifier.verify_table_header(f_tbl.table_pos, depth=2)
                    verifier.verify_table_header(f_tbl.table_pos, depth=2)
                    verifier.verify_string(f_tbl.table_pos, fvt, fvl, ftl, 0)
                    f_name = f_tbl.get_string(0)
                    f_nullable = f_tbl.get_u8(1) != 0
                    f_ttype = f_tbl.get_u8(2)
                    t_tbl = f_tbl.get_table(3)
                    list_sz = 0
                    if f_ttype == ARROW_TYPE_FLOATING_POINT:
                        f_kind = "f32"
                    elif f_ttype == ARROW_TYPE_INT and t_tbl is not None:
                        tvt, tvl, ttl = verifier.verify_table_header(t_tbl.table_pos, depth=3)
                        verifier.verify_scalar(t_tbl.table_pos, tvt, tvl, ttl, 0, 4, 4)
                        bw = t_tbl.get_i32(0)
                        is_signed = t_tbl.get_u8(1) != 0
                        f_kind = "i8" if (bw == 8 and is_signed) else "u32"
                    elif f_ttype == ARROW_TYPE_UTF8:
                        f_kind = "utf8"
                    elif f_ttype == ARROW_TYPE_FIXED_SIZE_LIST and t_tbl is not None:
                        tvt, tvl, ttl = verifier.verify_table_header(t_tbl.table_pos, depth=3)
                        verifier.verify_scalar(t_tbl.table_pos, tvt, tvl, ttl, 0, 4, 4)
                        list_sz = t_tbl.get_i32(0)
                        verifier.verify_vector(f_tbl.table_pos, fvt, fvl, ftl, 5, 4, 4)
                        child_tbls = f_tbl.get_table_vector(5)
                        if child_tbls:
                            verifier.verify_table_header(child_tbls[0].table_pos, depth=3)
                        child_ttype = child_tbls[0].get_u8(2) if child_tbls else ARROW_TYPE_FLOATING_POINT
                        f_kind = (
                            "fixed_list_i8" if child_ttype == ARROW_TYPE_INT else "fixed_list_f32"
                        )
                    else:
                        raise FlatBufferVerificationError(f"Unsupported Arrow Type tag {f_ttype}")
                    parsed_fields.append(
                        ArrowIpcFieldSpec(
                            name=f_name, kind=f_kind, list_size=list_sz, nullable=f_nullable
                        )
                    )
                schema_fields = parsed_fields

            elif hdr_type == ARROW_MESSAGE_HEADER_RECORD_BATCH:
                if schema_fields is None:
                    raise FlatBufferVerificationError("RecordBatch encountered before Schema")
                verifier.verify_scalar(hdr_tbl.table_pos, hvt, hvl, htl, 0, 8, 8)
                verifier.verify_vector(hdr_tbl.table_pos, hvt, hvl, htl, 1, 16, 8)
                verifier.verify_vector(hdr_tbl.table_pos, hvt, hvl, htl, 2, 16, 8)
                num_rows = hdr_tbl.get_i64(0)
                nodes = [
                    ArrowIpcFieldNode(*struct.unpack("<qq", raw))
                    for raw in hdr_tbl.get_struct_vector_slices(1, 16)
                ]
                bufs = [
                    ArrowIpcBufferSlice(*struct.unpack("<qq", raw))
                    for raw in hdr_tbl.get_struct_vector_slices(2, 16)
                ]
                for b in bufs:
                    if b.offset < 0 or b.length < 0 or b.offset + b.length > body_len:
                        raise FlatBufferVerificationError(
                            f"Arrow IPC Buffer out of body bounds: {b} > body_len={body_len}"
                        )
                batches.append(
                    DecodedArrowIpcBatch(
                        num_rows=num_rows,
                        fields=list(schema_fields),
                        nodes=nodes,
                        buffers=bufs,
                        body_offset=body_start,
                        body_length=body_len,
                    )
                )

            pos = body_start + body_len
        finally:
            msg_slice.release()

    if schema_fields is None:
        raise FlatBufferVerificationError("Arrow IPC stream missing Schema message")
    return schema_fields, batches


class PosixMmapArrowIpcRegion:
    """POSIX `MAP_SHARED` `mmap` region hosting Arrow IPC streams or `"HGBF"` FlatBuffers."""

    def __init__(
        self,
        path: str,
        size: int = 0,
        *,
        create: bool = True,
        unlink_on_close: bool = False,
    ) -> None:
        self.path = path
        self.unlink_on_close = unlink_on_close
        self._file = None
        self.mm: Optional[mmap.mmap] = None
        self.size = 0

        if create:
            if size <= 0:
                raise ValueError("size must be > 0 when creating mmap region")
            parent = os.path.dirname(os.path.abspath(path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(path, "wb") as f:
                f.seek(size - 1)
                f.write(b"\x00")
            self._file = open(path, "r+b")
            self.size = size
        else:
            if not os.path.exists(path):
                raise FileNotFoundError(path)
            self.size = os.path.getsize(path)
            self._file = open(path, "r+b")

        self.mm = mmap.mmap(
            self._file.fileno(),
            self.size,
            mmap.MAP_SHARED,
            mmap.PROT_READ | mmap.PROT_WRITE,
        )

    def write_bytes_at(self, offset: int, data: bytes) -> int:
        if self.mm is None:
            raise RuntimeError("PosixMmapArrowIpcRegion is closed")
        end = offset + len(data)
        if end > self.size:
            raise ValueError(f"Write out of bounds: {end} > {self.size}")
        mv = memoryview(self.mm)
        try:
            mv[offset:end] = data
        finally:
            mv.release()
        return len(data)

    def base_address(self, offset: int = 0) -> int:
        if self.mm is None:
            raise RuntimeError("PosixMmapArrowIpcRegion is closed")
        return mmap_address(self.mm, offset)

    def memoryview_slice(self, offset: int, length: int, fmt: Optional[str] = None) -> memoryview:
        if self.mm is None:
            raise RuntimeError("PosixMmapArrowIpcRegion is closed")
        mv = memoryview(self.mm)[offset : offset + length]
        if fmt is not None:
            return mv.cast(fmt)
        return mv

    def export_arrow_f32_column_from_batch(
        self, batch: DecodedArrowIpcBatch, field_idx: int
    ) -> ArrowArray:
        """Exports a zero-copy `ArrowArray` pointing directly into POSIX `mmap` memory."""
        if self.mm is None:
            raise RuntimeError("PosixMmapArrowIpcRegion is closed")

        buf_cursor = 0
        for idx, spec in enumerate(batch.fields):
            if spec.kind in ("f32", "i8", "u32"):
                n_bufs = 2
            elif spec.kind == "utf8":
                n_bufs = 3
            elif spec.kind in ("fixed_list_f32", "fixed_list_i8"):
                n_bufs = 3
            else:
                raise ValueError(f"Unsupported field kind {spec.kind}")

            if idx == field_idx:
                if spec.kind in ("f32", "i8", "u32"):
                    b_val = batch.buffers[buf_cursor]
                    b_dat = batch.buffers[buf_cursor + 1]
                    val_addr = (
                        self.base_address(batch.body_offset + b_val.offset) if b_val.length > 0 else 0
                    )
                    dat_addr = (
                        self.base_address(batch.body_offset + b_dat.offset) if b_dat.length > 0 else 0
                    )
                    return make_arrow_array_from_buffer_addrs(
                        length=batch.num_rows,
                        buffer_addrs=[val_addr, dat_addr],
                        null_count=batch.nodes[idx].null_count,
                        keep_alive=self.mm,
                    )
                if spec.kind in ("fixed_list_f32", "fixed_list_i8"):
                    b_list_val = batch.buffers[buf_cursor]
                    b_child_val = batch.buffers[buf_cursor + 1]
                    b_child_dat = batch.buffers[buf_cursor + 2]
                    lval_addr = (
                        self.base_address(batch.body_offset + b_list_val.offset)
                        if b_list_val.length > 0
                        else 0
                    )
                    cval_addr = (
                        self.base_address(batch.body_offset + b_child_val.offset)
                        if b_child_val.length > 0
                        else 0
                    )
                    cdat_addr = (
                        self.base_address(batch.body_offset + b_child_dat.offset)
                        if b_child_dat.length > 0
                        else 0
                    )
                    child = make_arrow_array_from_buffer_addrs(
                        length=batch.num_rows * spec.list_size,
                        buffer_addrs=[cval_addr, cdat_addr],
                        null_count=0,
                        keep_alive=self.mm,
                    )
                    return make_arrow_array_from_buffer_addrs(
                        length=batch.num_rows,
                        buffer_addrs=[lval_addr],
                        null_count=0,
                        children=[child],
                        keep_alive=child,
                    )
                raise ValueError(f"Field {field_idx} is kind {spec.kind}, not numeric vector")
            buf_cursor += n_bufs
        raise IndexError(f"field_idx {field_idx} out of range")

    def close(self) -> None:
        if self.mm is not None:
            self.mm.close()
            self.mm = None
        if self._file is not None:
            self._file.close()
            self._file = None
        if self.unlink_on_close and self.path and os.path.exists(self.path):
            try:
                os.remove(self.path)
            except OSError:
                pass

    def __enter__(self) -> "PosixMmapArrowIpcRegion":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


# ============================================================================
# MOJO C-FFI ZERO-COPY BRIDGE (`libhgb_mojo_arrow_ipc.so`)
# ============================================================================

class MojoArrowIpcBridge:
    """Loads `libhgb_mojo_arrow_ipc.so` and executes SIMD kernels zero-copy over mmap."""

    def __init__(self, lib_path: Optional[str] = None) -> None:
        resolved = self._discover_library(lib_path)
        self.lib_path = resolved
        self.lib = ctypes.CDLL(resolved)

        self.lib.hgb_mojo_arrow_abi_sizes.argtypes = [
            ctypes.POINTER(ctypes.c_int32),
            ctypes.POINTER(ctypes.c_int32),
        ]
        self.lib.hgb_mojo_arrow_abi_sizes.restype = ctypes.c_int32

        self.lib.hgb_mojo_arrow_cosine_batch.argtypes = [
            ctypes.POINTER(ArrowArray),
            ctypes.POINTER(ArrowArray),
            ctypes.POINTER(ctypes.c_float),
            ctypes.c_int32,
            ctypes.c_int32,
        ]
        self.lib.hgb_mojo_arrow_cosine_batch.restype = ctypes.c_int32

        self.lib.hgb_mojo_arrow_int8_dequant_dot.argtypes = [
            ctypes.POINTER(ArrowArray),
            ctypes.POINTER(ctypes.c_float),
            ctypes.POINTER(ctypes.c_float),
            ctypes.POINTER(ctypes.c_double),
            ctypes.c_int32,
        ]
        self.lib.hgb_mojo_arrow_int8_dequant_dot.restype = ctypes.c_int32

        self.lib.hgb_mojo_flatbuf_verify_and_sum_f32.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_int32,
            ctypes.POINTER(ctypes.c_double),
        ]
        self.lib.hgb_mojo_flatbuf_verify_and_sum_f32.restype = ctypes.c_int32

        if hasattr(self.lib, "hgb_mojo_arrow_ring_init"):
            self.lib.hgb_mojo_arrow_ring_init.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_int64,
                ctypes.c_int32,
                ctypes.c_int32,
            ]
            self.lib.hgb_mojo_arrow_ring_init.restype = ctypes.c_int32

        if hasattr(self.lib, "hgb_mojo_arrow_ring_push_f32"):
            self.lib.hgb_mojo_arrow_ring_push_f32.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.POINTER(ArrowArray),
                ctypes.c_uint64,
            ]
            self.lib.hgb_mojo_arrow_ring_push_f32.restype = ctypes.c_int32

        if hasattr(self.lib, "hgb_mojo_arrow_ring_pop_cosine"):
            self.lib.hgb_mojo_arrow_ring_pop_cosine.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.POINTER(ArrowArray),
                ctypes.POINTER(ctypes.c_float),
                ctypes.POINTER(ctypes.c_uint64),
                ctypes.c_int32,
            ]
            self.lib.hgb_mojo_arrow_ring_pop_cosine.restype = ctypes.c_int32

        if hasattr(self.lib, "hgb_mojo_arrow_multimodal_ring_init"):
            self.lib.hgb_mojo_arrow_multimodal_ring_init.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_int64,
                ctypes.c_int32,
                ctypes.c_int32,
            ]
            self.lib.hgb_mojo_arrow_multimodal_ring_init.restype = ctypes.c_int32

        if hasattr(self.lib, "hgb_mojo_arrow_multimodal_push_video_u8"):
            self.lib.hgb_mojo_arrow_multimodal_push_video_u8.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.POINTER(ArrowArray),
                ctypes.c_int32,
                ctypes.c_int32,
                ctypes.c_int32,
                ctypes.c_uint64,
            ]
            self.lib.hgb_mojo_arrow_multimodal_push_video_u8.restype = ctypes.c_int32

        if hasattr(self.lib, "hgb_mojo_arrow_multimodal_push_audio_f32"):
            self.lib.hgb_mojo_arrow_multimodal_push_audio_f32.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.POINTER(ArrowArray),
                ctypes.c_int32,
                ctypes.c_int32,
                ctypes.c_uint64,
            ]
            self.lib.hgb_mojo_arrow_multimodal_push_audio_f32.restype = ctypes.c_int32

        if hasattr(self.lib, "hgb_mojo_arrow_multimodal_pop_npu_batch"):
            self.lib.hgb_mojo_arrow_multimodal_pop_npu_batch.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.POINTER(ArrowArray),
                ctypes.c_int32,
                ctypes.POINTER(ctypes.c_int32),
                ctypes.POINTER(ctypes.c_float),
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(ctypes.c_uint64),
                ctypes.c_int32,
            ]
            self.lib.hgb_mojo_arrow_multimodal_pop_npu_batch.restype = ctypes.c_int32

    @staticmethod
    def _discover_library(explicit: Optional[str]) -> str:
        candidates: List[str] = []
        if explicit:
            candidates.append(explicit)
        env_path = os.environ.get("HGB_MOJO_ARROW_LIB")
        if env_path:
            candidates.append(env_path)
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        candidates.extend(
            [
                os.path.expanduser("~/.local/lib/libhgb_mojo_arrow_ipc.so"),
                "/var/tmp/hagibis-lexar-target/release/libhgb_mojo_arrow_ipc.so",
                "/var/tmp/hagibis-target/release/libhgb_mojo_arrow_ipc.so",
                "/home/toshiba/hagibis/target/release/libhgb_mojo_arrow_ipc.so",
                os.path.join(repo_root, "target", "release", "libhgb_mojo_arrow_ipc.so"),
                "/var/tmp/hagibis-target/debug/libhgb_mojo_arrow_ipc.so",
                "libhgb_mojo_arrow_ipc.so",
            ]
        )
        for path in candidates:
            if os.path.isfile(path):
                return path
        raise FileNotFoundError(
            f"Could not locate libhgb_mojo_arrow_ipc.so in candidates: {candidates}"
        )

    def abi_sizes(self) -> Tuple[int, int]:
        s_sz = ctypes.c_int32(0)
        a_sz = ctypes.c_int32(0)
        rc = self.lib.hgb_mojo_arrow_abi_sizes(ctypes.byref(s_sz), ctypes.byref(a_sz))
        if rc != 0:
            raise RuntimeError(f"hgb_mojo_arrow_abi_sizes failed: rc={rc}")
        return int(s_sz.value), int(a_sz.value)

    def arrow_cosine_batch(
        self, query_array: ArrowArray, keys_array: ArrowArray, num_rows: int, dim: int
    ) -> List[float]:
        out_buf = (ctypes.c_float * max(1, num_rows))()
        rc = self.lib.hgb_mojo_arrow_cosine_batch(
            ctypes.byref(query_array),
            ctypes.byref(keys_array),
            out_buf,
            ctypes.c_int32(num_rows),
            ctypes.c_int32(dim),
        )
        if rc < 0:
            raise RuntimeError(f"hgb_mojo_arrow_cosine_batch failed with code {rc}")
        return [float(out_buf[i]) for i in range(num_rows)]

    def arrow_int8_dequant_dot(
        self,
        weights_array: ArrowArray,
        scales: Sequence[float],
        inputs: Sequence[float],
        length: int,
    ) -> float:
        if length < 0:
            raise ValueError(f"Negative length {length} rejected")
        if len(inputs) < length:
            raise ValueError(f"Input vector shorter than length ({len(inputs)} < {length})")
        required_scales = length if weights_array.n_children == 0 else max(0, int(weights_array.length))
        if len(scales) < required_scales:
            raise ValueError(f"Scales shorter than required ({len(scales)} < {required_scales})")
        s_arr = (ctypes.c_float * max(1, len(scales)))(*scales)
        x_arr = (ctypes.c_float * max(1, len(inputs)))(*inputs)
        out_val = ctypes.c_double(0.0)
        rc = self.lib.hgb_mojo_arrow_int8_dequant_dot(
            ctypes.byref(weights_array),
            s_arr,
            x_arr,
            ctypes.byref(out_val),
            ctypes.c_int32(length),
        )
        if rc < 0:
            raise RuntimeError(f"hgb_mojo_arrow_int8_dequant_dot failed with code {rc}")
        return float(out_val.value)

    def flatbuf_verify_and_sum_f32_mmap(
        self, buf: Union[mmap.mmap, bytearray, memoryview, bytes], offset: int = 0, length: Optional[int] = None
    ) -> Tuple[int, float]:
        """Calls Mojo directly on POSIX `mmap` memory without copying payload bytes."""
        if offset < 0 or offset > len(buf):
            raise FlatBufferVerificationError(f"Invalid mmap slice offset={offset}")
        n = (len(buf) - offset) if length is None else int(length)
        if n < 0 or offset + n > len(buf):
            raise FlatBufferVerificationError(
                f"Invalid mmap slice bounds: offset={offset}, length={n}, total={len(buf)}"
            )
        out_sum = ctypes.c_double(0.0)
        if isinstance(buf, bytes):
            if n == 0:
                c_arr = (ctypes.c_uint8 * 1)(0)
            else:
                c_arr = (ctypes.c_uint8 * n).from_buffer_copy(buf[offset : offset + n])
            ptr = ctypes.cast(c_arr, ctypes.POINTER(ctypes.c_uint8))
            rc = self.lib.hgb_mojo_flatbuf_verify_and_sum_f32(
                ptr, ctypes.c_int32(n), ctypes.byref(out_sum)
            )
            del ptr, c_arr
        else:
            addr = mmap_address(buf, offset)
            ptr = ctypes.cast(ctypes.c_void_p(addr), ctypes.POINTER(ctypes.c_uint8))
            rc = self.lib.hgb_mojo_flatbuf_verify_and_sum_f32(
                ptr, ctypes.c_int32(n), ctypes.byref(out_sum)
            )
            del ptr
        if rc < 0:
            raise FlatBufferVerificationError(
                f"Mojo FlatBuffer verification failed with code {rc}"
            )
        return int(rc), float(out_sum.value)

    def arrow_ring_init(
        self,
        region: PosixMmapArrowIpcRegion,
        capacity_slots: int,
        element_dim: int,
    ) -> int:
        if not hasattr(self.lib, "hgb_mojo_arrow_ring_init"):
            raise RuntimeError("hgb_mojo_arrow_ring_init missing from libhgb_mojo_arrow_ipc.so")
        addr = region.base_address(0)
        ptr = ctypes.cast(ctypes.c_void_p(addr), ctypes.POINTER(ctypes.c_uint8))
        rc = self.lib.hgb_mojo_arrow_ring_init(
            ptr,
            ctypes.c_int64(region.size),
            ctypes.c_int32(capacity_slots),
            ctypes.c_int32(element_dim),
        )
        del ptr
        if rc < 0:
            raise RuntimeError(f"hgb_mojo_arrow_ring_init failed with code {rc}")
        return int(rc)

    def arrow_ring_push_f32(
        self,
        region: PosixMmapArrowIpcRegion,
        src_array: ArrowArray,
        seq: int,
    ) -> None:
        if not hasattr(self.lib, "hgb_mojo_arrow_ring_push_f32"):
            raise RuntimeError("hgb_mojo_arrow_ring_push_f32 missing from libhgb_mojo_arrow_ipc.so")
        addr = region.base_address(0)
        ptr = ctypes.cast(ctypes.c_void_p(addr), ctypes.POINTER(ctypes.c_uint8))
        rc = self.lib.hgb_mojo_arrow_ring_push_f32(
            ptr,
            ctypes.byref(src_array),
            ctypes.c_uint64(seq),
        )
        del ptr
        if rc == -8:
            raise BufferError("Apache Arrow SPSC ring buffer is full")
        if rc < 0:
            raise RuntimeError(f"hgb_mojo_arrow_ring_push_f32 failed with code {rc}")

    def arrow_ring_pop_cosine(
        self,
        region: PosixMmapArrowIpcRegion,
        query_array: ArrowArray,
        max_items: int = 32,
    ) -> Tuple[List[int], List[float]]:
        if not hasattr(self.lib, "hgb_mojo_arrow_ring_pop_cosine"):
            raise RuntimeError("hgb_mojo_arrow_ring_pop_cosine missing from libhgb_mojo_arrow_ipc.so")
        n_max = max(1, int(max_items))
        out_scores = (ctypes.c_float * n_max)()
        out_seqs = (ctypes.c_uint64 * n_max)()
        addr = region.base_address(0)
        ptr = ctypes.cast(ctypes.c_void_p(addr), ctypes.POINTER(ctypes.c_uint8))
        popped = self.lib.hgb_mojo_arrow_ring_pop_cosine(
            ptr,
            ctypes.byref(query_array),
            out_scores,
            out_seqs,
            ctypes.c_int32(n_max),
        )
        del ptr
        if popped < 0:
            raise RuntimeError(f"hgb_mojo_arrow_ring_pop_cosine failed with code {popped}")
        return [int(out_seqs[i]) for i in range(popped)], [float(out_scores[i]) for i in range(popped)]

    def multimodal_ring_init(
        self,
        region: PosixMmapArrowIpcRegion,
        capacity_slots: int,
        output_dim: int,
    ) -> int:
        if not hasattr(self.lib, "hgb_mojo_arrow_multimodal_ring_init"):
            raise RuntimeError("hgb_mojo_arrow_multimodal_ring_init missing from libhgb_mojo_arrow_ipc.so")
        addr = region.base_address(0)
        ptr = ctypes.cast(ctypes.c_void_p(addr), ctypes.POINTER(ctypes.c_uint8))
        rc = self.lib.hgb_mojo_arrow_multimodal_ring_init(
            ptr,
            ctypes.c_int64(region.size),
            ctypes.c_int32(capacity_slots),
            ctypes.c_int32(output_dim),
        )
        del ptr
        if rc < 0:
            raise RuntimeError(f"hgb_mojo_arrow_multimodal_ring_init failed with code {rc}")
        return int(rc)

    def multimodal_push_video_u8(
        self,
        region: PosixMmapArrowIpcRegion,
        pixel_array: ArrowArray,
        width: int,
        height: int,
        channels: int = 3,
        seq: int = 1,
    ) -> None:
        if not hasattr(self.lib, "hgb_mojo_arrow_multimodal_push_video_u8"):
            raise RuntimeError("hgb_mojo_arrow_multimodal_push_video_u8 missing from libhgb_mojo_arrow_ipc.so")
        addr = region.base_address(0)
        ptr = ctypes.cast(ctypes.c_void_p(addr), ctypes.POINTER(ctypes.c_uint8))
        rc = self.lib.hgb_mojo_arrow_multimodal_push_video_u8(
            ptr,
            ctypes.byref(pixel_array),
            ctypes.c_int32(width),
            ctypes.c_int32(height),
            ctypes.c_int32(channels),
            ctypes.c_uint64(seq),
        )
        del ptr
        if rc == -8:
            raise BufferError("Multi-modal Arrow SPSC ring buffer is full")
        if rc < 0:
            raise RuntimeError(f"hgb_mojo_arrow_multimodal_push_video_u8 failed with code {rc}")

    def multimodal_push_audio_f32(
        self,
        region: PosixMmapArrowIpcRegion,
        pcm_array: ArrowArray,
        num_samples: int,
        channels: int = 1,
        seq: int = 1,
    ) -> None:
        if not hasattr(self.lib, "hgb_mojo_arrow_multimodal_push_audio_f32"):
            raise RuntimeError("hgb_mojo_arrow_multimodal_push_audio_f32 missing from libhgb_mojo_arrow_ipc.so")
        addr = region.base_address(0)
        ptr = ctypes.cast(ctypes.c_void_p(addr), ctypes.POINTER(ctypes.c_uint8))
        rc = self.lib.hgb_mojo_arrow_multimodal_push_audio_f32(
            ptr,
            ctypes.byref(pcm_array),
            ctypes.c_int32(num_samples),
            ctypes.c_int32(channels),
            ctypes.c_uint64(seq),
        )
        del ptr
        if rc == -8:
            raise BufferError("Multi-modal Arrow SPSC ring buffer is full")
        if rc < 0:
            raise RuntimeError(f"hgb_mojo_arrow_multimodal_push_audio_f32 failed with code {rc}")

    def multimodal_pop_npu_batch(
        self,
        region: PosixMmapArrowIpcRegion,
        proto_array: ArrowArray,
        proto_count: int,
        max_items: int = 32,
    ) -> List[Tuple[int, int, float, int]]:
        """Pops multi-modal frames and returns `(seq, modality, best_score, best_proto_idx)` routes."""
        if not hasattr(self.lib, "hgb_mojo_arrow_multimodal_pop_npu_batch"):
            raise RuntimeError("hgb_mojo_arrow_multimodal_pop_npu_batch missing from libhgb_mojo_arrow_ipc.so")
        n_max = max(1, int(max_items))
        out_protos = (ctypes.c_int32 * n_max)()
        out_scores = (ctypes.c_float * n_max)()
        out_modalities = (ctypes.c_uint32 * n_max)()
        out_seqs = (ctypes.c_uint64 * n_max)()
        addr = region.base_address(0)
        ptr = ctypes.cast(ctypes.c_void_p(addr), ctypes.POINTER(ctypes.c_uint8))
        popped = self.lib.hgb_mojo_arrow_multimodal_pop_npu_batch(
            ptr,
            ctypes.byref(proto_array),
            ctypes.c_int32(proto_count),
            out_protos,
            out_scores,
            out_modalities,
            out_seqs,
            ctypes.c_int32(n_max),
        )
        del ptr
        if popped < 0:
            raise RuntimeError(f"hgb_mojo_arrow_multimodal_pop_npu_batch failed with code {popped}")
        return [
            (
                int(out_seqs[i]),
                int(out_modalities[i]),
                float(out_scores[i]),
                int(out_protos[i]),
            )
            for i in range(popped)
        ]


class MojoAstWeightsBridge:
    """Python ctypes FFI bridge for Mojo AST weight quantization & integrity verification."""

    def __init__(self, lib_path: Optional[str] = None) -> None:
        self.lib_path: Optional[str] = None
        self.lib: Optional[ctypes.CDLL] = None
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        candidates: List[str] = []
        if lib_path:
            candidates.append(lib_path)
        for name in ("libhgb_mojo_ast_weights.so", "libhgb_mojo_npu.so"):
            candidates.extend(
                [
                    os.path.expanduser(f"~/.local/lib/{name}"),
                    f"/var/tmp/hagibis-lexar-target/release/{name}",
                    f"/var/tmp/hagibis-target/release/{name}",
                    os.path.join(repo_root, "target", "release", name),
                ]
            )
        for cand in candidates:
            if os.path.isfile(cand):
                try:
                    lib = ctypes.CDLL(cand)
                    if not hasattr(lib, "hgb_mojo_compile_ast_weights"):
                        continue
                    lib.hgb_mojo_compile_ast_weights.argtypes = [
                        ctypes.POINTER(ctypes.c_float),
                        ctypes.c_ssize_t,
                        ctypes.c_ssize_t,
                        ctypes.POINTER(ctypes.c_int8),
                        ctypes.POINTER(ctypes.c_float),
                        ctypes.POINTER(ctypes.c_uint64),
                    ]
                    lib.hgb_mojo_compile_ast_weights.restype = ctypes.c_int32

                    lib.hgb_mojo_eval_weight_tensor_healing.argtypes = [
                        ctypes.POINTER(ctypes.c_float),
                        ctypes.POINTER(ctypes.c_int8),
                        ctypes.POINTER(ctypes.c_float),
                        ctypes.c_ssize_t,
                        ctypes.c_ssize_t,
                        ctypes.POINTER(ctypes.c_float),
                        ctypes.POINTER(ctypes.c_int32),
                        ctypes.POINTER(ctypes.c_float),
                    ]
                    lib.hgb_mojo_eval_weight_tensor_healing.restype = ctypes.c_int32

                    if hasattr(lib, "hgb_mojo_ast_weights_verify_checksum"):
                        lib.hgb_mojo_ast_weights_verify_checksum.argtypes = [
                            ctypes.POINTER(ctypes.c_int8),
                            ctypes.POINTER(ctypes.c_float),
                            ctypes.c_ssize_t,
                            ctypes.c_ssize_t,
                            ctypes.c_uint64,
                            ctypes.POINTER(ctypes.c_uint64),
                        ]
                        lib.hgb_mojo_ast_weights_verify_checksum.restype = ctypes.c_int32

                    self.lib = lib
                    self.lib_path = cand
                    break
                except OSError:
                    continue

    @property
    def is_accelerated(self) -> bool:
        return self.lib is not None

    def compile_weights(
        self, embeddings: Sequence[Sequence[float]]
    ) -> Tuple[List[int], List[float], int]:
        num_patterns = len(embeddings)
        dim = len(embeddings[0]) if num_patterns > 0 else 0
        if num_patterns == 0 or dim <= 0:
            raise ValueError("AST embeddings matrix must be non-empty")
        flat: List[float] = []
        for row in embeddings:
            if len(row) != dim:
                raise ValueError("All AST embedding rows must have uniform dimension")
            flat.extend(float(v) for v in row)

        if self.lib is None:
            raise RuntimeError("Mojo AST weight library not loaded")

        emb_arr = (ctypes.c_float * (num_patterns * dim))(*flat)
        out_q = (ctypes.c_int8 * (num_patterns * dim))()
        out_s = (ctypes.c_float * num_patterns)()
        out_chk = ctypes.c_uint64(0)
        rc = self.lib.hgb_mojo_compile_ast_weights(
            emb_arr, num_patterns, dim, out_q, out_s, ctypes.byref(out_chk)
        )
        if rc < 0:
            raise RuntimeError(f"hgb_mojo_compile_ast_weights failed with code {rc}")
        return [int(out_q[i]) for i in range(num_patterns * dim)], [float(out_s[r]) for r in range(num_patterns)], int(out_chk.value)

    def verify_checksum(
        self,
        quantized_i8: Sequence[int],
        scales: Sequence[float],
        num_patterns: int,
        dim: int,
        expected_checksum: int,
    ) -> Tuple[bool, int]:
        if self.lib is None or not hasattr(self.lib, "hgb_mojo_ast_weights_verify_checksum"):
            raise RuntimeError("hgb_mojo_ast_weights_verify_checksum unavailable")
        q_arr = (ctypes.c_int8 * max(1, num_patterns * dim))(*quantized_i8)
        s_arr = (ctypes.c_float * max(1, num_patterns))(*scales)
        computed = ctypes.c_uint64(0)
        rc = self.lib.hgb_mojo_ast_weights_verify_checksum(
            q_arr, s_arr, num_patterns, dim, ctypes.c_uint64(expected_checksum), ctypes.byref(computed)
        )
        return rc == 0, int(computed.value)

    def eval_healing(
        self,
        query: Sequence[float],
        quantized_i8: Sequence[int],
        scales: Sequence[float],
        num_patterns: int,
        dim: int,
    ) -> Tuple[int, float, List[float]]:
        if self.lib is None:
            raise RuntimeError("Mojo AST weight library not loaded")
        if len(query) != dim:
            raise ValueError(f"Query dim {len(query)} != {dim}")
        q_arr = (ctypes.c_float * dim)(*(float(v) for v in query))
        w_arr = (ctypes.c_int8 * max(1, num_patterns * dim))(*quantized_i8)
        s_arr = (ctypes.c_float * max(1, num_patterns))(*scales)
        scores_arr = (ctypes.c_float * max(1, num_patterns))()
        best_idx = ctypes.c_int32(-1)
        best_score = ctypes.c_float(0.0)
        rc = self.lib.hgb_mojo_eval_weight_tensor_healing(
            q_arr,
            w_arr,
            s_arr,
            num_patterns,
            dim,
            scores_arr,
            ctypes.byref(best_idx),
            ctypes.byref(best_score),
        )
        if rc < 0:
            raise RuntimeError(f"hgb_mojo_eval_weight_tensor_healing failed with code {rc}")
        return int(best_idx.value), float(best_score.value), [float(scores_arr[i]) for i in range(num_patterns)]


# ============================================================================
# PHASE 2 (v3.0): UNIFIED COGNITIVE TENSOR ZERO-COPY SHM FABRIC ("HGBCOG03")
# ============================================================================

def _fnv1a_f32_py(values: Sequence[float]) -> int:
    h = 0x811C9DC5
    for val in values:
        bits = struct.unpack("<I", struct.pack("<f", float(val)))[0]
        h = ((h ^ bits) * 0x01000193) & 0xFFFFFFFF
    return h


class UnifiedCognitiveTensorFabric:
    """Zero-copy `MAP_SHARED` cognitive tensor fabric shared across Python OTel, Mojo NPU, and Rust."""

    def __init__(
        self,
        shm_path: Union[str, os.PathLike[str]],
        *,
        capacity_slots: int = 64,
        tensor_dim: int = 16,
        create_if_missing: bool = True,
    ) -> None:
        if capacity_slots < 2 or (capacity_slots & (capacity_slots - 1)) != 0:
            raise ValueError("capacity_slots must be a power of two >= 2")
        if not (8 <= tensor_dim <= 4096):
            raise ValueError("tensor_dim must be in [8, 4096]")

        self.shm_path = os.fspath(shm_path)
        slot_bytes = align_up(64 + tensor_dim * 4, 64)
        need_bytes = align_up(128 + capacity_slots * slot_bytes, 4096)

        exists_valid = False
        if os.path.isfile(self.shm_path) and os.path.getsize(self.shm_path) >= 128:
            with open(self.shm_path, "rb") as fh:
                hdr = fh.read(24)
            if len(hdr) == 24:
                magic, _ver, e_cap, e_slot, e_dim = struct.unpack("<QIIII", hdr)
                if magic == HGB_COGNITIVE_FABRIC_MAGIC and e_cap >= 2 and 8 <= e_dim <= 4096:
                    exists_valid = True
                    capacity_slots = int(e_cap)
                    slot_bytes = int(e_slot)
                    tensor_dim = int(e_dim)
                    need_bytes = os.path.getsize(self.shm_path)

        if not exists_valid and not create_if_missing:
            raise FileNotFoundError(f"Cognitive SHM fabric missing or uninitialized: {self.shm_path}")

        os.makedirs(os.path.dirname(os.path.abspath(self.shm_path)) or ".", exist_ok=True)
        self.capacity_slots = capacity_slots
        self.tensor_dim = tensor_dim
        self.slot_bytes = slot_bytes
        self.region = PosixMmapArrowIpcRegion(self.shm_path, need_bytes, create=not exists_valid)
        self._arrow_lib: Optional[ctypes.CDLL] = None
        self._npu_lib: Optional[ctypes.CDLL] = None
        self._bind_optional_mojo()

        if not exists_valid:
            self._init_header(need_bytes)

    def _bind_optional_mojo(self) -> None:
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        dirs = [
            os.path.expanduser("~/.local/lib"),
            "/var/tmp/hagibis-lexar-target/release",
            "/var/tmp/hagibis-target/release",
            "/home/toshiba/hagibis/target/release",
            os.path.join(repo_root, "target", "release"),
        ]
        for d in dirs:
            if self._arrow_lib is None:
                p_arr = os.path.join(d, "libhgb_mojo_arrow_ipc.so")
                if os.path.isfile(p_arr):
                    try:
                        lib = ctypes.CDLL(p_arr)
                        if hasattr(lib, "hgb_mojo_cognitive_fabric_init") and hasattr(
                            lib, "hgb_mojo_cognitive_fabric_ingest_otel_f32"
                        ):
                            lib.hgb_mojo_cognitive_fabric_init.argtypes = [
                                ctypes.POINTER(ctypes.c_uint8),
                                ctypes.c_int64,
                                ctypes.c_int32,
                                ctypes.c_int32,
                            ]
                            lib.hgb_mojo_cognitive_fabric_init.restype = ctypes.c_int32
                            lib.hgb_mojo_cognitive_fabric_ingest_otel_f32.argtypes = [
                                ctypes.POINTER(ctypes.c_uint8),
                                ctypes.POINTER(ArrowArray),
                                ctypes.c_int32,
                                ctypes.c_uint32,
                                ctypes.c_uint64,
                                ctypes.c_uint64,
                            ]
                            lib.hgb_mojo_cognitive_fabric_ingest_otel_f32.restype = ctypes.c_int32
                            self._arrow_lib = lib
                    except OSError:
                        pass
            if self._npu_lib is None:
                p_npu = os.path.join(d, "libhgb_mojo_npu.so")
                if os.path.isfile(p_npu):
                    try:
                        lib = ctypes.CDLL(p_npu)
                        if hasattr(lib, "hgb_mojo_npu_route_cognitive_fabric_zero_copy"):
                            lib.hgb_mojo_npu_route_cognitive_fabric_zero_copy.argtypes = [
                                ctypes.POINTER(ctypes.c_uint8),
                                ctypes.POINTER(ctypes.c_float),
                                ctypes.c_int32,
                                ctypes.c_float,
                                ctypes.c_int32,
                                ctypes.c_float,
                                ctypes.POINTER(ctypes.c_int32),
                                ctypes.POINTER(ctypes.c_float),
                                ctypes.POINTER(ctypes.c_int32),
                                ctypes.POINTER(ctypes.c_uint64),
                                ctypes.c_int32,
                            ]
                            lib.hgb_mojo_npu_route_cognitive_fabric_zero_copy.restype = ctypes.c_int32
                            self._npu_lib = lib
                    except OSError:
                        pass

    def _init_header(self, total_bytes: int) -> None:
        if self._arrow_lib is not None:
            addr = self.region.base_address(0)
            ptr = ctypes.cast(ctypes.c_void_p(addr), ctypes.POINTER(ctypes.c_uint8))
            rc = self._arrow_lib.hgb_mojo_cognitive_fabric_init(
                ptr,
                ctypes.c_int64(total_bytes),
                ctypes.c_int32(self.capacity_slots),
                ctypes.c_int32(self.tensor_dim),
            )
            del ptr
            if rc < 0:
                raise RuntimeError(f"hgb_mojo_cognitive_fabric_init failed rc={rc}")
            return

        mm = self.region.mm
        assert mm is not None
        mm[0:128] = b"\x00" * 128
        struct.pack_into(
            "<QIIII",
            mm,
            0,
            HGB_COGNITIVE_FABRIC_MAGIC,
            3,
            self.capacity_slots,
            self.slot_bytes,
            self.tensor_dim,
        )

    def cursors(self) -> Tuple[int, int]:
        mm = self.region.mm
        assert mm is not None
        head = struct.unpack_from("<Q", mm, 64)[0]
        tail = struct.unpack_from("<Q", mm, 96)[0]
        return int(head), int(tail)

    def ingest_otel_metrics_zero_copy(
        self,
        metrics: Sequence[float],
        *,
        source_kind: int = 1,
        seq: int = 1,
        timestamp_ns: int = 0,
    ) -> int:
        """Streams raw OTel Float32 channels directly into a 64-byte-aligned SHM cognitive tensor slot."""
        vals = [float(x) if math.isfinite(float(x)) else 0.0 for x in metrics]
        if not vals:
            raise ValueError("metrics must be non-empty")

        if self._arrow_lib is not None:
            raw_arr = (ctypes.c_float * len(vals))(*vals)
            raw_addr = ctypes.addressof(raw_arr)
            arrow_arr = make_arrow_array_from_buffer_addrs(
                len(vals), [0, raw_addr], keep_alive=raw_arr
            )
            try:
                base_addr = self.region.base_address(0)
                ptr = ctypes.cast(ctypes.c_void_p(base_addr), ctypes.POINTER(ctypes.c_uint8))
                rc = self._arrow_lib.hgb_mojo_cognitive_fabric_ingest_otel_f32(
                    ptr,
                    ctypes.byref(arrow_arr),
                    ctypes.c_int32(len(vals)),
                    ctypes.c_uint32(source_kind),
                    ctypes.c_uint64(seq),
                    ctypes.c_uint64(timestamp_ns),
                )
                del ptr
            finally:
                release_arrow_array(arrow_arr)
            if rc == -8:
                raise BufferError("Cognitive tensor SHM fabric ring is full")
            if rc < 0:
                raise RuntimeError(f"hgb_mojo_cognitive_fabric_ingest_otel_f32 failed rc={rc}")
            return int(rc)

        mm = self.region.mm
        assert mm is not None
        head, tail = self.cursors()
        if head - tail >= self.capacity_slots:
            dropped = struct.unpack_from("<Q", mm, 72)[0] + 1
            struct.pack_into("<Q", mm, 72, dropped)
            raise BufferError("Cognitive tensor SHM fabric ring is full")

        slot_idx = head & (self.capacity_slots - 1)
        slot_off = 128 + slot_idx * self.slot_bytes
        n_in = len(vals)
        proj = [0.0] * self.tensor_dim
        if n_in == self.tensor_dim:
            proj = list(vals)
        else:
            for idx in range(self.tensor_dim):
                sv = vals[idx % n_in]
                harm = 1.0 if idx < n_in else (0.5 if ((idx // n_in) & 1) == 1 else -0.5)
                proj[idx] += sv * harm

        norm = math.sqrt(sum(v * v for v in proj))
        if norm > 1e-12:
            proj = [v / norm for v in proj]
        ck = _fnv1a_f32_py(proj)

        mm[slot_off : slot_off + 64] = b"\x00" * 64
        struct.pack_into(
            "<IIIIQQif",
            mm,
            slot_off,
            int(source_kind),
            self.tensor_dim,
            ck,
            0,
            int(seq),
            int(timestamp_ns),
            -1,
            0.0,
        )
        f_bytes = array.array("f", proj).tobytes()
        mm[slot_off + 64 : slot_off + 64 + len(f_bytes)] = f_bytes
        struct.pack_into("<Q", mm, 64, head + 1)
        return int(slot_idx)

    def borrow_slot_arrow_array(self, slot_cursor: int) -> Tuple[ArrowArray, int]:
        """Exports a zero-copy `ArrowArray` whose `buffers[1]` points straight into the SHM tensor slot."""
        head, _ = self.cursors()
        if slot_cursor >= head:
            raise IndexError(f"slot_cursor {slot_cursor} >= head {head}")
        slot_idx = int(slot_cursor) & (self.capacity_slots - 1)
        data_off = 128 + slot_idx * self.slot_bytes + 64
        data_addr = self.region.base_address(data_off)
        arr = make_arrow_array_from_buffer_addrs(self.tensor_dim, [0, data_addr])
        return arr, data_addr

    def route_pending_npu_zero_copy(
        self,
        prototypes: Sequence[Sequence[float]],
        *,
        cpu_temp_c: float = 55.0,
        npu_available: bool = True,
        gpu_vram_free_mb: float = 1024.0,
        max_items: int = 32,
    ) -> List[Dict[str, Any]]:
        if not prototypes:
            raise ValueError("prototypes must be non-empty")
        flat_p: List[float] = []
        for row in prototypes:
            if len(row) != self.tensor_dim:
                raise ValueError(f"Prototype row dim {len(row)} != {self.tensor_dim}")
            flat_p.extend(float(v) for v in row)
        n_protos = len(prototypes)
        cap = max(1, int(max_items))

        if self._npu_lib is not None:
            p_arr = (ctypes.c_float * len(flat_p))(*flat_p)
            out_protos = (ctypes.c_int32 * cap)()
            out_scores = (ctypes.c_float * cap)()
            out_backends = (ctypes.c_int32 * cap)()
            out_seqs = (ctypes.c_uint64 * cap)()
            base_addr = self.region.base_address(0)
            ptr = ctypes.cast(ctypes.c_void_p(base_addr), ctypes.POINTER(ctypes.c_uint8))
            rc = self._npu_lib.hgb_mojo_npu_route_cognitive_fabric_zero_copy(
                ptr,
                p_arr,
                ctypes.c_int32(n_protos),
                ctypes.c_float(cpu_temp_c),
                ctypes.c_int32(1 if npu_available else 0),
                ctypes.c_float(gpu_vram_free_mb),
                out_protos,
                out_scores,
                out_backends,
                out_seqs,
                ctypes.c_int32(cap),
            )
            del ptr
            if rc < 0:
                raise RuntimeError(f"hgb_mojo_npu_route_cognitive_fabric_zero_copy failed rc={rc}")
            return [
                {
                    "seq": int(out_seqs[i]),
                    "best_prototype_idx": int(out_protos[i]),
                    "cosine_similarity": float(out_scores[i]),
                    "selected_backend": int(out_backends[i]),
                    "mojo_accelerated": True,
                }
                for i in range(rc)
            ]

        mm = self.region.mm
        assert mm is not None
        head, tail = self.cursors()
        if head <= tail:
            return []
        to_route = min(head - tail, cap)
        backend = 1 if npu_available else 0
        results: List[Dict[str, Any]] = []
        for k in range(to_route):
            slot_idx = (tail + k) & (self.capacity_slots - 1)
            slot_off = 128 + slot_idx * self.slot_bytes
            expected_ck = struct.unpack_from("<I", mm, slot_off + 8)[0]
            seq = struct.unpack_from("<Q", mm, slot_off + 16)[0]
            vec = list(struct.unpack_from(f"<{self.tensor_dim}f", mm, slot_off + 64))
            if _fnv1a_f32_py(vec) != expected_ck:
                raise RuntimeError("Cognitive tensor checksum mismatch in SHM")
            v_norm = math.sqrt(sum(x * x for x in vec))
            best_p = 0
            best_s = -2.0
            for p_idx, prow in enumerate(prototypes):
                p_norm = math.sqrt(sum(float(x) ** 2 for x in prow))
                denom = v_norm * p_norm
                sim = (sum(a * float(b) for a, b in zip(vec, prow)) / denom) if denom > 1e-12 else 0.0
                sim = max(-1.0, min(1.0, sim))
                if p_idx == 0 or sim > best_s:
                    best_s = sim
                    best_p = p_idx
            struct.pack_into("<I", mm, slot_off + 12, backend)
            struct.pack_into("<if", mm, slot_off + 32, best_p, best_s)
            results.append(
                {
                    "seq": int(seq),
                    "best_prototype_idx": best_p,
                    "cosine_similarity": best_s,
                    "selected_backend": backend,
                    "mojo_accelerated": False,
                }
            )
        consumed = struct.unpack_from("<Q", mm, 104)[0] + to_route
        struct.pack_into("<Q", mm, 104, consumed)
        struct.pack_into("<Q", mm, 96, tail + to_route)
        return results

    def close(self) -> None:
        self.region.close()
