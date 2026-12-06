#!/usr/bin/env python3
"""
component_model_cabi.py

Pure WASI 0.2 Component Model Canonical ABI Zero-Copy Linear Memory Client.
Provides bit-exact binary layout parity with:
  - wit/component-model.wit (`canonical-abi-interchange`, `neural-routing-abi`)
  - crates/hgb-wasm-kernel/src/component_abi_ipc.rs (`CanonicalLinearArena`)
  - mojo/kernels/npu_tensor_router.mojo (`hgb_mojo_component_abi_neural_route`,
    `hgb_mojo_component_abi_tensor_dispatch`)
"""

from __future__ import annotations

import array
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
import math
import mmap
import os
import struct
import time
from typing import Dict, Iterator, List, Optional, Sequence, Tuple, Union
import zlib


# ============================================================================
# CANONICAL ABI CONSTANTS & WIRE STRUCTS (EXACT PARITY WITH RUST & MOJO)
# ============================================================================

CABI_ARENA_MAGIC = 0x4847424341424932  # "HGBCABI2"
CABI_ABI_VERSION = 2
CABI_ARENA_HEADER_SIZE = 64
CABI_ARENA_DATA_START = 4096

CABI_FREE_BLOCK_MAGIC = 0x46524545  # "FREE"
CABI_FREE_BLOCK_MIN_BYTES = 16

NEURAL_ROUTE_DESC_MAGIC = 0x48474E52  # "HGNR"

CABI_METRIC_COSINE = 0
CABI_METRIC_DOT_PRODUCT = 1

CABI_OP_DOT_PRODUCT = 0
CABI_OP_COSINE_SIMILARITY = 1
CABI_OP_RELU_INPLACE = 2
CABI_OP_NEURAL_ROUTE_COSINE = 3
CABI_OP_NEURAL_ROUTE_DOT = 4

CABI_ARENA_FLAG_ACTIVE = 1 << 0
CABI_ARENA_FLAG_SHARED_MMAP = 1 << 1
CABI_ARENA_FLAG_SIMD_64 = 1 << 2

WASM_PAGE_SIZE = 65536

# Little-endian binary structs matching Rust #[repr(C)]
# CabiArenaHeader (64 bytes): magic:u64, abi_version:u32, arena_bytes:u32,
# bump_cursor:u32, free_list_head:u32, alloc_count:u64, free_count:u64,
# generation_epoch:u64, flags:u32, active_leases:u32, reserved_checksum:u64
ARENA_HEADER_STRUCT = struct.Struct("<QIIIIQQQIIQ")
# CabiFreeBlock (16 bytes): next_free:u32, block_size:u32, magic:u32, align:u32
FREE_BLOCK_STRUCT = struct.Struct("<IIII")
# CabiSlice (8 bytes): ptr:u32, len:u32
CABI_SLICE_STRUCT = struct.Struct("<II")
# NeuralRouteDescriptor (48 bytes)
NEURAL_ROUTE_DESC_STRUCT = struct.Struct("<IIIIIIIIIIif")
# OtelSpanFrameView (72 bytes)
OTEL_SPAN_FRAME_STRUCT = struct.Struct("<QQQQQQIIIIII")

assert ARENA_HEADER_STRUCT.size == CABI_ARENA_HEADER_SIZE
assert FREE_BLOCK_STRUCT.size == 16
assert CABI_SLICE_STRUCT.size == 8
assert NEURAL_ROUTE_DESC_STRUCT.size == 48
assert OTEL_SPAN_FRAME_STRUCT.size == 72


@dataclass(frozen=True)
class CabiSlice:
    """WASI 0.2 Canonical ABI `(ptr, len)` descriptor for `list<T>` and `string`."""

    ptr: int
    length: int

    def byte_len(self, elem_size: int) -> int:
        return self.length * elem_size


@dataclass(frozen=True)
class CabiArenaHeader:
    magic: int
    abi_version: int
    arena_bytes: int
    bump_cursor: int
    free_list_head: int
    alloc_count: int
    free_count: int
    generation_epoch: int
    flags: int
    active_leases: int
    reserved_checksum: int


@dataclass(frozen=True)
class BorrowedTensorSlice:
    """Zero-copy borrowed tensor handle referencing linear memory offset, count, and epoch."""

    handle_id: int
    slice: CabiSlice
    elem_kind: str
    elem_size: int
    generation: int


@dataclass(frozen=True)
class OtelSpanFrameView:
    """Zero-copy OpenTelemetry span descriptor referencing UTF-8 name/attrs inside linear memory."""

    trace_id_hi: int
    trace_id_lo: int
    span_id: int
    parent_span_id: int
    start_unix_ns: int
    duration_ns: int
    name_ptr: int
    name_len: int
    attrs_ptr: int
    attrs_len: int
    status_code: int
    flags: int


@dataclass(frozen=True)
class NeuralRouteResult:
    best_index: int
    best_score: float
    scores_slice: CabiSlice
    evaluated_candidates: int
    status_code: int
    backend_mode: str
    scores: List[float]


def _align_up(val: int, align: int) -> int:
    if align <= 0 or (align & (align - 1)) != 0:
        raise ValueError(f"Alignment must be a non-zero power of two, got {align}")
    mask = align - 1
    return (val + mask) & ~mask


def _discover_mojo_npu_library(explicit_path: Optional[str] = None) -> Tuple[Optional[ctypes.CDLL], Optional[str]]:
    candidates: List[str] = []
    if explicit_path is not None:
        candidates.append(explicit_path)
    else:
        env_path = os.environ.get("HGB_MOJO_NPU_LIB_PATH")
        if env_path:
            candidates.append(env_path)
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        candidates.extend([
            "/var/tmp/hagibis-target/release/libhgb_mojo_npu.so",
            "/home/toshiba/hagibis/target/release/libhgb_mojo_npu.so",
            "/var/tmp/hagibis-target/debug/libhgb_mojo_npu.so",
            os.path.join(repo_root, "target", "release", "libhgb_mojo_npu.so"),
            os.path.join(repo_root, "target", "debug", "libhgb_mojo_npu.so"),
            "libhgb_mojo_npu.so",
        ])

    for candidate in candidates:
        if candidate and (os.path.exists(candidate) or candidate == "libhgb_mojo_npu.so"):
            try:
                lib = ctypes.CDLL(candidate)
                return lib, candidate
            except OSError:
                continue
    return None, None


class ComponentModelCabiClient:
    """
    Zero-copy WASI 0.2 Component Model Canonical ABI linear memory client.

    Maps a POSIX shared/anonymous memory arena via `mmap.mmap`, exposes zero-copy
    `memoryview` tensor slices, implements `cabi_realloc` + `cabi_post` bump/free-list
    allocation, interoperates directly with Rust `CanonicalLinearArena` files, and
    dispatches directly to native Mojo SIMD kernels in `libhgb_mojo_npu.so` when loaded.
    """

    def __init__(
        self,
        path: Optional[str] = None,
        capacity_bytes: int = 1024 * 1024,
        *,
        anonymous: bool = False,
        attach: bool = False,
        lib_path: Optional[str] = None,
        force_fallback: bool = False,
        unlink_on_close: bool = False,
    ) -> None:
        self.anonymous = bool(anonymous)
        self.unlink_on_close = bool(unlink_on_close) and not self.anonymous
        self._file = None
        self._mm: Optional[mmap.mmap] = None
        self._leases: Dict[int, BorrowedTensorSlice] = {}
        self._next_handle_id = 1

        if self.anonymous:
            self.path = None
            cap = self._round_page_size(capacity_bytes)
            self.capacity_bytes = cap
            self._mm = mmap.mmap(-1, cap, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            self._init_header()
        else:
            if path:
                self.path = path
            elif os.path.exists("/dev/shm") and os.access("/dev/shm", os.W_OK):
                self.path = "/dev/shm/hgb_component_model_cabi.arena"
            else:
                self.path = "/tmp/hgb_component_model_cabi.arena"

            if attach:
                if not os.path.exists(self.path):
                    raise FileNotFoundError(f"Shared arena file does not exist: {self.path}")
                file_size = os.path.getsize(self.path)
                if file_size < CABI_ARENA_DATA_START:
                    raise ValueError(f"Arena file too small ({file_size} bytes): {self.path}")
                self.capacity_bytes = file_size
                self._file = open(self.path, "r+b")
                self._mm = mmap.mmap(self._file.fileno(), self.capacity_bytes)
                self.read_header()  # validates magic + abi_version
            else:
                cap = self._round_page_size(capacity_bytes)
                self.capacity_bytes = cap
                os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
                with open(self.path, "wb") as f:
                    f.seek(cap - 1)
                    f.write(b"\0")
                self._file = open(self.path, "r+b")
                self._mm = mmap.mmap(self._file.fileno(), cap)
                self._init_header()

        self._lib: Optional[ctypes.CDLL] = None
        self._lib_path: Optional[str] = None
        self._fn_neural_route = None
        self._fn_tensor_dispatch = None

        if not force_fallback:
            self._lib, self._lib_path = _discover_mojo_npu_library(lib_path)
            if self._lib is not None:
                self._bind_mojo_symbols()

    @staticmethod
    def _round_page_size(capacity_bytes: int) -> int:
        cap = max(int(capacity_bytes), WASM_PAGE_SIZE)
        rem = cap % WASM_PAGE_SIZE
        return cap if rem == 0 else cap + (WASM_PAGE_SIZE - rem)

    def _bind_mojo_symbols(self) -> None:
        if self._lib is None:
            return
        if hasattr(self._lib, "hgb_mojo_component_abi_neural_route"):
            fn = self._lib.hgb_mojo_component_abi_neural_route
            fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint32]
            fn.restype = ctypes.c_int32
            self._fn_neural_route = fn
        if hasattr(self._lib, "hgb_mojo_component_abi_tensor_dispatch"):
            dfn = self._lib.hgb_mojo_component_abi_tensor_dispatch
            dfn.argtypes = [
                ctypes.c_void_p,
                ctypes.c_uint64,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_uint32,
            ]
            dfn.restype = ctypes.c_int32
            self._fn_tensor_dispatch = dfn

    @property
    def has_component_abi_mojo(self) -> bool:
        return self._fn_neural_route is not None and self._fn_tensor_dispatch is not None

    @property
    def loaded_mojo_path(self) -> Optional[str]:
        return self._lib_path

    @property
    def backend_mode(self) -> str:
        return "mojo_component_abi" if self.has_component_abi_mojo else "python_memoryview"

    def _require_mm(self) -> mmap.mmap:
        if self._mm is None:
            raise RuntimeError("ComponentModelCabiClient arena is closed")
        return self._mm

    def _init_header(self, generation_epoch: int = 1) -> CabiArenaHeader:
        mm = self._require_mm()
        flags = CABI_ARENA_FLAG_ACTIVE | CABI_ARENA_FLAG_SHARED_MMAP | CABI_ARENA_FLAG_SIMD_64
        ARENA_HEADER_STRUCT.pack_into(
            mm,
            0,
            CABI_ARENA_MAGIC,
            CABI_ABI_VERSION,
            self.capacity_bytes,
            CABI_ARENA_DATA_START,
            0,
            0,
            0,
            generation_epoch,
            flags,
            0,
            0,
        )
        return self.read_header()

    def _write_header(self, hdr: CabiArenaHeader) -> None:
        mm = self._require_mm()
        ARENA_HEADER_STRUCT.pack_into(
            mm,
            0,
            hdr.magic,
            hdr.abi_version,
            hdr.arena_bytes,
            hdr.bump_cursor,
            hdr.free_list_head,
            hdr.alloc_count,
            hdr.free_count,
            hdr.generation_epoch,
            hdr.flags,
            hdr.active_leases,
            hdr.reserved_checksum,
        )

    def read_header(self) -> CabiArenaHeader:
        mm = self._require_mm()
        fields = ARENA_HEADER_STRUCT.unpack_from(mm, 0)
        hdr = CabiArenaHeader(*fields)
        if hdr.magic != CABI_ARENA_MAGIC:
            raise ValueError(f"Invalid CABI arena magic: expected 0x{CABI_ARENA_MAGIC:x}, got 0x{hdr.magic:x}")
        if hdr.abi_version != CABI_ABI_VERSION:
            raise ValueError(f"Unsupported CABI ABI version: {hdr.abi_version}")
        if hdr.bump_cursor < CABI_ARENA_DATA_START or hdr.bump_cursor > self.capacity_bytes:
            raise ValueError(f"Corrupt bump_cursor {hdr.bump_cursor} for capacity {self.capacity_bytes}")
        return hdr

    def reset(self) -> CabiArenaHeader:
        hdr = self.read_header()
        self._leases.clear()
        return self._init_header(generation_epoch=hdr.generation_epoch + 1)

    def _push_free_block(self, mm: mmap.mmap, hdr: CabiArenaHeader, ptr: int, byte_size: int, align: int) -> CabiArenaHeader:
        if byte_size < CABI_FREE_BLOCK_MIN_BYTES:
            return hdr
        FREE_BLOCK_STRUCT.pack_into(mm, ptr, hdr.free_list_head, byte_size, CABI_FREE_BLOCK_MAGIC, align)
        return CabiArenaHeader(
            magic=hdr.magic,
            abi_version=hdr.abi_version,
            arena_bytes=hdr.arena_bytes,
            bump_cursor=hdr.bump_cursor,
            free_list_head=ptr,
            alloc_count=hdr.alloc_count,
            free_count=hdr.free_count,
            generation_epoch=hdr.generation_epoch,
            flags=hdr.flags,
            active_leases=hdr.active_leases,
            reserved_checksum=hdr.reserved_checksum,
        )

    def cabi_post(self, ptr: int, byte_size: int, align: int = 4) -> None:
        """WASI 0.2 Canonical ABI post-return deallocator reclaiming linear memory blocks."""
        if ptr == 0 or byte_size == 0:
            return
        mm = self._require_mm()
        hdr = self.read_header()
        if ptr < CABI_ARENA_DATA_START or (ptr + byte_size) > hdr.bump_cursor:
            raise MemoryError(f"cabi_post out of bounds: ptr={ptr}, size={byte_size}, bump={hdr.bump_cursor}")

        if (ptr + byte_size) == hdr.bump_cursor:
            hdr = CabiArenaHeader(
                magic=hdr.magic,
                abi_version=hdr.abi_version,
                arena_bytes=hdr.arena_bytes,
                bump_cursor=ptr,
                free_list_head=hdr.free_list_head,
                alloc_count=hdr.alloc_count,
                free_count=hdr.free_count + 1,
                generation_epoch=hdr.generation_epoch,
                flags=hdr.flags,
                active_leases=hdr.active_leases,
                reserved_checksum=hdr.reserved_checksum,
            )
        else:
            hdr = self._push_free_block(mm, hdr, ptr, byte_size, align)
            hdr = CabiArenaHeader(
                magic=hdr.magic,
                abi_version=hdr.abi_version,
                arena_bytes=hdr.arena_bytes,
                bump_cursor=hdr.bump_cursor,
                free_list_head=hdr.free_list_head,
                alloc_count=hdr.alloc_count,
                free_count=hdr.free_count + 1,
                generation_epoch=hdr.generation_epoch,
                flags=hdr.flags,
                active_leases=hdr.active_leases,
                reserved_checksum=hdr.reserved_checksum,
            )
        self._write_header(hdr)

    def cabi_realloc(self, old_ptr: int, old_size: int, align: int, new_size: int) -> int:
        """WASI 0.2 Canonical ABI `cabi_realloc` aligned bump + free-list allocator."""
        if align <= 0 or (align & (align - 1)) != 0 or align > 4096:
            raise ValueError(f"Invalid alignment {align}")
        if new_size < 0 or old_size < 0:
            raise ValueError("Sizes must be non-negative")

        mm = self._require_mm()
        hdr = self.read_header()
        eff_cap = min(self.capacity_bytes, hdr.arena_bytes)

        if new_size == 0:
            if old_ptr != 0 and old_size > 0:
                self.cabi_post(old_ptr, old_size, align)
            return align

        if old_ptr != 0:
            if old_ptr < CABI_ARENA_DATA_START or (old_ptr + old_size) > hdr.bump_cursor:
                raise MemoryError(f"Invalid old_ptr={old_ptr}, old_size={old_size}")

            if new_size <= old_size and (old_ptr & (align - 1)) == 0:
                if (old_size - new_size) >= 32:
                    tail_start = _align_up(old_ptr + new_size, 16)
                    old_end = old_ptr + old_size
                    if tail_start < old_end and (old_end - tail_start) >= CABI_FREE_BLOCK_MIN_BYTES:
                        hdr = self._push_free_block(mm, hdr, tail_start, old_end - tail_start, 16)
                        self._write_header(hdr)
                return old_ptr

            if (old_ptr + old_size) == hdr.bump_cursor and (old_ptr & (align - 1)) == 0:
                new_end = old_ptr + new_size
                if new_end > eff_cap:
                    raise MemoryError(f"Arena OOM: requested {new_end} > cap {eff_cap}")
                raw_mv = memoryview(mm)
                zview = raw_mv[old_ptr + old_size : new_end]
                try:
                    zview[:] = b"\x00" * (new_end - (old_ptr + old_size))
                finally:
                    zview.release()
                    raw_mv.release()
                hdr = CabiArenaHeader(
                    magic=hdr.magic,
                    abi_version=hdr.abi_version,
                    arena_bytes=hdr.arena_bytes,
                    bump_cursor=new_end,
                    free_list_head=hdr.free_list_head,
                    alloc_count=hdr.alloc_count,
                    free_count=hdr.free_count,
                    generation_epoch=hdr.generation_epoch,
                    flags=hdr.flags,
                    active_leases=hdr.active_leases,
                    reserved_checksum=hdr.reserved_checksum,
                )
                self._write_header(hdr)
                return old_ptr

        # Scan free list for an aligned block fit
        prev_node = 0
        cur_node = hdr.free_list_head
        chosen_ptr = 0
        steps = 0
        while cur_node != 0 and steps < 4096:
            steps += 1
            if cur_node < CABI_ARENA_DATA_START or (cur_node + 16) > hdr.bump_cursor:
                break
            next_free, blk_size, blk_magic, _blk_align = FREE_BLOCK_STRUCT.unpack_from(mm, cur_node)
            if blk_magic != CABI_FREE_BLOCK_MAGIC:
                break
            if (cur_node & (align - 1)) == 0 and blk_size >= new_size:
                if prev_node == 0:
                    hdr = CabiArenaHeader(
                        magic=hdr.magic,
                        abi_version=hdr.abi_version,
                        arena_bytes=hdr.arena_bytes,
                        bump_cursor=hdr.bump_cursor,
                        free_list_head=next_free,
                        alloc_count=hdr.alloc_count,
                        free_count=hdr.free_count,
                        generation_epoch=hdr.generation_epoch,
                        flags=hdr.flags,
                        active_leases=hdr.active_leases,
                        reserved_checksum=hdr.reserved_checksum,
                    )
                else:
                    p_next, p_size, p_magic, p_align = FREE_BLOCK_STRUCT.unpack_from(mm, prev_node)
                    FREE_BLOCK_STRUCT.pack_into(mm, prev_node, next_free, p_size, p_magic, p_align)

                if (blk_size - new_size) >= 32:
                    rem_start = _align_up(cur_node + new_size, 16)
                    blk_end = cur_node + blk_size
                    if rem_start < blk_end and (blk_end - rem_start) >= CABI_FREE_BLOCK_MIN_BYTES:
                        hdr = self._push_free_block(mm, hdr, rem_start, blk_end - rem_start, 16)
                chosen_ptr = cur_node
                break
            prev_node = cur_node
            cur_node = next_free

        bump = hdr.bump_cursor
        if chosen_ptr == 0:
            aligned = _align_up(bump, align)
            new_end = aligned + new_size
            if new_end > eff_cap:
                raise MemoryError(f"Arena OOM: requested {new_end} > cap {eff_cap}")
            chosen_ptr = aligned
            bump = new_end

        hdr = CabiArenaHeader(
            magic=hdr.magic,
            abi_version=hdr.abi_version,
            arena_bytes=hdr.arena_bytes,
            bump_cursor=bump,
            free_list_head=hdr.free_list_head,
            alloc_count=hdr.alloc_count + 1,
            free_count=hdr.free_count,
            generation_epoch=hdr.generation_epoch,
            flags=hdr.flags,
            active_leases=hdr.active_leases,
            reserved_checksum=hdr.reserved_checksum,
        )
        self._write_header(hdr)

        if old_ptr != 0 and old_size > 0:
            copy_len = min(old_size, new_size)
            mv = memoryview(mm)
            try:
                mv[chosen_ptr : chosen_ptr + copy_len] = mv[old_ptr : old_ptr + copy_len]
                if new_size > copy_len:
                    mv[chosen_ptr + copy_len : chosen_ptr + new_size] = b"\x00" * (new_size - copy_len)
            finally:
                mv.release()
            self.cabi_post(old_ptr, old_size, align)
        else:
            raw_mv = memoryview(mm)
            zview = raw_mv[chosen_ptr : chosen_ptr + new_size]
            try:
                zview[:] = b"\x00" * new_size
            finally:
                zview.release()
                raw_mv.release()

        return chosen_ptr

    # ========================================================================
    # ZERO-COPY CANONICAL ABI LOWERING / LIFTING & MEMORYVIEW BORROWING
    # ========================================================================

    def lower_f32_slice(self, values: Union[Sequence[float], array.array, memoryview], align: int = 64) -> CabiSlice:
        """Lower a sequence/array/memoryview of floats once into linear memory as `(ptr, len)`."""
        n = len(values)
        eff_align = max(4, align)
        ptr = self.cabi_realloc(0, 0, eff_align, n * 4)
        if n > 0:
            mm = self._require_mm()
            raw_mv = memoryview(mm)
            sub_mv = raw_mv[ptr : ptr + n * 4]
            try:
                f_mv = sub_mv.cast("f")
                try:
                    if isinstance(values, array.array) and values.typecode == "f":
                        f_mv[:] = values
                    elif isinstance(values, memoryview):
                        if values.format == "f":
                            f_mv[:] = values
                        else:
                            sub_mv[:] = values
                    else:
                        f_mv[:] = array.array("f", values)
                finally:
                    f_mv.release()
            finally:
                sub_mv.release()
                raw_mv.release()
        return CabiSlice(ptr=ptr, length=n)

    def reserve_f32_slice(self, elem_count: int, align: int = 64) -> CabiSlice:
        eff_align = max(4, align)
        ptr = self.cabi_realloc(0, 0, eff_align, elem_count * 4)
        return CabiSlice(ptr=ptr, length=elem_count)

    def validate_slice(self, cabi_slice: CabiSlice, elem_bytes: int, align: int = 1) -> int:
        if cabi_slice.ptr < 0 or cabi_slice.length < 0:
            raise ValueError("Slice ptr/len must be non-negative")
        if align > 1 and (cabi_slice.ptr % align) != 0:
            raise ValueError(f"Alignment fault: ptr {cabi_slice.ptr} not aligned to {align}")
        byte_len = cabi_slice.length * elem_bytes
        if cabi_slice.ptr + byte_len > self.capacity_bytes:
            raise MemoryError(
                f"Slice out of bounds: [{cabi_slice.ptr}..{cabi_slice.ptr + byte_len}] > {self.capacity_bytes}"
            )
        return byte_len

    @contextmanager
    def borrow_f32_view(self, cabi_slice: CabiSlice) -> Iterator[memoryview]:
        """Yield a true zero-copy `memoryview` ('f') directly backed by the mmap arena."""
        byte_len = self.validate_slice(cabi_slice, 4, 4)
        mm = self._require_mm()
        raw_mv = memoryview(mm)
        sub = raw_mv[cabi_slice.ptr : cabi_slice.ptr + byte_len]
        f_mv = sub.cast("f")
        try:
            yield f_mv
        finally:
            f_mv.release()
            sub.release()
            raw_mv.release()

    @contextmanager
    def borrow_bytes_view(self, cabi_slice: CabiSlice) -> Iterator[memoryview]:
        """Yield a true zero-copy `memoryview` ('B') directly backed by the mmap arena."""
        byte_len = self.validate_slice(cabi_slice, 1, 1)
        mm = self._require_mm()
        raw_mv = memoryview(mm)
        sub = raw_mv[cabi_slice.ptr : cabi_slice.ptr + byte_len]
        try:
            yield sub
        finally:
            sub.release()
            raw_mv.release()

    def lower_bytes(self, data: bytes, align: int = 1) -> CabiSlice:
        n = len(data)
        ptr = self.cabi_realloc(0, 0, max(1, align), n)
        if n > 0:
            raw_mv = memoryview(self._require_mm())
            mv = raw_mv[ptr : ptr + n]
            try:
                mv[:] = data
            finally:
                mv.release()
                raw_mv.release()
        return CabiSlice(ptr=ptr, length=n)

    def lift_bytes(self, cabi_slice: CabiSlice) -> bytes:
        with self.borrow_bytes_view(cabi_slice) as mv:
            return bytes(mv)

    def lower_str(self, text: str) -> CabiSlice:
        return self.lower_bytes(text.encode("utf-8"), align=1)

    def lift_str(self, cabi_slice: CabiSlice) -> str:
        with self.borrow_bytes_view(cabi_slice) as mv:
            return bytes(mv).decode("utf-8")

    def borrow_tensor_handle(self, cabi_slice: CabiSlice, elem_kind: str = "f32") -> BorrowedTensorSlice:
        elem_sizes = {"f32": 4, "f16": 2, "i8": 1, "u8": 1}
        if elem_kind not in elem_sizes:
            raise ValueError(f"Unsupported tensor elem_kind: {elem_kind}")
        esz = elem_sizes[elem_kind]
        self.validate_slice(cabi_slice, esz, esz)
        hdr = self.read_header()
        hid = self._next_handle_id
        self._next_handle_id += 1
        handle = BorrowedTensorSlice(
            handle_id=hid,
            slice=cabi_slice,
            elem_kind=elem_kind,
            elem_size=esz,
            generation=hdr.generation_epoch,
        )
        self._leases[hid] = handle
        self._write_header(
            CabiArenaHeader(
                magic=hdr.magic,
                abi_version=hdr.abi_version,
                arena_bytes=hdr.arena_bytes,
                bump_cursor=hdr.bump_cursor,
                free_list_head=hdr.free_list_head,
                alloc_count=hdr.alloc_count,
                free_count=hdr.free_count,
                generation_epoch=hdr.generation_epoch,
                flags=hdr.flags,
                active_leases=len(self._leases),
                reserved_checksum=hdr.reserved_checksum,
            )
        )
        return handle

    def release_tensor_handle(self, handle_id: int) -> None:
        if handle_id not in self._leases:
            raise KeyError(f"Tensor handle {handle_id} not found")
        del self._leases[handle_id]
        hdr = self.read_header()
        self._write_header(
            CabiArenaHeader(
                magic=hdr.magic,
                abi_version=hdr.abi_version,
                arena_bytes=hdr.arena_bytes,
                bump_cursor=hdr.bump_cursor,
                free_list_head=hdr.free_list_head,
                alloc_count=hdr.alloc_count,
                free_count=hdr.free_count,
                generation_epoch=hdr.generation_epoch,
                flags=hdr.flags,
                active_leases=len(self._leases),
                reserved_checksum=hdr.reserved_checksum,
            )
        )

    def lower_otel_frame(
        self,
        *,
        trace_id_hi: int,
        trace_id_lo: int,
        span_id: int,
        parent_span_id: int,
        start_unix_ns: int,
        duration_ns: int,
        name: str,
        attrs: bytes,
        status_code: int = 1,
        flags: int = 1,
    ) -> int:
        name_slice = self.lower_str(name)
        attrs_slice = self.lower_bytes(attrs, align=4)
        frame_ptr = self.cabi_realloc(0, 0, 8, OTEL_SPAN_FRAME_STRUCT.size)
        OTEL_SPAN_FRAME_STRUCT.pack_into(
            self._require_mm(),
            frame_ptr,
            trace_id_hi,
            trace_id_lo,
            span_id,
            parent_span_id,
            start_unix_ns,
            duration_ns,
            name_slice.ptr,
            name_slice.length,
            attrs_slice.ptr,
            attrs_slice.length,
            status_code,
            flags,
        )
        return frame_ptr

    def lift_otel_frame(self, frame_ptr: int) -> Tuple[OtelSpanFrameView, str, bytes]:
        if (frame_ptr % 8) != 0 or frame_ptr + OTEL_SPAN_FRAME_STRUCT.size > self.capacity_bytes:
            raise ValueError(f"Invalid OtelSpanFrameView offset {frame_ptr}")
        fields = OTEL_SPAN_FRAME_STRUCT.unpack_from(self._require_mm(), frame_ptr)
        view = OtelSpanFrameView(*fields)
        name = self.lift_str(CabiSlice(view.name_ptr, view.name_len))
        attrs = self.lift_bytes(CabiSlice(view.attrs_ptr, view.attrs_len))
        return view, name, attrs

    # ========================================================================
    # ZERO-COPY NEURAL ROUTING & MOJO NPU DISPATCH
    # ========================================================================

    def prepare_neural_route_descriptor(
        self,
        query: Union[Sequence[float], array.array, memoryview],
        candidates: Union[Sequence[float], array.array, memoryview],
        num_candidates: int,
        dim: int,
        metric_kind: int = CABI_METRIC_COSINE,
    ) -> int:
        if dim <= 0 or num_candidates <= 0:
            raise ValueError("dim and num_candidates must be > 0")
        if len(query) != dim:
            raise ValueError(f"query length {len(query)} != dim {dim}")
        if len(candidates) != num_candidates * dim:
            raise ValueError(f"candidates length {len(candidates)} != {num_candidates * dim}")

        q_slice = self.lower_f32_slice(query, align=64)
        c_slice = self.lower_f32_slice(candidates, align=64)
        o_slice = self.reserve_f32_slice(num_candidates, align=64)
        desc_ptr = self.cabi_realloc(0, 0, 64, NEURAL_ROUTE_DESC_STRUCT.size)

        NEURAL_ROUTE_DESC_STRUCT.pack_into(
            self._require_mm(),
            desc_ptr,
            NEURAL_ROUTE_DESC_MAGIC,
            int(metric_kind),
            q_slice.ptr,
            q_slice.length,
            c_slice.ptr,
            c_slice.length,
            num_candidates,
            dim,
            o_slice.ptr,
            o_slice.length,
            -1,
            0.0,
        )
        return desc_ptr

    def read_neural_route_descriptor(self, desc_ptr: int) -> Tuple[int, ...]:
        if (desc_ptr % 4) != 0 or desc_ptr + NEURAL_ROUTE_DESC_STRUCT.size > self.capacity_bytes:
            raise ValueError(f"Invalid NeuralRouteDescriptor offset {desc_ptr}")
        return NEURAL_ROUTE_DESC_STRUCT.unpack_from(self._require_mm(), desc_ptr)

    def route_descriptor_in_place(self, desc_ptr: int) -> NeuralRouteResult:
        """
        Execute neural routing directly on the linear memory descriptor at `desc_ptr`.
        Calls `hgb_mojo_component_abi_neural_route` in `libhgb_mojo_npu.so` if available,
        otherwise computes directly in-place over zero-copy mmap `memoryview` slices.
        """
        mm = self._require_mm()
        if self._fn_neural_route is not None:
            buf = None
            try:
                buf = (ctypes.c_uint8 * self.capacity_bytes).from_buffer(mm)
                rc = int(
                    self._fn_neural_route(
                        ctypes.c_void_p(ctypes.addressof(buf)),
                        ctypes.c_uint64(self.capacity_bytes),
                        ctypes.c_uint32(desc_ptr),
                    )
                )
            finally:
                if buf is not None:
                    del buf
            if rc < 0:
                raise RuntimeError(f"hgb_mojo_component_abi_neural_route failed with code {rc}")
            fields = self.read_neural_route_descriptor(desc_ptr)
            scores_slice = CabiSlice(fields[8], fields[6])
            with self.borrow_f32_view(scores_slice) as fmv:
                scores = list(fmv)
            return NeuralRouteResult(
                best_index=int(fields[10]),
                best_score=float(fields[11]),
                scores_slice=scores_slice,
                evaluated_candidates=int(fields[6]),
                status_code=rc,
                backend_mode="mojo_component_abi",
                scores=scores,
            )

        # In-place zero-copy memoryview execution (exact parity with Mojo kernel)
        fields = self.read_neural_route_descriptor(desc_ptr)
        magic, metric, q_ptr, q_len, c_ptr, c_len, rows, dim, o_ptr, o_len, _, _ = fields
        if magic != NEURAL_ROUTE_DESC_MAGIC:
            raise ValueError(f"Invalid NeuralRouteDescriptor magic: 0x{magic:x}")
        if metric not in (CABI_METRIC_COSINE, CABI_METRIC_DOT_PRODUCT):
            raise ValueError(f"Unsupported metric_kind: {metric}")
        if dim <= 0 or rows <= 0 or q_len != dim or c_len != rows * dim or o_len < rows:
            raise ValueError("Invalid descriptor tensor dimensions")

        q_slice = CabiSlice(q_ptr, q_len)
        c_slice = CabiSlice(c_ptr, c_len)
        o_slice = CabiSlice(o_ptr, rows)

        best_idx = -1
        best_score = -1e30
        with self.borrow_f32_view(q_slice) as q_mv, \
                self.borrow_f32_view(c_slice) as c_mv, \
                self.borrow_f32_view(o_slice) as o_mv:
            if metric == CABI_METRIC_COSINE:
                q_norm_sq = sum(q_mv[k] * q_mv[k] for k in range(dim))
                q_norm = math.sqrt(q_norm_sq)
            else:
                q_norm = 0.0

            for r in range(rows):
                base = r * dim
                dot = 0.0
                c_norm_sq = 0.0
                if metric == CABI_METRIC_DOT_PRODUCT:
                    for k in range(dim):
                        dot += q_mv[k] * c_mv[base + k]
                    score = dot
                else:
                    for k in range(dim):
                        qv = q_mv[k]
                        cv = c_mv[base + k]
                        dot += qv * cv
                        c_norm_sq += cv * cv
                    denom = q_norm * math.sqrt(c_norm_sq)
                    if denom > 1e-12:
                        score = max(-1.0, min(1.0, dot / denom))
                    else:
                        score = 0.0
                o_mv[r] = score
                if score > best_score:
                    best_score = score
                    best_idx = r

            scores = list(o_mv)

        if best_idx < 0:
            best_score = 0.0
        NEURAL_ROUTE_DESC_STRUCT.pack_into(
            mm,
            desc_ptr,
            magic,
            metric,
            q_ptr,
            q_len,
            c_ptr,
            c_len,
            rows,
            dim,
            o_ptr,
            o_len,
            best_idx,
            best_score,
        )
        return NeuralRouteResult(
            best_index=best_idx,
            best_score=float(best_score),
            scores_slice=o_slice,
            evaluated_candidates=rows,
            status_code=rows,
            backend_mode="python_memoryview",
            scores=scores,
        )

    def dispatch_tensor_slices(
        self,
        op_code: int,
        slices: Sequence[CabiSlice],
        param_rows: int = 0,
        param_dim: int = 0,
    ) -> int:
        """
        Dispatch a `list<(ptr, len)>` Canonical ABI tensor operation directly over linear memory.
        Invokes `hgb_mojo_component_abi_tensor_dispatch` if exported by `libhgb_mojo_npu.so`,
        or executes in-place over `memoryview`.
        """
        mm = self._require_mm()
        n_slices = len(slices)
        slices_ptr = self.cabi_realloc(0, 0, 8, n_slices * CABI_SLICE_STRUCT.size)
        for i, sl in enumerate(slices):
            CABI_SLICE_STRUCT.pack_into(mm, slices_ptr + i * 8, sl.ptr, sl.length)

        try:
            if self._fn_tensor_dispatch is not None:
                buf = None
                try:
                    buf = (ctypes.c_uint8 * self.capacity_bytes).from_buffer(mm)
                    rc = int(
                        self._fn_tensor_dispatch(
                            ctypes.c_void_p(ctypes.addressof(buf)),
                            ctypes.c_uint64(self.capacity_bytes),
                            ctypes.c_uint32(op_code),
                            ctypes.c_uint32(slices_ptr),
                            ctypes.c_uint32(n_slices),
                            ctypes.c_uint32(param_rows),
                            ctypes.c_uint32(param_dim),
                        )
                    )
                finally:
                    if buf is not None:
                        del buf
                if rc < 0:
                    raise RuntimeError(f"hgb_mojo_component_abi_tensor_dispatch failed with code {rc}")
                return rc

            # Fallback zero-copy memoryview execution
            if op_code in (CABI_OP_DOT_PRODUCT, CABI_OP_COSINE_SIMILARITY):
                if n_slices < 3 or slices[0].length == 0 or slices[0].length != slices[1].length or slices[2].length < 1:
                    raise ValueError("Invalid slices for dot/cosine dispatch")
                with self.borrow_f32_view(slices[0]) as a_mv, \
                        self.borrow_f32_view(slices[1]) as b_mv, \
                        self.borrow_f32_view(slices[2]) as o_mv:
                    dot = sum(a_mv[k] * b_mv[k] for k in range(slices[0].length))
                    if op_code == CABI_OP_DOT_PRODUCT:
                        o_mv[0] = dot
                    else:
                        na = math.sqrt(sum(a_mv[k] * a_mv[k] for k in range(slices[0].length)))
                        nb = math.sqrt(sum(b_mv[k] * b_mv[k] for k in range(slices[0].length)))
                        denom = na * nb
                        o_mv[0] = max(-1.0, min(1.0, dot / denom)) if denom > 1e-12 else 0.0
                return 0

            if op_code == CABI_OP_RELU_INPLACE:
                if n_slices < 1 or slices[0].length == 0:
                    raise ValueError("Invalid slice for ReLU")
                with self.borrow_f32_view(slices[0]) as v_mv:
                    for k in range(slices[0].length):
                        if v_mv[k] < 0.0:
                            v_mv[k] = 0.0
                return 0

            if op_code in (CABI_OP_NEURAL_ROUTE_COSINE, CABI_OP_NEURAL_ROUTE_DOT):
                if n_slices < 3 or param_rows <= 0 or param_dim <= 0:
                    raise ValueError("Invalid slices/params for neural route")
                metric = CABI_METRIC_DOT_PRODUCT if op_code == CABI_OP_NEURAL_ROUTE_DOT else CABI_METRIC_COSINE
                desc_ptr = self.cabi_realloc(0, 0, 64, NEURAL_ROUTE_DESC_STRUCT.size)
                try:
                    NEURAL_ROUTE_DESC_STRUCT.pack_into(
                        mm,
                        desc_ptr,
                        NEURAL_ROUTE_DESC_MAGIC,
                        metric,
                        slices[0].ptr,
                        slices[0].length,
                        slices[1].ptr,
                        slices[1].length,
                        param_rows,
                        param_dim,
                        slices[2].ptr,
                        slices[2].length,
                        -1,
                        0.0,
                    )
                    res = self.route_descriptor_in_place(desc_ptr)
                    if n_slices >= 4:
                        self.validate_slice(slices[3], 4, 4)
                        if slices[3].length < 2:
                            raise ValueError("Result slice length < 2")
                        struct.pack_into("<if", mm, slices[3].ptr, res.best_index, res.best_score)
                    return res.status_code
                finally:
                    self.cabi_post(desc_ptr, NEURAL_ROUTE_DESC_STRUCT.size, 64)

            raise ValueError(f"Unknown op_code {op_code}")
        finally:
            self.cabi_post(slices_ptr, n_slices * CABI_SLICE_STRUCT.size, 8)

    def buffer_address(self) -> int:
        """Return the base virtual memory address of the mmap arena for zero-copy identity checks."""
        mm = self._require_mm()
        buf = (ctypes.c_uint8 * self.capacity_bytes).from_buffer(mm)
        try:
            return ctypes.addressof(buf)
        finally:
            del buf

    def close(self) -> None:
        self._leases.clear()
        if self._mm is not None:
            self._mm.close()
            self._mm = None
        if self._file is not None:
            self._file.close()
            self._file = None
        if self.unlink_on_close and self.path and os.path.exists(self.path):
            try:
                os.remove(self.path)
            except OSError:
                pass

    def __enter__(self) -> "ComponentModelCabiClient":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


# ============================================================================
# POSIX SHARED-MEMORY SPSC RING BUFFER (BYTE-EXACT PARITY WITH RUST)
# ============================================================================

CABI_SHM_SPSC_MAGIC = 0x5350534343414249  # "SPSCCABI"
CABI_SHM_SPSC_VERSION = 1
CABI_SHM_SPSC_SLOT_SIZE = 64
CABI_SHM_SPSC_HEADER_SIZE = 256

CABI_SHM_HEAD_OFFSET = 64
CABI_SHM_TAIL_OFFSET = 128
CABI_SHM_ACTIVE_FLAGS_OFFSET = 192

CABI_SHM_FLAG_ACTIVE = 1 << 0
CABI_SHM_FLAG_CACHE_PADDED = 1 << 1
CABI_SHM_FLAG_MMAP_SHARED = 1 << 2
CABI_SHM_FLAG_PAIRED_ARENA = 1 << 3
CABI_SHM_FLAG_ADLER32_ENABLED = 1 << 4

CABI_SHM_DTYPE_F32 = 0
CABI_SHM_DTYPE_I8 = 1
CABI_SHM_DTYPE_U8 = 2
CABI_SHM_DTYPE_OTEL = 3

CABI_SLOT_FLAG_VALID = 1 << 0
CABI_SLOT_FLAG_HAS_ADLER32 = 1 << 1
CABI_SLOT_FLAG_ZERO_COPY_ARENA = 1 << 2
CABI_SLOT_FLAG_WASM_DISPATCH = 1 << 3

CABI_SHM_OP_RAW_TENSOR = 10
CABI_SHM_OP_SUM_ACCUMULATE = 11
CABI_SHM_OP_OTEL_SPAN = 12

# Exact binary layout matching Rust #[repr(C, align(64))] structs:
# Cache line 0 (64 bytes): magic:u64, version:u32, capacity_slots:u32, slot_size:u32,
#   mask:u32, slots_offset:u32, flags:u32, arena_shm_size:u64, ring_shm_size:u64,
#   arena_magic:u64, reserved0:u64
SHM_RING_META_STRUCT = struct.Struct("<QIIIIIIQQQQ")
# Cache line 3 (64 bytes): active_flags:u32, arena_version:u32,
#   total_enqueued:u64, total_consumed:u64, _pad_cl3:[u8;40]
SHM_RING_CL3_STRUCT = struct.Struct("<IIQQ40s")
# Full 256-byte control header (4 x 64-byte cache lines)
SHM_RING_HEADER_STRUCT = struct.Struct("<QIIIIIIQQQQQ56sQ56sIIQQ40s")
# Exact 64-byte CabiTensorDescriptorSlot:
#   seq:u64, arena_offset:u32, elem_count:u32, elem_size:u32, dtype_tag:u32,
#   op_code:u32, flags:u32, timestamp_ns:u64, meta:u64, payload_adler32:u32,
#   dim0:u32, dim1:u32, reserved:u32
SHM_TENSOR_SLOT_STRUCT = struct.Struct("<QIIIIIIQQIIII")

assert SHM_RING_META_STRUCT.size == 64
assert SHM_RING_CL3_STRUCT.size == 64
assert SHM_RING_HEADER_STRUCT.size == CABI_SHM_SPSC_HEADER_SIZE
assert SHM_TENSOR_SLOT_STRUCT.size == CABI_SHM_SPSC_SLOT_SIZE


class PosixShmRingFullError(RuntimeError):
    """Raised when a bounded POSIX SHM SPSC ring buffer is full."""


def calculate_adler32_zerocopy(buf: Union[bytes, bytearray, memoryview]) -> int:
    """Compute RFC 1950 Adler-32 checksum directly over a buffer/memoryview (parity with Rust)."""
    return zlib.adler32(buf) & 0xFFFFFFFF


def default_posix_shm_dir() -> str:
    """Return `/dev/shm` when present and writable, else `/tmp`."""
    if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK):
        return "/dev/shm"
    return "/tmp"


@dataclass(frozen=True)
class CabiPosixShmRingHeader:
    """Snapshot of the 256-byte cache-line-aligned `CabiPosixShmRingHeader`."""

    magic: int
    version: int
    capacity_slots: int
    slot_size: int
    mask: int
    slots_offset: int
    flags: int
    arena_shm_size: int
    ring_shm_size: int
    arena_magic: int
    head: int
    tail: int
    active_flags: int
    arena_version: int
    total_enqueued: int
    total_consumed: int


@dataclass(frozen=True)
class CabiTensorDescriptorSlot:
    """Exact 64-byte cache-line-aligned SPSC tensor descriptor slot (parity with Rust)."""

    seq: int
    arena_offset: int
    elem_count: int
    elem_size: int
    dtype_tag: int
    op_code: int = CABI_SHM_OP_RAW_TENSOR
    flags: int = CABI_SLOT_FLAG_VALID | CABI_SLOT_FLAG_ZERO_COPY_ARENA
    timestamp_ns: int = 0
    meta: int = 0
    payload_adler32: int = 0
    dim0: int = 0
    dim1: int = 0
    reserved: int = 0

    def payload_byte_len(self) -> int:
        return int(self.elem_count) * int(self.elem_size)

    def to_bytes(self) -> bytes:
        return SHM_TENSOR_SLOT_STRUCT.pack(
            self.seq,
            self.arena_offset,
            self.elem_count,
            self.elem_size,
            self.dtype_tag,
            self.op_code,
            self.flags,
            self.timestamp_ns,
            self.meta,
            self.payload_adler32,
            self.dim0,
            self.dim1,
            self.reserved,
        )

    def pack_into(self, buf: Union[bytearray, memoryview, mmap.mmap], offset: int) -> None:
        SHM_TENSOR_SLOT_STRUCT.pack_into(
            buf,
            offset,
            self.seq,
            self.arena_offset,
            self.elem_count,
            self.elem_size,
            self.dtype_tag,
            self.op_code,
            self.flags,
            self.timestamp_ns,
            self.meta,
            self.payload_adler32,
            self.dim0,
            self.dim1,
            self.reserved,
        )

    @classmethod
    def unpack_from(
        cls, buf: Union[bytes, bytearray, memoryview, mmap.mmap], offset: int
    ) -> "CabiTensorDescriptorSlot":
        fields = SHM_TENSOR_SLOT_STRUCT.unpack_from(buf, offset)
        return cls(*fields)


class PosixShmSpscRing:
    """
    Lock-free Single-Producer Single-Consumer descriptor ring over POSIX `MAP_SHARED` `mmap`.

    Maintains `head` (`offset 64`) and `tail` (`offset 128`) as direct `ctypes.c_uint64`
    views into the shared `mmap` region on separate 64-byte cache lines, providing
    byte-exact parity with Rust `CabiPosixShmSpscRing`.
    """

    def __init__(
        self,
        path: Optional[str] = None,
        capacity_slots: int = 256,
        *,
        arena_shm_size: int = 0,
        arena_magic: int = CABI_ARENA_MAGIC,
        anonymous: bool = False,
        attach: bool = False,
        unlink_on_close: bool = False,
    ) -> None:
        self.anonymous = bool(anonymous)
        self.unlink_on_close = bool(unlink_on_close) and not self.anonymous
        self._file = None
        self._mm: Optional[mmap.mmap] = None
        self._head_atomic: Optional[ctypes.c_uint64] = None
        self._tail_atomic: Optional[ctypes.c_uint64] = None
        self._active_flags_atomic: Optional[ctypes.c_uint32] = None
        self._total_enqueued_atomic: Optional[ctypes.c_uint64] = None
        self._total_consumed_atomic: Optional[ctypes.c_uint64] = None

        if self.anonymous:
            self.path = None
            cap = int(capacity_slots)
            if cap <= 0 or (cap & (cap - 1)) != 0:
                raise ValueError(f"capacity_slots must be a non-zero power of two, got {cap}")
            self.capacity_slots = cap
            self.mask = cap - 1
            self.byte_len = CABI_SHM_SPSC_HEADER_SIZE + cap * CABI_SHM_SPSC_SLOT_SIZE
            self._mm = mmap.mmap(
                -1,
                self.byte_len,
                mmap.MAP_SHARED,
                mmap.PROT_READ | mmap.PROT_WRITE,
            )
            self._init_header(arena_shm_size=arena_shm_size, arena_magic=arena_magic)
        else:
            if path:
                self.path = path
            else:
                self.path = os.path.join(default_posix_shm_dir(), "hgb_cabi_spsc_ring.shm")

            if attach:
                if not os.path.exists(self.path):
                    raise FileNotFoundError(f"POSIX shm SPSC ring file does not exist: {self.path}")
                file_size = os.path.getsize(self.path)
                if file_size < CABI_SHM_SPSC_HEADER_SIZE:
                    raise ValueError(f"POSIX shm ring file too small ({file_size} bytes): {self.path}")
                self._file = open(self.path, "r+b")
                self._mm = mmap.mmap(
                    self._file.fileno(),
                    file_size,
                    mmap.MAP_SHARED,
                    mmap.PROT_READ | mmap.PROT_WRITE,
                )
                self.byte_len = file_size
                hdr = self._validate_and_unpack_header()
                self.capacity_slots = hdr.capacity_slots
                self.mask = hdr.mask
                min_len = CABI_SHM_SPSC_HEADER_SIZE + self.capacity_slots * CABI_SHM_SPSC_SLOT_SIZE
                if self.byte_len < min_len:
                    self.close()
                    raise ValueError(f"POSIX shm ring truncated: {self.byte_len} < {min_len}")
            else:
                cap = int(capacity_slots)
                if cap <= 0 or (cap & (cap - 1)) != 0:
                    raise ValueError(f"capacity_slots must be a non-zero power of two, got {cap}")
                self.capacity_slots = cap
                self.mask = cap - 1
                self.byte_len = CABI_SHM_SPSC_HEADER_SIZE + cap * CABI_SHM_SPSC_SLOT_SIZE
                os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
                with open(self.path, "wb") as f:
                    f.seek(self.byte_len - 1)
                    f.write(b"\x00")
                self._file = open(self.path, "r+b")
                self._mm = mmap.mmap(
                    self._file.fileno(),
                    self.byte_len,
                    mmap.MAP_SHARED,
                    mmap.PROT_READ | mmap.PROT_WRITE,
                )
                self._init_header(arena_shm_size=arena_shm_size, arena_magic=arena_magic)

        self._bind_atomic_views()

    def _require_mm(self) -> mmap.mmap:
        if self._mm is None:
            raise RuntimeError("PosixShmSpscRing is closed")
        return self._mm

    def _bind_atomic_views(self) -> None:
        mm = self._require_mm()
        self._head_atomic = ctypes.c_uint64.from_buffer(mm, CABI_SHM_HEAD_OFFSET)
        self._tail_atomic = ctypes.c_uint64.from_buffer(mm, CABI_SHM_TAIL_OFFSET)
        self._active_flags_atomic = ctypes.c_uint32.from_buffer(mm, CABI_SHM_ACTIVE_FLAGS_OFFSET)
        self._total_enqueued_atomic = ctypes.c_uint64.from_buffer(mm, 200)
        self._total_consumed_atomic = ctypes.c_uint64.from_buffer(mm, 208)

    def _init_header(self, *, arena_shm_size: int, arena_magic: int) -> None:
        mm = self._require_mm()
        mv = memoryview(mm)
        try:
            mv[: self.byte_len] = b"\x00" * self.byte_len
        finally:
            mv.release()

        flags = (
            CABI_SHM_FLAG_ACTIVE
            | CABI_SHM_FLAG_CACHE_PADDED
            | CABI_SHM_FLAG_MMAP_SHARED
            | CABI_SHM_FLAG_ADLER32_ENABLED
        )
        eff_arena_magic = arena_magic if arena_shm_size > 0 else 0
        eff_arena_ver = CABI_ABI_VERSION if arena_shm_size > 0 else 0
        if arena_shm_size > 0:
            flags |= CABI_SHM_FLAG_PAIRED_ARENA

        SHM_RING_HEADER_STRUCT.pack_into(
            mm,
            0,
            CABI_SHM_SPSC_MAGIC,
            CABI_SHM_SPSC_VERSION,
            self.capacity_slots,
            CABI_SHM_SPSC_SLOT_SIZE,
            self.mask,
            CABI_SHM_SPSC_HEADER_SIZE,
            flags,
            int(arena_shm_size),
            self.byte_len,
            eff_arena_magic,
            0,
            0,
            b"\x00" * 56,
            0,
            b"\x00" * 56,
            flags,
            eff_arena_ver,
            0,
            0,
            b"\x00" * 40,
        )

    def _validate_and_unpack_header(self) -> CabiPosixShmRingHeader:
        mm = self._require_mm()
        (
            magic,
            version,
            capacity_slots,
            slot_size,
            mask,
            slots_offset,
            flags,
            arena_shm_size,
            ring_shm_size,
            arena_magic,
            _reserved0,
            head,
            _pad_h,
            tail,
            _pad_t,
            active_flags,
            arena_version,
            total_enqueued,
            total_consumed,
            _pad_cl3,
        ) = SHM_RING_HEADER_STRUCT.unpack_from(mm, 0)

        if magic != CABI_SHM_SPSC_MAGIC:
            raise ValueError(
                f"Invalid POSIX shm SPSC magic: expected 0x{CABI_SHM_SPSC_MAGIC:x}, got 0x{magic:x}"
            )
        if version != CABI_SHM_SPSC_VERSION:
            raise ValueError(f"Unsupported POSIX shm SPSC version: {version}")
        if slot_size != CABI_SHM_SPSC_SLOT_SIZE or slots_offset != CABI_SHM_SPSC_HEADER_SIZE:
            raise ValueError(f"Invalid slot geometry: slot_size={slot_size}, slots_offset={slots_offset}")
        if capacity_slots <= 0 or (capacity_slots & (capacity_slots - 1)) != 0 or mask != capacity_slots - 1:
            raise ValueError(f"Invalid ring capacity/mask: capacity={capacity_slots}, mask={mask}")
        if (active_flags & CABI_SHM_FLAG_ACTIVE) == 0:
            raise RuntimeError("POSIX shm SPSC ring is not active")

        return CabiPosixShmRingHeader(
            magic=magic,
            version=version,
            capacity_slots=capacity_slots,
            slot_size=slot_size,
            mask=mask,
            slots_offset=slots_offset,
            flags=flags,
            arena_shm_size=arena_shm_size,
            ring_shm_size=ring_shm_size,
            arena_magic=arena_magic,
            head=head,
            tail=tail,
            active_flags=active_flags,
            arena_version=arena_version,
            total_enqueued=total_enqueued,
            total_consumed=total_consumed,
        )

    def read_header(self) -> CabiPosixShmRingHeader:
        return self._validate_and_unpack_header()

    def load_head(self) -> int:
        if self._head_atomic is None:
            raise RuntimeError("PosixShmSpscRing is closed")
        return int(self._head_atomic.value)

    def load_tail(self) -> int:
        if self._tail_atomic is None:
            raise RuntimeError("PosixShmSpscRing is closed")
        return int(self._tail_atomic.value)

    def available(self) -> int:
        return (self.load_tail() - self.load_head()) & 0xFFFFFFFFFFFFFFFF

    def remaining_capacity(self) -> int:
        return max(0, self.capacity_slots - self.available())

    def is_empty(self) -> bool:
        return self.load_head() == self.load_tail()

    def is_full(self) -> bool:
        return self.available() >= self.capacity_slots

    def slot_byte_offset(self, seq: int) -> int:
        return CABI_SHM_SPSC_HEADER_SIZE + (int(seq) & self.mask) * CABI_SHM_SPSC_SLOT_SIZE

    def buffer_address(self) -> int:
        mm = self._require_mm()
        buf = (ctypes.c_uint8 * self.byte_len).from_buffer(mm)
        try:
            return ctypes.addressof(buf)
        finally:
            del buf

    def head_address(self) -> int:
        if self._head_atomic is None:
            raise RuntimeError("PosixShmSpscRing is closed")
        return ctypes.addressof(self._head_atomic)

    def tail_address(self) -> int:
        if self._tail_atomic is None:
            raise RuntimeError("PosixShmSpscRing is closed")
        return ctypes.addressof(self._tail_atomic)

    def try_enqueue_slot(self, slot: CabiTensorDescriptorSlot) -> Optional[int]:
        """Enqueue a 64-byte tensor descriptor slot; returns sequence number or None if full."""
        mm = self._require_mm()
        assert self._tail_atomic is not None and self._head_atomic is not None
        assert self._total_enqueued_atomic is not None

        tail = int(self._tail_atomic.value)
        head = int(self._head_atomic.value)
        if ((tail - head) & 0xFFFFFFFFFFFFFFFF) >= self.capacity_slots:
            return None

        slot_offset = self.slot_byte_offset(tail)
        ts = slot.timestamp_ns if slot.timestamp_ns != 0 else time.time_ns()
        flags = slot.flags | CABI_SLOT_FLAG_VALID
        SHM_TENSOR_SLOT_STRUCT.pack_into(
            mm,
            slot_offset,
            tail,
            slot.arena_offset,
            slot.elem_count,
            slot.elem_size,
            slot.dtype_tag,
            slot.op_code,
            flags,
            ts,
            slot.meta,
            slot.payload_adler32,
            slot.dim0,
            slot.dim1,
            slot.reserved,
        )
        self._tail_atomic.value = (tail + 1) & 0xFFFFFFFFFFFFFFFF
        self._total_enqueued_atomic.value = (int(self._total_enqueued_atomic.value) + 1) & 0xFFFFFFFFFFFFFFFF
        return tail

    def enqueue_slot(self, slot: CabiTensorDescriptorSlot) -> int:
        seq = self.try_enqueue_slot(slot)
        if seq is None:
            raise PosixShmRingFullError(f"POSIX SHM SPSC ring full (capacity={self.capacity_slots})")
        return seq

    def peek_slot_with_offset(self) -> Optional[Tuple[int, CabiTensorDescriptorSlot]]:
        mm = self._require_mm()
        assert self._head_atomic is not None and self._tail_atomic is not None
        head = int(self._head_atomic.value)
        tail = int(self._tail_atomic.value)
        if head == tail:
            return None
        slot_offset = self.slot_byte_offset(head)
        return slot_offset, CabiTensorDescriptorSlot.unpack_from(mm, slot_offset)

    def peek_slot(self) -> Optional[CabiTensorDescriptorSlot]:
        peeked = self.peek_slot_with_offset()
        return None if peeked is None else peeked[1]

    def read_slot_at_offset(self, slot_offset: int) -> CabiTensorDescriptorSlot:
        mm = self._require_mm()
        if (
            slot_offset < CABI_SHM_SPSC_HEADER_SIZE
            or (slot_offset - CABI_SHM_SPSC_HEADER_SIZE) % CABI_SHM_SPSC_SLOT_SIZE != 0
            or slot_offset + CABI_SHM_SPSC_SLOT_SIZE > self.byte_len
        ):
            raise ValueError(f"Invalid slot_offset {slot_offset} for ring length {self.byte_len}")
        return CabiTensorDescriptorSlot.unpack_from(mm, slot_offset)

    def commit_consume(self) -> int:
        assert self._head_atomic is not None and self._total_consumed_atomic is not None
        head = int(self._head_atomic.value)
        self._head_atomic.value = (head + 1) & 0xFFFFFFFFFFFFFFFF
        self._total_consumed_atomic.value = (int(self._total_consumed_atomic.value) + 1) & 0xFFFFFFFFFFFFFFFF
        return head

    def try_dequeue_slot(self) -> Optional[CabiTensorDescriptorSlot]:
        peeked = self.peek_slot_with_offset()
        if peeked is None:
            return None
        self.commit_consume()
        return peeked[1]

    def close(self) -> None:
        self._head_atomic = None
        self._tail_atomic = None
        self._active_flags_atomic = None
        self._total_enqueued_atomic = None
        self._total_consumed_atomic = None
        if self._mm is not None:
            self._mm.close()
            self._mm = None
        if self._file is not None:
            self._file.close()
            self._file = None
        if self.unlink_on_close and self.path and os.path.exists(self.path):
            try:
                os.remove(self.path)
            except OSError:
                pass

    def __enter__(self) -> "PosixShmSpscRing":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class PosixShmTensorBridge:
    """
    Zero-copy POSIX shared-memory bridge pairing `PosixShmSpscRing` with `ComponentModelCabiClient`
    (`CanonicalLinearArena` compatible).

    Allows Python processes to create or attach to the exact same POSIX `MAP_SHARED` files as
    Rust (`PosixShmTensorBridge` / `CabiPosixShmSpscRing` + `CanonicalLinearArena`) and perform
    numpy-free zero-copy `memoryview` float32/int8 tensor read/write via 64-byte SPSC slots.
    """

    def __init__(
        self,
        ring_path: Optional[str] = None,
        arena_path: Optional[str] = None,
        *,
        capacity_slots: int = 256,
        arena_capacity_bytes: int = 1024 * 1024,
        anonymous: bool = False,
        attach: bool = False,
        unlink_on_close: bool = False,
        force_fallback: bool = False,
    ) -> None:
        self.anonymous = bool(anonymous)
        if not self.anonymous:
            if ring_path is None:
                ring_path = os.path.join(default_posix_shm_dir(), "hgb_cabi_spsc_ring.shm")
            if arena_path is None:
                arena_path = f"{ring_path}.arena"

        self.ring_path = None if self.anonymous else ring_path
        self.arena_path = None if self.anonymous else arena_path

        self.arena = ComponentModelCabiClient(
            path=self.arena_path,
            capacity_bytes=arena_capacity_bytes,
            anonymous=self.anonymous,
            attach=attach,
            force_fallback=force_fallback,
            unlink_on_close=unlink_on_close,
        )
        try:
            self.ring = PosixShmSpscRing(
                path=self.ring_path,
                capacity_slots=capacity_slots,
                arena_shm_size=self.arena.capacity_bytes,
                arena_magic=CABI_ARENA_MAGIC,
                anonymous=self.anonymous,
                attach=attach,
                unlink_on_close=unlink_on_close,
            )
        except Exception:
            self.arena.close()
            raise

        if attach:
            hdr = self.ring.read_header()
            if hdr.arena_shm_size != 0 and hdr.arena_shm_size != self.arena.capacity_bytes:
                self.close()
                raise ValueError(
                    f"Paired arena size mismatch: ring={hdr.arena_shm_size} != arena={self.arena.capacity_bytes}"
                )

    def _slot_to_slice(self, slot_or_slice: Union[CabiTensorDescriptorSlot, CabiSlice]) -> CabiSlice:
        if isinstance(slot_or_slice, CabiTensorDescriptorSlot):
            return CabiSlice(ptr=slot_or_slice.arena_offset, length=slot_or_slice.elem_count)
        return slot_or_slice

    def validate_slot_arena_range(self, slot: CabiTensorDescriptorSlot) -> Tuple[int, int]:
        byte_len = slot.payload_byte_len()
        start = slot.arena_offset
        if start < CABI_ARENA_DATA_START:
            raise MemoryError(f"Slot arena_offset {start} < CABI_ARENA_DATA_START ({CABI_ARENA_DATA_START})")
        end = start + byte_len
        if end > self.arena.capacity_bytes:
            raise MemoryError(f"Slot arena range [{start}..{end}] > capacity {self.arena.capacity_bytes}")
        if slot.dtype_tag == CABI_SHM_DTYPE_F32 and ((start % 4) != 0 or slot.elem_size != 4):
            raise ValueError(f"Unaligned or invalid F32 slot: offset={start}, elem_size={slot.elem_size}")
        return start, end

    def verify_slot_adler32(self, slot: CabiTensorDescriptorSlot) -> None:
        start, end = self.validate_slot_arena_range(slot)
        raw_mv = memoryview(self.arena._require_mm())
        sub = raw_mv[start:end]
        try:
            computed = calculate_adler32_zerocopy(sub)
        finally:
            sub.release()
            raw_mv.release()
        if computed != slot.payload_adler32:
            raise ValueError(
                f"POSIX SHM SPSC Adler-32 mismatch at seq {slot.seq}: "
                f"slot=0x{slot.payload_adler32:08x} != computed=0x{computed:08x}"
            )

    def reserve_f32_slice(self, elem_count: int, align: int = 64) -> CabiSlice:
        return self.arena.reserve_f32_slice(elem_count, align=align)

    def reserve_i8_slice(self, elem_count: int, align: int = 64) -> CabiSlice:
        ptr = self.arena.cabi_realloc(0, 0, max(1, align), elem_count)
        return CabiSlice(ptr=ptr, length=elem_count)

    def lower_i8_slice(
        self,
        values: Union[Sequence[int], array.array, bytes, bytearray, memoryview],
        align: int = 64,
    ) -> CabiSlice:
        n = len(values)
        ptr = self.arena.cabi_realloc(0, 0, max(1, align), n)
        if n > 0:
            mm = self.arena._require_mm()
            raw_mv = memoryview(mm)
            sub_mv = raw_mv[ptr : ptr + n]
            b_mv = sub_mv.cast("b")
            try:
                if isinstance(values, array.array) and values.typecode == "b":
                    b_mv[:] = values
                elif isinstance(values, (bytes, bytearray)):
                    sub_mv[:] = values
                elif isinstance(values, memoryview):
                    if values.format == "b":
                        b_mv[:] = values
                    else:
                        sub_mv[:] = values
                else:
                    b_mv[:] = array.array("b", values)
            finally:
                b_mv.release()
                sub_mv.release()
                raw_mv.release()
        return CabiSlice(ptr=ptr, length=n)

    @contextmanager
    def borrow_f32_view(self, target: Union[CabiTensorDescriptorSlot, CabiSlice]) -> Iterator[memoryview]:
        sl = self._slot_to_slice(target)
        with self.arena.borrow_f32_view(sl) as f_mv:
            yield f_mv

    @contextmanager
    def borrow_i8_view(self, target: Union[CabiTensorDescriptorSlot, CabiSlice]) -> Iterator[memoryview]:
        sl = self._slot_to_slice(target)
        byte_len = self.arena.validate_slice(sl, 1, 1)
        mm = self.arena._require_mm()
        raw_mv = memoryview(mm)
        sub = raw_mv[sl.ptr : sl.ptr + byte_len]
        b_mv = sub.cast("b")
        try:
            yield b_mv
        finally:
            b_mv.release()
            sub.release()
            raw_mv.release()

    @contextmanager
    def borrow_u8_view(self, target: Union[CabiTensorDescriptorSlot, CabiSlice]) -> Iterator[memoryview]:
        sl = self._slot_to_slice(target)
        with self.arena.borrow_bytes_view(sl) as u_mv:
            yield u_mv

    def enqueue_borrowed_slice(
        self,
        cabi_slice: CabiSlice,
        *,
        dtype_tag: int,
        elem_size: int,
        dim0: int = 0,
        dim1: int = 0,
        op_code: int = CABI_SHM_OP_RAW_TENSOR,
        meta: int = 0,
        compute_adler32: bool = True,
    ) -> CabiTensorDescriptorSlot:
        flags = CABI_SLOT_FLAG_VALID | CABI_SLOT_FLAG_ZERO_COPY_ARENA
        adler = 0
        probe = CabiTensorDescriptorSlot(
            seq=0,
            arena_offset=cabi_slice.ptr,
            elem_count=cabi_slice.length,
            elem_size=elem_size,
            dtype_tag=dtype_tag,
            op_code=op_code,
            flags=flags,
            timestamp_ns=0,
            meta=meta,
            payload_adler32=0,
            dim0=dim0,
            dim1=dim1,
            reserved=0,
        )
        start, end = self.validate_slot_arena_range(probe)
        if compute_adler32:
            flags |= CABI_SLOT_FLAG_HAS_ADLER32
            raw_mv = memoryview(self.arena._require_mm())
            sub = raw_mv[start:end]
            try:
                adler = calculate_adler32_zerocopy(sub)
            finally:
                sub.release()
                raw_mv.release()
        ts = time.time_ns()
        slot = CabiTensorDescriptorSlot(
            seq=0,
            arena_offset=cabi_slice.ptr,
            elem_count=cabi_slice.length,
            elem_size=elem_size,
            dtype_tag=dtype_tag,
            op_code=op_code,
            flags=flags,
            timestamp_ns=ts,
            meta=meta,
            payload_adler32=adler,
            dim0=dim0,
            dim1=dim1,
            reserved=0,
        )
        seq = self.ring.enqueue_slot(slot)
        return CabiTensorDescriptorSlot(
            seq=seq,
            arena_offset=slot.arena_offset,
            elem_count=slot.elem_count,
            elem_size=slot.elem_size,
            dtype_tag=slot.dtype_tag,
            op_code=slot.op_code,
            flags=slot.flags,
            timestamp_ns=slot.timestamp_ns,
            meta=slot.meta,
            payload_adler32=slot.payload_adler32,
            dim0=slot.dim0,
            dim1=slot.dim1,
            reserved=slot.reserved,
        )

    def enqueue_f32_tensor(
        self,
        values: Union[Sequence[float], array.array, memoryview],
        *,
        dim0: int = 0,
        dim1: int = 0,
        op_code: int = CABI_SHM_OP_RAW_TENSOR,
        meta: int = 0,
        compute_adler32: bool = True,
        align: int = 64,
    ) -> CabiTensorDescriptorSlot:
        cabi_slice = self.arena.lower_f32_slice(values, align=align)
        return self.enqueue_borrowed_slice(
            cabi_slice,
            dtype_tag=CABI_SHM_DTYPE_F32,
            elem_size=4,
            dim0=dim0,
            dim1=dim1,
            op_code=op_code,
            meta=meta,
            compute_adler32=compute_adler32,
        )

    def enqueue_i8_tensor(
        self,
        values: Union[Sequence[int], array.array, bytes, bytearray, memoryview],
        *,
        dim0: int = 0,
        dim1: int = 0,
        op_code: int = CABI_SHM_OP_RAW_TENSOR,
        meta: int = 0,
        compute_adler32: bool = True,
        align: int = 64,
    ) -> CabiTensorDescriptorSlot:
        cabi_slice = self.lower_i8_slice(values, align=align)
        return self.enqueue_borrowed_slice(
            cabi_slice,
            dtype_tag=CABI_SHM_DTYPE_I8,
            elem_size=1,
            dim0=dim0,
            dim1=dim1,
            op_code=op_code,
            meta=meta,
            compute_adler32=compute_adler32,
        )

    def enqueue_u8_payload(
        self,
        data: bytes,
        *,
        dtype_tag: int = CABI_SHM_DTYPE_U8,
        dim0: int = 0,
        dim1: int = 0,
        op_code: int = CABI_SHM_OP_RAW_TENSOR,
        meta: int = 0,
        compute_adler32: bool = True,
        align: int = 64,
    ) -> CabiTensorDescriptorSlot:
        cabi_slice = self.arena.lower_bytes(data, align=align)
        return self.enqueue_borrowed_slice(
            cabi_slice,
            dtype_tag=dtype_tag,
            elem_size=1,
            dim0=dim0,
            dim1=dim1,
            op_code=op_code,
            meta=meta,
            compute_adler32=compute_adler32,
        )

    @contextmanager
    def consume_tensor_view(
        self, *, verify_adler32: bool = True
    ) -> Iterator[Optional[Tuple[CabiTensorDescriptorSlot, memoryview]]]:
        """
        Zero-copy consumer context manager: acquires `tail`, validates Adler-32 directly in mmap,
        yields `(slot, typed_memoryview)` (`'f'`/`'b'`/`'B'`), and releases `head` upon exit.
        """
        slot = self.ring.peek_slot()
        if slot is None:
            yield None
            return

        if verify_adler32 or (slot.flags & CABI_SLOT_FLAG_HAS_ADLER32) != 0:
            self.verify_slot_adler32(slot)
        else:
            self.validate_slot_arena_range(slot)

        if slot.dtype_tag == CABI_SHM_DTYPE_F32:
            cm = self.borrow_f32_view(slot)
        elif slot.dtype_tag == CABI_SHM_DTYPE_I8:
            cm = self.borrow_i8_view(slot)
        else:
            cm = self.borrow_u8_view(slot)

        with cm as mv:
            yield slot, mv
        self.ring.commit_consume()

    def close(self) -> None:
        try:
            self.ring.close()
        finally:
            self.arena.close()

    def __enter__(self) -> "PosixShmTensorBridge":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
