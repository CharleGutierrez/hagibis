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
from typing import Dict, Iterator, List, Optional, Sequence, Tuple, Union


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
