//! # WASI 0.2 Component Model Canonical ABI Zero-Copy IPC (`component_abi_ipc`)
//!
//! Pure WASI 0.2 Component Model Canonical ABI zero-copy memory engine bridging:
//! - Host Rust runtime (`CanonicalLinearArena` over POSIX `mmap` shared/anonymous memory)
//! - Sandboxed Wasmtime guest (`WasmtimeCanonicalComponent` exporting `memory`, `cabi_realloc`,
//!   `cabi_post`, `cabi_vector_dot_f32`, and `cabi_neural_route`)
//! - Python orchestrator (`skills/observability-otel/component_model_cabi.py`)
//! - Mojo NPU SIMD kernels (`libhgb_mojo_npu.so`: `hgb_mojo_component_abi_neural_route`,
//!   `hgb_mojo_component_abi_tensor_dispatch`)
//!
//! Zero JSON, bincode, or serde serialization occurs on the tensor/telemetry data plane:
//! all `list<f32>`, `list<u8>`, `string`, `otel-span-frame-view`, and `neural-route-descriptor`
//! values are lowered once into shared linear memory via Canonical ABI `cabi_realloc` and
//! passed purely by `(ptr: u32, len: u32)` descriptors.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::Arc;

use wit_parser::{Resolve, SizeAlign, TypeDefKind, UnresolvedPackage, WorldItem};

use crate::canonical_abi_shm_views::{AbiError, PodCopy};
use crate::component_model_bridge::{WasiComponentModelBridge, WASM_PAGE_SIZE};

// ============================================================================
// CANONICAL ABI CONSTANTS & BINARY LAYOUT DEFINITIONS
// ============================================================================

/// 64-bit magic for the WASI 0.2 Canonical ABI Linear Arena superblock: ASCII "HGBCABI2"
pub const CABI_ARENA_MAGIC: u64 = 0x4847_4243_4142_4932;

/// Canonical ABI superblock version
pub const CABI_ABI_VERSION: u32 = 2;

/// Exact byte size of `CabiArenaHeader` at offset 0 of linear memory
pub const CABI_ARENA_HEADER_SIZE: usize = 64;

/// Start offset of `cabi_realloc` managed heap (first 4 KiB reserved for superblock/control)
pub const CABI_ARENA_DATA_START: u32 = 4096;

/// Magic tag written into freed blocks on the linear-memory free list: ASCII "FREE"
pub const CABI_FREE_BLOCK_MAGIC: u32 = 0x4652_4545;

/// Minimum size of a reusable free block node inside linear memory
pub const CABI_FREE_BLOCK_MIN_BYTES: u32 = 16;

/// Magic signature for 48-byte `NeuralRouteDescriptor`: ASCII "HGNR"
pub const NEURAL_ROUTE_DESC_MAGIC: u32 = 0x4847_4E52;

/// Routing similarity metric codes matching WIT `routing-metric-kind`
pub const CABI_METRIC_COSINE: u32 = 0;
pub const CABI_METRIC_DOT_PRODUCT: u32 = 1;

/// Tensor dispatch opcodes for `hgb_mojo_component_abi_tensor_dispatch`
pub const CABI_OP_DOT_PRODUCT: u32 = 0;
pub const CABI_OP_COSINE_SIMILARITY: u32 = 1;
pub const CABI_OP_RELU_INPLACE: u32 = 2;
pub const CABI_OP_NEURAL_ROUTE_COSINE: u32 = 3;
pub const CABI_OP_NEURAL_ROUTE_DOT: u32 = 4;

/// Arena header flags
pub const CABI_ARENA_FLAG_ACTIVE: u32 = 1 << 0;
pub const CABI_ARENA_FLAG_SHARED_MMAP: u32 = 1 << 1;
pub const CABI_ARENA_FLAG_SIMD_64: u32 = 1 << 2;

// ============================================================================
// REPR(C) CANONICAL ABI WIRE RECORDS (PARITY WITH WIT, PYTHON, MOJO)
// ============================================================================

/// WASI 0.2 Canonical ABI flat `(ptr, len)` tuple for `list<T>` and `string`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CabiSlice {
    pub ptr: u32,
    pub len: u32,
}

unsafe impl PodCopy for CabiSlice {}

impl CabiSlice {
    pub const fn new(ptr: u32, len: u32) -> Self {
        Self { ptr, len }
    }

    pub const fn byte_len(self, elem_size: usize) -> Option<usize> {
        (self.len as usize).checked_mul(elem_size)
    }
}

/// 64-byte arena superblock header at linear memory offset 0 matching WIT `cabi-arena-header`
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CabiArenaHeader {
    pub magic: u64,
    pub abi_version: u32,
    pub arena_bytes: u32,
    pub bump_cursor: u32,
    pub free_list_head: u32,
    pub alloc_count: u64,
    pub free_count: u64,
    pub generation_epoch: u64,
    pub flags: u32,
    pub active_leases: u32,
    pub reserved_checksum: u64,
}

unsafe impl PodCopy for CabiArenaHeader {}

/// 16-byte intrusive free-list node stored inside freed blocks (`byte_size >= 16`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CabiFreeBlock {
    pub next_free: u32,
    pub block_size: u32,
    pub magic: u32,
    pub align: u32,
}

unsafe impl PodCopy for CabiFreeBlock {}

/// 48-byte Canonical ABI neural routing descriptor matching WIT `neural-route-descriptor`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NeuralRouteDescriptor {
    pub magic: u32,
    pub metric_kind: u32,
    pub query_ptr: u32,
    pub query_len: u32,
    pub candidates_ptr: u32,
    pub candidates_len: u32,
    pub num_candidates: u32,
    pub dim: u32,
    pub out_scores_ptr: u32,
    pub out_scores_len: u32,
    pub out_best_idx: i32,
    pub out_best_score: f32,
}

unsafe impl PodCopy for NeuralRouteDescriptor {}

/// Summary of an in-place neural routing invocation matching WIT `neural-route-result`
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NeuralRouteResult {
    pub best_index: i32,
    pub best_score: f32,
    pub scores_slice: CabiSlice,
    pub evaluated_candidates: u32,
    pub status_code: i32,
}

/// 72-byte zero-copy OpenTelemetry span frame embedded directly in linear memory
/// matching WIT `otel-span-frame-view`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtelSpanFrameView {
    pub trace_id_hi: u64,
    pub trace_id_lo: u64,
    pub span_id: u64,
    pub parent_span_id: u64,
    pub start_unix_ns: u64,
    pub duration_ns: u64,
    pub name_ptr: u32,
    pub name_len: u32,
    pub attrs_ptr: u32,
    pub attrs_len: u32,
    pub status_code: u32,
    pub flags: u32,
}

unsafe impl PodCopy for OtelSpanFrameView {}

/// Element type tag matching WIT `tensor-element-kind`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CabiTensorElementKind {
    F32 = 0,
    I8 = 1,
    U8 = 2,
    F16 = 3,
}

impl CabiTensorElementKind {
    pub const fn elem_bytes(self) -> usize {
        match self {
            Self::F32 => 4,
            Self::F16 => 2,
            Self::I8 | Self::U8 => 1,
        }
    }
}

/// Borrowed tensor handle tracking a zero-copy slice inside `CanonicalLinearArena`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BorrowedTensorHandle {
    pub handle_id: u64,
    pub slice: CabiSlice,
    pub elem_kind: CabiTensorElementKind,
    pub generation: u64,
}

// Compile-time layout assertions guaranteeing bit-exact parity with Python struct & Mojo offsets
const _: () = assert!(std::mem::size_of::<CabiSlice>() == 8);
const _: () = assert!(std::mem::align_of::<CabiSlice>() == 4);
const _: () = assert!(std::mem::size_of::<CabiArenaHeader>() == 64);
const _: () = assert!(std::mem::align_of::<CabiArenaHeader>() == 64);
const _: () = assert!(std::mem::offset_of!(CabiArenaHeader, bump_cursor) == 16);
const _: () = assert!(std::mem::offset_of!(CabiArenaHeader, free_list_head) == 20);
const _: () = assert!(std::mem::offset_of!(CabiArenaHeader, generation_epoch) == 40);
const _: () = assert!(std::mem::offset_of!(CabiArenaHeader, active_leases) == 52);
const _: () = assert!(std::mem::size_of::<CabiFreeBlock>() == 16);
const _: () = assert!(std::mem::size_of::<NeuralRouteDescriptor>() == 48);
const _: () = assert!(std::mem::offset_of!(NeuralRouteDescriptor, out_best_idx) == 40);
const _: () = assert!(std::mem::offset_of!(NeuralRouteDescriptor, out_best_score) == 44);
const _: () = assert!(std::mem::size_of::<OtelSpanFrameView>() == 72);
const _: () = assert!(std::mem::offset_of!(OtelSpanFrameView, name_ptr) == 48);
const _: () = assert!(std::mem::offset_of!(OtelSpanFrameView, attrs_ptr) == 56);

// ============================================================================
// CORE LINEAR-MEMORY CANONICAL ABI PRIMITIVES (OPERATING ON &[u8] / &mut [u8])
// ============================================================================

#[inline(always)]
fn align_up_u32(val: u32, align: u32) -> Result<u32, AbiError> {
    if align == 0 || !align.is_power_of_two() {
        return Err(AbiError::AlignmentFault {
            ptr_or_offset: align as usize,
            required_alignment: 1,
        });
    }
    let mask = align - 1;
    val.checked_add(mask)
        .map(|v| v & !mask)
        .ok_or(AbiError::LinearMemoryCapExceeded {
            requested_bytes: usize::MAX,
            cap_bytes: u32::MAX as usize,
        })
}

#[inline(always)]
fn read_pod_unaligned_or_aligned<T: PodCopy>(mem: &[u8], offset: usize) -> Result<T, AbiError> {
    let size = std::mem::size_of::<T>();
    let end = offset.checked_add(size).ok_or(AbiError::OutOfBounds {
        offset,
        len: size,
        capacity: mem.len(),
    })?;
    if end > mem.len() {
        return Err(AbiError::OutOfBounds {
            offset,
            len: size,
            capacity: mem.len(),
        });
    }
    unsafe { Ok(std::ptr::read_unaligned(mem.as_ptr().add(offset) as *const T)) }
}

#[inline(always)]
fn write_pod<T: PodCopy>(mem: &mut [u8], offset: usize, val: T) -> Result<(), AbiError> {
    let size = std::mem::size_of::<T>();
    let end = offset.checked_add(size).ok_or(AbiError::OutOfBounds {
        offset,
        len: size,
        capacity: mem.len(),
    })?;
    if end > mem.len() {
        return Err(AbiError::OutOfBounds {
            offset,
            len: size,
            capacity: mem.len(),
        });
    }
    unsafe {
        std::ptr::write_unaligned(mem.as_mut_ptr().add(offset) as *mut T, val);
    }
    Ok(())
}

/// Initialize the 64-byte `CabiArenaHeader` at offset 0 of a linear memory slice.
pub fn init_cabi_arena_header(mem: &mut [u8], flags: u32, generation_epoch: u64) -> Result<CabiArenaHeader, AbiError> {
    if mem.len() < CABI_ARENA_DATA_START as usize {
        return Err(AbiError::OutOfBounds {
            offset: 0,
            len: CABI_ARENA_DATA_START as usize,
            capacity: mem.len(),
        });
    }
    let cap_u32 = u32::try_from(mem.len()).unwrap_or(u32::MAX);
    let hdr = CabiArenaHeader {
        magic: CABI_ARENA_MAGIC,
        abi_version: CABI_ABI_VERSION,
        arena_bytes: cap_u32,
        bump_cursor: CABI_ARENA_DATA_START,
        free_list_head: 0,
        alloc_count: 0,
        free_count: 0,
        generation_epoch,
        flags: flags | CABI_ARENA_FLAG_ACTIVE,
        active_leases: 0,
        reserved_checksum: 0,
    };
    write_pod(mem, 0, hdr)?;
    Ok(hdr)
}

/// Validate and read `CabiArenaHeader` from offset 0 of linear memory.
pub fn read_cabi_arena_header(mem: &[u8]) -> Result<CabiArenaHeader, AbiError> {
    let hdr: CabiArenaHeader = read_pod_unaligned_or_aligned(mem, 0)?;
    if hdr.magic != CABI_ARENA_MAGIC {
        return Err(AbiError::InvalidMagic {
            expected: CABI_ARENA_MAGIC,
            found: hdr.magic,
        });
    }
    if hdr.abi_version != CABI_ABI_VERSION {
        return Err(AbiError::TypeMismatch {
            expected: "CABI_ABI_VERSION == 2",
            found: "unsupported abi_version",
        });
    }
    if hdr.bump_cursor < CABI_ARENA_DATA_START || (hdr.bump_cursor as usize) > mem.len() {
        return Err(AbiError::OutOfBounds {
            offset: hdr.bump_cursor as usize,
            len: 0,
            capacity: mem.len(),
        });
    }
    Ok(hdr)
}

fn push_free_block(mem: &mut [u8], hdr: &mut CabiArenaHeader, ptr: u32, byte_size: u32, align: u32) -> Result<(), AbiError> {
    if byte_size < CABI_FREE_BLOCK_MIN_BYTES {
        return Ok(());
    }
    let node = CabiFreeBlock {
        next_free: hdr.free_list_head,
        block_size: byte_size,
        magic: CABI_FREE_BLOCK_MAGIC,
        align,
    };
    write_pod(mem, ptr as usize, node)?;
    hdr.free_list_head = ptr;
    Ok(())
}

/// Pure WASI 0.2 Canonical ABI `cabi_post` deallocator operating on any linear memory slice.
pub fn cabi_slice_post(mem: &mut [u8], ptr: u32, byte_size: u32, align: u32) -> Result<(), AbiError> {
    if ptr == 0 || byte_size == 0 {
        return Ok(());
    }
    let mut hdr = read_cabi_arena_header(mem)?;
    if ptr < CABI_ARENA_DATA_START {
        return Err(AbiError::OutOfBounds {
            offset: ptr as usize,
            len: byte_size as usize,
            capacity: mem.len(),
        });
    }
    let end = ptr.checked_add(byte_size).ok_or(AbiError::OutOfBounds {
        offset: ptr as usize,
        len: byte_size as usize,
        capacity: mem.len(),
    })?;
    if end > hdr.bump_cursor {
        return Err(AbiError::OutOfBounds {
            offset: ptr as usize,
            len: byte_size as usize,
            capacity: hdr.bump_cursor as usize,
        });
    }
    if end == hdr.bump_cursor {
        hdr.bump_cursor = ptr;
    } else {
        push_free_block(mem, &mut hdr, ptr, byte_size, align)?;
    }
    hdr.free_count = hdr.free_count.saturating_add(1);
    write_pod(mem, 0, hdr)
}

/// Pure WASI 0.2 Canonical ABI `cabi_realloc` operating directly inside linear memory.
pub fn cabi_slice_realloc(
    mem: &mut [u8],
    old_ptr: u32,
    old_size: u32,
    align: u32,
    new_size: u32,
) -> Result<u32, AbiError> {
    if align == 0 || !align.is_power_of_two() || align > 4096 {
        return Err(AbiError::AlignmentFault {
            ptr_or_offset: align as usize,
            required_alignment: 1,
        });
    }
    let mut hdr = read_cabi_arena_header(mem)?;
    let effective_cap = mem.len().min(hdr.arena_bytes as usize);

    if new_size == 0 {
        if old_ptr != 0 && old_size > 0 {
            cabi_slice_post(mem, old_ptr, old_size, align)?;
        }
        return Ok(align);
    }

    if old_ptr != 0 {
        if old_ptr < CABI_ARENA_DATA_START {
            return Err(AbiError::OutOfBounds {
                offset: old_ptr as usize,
                len: old_size as usize,
                capacity: effective_cap,
            });
        }
        let old_end = old_ptr.checked_add(old_size).ok_or(AbiError::OutOfBounds {
            offset: old_ptr as usize,
            len: old_size as usize,
            capacity: effective_cap,
        })?;
        if old_end > hdr.bump_cursor {
            return Err(AbiError::OutOfBounds {
                offset: old_ptr as usize,
                len: old_size as usize,
                capacity: hdr.bump_cursor as usize,
            });
        }

        // In-place shrink when already properly aligned
        if new_size <= old_size && (old_ptr & (align - 1)) == 0 {
            if old_size - new_size >= 32 {
                let tail_start = align_up_u32(old_ptr + new_size, 16)?;
                if tail_start < old_end && (old_end - tail_start) >= CABI_FREE_BLOCK_MIN_BYTES {
                    push_free_block(mem, &mut hdr, tail_start, old_end - tail_start, 16)?;
                    write_pod(mem, 0, hdr)?;
                }
            }
            return Ok(old_ptr);
        }

        // In-place bump frontier growth
        if old_end == hdr.bump_cursor && (old_ptr & (align - 1)) == 0 {
            let new_end = (old_ptr as usize)
                .checked_add(new_size as usize)
                .ok_or(AbiError::LinearMemoryCapExceeded {
                    requested_bytes: usize::MAX,
                    cap_bytes: effective_cap,
                })?;
            if new_end > effective_cap {
                return Err(AbiError::LinearMemoryCapExceeded {
                    requested_bytes: new_end,
                    cap_bytes: effective_cap,
                });
            }
            mem[(old_end as usize)..new_end].fill(0);
            hdr.bump_cursor = new_end as u32;
            write_pod(mem, 0, hdr)?;
            return Ok(old_ptr);
        }
    }

    // 1. Scan intrusive free list for a reusable aligned block
    let mut prev_node: u32 = 0;
    let mut cur_node: u32 = hdr.free_list_head;
    let mut chosen_ptr: Option<u32> = None;

    let mut steps = 0usize;
    while cur_node != 0 && steps < 4096 {
        steps += 1;
        if cur_node < CABI_ARENA_DATA_START || cur_node.saturating_add(16) > hdr.bump_cursor {
            break;
        }
        let blk: CabiFreeBlock = read_pod_unaligned_or_aligned(mem, cur_node as usize)?;
        if blk.magic != CABI_FREE_BLOCK_MAGIC {
            break;
        }
        if (cur_node & (align - 1)) == 0 && blk.block_size >= new_size {
            if prev_node == 0 {
                hdr.free_list_head = blk.next_free;
            } else {
                let mut prev_blk: CabiFreeBlock = read_pod_unaligned_or_aligned(mem, prev_node as usize)?;
                prev_blk.next_free = blk.next_free;
                write_pod(mem, prev_node as usize, prev_blk)?;
            }
            if blk.block_size - new_size >= 32 {
                let rem_start = align_up_u32(cur_node + new_size, 16)?;
                let blk_end = cur_node + blk.block_size;
                if rem_start < blk_end && (blk_end - rem_start) >= CABI_FREE_BLOCK_MIN_BYTES {
                    push_free_block(mem, &mut hdr, rem_start, blk_end - rem_start, 16)?;
                }
            }
            chosen_ptr = Some(cur_node);
            break;
        }
        prev_node = cur_node;
        cur_node = blk.next_free;
    }

    // 2. Fall back to aligned bump allocation if free list had no fit
    let dst_ptr = match chosen_ptr {
        Some(p) => p,
        None => {
            let aligned = align_up_u32(hdr.bump_cursor, align)?;
            let new_end = (aligned as usize)
                .checked_add(new_size as usize)
                .ok_or(AbiError::LinearMemoryCapExceeded {
                    requested_bytes: usize::MAX,
                    cap_bytes: effective_cap,
                })?;
            if new_end > effective_cap {
                return Err(AbiError::LinearMemoryCapExceeded {
                    requested_bytes: new_end,
                    cap_bytes: effective_cap,
                });
            }
            hdr.bump_cursor = new_end as u32;
            aligned
        }
    };

    hdr.alloc_count = hdr.alloc_count.saturating_add(1);
    write_pod(mem, 0, hdr)?;

    let dst_start = dst_ptr as usize;
    let dst_end = dst_start + new_size as usize;
    if old_ptr != 0 && old_size > 0 {
        let copy_len = (old_size.min(new_size)) as usize;
        let old_start = old_ptr as usize;
        mem.copy_within(old_start..old_start + copy_len, dst_start);
        if (new_size as usize) > copy_len {
            mem[dst_start + copy_len..dst_end].fill(0);
        }
        cabi_slice_post(mem, old_ptr, old_size, align)?;
    } else {
        mem[dst_start..dst_end].fill(0);
    }

    Ok(dst_ptr)
}

/// Validate a `(ptr, len)` slice range and alignment inside a linear memory slice.
#[inline(always)]
pub fn validate_cabi_slice_range(
    mem_len: usize,
    slice: CabiSlice,
    elem_bytes: usize,
    required_align: usize,
) -> Result<usize, AbiError> {
    if required_align > 1 && (slice.ptr as usize) % required_align != 0 {
        return Err(AbiError::AlignmentFault {
            ptr_or_offset: slice.ptr as usize,
            required_alignment: required_align,
        });
    }
    let byte_len = slice.byte_len(elem_bytes).ok_or(AbiError::OutOfBounds {
        offset: slice.ptr as usize,
        len: usize::MAX,
        capacity: mem_len,
    })?;
    let end = (slice.ptr as usize).checked_add(byte_len).ok_or(AbiError::OutOfBounds {
        offset: slice.ptr as usize,
        len: byte_len,
        capacity: mem_len,
    })?;
    if end > mem_len {
        return Err(AbiError::OutOfBounds {
            offset: slice.ptr as usize,
            len: byte_len,
            capacity: mem_len,
        });
    }
    Ok(byte_len)
}

/// Execute SIMD neural routing directly in-place on linear memory at `desc_offset`.
pub fn execute_neural_route_in_place(
    mem: &mut [u8],
    desc_offset: u32,
) -> Result<NeuralRouteResult, AbiError> {
    if (desc_offset & 3) != 0 {
        return Err(AbiError::AlignmentFault {
            ptr_or_offset: desc_offset as usize,
            required_alignment: 4,
        });
    }
    let mut desc: NeuralRouteDescriptor = read_pod_unaligned_or_aligned(mem, desc_offset as usize)?;
    if desc.magic != NEURAL_ROUTE_DESC_MAGIC {
        return Err(AbiError::InvalidMagic {
            expected: NEURAL_ROUTE_DESC_MAGIC as u64,
            found: desc.magic as u64,
        });
    }
    if desc.dim == 0 || desc.num_candidates == 0 {
        return Err(AbiError::InvalidDimensions {
            reason: "dim and num_candidates must be > 0".to_string(),
        });
    }
    if desc.query_len != desc.dim {
        return Err(AbiError::InvalidDimensions {
            reason: format!("query_len ({}) != dim ({})", desc.query_len, desc.dim),
        });
    }
    let expected_cand = desc
        .num_candidates
        .checked_mul(desc.dim)
        .ok_or_else(|| AbiError::InvalidDimensions {
            reason: "candidates dimension overflow".to_string(),
        })?;
    if desc.candidates_len != expected_cand {
        return Err(AbiError::InvalidDimensions {
            reason: format!(
                "candidates_len ({}) != num_candidates * dim ({})",
                desc.candidates_len, expected_cand
            ),
        });
    }
    if desc.out_scores_len < desc.num_candidates {
        return Err(AbiError::BufferOverflow {
            needed: desc.num_candidates as usize,
            capacity: desc.out_scores_len as usize,
        });
    }
    if desc.metric_kind != CABI_METRIC_COSINE && desc.metric_kind != CABI_METRIC_DOT_PRODUCT {
        return Err(AbiError::NpuRoutingFailed {
            reason: format!("Unsupported metric_kind {}", desc.metric_kind),
        });
    }

    let mem_len = mem.len();
    let q_slice = CabiSlice::new(desc.query_ptr, desc.query_len);
    let c_slice = CabiSlice::new(desc.candidates_ptr, desc.candidates_len);
    let o_slice = CabiSlice::new(desc.out_scores_ptr, desc.out_scores_len);

    validate_cabi_slice_range(mem_len, q_slice, 4, 4)?;
    validate_cabi_slice_range(mem_len, c_slice, 4, 4)?;
    validate_cabi_slice_range(mem_len, o_slice, 4, 4)?;

    let dim = desc.dim as usize;
    let rows = desc.num_candidates as usize;
    let q_start = desc.query_ptr as usize;
    let c_start = desc.candidates_ptr as usize;
    let o_start = desc.out_scores_ptr as usize;

    // Zero-copy host alignment check: mmap base is page-aligned (4096), offsets are 4-byte aligned.
    let base_addr = mem.as_ptr() as usize;
    if (base_addr + q_start) % 4 != 0
        || (base_addr + c_start) % 4 != 0
        || (base_addr + o_start) % 4 != 0
    {
        return Err(AbiError::AlignmentFault {
            ptr_or_offset: base_addr,
            required_alignment: 4,
        });
    }

    // Check output range does not overlap input query/candidates
    let o_end = o_start + rows * 4;
    let q_end = q_start + dim * 4;
    let c_end = c_start + rows * dim * 4;
    if (o_start < q_end && o_end > q_start) || (o_start < c_end && o_end > c_start) {
        return Err(AbiError::BorrowConflict {
            requested_offset: o_start,
            requested_len: rows * 4,
            conflict_view_id: 0,
            reason: "out_scores overlaps query or candidates slice".to_string(),
        });
    }

    let mut best_idx: i32 = -1;
    let mut best_score: f32 = f32::NEG_INFINITY;

    unsafe {
        let q_f32 = std::slice::from_raw_parts(mem.as_ptr().add(q_start) as *const f32, dim);
        let c_f32 = std::slice::from_raw_parts(mem.as_ptr().add(c_start) as *const f32, rows * dim);
        let o_f32 = std::slice::from_raw_parts_mut(mem.as_mut_ptr().add(o_start) as *mut f32, rows);

        for r in 0..rows {
            let row = &c_f32[r * dim..(r + 1) * dim];
            let score = if desc.metric_kind == CABI_METRIC_DOT_PRODUCT {
                WasiComponentModelBridge::simd_dot_product_f32(q_f32, row)
            } else {
                WasiComponentModelBridge::simd_cosine_similarity_f32(q_f32, row)
            }
            .map_err(|e| AbiError::NpuRoutingFailed {
                reason: e.to_string(),
            })?;
            o_f32[r] = score;
            if score > best_score {
                best_score = score;
                best_idx = r as i32;
            }
        }
    }

    if best_idx < 0 {
        best_score = 0.0;
    }
    desc.out_best_idx = best_idx;
    desc.out_best_score = best_score;
    write_pod(mem, desc_offset as usize, desc)?;

    Ok(NeuralRouteResult {
        best_index: best_idx,
        best_score,
        scores_slice: CabiSlice::new(desc.out_scores_ptr, desc.num_candidates),
        evaluated_candidates: desc.num_candidates,
        status_code: desc.num_candidates as i32,
    })
}

// ============================================================================
// POSIX MMAP SHARED / ANONYMOUS CANONICAL LINEAR ARENA
// ============================================================================

struct MmapLinearBacking {
    ptr: NonNull<u8>,
    len: usize,
    path: Option<PathBuf>,
    unlink_on_drop: bool,
    _file: Option<File>,
}

unsafe impl Send for MmapLinearBacking {}
unsafe impl Sync for MmapLinearBacking {}

impl Drop for MmapLinearBacking {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr.as_ptr() as *mut libc::c_void, self.len);
        }
        if self.unlink_on_drop {
            if let Some(ref p) = self.path {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

impl MmapLinearBacking {
    fn round_page_size(capacity_bytes: usize) -> usize {
        let min_bytes = capacity_bytes.max(WASM_PAGE_SIZE);
        let rem = min_bytes % WASM_PAGE_SIZE;
        if rem == 0 {
            min_bytes
        } else {
            min_bytes + (WASM_PAGE_SIZE - rem)
        }
    }

    fn new_anonymous(capacity_bytes: usize) -> Result<Self, AbiError> {
        let len = Self::round_page_size(capacity_bytes);
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED || mapped.is_null() {
            return Err(AbiError::ExecutionTrapped {
                message: format!("POSIX anonymous mmap({} bytes) failed", len),
            });
        }
        let ptr = NonNull::new(mapped as *mut u8).unwrap();
        Ok(Self {
            ptr,
            len,
            path: None,
            unlink_on_drop: false,
            _file: None,
        })
    }

    fn new_shared_file(path: &Path, capacity_bytes: usize, unlink_on_drop: bool) -> Result<Self, AbiError> {
        use std::os::unix::io::AsRawFd;

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| AbiError::ExecutionTrapped {
                    message: format!("Failed to create parent dir '{}': {}", parent.display(), e),
                })?;
            }
        }

        let len = Self::round_page_size(capacity_bytes);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Failed to open shared arena file '{}': {}", path.display(), e),
            })?;

        file.set_len(len as u64).map_err(|e| AbiError::ExecutionTrapped {
            message: format!("ftruncate({}, {}) failed: {}", path.display(), len, e),
        })?;

        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED || mapped.is_null() {
            return Err(AbiError::ExecutionTrapped {
                message: format!("POSIX shared file mmap('{}', {}) failed", path.display(), len),
            });
        }

        let ptr = NonNull::new(mapped as *mut u8).unwrap();
        Ok(Self {
            ptr,
            len,
            path: Some(path.to_path_buf()),
            unlink_on_drop,
            _file: Some(file),
        })
    }

    fn attach_shared_file(path: &Path) -> Result<Self, AbiError> {
        use std::os::unix::io::AsRawFd;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Failed to attach shared arena '{}': {}", path.display(), e),
            })?;
        let meta = file.metadata().map_err(|e| AbiError::ExecutionTrapped {
            message: format!("stat '{}' failed: {}", path.display(), e),
        })?;
        let len = meta.len() as usize;
        if len < CABI_ARENA_DATA_START as usize {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: CABI_ARENA_DATA_START as usize,
                capacity: len,
            });
        }

        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED || mapped.is_null() {
            return Err(AbiError::ExecutionTrapped {
                message: format!("POSIX attach mmap('{}', {}) failed", path.display(), len),
            });
        }

        let ptr = NonNull::new(mapped as *mut u8).unwrap();
        Ok(Self {
            ptr,
            len,
            path: Some(path.to_path_buf()),
            unlink_on_drop: false,
            _file: Some(file),
        })
    }
}

/// Zero-copy WASI 0.2 Canonical ABI Linear Arena backed by POSIX `mmap`.
pub struct CanonicalLinearArena {
    backing: MmapLinearBacking,
    leases: HashMap<u64, BorrowedTensorHandle>,
    next_handle_id: u64,
}

impl CanonicalLinearArena {
    /// Allocate a new page-aligned anonymous shared mmap linear arena.
    pub fn new_anonymous(capacity_bytes: usize) -> Result<Self, AbiError> {
        let mut backing = MmapLinearBacking::new_anonymous(capacity_bytes)?;
        let mem = unsafe { std::slice::from_raw_parts_mut(backing.ptr.as_ptr(), backing.len) };
        init_cabi_arena_header(mem, CABI_ARENA_FLAG_SHARED_MMAP | CABI_ARENA_FLAG_SIMD_64, 1)?;
        Ok(Self {
            backing,
            leases: HashMap::new(),
            next_handle_id: 1,
        })
    }

    /// Create a new POSIX file-backed shared mmap arena interoperable with Python `ComponentModelCabiClient`.
    pub fn new_shared_file(
        path: impl AsRef<Path>,
        capacity_bytes: usize,
        unlink_on_drop: bool,
    ) -> Result<Self, AbiError> {
        let mut backing = MmapLinearBacking::new_shared_file(path.as_ref(), capacity_bytes, unlink_on_drop)?;
        let mem = unsafe { std::slice::from_raw_parts_mut(backing.ptr.as_ptr(), backing.len) };
        init_cabi_arena_header(mem, CABI_ARENA_FLAG_SHARED_MMAP | CABI_ARENA_FLAG_SIMD_64, 1)?;
        Ok(Self {
            backing,
            leases: HashMap::new(),
            next_handle_id: 1,
        })
    }

    /// Attach to an existing POSIX file-backed shared mmap arena created by Python or another process.
    pub fn attach_shared_file(path: impl AsRef<Path>) -> Result<Self, AbiError> {
        let backing = MmapLinearBacking::attach_shared_file(path.as_ref())?;
        let mem = unsafe { std::slice::from_raw_parts(backing.ptr.as_ptr(), backing.len) };
        let _hdr = read_cabi_arena_header(mem)?;
        Ok(Self {
            backing,
            leases: HashMap::new(),
            next_handle_id: 1,
        })
    }

    #[inline(always)]
    pub fn as_ptr(&self) -> *const u8 {
        self.backing.ptr.as_ptr()
    }

    #[inline(always)]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.backing.ptr.as_ptr()
    }

    #[inline(always)]
    pub fn capacity(&self) -> usize {
        self.backing.len
    }

    #[inline(always)]
    pub fn path(&self) -> Option<&Path> {
        self.backing.path.as_deref()
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.backing.ptr.as_ptr(), self.backing.len) }
    }

    #[inline(always)]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.backing.ptr.as_ptr(), self.backing.len) }
    }

    pub fn header(&self) -> Result<CabiArenaHeader, AbiError> {
        read_cabi_arena_header(self.as_slice())
    }

    /// Reset the arena bump cursor and bump generation epoch (invalidating old borrowed handles).
    pub fn reset(&mut self) -> Result<CabiArenaHeader, AbiError> {
        let next_epoch = self.header()?.generation_epoch.saturating_add(1);
        self.leases.clear();
        init_cabi_arena_header(
            self.as_mut_slice(),
            CABI_ARENA_FLAG_SHARED_MMAP | CABI_ARENA_FLAG_SIMD_64,
            next_epoch,
        )
    }

    /// Execute Canonical ABI `cabi_realloc` inside the shared linear arena.
    pub fn cabi_realloc(
        &mut self,
        old_ptr: u32,
        old_size: u32,
        align: u32,
        new_size: u32,
    ) -> Result<u32, AbiError> {
        cabi_slice_realloc(self.as_mut_slice(), old_ptr, old_size, align, new_size)
    }

    /// Execute Canonical ABI `cabi_post` reclamation inside the shared linear arena.
    pub fn cabi_post(&mut self, ptr: u32, byte_size: u32, align: u32) -> Result<(), AbiError> {
        cabi_slice_post(self.as_mut_slice(), ptr, byte_size, align)
    }

    /// Lower `&[f32]` once into Canonical ABI linear memory (`list<f32>` -> `(ptr, len)`).
    pub fn lower_f32_slice(&mut self, values: &[f32], align: u32) -> Result<CabiSlice, AbiError> {
        let eff_align = align.max(4);
        let byte_len = u32::try_from(values.len().saturating_mul(4)).map_err(|_| AbiError::OutOfBounds {
            offset: 0,
            len: usize::MAX,
            capacity: self.capacity(),
        })?;
        let ptr = self.cabi_realloc(0, 0, eff_align, byte_len)?;
        if !values.is_empty() {
            let mem = self.as_mut_slice();
            let dst = unsafe {
                std::slice::from_raw_parts_mut(mem.as_mut_ptr().add(ptr as usize) as *mut f32, values.len())
            };
            dst.copy_from_slice(values);
        }
        Ok(CabiSlice::new(ptr, values.len() as u32))
    }

    /// Reserve an uncopied `f32` buffer inside linear memory.
    pub fn reserve_f32_slice(&mut self, elem_count: usize, align: u32) -> Result<CabiSlice, AbiError> {
        let eff_align = align.max(4);
        let byte_len = u32::try_from(elem_count.saturating_mul(4)).map_err(|_| AbiError::OutOfBounds {
            offset: 0,
            len: usize::MAX,
            capacity: self.capacity(),
        })?;
        let ptr = self.cabi_realloc(0, 0, eff_align, byte_len)?;
        Ok(CabiSlice::new(ptr, elem_count as u32))
    }

    /// Zero-copy lift of `list<f32>` directly as `&[f32]` inside linear memory.
    pub fn lift_f32_slice(&self, slice: CabiSlice) -> Result<&[f32], AbiError> {
        validate_cabi_slice_range(self.capacity(), slice, 4, 4)?;
        if slice.len == 0 {
            return Ok(&[]);
        }
        let ptr = unsafe { self.as_ptr().add(slice.ptr as usize) as *const f32 };
        if (ptr as usize) % 4 != 0 {
            return Err(AbiError::AlignmentFault {
                ptr_or_offset: ptr as usize,
                required_alignment: 4,
            });
        }
        unsafe { Ok(std::slice::from_raw_parts(ptr, slice.len as usize)) }
    }

    /// Zero-copy mutable lift of `list<f32>` directly as `&mut [f32]` inside linear memory.
    pub fn lift_f32_slice_mut(&mut self, slice: CabiSlice) -> Result<&mut [f32], AbiError> {
        validate_cabi_slice_range(self.capacity(), slice, 4, 4)?;
        if slice.len == 0 {
            return Ok(&mut []);
        }
        let ptr = unsafe { self.as_mut_ptr().add(slice.ptr as usize) as *mut f32 };
        if (ptr as usize) % 4 != 0 {
            return Err(AbiError::AlignmentFault {
                ptr_or_offset: ptr as usize,
                required_alignment: 4,
            });
        }
        unsafe { Ok(std::slice::from_raw_parts_mut(ptr, slice.len as usize)) }
    }

    /// Lower raw bytes (`list<u8>`) into Canonical ABI linear memory.
    pub fn lower_bytes(&mut self, bytes: &[u8], align: u32) -> Result<CabiSlice, AbiError> {
        let byte_len = u32::try_from(bytes.len()).map_err(|_| AbiError::OutOfBounds {
            offset: 0,
            len: usize::MAX,
            capacity: self.capacity(),
        })?;
        let ptr = self.cabi_realloc(0, 0, align.max(1), byte_len)?;
        if !bytes.is_empty() {
            let start = ptr as usize;
            self.as_mut_slice()[start..start + bytes.len()].copy_from_slice(bytes);
        }
        Ok(CabiSlice::new(ptr, byte_len))
    }

    /// Zero-copy lift of `list<u8>` directly from linear memory.
    pub fn lift_bytes(&self, slice: CabiSlice) -> Result<&[u8], AbiError> {
        let byte_len = validate_cabi_slice_range(self.capacity(), slice, 1, 1)?;
        if byte_len == 0 {
            return Ok(&[]);
        }
        let start = slice.ptr as usize;
        Ok(&self.as_slice()[start..start + byte_len])
    }

    /// Lower UTF-8 `string` into Canonical ABI linear memory.
    pub fn lower_str(&mut self, s: &str) -> Result<CabiSlice, AbiError> {
        self.lower_bytes(s.as_bytes(), 1)
    }

    /// Zero-copy lift of UTF-8 `string` directly from linear memory.
    pub fn lift_str(&self, slice: CabiSlice) -> Result<&str, AbiError> {
        let raw = self.lift_bytes(slice)?;
        std::str::from_utf8(raw).map_err(|_| AbiError::TypeMismatch {
            expected: "valid UTF-8 Canonical ABI string",
            found: "invalid UTF-8 bytes",
        })
    }

    /// Lower a `PodCopy` record directly into Canonical ABI linear memory.
    pub fn lower_pod<T: PodCopy>(&mut self, value: &T, align: u32) -> Result<u32, AbiError> {
        let size = u32::try_from(std::mem::size_of::<T>()).unwrap_or(u32::MAX);
        let eff_align = align.max(std::mem::align_of::<T>() as u32);
        let ptr = self.cabi_realloc(0, 0, eff_align, size)?;
        write_pod(self.as_mut_slice(), ptr as usize, *value)?;
        Ok(ptr)
    }

    /// Zero-copy lift of a `PodCopy` record directly from linear memory.
    pub fn lift_pod<T: PodCopy>(&self, offset: u32) -> Result<T, AbiError> {
        let align = std::mem::align_of::<T>();
        if (offset as usize) % align != 0 {
            return Err(AbiError::AlignmentFault {
                ptr_or_offset: offset as usize,
                required_alignment: align,
            });
        }
        read_pod_unaligned_or_aligned(self.as_slice(), offset as usize)
    }

    /// Borrow a zero-copy tensor slice resource handle tracked against the current generation epoch.
    pub fn borrow_tensor_slice(
        &mut self,
        slice: CabiSlice,
        elem_kind: CabiTensorElementKind,
    ) -> Result<BorrowedTensorHandle, AbiError> {
        let align = elem_kind.elem_bytes().max(1);
        validate_cabi_slice_range(self.capacity(), slice, elem_kind.elem_bytes(), align)?;
        let mut hdr = self.header()?;
        let id = self.next_handle_id;
        self.next_handle_id = self.next_handle_id.wrapping_add(1);
        let handle = BorrowedTensorHandle {
            handle_id: id,
            slice,
            elem_kind,
            generation: hdr.generation_epoch,
        };
        self.leases.insert(id, handle);
        hdr.active_leases = self.leases.len() as u32;
        write_pod(self.as_mut_slice(), 0, hdr)?;
        Ok(handle)
    }

    /// Release a borrowed tensor slice handle.
    pub fn release_tensor_handle(&mut self, handle_id: u64) -> Result<(), AbiError> {
        let removed = self.leases.remove(&handle_id);
        if removed.is_none() {
            return Err(AbiError::ViewNotFound { view_id: handle_id });
        }
        let mut hdr = self.header()?;
        hdr.active_leases = self.leases.len() as u32;
        write_pod(self.as_mut_slice(), 0, hdr)?;
        Ok(())
    }

    /// Verify that a borrowed tensor handle is live and matches the arena's current generation epoch.
    pub fn validate_borrowed_handle(&self, handle: &BorrowedTensorHandle) -> Result<(), AbiError> {
        let hdr = self.header()?;
        if handle.generation != hdr.generation_epoch {
            return Err(AbiError::ViewNotFound {
                view_id: handle.handle_id,
            });
        }
        if !self.leases.contains_key(&handle.handle_id) {
            return Err(AbiError::ViewNotFound {
                view_id: handle.handle_id,
            });
        }
        Ok(())
    }

    /// Lower a zero-copy `OtelSpanFrameView` plus its UTF-8 name and raw attributes into linear memory.
    #[allow(clippy::too_many_arguments)]
    pub fn lower_otel_frame(
        &mut self,
        trace_id_hi: u64,
        trace_id_lo: u64,
        span_id: u64,
        parent_span_id: u64,
        start_unix_ns: u64,
        duration_ns: u64,
        name: &str,
        attrs: &[u8],
        status_code: u32,
        flags: u32,
    ) -> Result<u32, AbiError> {
        let name_slice = self.lower_str(name)?;
        let attrs_slice = self.lower_bytes(attrs, 4)?;
        let frame = OtelSpanFrameView {
            trace_id_hi,
            trace_id_lo,
            span_id,
            parent_span_id,
            start_unix_ns,
            duration_ns,
            name_ptr: name_slice.ptr,
            name_len: name_slice.len,
            attrs_ptr: attrs_slice.ptr,
            attrs_len: attrs_slice.len,
            status_code,
            flags,
        };
        self.lower_pod(&frame, 8)
    }

    /// Lift an `OtelSpanFrameView` along with zero-copy borrowed `&str` and `&[u8]` views.
    pub fn lift_otel_frame(&self, frame_offset: u32) -> Result<(OtelSpanFrameView, &str, &[u8]), AbiError> {
        let frame: OtelSpanFrameView = self.lift_pod(frame_offset)?;
        let name = self.lift_str(CabiSlice::new(frame.name_ptr, frame.name_len))?;
        let attrs = self.lift_bytes(CabiSlice::new(frame.attrs_ptr, frame.attrs_len))?;
        Ok((frame, name, attrs))
    }

    /// Lower query, candidate matrix, and output score reservation + `NeuralRouteDescriptor`
    /// into 64-byte aligned linear memory slots.
    pub fn prepare_neural_route_descriptor(
        &mut self,
        query: &[f32],
        candidates: &[f32],
        num_candidates: u32,
        dim: u32,
        metric_kind: u32,
    ) -> Result<u32, AbiError> {
        if dim == 0 || num_candidates == 0 || query.len() != dim as usize {
            return Err(AbiError::InvalidDimensions {
                reason: "Invalid query or candidate dimensions".to_string(),
            });
        }
        let expected_cands = (num_candidates as usize)
            .checked_mul(dim as usize)
            .ok_or_else(|| AbiError::InvalidDimensions {
                reason: "Candidate matrix dimension overflow".to_string(),
            })?;
        if candidates.len() != expected_cands {
            return Err(AbiError::InvalidDimensions {
                reason: format!("Expected {} candidate floats, got {}", expected_cands, candidates.len()),
            });
        }
        let q_slice = self.lower_f32_slice(query, 64)?;
        let c_slice = self.lower_f32_slice(candidates, 64)?;
        let out_slice = self.reserve_f32_slice(num_candidates as usize, 64)?;
        let desc = NeuralRouteDescriptor {
            magic: NEURAL_ROUTE_DESC_MAGIC,
            metric_kind,
            query_ptr: q_slice.ptr,
            query_len: q_slice.len,
            candidates_ptr: c_slice.ptr,
            candidates_len: c_slice.len,
            num_candidates,
            dim,
            out_scores_ptr: out_slice.ptr,
            out_scores_len: out_slice.len,
            out_best_idx: -1,
            out_best_score: 0.0,
        };
        self.lower_pod(&desc, 64)
    }

    /// Execute in-place SIMD routing directly over the shared linear memory arena (Host Rust path).
    pub fn route_in_place(&mut self, desc_offset: u32) -> Result<NeuralRouteResult, AbiError> {
        execute_neural_route_in_place(self.as_mut_slice(), desc_offset)
    }

    /// Dispatch directly into Mojo `libhgb_mojo_npu.so` (`hgb_mojo_component_abi_neural_route`)
    /// with zero serialization or copies over this arena's raw memory pointer.
    pub fn route_via_mojo_ffi(
        &mut self,
        mojo: &MojoComponentAbiFfi,
        desc_offset: u32,
    ) -> Result<NeuralRouteResult, AbiError> {
        let cap = self.capacity() as u64;
        let rc = mojo.invoke_neural_route(self.as_mut_ptr(), cap, desc_offset)?;
        if rc < 0 {
            return Err(AbiError::NpuRoutingFailed {
                reason: format!("hgb_mojo_component_abi_neural_route returned error code {}", rc),
            });
        }
        let desc: NeuralRouteDescriptor = self.lift_pod(desc_offset)?;
        Ok(NeuralRouteResult {
            best_index: desc.out_best_idx,
            best_score: desc.out_best_score,
            scores_slice: CabiSlice::new(desc.out_scores_ptr, desc.num_candidates),
            evaluated_candidates: desc.num_candidates,
            status_code: rc,
        })
    }
}

// ============================================================================
// MOJO NPU C-ABI COMPONENT DISPATCH BRIDGE (dlopen / dlsym)
// ============================================================================

type MojoComponentAbiNeuralRouteFn = unsafe extern "C" fn(
    mem_base: *mut u8,
    mem_cap: u64,
    desc_offset: u32,
) -> i32;

type MojoComponentAbiTensorDispatchFn = unsafe extern "C" fn(
    mem_base: *mut u8,
    mem_cap: u64,
    op_code: u32,
    slices_ptr: u32,
    slices_len: u32,
    param_rows: u32,
    param_dim: u32,
) -> i32;

struct DlHandle {
    handle: *mut libc::c_void,
}

unsafe impl Send for DlHandle {}
unsafe impl Sync for DlHandle {}

impl Drop for DlHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                libc::dlclose(self.handle);
            }
        }
    }
}

struct MojoComponentSymbols {
    _dl: DlHandle,
    neural_route: Option<MojoComponentAbiNeuralRouteFn>,
    tensor_dispatch: Option<MojoComponentAbiTensorDispatchFn>,
}

/// Dynamic FFI bridge binding the Component Model entrypoints exported by `libhgb_mojo_npu.so`.
#[derive(Clone)]
pub struct MojoComponentAbiFfi {
    symbols: Option<Arc<MojoComponentSymbols>>,
    loaded_path: Option<PathBuf>,
}

impl MojoComponentAbiFfi {
    pub fn discover() -> Self {
        let mut candidates = Vec::new();
        if let Ok(env_path) = std::env::var("HGB_MOJO_NPU_LIB_PATH") {
            candidates.push(PathBuf::from(env_path));
        }
        candidates.push(PathBuf::from("/var/tmp/hagibis-target/release/libhgb_mojo_npu.so"));
        candidates.push(PathBuf::from("/home/toshiba/hagibis/target/release/libhgb_mojo_npu.so"));
        candidates.push(PathBuf::from("/var/tmp/hagibis-target/debug/libhgb_mojo_npu.so"));
        candidates.push(PathBuf::from("target/release/libhgb_mojo_npu.so"));
        candidates.push(PathBuf::from("target/debug/libhgb_mojo_npu.so"));
        candidates.push(PathBuf::from("../target/release/libhgb_mojo_npu.so"));
        candidates.push(PathBuf::from("../../target/release/libhgb_mojo_npu.so"));

        for path in candidates {
            if path.exists() {
                if let Ok(ffi) = Self::from_path(&path) {
                    return ffi;
                }
            }
        }
        if let Ok(ffi) = Self::from_cstr_name("libhgb_mojo_npu.so") {
            return ffi;
        }
        Self {
            symbols: None,
            loaded_path: None,
        }
    }

    pub fn from_path(path: &Path) -> Result<Self, AbiError> {
        let s = path.to_string_lossy();
        let ffi = Self::from_cstr_name(s.as_ref())?;
        Ok(Self {
            symbols: ffi.symbols,
            loaded_path: Some(path.to_path_buf()),
        })
    }

    fn from_cstr_name(name: &str) -> Result<Self, AbiError> {
        let c_name = CString::new(name).map_err(|e| AbiError::NpuRoutingFailed {
            reason: format!("Invalid shared library path '{}': {}", name, e),
        })?;
        unsafe {
            let _ = libc::dlerror();
            let handle = libc::dlopen(c_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if handle.is_null() {
                let err_ptr = libc::dlerror();
                let msg = if !err_ptr.is_null() {
                    CStr::from_ptr(err_ptr).to_string_lossy().to_string()
                } else {
                    "dlopen returned null".to_string()
                };
                return Err(AbiError::NpuRoutingFailed {
                    reason: format!("Failed to dlopen '{}': {}", name, msg),
                });
            }
            let dl = DlHandle { handle };
            let sym_route = libc::dlsym(
                dl.handle,
                b"hgb_mojo_component_abi_neural_route\0".as_ptr() as *const libc::c_char,
            );
            let sym_disp = libc::dlsym(
                dl.handle,
                b"hgb_mojo_component_abi_tensor_dispatch\0".as_ptr() as *const libc::c_char,
            );
            let neural_route = if sym_route.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut libc::c_void, MojoComponentAbiNeuralRouteFn>(sym_route))
            };
            let tensor_dispatch = if sym_disp.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut libc::c_void, MojoComponentAbiTensorDispatchFn>(sym_disp))
            };
            Ok(Self {
                symbols: Some(Arc::new(MojoComponentSymbols {
                    _dl: dl,
                    neural_route,
                    tensor_dispatch,
                })),
                loaded_path: Some(PathBuf::from(name)),
            })
        }
    }

    pub fn is_loaded(&self) -> bool {
        self.symbols.is_some()
    }

    pub fn has_component_abi_symbols(&self) -> bool {
        self.symbols
            .as_ref()
            .map(|s| s.neural_route.is_some() && s.tensor_dispatch.is_some())
            .unwrap_or(false)
    }

    pub fn loaded_path(&self) -> Option<&Path> {
        self.loaded_path.as_deref()
    }

    pub fn invoke_neural_route(
        &self,
        mem_base: *mut u8,
        mem_cap: u64,
        desc_offset: u32,
    ) -> Result<i32, AbiError> {
        let syms = self.symbols.as_ref().ok_or_else(|| AbiError::NpuRoutingFailed {
            reason: "libhgb_mojo_npu.so is not loaded".to_string(),
        })?;
        let f = syms.neural_route.ok_or_else(|| AbiError::NpuRoutingFailed {
            reason: "hgb_mojo_component_abi_neural_route symbol not exported in loaded .so".to_string(),
        })?;
        Ok(unsafe { f(mem_base, mem_cap, desc_offset) })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn invoke_tensor_dispatch(
        &self,
        mem_base: *mut u8,
        mem_cap: u64,
        op_code: u32,
        slices_ptr: u32,
        slices_len: u32,
        param_rows: u32,
        param_dim: u32,
    ) -> Result<i32, AbiError> {
        let syms = self.symbols.as_ref().ok_or_else(|| AbiError::NpuRoutingFailed {
            reason: "libhgb_mojo_npu.so is not loaded".to_string(),
        })?;
        let f = syms.tensor_dispatch.ok_or_else(|| AbiError::NpuRoutingFailed {
            reason: "hgb_mojo_component_abi_tensor_dispatch symbol not exported in loaded .so".to_string(),
        })?;
        Ok(unsafe {
            f(
                mem_base,
                mem_cap,
                op_code,
                slices_ptr,
                slices_len,
                param_rows,
                param_dim,
            )
        })
    }
}

// ============================================================================
// WASMTIME LIVE WAT/WASM CANONICAL ABI GUEST COMPONENT
// ============================================================================

/// Core WebAssembly module implementing WASI 0.2 Canonical ABI `cabi_realloc`, `cabi_post`,
/// `cabi_vector_dot_f32`, and in-place `cabi_neural_route` over exported `memory`.
pub const CANONICAL_ABI_GUEST_WAT: &str = r#"
(module
    (memory (export "memory") 4 64)
    (global $bump (mut i32) (i32.const 4096))
    (global $alloc_count (mut i64) (i64.const 0))
    (global $free_count (mut i64) (i64.const 0))

    (func (export "cabi_arena_bump_ptr") (result i32)
        (global.get $bump)
    )

    (func (export "cabi_arena_alloc_count") (result i64)
        (global.get $alloc_count)
    )

    (func (export "cabi_arena_free_count") (result i64)
        (global.get $free_count)
    )

    ;; WASI 0.2 Canonical ABI realloc(old_ptr, old_size, align, new_size) -> ptr
    (func (export "cabi_realloc")
        (param $old_ptr i32)
        (param $old_size i32)
        (param $align i32)
        (param $new_size i32)
        (result i32)
        (local $aligned i32)
        (local $end i32)
        (local $mem_bytes i32)
        (local $need_pages i32)
        (local $copy_len i32)
        (local $i i32)

        ;; Validate non-zero power-of-two alignment
        (if (i32.or
                (i32.eq (local.get $align) (i32.const 0))
                (i32.ne (i32.and (local.get $align) (i32.sub (local.get $align) (i32.const 1))) (i32.const 0)))
            (then (return (i32.const 0)))
        )

        (if (i32.eq (local.get $new_size) (i32.const 0))
            (then (return (local.get $align)))
        )

        ;; In-place shrink if already aligned
        (if (i32.and
                (i32.ne (local.get $old_ptr) (i32.const 0))
                (i32.and
                    (i32.le_u (local.get $new_size) (local.get $old_size))
                    (i32.eq (i32.and (local.get $old_ptr) (i32.sub (local.get $align) (i32.const 1))) (i32.const 0))))
            (then (return (local.get $old_ptr)))
        )

        ;; Align bump pointer
        (local.set $aligned
            (i32.and
                (i32.add (global.get $bump) (i32.sub (local.get $align) (i32.const 1)))
                (i32.xor (i32.sub (local.get $align) (i32.const 1)) (i32.const -1))
            )
        )
        (local.set $end (i32.add (local.get $aligned) (local.get $new_size)))

        ;; Overflow check
        (if (i32.lt_u (local.get $end) (local.get $aligned))
            (then (return (i32.const 0)))
        )

        ;; Grow linear memory if needed
        (local.set $mem_bytes (i32.mul (memory.size) (i32.const 65536)))
        (if (i32.gt_u (local.get $end) (local.get $mem_bytes))
            (then
                (local.set $need_pages
                    (i32.div_u
                        (i32.add (i32.sub (local.get $end) (local.get $mem_bytes)) (i32.const 65535))
                        (i32.const 65536)
                    )
                )
                (if (i32.eq (memory.grow (local.get $need_pages)) (i32.const -1))
                    (then (return (i32.const 0)))
                )
            )
        )

        (global.set $bump (local.get $end))
        (global.set $alloc_count (i64.add (global.get $alloc_count) (i64.const 1)))

        ;; Copy old contents if reallocating an existing pointer
        (if (i32.and (i32.ne (local.get $old_ptr) (i32.const 0)) (i32.gt_u (local.get $old_size) (i32.const 0)))
            (then
                (local.set $copy_len
                    (select (local.get $old_size) (local.get $new_size) (i32.lt_u (local.get $old_size) (local.get $new_size)))
                )
                (local.set $i (i32.const 0))
                (block $copy_done
                    (loop $copy_loop
                        (br_if $copy_done (i32.ge_u (local.get $i) (local.get $copy_len)))
                        (i32.store8
                            (i32.add (local.get $aligned) (local.get $i))
                            (i32.load8_u (i32.add (local.get $old_ptr) (local.get $i)))
                        )
                        (local.set $i (i32.add (local.get $i) (i32.const 1)))
                        (br $copy_loop)
                    )
                )
            )
        )

        (local.get $aligned)
    )

    ;; Canonical ABI post-return reclamation
    (func (export "cabi_post") (param $ptr i32) (param $byte_size i32) (param $align i32)
        (if (i32.and
                (i32.ne (local.get $ptr) (i32.const 0))
                (i32.eq (i32.add (local.get $ptr) (local.get $byte_size)) (global.get $bump)))
            (then (global.set $bump (local.get $ptr)))
        )
        (global.set $free_count (i64.add (global.get $free_count) (i64.const 1)))
    )

    ;; Canonical ABI vector dot product over lowered `(ptr, len)` `list<f32>` slices
    (func (export "cabi_vector_dot_f32")
        (param $a_ptr i32)
        (param $a_len i32)
        (param $b_ptr i32)
        (param $b_len i32)
        (result f32)
        (local $mem_bytes i32)
        (local $byte_len i32)
        (local $i i32)
        (local $acc f32)

        (if (i32.ne (local.get $a_len) (local.get $b_len))
            (then (unreachable))
        )
        (if (i32.or (i32.and (local.get $a_ptr) (i32.const 3)) (i32.and (local.get $b_ptr) (i32.const 3)))
            (then (unreachable))
        )
        (if (i32.gt_u (local.get $a_len) (i32.const 0x3fffffff))
            (then (unreachable))
        )
        (local.set $mem_bytes (i32.mul (memory.size) (i32.const 65536)))
        (local.set $byte_len (i32.mul (local.get $a_len) (i32.const 4)))
        (if (i32.or
                (i32.gt_u (local.get $a_ptr) (local.get $mem_bytes))
                (i32.gt_u (local.get $byte_len) (i32.sub (local.get $mem_bytes) (local.get $a_ptr))))
            (then (unreachable))
        )
        (if (i32.or
                (i32.gt_u (local.get $b_ptr) (local.get $mem_bytes))
                (i32.gt_u (local.get $byte_len) (i32.sub (local.get $mem_bytes) (local.get $b_ptr))))
            (then (unreachable))
        )

        (local.set $acc (f32.const 0.0))
        (local.set $i (i32.const 0))
        (block $dot_done
            (loop $dot_loop
                (br_if $dot_done (i32.ge_u (local.get $i) (local.get $a_len)))
                (local.set $acc
                    (f32.add
                        (local.get $acc)
                        (f32.mul
                            (f32.load (i32.add (local.get $a_ptr) (i32.mul (local.get $i) (i32.const 4))))
                            (f32.load (i32.add (local.get $b_ptr) (i32.mul (local.get $i) (i32.const 4))))
                        )
                    )
                )
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br $dot_loop)
            )
        )
        (local.get $acc)
    )

    ;; Zero-copy in-place neural router operating on 48-byte `NeuralRouteDescriptor` at `$desc_ptr`
    (func (export "cabi_neural_route")
        (param $desc_ptr i32)
        (result i32)
        (local $mem_bytes i32)
        (local $magic i32)
        (local $metric i32)
        (local $q_ptr i32)
        (local $q_len i32)
        (local $c_ptr i32)
        (local $c_len i32)
        (local $rows i32)
        (local $dim i32)
        (local $out_ptr i32)
        (local $out_len i32)
        (local $r i32)
        (local $k i32)
        (local $row_base i32)
        (local $dot f32)
        (local $na f32)
        (local $nb f32)
        (local $va f32)
        (local $vb f32)
        (local $denom f32)
        (local $score f32)
        (local $best_idx i32)
        (local $best_score f32)

        (if (i32.ne (i32.and (local.get $desc_ptr) (i32.const 3)) (i32.const 0))
            (then (return (i32.const -4)))
        )
        (local.set $mem_bytes (i32.mul (memory.size) (i32.const 65536)))
        (if (i32.or
                (i32.gt_u (local.get $desc_ptr) (local.get $mem_bytes))
                (i32.gt_u (i32.const 48) (i32.sub (local.get $mem_bytes) (local.get $desc_ptr))))
            (then (return (i32.const -5)))
        )

        (local.set $magic (i32.load (local.get $desc_ptr)))
        (if (i32.ne (local.get $magic) (i32.const 0x48474e52))
            (then (return (i32.const -1)))
        )

        (local.set $metric (i32.load (i32.add (local.get $desc_ptr) (i32.const 4))))
        (local.set $q_ptr (i32.load (i32.add (local.get $desc_ptr) (i32.const 8))))
        (local.set $q_len (i32.load (i32.add (local.get $desc_ptr) (i32.const 12))))
        (local.set $c_ptr (i32.load (i32.add (local.get $desc_ptr) (i32.const 16))))
        (local.set $c_len (i32.load (i32.add (local.get $desc_ptr) (i32.const 20))))
        (local.set $rows (i32.load (i32.add (local.get $desc_ptr) (i32.const 24))))
        (local.set $dim (i32.load (i32.add (local.get $desc_ptr) (i32.const 28))))
        (local.set $out_ptr (i32.load (i32.add (local.get $desc_ptr) (i32.const 32))))
        (local.set $out_len (i32.load (i32.add (local.get $desc_ptr) (i32.const 36))))

        (if (i32.or (i32.le_s (local.get $dim) (i32.const 0)) (i32.le_s (local.get $rows) (i32.const 0)))
            (then (return (i32.const -3)))
        )
        (if (i32.or
                (i32.gt_u (local.get $q_len) (i32.const 0x3fffffff))
                (i32.or
                    (i32.gt_u (local.get $c_len) (i32.const 0x3fffffff))
                    (i32.gt_u (local.get $rows) (i32.const 0x3fffffff))))
            (then (return (i32.const -3)))
        )
        (if (i32.or
                (i32.ne (local.get $q_len) (local.get $dim))
                (i32.or
                    (i64.ne
                        (i64.extend_i32_u (local.get $c_len))
                        (i64.mul (i64.extend_i32_u (local.get $rows)) (i64.extend_i32_u (local.get $dim))))
                    (i32.lt_u (local.get $out_len) (local.get $rows))))
            (then (return (i32.const -3)))
        )
        (if (i32.or
                (i32.and (local.get $q_ptr) (i32.const 3))
                (i32.or (i32.and (local.get $c_ptr) (i32.const 3)) (i32.and (local.get $out_ptr) (i32.const 3))))
            (then (return (i32.const -4)))
        )

        (if (i32.or
                (i32.gt_u (local.get $q_ptr) (local.get $mem_bytes))
                (i32.gt_u (i32.mul (local.get $q_len) (i32.const 4)) (i32.sub (local.get $mem_bytes) (local.get $q_ptr))))
            (then (return (i32.const -5)))
        )
        (if (i32.or
                (i32.gt_u (local.get $c_ptr) (local.get $mem_bytes))
                (i32.gt_u (i32.mul (local.get $c_len) (i32.const 4)) (i32.sub (local.get $mem_bytes) (local.get $c_ptr))))
            (then (return (i32.const -5)))
        )
        (if (i32.or
                (i32.gt_u (local.get $out_ptr) (local.get $mem_bytes))
                (i32.gt_u (i32.mul (local.get $rows) (i32.const 4)) (i32.sub (local.get $mem_bytes) (local.get $out_ptr))))
            (then (return (i32.const -5)))
        )

        (local.set $best_idx (i32.const -1))
        (local.set $best_score (f32.const -1.0e30))
        (local.set $r (i32.const 0))

        (block $rows_done
            (loop $rows_loop
                (br_if $rows_done (i32.ge_u (local.get $r) (local.get $rows)))
                (local.set $row_base
                    (i32.add (local.get $c_ptr) (i32.mul (i32.mul (local.get $r) (local.get $dim)) (i32.const 4)))
                )
                (local.set $dot (f32.const 0.0))
                (local.set $na (f32.const 0.0))
                (local.set $nb (f32.const 0.0))
                (local.set $k (i32.const 0))

                (block $cols_done
                    (loop $cols_loop
                        (br_if $cols_done (i32.ge_u (local.get $k) (local.get $dim)))
                        (local.set $va (f32.load (i32.add (local.get $q_ptr) (i32.mul (local.get $k) (i32.const 4)))))
                        (local.set $vb (f32.load (i32.add (local.get $row_base) (i32.mul (local.get $k) (i32.const 4)))))
                        (local.set $dot (f32.add (local.get $dot) (f32.mul (local.get $va) (local.get $vb))))
                        (local.set $na (f32.add (local.get $na) (f32.mul (local.get $va) (local.get $va))))
                        (local.set $nb (f32.add (local.get $nb) (f32.mul (local.get $vb) (local.get $vb))))
                        (local.set $k (i32.add (local.get $k) (i32.const 1)))
                        (br $cols_loop)
                    )
                )

                (if (i32.eq (local.get $metric) (i32.const 1))
                    (then (local.set $score (local.get $dot)))
                    (else
                        (local.set $denom (f32.mul (f32.sqrt (local.get $na)) (f32.sqrt (local.get $nb))))
                        (if (f32.gt (local.get $denom) (f32.const 1.0e-12))
                            (then
                                (local.set $score (f32.div (local.get $dot) (local.get $denom)))
                                (if (f32.gt (local.get $score) (f32.const 1.0))
                                    (then (local.set $score (f32.const 1.0)))
                                )
                                (if (f32.lt (local.get $score) (f32.const -1.0))
                                    (then (local.set $score (f32.const -1.0)))
                                )
                            )
                            (else (local.set $score (f32.const 0.0)))
                        )
                    )
                )

                (f32.store (i32.add (local.get $out_ptr) (i32.mul (local.get $r) (i32.const 4))) (local.get $score))
                (if (f32.gt (local.get $score) (local.get $best_score))
                    (then
                        (local.set $best_score (local.get $score))
                        (local.set $best_idx (local.get $r))
                    )
                )

                (local.set $r (i32.add (local.get $r) (i32.const 1)))
                (br $rows_loop)
            )
        )

        (i32.store (i32.add (local.get $desc_ptr) (i32.const 40)) (local.get $best_idx))
        (f32.store (i32.add (local.get $desc_ptr) (i32.const 44)) (local.get $best_score))
        (local.get $rows)
    )
)
"#;

/// Live Wasmtime runtime executing Canonical ABI zero-copy linear memory calls directly on guest `Memory`.
pub struct WasmtimeCanonicalComponent {
    _engine: wasmtime::Engine,
    store: wasmtime::Store<()>,
    _instance: wasmtime::Instance,
    memory: wasmtime::Memory,
    fn_cabi_realloc: wasmtime::TypedFunc<(u32, u32, u32, u32), u32>,
    fn_cabi_post: wasmtime::TypedFunc<(u32, u32, u32), ()>,
    fn_vector_dot: wasmtime::TypedFunc<(u32, u32, u32, u32), f32>,
    fn_neural_route: wasmtime::TypedFunc<u32, i32>,
    fn_bump_ptr: wasmtime::TypedFunc<(), u32>,
    fn_alloc_count: wasmtime::TypedFunc<(), u64>,
    fn_free_count: wasmtime::TypedFunc<(), u64>,
}

impl WasmtimeCanonicalComponent {
    /// Compile and instantiate the live WAT/WASM Canonical ABI guest with fuel metering enabled.
    pub fn instantiate_default(initial_fuel: u64) -> Result<Self, AbiError> {
        let wasm_bytes = wat::parse_str(CANONICAL_ABI_GUEST_WAT).map_err(|e| AbiError::ExecutionTrapped {
            message: format!("WAT parse error: {}", e),
        })?;
        Self::instantiate_from_wasm(&wasm_bytes, initial_fuel)
    }

    pub fn instantiate_from_wasm(wasm_bytes: &[u8], initial_fuel: u64) -> Result<Self, AbiError> {
        let mut config = wasmtime::Config::new();
        config.consume_fuel(true);
        let engine = wasmtime::Engine::new(&config).map_err(|e| AbiError::ExecutionTrapped {
            message: format!("Wasmtime Engine error: {}", e),
        })?;
        let module = wasmtime::Module::new(&engine, wasm_bytes).map_err(|e| AbiError::ExecutionTrapped {
            message: format!("Wasmtime Module error: {}", e),
        })?;
        let mut store = wasmtime::Store::new(&engine, ());
        store.set_fuel(initial_fuel).map_err(|e| AbiError::ExecutionTrapped {
            message: format!("Failed setting Wasmtime fuel: {}", e),
        })?;
        let instance = wasmtime::Instance::new(&mut store, &module, &[]).map_err(|e| AbiError::ExecutionTrapped {
            message: format!("Wasmtime Instance error: {}", e),
        })?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or_else(|| AbiError::ExecutionTrapped {
                message: "Guest missing exported linear memory 'memory'".to_string(),
            })?;

        let fn_cabi_realloc = instance
            .get_typed_func::<(u32, u32, u32, u32), u32>(&mut store, "cabi_realloc")
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing cabi_realloc: {}", e),
            })?;
        let fn_cabi_post = instance
            .get_typed_func::<(u32, u32, u32), ()>(&mut store, "cabi_post")
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing cabi_post: {}", e),
            })?;
        let fn_vector_dot = instance
            .get_typed_func::<(u32, u32, u32, u32), f32>(&mut store, "cabi_vector_dot_f32")
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing cabi_vector_dot_f32: {}", e),
            })?;
        let fn_neural_route = instance
            .get_typed_func::<u32, i32>(&mut store, "cabi_neural_route")
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing cabi_neural_route: {}", e),
            })?;
        let fn_bump_ptr = instance
            .get_typed_func::<(), u32>(&mut store, "cabi_arena_bump_ptr")
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing cabi_arena_bump_ptr: {}", e),
            })?;
        let fn_alloc_count = instance
            .get_typed_func::<(), u64>(&mut store, "cabi_arena_alloc_count")
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing cabi_arena_alloc_count: {}", e),
            })?;
        let fn_free_count = instance
            .get_typed_func::<(), u64>(&mut store, "cabi_arena_free_count")
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing cabi_arena_free_count: {}", e),
            })?;

        Ok(Self {
            _engine: engine,
            store,
            _instance: instance,
            memory,
            fn_cabi_realloc,
            fn_cabi_post,
            fn_vector_dot,
            fn_neural_route,
            fn_bump_ptr,
            fn_alloc_count,
            fn_free_count,
        })
    }

    pub fn memory_byte_size(&self) -> usize {
        self.memory.data_size(&self.store)
    }

    pub fn memory_data(&self) -> &[u8] {
        self.memory.data(&self.store)
    }

    pub fn memory_data_mut(&mut self) -> &mut [u8] {
        self.memory.data_mut(&mut self.store)
    }

    pub fn bump_ptr(&mut self) -> Result<u32, AbiError> {
        self.fn_bump_ptr
            .call(&mut self.store, ())
            .map_err(|e| AbiError::ExecutionTrapped {
                message: e.to_string(),
            })
    }

    pub fn alloc_and_free_counts(&mut self) -> Result<(u64, u64), AbiError> {
        let allocs = self
            .fn_alloc_count
            .call(&mut self.store, ())
            .map_err(|e| AbiError::ExecutionTrapped {
                message: e.to_string(),
            })?;
        let frees = self
            .fn_free_count
            .call(&mut self.store, ())
            .map_err(|e| AbiError::ExecutionTrapped {
                message: e.to_string(),
            })?;
        Ok((allocs, frees))
    }

    /// Invoke guest `cabi_realloc` directly inside Wasmtime linear memory.
    pub fn cabi_realloc(
        &mut self,
        old_ptr: u32,
        old_size: u32,
        align: u32,
        new_size: u32,
    ) -> Result<u32, AbiError> {
        let ptr = self
            .fn_cabi_realloc
            .call(&mut self.store, (old_ptr, old_size, align, new_size))
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Wasmtime cabi_realloc trap: {}", e),
            })?;
        if new_size > 0 && ptr == 0 {
            return Err(AbiError::LinearMemoryCapExceeded {
                requested_bytes: new_size as usize,
                cap_bytes: self.memory_byte_size(),
            });
        }
        Ok(ptr)
    }

    /// Invoke guest `cabi_post` reclamation directly inside Wasmtime linear memory.
    pub fn cabi_post(&mut self, ptr: u32, byte_size: u32, align: u32) -> Result<(), AbiError> {
        self.fn_cabi_post
            .call(&mut self.store, (ptr, byte_size, align))
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Wasmtime cabi_post trap: {}", e),
            })
    }

    /// Lower `&[f32]` once directly into Wasmtime guest linear memory (`cabi_realloc` + `memory.data_mut`).
    pub fn lower_f32_into_guest(&mut self, values: &[f32], align: u32) -> Result<CabiSlice, AbiError> {
        let byte_len = u32::try_from(values.len().saturating_mul(4)).map_err(|_| AbiError::OutOfBounds {
            offset: 0,
            len: usize::MAX,
            capacity: self.memory_byte_size(),
        })?;
        let ptr = self.cabi_realloc(0, 0, align.max(4), byte_len)?;
        if !values.is_empty() {
            let mem = self.memory.data_mut(&mut self.store);
            let start = ptr as usize;
            let end = start + byte_len as usize;
            if end > mem.len() {
                return Err(AbiError::OutOfBounds {
                    offset: start,
                    len: byte_len as usize,
                    capacity: mem.len(),
                });
            }
            for (i, &v) in values.iter().enumerate() {
                let off = start + i * 4;
                mem[off..off + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        Ok(CabiSlice::new(ptr, values.len() as u32))
    }

    /// Read `(ptr, len)` `list<f32>` directly from Wasmtime linear memory without deserialization.
    pub fn read_f32_from_guest(&self, slice: CabiSlice) -> Result<&[f32], AbiError> {
        let mem = self.memory.data(&self.store);
        validate_cabi_slice_range(mem.len(), slice, 4, 4)?;
        if slice.len == 0 {
            return Ok(&[]);
        }
        let ptr = unsafe { mem.as_ptr().add(slice.ptr as usize) as *const f32 };
        if (ptr as usize) % 4 != 0 {
            return Err(AbiError::AlignmentFault {
                ptr_or_offset: ptr as usize,
                required_alignment: 4,
            });
        }
        unsafe { Ok(std::slice::from_raw_parts(ptr, slice.len as usize)) }
    }

    /// Lower query, candidate matrix, and descriptor once into guest memory, run `cabi_neural_route`
    /// in-place inside WASM, and read the output `(ptr, len)` scores directly from linear memory.
    pub fn route_zero_copy(
        &mut self,
        query: &[f32],
        candidates: &[f32],
        num_candidates: u32,
        dim: u32,
        metric_kind: u32,
    ) -> Result<(NeuralRouteResult, Vec<f32>), AbiError> {
        let q_slice = self.lower_f32_into_guest(query, 64)?;
        let c_slice = self.lower_f32_into_guest(candidates, 64)?;
        let out_ptr = self.cabi_realloc(0, 0, 64, num_candidates * 4)?;
        let desc_ptr = self.cabi_realloc(0, 0, 64, std::mem::size_of::<NeuralRouteDescriptor>() as u32)?;

        let desc = NeuralRouteDescriptor {
            magic: NEURAL_ROUTE_DESC_MAGIC,
            metric_kind,
            query_ptr: q_slice.ptr,
            query_len: q_slice.len,
            candidates_ptr: c_slice.ptr,
            candidates_len: c_slice.len,
            num_candidates,
            dim,
            out_scores_ptr: out_ptr,
            out_scores_len: num_candidates,
            out_best_idx: -1,
            out_best_score: 0.0,
        };
        write_pod(self.memory.data_mut(&mut self.store), desc_ptr as usize, desc)?;

        let rc = self.invoke_neural_route_raw(desc_ptr)?;
        if rc < 0 {
            return Err(AbiError::NpuRoutingFailed {
                reason: format!("Guest cabi_neural_route returned error {}", rc),
            });
        }

        let updated_desc: NeuralRouteDescriptor =
            read_pod_unaligned_or_aligned(self.memory.data(&self.store), desc_ptr as usize)?;
        let scores_slice = CabiSlice::new(out_ptr, num_candidates);
        let scores = self.read_f32_from_guest(scores_slice)?.to_vec();

        // Post-return cleanup of temporary allocations
        let _ = self.cabi_post(desc_ptr, std::mem::size_of::<NeuralRouteDescriptor>() as u32, 64);

        Ok((
            NeuralRouteResult {
                best_index: updated_desc.out_best_idx,
                best_score: updated_desc.out_best_score,
                scores_slice,
                evaluated_candidates: num_candidates,
                status_code: rc,
            },
            scores,
        ))
    }

    /// Invoke guest `cabi_neural_route(desc_ptr)` directly over already-lowered guest linear memory.
    pub fn invoke_neural_route_raw(&mut self, desc_ptr: u32) -> Result<i32, AbiError> {
        self.fn_neural_route
            .call(&mut self.store, desc_ptr)
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Wasmtime cabi_neural_route trap: {}", e),
            })
    }

    /// Invoke guest `cabi_vector_dot_f32(a_ptr, a_len, b_ptr, b_len)` directly on guest slices.
    pub fn invoke_vector_dot_raw(&mut self, a: CabiSlice, b: CabiSlice) -> Result<f32, AbiError> {
        self.fn_vector_dot
            .call(&mut self.store, (a.ptr, a.len, b.ptr, b.len))
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Wasmtime cabi_vector_dot_f32 trap: {}", e),
            })
    }

    /// Invoke guest `cabi_vector_dot_f32` passing `(ptr, len)` flat tuples directly.
    pub fn vector_dot_zero_copy(&mut self, a: &[f32], b: &[f32]) -> Result<f32, AbiError> {
        let a_slice = self.lower_f32_into_guest(a, 64)?;
        let b_slice = self.lower_f32_into_guest(b, 64)?;
        let res = self.invoke_vector_dot_raw(a_slice, b_slice)?;
        self.cabi_post(b_slice.ptr, b_slice.len * 4, 64)?;
        self.cabi_post(a_slice.ptr, a_slice.len * 4, 64)?;
        Ok(res)
    }

    /// Execute Mojo NPU FFI directly over Wasmtime's live linear memory buffer pointer!
    pub fn route_wasm_memory_via_mojo(
        &mut self,
        mojo: &MojoComponentAbiFfi,
        desc_offset: u32,
    ) -> Result<NeuralRouteResult, AbiError> {
        let mem = self.memory.data_mut(&mut self.store);
        let cap = mem.len() as u64;
        let rc = mojo.invoke_neural_route(mem.as_mut_ptr(), cap, desc_offset)?;
        if rc < 0 {
            return Err(AbiError::NpuRoutingFailed {
                reason: format!("Mojo component ABI over Wasmtime memory failed: {}", rc),
            });
        }
        let desc: NeuralRouteDescriptor =
            read_pod_unaligned_or_aligned(self.memory.data(&self.store), desc_offset as usize)?;
        Ok(NeuralRouteResult {
            best_index: desc.out_best_idx,
            best_score: desc.out_best_score,
            scores_slice: CabiSlice::new(desc.out_scores_ptr, desc.num_candidates),
            evaluated_candidates: desc.num_candidates,
            status_code: rc,
        })
    }
}

// ============================================================================
// WIT SCHEMA & CANONICAL ABI SIZE/ALIGN VALIDATION (`wit-parser`)
// ============================================================================

/// Summary produced by `wit_parser::Resolve` + `SizeAlign` validation of `wit/component-model.wit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitSchemaReport {
    pub package_name: String,
    pub interfaces: Vec<String>,
    pub world_exports: Vec<String>,
    pub record_layouts: HashMap<String, (usize, usize)>,
}

/// Formally parse and resolve a `.wit` source string using `wit_parser::Resolve` and verify
/// Canonical ABI `SizeAlign` layout metrics.
pub fn validate_component_model_wit(wit_source: &str) -> Result<WitSchemaReport, AbiError> {
    let unresolved = UnresolvedPackage::parse(Path::new("component-model.wit"), wit_source)
        .map_err(|e| AbiError::ExecutionTrapped {
            message: format!("wit_parser::UnresolvedPackage parse error: {:?}", e),
        })?;
    let mut resolve = Resolve::new();
    let pkg_id = resolve
        .push(unresolved)
        .map_err(|e| AbiError::ExecutionTrapped {
            message: format!("wit_parser::Resolve error: {:?}", e),
        })?;

    let mut sizes = SizeAlign::default();
    sizes.fill(&resolve);

    let pkg = &resolve.packages[pkg_id];
    let mut interfaces = Vec::new();
    for (name, _) in pkg.interfaces.iter() {
        interfaces.push(name.clone());
    }

    let mut world_exports = Vec::new();
    if let Some((_, world_id)) = pkg.worlds.iter().find(|(w, _)| *w == "hagibis-component-runtime") {
        let world = &resolve.worlds[*world_id];
        for (key, item) in world.exports.iter() {
            let label = match item {
                WorldItem::Interface(iid) => resolve.interfaces[*iid]
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("{:?}", key)),
                WorldItem::Function(f) => f.name.clone(),
                WorldItem::Type(_) => format!("{:?}", key),
            };
            world_exports.push(label);
        }
    }

    let mut record_layouts = HashMap::new();
    for (tid, td) in resolve.types.iter() {
        if let Some(ref name) = td.name {
            if matches!(td.kind, TypeDefKind::Record(_)) {
                let ty = wit_parser::Type::Id(tid);
                record_layouts.insert(name.clone(), (sizes.size(&ty), sizes.align(&ty)));
            }
        }
    }

    Ok(WitSchemaReport {
        package_name: pkg.name.to_string(),
        interfaces,
        world_exports,
        record_layouts,
    })
}
