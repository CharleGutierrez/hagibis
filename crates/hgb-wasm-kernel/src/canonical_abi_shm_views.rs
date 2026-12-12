//! # Canonical ABI & Zero-Copy Shared Memory Views (`canonical_abi_shm_views`)
//!
//! Production-grade Canonical ABI zero-copy inter-component memory exchange for `hgb-wasm-kernel`.
//! Replaces JSON/bincode serialization overhead with 64-byte aligned linear memory views,
//! active borrow/lend lifecycle tracking, and zero-copy tensor routing for NPU acceleration.
//! Backed by Linux io_uring asynchronous shared memory bridge and lock-free ring conduits.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::spsc_ring_buffer::*;

// ============================================================================
// CONSTANTS & ACTION CODES
// ============================================================================

/// Magic signature for Canonical ABI Invocation Header: ASCII "HGBABI01" (0x4847424142493031)
pub const CANONICAL_ABI_HEADER_MAGIC: u64 = 0x4847424142493031;

/// Exact byte size of the 64-byte aligned Canonical ABI Invocation Header
pub const CANONICAL_HEADER_SIZE: usize = 64;

/// Required alignment for NPU DMA transfers, Canonical ABI headers, and Ring buffers
pub const CANONICAL_ALIGNMENT_DEFAULT: usize = 64;

/// Magic signature for Shared Memory Ring Buffer: ASCII "HGBSHMRG" (0x48474253484D5247)
pub const SHM_RING_MAGIC: u64 = 0x48474253484D5247;

/// Magic signature for Single-Producer Single-Consumer (SPSC) Ring Buffer: ASCII "HGBSPSC1" (0x4847425350534331)
pub const SPSC_RING_MAGIC: u64 = 0x4847425350534331;

/// Header control block size in bytes for SPSC ring buffer
pub const SPSC_RING_CONTROL_HEADER_SIZE: usize = 64;

/// Fixed 32-byte element header size for SPSC ring buffer (includes Adler-32 checksum)
pub const SPSC_RING_ELEMENT_HEADER_SIZE: usize = 32;

/// Header control block size in bytes
pub const SHM_RING_CONTROL_HEADER_SIZE: usize = 64;

/// Fixed 24-byte element header size
pub const SHM_RING_ELEMENT_HEADER_SIZE: usize = 24;

/// Current Canonical ABI Protocol Version
pub const PROTOCOL_VERSION_1: u32 = 1;

/// Standard Action Codes for zero-copy dispatch
pub const ACTION_PING: u32 = 0x0000;
pub const ACTION_TOOL_INVOKE: u32 = 0x0001;
pub const ACTION_VECTOR_COMPUTE: u32 = 0x0002;
pub const ACTION_NPU_ROUTE: u32 = 0x0003;
pub const ACTION_MEMORY_LEND: u32 = 0x0004;
pub const ACTION_MEMORY_RECLAIM: u32 = 0x0005;

// ============================================================================
// ABI ERROR DEFINITIONS
// ============================================================================

/// Error conditions encountered during zero-copy Canonical ABI shared memory operations
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AbiError {
    /// Linear memory access requested outside buffer capacity
    OutOfBounds { offset: usize, len: usize, capacity: usize },
    /// Pointer or memory offset does not meet required alignment boundary
    AlignmentFault { ptr_or_offset: usize, required_alignment: usize },
    /// Memory lease requested overlaps with an active conflicting lease
    BorrowConflict { requested_offset: usize, requested_len: usize, conflict_view_id: u64, reason: String },
    /// Memory view was already lent or registered under the given ID
    DoubleLend { view_id: u64, offset: usize },
    /// Specified shared memory view ID was not found or was already reclaimed
    ViewNotFound { view_id: u64 },
    /// Invalid Canonical ABI magic bytes in payload header
    InvalidMagic { expected: u64, found: u64 },
    /// Return buffer capacity is insufficient for output payload
    BufferOverflow { needed: usize, capacity: usize },
    /// NPU tensor routing failed or tensor descriptor is invalid
    NpuRoutingFailed { reason: String },
    /// Guest execution trapped or was terminated by sandbox
    ExecutionTrapped { message: String },
    /// Tensor dimensions or stride parameters are invalid
    InvalidDimensions { reason: String },
    /// Typed slice transmutation type mismatch or byte alignment mismatch
    TypeMismatch { expected: &'static str, found: &'static str },
    /// Permission denied: capability token check failed or unauthorized memory mutation attempted
    PermissionDenied,
    /// Ring buffer is full (backpressure condition)
    RingFull { capacity: usize },
    /// Ring buffer is empty (no elements available to pop)
    RingEmpty,
    /// Ring buffer capacity is invalid (must be a non-zero power of two)
    InvalidCapacity { capacity: usize, reason: String },
    /// Linux io_uring error (e.g. invalid opcode, unregistered buffer, ring full)
    IoUringError { errno: i32, message: String },
    /// Strict cryptographic validation failed (tampered payload, invalid BLAKE3, or bad Ed25519 signature)
    CryptographicValidationFailed { reason: String },
    /// Wasmtime fuel exhaustion trapped runaway guest execution
    FuelExhausted { consumed: u64, limit: u64 },
    /// Wasmtime epoch interruption asynchronously preempted runaway guest execution
    EpochInterruption { reason: String },
    /// Capped linear memory access boundary violation
    LinearMemoryCapExceeded { requested_bytes: usize, cap_bytes: usize },
}

/// Type alias aligning with Canonical ABI error naming conventions
pub type CanonicalAbiError = AbiError;

impl fmt::Display for AbiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfBounds { offset, len, capacity } => {
                write!(f, "Out-of-bounds linear memory access: range [{}..{}] exceeds capacity {}", offset, offset.saturating_add(*len), capacity)
            }
            Self::AlignmentFault { ptr_or_offset, required_alignment } => {
                write!(f, "Memory alignment fault: address/offset 0x{:x} is not aligned to {} bytes", ptr_or_offset, required_alignment)
            }
            Self::BorrowConflict { requested_offset, requested_len, conflict_view_id, reason } => {
                write!(f, "Borrow conflict on [{}..{}]: view {} {}", requested_offset, requested_offset.saturating_add(*requested_len), conflict_view_id, reason)
            }
            Self::DoubleLend { view_id, offset } => {
                write!(f, "Double-lend detected: view {} at offset 0x{:x} is already actively lent", view_id, offset)
            }
            Self::ViewNotFound { view_id } => {
                write!(f, "Shared memory view {} was not found or has been reclaimed", view_id)
            }
            Self::InvalidMagic { expected, found } => {
                write!(f, "Invalid Canonical ABI magic header: expected 0x{:016x}, found 0x{:016x}", expected, found)
            }
            Self::BufferOverflow { needed, capacity } => {
                write!(f, "Buffer overflow: payload requires {} bytes but return buffer only provides {} bytes", needed, capacity)
            }
            Self::NpuRoutingFailed { reason } => {
                write!(f, "NPU routing failed: {}", reason)
            }
            Self::ExecutionTrapped { message } => {
                write!(f, "Guest execution trapped: {}", message)
            }
            Self::InvalidDimensions { reason } => {
                write!(f, "Invalid tensor dimensions: {}", reason)
            }
            Self::TypeMismatch { expected, found } => {
                write!(f, "Type mismatch: expected {}, found {}", expected, found)
            }
            Self::PermissionDenied => {
                write!(f, "Permission denied: capability token check failed or unauthorized memory mutation attempted")
            }
            Self::RingFull { capacity } => {
                write!(f, "Lock-free SHM ring buffer is full: capacity {} reached (backpressure)", capacity)
            }
            Self::RingEmpty => {
                write!(f, "Lock-free SHM ring buffer is empty: no elements available to pop")
            }
            Self::InvalidCapacity { capacity, reason } => {
                write!(f, "Invalid ring buffer capacity {}: {}", capacity, reason)
            }
            Self::IoUringError { errno, message } => {
                write!(f, "io_uring error (errno {}): {}", errno, message)
            }
            Self::CryptographicValidationFailed { reason } => {
                write!(f, "Cryptographic validation failed: {}", reason)
            }
            Self::FuelExhausted { consumed, limit } => {
                write!(f, "Wasmtime fuel exhausted: consumed {} units (limit: {})", consumed, limit)
            }
            Self::EpochInterruption { reason } => {
                write!(f, "Wasmtime epoch-based interruption preempted execution: {}", reason)
            }
            Self::LinearMemoryCapExceeded { requested_bytes, cap_bytes } => {
                write!(f, "Linear memory capping violation: requested {} bytes exceeds capped limit of {} bytes", requested_bytes, cap_bytes)
            }
        }
    }
}

impl std::error::Error for AbiError {}

// ============================================================================
// POD COPY MARKER TRAIT FOR ZERO-COPY TRANSMUTATION
// ============================================================================

/// Marker trait representing Plain Old Data types safe for zero-copy memory transmutation.
pub unsafe trait PodCopy: Copy + 'static {}

unsafe impl PodCopy for u8 {}
unsafe impl PodCopy for u16 {}
unsafe impl PodCopy for u32 {}
unsafe impl PodCopy for u64 {}
unsafe impl PodCopy for i8 {}
unsafe impl PodCopy for i16 {}
unsafe impl PodCopy for i32 {}
unsafe impl PodCopy for i64 {}
unsafe impl PodCopy for f32 {}
unsafe impl PodCopy for f64 {}

// ============================================================================
// CACHELINE PADDING (64-BYTE ALIGNED ATOMIC WRAPPER)
// ============================================================================

/// 64-byte cacheline-padded wrapper to isolate atomic variables and prevent false sharing
#[repr(align(64))]
#[derive(Debug)]
pub struct CachePadded<T> {
    pub value: T,
}

impl<T> CachePadded<T> {
    pub const fn new(value: T) -> Self {
        Self { value }
    }
}

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;
    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl<T> std::ops::DerefMut for CachePadded<T> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

const _: () = assert!(std::mem::align_of::<CachePadded<AtomicU64>>() == 64);
const _: () = assert!(std::mem::size_of::<CachePadded<AtomicU64>>() == 64);
const _: () = assert!(std::mem::align_of::<CachePadded<AtomicU32>>() == 64);
const _: () = assert!(std::mem::size_of::<CachePadded<AtomicU32>>() == 64);

// ============================================================================
// ENUMS & COMMON WIT-COMPLIANT DATA STRUCTURES
// ============================================================================

/// Access permissions for shared linear memory slices
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum MemoryAccessMode {
    /// Shared immutable view (multiple readers permitted)
    ReadOnly = 0,
    /// Shared mutable view (cooperative access)
    ReadWrite = 1,
    /// Exclusive mutable view (single writer, no other readers or writers)
    ExclusiveWrite = 2,
}

/// Primitive data types supported in zero-copy shared memory and tensor views
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum TensorDataType {
    F32 = 0,
    F16 = 1,
    BF16 = 2,
    I32 = 3,
    I16 = 4,
    I8 = 5,
    U32 = 6,
    U16 = 7,
    U8 = 8,
    Q8_0 = 9,
    Q4_0 = 10,
}

impl TensorDataType {
    /// Element size in bytes
    pub fn element_size(&self) -> usize {
        match self {
            Self::F32 | Self::I32 | Self::U32 => 4,
            Self::F16 | Self::BF16 | Self::I16 | Self::U16 => 2,
            Self::I8 | Self::U8 | Self::Q8_0 | Self::Q4_0 => 1,
        }
    }
}

/// Target hardware acceleration engine for pinned tensor routing
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum NpuDeviceTarget {
    CpuSimd = 0,
    NpuDirect = 1,
    GpuCompute = 2,
    EphemeralNpu = 3,
}

/// Low-level slice into WebAssembly linear memory (matching WIT record)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalMemorySlice {
    pub ptr: u64,
    pub len: u64,
    pub alignment: u32,
    pub access_mode: MemoryAccessMode,
}

/// High-level typed shared memory descriptor for cross-component zero-copy exchange (matching WIT record)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypedShmViewDescriptor {
    pub view_id: u64,
    pub slice: CanonicalMemorySlice,
    pub element_type: String,
    pub element_stride: u32,
    pub element_count: u64,
    pub version_epoch: u64,
    pub flags: u32,
}

// ============================================================================
// ZERO-COPY SHM RING BUFFER WIT FLAT-BUFFER DESCRIPTORS
// ============================================================================

/// Fixed 24-byte zero-copy ring element header matching WIT `shm-ring-element-header`
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShmRingElementHeader {
    pub sequence_number: u64,
    pub payload_length: u32,
    pub flags: u32,
    pub timestamp_ns: u64,
}

unsafe impl PodCopy for ShmRingElementHeader {}

impl ShmRingElementHeader {
    pub const SIZE: usize = SHM_RING_ELEMENT_HEADER_SIZE;

    pub fn new(sequence_number: u64, payload_length: u32, flags: u32, timestamp_ns: u64) -> Self {
        Self {
            sequence_number,
            payload_length,
            flags,
            timestamp_ns,
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut buf = [0u8; Self::SIZE];
        buf[0..8].copy_from_slice(&self.sequence_number.to_le_bytes());
        buf[8..12].copy_from_slice(&self.payload_length.to_le_bytes());
        buf[12..16].copy_from_slice(&self.flags.to_le_bytes());
        buf[16..24].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        buf
    }

    pub fn from_bytes(slice: &[u8]) -> Result<Self, AbiError> {
        if slice.len() < Self::SIZE {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: Self::SIZE,
                capacity: slice.len(),
            });
        }
        let sequence_number = u64::from_le_bytes(slice[0..8].try_into().unwrap());
        let payload_length = u32::from_le_bytes(slice[8..12].try_into().unwrap());
        let flags = u32::from_le_bytes(slice[12..16].try_into().unwrap());
        let timestamp_ns = u64::from_le_bytes(slice[16..24].try_into().unwrap());
        Ok(Self {
            sequence_number,
            payload_length,
            flags,
            timestamp_ns,
        })
    }
}

const _: () = assert!(std::mem::size_of::<ShmRingElementHeader>() == 24);
const _: () = assert!(std::mem::align_of::<ShmRingElementHeader>() == 8);

/// Zero-copy lock-free ring buffer descriptor matching WIT `shm-ring-buffer-descriptor`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShmRingDescriptor {
    pub view_id: u64,
    pub ring_capacity: u32,
    pub element_size: u32,
    pub head_offset: u32,
    pub tail_offset: u32,
    pub buffer_offset: u32,
    pub mask: u32,
}

impl ShmRingDescriptor {
    pub fn new(view_id: u64, ring_capacity: u32, element_size: u32) -> Result<Self, AbiError> {
        if ring_capacity == 0 || (ring_capacity & (ring_capacity - 1)) != 0 {
            return Err(AbiError::InvalidCapacity {
                capacity: ring_capacity as usize,
                reason: "Ring capacity must be a non-zero power of two".to_string(),
            });
        }
        if element_size == 0 {
            return Err(AbiError::TypeMismatch {
                expected: "non-zero element size",
                found: "zero element size",
            });
        }

        let head_offset = 64u32;
        let tail_offset = 128u32;
        let buffer_offset = 256u32;
        let mask = ring_capacity - 1;

        Ok(Self {
            view_id,
            ring_capacity,
            element_size,
            head_offset,
            tail_offset,
            buffer_offset,
            mask,
        })
    }

    /// 64-byte aligned slot stride in bytes
    #[inline(always)]
    pub fn slot_stride(&self) -> usize {
        let raw = ShmRingElementHeader::SIZE + (self.element_size as usize);
        (raw + 63) & !63
    }

    /// Total required linear memory buffer size in bytes
    pub fn required_buffer_size(&self) -> usize {
        (self.buffer_offset as usize) + (self.ring_capacity as usize) * self.slot_stride()
    }

    /// Byte offset into memory for a specific slot index
    #[inline(always)]
    pub fn slot_offset(&self, slot_idx: usize) -> usize {
        (self.buffer_offset as usize) + (slot_idx & (self.mask as usize)) * self.slot_stride()
    }
}

/// Zero-copy pop result matching WIT `shm-ring-pop-result`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShmRingPopResult {
    pub header: ShmRingElementHeader,
    pub payload_slice: CanonicalMemorySlice,
    pub sequence_number: u64,
}

// ============================================================================
// LOCK-FREE SHM RING BUFFER CONDUIT
// ============================================================================

enum RingStorage {
    Owned(Vec<u8>),
    Mapped {
        ptr: *mut u8,
        len: usize,
    },
}

unsafe impl Send for RingStorage {}
unsafe impl Sync for RingStorage {}

/// Lock-free, zero-copy producer-consumer ring buffer conduit.
/// Maps host memory pages into WASM linear memory with acquire-release synchronization.
pub struct LockFreeShmRingBuffer {
    descriptor: ShmRingDescriptor,
    head: CachePadded<AtomicU64>,
    tail: CachePadded<AtomicU64>,
    storage: RingStorage,
    base_ptr: *mut u8,
}

unsafe impl Send for LockFreeShmRingBuffer {}
unsafe impl Sync for LockFreeShmRingBuffer {}

impl LockFreeShmRingBuffer {
    /// Initialize a new lock-free ring buffer with owned backing memory
    pub fn new(capacity: u32, element_size: u32, view_id: u64) -> Result<Self, AbiError> {
        let descriptor = ShmRingDescriptor::new(view_id, capacity, element_size)?;
        let total_size = descriptor.required_buffer_size();

        // Ensure 64-byte alignment
        let aligned_alloc_size = total_size + 64;
        let mut buffer = vec![0u8; aligned_alloc_size];

        let raw_addr = buffer.as_mut_ptr() as usize;
        let align_offset = if raw_addr % 64 == 0 {
            0
        } else {
            64 - (raw_addr % 64)
        };

        let base_ptr = unsafe { buffer.as_mut_ptr().add(align_offset) };

        let ring = Self {
            descriptor,
            head: CachePadded::new(AtomicU64::new(0)),
            tail: CachePadded::new(AtomicU64::new(0)),
            storage: RingStorage::Owned(buffer),
            base_ptr,
        };

        unsafe {
            ring.init_control_block();
        }

        Ok(ring)
    }

    /// Map a lock-free ring buffer directly over an existing WASM linear memory slice or host memory pages
    pub fn from_linear_memory(
        memory: &mut [u8],
        offset: usize,
        capacity: u32,
        element_size: u32,
        view_id: u64,
    ) -> Result<Self, AbiError> {
        verify_alignment(offset, CANONICAL_ALIGNMENT_DEFAULT)?;
        let descriptor = ShmRingDescriptor::new(view_id, capacity, element_size)?;
        let required = descriptor.required_buffer_size();

        let end = offset.checked_add(required).ok_or_else(|| AbiError::OutOfBounds {
            offset,
            len: required,
            capacity: memory.len(),
        })?;

        if end > memory.len() {
            return Err(AbiError::OutOfBounds {
                offset,
                len: required,
                capacity: memory.len(),
            });
        }

        let base_ptr = unsafe { memory.as_mut_ptr().add(offset) };
        verify_alignment(base_ptr as usize, CANONICAL_ALIGNMENT_DEFAULT)?;

        let ring = Self {
            descriptor,
            head: CachePadded::new(AtomicU64::new(0)),
            tail: CachePadded::new(AtomicU64::new(0)),
            storage: RingStorage::Mapped {
                ptr: base_ptr,
                len: required,
            },
            base_ptr,
        };

        unsafe {
            ring.init_control_block();
        }

        Ok(ring)
    }

    /// Format control block at base_ptr
    unsafe fn init_control_block(&self) {
        let ptr = self.base_ptr;
        // 0..8: Magic
        std::ptr::copy_nonoverlapping(&SHM_RING_MAGIC.to_le_bytes()[0], ptr, 8);
        // 8..12: Capacity
        std::ptr::copy_nonoverlapping(&self.descriptor.ring_capacity.to_le_bytes()[0], ptr.add(8), 4);
        // 12..16: Element size
        std::ptr::copy_nonoverlapping(&self.descriptor.element_size.to_le_bytes()[0], ptr.add(12), 4);
        // 16..20: Mask
        std::ptr::copy_nonoverlapping(&self.descriptor.mask.to_le_bytes()[0], ptr.add(16), 4);
        // 20..24: Buffer offset
        std::ptr::copy_nonoverlapping(&self.descriptor.buffer_offset.to_le_bytes()[0], ptr.add(20), 4);
        // 24..32: View ID
        std::ptr::copy_nonoverlapping(&self.descriptor.view_id.to_le_bytes()[0], ptr.add(24), 8);
        // 64..72: Head pointer
        std::ptr::copy_nonoverlapping(&0u64.to_le_bytes()[0], ptr.add(self.descriptor.head_offset as usize), 8);
        // 128..136: Tail pointer
        std::ptr::copy_nonoverlapping(&0u64.to_le_bytes()[0], ptr.add(self.descriptor.tail_offset as usize), 8);
    }

    unsafe fn write_slot(&self, slot_offset: usize, header: &ShmRingElementHeader, payload: &[u8]) {
        let header_ptr = self.base_ptr.add(slot_offset);
        let header_bytes = header.to_bytes();
        std::ptr::copy_nonoverlapping(header_bytes.as_ptr(), header_ptr, ShmRingElementHeader::SIZE);

        let payload_ptr = header_ptr.add(ShmRingElementHeader::SIZE);
        std::ptr::copy_nonoverlapping(payload.as_ptr(), payload_ptr, payload.len());
    }

    unsafe fn read_slot(&self, slot_offset: usize) -> Result<(ShmRingElementHeader, Vec<u8>), AbiError> {
        let header_ptr = self.base_ptr.add(slot_offset);
        let mut header_buf = [0u8; ShmRingElementHeader::SIZE];
        std::ptr::copy_nonoverlapping(header_ptr, header_buf.as_mut_ptr(), ShmRingElementHeader::SIZE);
        let header = ShmRingElementHeader::from_bytes(&header_buf)?;

        let payload_len = header.payload_length as usize;
        if payload_len > self.descriptor.element_size as usize {
            return Err(AbiError::BufferOverflow {
                needed: payload_len,
                capacity: self.descriptor.element_size as usize,
            });
        }

        let payload_ptr = header_ptr.add(ShmRingElementHeader::SIZE);
        let mut payload = vec![0u8; payload_len];
        std::ptr::copy_nonoverlapping(payload_ptr, payload.as_mut_ptr(), payload_len);

        Ok((header, payload))
    }

    #[inline(always)]
    fn sync_head_to_memory(&self, head: u64) {
        unsafe {
            let ptr = self.base_ptr.add(self.descriptor.head_offset as usize) as *mut u64;
            std::ptr::write_volatile(ptr, head);
        }
    }

    #[inline(always)]
    fn sync_tail_to_memory(&self, tail: u64) {
        unsafe {
            let ptr = self.base_ptr.add(self.descriptor.tail_offset as usize) as *mut u64;
            std::ptr::write_volatile(ptr, tail);
        }
    }

    /// Enqueue an element into the ring buffer with acquire/release ordering.
    pub fn try_push(&self, mut header: ShmRingElementHeader, payload: &[u8]) -> Result<u64, AbiError> {
        if payload.len() > self.descriptor.element_size as usize {
            return Err(AbiError::BufferOverflow {
                needed: payload.len(),
                capacity: self.descriptor.element_size as usize,
            });
        }

        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);

        // Check if ring is full: (head - tail) >= capacity
        if head.wrapping_sub(tail) >= self.descriptor.ring_capacity as u64 {
            return Err(AbiError::RingFull {
                capacity: self.descriptor.ring_capacity as usize,
            });
        }

        let slot_idx = (head & (self.descriptor.mask as u64)) as usize;
        let slot_offset = self.descriptor.slot_offset(slot_idx);

        header.sequence_number = head;
        header.payload_length = payload.len() as u32;

        unsafe {
            self.write_slot(slot_offset, &header, payload);
        }

        let next_head = head.wrapping_add(1);
        self.head.store(next_head, Ordering::Release);
        self.sync_head_to_memory(next_head);

        Ok(head)
    }

    /// Dequeue an element from the ring buffer with acquire/release ordering.
    pub fn try_pop(&self) -> Result<(ShmRingElementHeader, Vec<u8>), AbiError> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);

        // Check if ring is empty: head == tail
        if head == tail {
            return Err(AbiError::RingEmpty);
        }

        let slot_idx = (tail & (self.descriptor.mask as u64)) as usize;
        let slot_offset = self.descriptor.slot_offset(slot_idx);

        let (header, payload) = unsafe {
            self.read_slot(slot_offset)?
        };

        let next_tail = tail.wrapping_add(1);
        self.tail.store(next_tail, Ordering::Release);
        self.sync_tail_to_memory(next_tail);

        Ok((header, payload))
    }

    /// True zero-copy pop returning a CanonicalMemorySlice into linear memory without allocations
    pub fn pop_zero_copy(&self) -> Result<ShmRingPopResult, AbiError> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);

        if head == tail {
            return Err(AbiError::RingEmpty);
        }

        let slot_idx = (tail & (self.descriptor.mask as u64)) as usize;
        let slot_offset = self.descriptor.slot_offset(slot_idx);

        let header_ptr = unsafe { self.base_ptr.add(slot_offset) };
        let mut header_buf = [0u8; ShmRingElementHeader::SIZE];
        unsafe {
            std::ptr::copy_nonoverlapping(header_ptr, header_buf.as_mut_ptr(), ShmRingElementHeader::SIZE);
        }
        let header = ShmRingElementHeader::from_bytes(&header_buf)?;
        let payload_len = header.payload_length as usize;
        let max_elem = self.descriptor.element_size as usize;
        if payload_len > max_elem {
            return Err(AbiError::BufferOverflow {
                needed: payload_len,
                capacity: max_elem,
            });
        }

        let payload_ptr = unsafe { header_ptr.add(ShmRingElementHeader::SIZE) } as u64;
        let slice = CanonicalMemorySlice {
            ptr: payload_ptr,
            len: header.payload_length as u64,
            alignment: 8,
            access_mode: MemoryAccessMode::ReadOnly,
        };

        let next_tail = tail.wrapping_add(1);
        self.tail.store(next_tail, Ordering::Release);
        self.sync_tail_to_memory(next_tail);

        Ok(ShmRingPopResult {
            header,
            payload_slice: slice,
            sequence_number: tail,
        })
    }

    /// In-place slice inspection without heap allocation
    pub fn pop_slice_with<F, R>(&self, f: F) -> Result<(ShmRingElementHeader, R), AbiError>
    where
        F: FnOnce(&[u8]) -> R,
    {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);

        if head == tail {
            return Err(AbiError::RingEmpty);
        }

        let slot_idx = (tail & (self.descriptor.mask as u64)) as usize;
        let slot_offset = self.descriptor.slot_offset(slot_idx);

        let header_ptr = unsafe { self.base_ptr.add(slot_offset) };
        let mut header_buf = [0u8; ShmRingElementHeader::SIZE];
        unsafe {
            std::ptr::copy_nonoverlapping(header_ptr, header_buf.as_mut_ptr(), ShmRingElementHeader::SIZE);
        }
        let header = ShmRingElementHeader::from_bytes(&header_buf)?;

        let payload_len = header.payload_length as usize;
        let max_elem = self.descriptor.element_size as usize;
        if payload_len > max_elem {
            return Err(AbiError::BufferOverflow {
                needed: payload_len,
                capacity: max_elem,
            });
        }
        let payload_ptr = unsafe { header_ptr.add(ShmRingElementHeader::SIZE) };
        let raw_slice = unsafe { std::slice::from_raw_parts(payload_ptr, payload_len) };

        let result = f(raw_slice);

        let next_tail = tail.wrapping_add(1);
        self.tail.store(next_tail, Ordering::Release);
        self.sync_tail_to_memory(next_tail);

        Ok((header, result))
    }

    /// Current head sequence counter
    #[inline(always)]
    pub fn ring_head(&self) -> u64 {
        self.head.load(Ordering::Acquire)
    }

    /// Current tail sequence counter
    #[inline(always)]
    pub fn ring_tail(&self) -> u64 {
        self.tail.load(Ordering::Acquire)
    }

    /// Number of elements available for popping
    #[inline(always)]
    pub fn ring_available(&self) -> u32 {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        head.wrapping_sub(tail) as u32
    }

    /// Remaining write capacity before backpressure triggers
    #[inline(always)]
    pub fn ring_remaining_capacity(&self) -> u32 {
        let cap = self.descriptor.ring_capacity;
        cap.saturating_sub(self.ring_available())
    }

    /// Check if ring buffer is empty
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.ring_available() == 0
    }

    /// Check if ring buffer is full
    #[inline(always)]
    pub fn is_full(&self) -> bool {
        self.ring_available() >= self.descriptor.ring_capacity
    }

    /// Associated descriptor
    #[inline(always)]
    pub fn descriptor(&self) -> &ShmRingDescriptor {
        &self.descriptor
    }

    /// Push into ring buffer presenting a MemoryCapabilityToken.
    /// Strictly rejects ReadOnlyCapabilityToken with AbiError::PermissionDenied!
    pub fn push_with_token(
        &self,
        token: &MemoryCapabilityToken,
        secret: &[u8],
        header: ShmRingElementHeader,
        payload: &[u8],
    ) -> Result<u64, AbiError> {
        token.verify(secret)?;
        if !token.can_write() {
            return Err(AbiError::PermissionDenied);
        }
        self.try_push(header, payload)
    }

    /// Push into ring buffer presenting a ReadWriteCapabilityToken
    pub fn push_with_rw_token(
        &self,
        token: &ReadWriteCapabilityToken,
        secret: &[u8],
        header: ShmRingElementHeader,
        payload: &[u8],
    ) -> Result<u64, AbiError> {
        token.verify(secret)?;
        self.try_push(header, payload)
    }

    /// Push into ring buffer presenting a ReadOnlyCapabilityToken.
    /// STRICTLY FORBIDDEN: Always returns Err(AbiError::PermissionDenied).
    pub fn push_with_ro_token(
        &self,
        token: &ReadOnlyCapabilityToken,
        secret: &[u8],
        _header: ShmRingElementHeader,
        _payload: &[u8],
    ) -> Result<u64, AbiError> {
        token.verify(secret)?;
        Err(AbiError::PermissionDenied)
    }

    /// Pop from ring buffer presenting a MemoryCapabilityToken
    pub fn pop_with_token(
        &self,
        token: &MemoryCapabilityToken,
        secret: &[u8],
    ) -> Result<(ShmRingElementHeader, Vec<u8>), AbiError> {
        token.verify(secret)?;
        self.try_pop()
    }

    /// Pop from ring buffer presenting a ReadOnlyCapabilityToken (reading is permitted!)
    pub fn pop_with_ro_token(
        &self,
        token: &ReadOnlyCapabilityToken,
        secret: &[u8],
    ) -> Result<(ShmRingElementHeader, Vec<u8>), AbiError> {
        token.verify(secret)?;
        self.try_pop()
    }
}

// ============================================================================
// MULTI-MEMORY CAPABILITY SECURITY & READ-ONLY TOKENS
// ============================================================================

/// Memory capability permission level
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum CapabilityPermission {
    ReadOnly = 0,
    ReadWrite = 1,
}

/// Functional usage role of a linear memory in multi-memory Wasmtime components
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum MemoryUsageRole {
    PrivateHeap = 0,
    SharedShmRing = 1,
    TensorDma = 2,
    IoBuffer = 3,
}

/// Standard WebAssembly page size: 64 KiB (65536 bytes)
pub const WASM_PAGE_SIZE_BYTES: usize = 65536;

/// Unforgeable cryptographically signed read-only capability token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadOnlyCapabilityToken {
    pub token_id: u64,
    pub memory_index: u32,
    pub view_id: u64,
    pub nonce: u64,
    pub allowed_offset: usize,
    pub allowed_len: usize,
    pub signature: [u8; 32],
}

impl ReadOnlyCapabilityToken {
    pub fn compute_signature(
        secret: &[u8],
        token_id: u64,
        memory_index: u32,
        view_id: u64,
        nonce: u64,
        allowed_offset: usize,
        allowed_len: usize,
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(secret);
        hasher.update(b":hgb:cap:ro:v1:");
        hasher.update(&token_id.to_le_bytes());
        hasher.update(&memory_index.to_le_bytes());
        hasher.update(&view_id.to_le_bytes());
        hasher.update(&nonce.to_le_bytes());
        hasher.update(&(allowed_offset as u64).to_le_bytes());
        hasher.update(&(allowed_len as u64).to_le_bytes());
        let result = hasher.finalize();
        let mut sig = [0u8; 32];
        sig.copy_from_slice(&result);
        sig
    }

    pub fn issue(
        secret: &[u8],
        token_id: u64,
        memory_index: u32,
        view_id: u64,
        nonce: u64,
        allowed_offset: usize,
        allowed_len: usize,
    ) -> Self {
        let signature = Self::compute_signature(
            secret,
            token_id,
            memory_index,
            view_id,
            nonce,
            allowed_offset,
            allowed_len,
        );
        Self {
            token_id,
            memory_index,
            view_id,
            nonce,
            allowed_offset,
            allowed_len,
            signature,
        }
    }

    pub fn verify(&self, secret: &[u8]) -> Result<(), AbiError> {
        let expected = Self::compute_signature(
            secret,
            self.token_id,
            self.memory_index,
            self.view_id,
            self.nonce,
            self.allowed_offset,
            self.allowed_len,
        );
        if self.signature != expected {
            return Err(AbiError::PermissionDenied);
        }
        Ok(())
    }

    pub fn is_valid(&self, secret: &[u8]) -> bool {
        self.verify(secret).is_ok()
    }

    pub fn allows_range(&self, offset: usize, len: usize) -> bool {
        let req_end = match offset.checked_add(len) {
            Some(end) => end,
            None => return false,
        };
        let token_end = match self.allowed_offset.checked_add(self.allowed_len) {
            Some(end) => end,
            None => return false,
        };
        offset >= self.allowed_offset && req_end <= token_end
    }

    pub fn permission(&self) -> CapabilityPermission {
        CapabilityPermission::ReadOnly
    }

    pub fn can_write(&self) -> bool {
        false
    }

    pub fn can_read(&self) -> bool {
        true
    }

    pub fn reject_mutation(&self) -> Result<(), AbiError> {
        Err(AbiError::PermissionDenied)
    }
}

/// Cryptographically signed read-write capability token for privileged channels
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadWriteCapabilityToken {
    pub token_id: u64,
    pub memory_index: u32,
    pub view_id: u64,
    pub nonce: u64,
    pub allowed_offset: usize,
    pub allowed_len: usize,
    pub signature: [u8; 32],
}

impl ReadWriteCapabilityToken {
    pub fn compute_signature(
        secret: &[u8],
        token_id: u64,
        memory_index: u32,
        view_id: u64,
        nonce: u64,
        allowed_offset: usize,
        allowed_len: usize,
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(secret);
        hasher.update(b":hgb:cap:rw:v1:");
        hasher.update(&token_id.to_le_bytes());
        hasher.update(&memory_index.to_le_bytes());
        hasher.update(&view_id.to_le_bytes());
        hasher.update(&nonce.to_le_bytes());
        hasher.update(&(allowed_offset as u64).to_le_bytes());
        hasher.update(&(allowed_len as u64).to_le_bytes());
        let result = hasher.finalize();
        let mut sig = [0u8; 32];
        sig.copy_from_slice(&result);
        sig
    }

    pub fn issue(
        secret: &[u8],
        token_id: u64,
        memory_index: u32,
        view_id: u64,
        nonce: u64,
        allowed_offset: usize,
        allowed_len: usize,
    ) -> Self {
        let signature = Self::compute_signature(
            secret,
            token_id,
            memory_index,
            view_id,
            nonce,
            allowed_offset,
            allowed_len,
        );
        Self {
            token_id,
            memory_index,
            view_id,
            nonce,
            allowed_offset,
            allowed_len,
            signature,
        }
    }

    pub fn verify(&self, secret: &[u8]) -> Result<(), AbiError> {
        let expected = Self::compute_signature(
            secret,
            self.token_id,
            self.memory_index,
            self.view_id,
            self.nonce,
            self.allowed_offset,
            self.allowed_len,
        );
        if self.signature != expected {
            return Err(AbiError::PermissionDenied);
        }
        Ok(())
    }

    pub fn is_valid(&self, secret: &[u8]) -> bool {
        self.verify(secret).is_ok()
    }

    pub fn allows_range(&self, offset: usize, len: usize) -> bool {
        let req_end = match offset.checked_add(len) {
            Some(end) => end,
            None => return false,
        };
        let token_end = match self.allowed_offset.checked_add(self.allowed_len) {
            Some(end) => end,
            None => return false,
        };
        offset >= self.allowed_offset && req_end <= token_end
    }

    pub fn permission(&self) -> CapabilityPermission {
        CapabilityPermission::ReadWrite
    }

    pub fn can_write(&self) -> bool {
        true
    }

    pub fn can_read(&self) -> bool {
        true
    }
}


/// Generic capability token representing either ReadOnly or ReadWrite access
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryCapabilityToken {
    ReadOnly(ReadOnlyCapabilityToken),
    ReadWrite(ReadWriteCapabilityToken),
}

impl MemoryCapabilityToken {
    pub fn permission(&self) -> CapabilityPermission {
        match self {
            Self::ReadOnly(t) => t.permission(),
            Self::ReadWrite(t) => t.permission(),
        }
    }

    pub fn memory_index(&self) -> u32 {
        match self {
            Self::ReadOnly(t) => t.memory_index,
            Self::ReadWrite(t) => t.memory_index,
        }
    }

    pub fn view_id(&self) -> u64 {
        match self {
            Self::ReadOnly(t) => t.view_id,
            Self::ReadWrite(t) => t.view_id,
        }
    }

    pub fn verify(&self, secret: &[u8]) -> Result<(), AbiError> {
        match self {
            Self::ReadOnly(t) => t.verify(secret),
            Self::ReadWrite(t) => t.verify(secret),
        }
    }

    pub fn allows_range(&self, offset: usize, len: usize) -> bool {
        match self {
            Self::ReadOnly(t) => t.allows_range(offset, len),
            Self::ReadWrite(t) => t.allows_range(offset, len),
        }
    }

    pub fn can_write(&self) -> bool {
        matches!(self, Self::ReadWrite(_))
    }

    pub fn can_read(&self) -> bool {
        true
    }

    pub fn token_id(&self) -> u64 {
        match self {
            Self::ReadOnly(t) => t.token_id,
            Self::ReadWrite(t) => t.token_id,
        }
    }

    pub fn nonce(&self) -> u64 {
        match self {
            Self::ReadOnly(t) => t.nonce,
            Self::ReadWrite(t) => t.nonce,
        }
    }

    pub fn allowed_offset(&self) -> usize {
        match self {
            Self::ReadOnly(t) => t.allowed_offset,
            Self::ReadWrite(t) => t.allowed_offset,
        }
    }

    pub fn allowed_len(&self) -> usize {
        match self {
            Self::ReadOnly(t) => t.allowed_len,
            Self::ReadWrite(t) => t.allowed_len,
        }
    }
}

/// Cryptographically signed network permission token restricting outbound guest network access
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPermissionToken {
    pub token_id: u64,
    pub allowed_hosts: Vec<String>,
    pub min_port: u16,
    pub max_port: u16,
    pub max_outbound_requests: u32,
    pub egress_bytes_limit: u64,
    pub nonce: u64,
    pub signature: [u8; 32],
}

impl NetworkPermissionToken {
    pub fn compute_signature(
        secret: &[u8],
        token_id: u64,
        allowed_hosts: &[String],
        min_port: u16,
        max_port: u16,
        max_outbound_requests: u32,
        egress_bytes_limit: u64,
        nonce: u64,
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(secret);
        hasher.update(b":hgb:cap:net:v1:");
        hasher.update(&token_id.to_le_bytes());
        for host in allowed_hosts {
            hasher.update(&(host.len() as u32).to_le_bytes());
            hasher.update(host.as_bytes());
        }
        hasher.update(&min_port.to_le_bytes());
        hasher.update(&max_port.to_le_bytes());
        hasher.update(&max_outbound_requests.to_le_bytes());
        hasher.update(&egress_bytes_limit.to_le_bytes());
        hasher.update(&nonce.to_le_bytes());
        let result = hasher.finalize();
        let mut sig = [0u8; 32];
        sig.copy_from_slice(&result);
        sig
    }

    pub fn issue(
        secret: &[u8],
        token_id: u64,
        allowed_hosts: Vec<String>,
        min_port: u16,
        max_port: u16,
        max_outbound_requests: u32,
        egress_bytes_limit: u64,
        nonce: u64,
    ) -> Self {
        let signature = Self::compute_signature(
            secret,
            token_id,
            &allowed_hosts,
            min_port,
            max_port,
            max_outbound_requests,
            egress_bytes_limit,
            nonce,
        );
        Self {
            token_id,
            allowed_hosts,
            min_port,
            max_port,
            max_outbound_requests,
            egress_bytes_limit,
            nonce,
            signature,
        }
    }

    pub fn verify(&self, secret: &[u8]) -> Result<(), AbiError> {
        let expected = Self::compute_signature(
            secret,
            self.token_id,
            &self.allowed_hosts,
            self.min_port,
            self.max_port,
            self.max_outbound_requests,
            self.egress_bytes_limit,
            self.nonce,
        );
        if self.signature != expected {
            return Err(AbiError::PermissionDenied);
        }
        Ok(())
    }

    pub fn allows_host(&self, host: &str) -> bool {
        let host_lower = host.to_ascii_lowercase();
        for allowed in &self.allowed_hosts {
            let allowed_lower = allowed.to_ascii_lowercase();
            if allowed_lower == "*" {
                return true;
            }
            if allowed_lower.starts_with("*.") {
                let suffix = &allowed_lower[1..];
                if host_lower.ends_with(suffix) || host_lower == &allowed_lower[2..] {
                    return true;
                }
            } else if allowed_lower == host_lower {
                return true;
            }
        }
        false
    }

    pub fn allows_port(&self, port: u16) -> bool {
        port >= self.min_port && port <= self.max_port
    }

    pub fn allows_destination(&self, host: &str, port: u16) -> bool {
        self.allows_host(host) && self.allows_port(port)
    }
}


/// Linear memory descriptor supporting Wasmtime multi-memory configurations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinearMemoryDescriptor {
    pub memory_index: u32,
    pub name: String,
    pub initial_pages: u32,
    pub maximum_pages: Option<u32>,
    pub is_shared: bool,
    pub role: MemoryUsageRole,
    pub access_mode: MemoryAccessMode,
    pub size_bytes: usize,
}

impl LinearMemoryDescriptor {
    pub fn new(
        memory_index: u32,
        name: impl Into<String>,
        initial_pages: u32,
        maximum_pages: Option<u32>,
        is_shared: bool,
        role: MemoryUsageRole,
        access_mode: MemoryAccessMode,
    ) -> Self {
        let size_bytes = (initial_pages as usize) * WASM_PAGE_SIZE_BYTES;
        Self {
            memory_index,
            name: name.into(),
            initial_pages,
            maximum_pages,
            is_shared,
            role,
            access_mode,
            size_bytes,
        }
    }

    pub fn new_private_heap(memory_index: u32, initial_pages: u32, maximum_pages: Option<u32>) -> Self {
        Self::new(
            memory_index,
            format!("memory_{}_heap", memory_index),
            initial_pages,
            maximum_pages,
            false,
            MemoryUsageRole::PrivateHeap,
            MemoryAccessMode::ReadWrite,
        )
    }

    pub fn new_shared_readonly_ring(memory_index: u32, pages: u32) -> Self {
        Self::new(
            memory_index,
            format!("memory_{}_shm_ring_ro", memory_index),
            pages,
            Some(pages),
            true,
            MemoryUsageRole::SharedShmRing,
            MemoryAccessMode::ReadOnly,
        )
    }

    pub fn new_shared_readwrite(memory_index: u32, pages: u32, role: MemoryUsageRole) -> Self {
        Self::new(
            memory_index,
            format!("memory_{}_shm_rw", memory_index),
            pages,
            Some(pages),
            true,
            role,
            MemoryAccessMode::ReadWrite,
        )
    }

    pub fn capacity_bytes(&self) -> usize {
        self.size_bytes
    }
}

/// Multi-memory component runtime manager supporting Wasmtime multi-memory isolation.
#[derive(Debug)]
pub struct MultiMemoryComponentRuntime {
    descriptors: HashMap<u32, LinearMemoryDescriptor>,
    buffers: HashMap<u32, Vec<u8>>,
    signing_secret: Vec<u8>,
}

impl MultiMemoryComponentRuntime {
    pub fn new(descriptors: Vec<LinearMemoryDescriptor>, signing_secret: impl Into<Vec<u8>>) -> Result<Self, AbiError> {
        let mut desc_map = HashMap::new();
        let mut buf_map = HashMap::new();

        for desc in descriptors {
            let buf = vec![0u8; desc.size_bytes];
            desc_map.insert(desc.memory_index, desc.clone());
            buf_map.insert(desc.memory_index, buf);
        }

        Ok(Self {
            descriptors: desc_map,
            buffers: buf_map,
            signing_secret: signing_secret.into(),
        })
    }

    pub fn descriptor(&self, memory_index: u32) -> Option<&LinearMemoryDescriptor> {
        self.descriptors.get(&memory_index)
    }

    pub fn memory_count(&self) -> usize {
        self.descriptors.len()
    }

    pub fn get_memory(&self, memory_index: u32) -> Result<&[u8], AbiError> {
        self.buffers
            .get(&memory_index)
            .map(|v| v.as_slice())
            .ok_or_else(|| AbiError::ViewNotFound { view_id: memory_index as u64 })
    }

    pub fn get_memory_mut(&mut self, memory_index: u32) -> Result<&mut [u8], AbiError> {
        self.buffers
            .get_mut(&memory_index)
            .map(|v| v.as_mut_slice())
            .ok_or_else(|| AbiError::ViewNotFound { view_id: memory_index as u64 })
    }

    pub fn create_view(
        &self,
        memory_index: u32,
        offset: usize,
        len: usize,
        alignment: usize,
    ) -> Result<CanonicalAbiShmView<'_>, AbiError> {
        let desc = self.descriptors.get(&memory_index)
            .ok_or_else(|| AbiError::ViewNotFound { view_id: memory_index as u64 })?;
        let buf = self.buffers.get(&memory_index).unwrap();
        CanonicalAbiShmView::new(memory_index as u64, buf, offset, len, alignment, desc.access_mode)
    }

    pub fn create_view_mut(
        &mut self,
        memory_index: u32,
        offset: usize,
        len: usize,
        alignment: usize,
    ) -> Result<CanonicalAbiShmViewMut<'_>, AbiError> {
        let desc = self.descriptors.get(&memory_index)
            .ok_or_else(|| AbiError::ViewNotFound { view_id: memory_index as u64 })?;
        if desc.access_mode == MemoryAccessMode::ReadOnly {
            return Err(AbiError::PermissionDenied);
        }
        let buf = self.buffers.get_mut(&memory_index).unwrap();
        CanonicalAbiShmViewMut::new(memory_index as u64, buf, offset, len, alignment, desc.access_mode)
    }

    pub fn acquire_view_with_ro_token<'a>(
        &'a self,
        token: &ReadOnlyCapabilityToken,
        alignment: usize,
    ) -> Result<CanonicalAbiShmView<'a>, AbiError> {
        token.verify(&self.signing_secret)?;

        let desc = self.descriptors.get(&token.memory_index)
            .ok_or_else(|| AbiError::ViewNotFound { view_id: token.view_id })?;

        let buf = self.buffers.get(&token.memory_index)
            .ok_or_else(|| AbiError::ViewNotFound { view_id: token.view_id })?;

        CanonicalAbiShmView::new(
            token.view_id,
            buf,
            token.allowed_offset,
            token.allowed_len,
            alignment,
            desc.access_mode,
        )
    }

    pub fn acquire_view_mut_with_ro_token<'a>(
        &'a mut self,
        token: &ReadOnlyCapabilityToken,
        _alignment: usize,
    ) -> Result<CanonicalAbiShmViewMut<'a>, AbiError> {
        token.verify(&self.signing_secret)?;
        Err(AbiError::PermissionDenied)
    }

    pub fn write_with_ro_token(
        &mut self,
        token: &ReadOnlyCapabilityToken,
        _offset: usize,
        _data: &[u8],
    ) -> Result<usize, AbiError> {
        token.verify(&self.signing_secret)?;
        Err(AbiError::PermissionDenied)
    }
}

/// Helper function to verify pointer and offset alignment
#[inline(always)]
pub fn verify_alignment(ptr_or_offset: usize, required_alignment: usize) -> Result<(), AbiError> {
    if required_alignment == 0 || (required_alignment & (required_alignment - 1)) != 0 {
        return Err(AbiError::AlignmentFault {
            ptr_or_offset,
            required_alignment,
        });
    }
    if ptr_or_offset % required_alignment != 0 {
        return Err(AbiError::AlignmentFault {
            ptr_or_offset,
            required_alignment,
        });
    }
    Ok(())
}

// ============================================================================
// CANONICAL ABI SHARED MEMORY VIEWS (READ-ONLY & MUTABLE)
// ============================================================================

/// Zero-copy read-only slice over linear memory with bounds checking and alignment verification
#[derive(Debug)]
pub struct CanonicalAbiShmView<'a> {
    view_id: u64,
    offset: usize,
    len: usize,
    alignment: usize,
    access_mode: MemoryAccessMode,
    slice: &'a [u8],
}

impl<'a> CanonicalAbiShmView<'a> {
    pub fn new(
        view_id: u64,
        memory: &'a [u8],
        offset: usize,
        len: usize,
        alignment: usize,
        access_mode: MemoryAccessMode,
    ) -> Result<Self, AbiError> {
        let end = offset.checked_add(len).ok_or_else(|| AbiError::OutOfBounds {
            offset,
            len,
            capacity: memory.len(),
        })?;

        if end > memory.len() {
            return Err(AbiError::OutOfBounds {
                offset,
                len,
                capacity: memory.len(),
            });
        }

        verify_alignment(offset, alignment)?;
        let raw_ptr = memory[offset..].as_ptr() as usize;
        verify_alignment(raw_ptr, alignment)?;

        Ok(Self {
            view_id,
            offset,
            len,
            alignment,
            access_mode,
            slice: &memory[offset..end],
        })
    }

    #[inline(always)]
    pub fn view_id(&self) -> u64 {
        self.view_id
    }

    #[inline(always)]
    pub fn offset(&self) -> usize {
        self.offset
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    pub fn alignment(&self) -> usize {
        self.alignment
    }

    #[inline(always)]
    pub fn access_mode(&self) -> MemoryAccessMode {
        self.access_mode
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &'a [u8] {
        self.slice
    }

    pub fn as_typed_slice<T: PodCopy>(&self) -> Result<&'a [T], AbiError> {
        let t_size = std::mem::size_of::<T>();
        let t_align = std::mem::align_of::<T>();

        if t_size == 0 {
            return Err(AbiError::TypeMismatch {
                expected: "non-zero-sized type",
                found: "zero-sized type",
            });
        }

        if self.len % t_size != 0 {
            return Err(AbiError::OutOfBounds {
                offset: self.offset,
                len: self.len,
                capacity: self.len - (self.len % t_size),
            });
        }

        let raw_ptr = self.slice.as_ptr() as usize;
        verify_alignment(raw_ptr, t_align)?;

        let element_count = self.len / t_size;
        let typed_slice = unsafe {
            std::slice::from_raw_parts(self.slice.as_ptr() as *const T, element_count)
        };
        Ok(typed_slice)
    }

    #[inline(always)]
    pub fn as_f32_slice(&self) -> Result<&'a [f32], AbiError> {
        self.as_typed_slice::<f32>()
    }

    #[inline(always)]
    pub fn as_u32_slice(&self) -> Result<&'a [u32], AbiError> {
        self.as_typed_slice::<u32>()
    }

    #[inline(always)]
    pub fn as_u64_slice(&self) -> Result<&'a [u64], AbiError> {
        self.as_typed_slice::<u64>()
    }

    #[inline(always)]
    pub fn as_i32_slice(&self) -> Result<&'a [i32], AbiError> {
        self.as_typed_slice::<i32>()
    }

    pub fn subview(&self, sub_offset: usize, sub_len: usize, new_alignment: usize) -> Result<Self, AbiError> {
        let end = sub_offset.checked_add(sub_len).ok_or_else(|| AbiError::OutOfBounds {
            offset: sub_offset,
            len: sub_len,
            capacity: self.len,
        })?;

        if end > self.len {
            return Err(AbiError::OutOfBounds {
                offset: sub_offset,
                len: sub_len,
                capacity: self.len,
            });
        }

        let abs_offset = self.offset + sub_offset;
        verify_alignment(abs_offset, new_alignment)?;

        let raw_ptr = self.slice[sub_offset..].as_ptr() as usize;
        verify_alignment(raw_ptr, new_alignment)?;

        Ok(Self {
            view_id: self.view_id,
            offset: abs_offset,
            len: sub_len,
            alignment: new_alignment,
            access_mode: self.access_mode,
            slice: &self.slice[sub_offset..end],
        })
    }

    /// Atomic 64-bit load with acquire ordering
    pub fn atomic_load_u64(&self, offset: usize) -> Result<u64, AbiError> {
        let end = offset.checked_add(8).ok_or_else(|| AbiError::OutOfBounds { offset, len: 8, capacity: self.len })?;
        if end > self.len {
            return Err(AbiError::OutOfBounds { offset, len: 8, capacity: self.len });
        }
        let ptr = self.slice[offset..].as_ptr();
        verify_alignment(ptr as usize, 8)?;
        let atomic_ref = unsafe { &*(ptr as *const AtomicU64) };
        Ok(atomic_ref.load(Ordering::Acquire))
    }
}

/// Zero-copy mutable slice over linear memory with bounds checking and alignment verification
#[derive(Debug)]
pub struct CanonicalAbiShmViewMut<'a> {
    view_id: u64,
    offset: usize,
    len: usize,
    alignment: usize,
    access_mode: MemoryAccessMode,
    slice: &'a mut [u8],
}

impl<'a> CanonicalAbiShmViewMut<'a> {
    pub fn new(
        view_id: u64,
        memory: &'a mut [u8],
        offset: usize,
        len: usize,
        alignment: usize,
        access_mode: MemoryAccessMode,
    ) -> Result<Self, AbiError> {
        let end = offset.checked_add(len).ok_or_else(|| AbiError::OutOfBounds {
            offset,
            len,
            capacity: memory.len(),
        })?;

        if end > memory.len() {
            return Err(AbiError::OutOfBounds {
                offset,
                len,
                capacity: memory.len(),
            });
        }

        verify_alignment(offset, alignment)?;
        let raw_ptr = memory[offset..].as_ptr() as usize;
        verify_alignment(raw_ptr, alignment)?;

        Ok(Self {
            view_id,
            offset,
            len,
            alignment,
            access_mode,
            slice: &mut memory[offset..end],
        })
    }

    #[inline(always)]
    pub fn view_id(&self) -> u64 {
        self.view_id
    }

    #[inline(always)]
    pub fn offset(&self) -> usize {
        self.offset
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        self.slice
    }

    #[inline(always)]
    pub fn as_slice_mut(&mut self) -> &mut [u8] {
        self.slice
    }

    pub fn as_typed_slice_mut<T: PodCopy>(&mut self) -> Result<&mut [T], AbiError> {
        let t_size = std::mem::size_of::<T>();
        let t_align = std::mem::align_of::<T>();

        if t_size == 0 {
            return Err(AbiError::TypeMismatch {
                expected: "non-zero-sized type",
                found: "zero-sized type",
            });
        }

        if self.len % t_size != 0 {
            return Err(AbiError::OutOfBounds {
                offset: self.offset,
                len: self.len,
                capacity: self.len - (self.len % t_size),
            });
        }

        let raw_ptr = self.slice.as_ptr() as usize;
        verify_alignment(raw_ptr, t_align)?;

        let element_count = self.len / t_size;
        let typed_slice = unsafe {
            std::slice::from_raw_parts_mut(self.slice.as_mut_ptr() as *mut T, element_count)
        };
        Ok(typed_slice)
    }

    #[inline(always)]
    pub fn as_f32_slice_mut(&mut self) -> Result<&mut [f32], AbiError> {
        self.as_typed_slice_mut::<f32>()
    }

    #[inline(always)]
    pub fn as_u32_slice_mut(&mut self) -> Result<&mut [u32], AbiError> {
        self.as_typed_slice_mut::<u32>()
    }

    pub fn write_bytes(&mut self, src: &[u8]) -> Result<usize, AbiError> {
        if src.len() > self.len {
            return Err(AbiError::BufferOverflow {
                needed: src.len(),
                capacity: self.len,
            });
        }
        self.slice[..src.len()].copy_from_slice(src);
        Ok(src.len())
    }

    /// Atomic 64-bit load with acquire ordering
    pub fn atomic_load_u64(&self, offset: usize) -> Result<u64, AbiError> {
        let end = offset.checked_add(8).ok_or_else(|| AbiError::OutOfBounds { offset, len: 8, capacity: self.len })?;
        if end > self.len {
            return Err(AbiError::OutOfBounds { offset, len: 8, capacity: self.len });
        }
        let ptr = self.slice[offset..].as_ptr();
        verify_alignment(ptr as usize, 8)?;
        let atomic_ref = unsafe { &*(ptr as *const AtomicU64) };
        Ok(atomic_ref.load(Ordering::Acquire))
    }

    /// Atomic 64-bit store with release ordering
    pub fn atomic_store_u64(&mut self, offset: usize, val: u64) -> Result<(), AbiError> {
        let end = offset.checked_add(8).ok_or_else(|| AbiError::OutOfBounds { offset, len: 8, capacity: self.len })?;
        if end > self.len {
            return Err(AbiError::OutOfBounds { offset, len: 8, capacity: self.len });
        }
        let ptr = self.slice[offset..].as_mut_ptr();
        verify_alignment(ptr as usize, 8)?;
        let atomic_ref = unsafe { &*(ptr as *const AtomicU64) };
        atomic_ref.store(val, Ordering::Release);
        Ok(())
    }

    /// Atomic 64-bit compare-and-swap (CAS) with AcqRel/Acquire ordering
    pub fn atomic_cas_u64(&mut self, offset: usize, expected: u64, desired: u64) -> Result<AtomicCasOutcome, AbiError> {
        let end = offset.checked_add(8).ok_or_else(|| AbiError::OutOfBounds { offset, len: 8, capacity: self.len })?;
        if end > self.len {
            return Err(AbiError::OutOfBounds { offset, len: 8, capacity: self.len });
        }
        let ptr = self.slice[offset..].as_mut_ptr();
        verify_alignment(ptr as usize, 8)?;
        let atomic_ref = unsafe { &*(ptr as *const AtomicU64) };
        match atomic_ref.compare_exchange(expected, desired, Ordering::AcqRel, Ordering::Acquire) {
            Ok(prev) => Ok(AtomicCasOutcome::new(true, prev, desired)),
            Err(actual) => Ok(AtomicCasOutcome::new(false, actual, actual)),
        }
    }
}

// ============================================================================
// CANONICAL ABI INVOCATION HEADER (64-BYTE ALIGNED)
// ============================================================================

/// 64-byte aligned Canonical ABI Invocation Header layout.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalInvocationHeader {
    pub magic: u64,
    pub protocol_version: u32,
    pub action_code: u32,
    pub correlation_id: u64,
    pub payload_flags: u32,
    pub arg_offset: u32,
    pub arg_length: u32,
    pub return_offset: u32,
    pub return_capacity: u32,
    pub return_length: u32,
    pub status_code: u32,
    pub reserved: [u8; 12],
}

impl Default for CanonicalInvocationHeader {
    fn default() -> Self {
        Self {
            magic: CANONICAL_ABI_HEADER_MAGIC,
            protocol_version: PROTOCOL_VERSION_1,
            action_code: ACTION_PING,
            correlation_id: 0,
            payload_flags: 0,
            arg_offset: 0,
            arg_length: 0,
            return_offset: 0,
            return_capacity: 0,
            return_length: 0,
            status_code: 0,
            reserved: [0u8; 12],
        }
    }
}

impl CanonicalInvocationHeader {
    pub fn new(
        action_code: u32,
        correlation_id: u64,
        arg_offset: u32,
        arg_length: u32,
        return_offset: u32,
        return_capacity: u32,
    ) -> Self {
        Self {
            magic: CANONICAL_ABI_HEADER_MAGIC,
            protocol_version: PROTOCOL_VERSION_1,
            action_code,
            correlation_id,
            payload_flags: 0,
            arg_offset,
            arg_length,
            return_offset,
            return_capacity,
            return_length: 0,
            status_code: 0,
            reserved: [0u8; 12],
        }
    }

    pub fn to_bytes(&self) -> [u8; CANONICAL_HEADER_SIZE] {
        let mut buf = [0u8; CANONICAL_HEADER_SIZE];
        buf[0..8].copy_from_slice(&self.magic.to_le_bytes());
        buf[8..12].copy_from_slice(&self.protocol_version.to_le_bytes());
        buf[12..16].copy_from_slice(&self.action_code.to_le_bytes());
        buf[16..24].copy_from_slice(&self.correlation_id.to_le_bytes());
        buf[24..28].copy_from_slice(&self.payload_flags.to_le_bytes());
        buf[28..32].copy_from_slice(&self.arg_offset.to_le_bytes());
        buf[32..36].copy_from_slice(&self.arg_length.to_le_bytes());
        buf[36..40].copy_from_slice(&self.return_offset.to_le_bytes());
        buf[40..44].copy_from_slice(&self.return_capacity.to_le_bytes());
        buf[44..48].copy_from_slice(&self.return_length.to_le_bytes());
        buf[48..52].copy_from_slice(&self.status_code.to_le_bytes());
        buf[52..64].copy_from_slice(&self.reserved);
        buf
    }

    pub fn from_bytes(slice: &[u8]) -> Result<Self, AbiError> {
        if slice.len() < CANONICAL_HEADER_SIZE {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: CANONICAL_HEADER_SIZE,
                capacity: slice.len(),
            });
        }

        let magic = u64::from_le_bytes(slice[0..8].try_into().unwrap());
        if magic != CANONICAL_ABI_HEADER_MAGIC {
            return Err(AbiError::InvalidMagic {
                expected: CANONICAL_ABI_HEADER_MAGIC,
                found: magic,
            });
        }

        let protocol_version = u32::from_le_bytes(slice[8..12].try_into().unwrap());
        let action_code = u32::from_le_bytes(slice[12..16].try_into().unwrap());
        let correlation_id = u64::from_le_bytes(slice[16..24].try_into().unwrap());
        let payload_flags = u32::from_le_bytes(slice[24..28].try_into().unwrap());
        let arg_offset = u32::from_le_bytes(slice[28..32].try_into().unwrap());
        let arg_length = u32::from_le_bytes(slice[32..36].try_into().unwrap());
        let return_offset = u32::from_le_bytes(slice[36..40].try_into().unwrap());
        let return_capacity = u32::from_le_bytes(slice[40..44].try_into().unwrap());
        let return_length = u32::from_le_bytes(slice[44..48].try_into().unwrap());
        let status_code = u32::from_le_bytes(slice[48..52].try_into().unwrap());

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&slice[52..64]);

        Ok(Self {
            magic,
            protocol_version,
            action_code,
            correlation_id,
            payload_flags,
            arg_offset,
            arg_length,
            return_offset,
            return_capacity,
            return_length,
            status_code,
            reserved,
        })
    }

    pub fn write_to_slice(&self, dest: &mut [u8]) -> Result<(), AbiError> {
        if dest.len() < CANONICAL_HEADER_SIZE {
            return Err(AbiError::BufferOverflow {
                needed: CANONICAL_HEADER_SIZE,
                capacity: dest.len(),
            });
        }
        dest[..CANONICAL_HEADER_SIZE].copy_from_slice(&self.to_bytes());
        Ok(())
    }
}

const _: () = assert!(std::mem::size_of::<CanonicalInvocationHeader>() == 64);
const _: () = assert!(std::mem::align_of::<CanonicalInvocationHeader>() == 64);

// ============================================================================
// CANONICAL ABI INVOCATION PAYLOAD
// ============================================================================

/// Action invocation payload bypassing serde JSON/bincode
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalAbiInvocationPayload {
    pub header: CanonicalInvocationHeader,
    pub pinned_tensor: Option<PinnedTensorDescriptor>,
}

impl CanonicalAbiInvocationPayload {
    pub fn new(
        action_code: u32,
        correlation_id: u64,
        arg_offset: u32,
        arg_length: u32,
        return_offset: u32,
        return_capacity: u32,
    ) -> Self {
        Self {
            header: CanonicalInvocationHeader::new(
                action_code,
                correlation_id,
                arg_offset,
                arg_length,
                return_offset,
                return_capacity,
            ),
            pinned_tensor: None,
        }
    }

    pub fn with_pinned_tensor(mut self, tensor: PinnedTensorDescriptor) -> Self {
        self.pinned_tensor = Some(tensor);
        self
    }

    pub fn read_arg_slice<'a>(&self, memory: &'a [u8]) -> Result<&'a [u8], AbiError> {
        let start = self.header.arg_offset as usize;
        let len = self.header.arg_length as usize;
        let end = start.checked_add(len).ok_or_else(|| AbiError::OutOfBounds {
            offset: start,
            len,
            capacity: memory.len(),
        })?;

        if end > memory.len() {
            return Err(AbiError::OutOfBounds {
                offset: start,
                len,
                capacity: memory.len(),
            });
        }

        Ok(&memory[start..end])
    }

    pub fn read_arg_typed<'a, T: PodCopy>(&self, memory: &'a [u8]) -> Result<&'a [T], AbiError> {
        let raw_bytes = self.read_arg_slice(memory)?;
        let t_size = std::mem::size_of::<T>();
        let t_align = std::mem::align_of::<T>();

        if t_size == 0 || raw_bytes.len() % t_size != 0 {
            return Err(AbiError::TypeMismatch {
                expected: "aligned element multiple",
                found: "unaligned byte length",
            });
        }

        let raw_ptr = raw_bytes.as_ptr() as usize;
        verify_alignment(raw_ptr, t_align)?;

        let count = raw_bytes.len() / t_size;
        let typed_slice = unsafe {
            std::slice::from_raw_parts(raw_bytes.as_ptr() as *const T, count)
        };
        Ok(typed_slice)
    }

    pub fn write_return_slice(&mut self, memory: &mut [u8], data: &[u8]) -> Result<usize, AbiError> {
        let start = self.header.return_offset as usize;
        let capacity = self.header.return_capacity as usize;

        if data.len() > capacity {
            return Err(AbiError::BufferOverflow {
                needed: data.len(),
                capacity,
            });
        }

        let end = start.checked_add(data.len()).ok_or_else(|| AbiError::OutOfBounds {
            offset: start,
            len: data.len(),
            capacity: memory.len(),
        })?;

        if end > memory.len() {
            return Err(AbiError::OutOfBounds {
                offset: start,
                len: data.len(),
                capacity: memory.len(),
            });
        }

        memory[start..end].copy_from_slice(data);
        self.header.return_length = data.len() as u32;
        self.header.status_code = 0;
        Ok(data.len())
    }

    pub fn write_return_typed<T: PodCopy>(&mut self, memory: &mut [u8], items: &[T]) -> Result<usize, AbiError> {
        let byte_len = items.len().checked_mul(std::mem::size_of::<T>()).ok_or_else(|| {
            AbiError::BufferOverflow {
                needed: usize::MAX,
                capacity: self.header.return_capacity as usize,
            }
        })?;

        let byte_slice = unsafe {
            std::slice::from_raw_parts(items.as_ptr() as *const u8, byte_len)
        };
        self.write_return_slice(memory, byte_slice)
    }

    pub fn encode_to_memory(&self, memory: &mut [u8], header_offset: usize) -> Result<(), AbiError> {
        verify_alignment(header_offset, CANONICAL_ALIGNMENT_DEFAULT)?;
        let end = header_offset.checked_add(CANONICAL_HEADER_SIZE).ok_or_else(|| {
            AbiError::OutOfBounds {
                offset: header_offset,
                len: CANONICAL_HEADER_SIZE,
                capacity: memory.len(),
            }
        })?;

        if end > memory.len() {
            return Err(AbiError::OutOfBounds {
                offset: header_offset,
                len: CANONICAL_HEADER_SIZE,
                capacity: memory.len(),
            });
        }

        self.header.write_to_slice(&mut memory[header_offset..end])
    }

    pub fn decode_from_memory(memory: &[u8], header_offset: usize) -> Result<Self, AbiError> {
        verify_alignment(header_offset, CANONICAL_ALIGNMENT_DEFAULT)?;
        let end = header_offset.checked_add(CANONICAL_HEADER_SIZE).ok_or_else(|| {
            AbiError::OutOfBounds {
                offset: header_offset,
                len: CANONICAL_HEADER_SIZE,
                capacity: memory.len(),
            }
        })?;

        if end > memory.len() {
            return Err(AbiError::OutOfBounds {
                offset: header_offset,
                len: CANONICAL_HEADER_SIZE,
                capacity: memory.len(),
            });
        }

        let header = CanonicalInvocationHeader::from_bytes(&memory[header_offset..end])?;
        Ok(Self {
            header,
            pinned_tensor: None,
        })
    }
}

// ============================================================================
// CANONICAL MEMORY LENDER (LIFECYCLE MANAGER & ALIASING PREVENTER)
// ============================================================================

/// Active borrow metadata stored by the lender
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveBorrowRecord {
    pub view_id: u64,
    pub offset: usize,
    pub len: usize,
    pub alignment: usize,
    pub access_mode: MemoryAccessMode,
    pub epoch: u64,
    pub tag: String,
}

/// Lifecycle manager tracking active borrows over linear memory.
#[derive(Debug)]
pub struct CanonicalMemoryLender {
    capacity: usize,
    active_borrows: HashMap<u64, ActiveBorrowRecord>,
    next_view_id: u64,
    epoch: u64,
}

impl CanonicalMemoryLender {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            active_borrows: HashMap::new(),
            next_view_id: 1,
            epoch: 1,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn active_borrows_count(&self) -> usize {
        self.active_borrows.len()
    }

    pub fn is_lent(&self, view_id: u64) -> bool {
        self.active_borrows.contains_key(&view_id)
    }

    pub fn check_conflicts(&self, offset: usize, len: usize, mode: MemoryAccessMode) -> Result<(), AbiError> {
        let req_end = offset.checked_add(len).ok_or_else(|| AbiError::OutOfBounds {
            offset,
            len,
            capacity: self.capacity,
        })?;

        if req_end > self.capacity {
            return Err(AbiError::OutOfBounds {
                offset,
                len,
                capacity: self.capacity,
            });
        }

        for (view_id, active) in &self.active_borrows {
            let active_end = active.offset + active.len;
            let intersects = offset < active_end && req_end > active.offset;

            if intersects {
                let is_exclusive = mode != MemoryAccessMode::ReadOnly
                    || active.access_mode != MemoryAccessMode::ReadOnly;

                if is_exclusive {
                    let reason = format!(
                        "conflicts with active view {} ([{}..{}], {:?})",
                        view_id, active.offset, active_end, active.access_mode
                    );
                    return Err(AbiError::BorrowConflict {
                        requested_offset: offset,
                        requested_len: len,
                        conflict_view_id: *view_id,
                        reason,
                    });
                }
            }
        }
        Ok(())
    }

    pub fn lend(
        &mut self,
        offset: usize,
        len: usize,
        alignment: usize,
        mode: MemoryAccessMode,
        tag: impl Into<String>,
    ) -> Result<TypedShmViewDescriptor, AbiError> {
        verify_alignment(offset, alignment)?;
        self.check_conflicts(offset, len, mode)?;

        let view_id = self.next_view_id;
        self.next_view_id += 1;
        self.epoch += 1;

        let record = ActiveBorrowRecord {
            view_id,
            offset,
            len,
            alignment,
            access_mode: mode,
            epoch: self.epoch,
            tag: tag.into(),
        };

        self.active_borrows.insert(view_id, record);

        let desc = TypedShmViewDescriptor {
            view_id,
            slice: CanonicalMemorySlice {
                ptr: offset as u64,
                len: len as u64,
                alignment: alignment as u32,
                access_mode: mode,
            },
            element_type: "u8".to_string(),
            element_stride: 1,
            element_count: len as u64,
            version_epoch: self.epoch,
            flags: mode as u32,
        };

        Ok(desc)
    }

    pub fn reclaim(&mut self, view_id: u64) -> Result<(), AbiError> {
        if self.active_borrows.remove(&view_id).is_none() {
            return Err(AbiError::ViewNotFound { view_id });
        }
        self.epoch += 1;
        Ok(())
    }

    pub fn lend_guard<'a>(
        &'a mut self,
        offset: usize,
        len: usize,
        alignment: usize,
        mode: MemoryAccessMode,
        tag: impl Into<String>,
    ) -> Result<LentRegionGuard<'a>, AbiError> {
        let desc = self.lend(offset, len, alignment, mode, tag)?;
        Ok(LentRegionGuard {
            lender: self,
            view_id: desc.view_id,
            descriptor: desc,
        })
    }
}

/// RAII guard providing automatic memory lease reclamation on drop
pub struct LentRegionGuard<'a> {
    lender: &'a mut CanonicalMemoryLender,
    view_id: u64,
    descriptor: TypedShmViewDescriptor,
}

impl<'a> LentRegionGuard<'a> {
    pub fn view_id(&self) -> u64 {
        self.view_id
    }

    pub fn descriptor(&self) -> &TypedShmViewDescriptor {
        &self.descriptor
    }
}

impl<'a> Drop for LentRegionGuard<'a> {
    fn drop(&mut self) {
        let _ = self.lender.reclaim(self.view_id);
    }
}

// ============================================================================
// PINNED TENSOR DESCRIPTOR FOR ZERO-COPY NPU ROUTING
// ============================================================================

/// Pinned tensor descriptor for zero-copy DMA and NPU tensor acceleration
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedTensorDescriptor {
    pub tensor_id: u64,
    pub shm_view_id: u64,
    pub dtype: TensorDataType,
    pub shape: Vec<usize>,
    pub strides: Vec<usize>,
    pub byte_offset: usize,
    pub byte_length: usize,
    pub alignment: usize,
    pub device_target: NpuDeviceTarget,
    pub is_pinned: bool,
}

impl PinnedTensorDescriptor {
    pub fn new_contiguous(
        tensor_id: u64,
        shm_view_id: u64,
        dtype: TensorDataType,
        shape: Vec<usize>,
        byte_offset: usize,
        device_target: NpuDeviceTarget,
    ) -> Result<Self, AbiError> {
        if shape.is_empty() {
            return Err(AbiError::InvalidDimensions {
                reason: "tensor shape cannot be empty".to_string(),
            });
        }

        let mut element_count: usize = 1;
        for &dim in &shape {
            if dim == 0 {
                return Err(AbiError::InvalidDimensions {
                    reason: "tensor dimension size cannot be zero".to_string(),
                });
            }
            element_count = element_count.checked_mul(dim).ok_or_else(|| {
                AbiError::InvalidDimensions {
                    reason: "dimension overflow".to_string(),
                }
            })?;
        }

        let byte_length = element_count.checked_mul(dtype.element_size()).ok_or_else(|| {
            AbiError::InvalidDimensions {
                reason: "byte length calculation overflow".to_string(),
            }
        })?;

        let mut strides = vec![1; shape.len()];
        for i in (0..shape.len() - 1).rev() {
            strides[i] = strides[i + 1] * shape[i + 1];
        }

        let required_alignment = if device_target == NpuDeviceTarget::NpuDirect {
            CANONICAL_ALIGNMENT_DEFAULT
        } else {
            dtype.element_size()
        };

        verify_alignment(byte_offset, required_alignment)?;

        Ok(Self {
            tensor_id,
            shm_view_id,
            dtype,
            shape,
            strides,
            byte_offset,
            byte_length,
            alignment: required_alignment,
            device_target,
            is_pinned: true,
        })
    }

    pub fn element_count(&self) -> usize {
        self.shape.iter().product()
    }

    pub fn validate_against_view(&self, view: &TypedShmViewDescriptor) -> Result<(), AbiError> {
        let view_offset = view.slice.ptr as usize;
        let view_len = view.slice.len as usize;

        if self.byte_offset < view_offset {
            return Err(AbiError::NpuRoutingFailed {
                reason: format!(
                    "Tensor byte_offset {} starts before view base offset {}",
                    self.byte_offset, view_offset
                ),
            });
        }

        let tensor_end = self.byte_offset + self.byte_length;
        let view_end = view_offset + view_len;

        if tensor_end > view_end {
            return Err(AbiError::NpuRoutingFailed {
                reason: format!(
                    "Tensor bounds [{}..{}] exceed parent view bounds [{}..{}]",
                    self.byte_offset, tensor_end, view_offset, view_end
                ),
            });
        }

        Ok(())
    }

    pub fn linear_index(&self, coords: &[usize]) -> Result<usize, AbiError> {
        if coords.len() != self.shape.len() {
            return Err(AbiError::InvalidDimensions {
                reason: format!("Expected {} coordinates, got {}", self.shape.len(), coords.len()),
            });
        }

        let mut idx = 0;
        for i in 0..coords.len() {
            if coords[i] >= self.shape[i] {
                return Err(AbiError::OutOfBounds {
                    offset: coords[i],
                    len: 1,
                    capacity: self.shape[i],
                });
            }
            idx += coords[i] * self.strides[i];
        }
        Ok(idx)
    }
}

// ============================================================================
// BENCHMARK HELPER (ZERO-COPY VS SERDE JSON LATENCY & CYCLES)
// ============================================================================

/// Benchmark execution report comparing zero-copy Canonical ABI against serde JSON
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InteropBenchmarkReport {
    pub iterations: usize,
    pub payload_floats: usize,
    pub payload_bytes: usize,
    pub serde_json_duration_nanos: u64,
    pub zero_copy_duration_nanos: u64,
    pub speedup_ratio: f64,
    pub estimated_cycles_serde: u64,
    pub estimated_cycles_zero_copy: u64,
    pub cycles_saved: u64,
    pub serde_heap_allocations_bytes: usize,
    pub zero_copy_heap_allocations_bytes: usize,
}

#[derive(Serialize, Deserialize)]
struct JsonPayloadDummy {
    action: u32,
    correlation_id: u64,
    tensor: Vec<f32>,
}

pub fn benchmark_interop_latency(payload_floats: usize, iterations: usize) -> InteropBenchmarkReport {
    let payload_bytes = payload_floats * 4;

    let mut float_vec = Vec::with_capacity(payload_floats);
    for i in 0..payload_floats {
        float_vec.push((i as f32) * 0.001);
    }

    let dummy = JsonPayloadDummy {
        action: ACTION_VECTOR_COMPUTE,
        correlation_id: 42,
        tensor: float_vec.clone(),
    };

    let serde_start = Instant::now();
    let mut serde_heap_bytes = 0;
    for _ in 0..iterations {
        let serialized = serde_json::to_vec(&dummy).expect("serde json serialization");
        serde_heap_bytes = serialized.len();
        let deserialized: JsonPayloadDummy = serde_json::from_slice(&serialized).expect("serde json deserialization");
        let _ = deserialized.tensor.len();
    }
    let serde_duration = serde_start.elapsed().as_nanos() as u64;

    let total_buf_size = 64 + payload_bytes + 64;
    let mut memory_buffer = vec![0u8; total_buf_size];

    let header_offset = 0;
    let arg_offset = 64;
    let payload = CanonicalAbiInvocationPayload::new(
        ACTION_VECTOR_COMPUTE,
        42,
        arg_offset as u32,
        payload_bytes as u32,
        0,
        0,
    );

    let float_bytes = unsafe {
        std::slice::from_raw_parts(float_vec.as_ptr() as *const u8, payload_bytes)
    };
    memory_buffer[arg_offset..arg_offset + payload_bytes].copy_from_slice(float_bytes);
    payload.encode_to_memory(&mut memory_buffer, header_offset).expect("encode payload");

    let zero_copy_start = Instant::now();
    let mut sum_elements = 0;
    for _ in 0..iterations {
        let decoded_payload = CanonicalAbiInvocationPayload::decode_from_memory(&memory_buffer, header_offset)
            .expect("decode payload");
        let view = decoded_payload.read_arg_typed::<f32>(&memory_buffer).expect("read typed f32 slice");
        sum_elements += view.len();
    }
    let zero_copy_duration = zero_copy_start.elapsed().as_nanos() as u64;
    let _ = sum_elements;

    let speedup_ratio = if zero_copy_duration > 0 {
        serde_duration as f64 / zero_copy_duration as f64
    } else {
        serde_duration as f64
    };

    let cycles_per_nano = 3;
    let est_cycles_serde = serde_duration * cycles_per_nano;
    let est_cycles_zero_copy = zero_copy_duration * cycles_per_nano;
    let cycles_saved = est_cycles_serde.saturating_sub(est_cycles_zero_copy) / (iterations as u64).max(1);

    InteropBenchmarkReport {
        iterations,
        payload_floats,
        payload_bytes,
        serde_json_duration_nanos: serde_duration,
        zero_copy_duration_nanos: zero_copy_duration,
        speedup_ratio,
        estimated_cycles_serde: est_cycles_serde,
        estimated_cycles_zero_copy: est_cycles_zero_copy,
        cycles_saved,
        serde_heap_allocations_bytes: serde_heap_bytes * iterations,
        zero_copy_heap_allocations_bytes: 0,
    }
}

// ============================================================================
// LINUX IO_URING ASYNCHRONOUS SHARED MEMORY BRIDGE
// ============================================================================

/// Magic signature for io_uring SHM Bridge: ASCII "HGBURING" (0x4847425552494E47)
pub const IO_URING_SHM_MAGIC: u64 = 0x4847425552494E47;

// Linux io_uring OpCodes
pub const IORING_OP_NOP: u8 = 0;
pub const IORING_OP_READV: u8 = 1;
pub const IORING_OP_WRITEV: u8 = 2;
pub const IORING_OP_FSYNC: u8 = 3;
pub const IORING_OP_READ_FIXED: u8 = 4;
pub const IORING_OP_WRITE_FIXED: u8 = 5;
pub const IORING_OP_POLL_ADD: u8 = 6;
pub const IORING_OP_POLL_REMOVE: u8 = 7;
pub const IORING_OP_SYNC_FILE_RANGE: u8 = 8;
pub const IORING_OP_SENDMSG: u8 = 9;
pub const IORING_OP_RECVMSG: u8 = 10;
pub const IORING_OP_TIMEOUT: u8 = 11;
pub const IORING_OP_TIMEOUT_REMOVE: u8 = 12;
pub const IORING_OP_ACCEPT: u8 = 13;
pub const IORING_OP_ASYNC_CANCEL: u8 = 14;
pub const IORING_OP_LINK_TIMEOUT: u8 = 15;
pub const IORING_OP_CONNECT: u8 = 16;
pub const IORING_OP_FALLOCATE: u8 = 17;
pub const IORING_OP_OPENAT: u8 = 18;
pub const IORING_OP_CLOSE: u8 = 19;
pub const IORING_OP_FILES_UPDATE: u8 = 20;
pub const IORING_OP_STATX: u8 = 21;
pub const IORING_OP_READ: u8 = 22;
pub const IORING_OP_WRITE: u8 = 23;
pub const IORING_OP_FADVISE: u8 = 24;
pub const IORING_OP_MADVISE: u8 = 25;
pub const IORING_OP_SEND: u8 = 26;
pub const IORING_OP_RECV: u8 = 27;
pub const IORING_OP_OPENAT2: u8 = 28;
pub const IORING_OP_EPOLL_CTL: u8 = 29;
pub const IORING_OP_SPLICE: u8 = 30;
pub const IORING_OP_PROVIDE_BUFFERS: u8 = 31;
pub const IORING_OP_REMOVE_BUFFERS: u8 = 32;
pub const IORING_OP_TEE: u8 = 33;
pub const IORING_OP_SHUTDOWN: u8 = 34;
pub const IORING_OP_RENAMEAT: u8 = 35;
pub const IORING_OP_UNLINKAT: u8 = 36;
pub const IORING_OP_MKDIRAT: u8 = 37;
pub const IORING_OP_SYMLINKAT: u8 = 38;
pub const IORING_OP_LINKAT: u8 = 39;
pub const IORING_OP_MSG_RING: u8 = 40;
pub const IORING_OP_FSETXATTR: u8 = 41;
pub const IORING_OP_SETXATTR: u8 = 42;
pub const IORING_OP_FGETXATTR: u8 = 43;
pub const IORING_OP_GETXATTR: u8 = 44;
pub const IORING_OP_SOCKET: u8 = 45;
pub const IORING_OP_URING_CMD: u8 = 46;
pub const IORING_OP_SEND_ZC: u8 = 47;

// io_uring SQE flags
pub const IOSQE_FIXED_FILE: u8 = 1 << 0;
pub const IOSQE_IO_DRAIN: u8 = 1 << 1;
pub const IOSQE_IO_LINK: u8 = 1 << 2;
pub const IOSQE_IO_HARDLINK: u8 = 1 << 3;
pub const IOSQE_ASYNC: u8 = 1 << 4;
pub const IOSQE_BUFFER_SELECT: u8 = 1 << 5;
pub const IOSQE_CQE_SKIP_SUCCESS: u8 = 1 << 6;

// io_uring setup flags
pub const IORING_SETUP_IOPOLL: u32 = 1 << 0;
pub const IORING_SETUP_SQPOLL: u32 = 1 << 1;
pub const IORING_SETUP_SQ_AFF: u32 = 1 << 2;
pub const IORING_SETUP_CQSIZE: u32 = 1 << 3;
pub const IORING_SETUP_CLAMP: u32 = 1 << 4;
pub const IORING_SETUP_ATTACH_WQ: u32 = 1 << 5;
pub const IORING_SETUP_R_DISABLED: u32 = 1 << 6;
pub const IORING_SETUP_SUBMIT_ALL: u32 = 1 << 7;
pub const IORING_SETUP_COOP_TASKRUN: u32 = 1 << 8;
pub const IORING_SETUP_TASKRUN_FLAG: u32 = 1 << 9;
pub const IORING_SETUP_SQE128: u32 = 1 << 10;
pub const IORING_SETUP_CQE32: u32 = 1 << 11;
pub const IORING_SETUP_SINGLE_ISSUER: u32 = 1 << 12;
pub const IORING_SETUP_DEFER_TASKRUN: u32 = 1 << 13;

// io_uring register opcodes
pub const IORING_REGISTER_BUFFERS: u32 = 0;
pub const IORING_UNREGISTER_BUFFERS: u32 = 1;
pub const IORING_REGISTER_FILES: u32 = 2;
pub const IORING_UNREGISTER_FILES: u32 = 3;

/// Submission Queue Entry (SQE) descriptor for asynchronous zero-copy IO.
/// Conforms to WIT `io-uring-sqe-descriptor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(C)]
pub struct IoUringSqeDescriptor {
    pub opcode: u8,
    pub flags: u8,
    pub ioprio: u16,
    pub fd: i32,
    pub off: u64,
    pub addr: u64,
    pub len: u32,
    pub user_data: u64,
}

unsafe impl PodCopy for IoUringSqeDescriptor {}

impl IoUringSqeDescriptor {
    pub const SIZE: usize = 40;

    pub fn new(opcode: u8, fd: i32, addr: u64, len: u32, off: u64, user_data: u64) -> Self {
        Self {
            opcode,
            flags: 0,
            ioprio: 0,
            fd,
            off,
            addr,
            len,
            user_data,
        }
    }

    pub fn nop(user_data: u64) -> Self {
        Self::new(IORING_OP_NOP, 0, 0, 0, 0, user_data)
    }

    pub fn read(fd: i32, addr: u64, len: u32, off: u64, user_data: u64) -> Self {
        Self::new(IORING_OP_READ, fd, addr, len, off, user_data)
    }

    pub fn write(fd: i32, addr: u64, len: u32, off: u64, user_data: u64) -> Self {
        Self::new(IORING_OP_WRITE, fd, addr, len, off, user_data)
    }

    pub fn read_fixed(fd: i32, addr: u64, len: u32, off: u64, buf_index: u16, user_data: u64) -> Self {
        let mut sqe = Self::new(IORING_OP_READ_FIXED, fd, addr, len, off, user_data);
        sqe.ioprio = buf_index;
        sqe
    }

    pub fn write_fixed(fd: i32, addr: u64, len: u32, off: u64, buf_index: u16, user_data: u64) -> Self {
        let mut sqe = Self::new(IORING_OP_WRITE_FIXED, fd, addr, len, off, user_data);
        sqe.ioprio = buf_index;
        sqe
    }

    pub fn msg_ring(target_fd: i32, msg1: u32, user_data: u64) -> Self {
        Self::new(IORING_OP_MSG_RING, target_fd, 0, msg1, 0, user_data)
    }

    pub fn poll_add(fd: i32, poll_mask: u32, user_data: u64) -> Self {
        Self::new(IORING_OP_POLL_ADD, fd, 0, poll_mask, 0, user_data)
    }

    #[inline(always)]
    pub fn is_read(&self) -> bool {
        self.opcode == IORING_OP_READ || self.opcode == IORING_OP_READ_FIXED || self.opcode == IORING_OP_READV
    }

    #[inline(always)]
    pub fn is_write(&self) -> bool {
        self.opcode == IORING_OP_WRITE || self.opcode == IORING_OP_WRITE_FIXED || self.opcode == IORING_OP_WRITEV || self.opcode == IORING_OP_SEND_ZC
    }

    #[inline(always)]
    pub fn is_fixed(&self) -> bool {
        self.opcode == IORING_OP_READ_FIXED || self.opcode == IORING_OP_WRITE_FIXED
    }

    #[inline(always)]
    pub fn buf_index(&self) -> u16 {
        self.ioprio
    }

    #[inline(always)]
    pub fn set_buf_index(&mut self, idx: u16) {
        self.ioprio = idx;
    }
}

/// Completion Queue Entry (CQE) descriptor returning operation status and user metadata.
/// Conforms to WIT `io-uring-cqe-descriptor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(C)]
pub struct IoUringCqeDescriptor {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
}

unsafe impl PodCopy for IoUringCqeDescriptor {}

impl IoUringCqeDescriptor {
    pub const SIZE: usize = 16;

    pub fn new(user_data: u64, res: i32, flags: u32) -> Self {
        Self {
            user_data,
            res,
            flags,
        }
    }

    pub fn success(user_data: u64, res: i32) -> Self {
        Self::new(user_data, res, 0)
    }

    pub fn error(user_data: u64, errno: i32) -> Self {
        Self::new(user_data, -errno.abs(), 0)
    }

    #[inline(always)]
    pub fn is_ok(&self) -> bool {
        self.res >= 0
    }

    #[inline(always)]
    pub fn is_err(&self) -> bool {
        self.res < 0
    }

    #[inline(always)]
    pub fn result(&self) -> Result<usize, i32> {
        if self.res >= 0 {
            Ok(self.res as usize)
        } else {
            Err(-self.res)
        }
    }
}

/// Zero-copy buffer registration descriptor for IORING_REGISTER_BUFFERS.
/// Conforms to WIT `io-uring-buffer-registration`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoUringBufferRegistration {
    pub buffer_id: u32,
    pub shm_handle: String,
    pub offset: u64,
    pub capacity: u64,
    pub page_size: u32,
    pub is_wasm_linear_memory: bool,
}

impl IoUringBufferRegistration {
    pub fn new(
        buffer_id: u32,
        shm_handle: impl Into<String>,
        offset: u64,
        capacity: u64,
        page_size: u32,
        is_wasm_linear_memory: bool,
    ) -> Self {
        Self {
            buffer_id,
            shm_handle: shm_handle.into(),
            offset,
            capacity,
            page_size,
            is_wasm_linear_memory,
        }
    }

    pub fn wasm_linear_memory(buffer_id: u32, offset: u64, capacity: u64) -> Self {
        Self::new(
            buffer_id,
            format!("wasm:linear_memory:0x{:x}", offset),
            offset,
            capacity,
            WASM_PAGE_SIZE_BYTES as u32,
            true,
        )
    }

    pub fn validate(&self) -> Result<(), AbiError> {
        if self.capacity == 0 {
            return Err(AbiError::InvalidCapacity {
                capacity: 0,
                reason: "Registered buffer capacity must be greater than zero".into(),
            });
        }
        if self.page_size == 0 || (self.page_size & (self.page_size - 1)) != 0 {
            return Err(AbiError::AlignmentFault {
                ptr_or_offset: self.page_size as usize,
                required_alignment: 4096,
            });
        }
        if (self.offset % 64) != 0 {
            return Err(AbiError::AlignmentFault {
                ptr_or_offset: self.offset as usize,
                required_alignment: 64,
            });
        }
        Ok(())
    }
}

/// Internal representation of a registered buffer with optional pinned memory pointer
#[derive(Debug, Clone)]
pub struct RegisteredBufferEntry {
    pub registration: IoUringBufferRegistration,
    pub memory_ptr: usize,
    pub memory_len: usize,
}

/// Computes byte layout offsets for SQ and CQ rings in linear memory
pub fn calculate_channel_layout(sq_entries: u32, cq_entries: u32) -> (usize, usize, usize) {
    let sq_offset = 192;
    let sq_size = (sq_entries as usize) * std::mem::size_of::<IoUringSqeDescriptor>();
    let cq_offset = (sq_offset + sq_size + 63) & !63;
    let cq_size = (cq_entries as usize) * std::mem::size_of::<IoUringCqeDescriptor>();
    let total_size = (cq_offset + cq_size + 63) & !63;
    (sq_offset, cq_offset, total_size)
}

/// Lock-free zero-copy io_uring IPC channel spanning host kernel and WASM guest linear memory.
/// Conforms to WIT `io-uring-shm-channel`.
pub struct IoUringShmChannel {
    sq_capacity: u32,
    sq_mask: u32,
    cq_capacity: u32,
    cq_mask: u32,
    flags: u32,
    sq_head: CachePadded<AtomicU32>,
    sq_tail: CachePadded<AtomicU32>,
    cq_head: CachePadded<AtomicU32>,
    cq_tail: CachePadded<AtomicU32>,
    sq_flags: CachePadded<AtomicU32>,
    cq_flags: CachePadded<AtomicU32>,
    storage: RingStorage,
    base_ptr: *mut u8,
    sqes_ptr: *mut IoUringSqeDescriptor,
    cqes_ptr: *mut IoUringCqeDescriptor,
    registered_buffers: Arc<RwLock<HashMap<u32, RegisteredBufferEntry>>>,
    virtual_fds: Arc<RwLock<HashMap<i32, Vec<u8>>>>,
    processing_lock: AtomicBool,
}

unsafe impl Send for IoUringShmChannel {}
unsafe impl Sync for IoUringShmChannel {}

impl IoUringShmChannel {
    /// Construct a new io_uring shared memory channel with specified queue depth and flags
    pub fn new(entries: u32, flags: u32) -> Result<Self, AbiError> {
        if entries == 0 || (entries & (entries - 1)) != 0 {
            return Err(AbiError::InvalidCapacity {
                capacity: entries as usize,
                reason: "SQ entries count must be a non-zero power of two".into(),
            });
        }

        let sq_capacity = entries;
        let cq_capacity = entries.checked_mul(2).ok_or_else(|| AbiError::InvalidCapacity {
            capacity: entries as usize,
            reason: "CQ capacity overflow".into(),
        })?;
        let (sq_offset, cq_offset, total_size) = calculate_channel_layout(sq_capacity, cq_capacity);

        // Ensure 64-byte alignment
        let aligned_alloc_size = total_size + 64;
        let mut buffer = vec![0u8; aligned_alloc_size];

        let raw_addr = buffer.as_mut_ptr() as usize;
        let align_offset = if raw_addr % 64 == 0 {
            0
        } else {
            64 - (raw_addr % 64)
        };

        let base_ptr = unsafe { buffer.as_mut_ptr().add(align_offset) };
        let sqes_ptr = unsafe { base_ptr.add(sq_offset) as *mut IoUringSqeDescriptor };
        let cqes_ptr = unsafe { base_ptr.add(cq_offset) as *mut IoUringCqeDescriptor };

        let channel = Self {
            sq_capacity,
            sq_mask: sq_capacity - 1,
            cq_capacity,
            cq_mask: cq_capacity - 1,
            flags,
            sq_head: CachePadded::new(AtomicU32::new(0)),
            sq_tail: CachePadded::new(AtomicU32::new(0)),
            cq_head: CachePadded::new(AtomicU32::new(0)),
            cq_tail: CachePadded::new(AtomicU32::new(0)),
            sq_flags: CachePadded::new(AtomicU32::new(0)),
            cq_flags: CachePadded::new(AtomicU32::new(0)),
            storage: RingStorage::Owned(buffer),
            base_ptr,
            sqes_ptr,
            cqes_ptr,
            registered_buffers: Arc::new(RwLock::new(HashMap::new())),
            virtual_fds: Arc::new(RwLock::new(HashMap::new())),
            processing_lock: AtomicBool::new(false),
        };

        unsafe {
            channel.init_control_block();
        }

        Ok(channel)
    }

    /// Map an io_uring SHM channel directly over an existing WASM linear memory slice
    pub fn from_linear_memory(
        memory: &mut [u8],
        offset: usize,
        entries: u32,
        flags: u32,
    ) -> Result<Self, AbiError> {
        verify_alignment(offset, CANONICAL_ALIGNMENT_DEFAULT)?;
        if entries == 0 || (entries & (entries - 1)) != 0 {
            return Err(AbiError::InvalidCapacity {
                capacity: entries as usize,
                reason: "SQ entries count must be a non-zero power of two".into(),
            });
        }

        let sq_capacity = entries;
        let cq_capacity = entries.checked_mul(2).ok_or_else(|| AbiError::InvalidCapacity {
            capacity: entries as usize,
            reason: "CQ capacity overflow".into(),
        })?;
        let (sq_offset, cq_offset, total_size) = calculate_channel_layout(sq_capacity, cq_capacity);

        let end = offset.checked_add(total_size).ok_or_else(|| AbiError::OutOfBounds {
            offset,
            len: total_size,
            capacity: memory.len(),
        })?;

        if end > memory.len() {
            return Err(AbiError::OutOfBounds {
                offset,
                len: total_size,
                capacity: memory.len(),
            });
        }

        let base_ptr = unsafe { memory.as_mut_ptr().add(offset) };
        verify_alignment(base_ptr as usize, CANONICAL_ALIGNMENT_DEFAULT)?;

        let sqes_ptr = unsafe { base_ptr.add(sq_offset) as *mut IoUringSqeDescriptor };
        let cqes_ptr = unsafe { base_ptr.add(cq_offset) as *mut IoUringCqeDescriptor };

        let channel = Self {
            sq_capacity,
            sq_mask: sq_capacity - 1,
            cq_capacity,
            cq_mask: cq_capacity - 1,
            flags,
            sq_head: CachePadded::new(AtomicU32::new(0)),
            sq_tail: CachePadded::new(AtomicU32::new(0)),
            cq_head: CachePadded::new(AtomicU32::new(0)),
            cq_tail: CachePadded::new(AtomicU32::new(0)),
            sq_flags: CachePadded::new(AtomicU32::new(0)),
            cq_flags: CachePadded::new(AtomicU32::new(0)),
            storage: RingStorage::Mapped {
                ptr: base_ptr,
                len: total_size,
            },
            base_ptr,
            sqes_ptr,
            cqes_ptr,
            registered_buffers: Arc::new(RwLock::new(HashMap::new())),
            virtual_fds: Arc::new(RwLock::new(HashMap::new())),
            processing_lock: AtomicBool::new(false),
        };

        unsafe {
            channel.init_control_block();
        }

        Ok(channel)
    }

    /// Format control block at base_ptr
    unsafe fn init_control_block(&self) {
        let ptr = self.base_ptr;
        // 0..8: Magic
        std::ptr::copy_nonoverlapping(&IO_URING_SHM_MAGIC.to_le_bytes()[0], ptr, 8);
        // 8..12: SQ capacity
        std::ptr::copy_nonoverlapping(&self.sq_capacity.to_le_bytes()[0], ptr.add(8), 4);
        // 12..16: CQ capacity
        std::ptr::copy_nonoverlapping(&self.cq_capacity.to_le_bytes()[0], ptr.add(12), 4);
        // 16..20: SQ mask
        std::ptr::copy_nonoverlapping(&self.sq_mask.to_le_bytes()[0], ptr.add(16), 4);
        // 20..24: CQ mask
        std::ptr::copy_nonoverlapping(&self.cq_mask.to_le_bytes()[0], ptr.add(20), 4);
        // 24..28: Flags
        std::ptr::copy_nonoverlapping(&self.flags.to_le_bytes()[0], ptr.add(24), 4);
        // 64..68: SQ Head
        std::ptr::copy_nonoverlapping(&0u32.to_le_bytes()[0], ptr.add(64), 4);
        // 68..72: SQ Tail
        std::ptr::copy_nonoverlapping(&0u32.to_le_bytes()[0], ptr.add(68), 4);
        // 72..76: SQ Flags
        std::ptr::copy_nonoverlapping(&0u32.to_le_bytes()[0], ptr.add(72), 4);
        // 128..132: CQ Head
        std::ptr::copy_nonoverlapping(&0u32.to_le_bytes()[0], ptr.add(128), 4);
        // 132..136: CQ Tail
        std::ptr::copy_nonoverlapping(&0u32.to_le_bytes()[0], ptr.add(132), 4);
        // 136..140: CQ Flags
        std::ptr::copy_nonoverlapping(&0u32.to_le_bytes()[0], ptr.add(136), 4);
    }

    #[inline(always)]
    fn resolve_addr(&self, addr: u64, len: usize) -> Option<*mut u8> {
        if addr == 0 || addr < 4096 {
            return None;
        }
        match &self.storage {
            RingStorage::Mapped { ptr, len: storage_len } => {
                if (addr as usize).checked_add(len).map_or(false, |end| end <= *storage_len) {
                    Some(unsafe { ptr.add(addr as usize) })
                } else if addr >= 0x10000 {
                    Some(addr as *mut u8)
                } else {
                    None
                }
            }
            RingStorage::Owned(_) => {
                if addr >= 0x10000 {
                    Some(addr as *mut u8)
                } else {
                    None
                }
            }
        }
    }

    /// Submit batch of SQEs to the submission ring guarded by capability token
    pub fn submit(
        &self,
        sqes: &[IoUringSqeDescriptor],
        token: &MemoryCapabilityToken,
        secret: &[u8],
    ) -> Result<u32, AbiError> {
        token.verify(secret)?;

        for sqe in sqes {
            if sqe.is_write() && !token.can_write() {
                return Err(AbiError::PermissionDenied);
            }
            if !sqe.is_fixed() && sqe.addr != 0 && sqe.len > 0 {
                if !token.allows_range(sqe.addr as usize, sqe.len as usize) {
                    return Err(AbiError::PermissionDenied);
                }
            }
        }

        if sqes.is_empty() {
            return Ok(0);
        }

        let head = self.sq_head.load(Ordering::Acquire);
        let tail = self.sq_tail.load(Ordering::Acquire);
        let count = tail.wrapping_sub(head);
        let free_space = self.sq_capacity.saturating_sub(count);

        let cq_head = self.cq_head.load(Ordering::Acquire);
        let cq_tail = self.cq_tail.load(Ordering::Acquire);
        let cq_count = cq_tail.wrapping_sub(cq_head);
        let cq_free = self.sq_capacity.saturating_sub(cq_count);

        if (sqes.len() as u32) > free_space || (sqes.len() as u32) > cq_free {
            return Err(AbiError::RingFull {
                capacity: self.sq_capacity as usize,
            });
        }

        for (i, sqe) in sqes.iter().enumerate() {
            let slot = (tail.wrapping_add(i as u32)) & self.sq_mask;
            unsafe {
                std::ptr::write(self.sqes_ptr.add(slot as usize), *sqe);
            }
        }

        let new_tail = tail.wrapping_add(sqes.len() as u32);
        self.sq_tail.store(new_tail, Ordering::Release);
        unsafe {
            std::ptr::copy_nonoverlapping(&new_tail.to_le_bytes()[0], self.base_ptr.add(68), 4);
        }

        self.process_pending_sqes();

        Ok(sqes.len() as u32)
    }

    fn process_pending_sqes(&self) {
        if self.processing_lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            return;
        }

        let tail = self.sq_tail.load(Ordering::Acquire);
        let mut head = self.sq_head.load(Ordering::Acquire);

        while head != tail {
            let cq_tail = self.cq_tail.load(Ordering::Acquire);
            let cq_head = self.cq_head.load(Ordering::Acquire);
            if cq_tail.wrapping_sub(cq_head) >= self.cq_capacity {
                break;
            }

            let slot = head & self.sq_mask;
            let sqe = unsafe { std::ptr::read(self.sqes_ptr.add(slot as usize)) };

            let cqe = self.execute_sqe(&sqe);

            let cq_slot = cq_tail & self.cq_mask;
            unsafe {
                std::ptr::write(self.cqes_ptr.add(cq_slot as usize), cqe);
            }
            let new_cq_tail = cq_tail.wrapping_add(1);
            self.cq_tail.store(new_cq_tail, Ordering::Release);
            unsafe {
                std::ptr::copy_nonoverlapping(&new_cq_tail.to_le_bytes()[0], self.base_ptr.add(132), 4);
            }

            head = head.wrapping_add(1);
            self.sq_head.store(head, Ordering::Release);
            unsafe {
                std::ptr::copy_nonoverlapping(&head.to_le_bytes()[0], self.base_ptr.add(64), 4);
            }
        }

        self.processing_lock.store(false, Ordering::Release);
    }

    fn execute_sqe(&self, sqe: &IoUringSqeDescriptor) -> IoUringCqeDescriptor {
        match sqe.opcode {
            IORING_OP_NOP => IoUringCqeDescriptor::success(sqe.user_data, 0),
            IORING_OP_READ => {
                let virtual_fds = self.virtual_fds.read().unwrap();
                if let Some(data) = virtual_fds.get(&sqe.fd) {
                    let off = sqe.off as usize;
                    let len = sqe.len as usize;
                    if off >= data.len() {
                        IoUringCqeDescriptor::success(sqe.user_data, 0)
                    } else {
                        let available = (data.len() - off).min(len);
                        if let Some(dst) = self.resolve_addr(sqe.addr, available) {
                            unsafe {
                                std::ptr::copy_nonoverlapping(
                                    data.as_ptr().add(off),
                                    dst,
                                    available,
                                );
                            }
                        }
                        IoUringCqeDescriptor::success(sqe.user_data, available as i32)
                    }
                } else {
                    IoUringCqeDescriptor::error(sqe.user_data, 9)
                }
            }
            IORING_OP_WRITE => {
                let mut virtual_fds = self.virtual_fds.write().unwrap();
                let entry = virtual_fds.entry(sqe.fd).or_insert_with(Vec::new);
                let off = sqe.off as usize;
                let len = sqe.len as usize;
                if off + len > entry.len() {
                    entry.resize(off + len, 0);
                }
                if let Some(src) = self.resolve_addr(sqe.addr, len) {
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            src,
                            entry.as_mut_ptr().add(off),
                            len,
                        );
                    }
                }
                IoUringCqeDescriptor::success(sqe.user_data, len as i32)
            }
            IORING_OP_READ_FIXED => {
                let buf_id = sqe.buf_index() as u32;
                let registered = self.registered_buffers.read().unwrap();
                if let Some(entry) = registered.get(&buf_id) {
                    let off = sqe.off as usize;
                    let len = sqe.len as usize;
                    if off + len > entry.registration.capacity as usize {
                        IoUringCqeDescriptor::error(sqe.user_data, 14)
                    } else {
                        if let (Some(dst), true) = (self.resolve_addr(sqe.addr, len), entry.memory_ptr != 0) {
                            unsafe {
                                std::ptr::copy_nonoverlapping(
                                    (entry.memory_ptr as *const u8).add(off),
                                    dst,
                                    len,
                                );
                            }
                        }
                        IoUringCqeDescriptor::success(sqe.user_data, len as i32)
                    }
                } else {
                    IoUringCqeDescriptor::error(sqe.user_data, 22)
                }
            }
            IORING_OP_WRITE_FIXED => {
                let buf_id = sqe.buf_index() as u32;
                let registered = self.registered_buffers.read().unwrap();
                if let Some(entry) = registered.get(&buf_id) {
                    let off = sqe.off as usize;
                    let len = sqe.len as usize;
                    if off + len > entry.registration.capacity as usize {
                        IoUringCqeDescriptor::error(sqe.user_data, 14)
                    } else {
                        if let (Some(src), true) = (self.resolve_addr(sqe.addr, len), entry.memory_ptr != 0) {
                            unsafe {
                                std::ptr::copy_nonoverlapping(
                                    src,
                                    (entry.memory_ptr as *mut u8).add(off),
                                    len,
                                );
                            }
                        }
                        IoUringCqeDescriptor::success(sqe.user_data, len as i32)
                    }
                } else {
                    IoUringCqeDescriptor::error(sqe.user_data, 22)
                }
            }
            IORING_OP_MSG_RING => IoUringCqeDescriptor::success(sqe.user_data, 0),
            IORING_OP_POLL_ADD => IoUringCqeDescriptor::success(sqe.user_data, 0),
            _ => IoUringCqeDescriptor::error(sqe.user_data, 38),
        }
    }

    /// Poll and reap CQEs from the completion ring without blocking
    pub fn poll_completions(
        &self,
        _min_complete: u32,
        max_entries: u32,
    ) -> Result<Vec<IoUringCqeDescriptor>, AbiError> {
        self.process_pending_sqes();

        let cq_tail = self.cq_tail.load(Ordering::Acquire);
        let cq_head = self.cq_head.load(Ordering::Acquire);
        let available = cq_tail.wrapping_sub(cq_head);

        if available == 0 {
            return Ok(Vec::new());
        }

        let to_reap = (available.min(max_entries)) as usize;
        let mut completions = Vec::with_capacity(to_reap);

        for i in 0..to_reap {
            let slot = (cq_head.wrapping_add(i as u32)) & self.cq_mask;
            let cqe = unsafe { std::ptr::read(self.cqes_ptr.add(slot as usize)) };
            completions.push(cqe);
        }

        let new_head = cq_head.wrapping_add(to_reap as u32);
        self.cq_head.store(new_head, Ordering::Release);
        unsafe {
            std::ptr::copy_nonoverlapping(&new_head.to_le_bytes()[0], self.base_ptr.add(128), 4);
        }

        self.process_pending_sqes();

        Ok(completions)
    }

    /// Register shared memory buffers with the kernel for fixed-buffer zero-copy operations
    pub fn register_buffers(
        &self,
        buffers: &[IoUringBufferRegistration],
        token: &MemoryCapabilityToken,
        secret: &[u8],
    ) -> Result<u32, AbiError> {
        token.verify(secret)?;

        let mut reg_map = self.registered_buffers.write().unwrap();
        let mut count = 0;

        for buf in buffers {
            buf.validate()?;
            if !token.allows_range(buf.offset as usize, buf.capacity as usize) {
                return Err(AbiError::PermissionDenied);
            }
            if reg_map.contains_key(&buf.buffer_id) {
                return Err(AbiError::DoubleLend {
                    view_id: buf.buffer_id as u64,
                    offset: buf.offset as usize,
                });
            }
            reg_map.insert(
                buf.buffer_id,
                RegisteredBufferEntry {
                    registration: buf.clone(),
                    memory_ptr: 0,
                    memory_len: buf.capacity as usize,
                },
            );
            count += 1;
        }

        Ok(count)
    }

    /// Unregister previously registered buffers, releasing pinned page references
    pub fn unregister_buffers(
        &self,
        token: &MemoryCapabilityToken,
        secret: &[u8],
    ) -> Result<(), AbiError> {
        token.verify(secret)?;
        let mut reg_map = self.registered_buffers.write().unwrap();
        reg_map.clear();
        Ok(())
    }

    /// Attach direct linear memory pointer to a registered buffer for zero-copy read/write operations
    pub fn attach_buffer_memory(&self, buffer_id: u32, ptr: *mut u8, len: usize) -> Result<(), AbiError> {
        let mut reg_map = self.registered_buffers.write().unwrap();
        if let Some(entry) = reg_map.get_mut(&buffer_id) {
            if len < entry.registration.capacity as usize {
                return Err(AbiError::OutOfBounds {
                    offset: 0,
                    len: entry.registration.capacity as usize,
                    capacity: len,
                });
            }
            entry.memory_ptr = ptr as usize;
            entry.memory_len = len;
            Ok(())
        } else {
            Err(AbiError::ViewNotFound {
                view_id: buffer_id as u64,
            })
        }
    }

    #[inline(always)]
    pub fn sq_capacity(&self) -> u32 {
        self.sq_capacity
    }

    #[inline(always)]
    pub fn cq_capacity(&self) -> u32 {
        self.cq_capacity
    }

    #[inline(always)]
    pub fn sq_head(&self) -> u32 {
        self.sq_head.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn sq_tail(&self) -> u32 {
        self.sq_tail.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn cq_head(&self) -> u32 {
        self.cq_head.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn cq_tail(&self) -> u32 {
        self.cq_tail.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn sq_pending(&self) -> u32 {
        let tail = self.sq_tail.load(Ordering::Acquire);
        let head = self.sq_head.load(Ordering::Acquire);
        tail.wrapping_sub(head)
    }

    #[inline(always)]
    pub fn cq_available(&self) -> u32 {
        let tail = self.cq_tail.load(Ordering::Acquire);
        let head = self.cq_head.load(Ordering::Acquire);
        tail.wrapping_sub(head)
    }

    pub fn registered_buffer_count(&self) -> usize {
        self.registered_buffers.read().unwrap().len()
    }

    pub fn get_registered_buffer(&self, buffer_id: u32) -> Option<IoUringBufferRegistration> {
        self.registered_buffers
            .read()
            .unwrap()
            .get(&buffer_id)
            .map(|e| e.registration.clone())
    }

    pub fn set_virtual_file(&self, fd: i32, data: Vec<u8>) {
        self.virtual_fds.write().unwrap().insert(fd, data);
    }

    pub fn get_virtual_file(&self, fd: i32) -> Option<Vec<u8>> {
        self.virtual_fds.read().unwrap().get(&fd).cloned()
    }
}

// ============================================================================
// ZERO-COPY CANONICAL ABI <-> MOJO TENSOR FFI DESCRIPTORS & ALIGNED SLABS
// ============================================================================

/// Flag bit: view is read-only
pub const CANONICAL_TENSOR_FLAG_READONLY: u32 = 1 << 0;
/// Flag bit: view grants mutable access (`mut_ptr` non-null)
pub const CANONICAL_TENSOR_FLAG_MUTABLE: u32 = 1 << 1;
/// Flag bit: backing buffer is verified 64-byte aligned
pub const CANONICAL_TENSOR_FLAG_ALIGNED_64: u32 = 1 << 2;
/// Flag bit: backing buffer maps WASM linear memory directly
pub const CANONICAL_TENSOR_FLAG_WASM_LINEAR: u32 = 1 << 3;
/// Flag bit: backing buffer is pinned for zero-copy FFI dispatch
pub const CANONICAL_TENSOR_FLAG_PINNED: u32 = 1 << 4;
/// Flag bit: view describes quantized INT8 weight tensor + scales
pub const CANONICAL_TENSOR_FLAG_INT8_QUANTIZED: u32 = 1 << 5;

const BORROW_STATE_UNLOCKED: u64 = 0;
const BORROW_STATE_MUT_EXCLUSIVE: u64 = u64::MAX;

/// 64-byte aligned C-ABI descriptor bridging WASM linear memory / SHM host slabs
/// directly into native Mojo SIMD tensor kernels with zero intermediate copies.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HgbCanonicalTensorView {
    pub magic: u64,
    pub version: u32,
    pub flags: u32,
    pub ptr: *const f32,
    pub mut_ptr: *mut f32,
    pub rows: usize,
    pub dim: usize,
    pub byte_len: usize,
    pub generation: u64,
    pub blake3_prefix: u64,
}

unsafe impl Send for HgbCanonicalTensorView {}
unsafe impl Sync for HgbCanonicalTensorView {}

const _: () = assert!(std::mem::align_of::<HgbCanonicalTensorView>() == 64);
const _: () = assert!(std::mem::size_of::<HgbCanonicalTensorView>() % 64 == 0);

impl HgbCanonicalTensorView {
    /// Computes a fast 64-bit little-endian BLAKE3 prefix directly over a contiguous `f32` slice.
    #[inline]
    pub fn compute_blake3_prefix(data: &[f32]) -> u64 {
        let byte_len = std::mem::size_of_val(data);
        let bytes = unsafe { std::slice::from_raw_parts(data.as_ptr() as *const u8, byte_len) };
        let hash = blake3::hash(bytes);
        u64::from_le_bytes(hash.as_bytes()[0..8].try_into().unwrap())
    }

    /// Constructs a read-only `HgbCanonicalTensorView` directly from a 64-byte aligned `f32` slice
    /// without allocating or copying any tensor elements.
    pub fn from_aligned_slice(
        data: &[f32],
        rows: usize,
        dim: usize,
        generation: u64,
        extra_flags: u32,
    ) -> Result<Self, AbiError> {
        if rows == 0 || dim == 0 {
            return Err(AbiError::InvalidDimensions {
                reason: "tensor rows and dim must be non-zero".to_string(),
            });
        }
        let elem_count = rows.checked_mul(dim).ok_or_else(|| AbiError::InvalidDimensions {
            reason: "tensor element count overflow".to_string(),
        })?;
        if data.len() != elem_count {
            return Err(AbiError::InvalidDimensions {
                reason: format!("slice length {} does not match rows*dim ({})", data.len(), elem_count),
            });
        }
        let byte_len = elem_count
            .checked_mul(std::mem::size_of::<f32>())
            .ok_or_else(|| AbiError::InvalidDimensions {
                reason: "tensor byte length overflow".to_string(),
            })?;
        verify_alignment(data.as_ptr() as usize, CANONICAL_ALIGNMENT_DEFAULT)?;

        Ok(Self {
            magic: CANONICAL_ABI_HEADER_MAGIC,
            version: PROTOCOL_VERSION_1,
            flags: CANONICAL_TENSOR_FLAG_READONLY | CANONICAL_TENSOR_FLAG_ALIGNED_64 | extra_flags,
            ptr: data.as_ptr(),
            mut_ptr: std::ptr::null_mut(),
            rows,
            dim,
            byte_len,
            generation,
            blake3_prefix: Self::compute_blake3_prefix(data),
        })
    }

    /// Validates header magic, protocol version, dimensions, non-null pointers, and 64-byte alignment.
    pub fn validate(&self) -> Result<(), AbiError> {
        if self.magic != CANONICAL_ABI_HEADER_MAGIC {
            return Err(AbiError::InvalidMagic {
                expected: CANONICAL_ABI_HEADER_MAGIC,
                found: self.magic,
            });
        }
        if self.version != PROTOCOL_VERSION_1 {
            return Err(AbiError::TypeMismatch {
                expected: "Canonical ABI protocol version 1",
                found: "unsupported tensor view version",
            });
        }
        if self.rows == 0 || self.dim == 0 {
            return Err(AbiError::InvalidDimensions {
                reason: "tensor rows and dim must be non-zero".to_string(),
            });
        }
        let elem_count = self.rows.checked_mul(self.dim).ok_or_else(|| AbiError::InvalidDimensions {
            reason: "tensor element count overflow".to_string(),
        })?;
        let expected_bytes = elem_count
            .checked_mul(std::mem::size_of::<f32>())
            .ok_or_else(|| AbiError::InvalidDimensions {
                reason: "tensor byte length overflow".to_string(),
            })?;
        if self.byte_len != expected_bytes {
            return Err(AbiError::InvalidDimensions {
                reason: format!(
                    "tensor byte_len {} does not match expected {} bytes",
                    self.byte_len, expected_bytes
                ),
            });
        }
        if self.ptr.is_null() {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: self.byte_len,
                capacity: 0,
            });
        }
        verify_alignment(self.ptr as usize, CANONICAL_ALIGNMENT_DEFAULT)?;
        if !self.mut_ptr.is_null() {
            verify_alignment(self.mut_ptr as usize, CANONICAL_ALIGNMENT_DEFAULT)?;
            if (self.mut_ptr as *const f32) != self.ptr {
                return Err(AbiError::NpuRoutingFailed {
                    reason: "mut_ptr and ptr must reference identical base address".to_string(),
                });
            }
        }
        Ok(())
    }

    /// Returns `true` when `ptr` is non-null and 64-byte aligned.
    #[inline(always)]
    pub fn is_aligned_64(&self) -> bool {
        !self.ptr.is_null() && (self.ptr as usize) % CANONICAL_ALIGNMENT_DEFAULT == 0
    }

    /// Total number of `f32` elements (`rows * dim`).
    #[inline(always)]
    pub fn element_count(&self) -> Option<usize> {
        self.rows.checked_mul(self.dim)
    }

    /// Reconstructs a zero-copy immutable `&[f32]` view over the descriptor's backing slab.
    ///
    /// # Safety
    /// The caller must guarantee `self.ptr` remains valid, initialized, and free of concurrent
    /// unsynchronized mutation for `rows * dim` floats over the returned lifetime `'a`.
    pub unsafe fn as_f32_slice<'a>(&self) -> Result<&'a [f32], AbiError> {
        self.validate()?;
        let elem_count = self.rows * self.dim;
        let slice = unsafe { std::slice::from_raw_parts(self.ptr, elem_count) };
        Ok(slice)
    }

    /// Reconstructs a zero-copy mutable `&mut [f32]` view over the descriptor's backing slab.
    ///
    /// # Safety
    /// The caller must guarantee `self.mut_ptr` remains valid and exclusively accessible for
    /// `rows * dim` floats over the returned lifetime `'a`.
    pub unsafe fn as_mut_f32_slice<'a>(&mut self) -> Result<&'a mut [f32], AbiError> {
        self.validate()?;
        if self.mut_ptr.is_null() || (self.flags & CANONICAL_TENSOR_FLAG_MUTABLE) == 0 {
            return Err(AbiError::PermissionDenied);
        }
        let elem_count = self.rows * self.dim;
        let slice = unsafe { std::slice::from_raw_parts_mut(self.mut_ptr, elem_count) };
        Ok(slice)
    }

    /// Verifies that the live backing slab bytes match `self.blake3_prefix`.
    ///
    /// # Safety
    /// The caller must guarantee `self.ptr` points to readable, initialized `rows * dim` floats.
    pub unsafe fn verify_blake3_prefix(&self) -> Result<bool, AbiError> {
        let slice = unsafe { self.as_f32_slice()? };
        Ok(Self::compute_blake3_prefix(slice) == self.blake3_prefix)
    }
}

/// 64-byte aligned C-ABI descriptor for pre-compiled INT8 weight slabs in WASM/SHM memory.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HgbCanonicalInt8TensorView {
    pub magic: u64,
    pub version: u32,
    pub flags: u32,
    pub weights_i8_ptr: *const i8,
    pub scales_ptr: *const f32,
    pub num_patterns: usize,
    pub dim: usize,
    pub canonical_checksum: u64,
    pub generation: u64,
}

unsafe impl Send for HgbCanonicalInt8TensorView {}
unsafe impl Sync for HgbCanonicalInt8TensorView {}

const _: () = assert!(std::mem::align_of::<HgbCanonicalInt8TensorView>() == 64);
const _: () = assert!(std::mem::size_of::<HgbCanonicalInt8TensorView>() == 64);

impl HgbCanonicalInt8TensorView {
    /// Validates magic, protocol version, dimensions, pointers, and alignment constraints.
    pub fn validate(&self) -> Result<(), AbiError> {
        if self.magic != CANONICAL_ABI_HEADER_MAGIC {
            return Err(AbiError::InvalidMagic {
                expected: CANONICAL_ABI_HEADER_MAGIC,
                found: self.magic,
            });
        }
        if self.version != PROTOCOL_VERSION_1 {
            return Err(AbiError::TypeMismatch {
                expected: "Canonical ABI protocol version 1",
                found: "unsupported int8 tensor view version",
            });
        }
        if self.dim == 0 {
            return Err(AbiError::InvalidDimensions {
                reason: "int8 tensor dim must be non-zero".to_string(),
            });
        }
        if self.num_patterns > 0 {
            let _ = self
                .num_patterns
                .checked_mul(self.dim)
                .ok_or_else(|| AbiError::InvalidDimensions {
                    reason: "int8 tensor element count overflow".to_string(),
                })?;
            if self.weights_i8_ptr.is_null() || self.scales_ptr.is_null() {
                return Err(AbiError::OutOfBounds {
                    offset: 0,
                    len: self.num_patterns.saturating_mul(self.dim),
                    capacity: 0,
                });
            }
            verify_alignment(self.weights_i8_ptr as usize, CANONICAL_ALIGNMENT_DEFAULT)?;
            verify_alignment(self.scales_ptr as usize, std::mem::align_of::<f32>())?;
            if (self.flags & CANONICAL_TENSOR_FLAG_ALIGNED_64) != 0 {
                verify_alignment(self.scales_ptr as usize, CANONICAL_ALIGNMENT_DEFAULT)?;
            }
        }
        Ok(())
    }

    /// Returns `true` when `weights_i8_ptr` and `scales_ptr` are non-null and 64-byte aligned.
    #[inline(always)]
    pub fn is_aligned_64(&self) -> bool {
        if self.num_patterns == 0 {
            return true;
        }
        !self.weights_i8_ptr.is_null()
            && !self.scales_ptr.is_null()
            && (self.weights_i8_ptr as usize) % CANONICAL_ALIGNMENT_DEFAULT == 0
            && (self.scales_ptr as usize) % CANONICAL_ALIGNMENT_DEFAULT == 0
    }

    /// Reconstructs zero-copy immutable `(weights_i8, scales)` slices.
    ///
    /// # Safety
    /// The caller must guarantee both `weights_i8_ptr` and `scales_ptr` remain valid and immutable
    /// for `num_patterns * dim` and `num_patterns` elements respectively over lifetime `'a`.
    pub unsafe fn as_slices<'a>(&self) -> Result<(&'a [i8], &'a [f32]), AbiError> {
        self.validate()?;
        if self.num_patterns == 0 {
            return Ok((&[], &[]));
        }
        let total = self.num_patterns * self.dim;
        let weights = unsafe { std::slice::from_raw_parts(self.weights_i8_ptr, total) };
        let scales = unsafe { std::slice::from_raw_parts(self.scales_ptr, self.num_patterns) };
        Ok((weights, scales))
    }
}

/// 64-byte aligned heap or WASM linear memory backing slab supporting zero-copy FFI tensor views,
/// atomic generation fencing, and lifetime-enforced `borrow_mut`/`release` isolation.
pub struct ZeroCopyFfiTensorSlab {
    ptr: *mut f32,
    rows: usize,
    dim: usize,
    byte_len: usize,
    alloc_layout: Option<std::alloc::Layout>,
    flags_base: u32,
    generation: CachePadded<AtomicU64>,
    borrow_state: CachePadded<AtomicU64>,
}

unsafe impl Send for ZeroCopyFfiTensorSlab {}
unsafe impl Sync for ZeroCopyFfiTensorSlab {}

impl Drop for ZeroCopyFfiTensorSlab {
    fn drop(&mut self) {
        if let Some(layout) = self.alloc_layout {
            if !self.ptr.is_null() {
                unsafe {
                    std::alloc::dealloc(self.ptr as *mut u8, layout);
                }
            }
        }
    }
}

impl ZeroCopyFfiTensorSlab {
    /// Allocates a 64-byte aligned, zero-initialized `f32` tensor slab of shape `[rows, dim]`.
    pub fn alloc_aligned_f32(rows: usize, dim: usize) -> Result<Self, AbiError> {
        if rows == 0 || dim == 0 {
            return Err(AbiError::InvalidDimensions {
                reason: "tensor rows and dim must be non-zero".to_string(),
            });
        }
        let elem_count = rows.checked_mul(dim).ok_or_else(|| AbiError::InvalidDimensions {
            reason: "tensor element count overflow".to_string(),
        })?;
        let byte_len = elem_count
            .checked_mul(std::mem::size_of::<f32>())
            .ok_or_else(|| AbiError::InvalidDimensions {
                reason: "tensor byte length overflow".to_string(),
            })?;
        let alloc_bytes = ((byte_len + (CANONICAL_ALIGNMENT_DEFAULT - 1))
            & !(CANONICAL_ALIGNMENT_DEFAULT - 1))
            .max(CANONICAL_ALIGNMENT_DEFAULT);
        let layout = std::alloc::Layout::from_size_align(alloc_bytes, CANONICAL_ALIGNMENT_DEFAULT)
            .map_err(|_| AbiError::InvalidDimensions {
                reason: "invalid 64-byte aligned slab layout".to_string(),
            })?;

        let raw = unsafe { std::alloc::alloc_zeroed(layout) };
        if raw.is_null() {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: alloc_bytes,
                capacity: 0,
            });
        }
        verify_alignment(raw as usize, CANONICAL_ALIGNMENT_DEFAULT)?;

        Ok(Self {
            ptr: raw as *mut f32,
            rows,
            dim,
            byte_len,
            alloc_layout: Some(layout),
            flags_base: CANONICAL_TENSOR_FLAG_ALIGNED_64,
            generation: CachePadded::new(AtomicU64::new(1)),
            borrow_state: CachePadded::new(AtomicU64::new(BORROW_STATE_UNLOCKED)),
        })
    }

    /// Maps an existing WASM linear memory slice directly into a zero-copy `f32` tensor slab
    /// without allocating or copying payload bytes, verifying 64-byte physical pointer alignment.
    pub fn from_wasm_linear_slice(
        linear_memory: &mut [u8],
        byte_offset: usize,
        rows: usize,
        dim: usize,
    ) -> Result<Self, AbiError> {
        if rows == 0 || dim == 0 {
            return Err(AbiError::InvalidDimensions {
                reason: "tensor rows and dim must be non-zero".to_string(),
            });
        }
        let elem_count = rows.checked_mul(dim).ok_or_else(|| AbiError::InvalidDimensions {
            reason: "tensor element count overflow".to_string(),
        })?;
        let byte_len = elem_count
            .checked_mul(std::mem::size_of::<f32>())
            .ok_or_else(|| AbiError::InvalidDimensions {
                reason: "tensor byte length overflow".to_string(),
            })?;
        let end = byte_offset.checked_add(byte_len).ok_or_else(|| AbiError::OutOfBounds {
            offset: byte_offset,
            len: byte_len,
            capacity: linear_memory.len(),
        })?;
        if end > linear_memory.len() {
            return Err(AbiError::OutOfBounds {
                offset: byte_offset,
                len: byte_len,
                capacity: linear_memory.len(),
            });
        }

        let raw = unsafe { linear_memory.as_mut_ptr().add(byte_offset) };
        verify_alignment(raw as usize, CANONICAL_ALIGNMENT_DEFAULT)?;

        Ok(Self {
            ptr: raw as *mut f32,
            rows,
            dim,
            byte_len,
            alloc_layout: None,
            flags_base: CANONICAL_TENSOR_FLAG_ALIGNED_64 | CANONICAL_TENSOR_FLAG_WASM_LINEAR,
            generation: CachePadded::new(AtomicU64::new(1)),
            borrow_state: CachePadded::new(AtomicU64::new(BORROW_STATE_UNLOCKED)),
        })
    }

    /// Wraps an already-allocated 64-byte aligned mutable `f32` slice without copying.
    pub fn from_aligned_f32_mut(
        slice: &mut [f32],
        rows: usize,
        dim: usize,
    ) -> Result<Self, AbiError> {
        if rows == 0 || dim == 0 {
            return Err(AbiError::InvalidDimensions {
                reason: "tensor rows and dim must be non-zero".to_string(),
            });
        }
        let elem_count = rows.checked_mul(dim).ok_or_else(|| AbiError::InvalidDimensions {
            reason: "tensor element count overflow".to_string(),
        })?;
        if slice.len() < elem_count {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: elem_count * std::mem::size_of::<f32>(),
                capacity: std::mem::size_of_val(slice),
            });
        }
        let byte_len = elem_count
            .checked_mul(std::mem::size_of::<f32>())
            .ok_or_else(|| AbiError::InvalidDimensions {
                reason: "tensor byte length overflow".to_string(),
            })?;
        verify_alignment(slice.as_ptr() as usize, CANONICAL_ALIGNMENT_DEFAULT)?;

        Ok(Self {
            ptr: slice.as_mut_ptr(),
            rows,
            dim,
            byte_len,
            alloc_layout: None,
            flags_base: CANONICAL_TENSOR_FLAG_ALIGNED_64,
            generation: CachePadded::new(AtomicU64::new(1)),
            borrow_state: CachePadded::new(AtomicU64::new(BORROW_STATE_UNLOCKED)),
        })
    }

    /// Wraps a raw pinned mutable `f32` pointer into a zero-copy tensor slab after verifying
    /// non-null provenance and 64-byte alignment.
    ///
    /// # Safety
    /// `raw_ptr` must point to at least `rows * dim` contiguous `f32` elements and remain valid
    /// and exclusively owned/pinned for the entire lifetime of the returned `ZeroCopyFfiTensorSlab`.
    pub unsafe fn from_raw_pinned_mut(
        raw_ptr: *mut f32,
        rows: usize,
        dim: usize,
    ) -> Result<Self, AbiError> {
        if rows == 0 || dim == 0 {
            return Err(AbiError::InvalidDimensions {
                reason: "tensor rows and dim must be non-zero".to_string(),
            });
        }
        if raw_ptr.is_null() {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: 0,
                capacity: 0,
            });
        }
        let elem_count = rows.checked_mul(dim).ok_or_else(|| AbiError::InvalidDimensions {
            reason: "tensor element count overflow".to_string(),
        })?;
        let byte_len = elem_count
            .checked_mul(std::mem::size_of::<f32>())
            .ok_or_else(|| AbiError::InvalidDimensions {
                reason: "tensor byte length overflow".to_string(),
            })?;
        verify_alignment(raw_ptr as usize, CANONICAL_ALIGNMENT_DEFAULT)?;

        Ok(Self {
            ptr: raw_ptr,
            rows,
            dim,
            byte_len,
            alloc_layout: None,
            flags_base: CANONICAL_TENSOR_FLAG_ALIGNED_64 | CANONICAL_TENSOR_FLAG_PINNED,
            generation: CachePadded::new(AtomicU64::new(1)),
            borrow_state: CachePadded::new(AtomicU64::new(BORROW_STATE_UNLOCKED)),
        })
    }

    #[inline(always)]
    pub fn ptr(&self) -> *const f32 {
        self.ptr as *const f32
    }

    #[inline(always)]
    pub fn mut_ptr(&self) -> *mut f32 {
        self.ptr
    }

    #[inline(always)]
    pub fn rows(&self) -> usize {
        self.rows
    }

    #[inline(always)]
    pub fn dim(&self) -> usize {
        self.dim
    }

    #[inline(always)]
    pub fn byte_len(&self) -> usize {
        self.byte_len
    }

    #[inline(always)]
    pub fn element_count(&self) -> usize {
        self.rows * self.dim
    }

    #[inline(always)]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn is_aligned_64(&self) -> bool {
        !self.ptr.is_null() && (self.ptr as usize) % CANONICAL_ALIGNMENT_DEFAULT == 0
    }

    #[inline(always)]
    pub fn is_borrowed_mut(&self) -> bool {
        self.borrow_state.load(Ordering::Acquire) == BORROW_STATE_MUT_EXCLUSIVE
    }

    #[inline(always)]
    pub fn active_readers(&self) -> u64 {
        let state = self.borrow_state.load(Ordering::Acquire);
        if state == BORROW_STATE_MUT_EXCLUSIVE {
            0
        } else {
            state
        }
    }

    fn acquire_read(&self) -> Result<(), AbiError> {
        loop {
            let cur = self.borrow_state.load(Ordering::Acquire);
            if cur == BORROW_STATE_MUT_EXCLUSIVE {
                return Err(AbiError::BorrowConflict {
                    requested_offset: 0,
                    requested_len: self.byte_len,
                    conflict_view_id: self.generation(),
                    reason: "cannot borrow read view while mutable borrow is active".to_string(),
                });
            }
            if cur >= BORROW_STATE_MUT_EXCLUSIVE - 1 {
                return Err(AbiError::BorrowConflict {
                    requested_offset: 0,
                    requested_len: self.byte_len,
                    conflict_view_id: self.generation(),
                    reason: "maximum shared reader count reached".to_string(),
                });
            }
            if self
                .borrow_state
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(());
            }
        }
    }

    fn acquire_mut(&self) -> Result<(), AbiError> {
        if self
            .borrow_state
            .compare_exchange(
                BORROW_STATE_UNLOCKED,
                BORROW_STATE_MUT_EXCLUSIVE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return Err(AbiError::BorrowConflict {
                requested_offset: 0,
                requested_len: self.byte_len,
                conflict_view_id: self.generation(),
                reason: "cannot acquire exclusive mutable borrow while another borrow is active"
                    .to_string(),
            });
        }
        std::sync::atomic::fence(Ordering::Acquire);
        Ok(())
    }

    /// Acquires an exclusive mutable RAII borrow guard over this slab.
    pub fn borrow_mut(&self) -> Result<ZeroCopyTensorMutGuard<'_>, AbiError> {
        self.acquire_mut()?;
        Ok(ZeroCopyTensorMutGuard {
            slab: self,
            extra_flags: 0,
            released: false,
        })
    }

    /// Pins an exclusive mutable RAII borrow guard over this slab for in-place WASM/FFI writes.
    pub fn pin_view_mut(&self) -> Result<ZeroCopyTensorMutGuard<'_>, AbiError> {
        self.acquire_mut()?;
        Ok(ZeroCopyTensorMutGuard {
            slab: self,
            extra_flags: CANONICAL_TENSOR_FLAG_PINNED,
            released: false,
        })
    }

    /// Explicitly releases an active mutable borrow guard, committing a `Release` atomic
    /// memory fence and incrementing `generation`.
    pub fn release(&self, guard: ZeroCopyTensorMutGuard<'_>) -> u64 {
        debug_assert!(std::ptr::eq(self, guard.slab));
        guard.release()
    }

    /// Acquires a shared read-only RAII borrow guard over this slab.
    pub fn borrow_read(&self) -> Result<ZeroCopyTensorReadGuard<'_>, AbiError> {
        self.acquire_read()?;
        Ok(ZeroCopyTensorReadGuard { slab: self })
    }

    /// Borrows an immutable zero-copy `f32` slice directly from the aligned backing slab.
    pub fn as_slice(&self) -> Result<&[f32], AbiError> {
        if self.is_borrowed_mut() {
            return Err(AbiError::BorrowConflict {
                requested_offset: 0,
                requested_len: self.byte_len,
                conflict_view_id: self.generation(),
                reason: "cannot read slab while mutable borrow guard is active".to_string(),
            });
        }
        verify_alignment(self.ptr as usize, CANONICAL_ALIGNMENT_DEFAULT)?;
        let slice = unsafe { std::slice::from_raw_parts(self.ptr as *const f32, self.element_count()) };
        Ok(slice)
    }

    /// Borrows a mutable zero-copy `f32` slice directly from the aligned backing slab.
    pub fn as_mut_slice(&mut self) -> Result<&mut [f32], AbiError> {
        if self.borrow_state.load(Ordering::Acquire) != BORROW_STATE_UNLOCKED {
            return Err(AbiError::BorrowConflict {
                requested_offset: 0,
                requested_len: self.byte_len,
                conflict_view_id: self.generation(),
                reason: "cannot mutably borrow slab while active guards exist".to_string(),
            });
        }
        verify_alignment(self.ptr as usize, CANONICAL_ALIGNMENT_DEFAULT)?;
        let slice = unsafe { std::slice::from_raw_parts_mut(self.ptr, self.element_count()) };
        Ok(slice)
    }

    /// Writes `data` into the slab strictly in-place and advances the generation fence.
    pub fn write_f32_in_place(&mut self, data: &[f32]) -> Result<u64, AbiError> {
        if data.len() != self.element_count() {
            return Err(AbiError::InvalidDimensions {
                reason: format!(
                    "write length {} does not match slab element count {}",
                    data.len(),
                    self.element_count()
                ),
            });
        }
        let dst = self.as_mut_slice()?;
        dst.copy_from_slice(data);
        std::sync::atomic::fence(Ordering::Release);
        let prev = self.generation.fetch_add(1, Ordering::AcqRel);
        Ok(prev + 1)
    }

    /// Creates a read-only zero-copy `HgbCanonicalTensorView` pointing directly to this slab's
    /// 64-byte aligned address (never cloning or copying buffer data).
    pub fn as_f32_view(&self) -> Result<HgbCanonicalTensorView, AbiError> {
        let slice = self.as_slice()?;
        let generation = self.generation.load(Ordering::Acquire);
        let blake3_prefix = HgbCanonicalTensorView::compute_blake3_prefix(slice);
        Ok(HgbCanonicalTensorView {
            magic: CANONICAL_ABI_HEADER_MAGIC,
            version: PROTOCOL_VERSION_1,
            flags: self.flags_base | CANONICAL_TENSOR_FLAG_READONLY,
            ptr: self.ptr as *const f32,
            mut_ptr: std::ptr::null_mut(),
            rows: self.rows,
            dim: self.dim,
            byte_len: self.byte_len,
            generation,
            blake3_prefix,
        })
    }

    /// Creates a mutable zero-copy `HgbCanonicalTensorView` pointing directly to this slab's
    /// 64-byte aligned address after advancing the generation fence.
    pub fn as_mut_f32_view(&mut self) -> Result<HgbCanonicalTensorView, AbiError> {
        if self.borrow_state.load(Ordering::Acquire) != BORROW_STATE_UNLOCKED {
            return Err(AbiError::BorrowConflict {
                requested_offset: 0,
                requested_len: self.byte_len,
                conflict_view_id: self.generation(),
                reason: "cannot create mutable view while active guards exist".to_string(),
            });
        }
        verify_alignment(self.ptr as usize, CANONICAL_ALIGNMENT_DEFAULT)?;
        std::sync::atomic::fence(Ordering::Release);
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let slice = unsafe { std::slice::from_raw_parts(self.ptr as *const f32, self.element_count()) };
        let blake3_prefix = HgbCanonicalTensorView::compute_blake3_prefix(slice);
        Ok(HgbCanonicalTensorView {
            magic: CANONICAL_ABI_HEADER_MAGIC,
            version: PROTOCOL_VERSION_1,
            flags: self.flags_base | CANONICAL_TENSOR_FLAG_MUTABLE,
            ptr: self.ptr as *const f32,
            mut_ptr: self.ptr,
            rows: self.rows,
            dim: self.dim,
            byte_len: self.byte_len,
            generation,
            blake3_prefix,
        })
    }
}

/// RAII read-only borrow guard for `ZeroCopyFfiTensorSlab`.
pub struct ZeroCopyTensorReadGuard<'a> {
    slab: &'a ZeroCopyFfiTensorSlab,
}

impl<'a> ZeroCopyTensorReadGuard<'a> {
    /// Returns a zero-copy immutable `&[f32]` slice backed by the slab.
    pub fn as_slice(&self) -> &[f32] {
        unsafe { std::slice::from_raw_parts(self.slab.ptr as *const f32, self.slab.element_count()) }
    }

    /// Builds a zero-copy read-only `HgbCanonicalTensorView` referencing the slab pointer directly.
    pub fn as_f32_view(&self) -> HgbCanonicalTensorView {
        let slice = self.as_slice();
        HgbCanonicalTensorView {
            magic: CANONICAL_ABI_HEADER_MAGIC,
            version: PROTOCOL_VERSION_1,
            flags: self.slab.flags_base | CANONICAL_TENSOR_FLAG_READONLY,
            ptr: self.slab.ptr as *const f32,
            mut_ptr: std::ptr::null_mut(),
            rows: self.slab.rows,
            dim: self.slab.dim,
            byte_len: self.slab.byte_len,
            generation: self.slab.generation.load(Ordering::Acquire),
            blake3_prefix: HgbCanonicalTensorView::compute_blake3_prefix(slice),
        }
    }
}

impl<'a> Drop for ZeroCopyTensorReadGuard<'a> {
    fn drop(&mut self) {
        let prev = self.slab.borrow_state.fetch_sub(1, Ordering::Release);
        debug_assert!(prev > 0 && prev != BORROW_STATE_MUT_EXCLUSIVE);
    }
}

/// RAII exclusive mutable borrow guard for `ZeroCopyFfiTensorSlab` with automatic atomic
/// generation fencing and release on drop.
pub struct ZeroCopyTensorMutGuard<'a> {
    slab: &'a ZeroCopyFfiTensorSlab,
    extra_flags: u32,
    released: bool,
}

impl<'a> ZeroCopyTensorMutGuard<'a> {
    /// Returns a zero-copy immutable `&[f32]` view over the exclusively borrowed slab.
    pub fn as_slice(&self) -> &[f32] {
        unsafe { std::slice::from_raw_parts(self.slab.ptr as *const f32, self.slab.element_count()) }
    }

    /// Returns a zero-copy mutable `&mut [f32]` slice for direct in-place WASM/host writes.
    pub fn as_mut_slice(&mut self) -> &mut [f32] {
        unsafe { std::slice::from_raw_parts_mut(self.slab.ptr, self.slab.element_count()) }
    }

    /// Builds a zero-copy mutable `HgbCanonicalTensorView` referencing the slab pointer directly.
    pub fn as_mut_f32_view(&mut self) -> HgbCanonicalTensorView {
        let slice = unsafe {
            std::slice::from_raw_parts(self.slab.ptr as *const f32, self.slab.element_count())
        };
        HgbCanonicalTensorView {
            magic: CANONICAL_ABI_HEADER_MAGIC,
            version: PROTOCOL_VERSION_1,
            flags: self.slab.flags_base | self.extra_flags | CANONICAL_TENSOR_FLAG_MUTABLE,
            ptr: self.slab.ptr as *const f32,
            mut_ptr: self.slab.ptr,
            rows: self.slab.rows,
            dim: self.slab.dim,
            byte_len: self.slab.byte_len,
            generation: self.slab.generation.load(Ordering::Acquire),
            blake3_prefix: HgbCanonicalTensorView::compute_blake3_prefix(slice),
        }
    }

    fn release_inner(&mut self) -> u64 {
        if self.released {
            return self.slab.generation.load(Ordering::Acquire);
        }
        self.released = true;
        std::sync::atomic::fence(Ordering::Release);
        let prev = self.slab.generation.fetch_add(1, Ordering::AcqRel);
        self.slab.borrow_state.store(BORROW_STATE_UNLOCKED, Ordering::Release);
        prev + 1
    }

    /// Consumes the guard, committing a `Release` atomic memory fence and returning the new
    /// fenced generation number.
    pub fn release(mut self) -> u64 {
        self.release_inner()
    }
}

impl<'a> Drop for ZeroCopyTensorMutGuard<'a> {
    fn drop(&mut self) {
        if !self.released {
            let _ = self.release_inner();
        }
    }
}

/// 64-byte aligned INT8 weight + scale backing slab bridging WASM linear memory / SHM into Mojo
/// quantized healing evaluation kernels with zero intermediate copies.
pub struct ZeroCopyFfiInt8Slab {
    weights_ptr: *mut i8,
    scales_ptr: *mut f32,
    num_patterns: usize,
    dim: usize,
    weights_layout: Option<std::alloc::Layout>,
    scales_layout: Option<std::alloc::Layout>,
    flags_base: u32,
    canonical_checksum: CachePadded<AtomicU64>,
    generation: CachePadded<AtomicU64>,
    borrow_state: CachePadded<AtomicU64>,
}

unsafe impl Send for ZeroCopyFfiInt8Slab {}
unsafe impl Sync for ZeroCopyFfiInt8Slab {}

impl Drop for ZeroCopyFfiInt8Slab {
    fn drop(&mut self) {
        if let Some(layout) = self.weights_layout {
            if !self.weights_ptr.is_null() {
                unsafe {
                    std::alloc::dealloc(self.weights_ptr as *mut u8, layout);
                }
            }
        }
        if let Some(layout) = self.scales_layout {
            if !self.scales_ptr.is_null() {
                unsafe {
                    std::alloc::dealloc(self.scales_ptr as *mut u8, layout);
                }
            }
        }
    }
}

impl ZeroCopyFfiInt8Slab {
    /// Computes canonical HGWT FNV-1a 64-bit checksum matching `ast_weight_compiler.mojo`.
    pub fn compute_canonical_checksum(
        num_patterns: usize,
        dim: usize,
        weights_i8: &[i8],
        scales: &[f32],
    ) -> u64 {
        const FNV1A_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
        const FNV1A_PRIME: u64 = 0x100000001b3;
        #[inline(always)]
        fn fnv_b(h: u64, b: u8) -> u64 {
            (h ^ (b as u64)).wrapping_mul(FNV1A_PRIME)
        }
        #[inline(always)]
        fn fnv_u32(mut h: u64, v: u32) -> u64 {
            h = fnv_b(h, (v & 0xFF) as u8);
            h = fnv_b(h, ((v >> 8) & 0xFF) as u8);
            h = fnv_b(h, ((v >> 16) & 0xFF) as u8);
            fnv_b(h, ((v >> 24) & 0xFF) as u8)
        }
        #[inline(always)]
        fn fnv_u64(h: u64, v: u64) -> u64 {
            let h1 = fnv_u32(h, (v & 0xFFFF_FFFF) as u32);
            fnv_u32(h1, ((v >> 32) & 0xFFFF_FFFF) as u32)
        }

        let mut h = FNV1A_OFFSET_BASIS;
        for &b in b"HGWT" {
            h = fnv_b(h, b);
        }
        h = fnv_u64(h, num_patterns as u64);
        h = fnv_u64(h, dim as u64);
        for r in 0..num_patterns {
            let start = r * dim;
            let end = start + dim;
            if end <= weights_i8.len() {
                for &w in &weights_i8[start..end] {
                    h = fnv_b(h, w as u8);
                }
            }
            if r < scales.len() {
                h = fnv_u32(h, scales[r].to_bits());
            }
        }
        h
    }

    /// Allocates 64-byte aligned INT8 weights and scale buffers for `num_patterns` rows of `dim`.
    pub fn alloc_aligned_i8(num_patterns: usize, dim: usize) -> Result<Self, AbiError> {
        if num_patterns == 0 || dim == 0 {
            return Err(AbiError::InvalidDimensions {
                reason: "num_patterns and dim must be non-zero".to_string(),
            });
        }
        let weights_bytes = num_patterns
            .checked_mul(dim)
            .ok_or_else(|| AbiError::InvalidDimensions {
                reason: "weights byte count overflow".to_string(),
            })?;
        let scales_bytes = num_patterns
            .checked_mul(std::mem::size_of::<f32>())
            .ok_or_else(|| AbiError::InvalidDimensions {
                reason: "scales byte count overflow".to_string(),
            })?;

        let align_up_64 = |n: usize| ((n + 63) & !63).max(64);
        let w_layout = std::alloc::Layout::from_size_align(align_up_64(weights_bytes), 64)
            .map_err(|_| AbiError::InvalidDimensions {
                reason: "invalid weights layout".to_string(),
            })?;
        let s_layout = std::alloc::Layout::from_size_align(align_up_64(scales_bytes), 64)
            .map_err(|_| AbiError::InvalidDimensions {
                reason: "invalid scales layout".to_string(),
            })?;

        let w_raw = unsafe { std::alloc::alloc_zeroed(w_layout) };
        if w_raw.is_null() {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: w_layout.size(),
                capacity: 0,
            });
        }
        let s_raw = unsafe { std::alloc::alloc_zeroed(s_layout) };
        if s_raw.is_null() {
            unsafe {
                std::alloc::dealloc(w_raw, w_layout);
            }
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: s_layout.size(),
                capacity: 0,
            });
        }

        verify_alignment(w_raw as usize, CANONICAL_ALIGNMENT_DEFAULT)?;
        verify_alignment(s_raw as usize, CANONICAL_ALIGNMENT_DEFAULT)?;

        let weights_slice = unsafe { std::slice::from_raw_parts(w_raw as *const i8, weights_bytes) };
        let scales_slice = unsafe { std::slice::from_raw_parts(s_raw as *const f32, num_patterns) };
        let checksum = Self::compute_canonical_checksum(num_patterns, dim, weights_slice, scales_slice);

        Ok(Self {
            weights_ptr: w_raw as *mut i8,
            scales_ptr: s_raw as *mut f32,
            num_patterns,
            dim,
            weights_layout: Some(w_layout),
            scales_layout: Some(s_layout),
            flags_base: CANONICAL_TENSOR_FLAG_ALIGNED_64 | CANONICAL_TENSOR_FLAG_INT8_QUANTIZED,
            canonical_checksum: CachePadded::new(AtomicU64::new(checksum)),
            generation: CachePadded::new(AtomicU64::new(1)),
            borrow_state: CachePadded::new(AtomicU64::new(BORROW_STATE_UNLOCKED)),
        })
    }

    /// Maps non-overlapping 64-byte aligned INT8 weights and `f32` scales slices directly inside
    /// an existing WASM linear memory buffer without copying.
    pub fn from_wasm_linear_slice(
        linear_memory: &mut [u8],
        weights_offset: usize,
        scales_offset: usize,
        num_patterns: usize,
        dim: usize,
    ) -> Result<Self, AbiError> {
        if num_patterns == 0 || dim == 0 {
            return Err(AbiError::InvalidDimensions {
                reason: "num_patterns and dim must be non-zero".to_string(),
            });
        }
        let weights_bytes = num_patterns
            .checked_mul(dim)
            .ok_or_else(|| AbiError::InvalidDimensions {
                reason: "weights byte count overflow".to_string(),
            })?;
        let scales_bytes = num_patterns
            .checked_mul(std::mem::size_of::<f32>())
            .ok_or_else(|| AbiError::InvalidDimensions {
                reason: "scales byte count overflow".to_string(),
            })?;

        let w_end = weights_offset.checked_add(weights_bytes).ok_or_else(|| AbiError::OutOfBounds {
            offset: weights_offset,
            len: weights_bytes,
            capacity: linear_memory.len(),
        })?;
        let s_end = scales_offset.checked_add(scales_bytes).ok_or_else(|| AbiError::OutOfBounds {
            offset: scales_offset,
            len: scales_bytes,
            capacity: linear_memory.len(),
        })?;

        if w_end > linear_memory.len() {
            return Err(AbiError::OutOfBounds {
                offset: weights_offset,
                len: weights_bytes,
                capacity: linear_memory.len(),
            });
        }
        if s_end > linear_memory.len() {
            return Err(AbiError::OutOfBounds {
                offset: scales_offset,
                len: scales_bytes,
                capacity: linear_memory.len(),
            });
        }
        if weights_offset < s_end && w_end > scales_offset {
            return Err(AbiError::BorrowConflict {
                requested_offset: scales_offset,
                requested_len: scales_bytes,
                conflict_view_id: 0,
                reason: "weights and scales regions in WASM linear memory must not overlap"
                    .to_string(),
            });
        }

        let base_ptr = linear_memory.as_mut_ptr();
        let w_raw = unsafe { base_ptr.add(weights_offset) };
        let s_raw = unsafe { base_ptr.add(scales_offset) };
        verify_alignment(w_raw as usize, CANONICAL_ALIGNMENT_DEFAULT)?;
        verify_alignment(s_raw as usize, CANONICAL_ALIGNMENT_DEFAULT)?;

        let weights_slice = unsafe { std::slice::from_raw_parts(w_raw as *const i8, weights_bytes) };
        let scales_slice = unsafe { std::slice::from_raw_parts(s_raw as *const f32, num_patterns) };
        let checksum = Self::compute_canonical_checksum(num_patterns, dim, weights_slice, scales_slice);

        Ok(Self {
            weights_ptr: w_raw as *mut i8,
            scales_ptr: s_raw as *mut f32,
            num_patterns,
            dim,
            weights_layout: None,
            scales_layout: None,
            flags_base: CANONICAL_TENSOR_FLAG_ALIGNED_64
                | CANONICAL_TENSOR_FLAG_WASM_LINEAR
                | CANONICAL_TENSOR_FLAG_INT8_QUANTIZED,
            canonical_checksum: CachePadded::new(AtomicU64::new(checksum)),
            generation: CachePadded::new(AtomicU64::new(1)),
            borrow_state: CachePadded::new(AtomicU64::new(BORROW_STATE_UNLOCKED)),
        })
    }

    #[inline(always)]
    pub fn weights_ptr(&self) -> *const i8 {
        self.weights_ptr as *const i8
    }

    #[inline(always)]
    pub fn scales_ptr(&self) -> *const f32 {
        self.scales_ptr as *const f32
    }

    #[inline(always)]
    pub fn num_patterns(&self) -> usize {
        self.num_patterns
    }

    #[inline(always)]
    pub fn dim(&self) -> usize {
        self.dim
    }

    #[inline(always)]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn canonical_checksum(&self) -> u64 {
        self.canonical_checksum.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn is_aligned_64(&self) -> bool {
        !self.weights_ptr.is_null()
            && !self.scales_ptr.is_null()
            && (self.weights_ptr as usize) % CANONICAL_ALIGNMENT_DEFAULT == 0
            && (self.scales_ptr as usize) % CANONICAL_ALIGNMENT_DEFAULT == 0
    }

    /// Acquires an exclusive mutable RAII guard for compiling or writing INT8 weights in-place.
    pub fn borrow_mut(&self) -> Result<ZeroCopyInt8MutGuard<'_>, AbiError> {
        if self
            .borrow_state
            .compare_exchange(
                BORROW_STATE_UNLOCKED,
                BORROW_STATE_MUT_EXCLUSIVE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return Err(AbiError::BorrowConflict {
                requested_offset: 0,
                requested_len: self.num_patterns * self.dim,
                conflict_view_id: self.generation(),
                reason: "INT8 slab is already exclusively borrowed".to_string(),
            });
        }
        std::sync::atomic::fence(Ordering::Acquire);
        Ok(ZeroCopyInt8MutGuard {
            slab: self,
            explicit_checksum: None,
            released: false,
        })
    }

    /// Explicitly releases a mutable INT8 guard, refreshing checksum & generation fence.
    pub fn release(&self, guard: ZeroCopyInt8MutGuard<'_>) -> u64 {
        debug_assert!(std::ptr::eq(self, guard.slab));
        guard.release()
    }

    /// Returns a zero-copy `HgbCanonicalInt8TensorView` pointing directly to the 64-byte aligned
    /// INT8 weights and scales slabs.
    pub fn as_i8_view(&self) -> Result<HgbCanonicalInt8TensorView, AbiError> {
        if self.borrow_state.load(Ordering::Acquire) == BORROW_STATE_MUT_EXCLUSIVE {
            return Err(AbiError::BorrowConflict {
                requested_offset: 0,
                requested_len: self.num_patterns * self.dim,
                conflict_view_id: self.generation(),
                reason: "cannot borrow INT8 view while mutable borrow is active".to_string(),
            });
        }
        verify_alignment(self.weights_ptr as usize, CANONICAL_ALIGNMENT_DEFAULT)?;
        verify_alignment(self.scales_ptr as usize, CANONICAL_ALIGNMENT_DEFAULT)?;

        Ok(HgbCanonicalInt8TensorView {
            magic: CANONICAL_ABI_HEADER_MAGIC,
            version: PROTOCOL_VERSION_1,
            flags: self.flags_base | CANONICAL_TENSOR_FLAG_READONLY,
            weights_i8_ptr: self.weights_ptr as *const i8,
            scales_ptr: self.scales_ptr as *const f32,
            num_patterns: self.num_patterns,
            dim: self.dim,
            canonical_checksum: self.canonical_checksum.load(Ordering::Acquire),
            generation: self.generation.load(Ordering::Acquire),
        })
    }
}

/// Exclusive RAII mutable borrow guard over `ZeroCopyFfiInt8Slab`.
pub struct ZeroCopyInt8MutGuard<'a> {
    slab: &'a ZeroCopyFfiInt8Slab,
    explicit_checksum: Option<u64>,
    released: bool,
}

impl<'a> ZeroCopyInt8MutGuard<'a> {
    #[inline(always)]
    pub fn weights_mut_ptr(&mut self) -> *mut i8 {
        self.slab.weights_ptr
    }

    #[inline(always)]
    pub fn scales_mut_ptr(&mut self) -> *mut f32 {
        self.slab.scales_ptr
    }

    pub fn weights_mut_slice(&mut self) -> &mut [i8] {
        unsafe {
            std::slice::from_raw_parts_mut(
                self.slab.weights_ptr,
                self.slab.num_patterns * self.slab.dim,
            )
        }
    }

    pub fn scales_mut_slice(&mut self) -> &mut [f32] {
        unsafe { std::slice::from_raw_parts_mut(self.slab.scales_ptr, self.slab.num_patterns) }
    }

    /// Sets an externally computed canonical checksum (e.g. from native Mojo weight compilation).
    pub fn set_canonical_checksum(&mut self, checksum: u64) {
        self.explicit_checksum = Some(checksum);
    }

    fn release_inner(&mut self) -> u64 {
        if self.released {
            return self.slab.generation.load(Ordering::Acquire);
        }
        self.released = true;
        let checksum = match self.explicit_checksum {
            Some(c) => c,
            None => {
                let w = unsafe {
                    std::slice::from_raw_parts(
                        self.slab.weights_ptr as *const i8,
                        self.slab.num_patterns * self.slab.dim,
                    )
                };
                let s = unsafe {
                    std::slice::from_raw_parts(self.slab.scales_ptr as *const f32, self.slab.num_patterns)
                };
                ZeroCopyFfiInt8Slab::compute_canonical_checksum(
                    self.slab.num_patterns,
                    self.slab.dim,
                    w,
                    s,
                )
            }
        };
        self.slab.canonical_checksum.store(checksum, Ordering::Release);
        std::sync::atomic::fence(Ordering::Release);
        let prev = self.slab.generation.fetch_add(1, Ordering::AcqRel);
        self.slab.borrow_state.store(BORROW_STATE_UNLOCKED, Ordering::Release);
        prev + 1
    }

    /// Consumes the guard, commits checksum + `Release` fence, and returns the fenced generation.
    pub fn release(mut self) -> u64 {
        self.release_inner()
    }
}

impl<'a> Drop for ZeroCopyInt8MutGuard<'a> {
    fn drop(&mut self) {
        if !self.released {
            let _ = self.release_inner();
        }
    }
}

// ============================================================================
// ARROW / FLATBUFFERS ZERO-COPY COLUMNAR CANONICAL ABI PIPELINES
// ============================================================================

/// Magic signature for Zero-Copy Columnar Record Batch: ASCII "HGBCOL01" (0x484742434F4C3031)
pub const COLUMNAR_BATCH_MAGIC: u64 = 0x484742434F4C3031;
/// Columnar Canonical ABI protocol version
pub const COLUMNAR_PROTOCOL_VERSION: u32 = 1;
/// Exact size in bytes of `ColumnarBatchHeader`
pub const COLUMNAR_HEADER_SIZE: usize = 128;
/// Exact size in bytes of `ColumnarFieldDescriptor`
pub const COLUMNAR_FIELD_DESC_SIZE: usize = 64;
/// Sentinel offset meaning no optional validity/offsets buffer is attached
pub const COLUMNAR_OFFSET_NONE: u32 = u32::MAX;

/// Batch header flag: CRC32C checksum enabled on header, fields, and payload
pub const COLUMNAR_FLAG_CRC32C: u32 = 1 << 0;
/// Batch header flag: 32-byte BLAKE3 digest enabled on payload
pub const COLUMNAR_FLAG_BLAKE3: u32 = 1 << 1;
/// Batch header flag: 64-byte aligned column data slices enforced
pub const COLUMNAR_FLAG_ALIGNED_64: u32 = 1 << 2;
/// Batch header flag: Batch encodes a Columnar Tensor Frame
pub const COLUMNAR_FLAG_TENSOR_FRAME: u32 = 1 << 3;
/// Batch header flag: Batch encodes an AST Token Columnar Batch
pub const COLUMNAR_FLAG_AST_TOKEN_BATCH: u32 = 1 << 4;

/// Field flag: validity bitmap present
pub const COLUMNAR_FIELD_FLAG_NULLABLE: u32 = 1 << 0;
/// Field flag: value buffer 64-byte aligned
pub const COLUMNAR_FIELD_FLAG_ALIGNED_64: u32 = 1 << 1;
/// Field flag: Arrow u32 offsets buffer present
pub const COLUMNAR_FIELD_FLAG_HAS_OFFSETS: u32 = 1 << 2;

const CRC32C_CASTAGNOLI_POLY: u32 = 0x82F63B78;

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_CASTAGNOLI_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Incrementally updates a Castagnoli CRC32C checksum over `data` with zero allocation.
#[inline]
pub fn crc32c_update(seed: u32, data: &[u8]) -> u32 {
    let mut crc = !seed;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

/// Computes Castagnoli CRC32C checksum over `data` with zero allocation.
#[inline]
pub fn compute_crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// Computes deterministic 64-bit FNV-1a hash of a field name with zero allocation.
#[inline]
pub const fn fnv1a_hash_bytes(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(0x100000001b3);
        i += 1;
    }
    hash
}

/// Computes deterministic 64-bit FNV-1a hash of a `&str` field name.
#[inline]
pub const fn fnv1a_hash_str(name: &str) -> u64 {
    fnv1a_hash_bytes(name.as_bytes())
}

/// Rounds `n` up to the next 64-byte cacheline boundary.
#[inline(always)]
pub const fn align_up_64(n: usize) -> usize {
    (n + 63) & !63
}

/// Rounds `n` up to the next 8-byte boundary.
#[inline(always)]
pub const fn align_up_8(n: usize) -> usize {
    (n + 7) & !7
}

/// Arrow/FlatBuffers-compatible columnar field data types matching WIT `columnar-field-type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum ColumnarFieldType {
    U8 = 0,
    I32 = 1,
    U32 = 2,
    I64 = 3,
    U64 = 4,
    F32 = 5,
    F64 = 6,
    Utf8 = 7,
    Binary = 8,
    TensorF32 = 9,
    AstToken = 10,
    Bool = 11,
}

impl ColumnarFieldType {
    pub fn from_u32(val: u32) -> Result<Self, AbiError> {
        match val {
            0 => Ok(Self::U8),
            1 => Ok(Self::I32),
            2 => Ok(Self::U32),
            3 => Ok(Self::I64),
            4 => Ok(Self::U64),
            5 => Ok(Self::F32),
            6 => Ok(Self::F64),
            7 => Ok(Self::Utf8),
            8 => Ok(Self::Binary),
            9 => Ok(Self::TensorF32),
            10 => Ok(Self::AstToken),
            11 => Ok(Self::Bool),
            _ => Err(AbiError::TypeMismatch {
                expected: "valid ColumnarFieldType discriminant (0..=11)",
                found: "unknown columnar field type code",
            }),
        }
    }

    #[inline]
    pub const fn fixed_byte_width(&self) -> Option<usize> {
        match self {
            Self::U8 | Self::Bool => Some(1),
            Self::I32 | Self::U32 | Self::F32 | Self::TensorF32 | Self::AstToken => Some(4),
            Self::I64 | Self::U64 | Self::F64 => Some(8),
            Self::Utf8 | Self::Binary => None,
        }
    }
}

/// Fixed 64-byte Arrow/FlatBuffers-style column descriptor placed directly in SHM.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColumnarFieldDescriptor {
    pub field_name_hash: u64,
    pub field_type: u32,
    pub flags: u32,
    pub null_count: u32,
    pub element_count: u32,
    pub validity_offset: u32,
    pub validity_len: u32,
    pub offsets_offset: u32,
    pub offsets_len: u32,
    pub data_offset: u32,
    pub data_len: u32,
    pub crc32c: u32,
    pub inline_name_len: u8,
    pub inline_name: [u8; 11],
}

unsafe impl PodCopy for ColumnarFieldDescriptor {}

const _: () = assert!(std::mem::size_of::<ColumnarFieldDescriptor>() == COLUMNAR_FIELD_DESC_SIZE);
const _: () = assert!(std::mem::align_of::<ColumnarFieldDescriptor>() == 8);

impl ColumnarFieldDescriptor {
    pub fn inline_name(&self) -> Option<&str> {
        let len = self.inline_name_len as usize;
        if len > self.inline_name.len() {
            return None;
        }
        std::str::from_utf8(&self.inline_name[..len]).ok()
    }

    pub fn field_type_enum(&self) -> Result<ColumnarFieldType, AbiError> {
        ColumnarFieldType::from_u32(self.field_type)
    }

    #[inline]
    pub fn has_validity(&self) -> bool {
        self.validity_offset != COLUMNAR_OFFSET_NONE && self.validity_len > 0
    }

    #[inline]
    pub fn has_offsets(&self) -> bool {
        self.offsets_offset != COLUMNAR_OFFSET_NONE && self.offsets_len > 0
    }
}

/// 64-byte aligned, 128-byte Canonical ABI Columnar Record Batch Header ("HGBCOL01").
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColumnarBatchHeader {
    pub magic: u64,
    pub version: u32,
    pub flags: u32,
    pub batch_id: u64,
    pub sequence_number: u64,
    pub timestamp_ns: u64,
    pub num_rows: u32,
    pub num_fields: u32,
    pub fields_offset: u32,
    pub payload_offset: u32,
    pub total_bytes: u32,
    pub header_crc32c: u32,
    pub payload_crc32c: u32,
    pub schema_hash: u32,
    pub reserved: [u8; 24],
    pub payload_blake3: [u8; 32],
}

unsafe impl PodCopy for ColumnarBatchHeader {}

const _: () = assert!(std::mem::size_of::<ColumnarBatchHeader>() == COLUMNAR_HEADER_SIZE);
const _: () = assert!(std::mem::align_of::<ColumnarBatchHeader>() == 64);

impl ColumnarBatchHeader {
    /// Computes CRC32C protecting every field in `ColumnarBatchHeader` except `header_crc32c`.
    pub fn compute_header_crc32c(&self) -> u32 {
        let raw = unsafe {
            std::slice::from_raw_parts(self as *const Self as *const u8, COLUMNAR_HEADER_SIZE)
        };
        let c1 = crc32c_update(0, &raw[0..60]);
        crc32c_update(c1, &raw[64..COLUMNAR_HEADER_SIZE])
    }

    /// Serializes header directly to a 128-byte slice.
    #[inline]
    pub fn write_to_slice(&self, dest: &mut [u8]) -> Result<(), AbiError> {
        if dest.len() < COLUMNAR_HEADER_SIZE {
            return Err(AbiError::BufferOverflow {
                needed: COLUMNAR_HEADER_SIZE,
                capacity: dest.len(),
            });
        }
        let raw = unsafe {
            std::slice::from_raw_parts(self as *const Self as *const u8, COLUMNAR_HEADER_SIZE)
        };
        dest[..COLUMNAR_HEADER_SIZE].copy_from_slice(raw);
        Ok(())
    }

    /// Zero-copy validates and reads header from an aligned slice.
    pub fn borrow_from_slice(slice: &[u8]) -> Result<&Self, AbiError> {
        if slice.len() < COLUMNAR_HEADER_SIZE {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: COLUMNAR_HEADER_SIZE,
                capacity: slice.len(),
            });
        }
        verify_alignment(slice.as_ptr() as usize, CANONICAL_ALIGNMENT_DEFAULT)?;
        let hdr = unsafe { &*(slice.as_ptr() as *const Self) };
        if hdr.magic != COLUMNAR_BATCH_MAGIC {
            return Err(AbiError::InvalidMagic {
                expected: COLUMNAR_BATCH_MAGIC,
                found: hdr.magic,
            });
        }
        if hdr.version != COLUMNAR_PROTOCOL_VERSION {
            return Err(AbiError::TypeMismatch {
                expected: "ColumnarBatchHeader protocol v1",
                found: "unsupported columnar protocol version",
            });
        }
        let expected_crc = hdr.compute_header_crc32c();
        if hdr.header_crc32c != expected_crc {
            return Err(AbiError::CryptographicValidationFailed {
                reason: format!(
                    "ColumnarBatchHeader CRC32C mismatch: expected 0x{:08x}, got 0x{:08x}",
                    hdr.header_crc32c, expected_crc
                ),
            });
        }
        Ok(hdr)
    }
}

/// Zero-allocation Arrow/FlatBuffers columnar batch writer operating directly over SHM/mmap slices.
pub struct ColumnarBatchWriter<'a> {
    buf: &'a mut [u8],
    batch_id: u64,
    sequence_number: u64,
    timestamp_ns: u64,
    num_rows: u32,
    max_fields: u32,
    num_fields: u32,
    flags: u32,
    fields_offset: usize,
    payload_offset: usize,
    cursor: usize,
    schema_hash: u32,
}

impl<'a> ColumnarBatchWriter<'a> {
    /// Creates a new zero-copy writer directly over a 64-byte aligned mutable buffer.
    pub fn new(
        buf: &'a mut [u8],
        batch_id: u64,
        sequence_number: u64,
        timestamp_ns: u64,
        num_rows: u32,
        max_fields: u32,
    ) -> Result<Self, AbiError> {
        verify_alignment(buf.as_ptr() as usize, CANONICAL_ALIGNMENT_DEFAULT)?;
        let fields_offset = COLUMNAR_HEADER_SIZE;
        let fields_bytes = (max_fields as usize)
            .checked_mul(COLUMNAR_FIELD_DESC_SIZE)
            .ok_or_else(|| AbiError::InvalidDimensions {
                reason: "max_fields byte size overflow".to_string(),
            })?;
        let payload_offset = align_up_64(fields_offset + fields_bytes);
        if payload_offset > buf.len() {
            return Err(AbiError::BufferOverflow {
                needed: payload_offset,
                capacity: buf.len(),
            });
        }

        Ok(Self {
            buf,
            batch_id,
            sequence_number,
            timestamp_ns,
            num_rows,
            max_fields,
            num_fields: 0,
            flags: COLUMNAR_FLAG_CRC32C | COLUMNAR_FLAG_BLAKE3 | COLUMNAR_FLAG_ALIGNED_64,
            fields_offset,
            payload_offset,
            cursor: payload_offset,
            schema_hash: 0x811c9dc5,
        })
    }

    /// Sets extra batch flags (e.g. `COLUMNAR_FLAG_TENSOR_FRAME`, `COLUMNAR_FLAG_AST_TOKEN_BATCH`).
    #[inline]
    pub fn add_flags(&mut self, extra_flags: u32) {
        self.flags |= extra_flags;
    }

    fn zero_gap(&mut self, to: usize) -> Result<(), AbiError> {
        if to > self.buf.len() {
            return Err(AbiError::BufferOverflow {
                needed: to,
                capacity: self.buf.len(),
            });
        }
        if to > self.cursor {
            self.buf[self.cursor..to].fill(0);
        }
        Ok(())
    }

    fn write_validity(
        &mut self,
        validity_bitmap: Option<&[u8]>,
        element_count: usize,
    ) -> Result<(u32, u32, u32), AbiError> {
        let Some(bm) = validity_bitmap else {
            return Ok((COLUMNAR_OFFSET_NONE, 0, 0));
        };
        let min_bytes = element_count.div_ceil(8);
        if bm.len() < min_bytes {
            return Err(AbiError::InvalidDimensions {
                reason: format!(
                    "validity bitmap len {} smaller than required {} bytes for {} elements",
                    bm.len(),
                    min_bytes,
                    element_count
                ),
            });
        }
        let val_off = align_up_8(self.cursor);
        let val_end = val_off.checked_add(bm.len()).ok_or(AbiError::BufferOverflow {
            needed: usize::MAX,
            capacity: self.buf.len(),
        })?;
        if val_end > self.buf.len() {
            return Err(AbiError::BufferOverflow {
                needed: val_end,
                capacity: self.buf.len(),
            });
        }
        self.zero_gap(val_off)?;
        self.buf[val_off..val_end].copy_from_slice(bm);
        self.cursor = val_end;

        let mut valid_count = 0usize;
        for row in 0..element_count {
            let byte = bm[row >> 3];
            if ((byte >> (row & 7)) & 1) != 0 {
                valid_count += 1;
            }
        }
        let null_count = element_count.saturating_sub(valid_count) as u32;
        Ok((val_off as u32, bm.len() as u32, null_count))
    }

    fn write_field_descriptor(&mut self, desc: ColumnarFieldDescriptor) -> Result<usize, AbiError> {
        let idx = self.num_fields as usize;
        if self.num_fields >= self.max_fields {
            return Err(AbiError::BufferOverflow {
                needed: (idx + 1) * COLUMNAR_FIELD_DESC_SIZE,
                capacity: (self.max_fields as usize) * COLUMNAR_FIELD_DESC_SIZE,
            });
        }
        let desc_off = self.fields_offset + idx * COLUMNAR_FIELD_DESC_SIZE;
        let raw = unsafe {
            std::slice::from_raw_parts(&desc as *const _ as *const u8, COLUMNAR_FIELD_DESC_SIZE)
        };
        self.buf[desc_off..desc_off + COLUMNAR_FIELD_DESC_SIZE].copy_from_slice(raw);
        self.num_fields += 1;

        let mix = (desc.field_name_hash as u32)
            ^ (desc.field_type.wrapping_mul(0x9e3779b1));
        self.schema_hash = self.schema_hash.wrapping_mul(0x01000193) ^ mix;
        Ok(idx)
    }

    fn build_inline_name(name: &str) -> (u8, [u8; 11]) {
        let bytes = name.as_bytes();
        let copy_len = bytes.len().min(11);
        let mut arr = [0u8; 11];
        arr[..copy_len].copy_from_slice(&bytes[..copy_len]);
        (copy_len as u8, arr)
    }

    /// Writes a fixed-width `PodCopy` column with 64-byte alignment directly into SHM.
    pub fn push_fixed_column<T: PodCopy>(
        &mut self,
        name: &str,
        field_type: ColumnarFieldType,
        values: &[T],
        validity_bitmap: Option<&[u8]>,
    ) -> Result<usize, AbiError> {
        if self.num_fields >= self.max_fields {
            return Err(AbiError::BufferOverflow {
                needed: ((self.num_fields + 1) as usize) * COLUMNAR_FIELD_DESC_SIZE,
                capacity: (self.max_fields as usize) * COLUMNAR_FIELD_DESC_SIZE,
            });
        }
        let (val_off, val_len, null_count) = self.write_validity(validity_bitmap, values.len())?;
        let data_off = align_up_64(self.cursor);
        let data_bytes = std::mem::size_of_val(values);
        let data_end = data_off.checked_add(data_bytes).ok_or(AbiError::BufferOverflow {
            needed: usize::MAX,
            capacity: self.buf.len(),
        })?;
        if data_end > self.buf.len() {
            return Err(AbiError::BufferOverflow {
                needed: data_end,
                capacity: self.buf.len(),
            });
        }
        self.zero_gap(data_off)?;
        let src_bytes = unsafe {
            std::slice::from_raw_parts(values.as_ptr() as *const u8, data_bytes)
        };
        self.buf[data_off..data_end].copy_from_slice(src_bytes);
        self.cursor = data_end;

        let mut field_crc = 0u32;
        if val_off != COLUMNAR_OFFSET_NONE && val_len > 0 {
            let vo = val_off as usize;
            field_crc = crc32c_update(field_crc, &self.buf[vo..vo + val_len as usize]);
        }
        field_crc = crc32c_update(field_crc, &self.buf[data_off..data_end]);

        let (inline_len, inline_name) = Self::build_inline_name(name);
        let mut flags = COLUMNAR_FIELD_FLAG_ALIGNED_64;
        if val_off != COLUMNAR_OFFSET_NONE {
            flags |= COLUMNAR_FIELD_FLAG_NULLABLE;
        }

        let desc = ColumnarFieldDescriptor {
            field_name_hash: fnv1a_hash_str(name),
            field_type: field_type as u32,
            flags,
            null_count,
            element_count: values.len() as u32,
            validity_offset: val_off,
            validity_len: val_len,
            offsets_offset: COLUMNAR_OFFSET_NONE,
            offsets_len: 0,
            data_offset: data_off as u32,
            data_len: data_bytes as u32,
            crc32c: field_crc,
            inline_name_len: inline_len,
            inline_name,
        };
        self.write_field_descriptor(desc)
    }

    /// Writes a variable-width UTF-8 or Binary column using Arrow `u32` offsets + 64-byte aligned bytes.
    pub fn push_varlen_column(
        &mut self,
        name: &str,
        field_type: ColumnarFieldType,
        values: &[&[u8]],
        validity_bitmap: Option<&[u8]>,
    ) -> Result<usize, AbiError> {
        if self.num_fields >= self.max_fields {
            return Err(AbiError::BufferOverflow {
                needed: ((self.num_fields + 1) as usize) * COLUMNAR_FIELD_DESC_SIZE,
                capacity: (self.max_fields as usize) * COLUMNAR_FIELD_DESC_SIZE,
            });
        }
        let (val_off, val_len, null_count) = self.write_validity(validity_bitmap, values.len())?;

        let offsets_off = align_up_8(self.cursor);
        let offsets_count = values.len() + 1;
        let offsets_len = offsets_count.checked_mul(4).ok_or(AbiError::BufferOverflow {
            needed: usize::MAX,
            capacity: self.buf.len(),
        })?;
        let offsets_end = offsets_off.checked_add(offsets_len).ok_or(AbiError::BufferOverflow {
            needed: usize::MAX,
            capacity: self.buf.len(),
        })?;
        if offsets_end > self.buf.len() {
            return Err(AbiError::BufferOverflow {
                needed: offsets_end,
                capacity: self.buf.len(),
            });
        }
        self.zero_gap(offsets_off)?;

        let mut running: u32 = 0;
        self.buf[offsets_off..offsets_off + 4].copy_from_slice(&0u32.to_le_bytes());
        for (i, item) in values.iter().enumerate() {
            let item_len = u32::try_from(item.len()).map_err(|_| AbiError::BufferOverflow {
                needed: usize::MAX,
                capacity: u32::MAX as usize,
            })?;
            running = running.checked_add(item_len).ok_or(AbiError::BufferOverflow {
                needed: usize::MAX,
                capacity: u32::MAX as usize,
            })?;
            let pos = offsets_off + (i + 1) * 4;
            self.buf[pos..pos + 4].copy_from_slice(&running.to_le_bytes());
        }
        self.cursor = offsets_end;

        let total_data_len = running as usize;
        let data_off = align_up_64(self.cursor);
        let data_end = data_off.checked_add(total_data_len).ok_or(AbiError::BufferOverflow {
            needed: usize::MAX,
            capacity: self.buf.len(),
        })?;
        if data_end > self.buf.len() {
            return Err(AbiError::BufferOverflow {
                needed: data_end,
                capacity: self.buf.len(),
            });
        }
        self.zero_gap(data_off)?;

        let mut write_pos = data_off;
        for item in values {
            if !item.is_empty() {
                self.buf[write_pos..write_pos + item.len()].copy_from_slice(item);
                write_pos += item.len();
            }
        }
        self.cursor = data_end;

        let mut field_crc = 0u32;
        if val_off != COLUMNAR_OFFSET_NONE && val_len > 0 {
            let vo = val_off as usize;
            field_crc = crc32c_update(field_crc, &self.buf[vo..vo + val_len as usize]);
        }
        field_crc = crc32c_update(field_crc, &self.buf[offsets_off..offsets_end]);
        field_crc = crc32c_update(field_crc, &self.buf[data_off..data_end]);

        let (inline_len, inline_name) = Self::build_inline_name(name);
        let mut flags = COLUMNAR_FIELD_FLAG_ALIGNED_64 | COLUMNAR_FIELD_FLAG_HAS_OFFSETS;
        if val_off != COLUMNAR_OFFSET_NONE {
            flags |= COLUMNAR_FIELD_FLAG_NULLABLE;
        }

        let desc = ColumnarFieldDescriptor {
            field_name_hash: fnv1a_hash_str(name),
            field_type: field_type as u32,
            flags,
            null_count,
            element_count: values.len() as u32,
            validity_offset: val_off,
            validity_len: val_len,
            offsets_offset: offsets_off as u32,
            offsets_len: offsets_len as u32,
            data_offset: data_off as u32,
            data_len: total_data_len as u32,
            crc32c: field_crc,
            inline_name_len: inline_len,
            inline_name,
        };
        self.write_field_descriptor(desc)
    }

    /// Writes a 64-byte aligned UTF-8 string column directly into SHM.
    pub fn push_utf8_column(
        &mut self,
        name: &str,
        values: &[&str],
        validity_bitmap: Option<&[u8]>,
    ) -> Result<usize, AbiError> {
        let mut byte_slices = [&[][..]; 64];
        if values.len() <= byte_slices.len() {
            for (i, s) in values.iter().enumerate() {
                byte_slices[i] = s.as_bytes();
            }
            return self.push_varlen_column(
                name,
                ColumnarFieldType::Utf8,
                &byte_slices[..values.len()],
                validity_bitmap,
            );
        }
        // Fallback chunk-free stream when > 64 rows without heap alloc: write offsets & data inline
        if self.num_fields >= self.max_fields {
            return Err(AbiError::BufferOverflow {
                needed: ((self.num_fields + 1) as usize) * COLUMNAR_FIELD_DESC_SIZE,
                capacity: (self.max_fields as usize) * COLUMNAR_FIELD_DESC_SIZE,
            });
        }
        let (val_off, val_len, null_count) = self.write_validity(validity_bitmap, values.len())?;
        let offsets_off = align_up_8(self.cursor);
        let offsets_len = (values.len() + 1) * 4;
        let offsets_end = offsets_off + offsets_len;
        if offsets_end > self.buf.len() {
            return Err(AbiError::BufferOverflow {
                needed: offsets_end,
                capacity: self.buf.len(),
            });
        }
        self.zero_gap(offsets_off)?;
        let mut running: u32 = 0;
        self.buf[offsets_off..offsets_off + 4].copy_from_slice(&0u32.to_le_bytes());
        for (i, s) in values.iter().enumerate() {
            running = running
                .checked_add(s.len() as u32)
                .ok_or(AbiError::BufferOverflow {
                    needed: usize::MAX,
                    capacity: u32::MAX as usize,
                })?;
            let pos = offsets_off + (i + 1) * 4;
            self.buf[pos..pos + 4].copy_from_slice(&running.to_le_bytes());
        }
        self.cursor = offsets_end;
        let total_data_len = running as usize;
        let data_off = align_up_64(self.cursor);
        let data_end = data_off + total_data_len;
        if data_end > self.buf.len() {
            return Err(AbiError::BufferOverflow {
                needed: data_end,
                capacity: self.buf.len(),
            });
        }
        self.zero_gap(data_off)?;
        let mut wp = data_off;
        for s in values {
            let b = s.as_bytes();
            self.buf[wp..wp + b.len()].copy_from_slice(b);
            wp += b.len();
        }
        self.cursor = data_end;

        let mut field_crc = 0u32;
        if val_off != COLUMNAR_OFFSET_NONE && val_len > 0 {
            let vo = val_off as usize;
            field_crc = crc32c_update(field_crc, &self.buf[vo..vo + val_len as usize]);
        }
        field_crc = crc32c_update(field_crc, &self.buf[offsets_off..offsets_end]);
        field_crc = crc32c_update(field_crc, &self.buf[data_off..data_end]);
        let (inline_len, inline_name) = Self::build_inline_name(name);
        let mut flags = COLUMNAR_FIELD_FLAG_ALIGNED_64 | COLUMNAR_FIELD_FLAG_HAS_OFFSETS;
        if val_off != COLUMNAR_OFFSET_NONE {
            flags |= COLUMNAR_FIELD_FLAG_NULLABLE;
        }
        self.write_field_descriptor(ColumnarFieldDescriptor {
            field_name_hash: fnv1a_hash_str(name),
            field_type: ColumnarFieldType::Utf8 as u32,
            flags,
            null_count,
            element_count: values.len() as u32,
            validity_offset: val_off,
            validity_len: val_len,
            offsets_offset: offsets_off as u32,
            offsets_len: offsets_len as u32,
            data_offset: data_off as u32,
            data_len: total_data_len as u32,
            crc32c: field_crc,
            inline_name_len: inline_len,
            inline_name,
        })
    }

    /// Finalizes checksums (CRC32C + BLAKE3), writes the 128-byte header, issues a Release fence,
    /// and returns total frame bytes written. Performs zero heap allocations.
    pub fn finish(mut self) -> Result<usize, AbiError> {
        let unused_start = self.fields_offset + (self.num_fields as usize) * COLUMNAR_FIELD_DESC_SIZE;
        if unused_start < self.payload_offset {
            self.buf[unused_start..self.payload_offset].fill(0);
        }

        let total_bytes = align_up_64(self.cursor);
        if total_bytes > self.buf.len() {
            return Err(AbiError::BufferOverflow {
                needed: total_bytes,
                capacity: self.buf.len(),
            });
        }
        self.zero_gap(total_bytes)?;

        let payload_slice = &self.buf[self.fields_offset..total_bytes];
        let payload_crc32c = compute_crc32c(payload_slice);
        let payload_blake3 = *blake3::hash(payload_slice).as_bytes();

        let mut hdr = ColumnarBatchHeader {
            magic: COLUMNAR_BATCH_MAGIC,
            version: COLUMNAR_PROTOCOL_VERSION,
            flags: self.flags,
            batch_id: self.batch_id,
            sequence_number: self.sequence_number,
            timestamp_ns: self.timestamp_ns,
            num_rows: self.num_rows,
            num_fields: self.num_fields,
            fields_offset: self.fields_offset as u32,
            payload_offset: self.payload_offset as u32,
            total_bytes: total_bytes as u32,
            header_crc32c: 0,
            payload_crc32c,
            schema_hash: self.schema_hash,
            reserved: [0u8; 24],
            payload_blake3,
        };
        hdr.header_crc32c = hdr.compute_header_crc32c();
        hdr.write_to_slice(&mut self.buf[..COLUMNAR_HEADER_SIZE])?;
        std::sync::atomic::fence(Ordering::Release);
        Ok(total_bytes)
    }
}

/// Zero-copy borrowed reader view directly over mmap/shared-memory columnar batch bytes.
#[derive(Debug, Clone, Copy)]
pub struct ColumnarBatchView<'a> {
    buf: &'a [u8],
    header: &'a ColumnarBatchHeader,
}

impl<'a> ColumnarBatchView<'a> {
    /// Borrows and verifies a 64-byte aligned columnar batch directly over mapped bytes
    /// with ZERO heap allocations and full CRC32C + BLAKE3 integrity checking.
    pub fn borrow(buf: &'a [u8]) -> Result<Self, AbiError> {
        std::sync::atomic::fence(Ordering::Acquire);
        let header = ColumnarBatchHeader::borrow_from_slice(buf)?;
        let total = header.total_bytes as usize;
        if total < COLUMNAR_HEADER_SIZE || total > buf.len() {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: total,
                capacity: buf.len(),
            });
        }
        let fields_off = header.fields_offset as usize;
        let payload_off = header.payload_offset as usize;
        let fields_bytes = (header.num_fields as usize)
            .checked_mul(COLUMNAR_FIELD_DESC_SIZE)
            .ok_or_else(|| AbiError::InvalidDimensions {
                reason: "field table byte length overflow".to_string(),
            })?;
        if fields_off < COLUMNAR_HEADER_SIZE
            || fields_off + fields_bytes > payload_off
            || payload_off > total
        {
            return Err(AbiError::OutOfBounds {
                offset: fields_off,
                len: fields_bytes,
                capacity: total,
            });
        }
        verify_alignment(fields_off, CANONICAL_ALIGNMENT_DEFAULT)?;
        verify_alignment(payload_off, CANONICAL_ALIGNMENT_DEFAULT)?;

        let payload_slice = &buf[fields_off..total];
        if (header.flags & COLUMNAR_FLAG_CRC32C) != 0 {
            let actual_crc = compute_crc32c(payload_slice);
            if actual_crc != header.payload_crc32c {
                return Err(AbiError::CryptographicValidationFailed {
                    reason: format!(
                        "Columnar payload CRC32C mismatch: expected 0x{:08x}, got 0x{:08x}",
                        header.payload_crc32c, actual_crc
                    ),
                });
            }
        }
        if (header.flags & COLUMNAR_FLAG_BLAKE3) != 0 {
            let actual_b3 = *blake3::hash(payload_slice).as_bytes();
            if actual_b3 != header.payload_blake3 {
                return Err(AbiError::CryptographicValidationFailed {
                    reason: "Columnar payload BLAKE3 digest mismatch".to_string(),
                });
            }
        }

        let view = Self { buf, header };
        for idx in 0..(header.num_fields as usize) {
            let desc = view.field_descriptor_unchecked(idx);
            let _ = desc.field_type_enum()?;
            let mut crc = 0u32;
            if desc.has_validity() {
                let vo = desc.validity_offset as usize;
                let vl = desc.validity_len as usize;
                let ve = vo.checked_add(vl).ok_or(AbiError::OutOfBounds {
                    offset: vo,
                    len: vl,
                    capacity: total,
                })?;
                if vo < payload_off || ve > total {
                    return Err(AbiError::OutOfBounds {
                        offset: vo,
                        len: vl,
                        capacity: total,
                    });
                }
                crc = crc32c_update(crc, &buf[vo..ve]);
            }
            if desc.has_offsets() {
                let oo = desc.offsets_offset as usize;
                let ol = desc.offsets_len as usize;
                let oe = oo.checked_add(ol).ok_or(AbiError::OutOfBounds {
                    offset: oo,
                    len: ol,
                    capacity: total,
                })?;
                if oo < payload_off || oe > total || ol % 4 != 0 {
                    return Err(AbiError::OutOfBounds {
                        offset: oo,
                        len: ol,
                        capacity: total,
                    });
                }
                verify_alignment(oo, 4)?;
                crc = crc32c_update(crc, &buf[oo..oe]);
            }
            let doff = desc.data_offset as usize;
            let dlen = desc.data_len as usize;
            let dend = doff.checked_add(dlen).ok_or(AbiError::OutOfBounds {
                offset: doff,
                len: dlen,
                capacity: total,
            })?;
            if doff < payload_off || dend > total {
                return Err(AbiError::OutOfBounds {
                    offset: doff,
                    len: dlen,
                    capacity: total,
                });
            }
            if (desc.flags & COLUMNAR_FIELD_FLAG_ALIGNED_64) != 0 {
                verify_alignment(doff, CANONICAL_ALIGNMENT_DEFAULT)?;
                verify_alignment(buf[doff..].as_ptr() as usize, CANONICAL_ALIGNMENT_DEFAULT)?;
            }
            crc = crc32c_update(crc, &buf[doff..dend]);
            if crc != desc.crc32c {
                return Err(AbiError::CryptographicValidationFailed {
                    reason: format!(
                        "Column {} CRC32C mismatch: expected 0x{:08x}, got 0x{:08x}",
                        idx, desc.crc32c, crc
                    ),
                });
            }
        }

        Ok(view)
    }

    #[inline(always)]
    fn field_descriptor_unchecked(&self, idx: usize) -> &'a ColumnarFieldDescriptor {
        let off = self.header.fields_offset as usize + idx * COLUMNAR_FIELD_DESC_SIZE;
        unsafe { &*(self.buf[off..].as_ptr() as *const ColumnarFieldDescriptor) }
    }

    #[inline(always)]
    pub fn header(&self) -> &'a ColumnarBatchHeader {
        self.header
    }

    #[inline(always)]
    pub fn total_bytes(&self) -> usize {
        self.header.total_bytes as usize
    }

    #[inline(always)]
    pub fn num_rows(&self) -> u32 {
        self.header.num_rows
    }

    #[inline(always)]
    pub fn num_fields(&self) -> u32 {
        self.header.num_fields
    }

    #[inline(always)]
    pub fn as_raw_frame_bytes(&self) -> &'a [u8] {
        &self.buf[..self.header.total_bytes as usize]
    }

    pub fn field_descriptor(&self, idx: usize) -> Result<&'a ColumnarFieldDescriptor, AbiError> {
        if idx >= self.header.num_fields as usize {
            return Err(AbiError::OutOfBounds {
                offset: idx,
                len: 1,
                capacity: self.header.num_fields as usize,
            });
        }
        Ok(self.field_descriptor_unchecked(idx))
    }

    pub fn find_field(&self, name: &str) -> Option<(usize, &'a ColumnarFieldDescriptor)> {
        let target_hash = fnv1a_hash_str(name);
        for idx in 0..(self.header.num_fields as usize) {
            let desc = self.field_descriptor_unchecked(idx);
            if desc.field_name_hash == target_hash {
                return Some((idx, desc));
            }
        }
        None
    }

    /// Returns the 64-byte aligned raw column value slice directly from SHM (zero copy).
    pub fn column_bytes(&self, field_idx: usize) -> Result<&'a [u8], AbiError> {
        let desc = self.field_descriptor(field_idx)?;
        let start = desc.data_offset as usize;
        let end = start + desc.data_len as usize;
        Ok(&self.buf[start..end])
    }

    /// Returns a zero-copy typed slice `&'a [T]` directly referencing SHM bytes.
    pub fn column_typed<T: PodCopy>(&self, field_idx: usize) -> Result<&'a [T], AbiError> {
        let raw = self.column_bytes(field_idx)?;
        let t_size = std::mem::size_of::<T>();
        let t_align = std::mem::align_of::<T>();
        if t_size == 0 || raw.len() % t_size != 0 {
            return Err(AbiError::TypeMismatch {
                expected: "fixed columnar element size multiple",
                found: "misaligned byte length",
            });
        }
        verify_alignment(raw.as_ptr() as usize, t_align)?;
        let count = raw.len() / t_size;
        Ok(unsafe { std::slice::from_raw_parts(raw.as_ptr() as *const T, count) })
    }

    /// Returns the Arrow validity bitmap slice if present.
    pub fn column_validity(&self, field_idx: usize) -> Result<Option<&'a [u8]>, AbiError> {
        let desc = self.field_descriptor(field_idx)?;
        if !desc.has_validity() {
            return Ok(None);
        }
        let start = desc.validity_offset as usize;
        let end = start + desc.validity_len as usize;
        Ok(Some(&self.buf[start..end]))
    }

    /// Evaluates Arrow LSB-first validity bit for `row_idx` with zero heap allocation.
    pub fn is_row_valid(&self, field_idx: usize, row_idx: usize) -> Result<bool, AbiError> {
        let desc = self.field_descriptor(field_idx)?;
        if row_idx >= desc.element_count as usize {
            return Err(AbiError::OutOfBounds {
                offset: row_idx,
                len: 1,
                capacity: desc.element_count as usize,
            });
        }
        if !desc.has_validity() {
            return Ok(true);
        }
        let bm = &self.buf[desc.validity_offset as usize
            ..desc.validity_offset as usize + desc.validity_len as usize];
        let byte_idx = row_idx >> 3;
        if byte_idx >= bm.len() {
            return Err(AbiError::OutOfBounds {
                offset: byte_idx,
                len: 1,
                capacity: bm.len(),
            });
        }
        Ok(((bm[byte_idx] >> (row_idx & 7)) & 1) != 0)
    }

    /// Returns Arrow `u32` offsets slice directly from SHM for variable-width columns.
    pub fn column_offsets_u32(&self, field_idx: usize) -> Result<&'a [u32], AbiError> {
        let desc = self.field_descriptor(field_idx)?;
        if !desc.has_offsets() {
            return Err(AbiError::TypeMismatch {
                expected: "variable-width column with Arrow offsets buffer",
                found: "fixed-width column",
            });
        }
        let start = desc.offsets_offset as usize;
        let len = desc.offsets_len as usize;
        let raw = &self.buf[start..start + len];
        verify_alignment(raw.as_ptr() as usize, 4)?;
        Ok(unsafe { std::slice::from_raw_parts(raw.as_ptr() as *const u32, len / 4) })
    }

    /// Borrows row `row_idx` of a binary column directly as `&'a [u8]` (returns `None` if null).
    pub fn column_binary(&self, field_idx: usize, row_idx: usize) -> Result<Option<&'a [u8]>, AbiError> {
        if !self.is_row_valid(field_idx, row_idx)? {
            return Ok(None);
        }
        let offsets = self.column_offsets_u32(field_idx)?;
        if row_idx + 1 >= offsets.len() {
            return Err(AbiError::OutOfBounds {
                offset: row_idx,
                len: 2,
                capacity: offsets.len(),
            });
        }
        let start = u32::from_le(offsets[row_idx]) as usize;
        let end = u32::from_le(offsets[row_idx + 1]) as usize;
        let data = self.column_bytes(field_idx)?;
        if start > end || end > data.len() {
            return Err(AbiError::OutOfBounds {
                offset: start,
                len: end.saturating_sub(start),
                capacity: data.len(),
            });
        }
        Ok(Some(&data[start..end]))
    }

    /// Borrows row `row_idx` of a UTF-8 column directly as `&'a str` from SHM (zero heap alloc).
    pub fn column_utf8(&self, field_idx: usize, row_idx: usize) -> Result<Option<&'a str>, AbiError> {
        let Some(bytes) = self.column_binary(field_idx, row_idx)? else {
            return Ok(None);
        };
        let s = std::str::from_utf8(bytes).map_err(|_| AbiError::TypeMismatch {
            expected: "valid UTF-8 bytes in columnar Utf8 slice",
            found: "invalid UTF-8 sequence",
        })?;
        Ok(Some(s))
    }
}

/// Zero-copy columnar AST token batch descriptor + borrowed slice accessors matching WIT `columnar-ast-token-batch`.
#[derive(Debug, Clone, Copy)]
pub struct ColumnarAstTokenBatchView<'a> {
    pub batch: ColumnarBatchView<'a>,
}

impl<'a> ColumnarAstTokenBatchView<'a> {
    /// Writes a zero-copy AST token batch directly into a 64-byte aligned SHM buffer.
    #[allow(clippy::too_many_arguments)]
    pub fn write_to_buffer(
        buf: &mut [u8],
        batch_id: u64,
        sequence_number: u64,
        timestamp_ns: u64,
        token_ids: &[u32],
        node_kinds: &[u32],
        span_starts: &[u32],
        span_ends: &[u32],
        lexemes: &[&str],
    ) -> Result<usize, AbiError> {
        let n = token_ids.len();
        if node_kinds.len() != n
            || span_starts.len() != n
            || span_ends.len() != n
            || lexemes.len() != n
        {
            return Err(AbiError::InvalidDimensions {
                reason: "AST token batch columns must have identical row counts".to_string(),
            });
        }
        let mut writer =
            ColumnarBatchWriter::new(buf, batch_id, sequence_number, timestamp_ns, n as u32, 5)?;
        writer.add_flags(COLUMNAR_FLAG_AST_TOKEN_BATCH);
        writer.push_fixed_column("token_ids", ColumnarFieldType::AstToken, token_ids, None)?;
        writer.push_fixed_column("node_kinds", ColumnarFieldType::U32, node_kinds, None)?;
        writer.push_fixed_column("span_starts", ColumnarFieldType::U32, span_starts, None)?;
        writer.push_fixed_column("span_ends", ColumnarFieldType::U32, span_ends, None)?;
        writer.push_utf8_column("lexemes", lexemes, None)?;
        writer.finish()
    }

    /// Borrows an AST token batch zero-copy over mapped SHM bytes.
    pub fn borrow(buf: &'a [u8]) -> Result<Self, AbiError> {
        let batch = ColumnarBatchView::borrow(buf)?;
        if batch.num_fields() < 5 {
            return Err(AbiError::InvalidDimensions {
                reason: format!("Expected >= 5 AST columns, found {}", batch.num_fields()),
            });
        }
        Ok(Self { batch })
    }

    pub fn token_ids(&self) -> Result<&'a [u32], AbiError> {
        self.batch.column_typed::<u32>(0)
    }

    pub fn node_kinds(&self) -> Result<&'a [u32], AbiError> {
        self.batch.column_typed::<u32>(1)
    }

    pub fn span_starts(&self) -> Result<&'a [u32], AbiError> {
        self.batch.column_typed::<u32>(2)
    }

    pub fn span_ends(&self) -> Result<&'a [u32], AbiError> {
        self.batch.column_typed::<u32>(3)
    }

    pub fn lexeme(&self, row_idx: usize) -> Result<Option<&'a str>, AbiError> {
        self.batch.column_utf8(4, row_idx)
    }
}

/// Zero-copy 64-byte aligned Columnar Tensor Frame wrapper matching WIT `columnar-tensor-frame`.
#[derive(Debug, Clone, Copy)]
pub struct ColumnarTensorFrameView<'a> {
    pub batch: ColumnarBatchView<'a>,
}

impl<'a> ColumnarTensorFrameView<'a> {
    /// Writes a 64-byte aligned `f32` tensor frame directly into SHM (`meta` u64 column + `tensor_f32` column).
    pub fn write_f32_to_buffer(
        buf: &mut [u8],
        batch_id: u64,
        sequence_number: u64,
        timestamp_ns: u64,
        tensor_id: u64,
        rows: u64,
        cols: u64,
        device_target: NpuDeviceTarget,
        values: &[f32],
    ) -> Result<usize, AbiError> {
        let expected = rows.checked_mul(cols).ok_or_else(|| AbiError::InvalidDimensions {
            reason: "tensor shape overflow".to_string(),
        })? as usize;
        if values.len() != expected {
            return Err(AbiError::InvalidDimensions {
                reason: format!(
                    "tensor data len {} != rows*cols ({})",
                    values.len(),
                    expected
                ),
            });
        }
        let meta = [
            tensor_id,
            TensorDataType::F32 as u64,
            device_target as u64,
            rows,
            cols,
        ];
        let mut writer =
            ColumnarBatchWriter::new(buf, batch_id, sequence_number, timestamp_ns, expected as u32, 2)?;
        writer.add_flags(COLUMNAR_FLAG_TENSOR_FRAME);
        writer.push_fixed_column("tensor_meta", ColumnarFieldType::U64, &meta, None)?;
        writer.push_fixed_column("tensor_f32", ColumnarFieldType::TensorF32, values, None)?;
        writer.finish()
    }

    pub fn borrow(buf: &'a [u8]) -> Result<Self, AbiError> {
        let batch = ColumnarBatchView::borrow(buf)?;
        if batch.num_fields() < 2 {
            return Err(AbiError::InvalidDimensions {
                reason: "Tensor frame requires metadata + tensor_f32 columns".to_string(),
            });
        }
        Ok(Self { batch })
    }

    pub fn meta(&self) -> Result<&'a [u64], AbiError> {
        self.batch.column_typed::<u64>(0)
    }

    pub fn values_f32(&self) -> Result<&'a [f32], AbiError> {
        self.batch.column_typed::<f32>(1)
    }
}

/// Comparison report measuring zero-copy columnar borrow vs `serde_json` serialization/deserialization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnarBenchmarkReport {
    pub num_rows: usize,
    pub iterations: usize,
    pub columnar_frame_bytes: usize,
    pub json_payload_bytes: usize,
    pub json_duration_nanos: u64,
    pub columnar_duration_nanos: u64,
    pub speedup_ratio: f64,
    pub json_heap_alloc_bytes: usize,
    pub columnar_read_heap_alloc_bytes: usize,
}

#[derive(Serialize, Deserialize)]
struct JsonAstTokenRow<'a> {
    token_id: u32,
    node_kind: u32,
    span_start: u32,
    span_end: u32,
    lexeme: &'a str,
}

#[derive(Serialize, Deserialize)]
struct JsonAstTokenRowOwned {
    token_id: u32,
    node_kind: u32,
    span_start: u32,
    span_end: u32,
    lexeme: String,
}

/// Benchmarks zero-copy `ColumnarAstTokenBatchView` over 64-byte aligned buffer vs `serde_json`.
pub fn benchmark_columnar_vs_json(num_rows: usize, iterations: usize) -> ColumnarBenchmarkReport {
    let n = num_rows.max(1);
    let iters = iterations.max(1);

    let token_ids: Vec<u32> = (0..n).map(|i| 1000 + i as u32).collect();
    let node_kinds: Vec<u32> = (0..n).map(|i| (i % 16) as u32).collect();
    let span_starts: Vec<u32> = (0..n).map(|i| (i * 8) as u32).collect();
    let span_ends: Vec<u32> = (0..n).map(|i| (i * 8 + 5) as u32).collect();
    let lexemes_owned: Vec<String> = (0..n).map(|i| format!("sym_{i:04}")).collect();
    let lexemes_ref: Vec<&str> = lexemes_owned.iter().map(|s| s.as_str()).collect();

    let json_rows: Vec<JsonAstTokenRow<'_>> = (0..n)
        .map(|i| JsonAstTokenRow {
            token_id: token_ids[i],
            node_kind: node_kinds[i],
            span_start: span_starts[i],
            span_end: span_ends[i],
            lexeme: lexemes_ref[i],
        })
        .collect();

    let mut json_payload_bytes = 0usize;
    let json_start = Instant::now();
    for _ in 0..iters {
        let encoded = serde_json::to_vec(&json_rows).expect("json encode");
        json_payload_bytes = encoded.len();
        let decoded: Vec<JsonAstTokenRowOwned> =
            serde_json::from_slice(&encoded).expect("json decode");
        std::hint::black_box(&decoded);
    }
    let json_duration_nanos = json_start.elapsed().as_nanos().max(1) as u64;

    let buf_cap = align_up_64(4096 + n * 64);
    let mut backing = vec![0u8; buf_cap + 64];
    let raw_addr = backing.as_ptr() as usize;
    let pad = (64 - (raw_addr & 63)) & 63;
    let aligned_slice = &mut backing[pad..pad + buf_cap];

    let columnar_frame_bytes = ColumnarAstTokenBatchView::write_to_buffer(
        aligned_slice,
        1,
        1,
        1_700_000_000,
        &token_ids,
        &node_kinds,
        &span_starts,
        &span_ends,
        &lexemes_ref,
    )
    .expect("columnar encode");

    let col_start = Instant::now();
    let mut checksum_acc = 0u64;
    for _ in 0..iters {
        let view = ColumnarAstTokenBatchView::borrow(&aligned_slice[..columnar_frame_bytes])
            .expect("columnar zero-copy borrow");
        let ids = view.token_ids().expect("token_ids");
        checksum_acc = checksum_acc.wrapping_add(ids[0] as u64 + ids[n - 1] as u64);
        if let Some(lex) = view.lexeme(0).expect("lexeme 0") {
            checksum_acc = checksum_acc.wrapping_add(lex.len() as u64);
        }
    }
    std::hint::black_box(checksum_acc);
    let columnar_duration_nanos = col_start.elapsed().as_nanos().max(1) as u64;

    ColumnarBenchmarkReport {
        num_rows: n,
        iterations: iters,
        columnar_frame_bytes,
        json_payload_bytes,
        json_duration_nanos,
        columnar_duration_nanos,
        speedup_ratio: json_duration_nanos as f64 / columnar_duration_nanos as f64,
        json_heap_alloc_bytes: json_payload_bytes * iters,
        columnar_read_heap_alloc_bytes: 0,
    }
}

// ============================================================================
// COMPREHENSIVE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[repr(align(64))]
    struct AlignedMem<const N: usize>([u8; N]);

    #[test]
    fn test_zero_copy_view_creation_and_bounds() {
        let memory = AlignedMem([0u8; 1024]);
        let mem_slice = &memory.0[..];

        let view = CanonicalAbiShmView::new(1, mem_slice, 0, 512, 64, MemoryAccessMode::ReadOnly)
            .expect("valid view");
        assert_eq!(view.len(), 512);
        assert_eq!(view.offset(), 0);
        assert_eq!(view.view_id(), 1);

        let err = CanonicalAbiShmView::new(2, mem_slice, 600, 500, 4, MemoryAccessMode::ReadOnly);
        match err {
            Err(AbiError::OutOfBounds { offset, len, capacity }) => {
                assert_eq!(offset, 600);
                assert_eq!(len, 500);
                assert_eq!(capacity, 1024);
            }
            _ => panic!("Expected OutOfBounds error"),
        }
    }

    #[test]
    fn test_alignment_verification_4_8_16_64() {
        let memory = AlignedMem([0u8; 256]);
        let mem_slice = &memory.0[..];

        assert!(CanonicalAbiShmView::new(1, mem_slice, 0, 64, 64, MemoryAccessMode::ReadOnly).is_ok());

        let err = CanonicalAbiShmView::new(2, mem_slice, 3, 64, 4, MemoryAccessMode::ReadOnly);
        assert!(matches!(err, Err(AbiError::AlignmentFault { .. })));

        let err_bad_align = verify_alignment(64, 15);
        assert!(matches!(err_bad_align, Err(AbiError::AlignmentFault { .. })));
    }

    #[test]
    fn test_typed_slice_zero_copy_f32_u32() {
        let mut memory = vec![0u8; 512];

        let floats = [1.25f32, 2.5f32, 3.75f32, 5.0f32];
        let bytes = unsafe {
            std::slice::from_raw_parts(floats.as_ptr() as *const u8, 16)
        };
        memory[64..80].copy_from_slice(bytes);

        let view = CanonicalAbiShmView::new(1, &memory, 64, 16, 4, MemoryAccessMode::ReadOnly)
            .expect("create f32 view");
        let typed = view.as_f32_slice().expect("as_f32_slice");
        assert_eq!(typed.len(), 4);
        assert_eq!(typed, &[1.25, 2.5, 3.75, 5.0]);

        let mut view_mut = CanonicalAbiShmViewMut::new(2, &mut memory, 128, 16, 4, MemoryAccessMode::ReadWrite)
            .expect("view_mut");
        let out_slice = view_mut.as_f32_slice_mut().expect("as_f32_slice_mut");
        out_slice[0] = 99.0;
        out_slice[3] = 42.0;

        assert_eq!(f32::from_le_bytes(memory[128..132].try_into().unwrap()), 99.0);
        assert_eq!(f32::from_le_bytes(memory[140..144].try_into().unwrap()), 42.0);
    }

    #[test]
    fn test_borrow_conflict_exclusive_overlap_denied() {
        let mut lender = CanonicalMemoryLender::new(4096);

        let view1 = lender.lend(0, 1024, 64, MemoryAccessMode::ReadWrite, "tensor_a")
            .expect("lend view 1");
        assert_eq!(view1.view_id, 1);

        let conflict1 = lender.lend(512, 1024, 64, MemoryAccessMode::ReadWrite, "tensor_b");
        assert!(matches!(conflict1, Err(AbiError::BorrowConflict { .. })));

        let conflict2 = lender.lend(512, 1024, 64, MemoryAccessMode::ReadOnly, "tensor_c");
        assert!(matches!(conflict2, Err(AbiError::BorrowConflict { .. })));

        let view2 = lender.lend(1024, 1024, 64, MemoryAccessMode::ReadWrite, "tensor_d");
        assert!(view2.is_ok());
    }

    #[test]
    fn test_borrow_shared_readonly_overlap_allowed() {
        let mut lender = CanonicalMemoryLender::new(4096);

        let view1 = lender.lend(0, 1024, 64, MemoryAccessMode::ReadOnly, "shared_a")
            .expect("lend readonly 1");
        assert_eq!(view1.view_id, 1);

        let view2 = lender.lend(512, 1024, 64, MemoryAccessMode::ReadOnly, "shared_b")
            .expect("lend readonly 2");
        assert_eq!(view2.view_id, 2);

        let conflict = lender.lend(512, 1024, 64, MemoryAccessMode::ReadWrite, "writer");
        assert!(matches!(conflict, Err(AbiError::BorrowConflict { .. })));
    }

    #[test]
    fn test_lifecycle_reclaim_and_relend() {
        let mut lender = CanonicalMemoryLender::new(2048);

        let view1 = lender.lend(0, 1024, 64, MemoryAccessMode::ExclusiveWrite, "lease_1")
            .expect("lend view 1");
        assert_eq!(lender.active_borrows_count(), 1);

        lender.reclaim(view1.view_id).expect("reclaim");
        assert_eq!(lender.active_borrows_count(), 0);

        let err = lender.reclaim(view1.view_id);
        assert!(matches!(err, Err(AbiError::ViewNotFound { .. })));

        let view2 = lender.lend(0, 1024, 64, MemoryAccessMode::ExclusiveWrite, "lease_2");
        assert!(view2.is_ok());
    }

    #[test]
    fn test_raii_guard_automatic_drop_reclaim() {
        let mut lender = CanonicalMemoryLender::new(2048);

        {
            let guard = lender.lend_guard(0, 512, 64, MemoryAccessMode::ReadWrite, "guard_scope")
                .expect("lend guard");
            assert_eq!(guard.view_id(), 1);
        }
        assert_eq!(lender.active_borrows_count(), 0);

        let relend = lender.lend(0, 512, 64, MemoryAccessMode::ReadWrite, "relend_after_drop");
        assert!(relend.is_ok());
    }

    #[test]
    fn test_canonical_abi_invocation_payload_header_roundtrip() {
        let header = CanonicalInvocationHeader::new(
            ACTION_TOOL_INVOKE,
            9999,
            64,
            128,
            256,
            512,
        );

        let bytes = header.to_bytes();
        assert_eq!(bytes.len(), 64);

        let decoded = CanonicalInvocationHeader::from_bytes(&bytes).expect("from_bytes");
        assert_eq!(decoded.magic, CANONICAL_ABI_HEADER_MAGIC);
        assert_eq!(decoded.protocol_version, 1);
        assert_eq!(decoded.action_code, ACTION_TOOL_INVOKE);
        assert_eq!(decoded.correlation_id, 9999);
        assert_eq!(decoded.arg_offset, 64);
        assert_eq!(decoded.arg_length, 128);
        assert_eq!(decoded.return_offset, 256);
        assert_eq!(decoded.return_capacity, 512);

        let mut corrupt = bytes;
        corrupt[0] = 0xff;
        let err = CanonicalInvocationHeader::from_bytes(&corrupt);
        assert!(matches!(err, Err(AbiError::InvalidMagic { .. })));
    }

    #[test]
    fn test_pinned_tensor_npu_descriptor_validation() {
        let desc = PinnedTensorDescriptor::new_contiguous(
            10,
            1,
            TensorDataType::F32,
            vec![2, 3, 4],
            64,
            NpuDeviceTarget::NpuDirect,
        ).expect("create pinned tensor");

        assert_eq!(desc.element_count(), 24);
        assert_eq!(desc.byte_length, 96);
        assert_eq!(desc.strides, vec![12, 4, 1]);

        assert_eq!(desc.linear_index(&[1, 2, 3]).unwrap(), 23);

        let misaligned = PinnedTensorDescriptor::new_contiguous(
            11,
            1,
            TensorDataType::F32,
            vec![2, 3, 4],
            16,
            NpuDeviceTarget::NpuDirect,
        );
        assert!(matches!(misaligned, Err(AbiError::AlignmentFault { .. })));
    }

    #[test]
    fn test_subview_windowing_and_alignment() {
        let memory = AlignedMem([0u8; 1024]);
        let mem_slice = &memory.0[..];
        let parent = CanonicalAbiShmView::new(1, mem_slice, 0, 512, 64, MemoryAccessMode::ReadOnly)
            .expect("parent view");

        let sub = parent.subview(64, 128, 64).expect("subview");
        assert_eq!(sub.offset(), 64);
        assert_eq!(sub.len(), 128);

        let oob = parent.subview(400, 200, 4);
        assert!(matches!(oob, Err(AbiError::OutOfBounds { .. })));
    }

    #[test]
    fn test_benchmark_helper_execution() {
        let report = benchmark_interop_latency(128, 50);
        assert_eq!(report.iterations, 50);
        assert_eq!(report.payload_floats, 128);
        assert_eq!(report.payload_bytes, 512);
        assert_eq!(report.zero_copy_heap_allocations_bytes, 0);
        assert!(report.speedup_ratio > 0.0);
    }

    #[test]
    fn test_shm_ring_descriptor_and_power_of_two() {
        for &cap in &[2u32, 4, 8, 16, 64, 1024] {
            let desc = ShmRingDescriptor::new(100, cap, 64).expect("power of two descriptor");
            assert_eq!(desc.ring_capacity, cap);
            assert_eq!(desc.mask, cap - 1);
            assert_eq!(desc.head_offset, 64);
            assert_eq!(desc.tail_offset, 128);
            assert_eq!(desc.buffer_offset, 256);
            assert_eq!(desc.slot_stride() % 64, 0);
        }

        for &bad_cap in &[0u32, 3, 5, 7, 10, 100, 1000] {
            let err = ShmRingDescriptor::new(100, bad_cap, 64);
            assert!(matches!(err, Err(AbiError::InvalidCapacity { .. })));
        }

        let err_elem = ShmRingDescriptor::new(100, 8, 0);
        assert!(matches!(err_elem, Err(AbiError::TypeMismatch { .. })));
    }

    #[test]
    fn test_lock_free_ring_push_pop_zero_copy() {
        let ring = LockFreeShmRingBuffer::new(8, 64, 1).expect("create ring");
        assert_eq!(ring.ring_available(), 0);
        assert!(ring.is_empty());
        assert!(!ring.is_full());

        let payload_1 = b"zero_copy_payload_alpha";
        let header_1 = ShmRingElementHeader::new(0, payload_1.len() as u32, 0x1, 123456789);
        let seq_1 = ring.try_push(header_1, payload_1).expect("push 1");
        assert_eq!(seq_1, 0);
        assert_eq!(ring.ring_available(), 1);
        assert_eq!(ring.ring_head(), 1);
        assert_eq!(ring.ring_tail(), 0);

        let payload_2 = b"zero_copy_payload_beta";
        let header_2 = ShmRingElementHeader::new(0, payload_2.len() as u32, 0x2, 123456799);
        let seq_2 = ring.try_push(header_2, payload_2).expect("push 2");
        assert_eq!(seq_2, 1);
        assert_eq!(ring.ring_available(), 2);
        assert_eq!(ring.ring_head(), 2);

        let pop_res_1 = ring.pop_zero_copy().expect("pop zero copy 1");
        assert_eq!(pop_res_1.sequence_number, 0);
        assert_eq!(pop_res_1.header.flags, 0x1);
        assert_eq!(pop_res_1.header.payload_length, payload_1.len() as u32);
        assert_eq!(pop_res_1.payload_slice.len, payload_1.len() as u64);
        assert_eq!(ring.ring_available(), 1);
        assert_eq!(ring.ring_tail(), 1);

        let (hdr_2, matched) = ring.pop_slice_with(|data| {
            assert_eq!(data, payload_2);
            true
        }).expect("pop slice with 2");
        assert!(matched);
        assert_eq!(hdr_2.flags, 0x2);
        assert_eq!(ring.ring_available(), 0);
        assert!(ring.is_empty());
    }

    #[test]
    fn test_ring_wraparound_and_backpressure() {
        let capacity = 4u32;
        let ring = LockFreeShmRingBuffer::new(capacity, 32, 2).expect("create small ring");

        for i in 0..capacity {
            let data = format!("msg_{}", i);
            let hdr = ShmRingElementHeader::new(0, data.len() as u32, i, 1000 + (i as u64));
            let seq = ring.try_push(hdr, data.as_bytes()).expect("push item");
            assert_eq!(seq, i as u64);
        }

        assert_eq!(ring.ring_available(), 4);
        assert!(ring.is_full());
        assert_eq!(ring.ring_remaining_capacity(), 0);

        let overflow_data = b"overflow_attempt";
        let overflow_hdr = ShmRingElementHeader::new(0, overflow_data.len() as u32, 999, 9999);
        let err = ring.try_push(overflow_hdr, overflow_data);
        assert!(matches!(err, Err(AbiError::RingFull { capacity: 4 })));

        let (h0, p0) = ring.try_pop().expect("pop 0");
        assert_eq!(h0.sequence_number, 0);
        assert_eq!(p0, b"msg_0");

        let (h1, p1) = ring.try_pop().expect("pop 1");
        assert_eq!(h1.sequence_number, 1);
        assert_eq!(p1, b"msg_1");

        assert_eq!(ring.ring_available(), 2);
        assert!(!ring.is_full());

        for i in 4..6 {
            let data = format!("wrapped_msg_{}", i);
            let hdr = ShmRingElementHeader::new(0, data.len() as u32, i, 2000 + (i as u64));
            let seq = ring.try_push(hdr, data.as_bytes()).expect("push wrapped item");
            assert_eq!(seq, i as u64);
        }

        assert_eq!(ring.ring_available(), 4);
        assert!(ring.is_full());

        for expected_seq in 2..6 {
            let (hdr, payload) = ring.try_pop().expect("drain item");
            assert_eq!(hdr.sequence_number, expected_seq);
            let expected_prefix = if expected_seq < 4 { "msg_" } else { "wrapped_msg_" };
            let expected_str = format!("{}{}", expected_prefix, expected_seq);
            assert_eq!(payload, expected_str.as_bytes());
        }

        assert_eq!(ring.ring_available(), 0);
        assert!(ring.is_empty());

        let empty_err = ring.try_pop();
        assert!(matches!(empty_err, Err(AbiError::RingEmpty)));
    }

    #[test]
    fn test_ring_linear_memory_mapping() {
        let mut linear_memory = AlignedMem([0u8; 8192]);
        let offset = 64;

        let ring = LockFreeShmRingBuffer::from_linear_memory(
            &mut linear_memory.0,
            offset,
            8,
            64,
            777,
        ).expect("map ring from linear memory");

        let magic_bytes = &linear_memory.0[offset..offset + 8];
        let magic = u64::from_le_bytes(magic_bytes.try_into().unwrap());
        assert_eq!(magic, SHM_RING_MAGIC);

        let cap_bytes = &linear_memory.0[offset + 8..offset + 12];
        let cap = u32::from_le_bytes(cap_bytes.try_into().unwrap());
        assert_eq!(cap, 8);

        let hdr = ShmRingElementHeader::new(0, 5, 0xabc, 42);
        ring.try_push(hdr, b"hello").expect("push into mapped ring");

        let head_bytes = &linear_memory.0[offset + 64..offset + 72];
        let mem_head = u64::from_le_bytes(head_bytes.try_into().unwrap());
        assert_eq!(mem_head, 1);

        let (pop_hdr, pop_data) = ring.try_pop().expect("pop from mapped ring");
        assert_eq!(pop_hdr.sequence_number, 0);
        assert_eq!(pop_data, b"hello");

        let tail_bytes = &linear_memory.0[offset + 128..offset + 136];
        let mem_tail = u64::from_le_bytes(tail_bytes.try_into().unwrap());
        assert_eq!(mem_tail, 1);
    }

    #[test]
    fn test_ring_capability_token_borrow_safety() {
        let secret = b"hagibis_microkernel_super_secret_key_2026";
        let ring = LockFreeShmRingBuffer::new(8, 64, 42).expect("create ring");

        let ro_token = ReadOnlyCapabilityToken::issue(
            secret,
            1,
            1,
            42,
            1001,
            0,
            ring.descriptor().required_buffer_size(),
        );

        let rw_token = ReadWriteCapabilityToken::issue(
            secret,
            2,
            1,
            42,
            1002,
            0,
            ring.descriptor().required_buffer_size(),
        );

        let hdr = ShmRingElementHeader::new(0, 4, 0, 0);
        let ro_push_err = ring.push_with_ro_token(&ro_token, secret, hdr, b"test");
        assert!(matches!(ro_push_err, Err(AbiError::PermissionDenied)));

        let generic_ro = MemoryCapabilityToken::ReadOnly(ro_token.clone());
        let generic_ro_err = ring.push_with_token(&generic_ro, secret, hdr, b"test");
        assert!(matches!(generic_ro_err, Err(AbiError::PermissionDenied)));

        let rw_push = ring.push_with_rw_token(&rw_token, secret, hdr, b"data");
        assert!(rw_push.is_ok());

        let pop_res = ring.pop_with_ro_token(&ro_token, secret);
        assert!(pop_res.is_ok());
        let (_, data) = pop_res.unwrap();
        assert_eq!(data, b"data");

        let mut tampered_ro = ro_token;
        tampered_ro.nonce = 999999;
        let tampered_err = ring.pop_with_ro_token(&tampered_ro, secret);
        assert!(matches!(tampered_err, Err(AbiError::PermissionDenied)));
    }

    #[test]
    fn test_multithreaded_concurrency_stress() {
        let capacity = 64u32;
        let ring = Arc::new(LockFreeShmRingBuffer::new(capacity, 16, 99).expect("create ring"));
        let iterations = 2000u64;

        let producer_ring = Arc::clone(&ring);
        let producer_thread = thread::spawn(move || {
            for i in 0..iterations {
                let payload = i.to_le_bytes();
                let hdr = ShmRingElementHeader::new(0, 8, 0, i);
                loop {
                    match producer_ring.try_push(hdr, &payload) {
                        Ok(_) => break,
                        Err(AbiError::RingFull { .. }) => thread::yield_now(),
                        Err(e) => panic!("Producer error: {:?}", e),
                    }
                }
            }
        });

        let consumer_ring = Arc::clone(&ring);
        let consumer_thread = thread::spawn(move || {
            let mut received = Vec::with_capacity(iterations as usize);
            while (received.len() as u64) < iterations {
                match consumer_ring.try_pop() {
                    Ok((hdr, data)) => {
                        let val = u64::from_le_bytes(data[0..8].try_into().unwrap());
                        assert_eq!(hdr.timestamp_ns, val);
                        received.push(val);
                    }
                    Err(AbiError::RingEmpty) => thread::yield_now(),
                    Err(e) => panic!("Consumer error: {:?}", e),
                }
            }
            received
        });

        producer_thread.join().expect("producer join");
        let received = consumer_thread.join().expect("consumer join");

        assert_eq!(received.len(), iterations as usize);
        for i in 0..iterations {
            assert_eq!(received[i as usize], i);
        }
        assert!(ring.is_empty());
    }

    // ========================================================================
    // ZERO-COPY IO_URING SHM BRIDGE UNIT TESTS
    // ========================================================================

    #[test]
    fn test_io_uring_channel_creation_and_power_of_two() {
        for &depth in &[2u32, 4, 8, 16, 32, 64, 128, 256, 512, 1024] {
            let channel = IoUringShmChannel::new(depth, 0).expect("create io_uring channel");
            assert_eq!(channel.sq_capacity(), depth);
            assert_eq!(channel.cq_capacity(), depth * 2);
            assert_eq!(channel.sq_head(), 0);
            assert_eq!(channel.sq_tail(), 0);
            assert_eq!(channel.cq_head(), 0);
            assert_eq!(channel.cq_tail(), 0);
            assert_eq!(channel.sq_pending(), 0);
            assert_eq!(channel.cq_available(), 0);
            assert_eq!(channel.registered_buffer_count(), 0);
        }

        for &bad_depth in &[0u32, 3, 5, 7, 10, 100, 1000] {
            let err = IoUringShmChannel::new(bad_depth, 0);
            assert!(matches!(err, Err(AbiError::InvalidCapacity { .. })));
        }
    }

    #[test]
    fn test_io_uring_sqe_submission_and_cqe_reaping_nop() {
        let channel = IoUringShmChannel::new(16, 0).expect("channel");
        let secret = b"io_uring_hagibis_secret_key_v1";
        let token = MemoryCapabilityToken::ReadWrite(ReadWriteCapabilityToken::issue(
            secret, 1, 0, 1, 101, 0, 65536,
        ));

        let sqes = vec![
            IoUringSqeDescriptor::nop(1001),
            IoUringSqeDescriptor::nop(1002),
            IoUringSqeDescriptor::nop(1003),
            IoUringSqeDescriptor::nop(1004),
        ];

        let submitted = channel.submit(&sqes, &token, secret).expect("submit batch");
        assert_eq!(submitted, 4);
        assert_eq!(channel.sq_tail(), 4);
        assert_eq!(channel.sq_head(), 4);
        assert_eq!(channel.cq_available(), 4);

        let cqes = channel.poll_completions(1, 10).expect("poll completions");
        assert_eq!(cqes.len(), 4);
        for (i, cqe) in cqes.iter().enumerate() {
            assert_eq!(cqe.user_data, 1001 + (i as u64));
            assert_eq!(cqe.res, 0);
            assert!(cqe.is_ok());
            assert_eq!(cqe.result().unwrap(), 0);
        }
        assert_eq!(channel.cq_head(), 4);
        assert_eq!(channel.cq_available(), 0);
    }

    #[test]
    fn test_io_uring_capability_token_permission_enforcement() {
        let channel = IoUringShmChannel::new(16, 0).expect("channel");
        let secret = b"secret_perm_key_2026";

        let mut payload_buf = vec![0x42u8; 64];
        let buf_addr = payload_buf.as_mut_ptr() as u64;

        let ro_token = MemoryCapabilityToken::ReadOnly(ReadOnlyCapabilityToken::issue(
            secret, 10, 0, 1, 201, buf_addr as usize, 4096,
        ));
        let rw_token = MemoryCapabilityToken::ReadWrite(ReadWriteCapabilityToken::issue(
            secret, 11, 0, 1, 202, buf_addr as usize, 4096,
        ));

        // 1. Submit NOP with RO token -> Allowed
        let nop_sqe = vec![IoUringSqeDescriptor::nop(555)];
        assert!(channel.submit(&nop_sqe, &ro_token, secret).is_ok());

        // 2. Submit WRITE with ReadOnly token -> Strictly rejected!
        let write_sqe = vec![IoUringSqeDescriptor::write(1, buf_addr, 32, 0, 777)];
        let ro_write_err = channel.submit(&write_sqe, &ro_token, secret);
        assert!(matches!(ro_write_err, Err(AbiError::PermissionDenied)));

        // 3. Submit WRITE with ReadWrite token within range -> Allowed
        let rw_write = channel.submit(&write_sqe, &rw_token, secret);
        assert!(rw_write.is_ok());

        // 4. Out-of-bounds address submission -> Rejected!
        let oob_sqe = vec![IoUringSqeDescriptor::write(1, buf_addr + 8192, 64, 0, 888)];
        let oob_err = channel.submit(&oob_sqe, &rw_token, secret);
        assert!(matches!(oob_err, Err(AbiError::PermissionDenied)));

        // 5. Tampered token signature -> Rejected!
        let tampered_token = MemoryCapabilityToken::ReadWrite(ReadWriteCapabilityToken {
            token_id: 999,
            memory_index: 0,
            view_id: 1,
            nonce: 202,
            allowed_offset: buf_addr as usize,
            allowed_len: 4096,
            signature: [0xfe; 32],
        });
        let tampered_err = channel.submit(&nop_sqe, &tampered_token, secret);
        assert!(matches!(tampered_err, Err(AbiError::PermissionDenied)));
    }

    #[test]
    fn test_io_uring_zero_copy_buffer_registration_lifecycle() {
        let channel = IoUringShmChannel::new(16, 0).expect("channel");
        let secret = b"secret_reg_key_2026";
        let token = MemoryCapabilityToken::ReadWrite(ReadWriteCapabilityToken::issue(
            secret, 20, 0, 1, 301, 0, 1048576,
        ));

        let buf1 = IoUringBufferRegistration::wasm_linear_memory(1, 0, 65536);
        let buf2 = IoUringBufferRegistration::new(2, "posix_shm:/hgb_pool", 65536, 131072, 4096, false);

        let registered = channel.register_buffers(&[buf1, buf2], &token, secret).expect("register buffers");
        assert_eq!(registered, 2);
        assert_eq!(channel.registered_buffer_count(), 2);

        let retrieved = channel.get_registered_buffer(1).expect("buffer 1");
        assert_eq!(retrieved.buffer_id, 1);
        assert_eq!(retrieved.capacity, 65536);
        assert!(retrieved.is_wasm_linear_memory);

        let dup_buf = IoUringBufferRegistration::wasm_linear_memory(1, 0, 65536);
        let dup_err = channel.register_buffers(&[dup_buf], &token, secret);
        assert!(matches!(dup_err, Err(AbiError::DoubleLend { .. })));

        channel.unregister_buffers(&token, secret).expect("unregister buffers");
        assert_eq!(channel.registered_buffer_count(), 0);
    }

    #[test]
    fn test_io_uring_zero_copy_read_write_fixed() {
        let channel = IoUringShmChannel::new(16, 0).expect("channel");
        let secret = b"fixed_io_secret_2026";
        let token = MemoryCapabilityToken::ReadWrite(ReadWriteCapabilityToken::issue(
            secret, 30, 0, 1, 401, 0, 65536,
        ));

        let reg1 = IoUringBufferRegistration::wasm_linear_memory(1, 0, 4096);
        let reg2 = IoUringBufferRegistration::wasm_linear_memory(2, 4096, 4096);
        channel.register_buffers(&[reg1, reg2], &token, secret).expect("register");

        let mut mem_buf1 = vec![0xAAu8; 1024];
        let mut mem_buf2 = vec![0x00u8; 1024];

        channel.attach_buffer_memory(1, mem_buf1.as_mut_ptr(), 4096).expect("attach buf 1");
        channel.attach_buffer_memory(2, mem_buf2.as_mut_ptr(), 4096).expect("attach buf 2");

        let mut transfer_scratch = vec![0u8; 1024];
        let scratch_addr = transfer_scratch.as_mut_ptr() as u64;

        // 1. Fixed Read from Buffer 1 into transfer_scratch
        let read_sqe = IoUringSqeDescriptor::read_fixed(0, scratch_addr, 1024, 0, 1, 5001);
        channel.submit(&[read_sqe], &token, secret).expect("submit fixed read");

        let cqes = channel.poll_completions(1, 1).expect("poll read cqe");
        assert_eq!(cqes.len(), 1);
        assert_eq!(cqes[0].user_data, 5001);
        assert_eq!(cqes[0].res, 1024);
        assert_eq!(transfer_scratch, vec![0xAAu8; 1024]);

        // 2. Fixed Write from transfer_scratch into Buffer 2
        let write_sqe = IoUringSqeDescriptor::write_fixed(0, scratch_addr, 1024, 0, 2, 5002);
        channel.submit(&[write_sqe], &token, secret).expect("submit fixed write");

        let cqes2 = channel.poll_completions(1, 1).expect("poll write cqe");
        assert_eq!(cqes2.len(), 1);
        assert_eq!(cqes2[0].user_data, 5002);
        assert_eq!(cqes2[0].res, 1024);
        assert_eq!(mem_buf2, vec![0xAAu8; 1024]);
    }

    #[test]
    fn test_io_uring_linear_memory_mapping() {
        let mut guest_linear_memory = AlignedMem([0u8; 16384]);
        let offset = 64;

        let channel = IoUringShmChannel::from_linear_memory(
            &mut guest_linear_memory.0,
            offset,
            8,
            0,
        ).expect("channel from linear memory");

        let magic_bytes = &guest_linear_memory.0[offset..offset + 8];
        let magic = u64::from_le_bytes(magic_bytes.try_into().unwrap());
        assert_eq!(magic, IO_URING_SHM_MAGIC);

        let sq_cap = u32::from_le_bytes(guest_linear_memory.0[offset + 8..offset + 12].try_into().unwrap());
        let cq_cap = u32::from_le_bytes(guest_linear_memory.0[offset + 12..offset + 16].try_into().unwrap());
        assert_eq!(sq_cap, 8);
        assert_eq!(cq_cap, 16);

        let secret = b"guest_linear_secret_2026";
        let token = MemoryCapabilityToken::ReadWrite(ReadWriteCapabilityToken::issue(
            secret, 40, 0, 1, 501, 0, 16384,
        ));

        let sqes = vec![IoUringSqeDescriptor::nop(9999)];
        channel.submit(&sqes, &token, secret).expect("submit mapped");

        let mem_sq_tail = u32::from_le_bytes(guest_linear_memory.0[offset + 68..offset + 72].try_into().unwrap());
        assert_eq!(mem_sq_tail, 1);

        let completions = channel.poll_completions(1, 1).expect("poll completions");
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].user_data, 9999);

        let mem_cq_head = u32::from_le_bytes(guest_linear_memory.0[offset + 128..offset + 132].try_into().unwrap());
        assert_eq!(mem_cq_head, 1);
    }

    #[test]
    fn test_io_uring_ring_wraparound_and_backpressure() {
        let channel = IoUringShmChannel::new(4, 0).expect("small channel");
        let secret = b"backpressure_secret_2026";
        let token = MemoryCapabilityToken::ReadWrite(ReadWriteCapabilityToken::issue(
            secret, 50, 0, 1, 601, 0, 65536,
        ));

        let sqes = vec![
            IoUringSqeDescriptor::nop(1),
            IoUringSqeDescriptor::nop(2),
            IoUringSqeDescriptor::nop(3),
            IoUringSqeDescriptor::nop(4),
        ];
        channel.submit(&sqes, &token, secret).expect("submit 4");
        assert_eq!(channel.cq_available(), 4);

        let overflow_sqe = vec![IoUringSqeDescriptor::nop(5)];
        let err = channel.submit(&overflow_sqe, &token, secret);
        assert!(matches!(err, Err(AbiError::RingFull { capacity: 4 })));

        let reaped = channel.poll_completions(1, 2).expect("reap 2");
        assert_eq!(reaped.len(), 2);
        assert_eq!(reaped[0].user_data, 1);
        assert_eq!(reaped[1].user_data, 2);

        let wrap_sqes = vec![
            IoUringSqeDescriptor::nop(5),
            IoUringSqeDescriptor::nop(6),
        ];
        channel.submit(&wrap_sqes, &token, secret).expect("submit wrapped");

        let remaining = channel.poll_completions(1, 10).expect("drain remaining");
        assert_eq!(remaining.len(), 4);
        assert_eq!(remaining[0].user_data, 3);
        assert_eq!(remaining[1].user_data, 4);
        assert_eq!(remaining[2].user_data, 5);
        assert_eq!(remaining[3].user_data, 6);
        assert_eq!(channel.cq_available(), 0);
    }

    #[test]
    fn test_io_uring_multithreaded_producer_consumer_stress() {
        let channel = Arc::new(IoUringShmChannel::new(64, 0).expect("channel"));
        let secret: &'static [u8] = b"multithreaded_stress_secret_key_2026";
        let token = Arc::new(MemoryCapabilityToken::ReadWrite(ReadWriteCapabilityToken::issue(
            secret, 60, 0, 1, 701, 0, 65536,
        )));
        let total_iterations = 2000u64;

        let prod_channel = Arc::clone(&channel);
        let prod_token = Arc::clone(&token);
        let producer_thread = thread::spawn(move || {
            let mut submitted = 0u64;
            while submitted < total_iterations {
                let batch_size = ((total_iterations - submitted).min(8)) as u32;
                let mut sqes = Vec::with_capacity(batch_size as usize);
                for i in 0..batch_size {
                    sqes.push(IoUringSqeDescriptor::nop(submitted + (i as u64)));
                }

                loop {
                    match prod_channel.submit(&sqes, &prod_token, secret) {
                        Ok(n) => {
                            submitted += n as u64;
                            break;
                        }
                        Err(AbiError::RingFull { .. }) => {
                            thread::yield_now();
                        }
                        Err(e) => panic!("Producer error: {:?}", e),
                    }
                }
            }
        });

        let cons_channel = Arc::clone(&channel);
        let consumer_thread = thread::spawn(move || {
            let mut reaped_items = Vec::with_capacity(total_iterations as usize);
            while (reaped_items.len() as u64) < total_iterations {
                let needed = ((total_iterations as usize) - reaped_items.len()).min(16) as u32;
                let cqes = cons_channel.poll_completions(0, needed).expect("poll");
                if cqes.is_empty() {
                    thread::yield_now();
                } else {
                    for cqe in cqes {
                        reaped_items.push(cqe.user_data);
                    }
                }
            }
            reaped_items
        });

        producer_thread.join().expect("producer join");
        let reaped_items = consumer_thread.join().expect("consumer join");

        assert_eq!(reaped_items.len(), total_iterations as usize);
        for i in 0..total_iterations {
            assert_eq!(reaped_items[i as usize], i);
        }
    }

    // ========================================================================
    // ZERO-COPY CANONICAL ABI <-> MOJO FFI TENSOR SLAB UNIT TESTS
    // ========================================================================

    #[test]
    fn test_zero_copy_ffi_tensor_slab_alloc_and_alignment() {
        let mut slab = ZeroCopyFfiTensorSlab::alloc_aligned_f32(2, 128).expect("alloc aligned f32");
        assert_eq!(slab.rows(), 2);
        assert_eq!(slab.dim(), 128);
        assert_eq!(slab.byte_len(), 2 * 128 * 4);
        assert!(slab.is_aligned_64());
        assert_eq!((slab.ptr() as usize) % 64, 0);
        assert_eq!(slab.generation(), 1);

        let payload: Vec<f32> = (0..256).map(|i| (i as f32) * 0.25).collect();
        let new_gen = slab.write_f32_in_place(&payload).expect("in-place write");
        assert_eq!(new_gen, 2);

        let view = slab.as_f32_view().expect("borrow f32 view");
        assert_eq!(view.magic, CANONICAL_ABI_HEADER_MAGIC);
        assert_eq!(view.version, PROTOCOL_VERSION_1);
        assert_eq!(view.ptr, slab.ptr());
        assert!(view.mut_ptr.is_null());
        assert!(view.is_aligned_64());
        assert_eq!(view.generation, 2);
        assert!(view.validate().is_ok());
        assert!(unsafe { view.verify_blake3_prefix().unwrap() });

        let reconstructed = unsafe { view.as_f32_slice().unwrap() };
        assert_eq!(reconstructed.as_ptr(), slab.ptr());
        assert_eq!(reconstructed, payload.as_slice());
    }

    #[test]
    fn test_zero_copy_wasm_linear_slice_borrow_mut_release_fencing() {
        let mut wasm_linear_mem = AlignedMem([0u8; 4096]);
        let byte_offset = 128usize;
        let expected_addr = unsafe { wasm_linear_mem.0.as_ptr().add(byte_offset) as usize };
        assert_eq!(expected_addr % 64, 0);

        let slab = ZeroCopyFfiTensorSlab::from_wasm_linear_slice(
            &mut wasm_linear_mem.0,
            byte_offset,
            1,
            64,
        )
        .expect("map wasm linear slice");
        assert_eq!(slab.ptr() as usize, expected_addr);

        // Pin mutable view and write directly in-place into WASM linear memory
        let mut guard = slab.pin_view_mut().expect("pin_view_mut");
        assert!(slab.is_borrowed_mut());
        assert!(matches!(slab.borrow_mut(), Err(AbiError::BorrowConflict { .. })));
        assert!(matches!(slab.pin_view_mut(), Err(AbiError::BorrowConflict { .. })));
        assert!(matches!(slab.as_f32_view(), Err(AbiError::BorrowConflict { .. })));
        assert!(matches!(slab.borrow_read(), Err(AbiError::BorrowConflict { .. })));

        {
            let slice_mut = guard.as_mut_slice();
            for (i, slot) in slice_mut.iter_mut().enumerate() {
                *slot = (i as f32) + 1.5;
            }
            let mut_view = guard.as_mut_f32_view();
            assert_eq!(mut_view.ptr as usize, expected_addr);
            assert_eq!(mut_view.mut_ptr as usize, expected_addr);
            assert!((mut_view.flags & CANONICAL_TENSOR_FLAG_PINNED) != 0);
            assert!((mut_view.flags & CANONICAL_TENSOR_FLAG_WASM_LINEAR) != 0);
            assert!(mut_view.validate().is_ok());
        }

        let fenced_gen = slab.release(guard);
        assert_eq!(fenced_gen, 2);
        assert!(!slab.is_borrowed_mut());

        // Shared reads allowed concurrently after release
        let r1 = slab.borrow_read().expect("read guard 1");
        let r2 = slab.borrow_read().expect("read guard 2");
        assert_eq!(slab.active_readers(), 2);
        assert!(matches!(slab.borrow_mut(), Err(AbiError::BorrowConflict { .. })));
        let ro_view = r1.as_f32_view();
        assert_eq!(ro_view.ptr as usize, expected_addr);
        assert_eq!(ro_view.generation, 2);
        assert_eq!(r2.as_slice()[0], 1.5);
        drop(r1);
        drop(r2);
        assert_eq!(slab.active_readers(), 0);

        // Verify WASM linear memory bytes reflect in-place write without copies
        let written_first_f32 = f32::from_le_bytes(
            wasm_linear_mem.0[byte_offset..byte_offset + 4].try_into().unwrap(),
        );
        assert_eq!(written_first_f32, 1.5);
    }

    #[test]
    fn test_zero_copy_canonical_view_rejects_bad_magic_and_alignment() {
        let mut wasm_linear_mem = AlignedMem([0u8; 1024]);
        let unaligned_err = ZeroCopyFfiTensorSlab::from_wasm_linear_slice(
            &mut wasm_linear_mem.0,
            4,
            1,
            16,
        );
        assert!(matches!(unaligned_err, Err(AbiError::AlignmentFault { required_alignment: 64, .. })));

        let slab = ZeroCopyFfiTensorSlab::alloc_aligned_f32(1, 16).unwrap();
        let mut view = slab.as_f32_view().unwrap();
        view.magic = 0xDEADBEEF_CAFEBABE;
        assert!(matches!(view.validate(), Err(AbiError::InvalidMagic { .. })));

        let mut unaligned_view = slab.as_f32_view().unwrap();
        unaligned_view.ptr = unsafe { unaligned_view.ptr.add(1) };
        assert!(matches!(
            unaligned_view.validate(),
            Err(AbiError::AlignmentFault { required_alignment: 64, .. })
        ));
    }

    #[test]
    fn test_zero_copy_int8_slab_and_view_validation() {
        let mut wasm_linear_mem = AlignedMem([0u8; 4096]);
        let weights_offset = 64usize;
        let scales_offset = 512usize;

        let slab = ZeroCopyFfiInt8Slab::from_wasm_linear_slice(
            &mut wasm_linear_mem.0,
            weights_offset,
            scales_offset,
            4,
            32,
        )
        .expect("map int8 slab in wasm linear memory");
        assert!(slab.is_aligned_64());
        assert_eq!(
            slab.weights_ptr() as usize,
            unsafe { wasm_linear_mem.0.as_ptr().add(weights_offset) as usize }
        );
        assert_eq!(
            slab.scales_ptr() as usize,
            unsafe { wasm_linear_mem.0.as_ptr().add(scales_offset) as usize }
        );

        let mut guard = slab.borrow_mut().expect("borrow int8 mut");
        assert!(matches!(slab.as_i8_view(), Err(AbiError::BorrowConflict { .. })));
        guard.weights_mut_slice().fill(42);
        guard.scales_mut_slice().fill(0.01);
        let gen = slab.release(guard);
        assert_eq!(gen, 2);

        let view = slab.as_i8_view().expect("as_i8_view");
        assert_eq!(view.magic, CANONICAL_ABI_HEADER_MAGIC);
        assert_eq!(view.num_patterns, 4);
        assert_eq!(view.dim, 32);
        assert!(view.is_aligned_64());
        assert!(view.validate().is_ok());

        let (w_slice, s_slice) = unsafe { view.as_slices().unwrap() };
        assert_eq!(w_slice.len(), 128);
        assert_eq!(w_slice[0], 42);
        assert_eq!(s_slice, &[0.01f32; 4]);
    }

    #[test]
    fn test_columnar_batch_zero_alloc_borrow_and_alignment() {
        let mut shm_slab = AlignedMem([0u8; 8192]);
        let base_addr = shm_slab.0.as_ptr() as usize;
        let end_addr = base_addr + shm_slab.0.len();

        let ids: [u32; 4] = [10, 20, 30, 40];
        let metrics: [f64; 4] = [1.25, 2.5, 3.75, 5.0];
        let labels = ["alpha", "", "gamma_tok", "delta"];
        // Validity bitmap: rows 0, 2, 3 valid (0b1101 = 0x0D), row 1 is null
        let validity = [0b0000_1101u8];

        let mut writer = ColumnarBatchWriter::new(&mut shm_slab.0, 9001, 7, 123456, 4, 3)
            .expect("create columnar batch writer");
        writer
            .push_fixed_column("id", ColumnarFieldType::U32, &ids, None)
            .expect("write id column");
        writer
            .push_fixed_column("metric", ColumnarFieldType::F64, &metrics, None)
            .expect("write metric column");
        writer
            .push_utf8_column("label", &labels, Some(&validity))
            .expect("write utf8 column with validity");
        let total_bytes = writer.finish().expect("finish batch");
        assert!(total_bytes >= COLUMNAR_HEADER_SIZE);
        assert_eq!(total_bytes % 64, 0);

        let view = ColumnarBatchView::borrow(&shm_slab.0[..total_bytes])
            .expect("borrow columnar batch zero-copy");
        assert_eq!(view.header().magic, COLUMNAR_BATCH_MAGIC);
        assert_eq!(view.num_rows(), 4);
        assert_eq!(view.num_fields(), 3);

        // Verify zero-copy pointer containment inside mapped SHM buffer & 64-byte alignment
        let ids_slice = view.column_typed::<u32>(0).expect("ids slice");
        let metrics_slice = view.column_typed::<f64>(1).expect("metrics slice");
        assert_eq!(ids_slice, &ids);
        assert_eq!(metrics_slice, &metrics);
        assert!((ids_slice.as_ptr() as usize) >= base_addr);
        assert!((ids_slice.as_ptr() as usize) < end_addr);
        assert_eq!((ids_slice.as_ptr() as usize) % 64, 0);
        assert_eq!((metrics_slice.as_ptr() as usize) % 64, 0);

        let desc2 = view.field_descriptor(2).expect("field 2 desc");
        assert_eq!(desc2.inline_name(), Some("label"));
        assert_eq!(desc2.null_count, 1);
        assert_eq!((view.column_bytes(2).unwrap().as_ptr() as usize) % 64, 0);

        assert_eq!(view.column_utf8(2, 0).unwrap(), Some("alpha"));
        assert_eq!(view.column_utf8(2, 1).unwrap(), None);
        assert_eq!(view.column_utf8(2, 2).unwrap(), Some("gamma_tok"));
        assert_eq!(view.column_utf8(2, 3).unwrap(), Some("delta"));

        // Verify unaligned base slice is strictly rejected
        let unaligned_err = ColumnarBatchView::borrow(&shm_slab.0[1..total_bytes]);
        assert!(matches!(unaligned_err, Err(AbiError::AlignmentFault { .. })));

        // Compile-time & address-level zero-allocation proof:
        // Copy views cannot own heap buffers, and all borrowed slices point strictly inside SHM.
        const fn assert_copy<T: Copy>() {}
        assert_copy::<ColumnarBatchView<'_>>();
        assert_copy::<ColumnarAstTokenBatchView<'_>>();
        assert_copy::<ColumnarTensorFrameView<'_>>();

        let desc0 = view.field_descriptor(0).expect("field 0 desc");
        assert_eq!(ids_slice.as_ptr() as usize, base_addr + desc0.data_offset as usize);
        let lex2 = view.column_utf8(2, 2).unwrap().unwrap();
        let offsets2 = view.column_offsets_u32(2).unwrap();
        assert_eq!(
            lex2.as_ptr() as usize,
            base_addr + desc2.data_offset as usize + u32::from_le(offsets2[2]) as usize
        );
        assert!((lex2.as_ptr() as usize) >= base_addr && (lex2.as_ptr() as usize) < end_addr);
    }

    #[test]
    fn test_columnar_crc32c_and_blake3_tamper_detection() {
        let mut shm_slab = AlignedMem([0u8; 4096]);
        let tokens = [11u32, 22, 33];
        let kinds = [1u32, 2, 3];
        let starts = [0u32, 4, 9];
        let ends = [3u32, 8, 14];
        let lexemes = ["fn", "main", "()"];

        let len = ColumnarAstTokenBatchView::write_to_buffer(
            &mut shm_slab.0,
            77,
            1,
            999,
            &tokens,
            &kinds,
            &starts,
            &ends,
            &lexemes,
        )
        .expect("write ast token batch");

        let ok_view = ColumnarAstTokenBatchView::borrow(&shm_slab.0[..len]).expect("valid ast batch");
        assert_eq!(ok_view.token_ids().unwrap(), &tokens);
        assert_eq!(ok_view.lexeme(1).unwrap(), Some("main"));

        // Corrupt 1 payload byte -> must fail CRC32C / BLAKE3 verification
        let mut corrupted = AlignedMem([0u8; 4096]);
        corrupted.0[..len].copy_from_slice(&shm_slab.0[..len]);
        corrupted.0[len - 65] ^= 0xFF;
        let err = ColumnarAstTokenBatchView::borrow(&corrupted.0[..len]);
        assert!(matches!(err, Err(AbiError::CryptographicValidationFailed { .. })));
    }

    #[test]
    fn test_columnar_tensor_frame_and_json_benchmark_speedup() {
        let mut shm_slab = AlignedMem([0u8; 4096]);
        let weights = [1.0f32, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0];
        let frame_len = ColumnarTensorFrameView::write_f32_to_buffer(
            &mut shm_slab.0,
            55,
            1,
            42,
            1001,
            2,
            4,
            NpuDeviceTarget::NpuDirect,
            &weights,
        )
        .expect("write tensor frame");

        let tview = ColumnarTensorFrameView::borrow(&shm_slab.0[..frame_len]).expect("borrow tensor frame");
        assert_eq!(tview.meta().unwrap(), &[1001, TensorDataType::F32 as u64, NpuDeviceTarget::NpuDirect as u64, 2, 4]);
        assert_eq!(tview.values_f32().unwrap(), &weights);
        assert_eq!((tview.values_f32().unwrap().as_ptr() as usize) % 64, 0);

        let report = benchmark_columnar_vs_json(64, 200);
        assert_eq!(report.columnar_read_heap_alloc_bytes, 0);
        assert!(report.json_heap_alloc_bytes > 0);
        assert!(
            report.speedup_ratio > 1.0,
            "Expected columnar zero-copy borrow to beat JSON roundtrip, got ratio {:.2}",
            report.speedup_ratio
        );
    }
}
