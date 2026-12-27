//! # Lock-Free Multi-Producer Single-Consumer (MPSC) Ring Buffer
//!
//! Production-grade, zero-copy, lock-free Multi-Producer Single-Consumer (MPSC) ring buffer
//! with Atomic CAS slot reservation, per-slot Turnstile sequence commit tracking, 64-byte
//! cacheline-padded atomic pointers, and Adler-32 / BLAKE3 payload integrity verification.
//!
//! ## Key Architectural Features:
//! 1. **CachePadded (64-byte aligned) Atomic Pointers**: Isolates `head` and `tail` across separate
//!    L1/L2 cachelines, eliminating false sharing between concurrent producers and the consumer.
//! 2. **Multi-Producer Atomic CAS Ticket Reservation**: Producers concurrently reserve ticket
//!    slots using `compare_exchange_weak` with `Ordering::AcqRel` on `tail`.
//! 3. **Per-Slot Turnstile Sequence & Commit State**: Every slot maintains an atomic sequence counter
//!    (turnstile) ensuring producers only write to their assigned ticket slot and consumer only reads
//!    when the slot commit state matches `head + 1`, guaranteeing strict FIFO ordering without data races.
//! 4. **Single-Consumer Dequeue with Memory Fence**: Consumer acquires slot with `Ordering::Acquire`,
//!    validates payload integrity, and advances turnstile to `head + capacity` with `Ordering::Release`.
//! 5. **Zero-Copy Payload Borrow Views**: Direct reference borrowing (`MpscPopView` / `try_pop_borrow`)
//!    eliminating heap allocations and serialization overhead.
//! 6. **Adler-32 & BLAKE3 Payload Integrity**: Fast checksum validation detecting corruptions.
//! 7. **Throughput Benchmark Suite**: Direct latency/throughput comparison against mutex-guarded rings.

use std::collections::VecDeque;
use std::ffi::CString;
use std::fmt;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Instant;
use serde::{Deserialize, Serialize};

use crate::canonical_abi_shm_views::{
    verify_alignment, AbiError, CachePadded, CanonicalMemorySlice, ColumnarBatchView,
    MemoryAccessMode, PodCopy, CANONICAL_ALIGNMENT_DEFAULT, COLUMNAR_HEADER_SIZE,
};
pub use crate::spsc_ring_buffer::{calculate_adler32, AtomicCasOutcome};

// ============================================================================
// CONSTANTS & CHECKSUM FLAGS
// ============================================================================

/// Magic signature for MPSC Ring Buffer: ASCII "HGBMPSC1" (0x4847424D50534331)
pub const MPSC_RING_MAGIC: u64 = 0x4847424D50534331;

/// Fixed 40-byte element header size for MPSC ring buffer
pub const MPSC_RING_ELEMENT_HEADER_SIZE: usize = 40;

/// Header control block offset in bytes before slot data
pub const MPSC_RING_CONTROL_HEADER_SIZE: usize = 256;

/// Flag: No checksum
pub const FLAG_CHECKSUM_NONE: u32 = 0x0000;
/// Flag: Fast Adler-32 checksum
pub const FLAG_CHECKSUM_ADLER32: u32 = 0x0001;
/// Flag: Cryptographic BLAKE3 checksum (32-bit prefix)
pub const FLAG_CHECKSUM_BLAKE3: u32 = 0x0002;
/// Mask for checksum algorithm flags
pub const CHECKSUM_FLAG_MASK: u32 = 0x000F;

/// Flag: 64-byte cacheline padded pointers and slots
pub const FLAG_CACHE_PADDED: u32 = 0x0020;
/// Flag: Payload buffer is 64-byte aligned
pub const FLAG_PAYLOAD_ALIGNED_64: u32 = 0x0040;
/// Flag: Payload contains a 64-byte aligned ColumnarBatchHeader frame
pub const FLAG_PAYLOAD_COLUMNAR: u32 = 0x0080;
/// Flag: Aborted slot reservation (skipped by consumer to keep turnstile live)
const FLAG_COLUMNAR_ABORTED: u32 = 0x0100;

// ============================================================================
// CHECKSUM ALGORITHMS
// ============================================================================

/// Compute 32-bit prefix of BLAKE3 cryptographic digest for payload verification
#[inline]
pub fn calculate_blake3_u32(data: &[u8]) -> u32 {
    let hash = blake3::hash(data);
    let bytes = hash.as_bytes();
    u32::from_le_bytes(bytes[0..4].try_into().unwrap())
}

/// Compute full 32-byte BLAKE3 cryptographic hash of payload
#[inline]
pub fn calculate_blake3_full(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

#[inline]
fn current_time_nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

// ============================================================================
// WIT-COMPLIANT DATA STRUCTURES
// ============================================================================

/// Fixed 40-byte zero-copy MPSC element header matching WIT `mpsc-ring-element-header`
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MpscRingElementHeader {
    pub sequence_number: u64,
    pub producer_id: u64,
    pub payload_length: u32,
    pub flags: u32,
    pub timestamp_ns: u64,
    pub checksum: u32,
    pub _reserved: u32,
}

unsafe impl PodCopy for MpscRingElementHeader {}

impl MpscRingElementHeader {
    pub const SIZE: usize = MPSC_RING_ELEMENT_HEADER_SIZE;

    pub fn new(
        sequence_number: u64,
        producer_id: u64,
        payload_length: u32,
        flags: u32,
        timestamp_ns: u64,
        checksum: u32,
    ) -> Self {
        Self {
            sequence_number,
            producer_id,
            payload_length,
            flags,
            timestamp_ns,
            checksum,
            _reserved: 0,
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut buf = [0u8; Self::SIZE];
        buf[0..8].copy_from_slice(&self.sequence_number.to_le_bytes());
        buf[8..16].copy_from_slice(&self.producer_id.to_le_bytes());
        buf[16..20].copy_from_slice(&self.payload_length.to_le_bytes());
        buf[20..24].copy_from_slice(&self.flags.to_le_bytes());
        buf[24..32].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        buf[32..36].copy_from_slice(&self.checksum.to_le_bytes());
        buf[36..40].copy_from_slice(&self._reserved.to_le_bytes());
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
        let producer_id = u64::from_le_bytes(slice[8..16].try_into().unwrap());
        let payload_length = u32::from_le_bytes(slice[16..20].try_into().unwrap());
        let flags = u32::from_le_bytes(slice[20..24].try_into().unwrap());
        let timestamp_ns = u64::from_le_bytes(slice[24..32].try_into().unwrap());
        let checksum = u32::from_le_bytes(slice[32..36].try_into().unwrap());
        let _reserved = u32::from_le_bytes(slice[36..40].try_into().unwrap());
        Ok(Self {
            sequence_number,
            producer_id,
            payload_length,
            flags,
            timestamp_ns,
            checksum,
            _reserved,
        })
    }
}

const _: () = assert!(std::mem::size_of::<MpscRingElementHeader>() == 40);
const _: () = assert!(std::mem::align_of::<MpscRingElementHeader>() == 8);

/// MPSC Ring Buffer Descriptor matching WIT `mpsc-ring-buffer-descriptor`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MpscRingBufferDescriptor {
    pub ring_id: u64,
    pub capacity: u32,
    pub element_size: u32,
    pub head_offset: u32,
    pub tail_offset: u32,
    pub flags: u32,
}

unsafe impl PodCopy for MpscRingBufferDescriptor {}

impl MpscRingBufferDescriptor {
    pub fn new(ring_id: u64, capacity: u32, element_size: u32) -> Result<Self, AbiError> {
        if capacity < 2 || (capacity & (capacity - 1)) != 0 {
            return Err(AbiError::InvalidCapacity {
                capacity: capacity as usize,
                reason: "MPSC ring capacity must be a power of two and at least 2".to_string(),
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
        let flags = FLAG_CACHE_PADDED | FLAG_PAYLOAD_ALIGNED_64;

        Ok(Self {
            ring_id,
            capacity,
            element_size,
            head_offset,
            tail_offset,
            flags,
        })
    }

    #[inline(always)]
    pub fn mask(&self) -> u32 {
        self.capacity - 1
    }

    #[inline(always)]
    pub fn buffer_offset(&self) -> usize {
        MPSC_RING_CONTROL_HEADER_SIZE
    }

    #[inline(always)]
    pub fn slot_stride(&self) -> usize {
        // 8 bytes turnstile seq + 40 bytes header + element_size payload
        // Padded to 64-byte alignment to isolate adjacent slots into separate cachelines
        let raw = 8 + MpscRingElementHeader::SIZE + (self.element_size as usize);
        (raw + 63) & !63
    }

    #[inline(always)]
    pub fn required_buffer_size(&self) -> usize {
        self.buffer_offset() + (self.capacity as usize) * self.slot_stride()
    }

    #[inline(always)]
    pub fn slot_offset(&self, slot_idx: usize) -> usize {
        self.buffer_offset() + (slot_idx & (self.mask() as usize)) * self.slot_stride()
    }
}

/// MPSC zero-copy dequeue pop result matching WIT `mpsc-pop-result`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MpscPopResult {
    pub header: MpscRingElementHeader,
    pub payload_slice: CanonicalMemorySlice,
    pub sequence_number: u64,
}

// ============================================================================
// BACKING STORAGE
// ============================================================================

enum MpscStorage {
    Owned(Vec<u8>),
    Mapped {
        _ptr: *mut u8,
        _len: usize,
    },
}

unsafe impl Send for MpscStorage {}
unsafe impl Sync for MpscStorage {}

// ============================================================================
// LOCK-FREE MPSC RING BUFFER
// ============================================================================

/// Lock-free Multi-Producer Single-Consumer (MPSC) ring buffer operating over Wasmtime
/// linear memory or host-allocated memory.
///
/// Features:
/// - 64-byte CachePadded atomic head and tail pointers
/// - Multi-producer atomic CAS ticket reservation on `tail` with `Ordering::AcqRel`
/// - Per-slot Turnstile sequence counter ensuring commit barrier safety
/// - Single-consumer dequeue with `Ordering::Acquire`
/// - Zero-copy payload borrow views (`MpscPopView` / `try_pop_borrow`)
pub struct MpscRingBuffer {
    descriptor: MpscRingBufferDescriptor,
    head: CachePadded<AtomicU64>,
    tail: CachePadded<AtomicU64>,
    _storage: MpscStorage,
    base_ptr: *mut u8,
    memory_len: usize,
}

unsafe impl Send for MpscRingBuffer {}
unsafe impl Sync for MpscRingBuffer {}

impl fmt::Debug for MpscRingBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MpscRingBuffer")
            .field("descriptor", &self.descriptor)
            .field("head", &self.head())
            .field("tail", &self.tail())
            .field("available", &self.available())
            .field("remaining_capacity", &self.remaining_capacity())
            .field("memory_len", &self.memory_len)
            .finish()
    }
}

impl MpscRingBuffer {
    /// Initialize a new lock-free MPSC ring buffer with owned backing memory
    pub fn new(capacity: u32, element_size: u32, ring_id: u64) -> Result<Self, AbiError> {
        let descriptor = MpscRingBufferDescriptor::new(ring_id, capacity, element_size)?;
        let total_size = descriptor.required_buffer_size();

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
            _storage: MpscStorage::Owned(buffer),
            base_ptr,
            memory_len: total_size,
        };

        unsafe {
            ring.init_control_block();
            ring.init_slots();
        }

        Ok(ring)
    }

    /// Map MPSC ring buffer directly over an existing slice of Wasmtime linear memory
    pub fn from_linear_memory(
        memory: &mut [u8],
        offset: usize,
        capacity: u32,
        element_size: u32,
        ring_id: u64,
    ) -> Result<Self, AbiError> {
        verify_alignment(offset, CANONICAL_ALIGNMENT_DEFAULT)?;
        let descriptor = MpscRingBufferDescriptor::new(ring_id, capacity, element_size)?;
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
            _storage: MpscStorage::Mapped {
                _ptr: base_ptr,
                _len: required,
            },
            base_ptr,
            memory_len: required,
        };

        unsafe {
            ring.init_control_block();
            ring.init_slots();
        }

        Ok(ring)
    }

    /// Initialize the control block header in linear memory.
    ///
    /// # Safety
    /// `self.base_ptr` must be valid and writable for at least `self.memory_len` bytes.
    unsafe fn init_control_block(&self) {
        let ptr = self.base_ptr;
        unsafe {
            // 0..8: Magic
            std::ptr::copy_nonoverlapping(&MPSC_RING_MAGIC.to_le_bytes()[0], ptr, 8);
            // 8..16: Ring ID
            std::ptr::copy_nonoverlapping(&self.descriptor.ring_id.to_le_bytes()[0], ptr.add(8), 8);
            // 16..20: Capacity
            std::ptr::copy_nonoverlapping(&self.descriptor.capacity.to_le_bytes()[0], ptr.add(16), 4);
            // 20..24: Element size
            std::ptr::copy_nonoverlapping(&self.descriptor.element_size.to_le_bytes()[0], ptr.add(20), 4);
            // 24..28: Buffer offset
            let buf_off = self.descriptor.buffer_offset() as u32;
            std::ptr::copy_nonoverlapping(&buf_off.to_le_bytes()[0], ptr.add(24), 4);
            // 28..32: Flags
            std::ptr::copy_nonoverlapping(&self.descriptor.flags.to_le_bytes()[0], ptr.add(28), 4);
            // 32..36: Mask
            let mask = self.descriptor.mask();
            std::ptr::copy_nonoverlapping(&mask.to_le_bytes()[0], ptr.add(32), 4);
            // 36..40: Slot stride
            let slot_stride = self.descriptor.slot_stride() as u32;
            std::ptr::copy_nonoverlapping(&slot_stride.to_le_bytes()[0], ptr.add(36), 4);
            // 64..72: Head pointer
            std::ptr::copy_nonoverlapping(&0u64.to_le_bytes()[0], ptr.add(self.descriptor.head_offset as usize), 8);
            // 128..136: Tail pointer
            std::ptr::copy_nonoverlapping(&0u64.to_le_bytes()[0], ptr.add(self.descriptor.tail_offset as usize), 8);
        }
    }

    /// Initialize Turnstile sequences for each slot.
    /// Slot i is initialized to sequence i, signifying it is ready for ticket i.
    ///
    /// # Safety
    /// `self.base_ptr` must be valid and writable for at least `self.memory_len` bytes.
    unsafe fn init_slots(&self) {
        for i in 0..self.descriptor.capacity {
            let slot_seq = self.slot_sequence(i as usize);
            slot_seq.store(i as u64, Ordering::Relaxed);
        }
    }

    #[inline(always)]
    fn slot_sequence(&self, slot_idx: usize) -> &AtomicU64 {
        let offset = self.descriptor.slot_offset(slot_idx);
        unsafe {
            let ptr = self.base_ptr.add(offset) as *const AtomicU64;
            &*ptr
        }
    }

    #[inline(always)]
    fn slot_header_ptr(&self, slot_idx: usize) -> *mut u8 {
        let offset = self.descriptor.slot_offset(slot_idx) + 8;
        unsafe { self.base_ptr.add(offset) }
    }

    #[inline(always)]
    fn slot_payload_ptr(&self, slot_idx: usize) -> *mut u8 {
        let offset = self.descriptor.slot_offset(slot_idx) + 8 + MpscRingElementHeader::SIZE;
        unsafe { self.base_ptr.add(offset) }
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

    pub fn descriptor(&self) -> &MpscRingBufferDescriptor {
        &self.descriptor
    }

    pub fn memory_len(&self) -> usize {
        self.memory_len
    }

    /// Read current atomic head position
    #[inline(always)]
    pub fn head(&self) -> u64 {
        self.head.load(Ordering::Acquire)
    }

    /// Read current atomic tail position
    #[inline(always)]
    pub fn tail(&self) -> u64 {
        self.tail.load(Ordering::Acquire)
    }

    /// Query available elements ready to be popped by the consumer
    pub fn available(&self) -> u32 {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if tail > head {
            (tail - head).min(self.descriptor.capacity as u64) as u32
        } else {
            0
        }
    }

    /// Query remaining write capacity before backpressure
    pub fn remaining_capacity(&self) -> u32 {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Relaxed);
        let occupied = tail.saturating_sub(head);
        (self.descriptor.capacity as u64).saturating_sub(occupied) as u32
    }

    /// Check if ring buffer is completely empty
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.available() == 0
    }

    /// Check if ring buffer is full
    #[inline(always)]
    pub fn is_full(&self) -> bool {
        self.remaining_capacity() == 0
    }

    /// Atomic CAS on head pointer
    pub fn cas_head(&self, expected: u64, desired: u64) -> AtomicCasOutcome {
        match self.head.compare_exchange(expected, desired, Ordering::AcqRel, Ordering::Acquire) {
            Ok(prev) => {
                self.sync_head_to_memory(desired);
                AtomicCasOutcome::new(true, prev, desired)
            }
            Err(actual) => AtomicCasOutcome::new(false, actual, actual),
        }
    }

    /// Atomic CAS on tail pointer
    pub fn cas_tail(&self, expected: u64, desired: u64) -> AtomicCasOutcome {
        match self.tail.compare_exchange(expected, desired, Ordering::AcqRel, Ordering::Acquire) {
            Ok(prev) => {
                self.sync_tail_to_memory(desired);
                AtomicCasOutcome::new(true, prev, desired)
            }
            Err(actual) => AtomicCasOutcome::new(false, actual, actual),
        }
    }

    // ========================================================================
    // MULTI-PRODUCER ENQUEUE (ATOMIC CAS TICKET RESERVATION + TURNSTILE COMMIT)
    // ========================================================================

    /// Enqueue an element into the MPSC ring buffer using atomic CAS slot reservation.
    ///
    /// Multi-producer thread safety is achieved by:
    /// 1. Concurrently claiming a ticket on `tail` via `compare_exchange_weak` with `Ordering::AcqRel`.
    /// 2. Verifying the slot's turnstile sequence matches the reserved ticket.
    /// 3. Copying header and payload directly into the isolated slot buffer.
    /// 4. Committing the slot by advancing its turnstile sequence to `ticket + 1` with `Ordering::Release`.
    pub fn try_push(&self, mut header: MpscRingElementHeader, payload: &[u8]) -> Result<u64, AbiError> {
        let payload_len = payload.len();
        if payload_len > self.descriptor.element_size as usize {
            return Err(AbiError::BufferOverflow {
                needed: payload_len,
                capacity: self.descriptor.element_size as usize,
            });
        }

        // Calculate payload checksum based on flags
        let checksum = match header.flags & CHECKSUM_FLAG_MASK {
            FLAG_CHECKSUM_BLAKE3 => calculate_blake3_u32(payload),
            FLAG_CHECKSUM_NONE => 0,
            _ => calculate_adler32(payload),
        };
        header.payload_length = payload_len as u32;
        header.checksum = checksum;

        let capacity = self.descriptor.capacity as u64;
        let mask = capacity - 1;

        let mut ticket = self.tail.load(Ordering::Relaxed);
        loop {
            let head = self.head.load(Ordering::Relaxed);
            if ticket.wrapping_sub(head) >= capacity {
                let head_acq = self.head.load(Ordering::Acquire);
                if ticket.wrapping_sub(head_acq) >= capacity {
                    return Err(AbiError::RingFull {
                        capacity: capacity as usize,
                    });
                }
            }

            match self.tail.compare_exchange_weak(
                ticket,
                ticket.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    break;
                }
                Err(actual) => {
                    ticket = actual;
                    std::hint::spin_loop();
                }
            }
        }

        let slot_idx = (ticket & mask) as usize;
        let slot_seq = self.slot_sequence(slot_idx);

        // Turnstile check: wait if this slot hasn't completed previous cycle
        while slot_seq.load(Ordering::Acquire) != ticket {
            std::hint::spin_loop();
        }

        header.sequence_number = ticket;
        if header.timestamp_ns == 0 {
            header.timestamp_ns = current_time_nanos();
        }

        // Write header and payload into the reserved slot buffer
        unsafe {
            let header_ptr = self.slot_header_ptr(slot_idx);
            let header_bytes = header.to_bytes();
            std::ptr::copy_nonoverlapping(header_bytes.as_ptr(), header_ptr, MpscRingElementHeader::SIZE);

            let payload_ptr = self.slot_payload_ptr(slot_idx);
            std::ptr::copy_nonoverlapping(payload.as_ptr(), payload_ptr, payload_len);
        }

        // Turnstile sequence commit: advance sequence to ticket + 1
        slot_seq.store(ticket.wrapping_add(1), Ordering::Release);

        Ok(ticket)
    }

    /// Enqueue with backpressure: spins or yields until space is available or timeout expires
    pub fn push_blocking(
        &self,
        header: MpscRingElementHeader,
        payload: &[u8],
        timeout: Option<std::time::Duration>,
    ) -> Result<u64, AbiError> {
        let start = Instant::now();
        let mut backoff = 0;
        loop {
            match self.try_push(header, payload) {
                Ok(seq) => return Ok(seq),
                Err(AbiError::RingFull { .. }) => {
                    if let Some(t) = timeout {
                        if start.elapsed() >= t {
                            return Err(AbiError::RingFull {
                                capacity: self.descriptor.capacity as usize,
                            });
                        }
                    }
                    backoff += 1;
                    if backoff > 64 {
                        std::thread::yield_now();
                        backoff = 0;
                    } else {
                        std::hint::spin_loop();
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Push slice using Canonical ABI memory slice descriptor
    pub fn push_cas_slice(
        &self,
        header: MpscRingElementHeader,
        slice: &CanonicalMemorySlice,
        memory: &[u8],
    ) -> Result<u64, AbiError> {
        let offset = slice.ptr as usize;
        let len = slice.len as usize;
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

        let payload = &memory[offset..end];
        self.try_push(header, payload)
    }

    // ========================================================================
    // SINGLE-CONSUMER DEQUEUE (TURNSTILE VERIFICATION + MEMORY FENCE)
    // ========================================================================

    /// Dequeue an element from the MPSC ring buffer with acquire/release ordering
    /// and payload checksum integrity validation.
    pub fn try_pop(&self) -> Result<(MpscRingElementHeader, Vec<u8>), AbiError> {
        let head = self.head.load(Ordering::Relaxed);
        let capacity = self.descriptor.capacity as u64;
        let mask = capacity - 1;
        let slot_idx = (head & mask) as usize;
        let slot_seq = self.slot_sequence(slot_idx);
        let expected_seq = head.wrapping_add(1);

        if slot_seq.load(Ordering::Acquire) != expected_seq {
            return Err(AbiError::RingEmpty);
        }

        // Slot is committed by producer! Read header and payload.
        let header = unsafe {
            let header_ptr = self.slot_header_ptr(slot_idx);
            let header_slice = std::slice::from_raw_parts(header_ptr, MpscRingElementHeader::SIZE);
            MpscRingElementHeader::from_bytes(header_slice)?
        };

        let payload_len = header.payload_length as usize;
        if payload_len > self.descriptor.element_size as usize {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: payload_len,
                capacity: self.descriptor.element_size as usize,
            });
        }

        let payload = unsafe {
            let payload_ptr = self.slot_payload_ptr(slot_idx);
            std::slice::from_raw_parts(payload_ptr, payload_len).to_vec()
        };

        // Verify payload integrity checksum if enabled
        if (header.flags & CHECKSUM_FLAG_MASK) != FLAG_CHECKSUM_NONE {
            let is_valid = match header.flags & CHECKSUM_FLAG_MASK {
                FLAG_CHECKSUM_BLAKE3 => calculate_blake3_u32(&payload) == header.checksum,
                _ => calculate_adler32(&payload) == header.checksum,
            };

            if !is_valid {
                return Err(AbiError::CryptographicValidationFailed {
                    reason: format!(
                        "Payload checksum mismatch: expected {:#x}, got calculated checksum",
                        header.checksum
                    ),
                });
            }
        }

        // Release slot turnstile for next cycle
        slot_seq.store(head.wrapping_add(capacity), Ordering::Release);

        // Advance head pointer
        let next_head = head.wrapping_add(1);
        self.head.store(next_head, Ordering::Release);
        self.sync_head_to_memory(next_head);

        Ok((header, payload))
    }

    /// Zero-copy dequeue borrow view: provides direct references to the slot's header
    /// and payload slice without heap allocation or copying.
    pub fn try_pop_borrow<R, F>(&self, f: F) -> Result<R, AbiError>
    where
        F: FnOnce(&MpscRingElementHeader, &[u8]) -> R,
    {
        let head = self.head.load(Ordering::Relaxed);
        let capacity = self.descriptor.capacity as u64;
        let mask = capacity - 1;
        let slot_idx = (head & mask) as usize;
        let slot_seq = self.slot_sequence(slot_idx);
        let expected_seq = head.wrapping_add(1);

        if slot_seq.load(Ordering::Acquire) != expected_seq {
            return Err(AbiError::RingEmpty);
        }

        let header = unsafe {
            let header_ptr = self.slot_header_ptr(slot_idx);
            let header_slice = std::slice::from_raw_parts(header_ptr, MpscRingElementHeader::SIZE);
            MpscRingElementHeader::from_bytes(header_slice)?
        };

        let payload_len = header.payload_length as usize;
        if payload_len > self.descriptor.element_size as usize {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: payload_len,
                capacity: self.descriptor.element_size as usize,
            });
        }

        let payload_slice = unsafe {
            let payload_ptr = self.slot_payload_ptr(slot_idx);
            std::slice::from_raw_parts(payload_ptr, payload_len)
        };

        if (header.flags & CHECKSUM_FLAG_MASK) != FLAG_CHECKSUM_NONE {
            let is_valid = match header.flags & CHECKSUM_FLAG_MASK {
                FLAG_CHECKSUM_BLAKE3 => calculate_blake3_u32(payload_slice) == header.checksum,
                _ => calculate_adler32(payload_slice) == header.checksum,
            };

            if !is_valid {
                return Err(AbiError::CryptographicValidationFailed {
                    reason: format!(
                        "Payload checksum mismatch: expected {:#x}, got calculated checksum",
                        header.checksum
                    ),
                });
            }
        }

        let result = f(&header, payload_slice);

        // Release slot turnstile for next cycle
        slot_seq.store(head.wrapping_add(capacity), Ordering::Release);

        // Advance head pointer
        let next_head = head.wrapping_add(1);
        self.head.store(next_head, Ordering::Release);
        self.sync_head_to_memory(next_head);

        Ok(result)
    }

    /// Obtain an RAII zero-copy borrow view of the next available slot.
    /// The slot is automatically committed and head advanced when the view is dropped.
    pub fn try_pop_view(&self) -> Result<MpscPopView<'_>, AbiError> {
        let head = self.head.load(Ordering::Relaxed);
        let capacity = self.descriptor.capacity as u64;
        let mask = capacity - 1;
        let slot_idx = (head & mask) as usize;
        let slot_seq = self.slot_sequence(slot_idx);
        let expected_seq = head.wrapping_add(1);

        if slot_seq.load(Ordering::Acquire) != expected_seq {
            return Err(AbiError::RingEmpty);
        }

        let header = unsafe {
            let header_ptr = self.slot_header_ptr(slot_idx);
            let header_slice = std::slice::from_raw_parts(header_ptr, MpscRingElementHeader::SIZE);
            MpscRingElementHeader::from_bytes(header_slice)?
        };

        let payload_len = header.payload_length as usize;
        if payload_len > self.descriptor.element_size as usize {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: payload_len,
                capacity: self.descriptor.element_size as usize,
            });
        }

        let payload_ptr = self.slot_payload_ptr(slot_idx);
        let payload_slice = unsafe { std::slice::from_raw_parts(payload_ptr, payload_len) };

        if (header.flags & CHECKSUM_FLAG_MASK) != FLAG_CHECKSUM_NONE {
            let is_valid = match header.flags & CHECKSUM_FLAG_MASK {
                FLAG_CHECKSUM_BLAKE3 => calculate_blake3_u32(payload_slice) == header.checksum,
                _ => calculate_adler32(payload_slice) == header.checksum,
            };

            if !is_valid {
                return Err(AbiError::CryptographicValidationFailed {
                    reason: format!(
                        "Payload checksum mismatch: expected {:#x}, got calculated checksum",
                        header.checksum
                    ),
                });
            }
        }

        Ok(MpscPopView {
            ring: self,
            header,
            payload_ptr,
            payload_len,
            head,
            slot_idx,
            committed: false,
        })
    }

    /// Writes a 64-byte aligned ColumnarBatch directly into the reserved MPSC ring slot
    /// with zero intermediate heap allocation or JSON serialization.
    pub fn try_push_columnar_batch<F>(&self, producer_id: u64, write_fn: F) -> Result<u64, AbiError>
    where
        F: FnOnce(&mut [u8]) -> Result<usize, AbiError>,
    {
        let slot_cap = self.descriptor.element_size as usize;
        if slot_cap < 16 + COLUMNAR_HEADER_SIZE {
            return Err(AbiError::BufferOverflow {
                needed: 16 + COLUMNAR_HEADER_SIZE,
                capacity: slot_cap,
            });
        }

        let capacity = self.descriptor.capacity as u64;
        let mask = capacity - 1;
        let mut ticket = self.tail.load(Ordering::Relaxed);
        loop {
            let head = self.head.load(Ordering::Relaxed);
            if ticket.wrapping_sub(head) >= capacity {
                let head_acq = self.head.load(Ordering::Acquire);
                if ticket.wrapping_sub(head_acq) >= capacity {
                    return Err(AbiError::RingFull {
                        capacity: capacity as usize,
                    });
                }
            }
            match self.tail.compare_exchange_weak(
                ticket,
                ticket.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => {
                    ticket = actual;
                    std::hint::spin_loop();
                }
            }
        }

        let slot_idx = (ticket & mask) as usize;
        let slot_seq = self.slot_sequence(slot_idx);
        while slot_seq.load(Ordering::Acquire) != ticket {
            std::hint::spin_loop();
        }

        let payload_ptr = self.slot_payload_ptr(slot_idx);
        let pad = (64 - (payload_ptr as usize & 63)) & 63;
        if pad >= slot_cap {
            let aborted = MpscRingElementHeader::new(
                ticket,
                producer_id,
                0,
                FLAG_CHECKSUM_NONE | FLAG_COLUMNAR_ABORTED,
                current_time_nanos(),
                0,
            );
            unsafe {
                std::ptr::copy_nonoverlapping(
                    aborted.to_bytes().as_ptr(),
                    self.slot_header_ptr(slot_idx),
                    MpscRingElementHeader::SIZE,
                );
            }
            slot_seq.store(ticket.wrapping_add(1), Ordering::Release);
            return Err(AbiError::BufferOverflow {
                needed: pad + COLUMNAR_HEADER_SIZE,
                capacity: slot_cap,
            });
        }

        let slot_slice = unsafe { std::slice::from_raw_parts_mut(payload_ptr, slot_cap) };
        slot_slice[..pad].fill(0);

        let written = match write_fn(&mut slot_slice[pad..]) {
            Ok(w) if pad + w <= slot_cap => w,
            Ok(w) => {
                let aborted = MpscRingElementHeader::new(
                    ticket,
                    producer_id,
                    0,
                    FLAG_CHECKSUM_NONE | FLAG_COLUMNAR_ABORTED,
                    current_time_nanos(),
                    0,
                );
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        aborted.to_bytes().as_ptr(),
                        self.slot_header_ptr(slot_idx),
                        MpscRingElementHeader::SIZE,
                    );
                }
                slot_seq.store(ticket.wrapping_add(1), Ordering::Release);
                return Err(AbiError::BufferOverflow {
                    needed: pad + w,
                    capacity: slot_cap,
                });
            }
            Err(e) => {
                let aborted = MpscRingElementHeader::new(
                    ticket,
                    producer_id,
                    0,
                    FLAG_CHECKSUM_NONE | FLAG_COLUMNAR_ABORTED,
                    current_time_nanos(),
                    0,
                );
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        aborted.to_bytes().as_ptr(),
                        self.slot_header_ptr(slot_idx),
                        MpscRingElementHeader::SIZE,
                    );
                }
                slot_seq.store(ticket.wrapping_add(1), Ordering::Release);
                return Err(e);
            }
        };

        let total_len = pad + written;
        let checksum = calculate_blake3_u32(&slot_slice[..total_len]);
        let header = MpscRingElementHeader::new(
            ticket,
            producer_id,
            total_len as u32,
            FLAG_CHECKSUM_BLAKE3 | FLAG_PAYLOAD_ALIGNED_64 | FLAG_PAYLOAD_COLUMNAR,
            current_time_nanos(),
            checksum,
        );
        unsafe {
            std::ptr::copy_nonoverlapping(
                header.to_bytes().as_ptr(),
                self.slot_header_ptr(slot_idx),
                MpscRingElementHeader::SIZE,
            );
        }
        slot_seq.store(ticket.wrapping_add(1), Ordering::Release);
        Ok(ticket)
    }

    /// Borrows the next queued columnar batch slot zero-copy via `MpscPopView`.
    pub fn try_pop_columnar_view(&self) -> Result<MpscPopView<'_>, AbiError> {
        loop {
            let view = self.try_pop_view()?;
            if (view.header().flags & FLAG_COLUMNAR_ABORTED) != 0 {
                view.commit();
                continue;
            }
            if (view.header().flags & FLAG_PAYLOAD_COLUMNAR) == 0 {
                return Err(AbiError::TypeMismatch {
                    expected: "FLAG_PAYLOAD_COLUMNAR slot",
                    found: "non-columnar MPSC slot",
                });
            }
            return Ok(view);
        }
    }

    /// Dequeue and return WIT-compliant `MpscPopResult`
    pub fn pop_result(&self) -> Result<MpscPopResult, AbiError> {
        let (header, payload) = self.try_pop()?;
        let seq = header.sequence_number;
        let slice = CanonicalMemorySlice {
            ptr: payload.as_ptr() as u64,
            len: payload.len() as u64,
            alignment: 64,
            access_mode: MemoryAccessMode::ReadOnly,
        };
        Ok(MpscPopResult {
            header,
            payload_slice: slice,
            sequence_number: seq,
        })
    }

    // ========================================================================
    // HIGH-SPEED TELEMETRY & BATCH LOCK-FREE OPERATIONS
    // ========================================================================

    /// Enqueue a single `f64` telemetry metric using atomic CAS reservation + turnstile commit.
    pub fn try_push_telemetry(
        &self,
        producer_id: u64,
        metric: f64,
        timestamp_ns: u64,
        flags: u32,
    ) -> Result<u64, AbiError> {
        if self.descriptor.element_size < 8 {
            return Err(AbiError::BufferOverflow {
                needed: 8,
                capacity: self.descriptor.element_size as usize,
            });
        }

        let payload = metric.to_le_bytes();
        let checksum = compute_slot_checksum(flags, &payload);
        let capacity = self.descriptor.capacity as u64;
        let mask = capacity - 1;

        let ticket = self.reserve_tickets(1, capacity)?;
        let ts = if timestamp_ns == 0 {
            current_time_nanos()
        } else {
            timestamp_ns
        };
        self.write_telemetry_slot(ticket, mask, producer_id, flags, ts, checksum, &payload);
        Ok(ticket)
    }

    /// Enqueue up to `metrics.len()` telemetry events with a single atomic CAS ticket reservation.
    /// Returns `(first_ticket, committed_count)`.
    pub fn try_push_telemetry_batch(
        &self,
        producer_id: u64,
        metrics: &[f64],
        timestamps_ns: &[u64],
        flags: u32,
    ) -> Result<(u64, usize), AbiError> {
        if metrics.len() != timestamps_ns.len() {
            return Err(AbiError::InvalidDimensions {
                reason: format!(
                    "metrics length ({}) must match timestamps_ns length ({})",
                    metrics.len(),
                    timestamps_ns.len()
                ),
            });
        }
        if self.descriptor.element_size < 8 {
            return Err(AbiError::BufferOverflow {
                needed: 8,
                capacity: self.descriptor.element_size as usize,
            });
        }
        if metrics.is_empty() {
            return Ok((0, 0));
        }

        let capacity = self.descriptor.capacity as u64;
        let mask = capacity - 1;
        let (start_ticket, claimed) = self.reserve_up_to_tickets(metrics.len(), capacity)?;

        let fallback_ts = if timestamps_ns[..claimed].contains(&0) {
            current_time_nanos()
        } else {
            0
        };

        for k in 0..claimed {
            let ticket = start_ticket.wrapping_add(k as u64);
            let payload = metrics[k].to_le_bytes();
            let checksum = compute_slot_checksum(flags, &payload);
            let ts = if timestamps_ns[k] == 0 {
                fallback_ts
            } else {
                timestamps_ns[k]
            };
            self.write_telemetry_slot(ticket, mask, producer_id, flags, ts, checksum, &payload);
        }

        Ok((start_ticket, claimed))
    }

    #[inline(always)]
    fn reserve_tickets(&self, count: u64, capacity: u64) -> Result<u64, AbiError> {
        let mut ticket = self.tail.load(Ordering::Relaxed);
        loop {
            let head = self.head.load(Ordering::Relaxed);
            if ticket.wrapping_add(count).wrapping_sub(head) > capacity {
                let head_acq = self.head.load(Ordering::Acquire);
                if ticket.wrapping_add(count).wrapping_sub(head_acq) > capacity {
                    return Err(AbiError::RingFull {
                        capacity: capacity as usize,
                    });
                }
            }

            match self.tail.compare_exchange_weak(
                ticket,
                ticket.wrapping_add(count),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(ticket),
                Err(actual) => {
                    ticket = actual;
                    std::hint::spin_loop();
                }
            }
        }
    }

    #[inline(always)]
    fn reserve_up_to_tickets(&self, desired: usize, capacity: u64) -> Result<(u64, usize), AbiError> {
        let mut ticket = self.tail.load(Ordering::Relaxed);
        loop {
            let head = self.head.load(Ordering::Acquire);
            let used = ticket.wrapping_sub(head);
            let free = capacity.saturating_sub(used);
            if free == 0 {
                return Err(AbiError::RingFull {
                    capacity: capacity as usize,
                });
            }
            let claim = (desired as u64).min(free);
            match self.tail.compare_exchange_weak(
                ticket,
                ticket.wrapping_add(claim),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok((ticket, claim as usize)),
                Err(actual) => {
                    ticket = actual;
                    std::hint::spin_loop();
                }
            }
        }
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn write_telemetry_slot(
        &self,
        ticket: u64,
        mask: u64,
        producer_id: u64,
        flags: u32,
        timestamp_ns: u64,
        checksum: u32,
        payload: &[u8; 8],
    ) {
        let slot_idx = (ticket & mask) as usize;
        let slot_seq = self.slot_sequence(slot_idx);
        while slot_seq.load(Ordering::Acquire) != ticket {
            std::hint::spin_loop();
        }

        let header = MpscRingElementHeader::new(ticket, producer_id, 8, flags, timestamp_ns, checksum);
        unsafe {
            let header_ptr = self.slot_header_ptr(slot_idx);
            let header_bytes = header.to_bytes();
            std::ptr::copy_nonoverlapping(
                header_bytes.as_ptr(),
                header_ptr,
                MpscRingElementHeader::SIZE,
            );
            let payload_ptr = self.slot_payload_ptr(slot_idx);
            std::ptr::copy_nonoverlapping(payload.as_ptr(), payload_ptr, 8);
        }

        slot_seq.store(ticket.wrapping_add(1), Ordering::Release);
    }

    /// Drain up to `max_batch` telemetry slots into 64-byte aligned reusable scratch buffers.
    pub fn drain_telemetry_batch(
        &self,
        max_batch: usize,
        scratch: &mut SimdBatchScratchBuffers,
    ) -> Result<usize, AbiError> {
        scratch.clear();
        scratch.ensure_capacity(max_batch);
        self.drain_telemetry_slots_with(max_batch, |metric, ts, seq| {
            scratch.metrics.push(metric);
            scratch.timestamps_ns.push(ts);
            scratch.seqs.push(seq);
        })
    }

    /// Drain up to `max_batch` telemetry slots into standard `Vec` scratch buffers.
    pub fn drain_telemetry_batch_into_vecs(
        &self,
        max_batch: usize,
        metrics_out: &mut Vec<f64>,
        timestamps_out: &mut Vec<u64>,
        seqs_out: &mut Vec<u64>,
    ) -> Result<usize, AbiError> {
        metrics_out.clear();
        timestamps_out.clear();
        seqs_out.clear();
        self.drain_telemetry_slots_with(max_batch, |metric, ts, seq| {
            metrics_out.push(metric);
            timestamps_out.push(ts);
            seqs_out.push(seq);
        })
    }

    fn drain_telemetry_slots_with<F>(
        &self,
        max_batch: usize,
        mut on_item: F,
    ) -> Result<usize, AbiError>
    where
        F: FnMut(f64, u64, u64),
    {
        if max_batch == 0 {
            return Ok(0);
        }

        let mut cur_head = self.head.load(Ordering::Relaxed);
        let capacity = self.descriptor.capacity as u64;
        let mask = capacity - 1;
        let max_element_size = self.descriptor.element_size as usize;
        let mut drained = 0usize;

        while drained < max_batch {
            let slot_idx = (cur_head & mask) as usize;
            let slot_seq = self.slot_sequence(slot_idx);
            if slot_seq.load(Ordering::Acquire) != cur_head.wrapping_add(1) {
                break;
            }

            let header = match unsafe {
                let header_ptr = self.slot_header_ptr(slot_idx);
                let header_slice =
                    std::slice::from_raw_parts(header_ptr, MpscRingElementHeader::SIZE);
                MpscRingElementHeader::from_bytes(header_slice)
            } {
                Ok(h) => h,
                Err(e) => {
                    self.flush_batch_head(drained, cur_head);
                    return Err(e);
                }
            };

            let payload_len = header.payload_length as usize;
            if payload_len < 8 || payload_len > max_element_size {
                self.flush_batch_head(drained, cur_head);
                return Err(AbiError::OutOfBounds {
                    offset: 0,
                    len: payload_len.max(8),
                    capacity: max_element_size,
                });
            }

            let payload_slice = unsafe {
                let payload_ptr = self.slot_payload_ptr(slot_idx);
                std::slice::from_raw_parts(payload_ptr, payload_len)
            };

            if let Err(e) = verify_slot_checksum(header.flags, header.checksum, payload_slice) {
                self.flush_batch_head(drained, cur_head);
                return Err(e);
            }

            let metric = f64::from_le_bytes(payload_slice[0..8].try_into().unwrap());
            on_item(metric, header.timestamp_ns, header.sequence_number);

            slot_seq.store(cur_head.wrapping_add(capacity), Ordering::Release);
            cur_head = cur_head.wrapping_add(1);
            drained += 1;

            // Publish intermediate progress every 64 events so producers never stall on large batches
            if (drained & 63) == 0 {
                self.head.store(cur_head, Ordering::Release);
            }
        }

        self.flush_batch_head(drained, cur_head);
        Ok(drained)
    }

    #[inline(always)]
    fn flush_batch_head(&self, drained: usize, cur_head: u64) {
        if drained > 0 {
            self.head.store(cur_head, Ordering::Release);
            self.sync_head_to_memory(cur_head);
        }
    }
}

/// Canonical alias highlighting lock-free CAS + turnstile MPSC semantics.
pub type LockFreeMpscRingBuffer = MpscRingBuffer;

#[inline(always)]
fn compute_slot_checksum(flags: u32, payload: &[u8]) -> u32 {
    match flags & CHECKSUM_FLAG_MASK {
        FLAG_CHECKSUM_BLAKE3 => calculate_blake3_u32(payload),
        FLAG_CHECKSUM_NONE => 0,
        _ => calculate_adler32(payload),
    }
}

#[inline(always)]
fn verify_slot_checksum(flags: u32, expected: u32, payload: &[u8]) -> Result<(), AbiError> {
    if (flags & CHECKSUM_FLAG_MASK) == FLAG_CHECKSUM_NONE {
        return Ok(());
    }
    let valid = match flags & CHECKSUM_FLAG_MASK {
        FLAG_CHECKSUM_BLAKE3 => calculate_blake3_u32(payload) == expected,
        _ => calculate_adler32(payload) == expected,
    };
    if valid {
        Ok(())
    } else {
        Err(AbiError::CryptographicValidationFailed {
            reason: format!(
                "Payload checksum mismatch: expected {:#x}, got calculated checksum",
                expected
            ),
        })
    }
}

// ============================================================================
// ZERO-COPY POP VIEW (RAII)
// ============================================================================

/// RAII Zero-copy payload borrow view.
/// Exposes direct in-memory references to header and payload without copying.
/// Advances `head` and turns the turnstile when dropped or committed.
pub struct MpscPopView<'a> {
    ring: &'a MpscRingBuffer,
    header: MpscRingElementHeader,
    payload_ptr: *const u8,
    payload_len: usize,
    head: u64,
    slot_idx: usize,
    committed: bool,
}

impl<'a> MpscPopView<'a> {
    #[inline(always)]
    pub fn header(&self) -> &MpscRingElementHeader {
        &self.header
    }

    #[inline(always)]
    pub fn payload(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.payload_ptr, self.payload_len) }
    }

    /// Borrows a 64-byte aligned `ColumnarBatchView` directly from the MPSC ring slot
    /// with zero heap allocation or copying.
    pub fn as_columnar_batch(&self) -> Result<ColumnarBatchView<'_>, AbiError> {
        let pad = (64 - (self.payload_ptr as usize & 63)) & 63;
        let slice = self.payload();
        if pad >= slice.len() {
            return Err(AbiError::OutOfBounds {
                offset: pad,
                len: COLUMNAR_HEADER_SIZE,
                capacity: slice.len(),
            });
        }
        ColumnarBatchView::borrow(&slice[pad..])
    }

    #[inline(always)]
    pub fn sequence_number(&self) -> u64 {
        self.header.sequence_number
    }

    #[inline(always)]
    pub fn producer_id(&self) -> u64 {
        self.header.producer_id
    }

    pub fn commit(mut self) {
        self.do_commit();
    }

    fn do_commit(&mut self) {
        if !self.committed {
            self.committed = true;
            let capacity = self.ring.descriptor.capacity as u64;
            let slot_seq = self.ring.slot_sequence(self.slot_idx);
            slot_seq.store(self.head.wrapping_add(capacity), Ordering::Release);
            let next_head = self.head.wrapping_add(1);
            self.ring.head.store(next_head, Ordering::Release);
            self.ring.sync_head_to_memory(next_head);
        }
    }
}

impl<'a> Drop for MpscPopView<'a> {
    fn drop(&mut self) {
        self.do_commit();
    }
}

// ============================================================================
// MICROBENCHMARK & THROUGHPUT MEASUREMENT SUITE
// ============================================================================

/// Throughput and latency execution report comparing lock-free MPSC ring against mutex-guarded ring
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MpscBenchmarkReport {
    pub num_producers: usize,
    pub items_per_producer: usize,
    pub total_items: usize,
    pub payload_size: usize,
    pub lock_free_duration_nanos: u64,
    pub lock_free_throughput_ops_sec: f64,
    pub lock_free_avg_latency_nanos: f64,
    pub mutex_duration_nanos: u64,
    pub mutex_throughput_ops_sec: f64,
    pub mutex_avg_latency_nanos: f64,
    pub speedup_ratio: f64,
    pub latency_reduction_percent: f64,
}

struct MutexRingBuffer {
    capacity: usize,
    queue: Mutex<VecDeque<Vec<u8>>>,
    not_full: Condvar,
    not_empty: Condvar,
}

impl MutexRingBuffer {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            queue: Mutex::new(VecDeque::with_capacity(capacity)),
            not_full: Condvar::new(),
            not_empty: Condvar::new(),
        }
    }

    fn push(&self, item: Vec<u8>) {
        let mut q = self.queue.lock().unwrap();
        while q.len() >= self.capacity {
            q = self.not_full.wait(q).unwrap();
        }
        q.push_back(item);
        self.not_empty.notify_one();
    }

    fn pop(&self) -> Vec<u8> {
        let mut q = self.queue.lock().unwrap();
        while q.is_empty() {
            q = self.not_empty.wait(q).unwrap();
        }
        let item = q.pop_front().unwrap();
        self.not_full.notify_one();
        item
    }
}

/// Run microbenchmark measuring throughput and latency of lock-free MPSC ring buffer
/// versus a standard mutex-guarded ring under multi-producer contention.
pub fn benchmark_mpsc_throughput(
    num_producers: usize,
    items_per_producer: usize,
    payload_size: usize,
) -> MpscBenchmarkReport {
    let total_items = num_producers * items_per_producer;
    // Bounded capacity to induce realistic queue contention
    let ring_capacity = 256u32;
    let payload = vec![0xABu8; payload_size];

    // ------------------------------------------------------------------------
    // 1. Lock-free MPSC Ring Buffer Benchmark
    // ------------------------------------------------------------------------
    let lock_free_ring = Arc::new(
        MpscRingBuffer::new(ring_capacity, payload_size as u32, 1)
            .expect("failed to create lock-free ring"),
    );

    let lf_ring_consumer = Arc::clone(&lock_free_ring);
    let lf_start = Instant::now();

    let consumer_handle = std::thread::spawn(move || {
        let mut popped = 0;
        while popped < total_items {
            match lf_ring_consumer.try_pop_borrow(|_, _| ()) {
                Ok(_) => popped += 1,
                Err(AbiError::RingEmpty) => std::hint::spin_loop(),
                Err(e) => panic!("consumer unexpected error: {:?}", e),
            }
        }
    });

    let mut producer_handles = Vec::with_capacity(num_producers);
    for producer_id in 0..num_producers {
        let ring = Arc::clone(&lock_free_ring);
        let p_payload = payload.clone();
        producer_handles.push(std::thread::spawn(move || {
            let header = MpscRingElementHeader::new(0, producer_id as u64, payload_size as u32, FLAG_CHECKSUM_NONE, 0, 0);
            for _ in 0..items_per_producer {
                loop {
                    match ring.try_push(header, &p_payload) {
                        Ok(_) => break,
                        Err(AbiError::RingFull { .. }) => std::hint::spin_loop(),
                        Err(e) => panic!("producer unexpected error: {:?}", e),
                    }
                }
            }
        }));
    }

    for h in producer_handles {
        h.join().unwrap();
    }
    consumer_handle.join().unwrap();
    let lock_free_duration = lf_start.elapsed();
    let lf_nanos = lock_free_duration.as_nanos() as u64;

    // ------------------------------------------------------------------------
    // 2. Mutex-guarded Ring Buffer Benchmark (Baseline)
    // ------------------------------------------------------------------------
    let mutex_ring = Arc::new(MutexRingBuffer::new(ring_capacity as usize));
    let m_ring_consumer = Arc::clone(&mutex_ring);
    let m_start = Instant::now();

    let m_consumer_handle = std::thread::spawn(move || {
        for _ in 0..total_items {
            let _ = m_ring_consumer.pop();
        }
    });

    let mut m_producer_handles = Vec::with_capacity(num_producers);
    for _ in 0..num_producers {
        let ring = Arc::clone(&mutex_ring);
        let p_payload = payload.clone();
        m_producer_handles.push(std::thread::spawn(move || {
            for _ in 0..items_per_producer {
                ring.push(p_payload.clone());
            }
        }));
    }

    for h in m_producer_handles {
        h.join().unwrap();
    }
    m_consumer_handle.join().unwrap();
    let mutex_duration = m_start.elapsed();
    let m_nanos = mutex_duration.as_nanos() as u64;

    // ------------------------------------------------------------------------
    // Metrics computation
    // ------------------------------------------------------------------------
    let lf_throughput = (total_items as f64) / lock_free_duration.as_secs_f64();
    let lf_avg_latency = (lf_nanos as f64) / (total_items as f64);

    let m_throughput = (total_items as f64) / mutex_duration.as_secs_f64();
    let m_avg_latency = (m_nanos as f64) / (total_items as f64);

    let speedup_ratio = (m_nanos as f64) / (lf_nanos.max(1) as f64);
    let latency_reduction_percent = if m_nanos > lf_nanos {
        ((m_nanos - lf_nanos) as f64 / m_nanos as f64) * 100.0
    } else {
        0.0
    };

    MpscBenchmarkReport {
        num_producers,
        items_per_producer,
        total_items,
        payload_size,
        lock_free_duration_nanos: lf_nanos,
        lock_free_throughput_ops_sec: lf_throughput,
        lock_free_avg_latency_nanos: lf_avg_latency,
        mutex_duration_nanos: m_nanos,
        mutex_throughput_ops_sec: m_throughput,
        mutex_avg_latency_nanos: m_avg_latency,
        speedup_ratio,
        latency_reduction_percent,
    }
}

// ============================================================================
// 64-BYTE ALIGNED REUSABLE SCRATCH BUFFERS (ZERO PER-EVENT HEAP ALLOCATION)
// ============================================================================

const XOR_TS_MIX: u64 = 0x9E37_79B9_7F4A_7C15;
const XOR_SEQ_MIX: u64 = 0xBF58_476D_1CE4_E5B9;

#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct Aligned64Chunk<T: Copy>([T; 8]);

const _: () = assert!(std::mem::size_of::<Aligned64Chunk<f64>>() == 64);
const _: () = assert!(std::mem::align_of::<Aligned64Chunk<f64>>() == 64);
const _: () = assert!(std::mem::size_of::<Aligned64Chunk<u64>>() == 64);
const _: () = assert!(std::mem::align_of::<Aligned64Chunk<u64>>() == 64);

/// Flat, contiguous 64-byte aligned reusable scratch buffer backed by cacheline-aligned chunks.
#[derive(Clone)]
pub struct Aligned64Scratch<T: Copy + Default> {
    chunks: Vec<Aligned64Chunk<T>>,
    len: usize,
}

impl<T: Copy + Default> fmt::Debug for Aligned64Scratch<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aligned64Scratch")
            .field("len", &self.len)
            .field("capacity_elements", &(self.chunks.len() * 8))
            .field("ptr_mod_64", &((self.as_ptr() as usize) % 64))
            .finish()
    }
}

impl<T: Copy + Default> Aligned64Scratch<T> {
    /// Allocate a reusable 64-byte aligned scratch buffer holding at least `min_elements` items.
    pub fn with_capacity(min_elements: usize) -> Self {
        let num_chunks = min_elements.max(8).div_ceil(8);
        Self {
            chunks: vec![Aligned64Chunk([T::default(); 8]); num_chunks],
            len: 0,
        }
    }

    #[inline(always)]
    pub fn clear(&mut self) {
        self.len = 0;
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
    pub fn capacity(&self) -> usize {
        self.chunks.len() * 8
    }

    pub fn ensure_capacity(&mut self, min_elements: usize) {
        let required_chunks = min_elements.max(8).div_ceil(8);
        if self.chunks.len() < required_chunks {
            self.chunks
                .resize(required_chunks, Aligned64Chunk([T::default(); 8]));
        }
    }

    #[inline(always)]
    pub fn push(&mut self, value: T) {
        if self.len >= self.chunks.len() * 8 {
            self.chunks.push(Aligned64Chunk([T::default(); 8]));
        }
        unsafe {
            let base = self.chunks.as_mut_ptr() as *mut T;
            *base.add(self.len) = value;
        }
        self.len += 1;
    }

    #[inline(always)]
    pub fn as_ptr(&self) -> *const T {
        self.chunks.as_ptr() as *const T
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[T] {
        unsafe { std::slice::from_raw_parts(self.as_ptr(), self.len) }
    }

    #[inline(always)]
    pub fn is_64_byte_aligned(&self) -> bool {
        (self.as_ptr() as usize) % 64 == 0
    }
}

impl<T: Copy + Default> Deref for Aligned64Scratch<T> {
    type Target = [T];

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

/// Reusable 64-byte aligned telemetry scratch buffers for zero-allocation SIMD batch draining.
#[derive(Debug, Clone)]
pub struct SimdBatchScratchBuffers {
    pub metrics: Aligned64Scratch<f64>,
    pub timestamps_ns: Aligned64Scratch<u64>,
    pub seqs: Aligned64Scratch<u64>,
}

impl SimdBatchScratchBuffers {
    /// Create pre-allocated 64-byte aligned batch scratch buffers.
    pub fn new(batch_capacity: usize) -> Self {
        Self {
            metrics: Aligned64Scratch::with_capacity(batch_capacity),
            timestamps_ns: Aligned64Scratch::with_capacity(batch_capacity),
            seqs: Aligned64Scratch::with_capacity(batch_capacity),
        }
    }

    #[inline(always)]
    pub fn clear(&mut self) {
        self.metrics.clear();
        self.timestamps_ns.clear();
        self.seqs.clear();
    }

    #[inline(always)]
    pub fn ensure_capacity(&mut self, min_elements: usize) {
        self.metrics.ensure_capacity(min_elements);
        self.timestamps_ns.ensure_capacity(min_elements);
        self.seqs.ensure_capacity(min_elements);
    }

    #[inline(always)]
    pub fn is_64_byte_aligned(&self) -> bool {
        self.metrics.is_64_byte_aligned()
            && self.timestamps_ns.is_64_byte_aligned()
            && self.seqs.is_64_byte_aligned()
    }
}

// ============================================================================
// DYNAMIC MOJO GOVERNOR SIMD BRIDGE (`libhgb_mojo_governor.so`)
// ============================================================================

type MojoMpscSimdBatchReduceFn = unsafe extern "C" fn(
    metrics_ptr: *const f64,
    timestamps_ns_ptr: *const u64,
    seqs_ptr: *const u64,
    count: isize,
    out_sum: *mut f64,
    out_max: *mut f64,
    out_min_seq: *mut u64,
    out_max_seq: *mut u64,
    out_xor_checksum: *mut u64,
) -> i32;

type MojoMpscSimdPidGovernFn = unsafe extern "C" fn(
    metrics_ptr: *const f64,
    timestamps_ns_ptr: *const u64,
    seqs_ptr: *const u64,
    count: isize,
    alpha: f64,
    beta: f64,
    stall_timeout_ns: u64,
    prev_consumer_ts_ns: u64,
    out_ewma_level: *mut f64,
    out_trend: *mut f64,
    out_pid_output: *mut f64,
    out_circuit_state: *mut i32,
    out_stall_detected: *mut i32,
) -> i32;

struct MojoGovernorDlHandle {
    handle: *mut libc::c_void,
}

unsafe impl Send for MojoGovernorDlHandle {}
unsafe impl Sync for MojoGovernorDlHandle {}

impl Drop for MojoGovernorDlHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                libc::dlclose(self.handle);
            }
        }
    }
}

/// Output of vectorized SIMD batch reduction (`hgb_mojo_mpsc_simd_batch_reduce`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SimdBatchReduceResult {
    pub count: usize,
    pub sum: f64,
    pub max: f64,
    pub min_seq: u64,
    pub max_seq: u64,
    pub xor_checksum: u64,
    pub executed_with_mojo: bool,
}

/// Hysteresis governor circuit state matching `pid_adaptive_governor.mojo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum GovernorCircuitState {
    Closed = 0,
    HalfOpen = 1,
    Open = 2,
    Recovery = 3,
}

impl GovernorCircuitState {
    #[inline]
    pub fn from_raw(code: i32) -> Self {
        match code {
            0 => Self::Closed,
            1 => Self::HalfOpen,
            2 => Self::Open,
            3 => Self::Recovery,
            _ => Self::Open,
        }
    }
}

/// Output of SIMD Holt-EWMA predictive PID + stall governance (`hgb_mojo_mpsc_simd_pid_govern`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SimdPidGovernResult {
    pub count: usize,
    pub ewma_level: f64,
    pub ewma_trend: f64,
    pub pid_output: f64,
    pub circuit_state: GovernorCircuitState,
    pub stall_detected: bool,
    pub executed_with_mojo: bool,
}

/// Dynamic runtime loader and C-ABI bridge to `libhgb_mojo_governor.so`.
pub struct MojoGovernorSimdBridge {
    _handle: MojoGovernorDlHandle,
    loaded_path: String,
    batch_reduce_fn: MojoMpscSimdBatchReduceFn,
    pid_govern_fn: MojoMpscSimdPidGovernFn,
}

impl fmt::Debug for MojoGovernorSimdBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MojoGovernorSimdBridge")
            .field("loaded_path", &self.loaded_path)
            .field("symbols_verified", &true)
            .finish()
    }
}

/// # Safety
/// `handle` must be a valid non-null handle returned by `libc::dlopen`, and `symbol`
/// must be a null-terminated ASCII C symbol name.
unsafe fn resolve_dl_symbol<T>(handle: *mut libc::c_void, symbol: &[u8]) -> Option<T> {
    if handle.is_null() || !symbol.ends_with(&[0]) {
        return None;
    }
    let sym_ptr = unsafe { libc::dlsym(handle, symbol.as_ptr() as *const libc::c_char) };
    if sym_ptr.is_null() {
        return None;
    }
    if std::mem::size_of::<T>() != std::mem::size_of::<*mut libc::c_void>() {
        return None;
    }
    Some(unsafe { std::mem::transmute_copy::<*mut libc::c_void, T>(&sym_ptr) })
}

impl MojoGovernorSimdBridge {
    /// Cached global bridge resolved lazily across standard Hagibis library paths.
    pub fn global() -> Option<Arc<Self>> {
        static BRIDGE_CACHE: OnceLock<Option<Arc<MojoGovernorSimdBridge>>> = OnceLock::new();
        BRIDGE_CACHE.get_or_init(Self::discover).clone()
    }

    /// Discover and dynamically load `libhgb_mojo_governor.so` without static linking.
    pub fn discover() -> Option<Arc<Self>> {
        let mut candidates = Vec::new();
        for var in ["HGB_MOJO_GOVERNOR_LIB_PATH", "HGB_MOJO_GOVERNOR_LIB"] {
            if let Ok(env_path) = std::env::var(var) {
                let trimmed = env_path.trim();
                if !trimmed.is_empty() {
                    candidates.push(PathBuf::from(trimmed));
                }
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                candidates.push(PathBuf::from(trimmed).join(".local/lib/libhgb_mojo_governor.so"));
            }
        }
        if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
            let trimmed = target_dir.trim();
            if !trimmed.is_empty() {
                candidates.push(PathBuf::from(trimmed).join("release/libhgb_mojo_governor.so"));
            }
        }
        candidates.push(PathBuf::from(
            "/var/tmp/hagibis-target/release/libhgb_mojo_governor.so",
        ));
        candidates.push(PathBuf::from(
            "/var/tmp/hagibis-lexar-target/release/libhgb_mojo_governor.so",
        ));
        candidates.push(PathBuf::from(
            "/home/toshiba/hagibis/target/release/libhgb_mojo_governor.so",
        ));
        candidates.push(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/release/libhgb_mojo_governor.so"),
        );
        candidates.push(PathBuf::from("target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("../target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("../../target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from(
            "/var/tmp/hagibis-target/debug/libhgb_mojo_governor.so",
        ));
        candidates.push(PathBuf::from("./libhgb_mojo_governor.so"));

        for path in candidates {
            if path.exists() {
                if let Some(bridge) = Self::try_load(&path.to_string_lossy()) {
                    return Some(Arc::new(bridge));
                }
            }
        }

        Self::try_load("libhgb_mojo_governor.so").map(Arc::new)
    }

    /// Load `libhgb_mojo_governor.so` from a specific path or soname and resolve SIMD symbols.
    pub fn try_load(path_or_name: &str) -> Option<Self> {
        let c_name = CString::new(path_or_name).ok()?;
        unsafe {
            let _ = libc::dlerror();
            let handle = libc::dlopen(c_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if handle.is_null() {
                return None;
            }
            let dl_handle = MojoGovernorDlHandle { handle };
            let batch_reduce_fn = resolve_dl_symbol::<MojoMpscSimdBatchReduceFn>(
                handle,
                b"hgb_mojo_mpsc_simd_batch_reduce\0",
            )?;
            let pid_govern_fn = resolve_dl_symbol::<MojoMpscSimdPidGovernFn>(
                handle,
                b"hgb_mojo_mpsc_simd_pid_govern\0",
            )?;

            Some(Self {
                _handle: dl_handle,
                loaded_path: path_or_name.to_string(),
                batch_reduce_fn,
                pid_govern_fn,
            })
        }
    }

    /// Path or library name used to load `libhgb_mojo_governor.so`.
    pub fn loaded_path(&self) -> &str {
        &self.loaded_path
    }

    /// Confirm required Mojo SIMD symbols are bound.
    pub fn verify_symbols_loaded(&self) -> bool {
        (self.batch_reduce_fn as usize) != 0 && (self.pid_govern_fn as usize) != 0
    }

    /// Direct raw C-ABI invocation of `hgb_mojo_mpsc_simd_batch_reduce`.
    ///
    /// # Safety
    /// All input pointers (`metrics_ptr`, `timestamps_ns_ptr`, `seqs_ptr`) must be valid for
    /// `count` readable elements when `count > 0`, and all `out_*` pointers must be valid,
    /// non-null, and writable.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn raw_simd_batch_reduce(
        &self,
        metrics_ptr: *const f64,
        timestamps_ns_ptr: *const u64,
        seqs_ptr: *const u64,
        count: isize,
        out_sum: *mut f64,
        out_max: *mut f64,
        out_min_seq: *mut u64,
        out_max_seq: *mut u64,
        out_xor_checksum: *mut u64,
    ) -> i32 {
        unsafe {
            (self.batch_reduce_fn)(
                metrics_ptr,
                timestamps_ns_ptr,
                seqs_ptr,
                count,
                out_sum,
                out_max,
                out_min_seq,
                out_max_seq,
                out_xor_checksum,
            )
        }
    }

    /// Direct raw C-ABI invocation of `hgb_mojo_mpsc_simd_pid_govern`.
    ///
    /// # Safety
    /// All input pointers must be valid for `count` readable elements when `count > 0`, and
    /// all `out_*` pointers must be valid, non-null, and writable.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn raw_simd_pid_govern(
        &self,
        metrics_ptr: *const f64,
        timestamps_ns_ptr: *const u64,
        seqs_ptr: *const u64,
        count: isize,
        alpha: f64,
        beta: f64,
        stall_timeout_ns: u64,
        prev_consumer_ts_ns: u64,
        out_ewma_level: *mut f64,
        out_trend: *mut f64,
        out_pid_output: *mut f64,
        out_circuit_state: *mut i32,
        out_stall_detected: *mut i32,
    ) -> i32 {
        unsafe {
            (self.pid_govern_fn)(
                metrics_ptr,
                timestamps_ns_ptr,
                seqs_ptr,
                count,
                alpha,
                beta,
                stall_timeout_ns,
                prev_consumer_ts_ns,
                out_ewma_level,
                out_trend,
                out_pid_output,
                out_circuit_state,
                out_stall_detected,
            )
        }
    }

    /// Safe wrapper around `hgb_mojo_mpsc_simd_batch_reduce`.
    pub fn simd_batch_reduce(
        &self,
        metrics: &[f64],
        timestamps_ns: &[u64],
        seqs: &[u64],
    ) -> Result<SimdBatchReduceResult, AbiError> {
        validate_batch_slices(metrics, timestamps_ns, seqs)?;
        let mut out_sum = 0.0f64;
        let mut out_max = 0.0f64;
        let mut out_min_seq = 0u64;
        let mut out_max_seq = 0u64;
        let mut out_xor_checksum = 0u64;

        let rc = unsafe {
            self.raw_simd_batch_reduce(
                metrics.as_ptr(),
                timestamps_ns.as_ptr(),
                seqs.as_ptr(),
                metrics.len() as isize,
                &mut out_sum,
                &mut out_max,
                &mut out_min_seq,
                &mut out_max_seq,
                &mut out_xor_checksum,
            )
        };
        if rc < 0 {
            return Err(AbiError::ExecutionTrapped {
                message: format!("hgb_mojo_mpsc_simd_batch_reduce returned error code {}", rc),
            });
        }

        Ok(SimdBatchReduceResult {
            count: metrics.len(),
            sum: out_sum,
            max: out_max,
            min_seq: out_min_seq,
            max_seq: out_max_seq,
            xor_checksum: out_xor_checksum,
            executed_with_mojo: true,
        })
    }

    /// Safe wrapper around `hgb_mojo_mpsc_simd_pid_govern`.
    #[allow(clippy::too_many_arguments)]
    pub fn simd_pid_govern(
        &self,
        metrics: &[f64],
        timestamps_ns: &[u64],
        seqs: &[u64],
        alpha: f64,
        beta: f64,
        stall_timeout_ns: u64,
        prev_consumer_ts_ns: u64,
        ewma_level: &mut f64,
        ewma_trend: &mut f64,
        circuit_state: &mut i32,
    ) -> Result<SimdPidGovernResult, AbiError> {
        validate_batch_slices(metrics, timestamps_ns, seqs)?;
        let mut out_pid_output = 0.0f64;
        let mut out_stall_detected = 0i32;

        let rc = unsafe {
            self.raw_simd_pid_govern(
                metrics.as_ptr(),
                timestamps_ns.as_ptr(),
                seqs.as_ptr(),
                metrics.len() as isize,
                alpha,
                beta,
                stall_timeout_ns,
                prev_consumer_ts_ns,
                ewma_level,
                ewma_trend,
                &mut out_pid_output,
                circuit_state,
                &mut out_stall_detected,
            )
        };
        if rc < 0 {
            return Err(AbiError::ExecutionTrapped {
                message: format!("hgb_mojo_mpsc_simd_pid_govern returned error code {}", rc),
            });
        }

        Ok(SimdPidGovernResult {
            count: metrics.len(),
            ewma_level: *ewma_level,
            ewma_trend: *ewma_trend,
            pid_output: out_pid_output,
            circuit_state: GovernorCircuitState::from_raw(*circuit_state),
            stall_detected: out_stall_detected != 0,
            executed_with_mojo: true,
        })
    }
}

fn validate_batch_slices(
    metrics: &[f64],
    timestamps_ns: &[u64],
    seqs: &[u64],
) -> Result<(), AbiError> {
    if metrics.len() != timestamps_ns.len() || metrics.len() != seqs.len() {
        return Err(AbiError::InvalidDimensions {
            reason: format!(
                "batch slice lengths mismatch: metrics={}, timestamps_ns={}, seqs={}",
                metrics.len(),
                timestamps_ns.len(),
                seqs.len()
            ),
        });
    }
    Ok(())
}

/// Bit-exact scalar reference implementation of `hgb_mojo_mpsc_simd_batch_reduce`.
pub fn scalar_reference_batch_reduce(
    metrics: &[f64],
    timestamps_ns: &[u64],
    seqs: &[u64],
) -> Result<SimdBatchReduceResult, AbiError> {
    validate_batch_slices(metrics, timestamps_ns, seqs)?;
    if metrics.is_empty() {
        return Ok(SimdBatchReduceResult {
            count: 0,
            sum: 0.0,
            max: 0.0,
            min_seq: 0,
            max_seq: 0,
            xor_checksum: 0,
            executed_with_mojo: false,
        });
    }

    let mut sum = 0.0f64;
    let mut max_val = metrics[0];
    let mut min_seq = seqs[0];
    let mut max_seq = seqs[0];
    let mut xor_checksum = 0u64;

    for i in 0..metrics.len() {
        let m = metrics[i];
        let t = timestamps_ns[i];
        let s = seqs[i];
        sum += m;
        if m > max_val {
            max_val = m;
        }
        if s < min_seq {
            min_seq = s;
        }
        if s > max_seq {
            max_seq = s;
        }
        xor_checksum ^= m.to_bits()
            ^ t.wrapping_mul(XOR_TS_MIX)
            ^ s.wrapping_mul(XOR_SEQ_MIX);
    }

    Ok(SimdBatchReduceResult {
        count: metrics.len(),
        sum,
        max: max_val,
        min_seq,
        max_seq,
        xor_checksum,
        executed_with_mojo: false,
    })
}

/// Canonical scalar reference implementation of `hgb_mojo_mpsc_simd_pid_govern`.
#[allow(clippy::too_many_arguments)]
pub fn scalar_reference_pid_govern(
    metrics: &[f64],
    timestamps_ns: &[u64],
    seqs: &[u64],
    alpha: f64,
    beta: f64,
    stall_timeout_ns: u64,
    prev_consumer_ts_ns: u64,
    ewma_level: &mut f64,
    ewma_trend: &mut f64,
    circuit_state: &mut i32,
) -> Result<SimdPidGovernResult, AbiError> {
    let reduced = scalar_reference_batch_reduce(metrics, timestamps_ns, seqs)?;
    if metrics.is_empty() {
        return Ok(SimdPidGovernResult {
            count: 0,
            ewma_level: *ewma_level,
            ewma_trend: *ewma_trend,
            pid_output: 0.0,
            circuit_state: GovernorCircuitState::from_raw(*circuit_state),
            stall_detected: false,
            executed_with_mojo: false,
        });
    }

    let latest_ts_ns = *timestamps_ns.iter().max().unwrap_or(&0);
    let mut seq_gap = (reduced.max_seq - reduced.min_seq) != (metrics.len() as u64 - 1);
    if !seq_gap {
        for i in 1..seqs.len() {
            if seqs[i] != seqs[i - 1].wrapping_add(1) {
                seq_gap = true;
                break;
            }
        }
    }

    let time_stalled = prev_consumer_ts_ns > 0
        && stall_timeout_ns > 0
        && latest_ts_ns > prev_consumer_ts_ns
        && (latest_ts_ns - prev_consumer_ts_ns) > stall_timeout_ns;
    let stall_detected = time_stalled || seq_gap;

    let clamped_alpha = alpha.clamp(0.001, 1.0);
    let clamped_beta = beta.clamp(0.001, 1.0);
    let batch_mean = reduced.sum / (metrics.len() as f64);
    let batch_signal = 0.7 * batch_mean + 0.3 * reduced.max;

    let prev_level = *ewma_level;
    let prev_trend = *ewma_trend;
    let prev_state = *circuit_state;

    let (level, trend) =
        if prev_consumer_ts_ns == 0 && prev_level == 0.0 && prev_trend == 0.0 && prev_state == 0 {
            (batch_signal, 0.0)
        } else {
            let l = clamped_alpha * batch_signal + (1.0 - clamped_alpha) * (prev_level + prev_trend);
            let tr = clamped_beta * (l - prev_level) + (1.0 - clamped_beta) * prev_trend;
            (l, tr)
        };

    let dt_s = if prev_consumer_ts_ns > 0 && latest_ts_ns > prev_consumer_ts_ns {
        ((latest_ts_ns - prev_consumer_ts_ns) as f64 * 1e-9).clamp(0.001, 1.0)
    } else {
        0.01
    };

    let p_term = 2.0 * level;
    let integral_acc = ((prev_level + level) * 0.5 * dt_s + prev_trend * dt_s).clamp(-10.0, 10.0);
    let i_term = 0.5 * integral_acc;
    let d_term = 1.0 * trend;
    let mut pid_output = p_term + i_term + d_term;

    if stall_detected && pid_output.abs() < 2.5 {
        pid_output = if pid_output >= 0.0 { 2.5 } else { -2.5 };
    }

    let mut cur_state = prev_state;
    let err_mag = pid_output.abs();
    if stall_detected {
        cur_state = 2;
    } else {
        cur_state = match cur_state {
            0 => {
                if err_mag >= 2.5 {
                    2
                } else if err_mag >= 1.0 {
                    1
                } else {
                    0
                }
            }
            1 => {
                if err_mag >= 2.5 {
                    2
                } else if err_mag < 0.5 {
                    0
                } else {
                    1
                }
            }
            2 => {
                if err_mag < 1.5 {
                    3
                } else {
                    2
                }
            }
            3 => {
                if err_mag < 0.5 {
                    0
                } else if err_mag >= 2.5 {
                    2
                } else {
                    3
                }
            }
            _ => 0,
        };
    }

    *ewma_level = level;
    *ewma_trend = trend;
    *circuit_state = cur_state;

    Ok(SimdPidGovernResult {
        count: metrics.len(),
        ewma_level: level,
        ewma_trend: trend,
        pid_output,
        circuit_state: GovernorCircuitState::from_raw(cur_state),
        stall_detected,
        executed_with_mojo: false,
    })
}

// ============================================================================
// MOJO SIMD MPSC TELEMETRY PIPELINE & OPEN-LOOP STALL GUARD
// ============================================================================

/// Open-loop stall watchdog classification and protective throttle decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpenLoopThrottleState {
    Nominal,
    ProbationThrottle,
    CircuitBreakerTripped,
    StallMitigated,
    CoolingRecovery,
}

/// Telemetry batch processing & Mojo SIMD governance report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryBatchReport {
    pub batch_count: usize,
    pub sum_metric: f64,
    pub max_metric: f64,
    pub min_seq: u64,
    pub max_seq: u64,
    pub xor_checksum: u64,
    pub ewma_level: f64,
    pub ewma_trend: f64,
    pub pid_output: f64,
    pub circuit_state: GovernorCircuitState,
    pub stall_detected: bool,
    pub sequence_gap_detected: bool,
    pub executed_with_mojo: bool,
}

/// Real open-loop stall watchdog evaluation report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenLoopHealthReport {
    pub state: OpenLoopThrottleState,
    pub circuit_state: GovernorCircuitState,
    pub stall_detected: bool,
    pub sequence_gap_detected: bool,
    pub chaos_overload: bool,
    pub ring_occupancy_ratio: f64,
    pub throttle_backoff_us: u64,
    pub stalled_duration_ns: u64,
    pub total_dropped: u64,
    pub executed_with_mojo: bool,
}

/// Cloneable multi-producer handle sharing the lock-free MPSC ring and zero-drop counters.
#[derive(Clone)]
pub struct MojoTelemetryProducer {
    ring: Arc<LockFreeMpscRingBuffer>,
    overflow_backpressure_waits: Arc<AtomicU64>,
    total_dropped: Arc<AtomicU64>,
    default_flags: u32,
}

impl MojoTelemetryProducer {
    /// Enqueue a single telemetry event with zero-drop adaptive spin/yield backpressure.
    #[inline]
    pub fn enqueue_telemetry_zero_drop(
        &self,
        producer_id: u64,
        metric: f64,
        timestamp_ns: u64,
    ) -> Result<u64, AbiError> {
        self.enqueue_telemetry_zero_drop_with_flags(
            producer_id,
            metric,
            timestamp_ns,
            self.default_flags,
        )
    }

    /// Enqueue a single telemetry event with explicit integrity flags and zero-drop backpressure.
    pub fn enqueue_telemetry_zero_drop_with_flags(
        &self,
        producer_id: u64,
        metric: f64,
        timestamp_ns: u64,
        flags: u32,
    ) -> Result<u64, AbiError> {
        let mut backoff = 0u32;
        loop {
            match self
                .ring
                .try_push_telemetry(producer_id, metric, timestamp_ns, flags)
            {
                Ok(ticket) => return Ok(ticket),
                Err(AbiError::RingFull { .. }) => {
                    self.overflow_backpressure_waits
                        .fetch_add(1, Ordering::Relaxed);
                    adaptive_spin_yield(&mut backoff);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Enqueue a slice of telemetry events with zero-drop adaptive CAS batching.
    pub fn enqueue_telemetry_batch_zero_drop(
        &self,
        producer_id: u64,
        metrics: &[f64],
        timestamps_ns: &[u64],
    ) -> Result<usize, AbiError> {
        self.enqueue_telemetry_batch_zero_drop_with_flags(
            producer_id,
            metrics,
            timestamps_ns,
            self.default_flags,
        )
    }

    /// Enqueue a slice of telemetry events with explicit flags and zero-drop adaptive backpressure.
    pub fn enqueue_telemetry_batch_zero_drop_with_flags(
        &self,
        producer_id: u64,
        metrics: &[f64],
        timestamps_ns: &[u64],
        flags: u32,
    ) -> Result<usize, AbiError> {
        if metrics.len() != timestamps_ns.len() {
            return Err(AbiError::InvalidDimensions {
                reason: format!(
                    "metrics length ({}) must match timestamps_ns length ({})",
                    metrics.len(),
                    timestamps_ns.len()
                ),
            });
        }
        let mut offset = 0usize;
        let mut backoff = 0u32;
        while offset < metrics.len() {
            match self.ring.try_push_telemetry_batch(
                producer_id,
                &metrics[offset..],
                &timestamps_ns[offset..],
                flags,
            ) {
                Ok((_, claimed)) => {
                    offset += claimed;
                    backoff = 0;
                }
                Err(AbiError::RingFull { .. }) => {
                    self.overflow_backpressure_waits
                        .fetch_add(1, Ordering::Relaxed);
                    adaptive_spin_yield(&mut backoff);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(offset)
    }

    pub fn overflow_backpressure_waits(&self) -> u64 {
        self.overflow_backpressure_waits.load(Ordering::Relaxed)
    }

    pub fn total_dropped(&self) -> u64 {
        self.total_dropped.load(Ordering::Relaxed)
    }
}

#[inline(always)]
fn adaptive_spin_yield(backoff: &mut u32) {
    *backoff += 1;
    if *backoff <= 16 {
        for _ in 0..(*backoff).min(8) {
            std::hint::spin_loop();
        }
    } else {
        std::thread::yield_now();
        *backoff = 0;
    }
}

/// Lock-free MPSC telemetry pipeline backed by Mojo vectorized SIMD batch reduction,
/// Holt-EWMA predictive PID governance, and an open-loop stall watchdog.
pub struct MojoSimdMpscTelemetryPipeline {
    ring: Arc<LockFreeMpscRingBuffer>,
    mojo_bridge: Option<Arc<MojoGovernorSimdBridge>>,
    scratch: SimdBatchScratchBuffers,
    overflow_backpressure_waits: Arc<AtomicU64>,
    total_dropped: Arc<AtomicU64>,
    default_flags: u32,
    batch_size: usize,
    alpha: f64,
    beta: f64,
    stall_timeout_ns: u64,
    last_consumer_ts_ns: u64,
    last_seen_seq: Option<u64>,
    ewma_level: f64,
    ewma_trend: f64,
    last_pid_output: f64,
    circuit_state: i32,
    total_drained: u64,
    total_batches_processed: u64,
    stall_count: u64,
    seq_gap_count: u64,
    last_stall_detected: bool,
    last_seq_gap_detected: bool,
    last_xor_checksum: u64,
    executed_with_mojo: bool,
}

impl MojoSimdMpscTelemetryPipeline {
    /// Create a new telemetry pipeline with owned `Arc<LockFreeMpscRingBuffer>`.
    pub fn new(
        capacity: u32,
        batch_size: usize,
        alpha: f64,
        beta: f64,
        stall_timeout_ns: u64,
    ) -> Result<Self, AbiError> {
        let ring = Arc::new(LockFreeMpscRingBuffer::new(capacity, 16, 0x4D4F_4A4F)?);
        Self::with_ring(ring, batch_size, alpha, beta, stall_timeout_ns)
    }

    /// Wrap an existing `Arc<LockFreeMpscRingBuffer>` in the Mojo SIMD telemetry pipeline.
    pub fn with_ring(
        ring: Arc<LockFreeMpscRingBuffer>,
        batch_size: usize,
        alpha: f64,
        beta: f64,
        stall_timeout_ns: u64,
    ) -> Result<Self, AbiError> {
        if ring.descriptor().element_size < 8 {
            return Err(AbiError::BufferOverflow {
                needed: 8,
                capacity: ring.descriptor().element_size as usize,
            });
        }
        let batch_cap = batch_size.max(16);
        let mojo_bridge = MojoGovernorSimdBridge::global();
        let executed_with_mojo = mojo_bridge.is_some();

        Ok(Self {
            ring,
            mojo_bridge,
            scratch: SimdBatchScratchBuffers::new(batch_cap),
            overflow_backpressure_waits: Arc::new(AtomicU64::new(0)),
            total_dropped: Arc::new(AtomicU64::new(0)),
            default_flags: FLAG_CHECKSUM_NONE,
            batch_size: batch_cap,
            alpha: alpha.clamp(0.001, 1.0),
            beta: beta.clamp(0.001, 1.0),
            stall_timeout_ns,
            last_consumer_ts_ns: 0,
            last_seen_seq: None,
            ewma_level: 0.0,
            ewma_trend: 0.0,
            last_pid_output: 0.0,
            circuit_state: 0,
            total_drained: 0,
            total_batches_processed: 0,
            stall_count: 0,
            seq_gap_count: 0,
            last_stall_detected: false,
            last_seq_gap_detected: false,
            last_xor_checksum: 0,
            executed_with_mojo,
        })
    }

    /// Configure default per-slot checksum flag (`FLAG_CHECKSUM_NONE`, `FLAG_CHECKSUM_ADLER32`, or `FLAG_CHECKSUM_BLAKE3`).
    pub fn with_checksum_flags(mut self, flags: u32) -> Self {
        self.default_flags = flags;
        self
    }

    /// Clone a lock-free multi-producer handle bound to this pipeline's ring & wait counters.
    pub fn producer_handle(&self) -> MojoTelemetryProducer {
        MojoTelemetryProducer {
            ring: Arc::clone(&self.ring),
            overflow_backpressure_waits: Arc::clone(&self.overflow_backpressure_waits),
            total_dropped: Arc::clone(&self.total_dropped),
            default_flags: self.default_flags,
        }
    }

    /// Access the underlying lock-free MPSC ring buffer.
    pub fn ring(&self) -> &Arc<LockFreeMpscRingBuffer> {
        &self.ring
    }

    /// Enqueue a single telemetry metric with zero-drop adaptive spin/yield backpressure.
    #[inline]
    pub fn enqueue_telemetry_zero_drop(
        &self,
        producer_id: u64,
        metric: f64,
        timestamp_ns: u64,
    ) -> Result<u64, AbiError> {
        let mut backoff = 0u32;
        loop {
            match self.ring.try_push_telemetry(
                producer_id,
                metric,
                timestamp_ns,
                self.default_flags,
            ) {
                Ok(ticket) => return Ok(ticket),
                Err(AbiError::RingFull { .. }) => {
                    self.overflow_backpressure_waits
                        .fetch_add(1, Ordering::Relaxed);
                    adaptive_spin_yield(&mut backoff);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Enqueue a batch of telemetry metrics with zero-drop adaptive backpressure.
    pub fn enqueue_telemetry_batch_zero_drop(
        &self,
        producer_id: u64,
        metrics: &[f64],
        timestamps_ns: &[u64],
    ) -> Result<usize, AbiError> {
        self.producer_handle()
            .enqueue_telemetry_batch_zero_drop(producer_id, metrics, timestamps_ns)
    }

    /// Drain a batch into 64-byte aligned reusable scratch buffers and evaluate via
    /// Mojo `hgb_mojo_mpsc_simd_batch_reduce` + `hgb_mojo_mpsc_simd_pid_govern`.
    pub fn drain_and_govern_batch(&mut self) -> Result<TelemetryBatchReport, AbiError> {
        let count = self
            .ring
            .drain_telemetry_batch(self.batch_size, &mut self.scratch)?;

        if count == 0 {
            return Ok(TelemetryBatchReport {
                batch_count: 0,
                sum_metric: 0.0,
                max_metric: 0.0,
                min_seq: 0,
                max_seq: 0,
                xor_checksum: 0,
                ewma_level: self.ewma_level,
                ewma_trend: self.ewma_trend,
                pid_output: self.last_pid_output,
                circuit_state: GovernorCircuitState::from_raw(self.circuit_state),
                stall_detected: false,
                sequence_gap_detected: false,
                executed_with_mojo: self.executed_with_mojo,
            });
        }

        let metrics = self.scratch.metrics.as_slice();
        let timestamps = self.scratch.timestamps_ns.as_slice();
        let seqs = self.scratch.seqs.as_slice();

        let (reduced, mut pid_res) = if let Some(bridge) = &self.mojo_bridge {
            let r = bridge.simd_batch_reduce(metrics, timestamps, seqs)?;
            let g = bridge.simd_pid_govern(
                metrics,
                timestamps,
                seqs,
                self.alpha,
                self.beta,
                self.stall_timeout_ns,
                self.last_consumer_ts_ns,
                &mut self.ewma_level,
                &mut self.ewma_trend,
                &mut self.circuit_state,
            )?;
            (r, g)
        } else {
            let r = scalar_reference_batch_reduce(metrics, timestamps, seqs)?;
            let g = scalar_reference_pid_govern(
                metrics,
                timestamps,
                seqs,
                self.alpha,
                self.beta,
                self.stall_timeout_ns,
                self.last_consumer_ts_ns,
                &mut self.ewma_level,
                &mut self.ewma_trend,
                &mut self.circuit_state,
            )?;
            (r, g)
        };

        let intra_seq_gap = (reduced.max_seq - reduced.min_seq) != (count as u64 - 1)
            || pid_res.stall_detected
                && timestamps
                    .iter()
                    .copied()
                    .max()
                    .unwrap_or(0)
                    .saturating_sub(self.last_consumer_ts_ns)
                    <= self.stall_timeout_ns;

        let inter_seq_gap = match self.last_seen_seq {
            Some(prev_seq) => seqs[0] != prev_seq.wrapping_add(1),
            None => false,
        };
        let seq_gap = intra_seq_gap || inter_seq_gap;
        if inter_seq_gap && !pid_res.stall_detected {
            pid_res.stall_detected = true;
            self.circuit_state = 2;
            pid_res.circuit_state = GovernorCircuitState::Open;
            if pid_res.pid_output.abs() < 2.5 {
                pid_res.pid_output = 2.5;
            }
        }

        self.last_seen_seq = Some(reduced.max_seq);
        let latest_ts = timestamps.iter().copied().max().unwrap_or(0);
        if latest_ts > self.last_consumer_ts_ns {
            self.last_consumer_ts_ns = latest_ts;
        }

        self.total_drained += count as u64;
        self.total_batches_processed += 1;
        self.last_pid_output = pid_res.pid_output;
        self.last_xor_checksum = reduced.xor_checksum;
        self.last_stall_detected = pid_res.stall_detected;
        self.last_seq_gap_detected = seq_gap;
        self.executed_with_mojo = reduced.executed_with_mojo && pid_res.executed_with_mojo;

        if pid_res.stall_detected {
            self.stall_count += 1;
        }
        if seq_gap {
            self.seq_gap_count += 1;
        }

        Ok(TelemetryBatchReport {
            batch_count: count,
            sum_metric: reduced.sum,
            max_metric: reduced.max,
            min_seq: reduced.min_seq,
            max_seq: reduced.max_seq,
            xor_checksum: reduced.xor_checksum,
            ewma_level: pid_res.ewma_level,
            ewma_trend: pid_res.ewma_trend,
            pid_output: pid_res.pid_output,
            circuit_state: pid_res.circuit_state,
            stall_detected: pid_res.stall_detected,
            sequence_gap_detected: seq_gap,
            executed_with_mojo: self.executed_with_mojo,
        })
    }

    /// Evaluate open-loop stall health, sequence continuity, and chaos overload,
    /// returning deterministic protective throttle actions (`CircuitBreakerTripped` / `StallMitigated`).
    pub fn evaluate_open_loop_health(&mut self, now_ns: u64) -> OpenLoopHealthReport {
        let available = self.ring.available() as f64;
        let capacity = self.ring.descriptor().capacity as f64;
        let ring_occupancy_ratio = if capacity > 0.0 {
            available / capacity
        } else {
            0.0
        };

        let stalled_duration_ns = if self.last_consumer_ts_ns > 0 && now_ns > self.last_consumer_ts_ns
        {
            now_ns - self.last_consumer_ts_ns
        } else {
            0
        };

        let watchdog_time_stall = available > 0.0
            && self.stall_timeout_ns > 0
            && stalled_duration_ns > self.stall_timeout_ns;
        let stall_detected = watchdog_time_stall || self.last_stall_detected;
        let sequence_gap_detected = self.last_seq_gap_detected;
        let chaos_overload = ring_occupancy_ratio >= 0.90 || self.last_pid_output.abs() >= 2.5;

        let state = if watchdog_time_stall {
            self.circuit_state = 2;
            self.stall_count += 1;
            OpenLoopThrottleState::StallMitigated
        } else if sequence_gap_detected || chaos_overload || self.circuit_state == 2 {
            self.circuit_state = 2;
            if self.last_stall_detected && !sequence_gap_detected && ring_occupancy_ratio < 0.90 {
                OpenLoopThrottleState::StallMitigated
            } else {
                OpenLoopThrottleState::CircuitBreakerTripped
            }
        } else if self.circuit_state == 3 {
            OpenLoopThrottleState::CoolingRecovery
        } else if self.circuit_state == 1 {
            OpenLoopThrottleState::ProbationThrottle
        } else {
            OpenLoopThrottleState::Nominal
        };

        let throttle_backoff_us = match state {
            OpenLoopThrottleState::Nominal => 0,
            OpenLoopThrottleState::CoolingRecovery => 100,
            OpenLoopThrottleState::ProbationThrottle => {
                ((self.last_pid_output.abs() * 250.0) as u64).clamp(150, 2_000)
            }
            OpenLoopThrottleState::StallMitigated => {
                let over_us = stalled_duration_ns / 1_000;
                over_us.clamp(500, 50_000)
            }
            OpenLoopThrottleState::CircuitBreakerTripped => {
                let pid_scale = (self.last_pid_output.abs() * 1_000.0) as u64;
                pid_scale.clamp(2_000, 100_000)
            }
        };

        OpenLoopHealthReport {
            state,
            circuit_state: GovernorCircuitState::from_raw(self.circuit_state),
            stall_detected,
            sequence_gap_detected,
            chaos_overload,
            ring_occupancy_ratio,
            throttle_backoff_us,
            stalled_duration_ns,
            total_dropped: self.total_dropped.load(Ordering::Relaxed),
            executed_with_mojo: self.executed_with_mojo,
        }
    }

    /// Force-advance sequence/timestamp tracking after external test injection or recovery reset.
    pub fn reset_governance_state(&mut self) {
        self.last_consumer_ts_ns = 0;
        self.last_seen_seq = None;
        self.ewma_level = 0.0;
        self.ewma_trend = 0.0;
        self.last_pid_output = 0.0;
        self.circuit_state = 0;
        self.last_stall_detected = false;
        self.last_seq_gap_detected = false;
    }

    pub fn scratch_metrics(&self) -> &[f64] {
        self.scratch.metrics.as_slice()
    }

    pub fn scratch_timestamps_ns(&self) -> &[u64] {
        self.scratch.timestamps_ns.as_slice()
    }

    pub fn scratch_seqs(&self) -> &[u64] {
        self.scratch.seqs.as_slice()
    }

    pub fn are_scratch_buffers_64_byte_aligned(&self) -> bool {
        self.scratch.is_64_byte_aligned()
    }

    pub fn total_drained(&self) -> u64 {
        self.total_drained
    }

    pub fn total_dropped(&self) -> u64 {
        self.total_dropped.load(Ordering::Relaxed)
    }

    pub fn overflow_backpressure_waits(&self) -> u64 {
        self.overflow_backpressure_waits.load(Ordering::Relaxed)
    }

    pub fn total_batches_processed(&self) -> u64 {
        self.total_batches_processed
    }

    pub fn stall_count(&self) -> u64 {
        self.stall_count
    }

    pub fn seq_gap_count(&self) -> u64 {
        self.seq_gap_count
    }

    pub fn executed_with_mojo(&self) -> bool {
        self.executed_with_mojo
    }

    pub fn mojo_library_path(&self) -> Option<&str> {
        self.mojo_bridge.as_ref().map(|b| b.loaded_path())
    }

    /// High-throughput multi-producer zero-drop Mojo SIMD benchmark entrypoint.
    pub fn benchmark_mojo_simd_mpsc_1m_events(
        num_producers: usize,
        events_per_producer: usize,
    ) -> Result<MojoSimdMpscBenchmarkReport, AbiError> {
        benchmark_mojo_simd_mpsc_1m_events(num_producers, events_per_producer)
    }
}

/// Performance & integrity report from `benchmark_mojo_simd_mpsc_1m_events`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MojoSimdMpscBenchmarkReport {
    pub num_producers: usize,
    pub events_per_producer: usize,
    pub total_events: usize,
    pub total_dropped: u64,
    pub overflow_backpressure_waits: u64,
    pub batches_processed: u64,
    pub duration_nanos: u64,
    pub throughput_events_per_sec: f64,
    pub avg_latency_nanos: f64,
    pub sum_metric: f64,
    pub max_metric: f64,
    pub min_seq: u64,
    pub max_seq: u64,
    pub combined_xor_checksum: u64,
    pub final_ewma_level: f64,
    pub final_ewma_trend: f64,
    pub final_pid_output: f64,
    pub final_circuit_state: GovernorCircuitState,
    pub executed_with_mojo: bool,
    pub mojo_library_path: Option<String>,
}

/// Executes a real concurrent multi-producer telemetry benchmark through
/// `LockFreeMpscRingBuffer` + `MojoSimdMpscTelemetryPipeline` with zero drops and
/// vectorized Mojo SIMD batch reduction + Holt-EWMA PID governance.
pub fn benchmark_mojo_simd_mpsc_1m_events(
    num_producers: usize,
    events_per_producer: usize,
) -> Result<MojoSimdMpscBenchmarkReport, AbiError> {
    let total_events = num_producers * events_per_producer;
    let ring_capacity = 8192u32;
    let batch_size = 512usize;
    let mut pipeline = MojoSimdMpscTelemetryPipeline::new(
        ring_capacity,
        batch_size,
        0.30,
        0.10,
        5_000_000_000, // 5s generous timeout for busy CPU tests
    )?;

    let mut producer_handles = Vec::with_capacity(num_producers);
    let start_barrier = Arc::new(std::sync::Barrier::new(num_producers + 1));

    for prod_id in 0..num_producers {
        let producer = pipeline.producer_handle();
        let barrier = Arc::clone(&start_barrier);
        producer_handles.push(std::thread::spawn(move || -> Result<(), AbiError> {
            const CHUNK: usize = 64;
            let mut metrics_chunk = [0.0f64; CHUNK];
            let mut ts_chunk = [0u64; CHUNK];
            let base_ts = 1_700_000_000_000_000_000u64 + (prod_id as u64) * 100;

            barrier.wait();

            let mut pushed = 0usize;
            while pushed < events_per_producer {
                let n = (events_per_producer - pushed).min(CHUNK);
                for k in 0..n {
                    let idx = pushed + k;
                    metrics_chunk[k] = 0.05 + (((prod_id + idx) & 7) as f64) * 0.01;
                    ts_chunk[k] = base_ts + (idx as u64);
                }
                producer.enqueue_telemetry_batch_zero_drop(
                    prod_id as u64,
                    &metrics_chunk[..n],
                    &ts_chunk[..n],
                )?;
                pushed += n;
            }
            Ok(())
        }));
    }

    start_barrier.wait();
    let bench_start = Instant::now();

    let mut drained_total = 0usize;
    let mut total_sum = 0.0f64;
    let mut global_max = f64::NEG_INFINITY;
    let mut global_min_seq = u64::MAX;
    let mut global_max_seq = 0u64;
    let mut combined_xor = 0u64;
    let mut last_report: Option<TelemetryBatchReport> = None;

    while drained_total < total_events {
        let rep = pipeline.drain_and_govern_batch()?;
        if rep.batch_count > 0 {
            drained_total += rep.batch_count;
            total_sum += rep.sum_metric;
            if rep.max_metric > global_max {
                global_max = rep.max_metric;
            }
            if rep.min_seq < global_min_seq {
                global_min_seq = rep.min_seq;
            }
            if rep.max_seq > global_max_seq {
                global_max_seq = rep.max_seq;
            }
            combined_xor ^= rep.xor_checksum;
            last_report = Some(rep);
        } else {
            std::hint::spin_loop();
        }
    }

    for h in producer_handles {
        h.join().map_err(|_| AbiError::ExecutionTrapped {
            message: "producer thread panicked during benchmark".to_string(),
        })??;
    }

    let elapsed = bench_start.elapsed();
    let duration_nanos = elapsed.as_nanos().max(1) as u64;
    let throughput_events_per_sec = (total_events as f64) / elapsed.as_secs_f64();
    let avg_latency_nanos = (duration_nanos as f64) / (total_events.max(1) as f64);

    let last = last_report.unwrap_or(TelemetryBatchReport {
        batch_count: 0,
        sum_metric: 0.0,
        max_metric: 0.0,
        min_seq: 0,
        max_seq: 0,
        xor_checksum: 0,
        ewma_level: 0.0,
        ewma_trend: 0.0,
        pid_output: 0.0,
        circuit_state: GovernorCircuitState::Closed,
        stall_detected: false,
        sequence_gap_detected: false,
        executed_with_mojo: pipeline.executed_with_mojo(),
    });

    Ok(MojoSimdMpscBenchmarkReport {
        num_producers,
        events_per_producer,
        total_events,
        total_dropped: pipeline.total_dropped(),
        overflow_backpressure_waits: pipeline.overflow_backpressure_waits(),
        batches_processed: pipeline.total_batches_processed(),
        duration_nanos,
        throughput_events_per_sec,
        avg_latency_nanos,
        sum_metric: total_sum,
        max_metric: if global_max.is_finite() { global_max } else { 0.0 },
        min_seq: if global_min_seq == u64::MAX { 0 } else { global_min_seq },
        max_seq: global_max_seq,
        combined_xor_checksum: combined_xor,
        final_ewma_level: last.ewma_level,
        final_ewma_trend: last.ewma_trend,
        final_pid_output: last.pid_output,
        final_circuit_state: last.circuit_state,
        executed_with_mojo: pipeline.executed_with_mojo(),
        mojo_library_path: pipeline.mojo_library_path().map(str::to_string),
    })
}

#[cfg(test)]
mod mojo_simd_mpsc_unit_tests {
    use super::*;

    #[test]
    fn test_aligned_scratch_64_byte_alignment() {
        let scratch = SimdBatchScratchBuffers::new(100);
        assert!(scratch.is_64_byte_aligned());
        assert_eq!((scratch.metrics.as_ptr() as usize) % 64, 0);
        assert_eq!((scratch.timestamps_ns.as_ptr() as usize) % 64, 0);
        assert_eq!((scratch.seqs.as_ptr() as usize) % 64, 0);
    }

    #[test]
    fn test_mojo_bridge_batch_reduce_parity_unit() {
        let bridge = MojoGovernorSimdBridge::global()
            .expect("libhgb_mojo_governor.so must load via MojoGovernorSimdBridge");
        assert!(bridge.verify_symbols_loaded());

        let metrics = vec![0.12, -0.5, 2.75, 0.04, 1.33, 0.89, 3.14, 0.01, 0.25];
        let timestamps: Vec<u64> = (0..metrics.len()).map(|i| 1_000_000 + (i as u64) * 50).collect();
        let seqs: Vec<u64> = (100..100 + metrics.len() as u64).collect();

        let mojo_res = bridge
            .simd_batch_reduce(&metrics, &timestamps, &seqs)
            .expect("mojo simd_batch_reduce");
        let ref_res =
            scalar_reference_batch_reduce(&metrics, &timestamps, &seqs).expect("scalar ref");

        assert!(mojo_res.executed_with_mojo);
        assert!((mojo_res.sum - ref_res.sum).abs() < 1e-6);
        assert!((mojo_res.max - ref_res.max).abs() < 1e-6);
        assert_eq!(mojo_res.min_seq, ref_res.min_seq);
        assert_eq!(mojo_res.max_seq, ref_res.max_seq);
        assert_eq!(mojo_res.xor_checksum, ref_res.xor_checksum);
    }

    #[test]
    fn test_pipeline_zero_drop_backpressure_small_ring_unit() {
        let mut pipeline =
            MojoSimdMpscTelemetryPipeline::new(16, 8, 0.3, 0.1, 1_000_000_000).unwrap();
        assert!(pipeline.are_scratch_buffers_64_byte_aligned());
        assert!(pipeline.executed_with_mojo());

        let prod = pipeline.producer_handle();
        let handle = std::thread::spawn(move || {
            for i in 0..256u64 {
                prod.enqueue_telemetry_zero_drop(1, 0.1, 10_000 + i).unwrap();
            }
        });

        let mut total = 0usize;
        while total < 256 {
            let rep = pipeline.drain_and_govern_batch().unwrap();
            total += rep.batch_count;
            if rep.batch_count == 0 {
                std::thread::yield_now();
            }
        }
        handle.join().unwrap();

        assert_eq!(total, 256);
        assert_eq!(pipeline.total_dropped(), 0);
        assert_eq!(pipeline.total_drained(), 256);
    }

    #[test]
    fn test_mpsc_zero_copy_columnar_batch_push_and_borrow() {
        use crate::canonical_abi_shm_views::{ColumnarBatchWriter, ColumnarFieldType};

        let ring = MpscRingBuffer::new(8, 2048, 7007).expect("create columnar MPSC ring");
        let vals: [f32; 4] = [1.5, 2.5, 3.5, 4.5];
        let seqs: [u64; 4] = [100, 101, 102, 103];

        let ticket = ring
            .try_push_columnar_batch(42, |slot_buf| {
                assert_eq!((slot_buf.as_ptr() as usize) % 64, 0);
                let mut w = ColumnarBatchWriter::new(slot_buf, 7007, 1, 555_000, 4, 2)?;
                w.push_fixed_column("vals", ColumnarFieldType::F32, &vals, None)?;
                w.push_fixed_column("seqs", ColumnarFieldType::U64, &seqs, None)?;
                w.finish()
            })
            .expect("push columnar batch directly into MPSC slot");
        assert_eq!(ticket, 0);

        let pop_view = ring.try_pop_columnar_view().expect("pop columnar view");
        let batch = pop_view.as_columnar_batch().expect("borrow columnar batch");
        assert_eq!(batch.num_rows(), 4);
        assert_eq!(batch.column_typed::<f32>(0).unwrap(), &vals);
        assert_eq!(batch.column_typed::<u64>(1).unwrap(), &seqs);
        assert_eq!(
            (batch.column_typed::<f32>(0).unwrap().as_ptr() as usize) % 64,
            0
        );
        pop_view.commit();
        assert!(ring.is_empty());
    }
}
