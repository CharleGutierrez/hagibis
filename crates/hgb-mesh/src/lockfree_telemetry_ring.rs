//! # Lock-Free Cache-Padded SPSC & MPMC Telemetry Ring Buffers
//!
//! Zero-mutex, zero-allocation hot-path ring buffers for sub-microsecond telemetry
//! streaming across `hgb-mesh` and `hgb-daemon` IPC:
//! - `TelemetrySpscRecord`: 256-byte `#[repr(C, align(64))]` C-ABI telemetry frame with
//!   zero uninitialized padding bytes and IEEE CRC32 integrity verification.
//! - `LockFreeSpscTelemetryRing<T>` / `SpscRingProducer<T>` / `SpscRingConsumer<T>`:
//!   Single-Producer Single-Consumer ring with Acquire/Release ordering and separate
//!   64-byte cache-aligned head/tail cursors.
//! - `LockFreeMpmcRingBuffer<T>`: Bounded Vyukov lock-free Multi-Producer Multi-Consumer
//!   ring buffer with cache-padded per-slot `AtomicU64` sequence numbers, `MaybeUninit<T>`,
//!   full `Drop` cleanup, and atomic metrics snapshots.

use std::cell::{Cell, UnsafeCell};
use std::mem::{size_of, MaybeUninit};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{MeshError, Result};

/// Magic tag identifying a valid `TelemetrySpscRecord` ("HGTR")
pub const TELEMETRY_RECORD_MAGIC: u32 = 0x4847_5452;

/// Maximum inline payload bytes inside `TelemetrySpscRecord`
pub const TELEMETRY_RECORD_PAYLOAD_MAX: usize = 184;

/// Metric classification tags for `TelemetrySpscRecord::metric_kind`
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TelemetryMetricKind {
    CpuAndBranch = 1,
    AstTokenVelocity = 2,
    MeshLatency = 3,
    ConsensusCommit = 4,
    VectorSync = 5,
    DaemonIpc = 6,
}

/// 64-byte cache-line aligned atomic wrapper to eliminate false sharing across cores.
#[repr(align(64))]
pub struct CacheLinePadded<T> {
    pub value: T,
}

impl<T> CacheLinePadded<T> {
    #[inline]
    pub const fn new(value: T) -> Self {
        Self { value }
    }
}

/// Computes IEEE 802.3 CRC32 checksum in pure Rust (zero external dependencies).
#[inline]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Computes deterministic 64-bit FNV-1a hash of a node/span identifier.
#[inline]
pub fn fnv1a_hash64(input: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in input.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Fixed 256-byte, 64-byte aligned C-ABI telemetry frame compatible with zero-copy byte casts.
///
/// Layout has zero uninitialized padding bytes:
/// - `0..8`:   `timestamp_ns`
/// - `8..16`:  `span_id`
/// - `16..24`: `node_hash`
/// - `24..28`: `metric_kind`
/// - `28..32`: `payload_len`
/// - `32..36`: `cpu_busy_pct`
/// - `36..40`: `ipc`
/// - `40..44`: `icache_miss_pct`
/// - `44..48`: `branch_mispredict_pct`
/// - `48..52`: `exhaustion_prob_500ms`
/// - `52..56`: `ast_token_velocity`
/// - `56..64`: `latency_us`
/// - `64..68`: `magic` (`0x4847_5452`)
/// - `68..252`: `payload` (`[u8; 184]`)
/// - `252..256`: `checksum` (CRC32 over bytes `0..252`)
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct TelemetrySpscRecord {
    pub timestamp_ns: u64,
    pub span_id: u64,
    pub node_hash: u64,
    pub metric_kind: u32,
    pub payload_len: u32,
    pub cpu_busy_pct: f32,
    pub ipc: f32,
    pub icache_miss_pct: f32,
    pub branch_mispredict_pct: f32,
    pub exhaustion_prob_500ms: f32,
    pub ast_token_velocity: f32,
    pub latency_us: u64,
    pub magic: u32,
    pub payload: [u8; TELEMETRY_RECORD_PAYLOAD_MAX],
    pub checksum: u32,
}

const _: () = assert!(size_of::<TelemetrySpscRecord>() == 256);
const _: () = assert!(std::mem::align_of::<TelemetrySpscRecord>() == 64);

impl Default for TelemetrySpscRecord {
    fn default() -> Self {
        let mut rec = Self {
            timestamp_ns: 0,
            span_id: 0,
            node_hash: 0,
            metric_kind: TelemetryMetricKind::CpuAndBranch as u32,
            payload_len: 0,
            cpu_busy_pct: 0.0,
            ipc: 0.0,
            icache_miss_pct: 0.0,
            branch_mispredict_pct: 0.0,
            exhaustion_prob_500ms: 0.0,
            ast_token_velocity: 0.0,
            latency_us: 0,
            magic: TELEMETRY_RECORD_MAGIC,
            payload: [0u8; TELEMETRY_RECORD_PAYLOAD_MAX],
            checksum: 0,
        };
        rec.recompute_checksum();
        rec
    }
}

impl PartialEq for TelemetrySpscRecord {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl std::fmt::Debug for TelemetrySpscRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelemetrySpscRecord")
            .field("timestamp_ns", &self.timestamp_ns)
            .field("span_id", &self.span_id)
            .field("node_hash", &self.node_hash)
            .field("metric_kind", &self.metric_kind)
            .field("payload_len", &self.payload_len)
            .field("cpu_busy_pct", &self.cpu_busy_pct)
            .field("ipc", &self.ipc)
            .field("icache_miss_pct", &self.icache_miss_pct)
            .field("branch_mispredict_pct", &self.branch_mispredict_pct)
            .field("exhaustion_prob_500ms", &self.exhaustion_prob_500ms)
            .field("ast_token_velocity", &self.ast_token_velocity)
            .field("latency_us", &self.latency_us)
            .field("magic", &format_args!("0x{:08X}", self.magic))
            .field("checksum", &format_args!("0x{:08X}", self.checksum))
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct TelemetryRecordSerdeRepr {
    timestamp_ns: u64,
    span_id: u64,
    node_hash: u64,
    metric_kind: u32,
    cpu_busy_pct: f32,
    ipc: f32,
    icache_miss_pct: f32,
    branch_mispredict_pct: f32,
    exhaustion_prob_500ms: f32,
    ast_token_velocity: f32,
    latency_us: u64,
    payload: Vec<u8>,
}

impl Serialize for TelemetrySpscRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let repr = TelemetryRecordSerdeRepr {
            timestamp_ns: self.timestamp_ns,
            span_id: self.span_id,
            node_hash: self.node_hash,
            metric_kind: self.metric_kind,
            cpu_busy_pct: self.cpu_busy_pct,
            ipc: self.ipc,
            icache_miss_pct: self.icache_miss_pct,
            branch_mispredict_pct: self.branch_mispredict_pct,
            exhaustion_prob_500ms: self.exhaustion_prob_500ms,
            ast_token_velocity: self.ast_token_velocity,
            latency_us: self.latency_us,
            payload: self.payload_slice().to_vec(),
        };
        repr.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TelemetrySpscRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let repr = TelemetryRecordSerdeRepr::deserialize(deserializer)?;
        let mut rec = Self::new(repr.span_id, repr.node_hash, repr.metric_kind)
            .with_timestamp_ns(repr.timestamp_ns)
            .with_metrics(
                repr.cpu_busy_pct,
                repr.ipc,
                repr.icache_miss_pct,
                repr.branch_mispredict_pct,
                repr.exhaustion_prob_500ms,
                repr.ast_token_velocity,
                repr.latency_us,
            )
            .with_payload(&repr.payload);
        rec.recompute_checksum();
        Ok(rec)
    }
}

impl TelemetrySpscRecord {
    /// Creates a new telemetry record stamped with current UNIX epoch nanoseconds.
    pub fn new(span_id: u64, node_hash: u64, metric_kind: u32) -> Self {
        let timestamp_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let mut rec = Self {
            timestamp_ns,
            span_id,
            node_hash,
            metric_kind,
            payload_len: 0,
            cpu_busy_pct: 0.0,
            ipc: 0.0,
            icache_miss_pct: 0.0,
            branch_mispredict_pct: 0.0,
            exhaustion_prob_500ms: 0.0,
            ast_token_velocity: 0.0,
            latency_us: 0,
            magic: TELEMETRY_RECORD_MAGIC,
            payload: [0u8; TELEMETRY_RECORD_PAYLOAD_MAX],
            checksum: 0,
        };
        rec.recompute_checksum();
        rec
    }

    pub fn with_timestamp_ns(mut self, timestamp_ns: u64) -> Self {
        self.timestamp_ns = timestamp_ns;
        self.recompute_checksum();
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_metrics(
        mut self,
        cpu_busy_pct: f32,
        ipc: f32,
        icache_miss_pct: f32,
        branch_mispredict_pct: f32,
        exhaustion_prob_500ms: f32,
        ast_token_velocity: f32,
        latency_us: u64,
    ) -> Self {
        self.cpu_busy_pct = cpu_busy_pct;
        self.ipc = ipc;
        self.icache_miss_pct = icache_miss_pct;
        self.branch_mispredict_pct = branch_mispredict_pct;
        self.exhaustion_prob_500ms = exhaustion_prob_500ms;
        self.ast_token_velocity = ast_token_velocity;
        self.latency_us = latency_us;
        self.recompute_checksum();
        self
    }

    pub fn with_payload(mut self, bytes: &[u8]) -> Self {
        let len = bytes.len().min(TELEMETRY_RECORD_PAYLOAD_MAX);
        self.payload.fill(0);
        self.payload[..len].copy_from_slice(&bytes[..len]);
        self.payload_len = len as u32;
        self.recompute_checksum();
        self
    }

    /// Recomputes CRC32 over bytes `0..252`.
    #[inline]
    pub fn recompute_checksum(&mut self) {
        self.magic = TELEMETRY_RECORD_MAGIC;
        let ptr = (self as *const Self).cast::<u8>();
        // SAFETY: `TelemetrySpscRecord` is 256 bytes `#[repr(C, align(64))]` with zero padding.
        let prefix = unsafe { std::slice::from_raw_parts(ptr, 252) };
        self.checksum = crc32_ieee(prefix);
    }

    /// Verifies magic, payload bounds, and CRC32 integrity.
    #[inline]
    pub fn verify_checksum(&self) -> bool {
        if self.magic != TELEMETRY_RECORD_MAGIC
            || (self.payload_len as usize) > TELEMETRY_RECORD_PAYLOAD_MAX
        {
            return false;
        }
        let ptr = (self as *const Self).cast::<u8>();
        // SAFETY: `TelemetrySpscRecord` is 256 bytes `#[repr(C, align(64))]` with zero padding.
        let prefix = unsafe { std::slice::from_raw_parts(ptr, 252) };
        crc32_ieee(prefix) == self.checksum
    }

    /// Zero-copy view of the fixed 256-byte C-ABI frame.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 256] {
        let ptr = (self as *const Self).cast::<[u8; 256]>();
        // SAFETY: `TelemetrySpscRecord` is exactly 256 bytes with no uninitialized padding.
        unsafe { &*ptr }
    }

    /// Zero-allocation decode from a 256-byte slice with magic and CRC32 verification.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 256 {
            return Err(MeshError::InvalidState(format!(
                "TelemetrySpscRecord requires 256 bytes, got {}",
                bytes.len()
            )));
        }
        // SAFETY: `bytes.len() >= 256` and `TelemetrySpscRecord` is `Copy` C-ABI POD.
        let rec = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<Self>()) };
        if !rec.verify_checksum() {
            return Err(MeshError::CheckpointHashMismatch {
                expected: format!("0x{:08X}", rec.checksum),
                actual: "invalid_crc32_or_magic".to_string(),
            });
        }
        Ok(rec)
    }

    #[inline]
    pub fn payload_slice(&self) -> &[u8] {
        let len = (self.payload_len as usize).min(TELEMETRY_RECORD_PAYLOAD_MAX);
        &self.payload[..len]
    }

    #[inline]
    pub fn payload_str(&self) -> Option<&str> {
        std::str::from_utf8(self.payload_slice()).ok()
    }
}

/// Metrics snapshot exposed by lock-free SPSC and MPMC ring buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockFreeRingMetrics {
    pub pushed: u64,
    pub popped: u64,
    pub full_drops: u64,
    pub depth: usize,
    pub capacity: usize,
}

// ==============================================================================
// 1. Lock-Free SPSC Ring Buffer (Acquire/Release, Cache-Line Separated)
// ==============================================================================

struct SpscShared<T> {
    head: CacheLinePadded<AtomicU64>,
    tail: CacheLinePadded<AtomicU64>,
    pushed: CacheLinePadded<AtomicU64>,
    popped: CacheLinePadded<AtomicU64>,
    full_drops: CacheLinePadded<AtomicU64>,
    capacity: usize,
    mask: usize,
    buffer: Box<[UnsafeCell<MaybeUninit<T>>]>,
}

// SAFETY: Single producer only writes unconsumed `[head]` slots before `Release` store on `head`;
// single consumer only reads published `[tail]` slots after `Acquire` load on `head`.
unsafe impl<T: Send> Send for SpscShared<T> {}
// SAFETY: Disjoint producer/consumer ownership enforced by `!Sync` handles `SpscRingProducer`/`SpscRingConsumer`.
unsafe impl<T: Send> Sync for SpscShared<T> {}

impl<T> Drop for SpscShared<T> {
    fn drop(&mut self) {
        if std::mem::needs_drop::<T>() {
            let mut tail = self.tail.value.load(Ordering::Acquire);
            let head = self.head.value.load(Ordering::Acquire);
            while tail != head {
                let slot = (tail as usize) & self.mask;
                // SAFETY: Every slot in `[tail .. head)` was initialized by producer and not popped.
                unsafe {
                    (*self.buffer[slot].get()).assume_init_drop();
                }
                tail = tail.wrapping_add(1);
            }
        }
    }
}

/// Lock-free Single-Producer Single-Consumer ring buffer container.
///
/// Split into independent `Send + !Sync` producer/consumer handles via [`Self::split`] or
/// [`Self::into_split`], or used directly by a single owner.
pub struct LockFreeSpscTelemetryRing<T> {
    shared: Arc<SpscShared<T>>,
    cached_tail: Cell<u64>,
    cached_head: Cell<u64>,
}

/// Producer endpoint of a lock-free SPSC ring (`Send`, `!Sync`).
pub struct SpscRingProducer<T> {
    shared: Arc<SpscShared<T>>,
    cached_tail: Cell<u64>,
}

/// Consumer endpoint of a lock-free SPSC ring (`Send`, `!Sync`).
pub struct SpscRingConsumer<T> {
    shared: Arc<SpscShared<T>>,
    cached_head: Cell<u64>,
}

// SAFETY: Producer exclusively owns write side of `SpscShared`.
unsafe impl<T: Send> Send for SpscRingProducer<T> {}
// SAFETY: Consumer exclusively owns read side of `SpscShared`.
unsafe impl<T: Send> Send for SpscRingConsumer<T> {}

impl<T> LockFreeSpscTelemetryRing<T> {
    /// Creates a new SPSC ring with power-of-two capacity (`>= 2`).
    pub fn new(capacity_pow2: usize) -> Result<Self> {
        if capacity_pow2 < 2 || !capacity_pow2.is_power_of_two() {
            return Err(MeshError::InvalidState(format!(
                "SPSC ring capacity {} must be a power of 2 >= 2",
                capacity_pow2
            )));
        }
        let mut vec = Vec::with_capacity(capacity_pow2);
        for _ in 0..capacity_pow2 {
            vec.push(UnsafeCell::new(MaybeUninit::uninit()));
        }
        let shared = Arc::new(SpscShared {
            head: CacheLinePadded::new(AtomicU64::new(0)),
            tail: CacheLinePadded::new(AtomicU64::new(0)),
            pushed: CacheLinePadded::new(AtomicU64::new(0)),
            popped: CacheLinePadded::new(AtomicU64::new(0)),
            full_drops: CacheLinePadded::new(AtomicU64::new(0)),
            capacity: capacity_pow2,
            mask: capacity_pow2 - 1,
            buffer: vec.into_boxed_slice(),
        });
        Ok(Self {
            shared,
            cached_tail: Cell::new(0),
            cached_head: Cell::new(0),
        })
    }

    /// Creates a lock-free SPSC ring and splits it directly into `(SpscRingProducer, SpscRingConsumer)`.
    pub fn split(capacity_pow2: usize) -> Result<(SpscRingProducer<T>, SpscRingConsumer<T>)> {
        Ok(Self::new(capacity_pow2)?.into_split())
    }

    /// Consumes this ring into its exclusive producer and consumer handles.
    pub fn into_split(self) -> (SpscRingProducer<T>, SpscRingConsumer<T>) {
        let prod = SpscRingProducer {
            shared: Arc::clone(&self.shared),
            cached_tail: self.cached_tail,
        };
        let cons = SpscRingConsumer {
            shared: self.shared,
            cached_head: self.cached_head,
        };
        (prod, cons)
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.shared.capacity
    }

    #[inline]
    pub fn len(&self) -> usize {
        let head = self.shared.head.value.load(Ordering::Acquire);
        let tail = self.shared.tail.value.load(Ordering::Acquire);
        head.saturating_sub(tail) as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn try_push(&self, item: T) -> std::result::Result<(), T> {
        let head = self.shared.head.value.load(Ordering::Relaxed);
        let mut tail = self.cached_tail.get();
        if head.wrapping_sub(tail) >= self.shared.capacity as u64 {
            tail = self.shared.tail.value.load(Ordering::Acquire);
            self.cached_tail.set(tail);
            if head.wrapping_sub(tail) >= self.shared.capacity as u64 {
                self.shared.full_drops.value.fetch_add(1, Ordering::Relaxed);
                return Err(item);
            }
        }
        let slot = (head as usize) & self.shared.mask;
        // SAFETY: `self` is `!Sync`, guaranteeing unique producer access to `slot`.
        unsafe {
            (*self.shared.buffer[slot].get()).write(item);
        }
        self.shared
            .head
            .value
            .store(head.wrapping_add(1), Ordering::Release);
        self.shared.pushed.value.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    #[inline]
    pub fn try_pop(&self) -> Option<T> {
        let tail = self.shared.tail.value.load(Ordering::Relaxed);
        let mut head = self.cached_head.get();
        if head == tail {
            head = self.shared.head.value.load(Ordering::Acquire);
            self.cached_head.set(head);
            if head == tail {
                return None;
            }
        }
        let slot = (tail as usize) & self.shared.mask;
        // SAFETY: Producer published `slot` prior to `Release` store on `head`.
        let item = unsafe { (*self.shared.buffer[slot].get()).assume_init_read() };
        self.shared
            .tail
            .value
            .store(tail.wrapping_add(1), Ordering::Release);
        self.shared.popped.value.fetch_add(1, Ordering::Relaxed);
        Some(item)
    }

    pub fn metrics(&self) -> LockFreeRingMetrics {
        LockFreeRingMetrics {
            pushed: self.shared.pushed.value.load(Ordering::Relaxed),
            popped: self.shared.popped.value.load(Ordering::Relaxed),
            full_drops: self.shared.full_drops.value.load(Ordering::Relaxed),
            depth: self.len(),
            capacity: self.shared.capacity,
        }
    }
}

impl<T> SpscRingProducer<T> {
    /// Enqueues an item without blocking or heap allocation; returns `Err(item)` if full.
    #[inline]
    pub fn try_push(&self, item: T) -> std::result::Result<(), T> {
        let head = self.shared.head.value.load(Ordering::Relaxed);
        let mut tail = self.cached_tail.get();
        if head.wrapping_sub(tail) >= self.shared.capacity as u64 {
            tail = self.shared.tail.value.load(Ordering::Acquire);
            self.cached_tail.set(tail);
            if head.wrapping_sub(tail) >= self.shared.capacity as u64 {
                self.shared.full_drops.value.fetch_add(1, Ordering::Relaxed);
                return Err(item);
            }
        }
        let slot = (head as usize) & self.shared.mask;
        // SAFETY: Only `SpscRingProducer` writes to unconsumed slots before updating `head`.
        unsafe {
            (*self.shared.buffer[slot].get()).write(item);
        }
        self.shared
            .head
            .value
            .store(head.wrapping_add(1), Ordering::Release);
        self.shared.pushed.value.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.shared.capacity
    }

    #[inline]
    pub fn len(&self) -> usize {
        let head = self.shared.head.value.load(Ordering::Relaxed);
        let tail = self.shared.tail.value.load(Ordering::Acquire);
        head.saturating_sub(tail) as usize
    }

    #[inline]
    pub fn free_slots(&self) -> usize {
        self.shared.capacity.saturating_sub(self.len())
    }

    #[inline]
    pub fn is_full(&self) -> bool {
        self.free_slots() == 0
    }

    pub fn metrics(&self) -> LockFreeRingMetrics {
        LockFreeRingMetrics {
            pushed: self.shared.pushed.value.load(Ordering::Relaxed),
            popped: self.shared.popped.value.load(Ordering::Relaxed),
            full_drops: self.shared.full_drops.value.load(Ordering::Relaxed),
            depth: self.len(),
            capacity: self.shared.capacity,
        }
    }
}

impl<T> SpscRingConsumer<T> {
    /// Dequeues an item without blocking or heap allocation; returns `None` if empty.
    #[inline]
    pub fn try_pop(&self) -> Option<T> {
        let tail = self.shared.tail.value.load(Ordering::Relaxed);
        let mut head = self.cached_head.get();
        if head == tail {
            head = self.shared.head.value.load(Ordering::Acquire);
            self.cached_head.set(head);
            if head == tail {
                return None;
            }
        }
        let slot = (tail as usize) & self.shared.mask;
        // SAFETY: Producer initialized `slot` before `Release` store on `head`.
        let item = unsafe { (*self.shared.buffer[slot].get()).assume_init_read() };
        self.shared
            .tail
            .value
            .store(tail.wrapping_add(1), Ordering::Release);
        self.shared.popped.value.fetch_add(1, Ordering::Relaxed);
        Some(item)
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.shared.capacity
    }

    #[inline]
    pub fn len(&self) -> usize {
        let head = self.shared.head.value.load(Ordering::Acquire);
        let tail = self.shared.tail.value.load(Ordering::Relaxed);
        head.saturating_sub(tail) as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn metrics(&self) -> LockFreeRingMetrics {
        LockFreeRingMetrics {
            pushed: self.shared.pushed.value.load(Ordering::Relaxed),
            popped: self.shared.popped.value.load(Ordering::Relaxed),
            full_drops: self.shared.full_drops.value.load(Ordering::Relaxed),
            depth: self.len(),
            capacity: self.shared.capacity,
        }
    }
}

// ==============================================================================
// 2. Bounded Lock-Free Vyukov MPMC Ring Buffer
// ==============================================================================

#[repr(align(64))]
struct MpmcSlot<T> {
    sequence: AtomicU64,
    data: UnsafeCell<MaybeUninit<T>>,
}

/// Bounded Vyukov-style lock-free Multi-Producer Multi-Consumer (MPMC) ring buffer.
///
/// Each slot holds a 64-byte cache-aligned `AtomicU64` sequence number and `UnsafeCell<MaybeUninit<T>>`.
/// Safe for concurrent multi-threaded push/pop (`Send + Sync` when `T: Send`) with zero locks and
/// deterministic `Drop` cleanup of all unpopped elements.
pub struct LockFreeMpmcRingBuffer<T> {
    enqueue_pos: CacheLinePadded<AtomicU64>,
    dequeue_pos: CacheLinePadded<AtomicU64>,
    pushed: CacheLinePadded<AtomicU64>,
    popped: CacheLinePadded<AtomicU64>,
    full_drops: CacheLinePadded<AtomicU64>,
    capacity: usize,
    mask: usize,
    slots: Box<[MpmcSlot<T>]>,
}

// SAFETY: Concurrent access to slot payloads is strictly gated by per-slot Vyukov `sequence`
// state transitions (`Acquire`/`Release`) and CAS on `enqueue_pos`/`dequeue_pos`.
unsafe impl<T: Send> Send for LockFreeMpmcRingBuffer<T> {}
// SAFETY: Multiple producers and consumers coordinate via lock-free atomic sequences only.
unsafe impl<T: Send> Sync for LockFreeMpmcRingBuffer<T> {}

impl<T> Drop for LockFreeMpmcRingBuffer<T> {
    fn drop(&mut self) {
        if std::mem::needs_drop::<T>() {
            while self.try_pop().is_some() {}
        }
    }
}

impl<T> LockFreeMpmcRingBuffer<T> {
    /// Allocates a new bounded Vyukov MPMC ring buffer with power-of-two capacity (`>= 2`).
    pub fn new(capacity_pow2: usize) -> Result<Self> {
        if capacity_pow2 < 2 || !capacity_pow2.is_power_of_two() {
            return Err(MeshError::InvalidState(format!(
                "MPMC ring capacity {} must be a power of 2 >= 2",
                capacity_pow2
            )));
        }

        let mut slots = Vec::with_capacity(capacity_pow2);
        for i in 0..capacity_pow2 {
            slots.push(MpmcSlot {
                sequence: AtomicU64::new(i as u64),
                data: UnsafeCell::new(MaybeUninit::uninit()),
            });
        }

        Ok(Self {
            enqueue_pos: CacheLinePadded::new(AtomicU64::new(0)),
            dequeue_pos: CacheLinePadded::new(AtomicU64::new(0)),
            pushed: CacheLinePadded::new(AtomicU64::new(0)),
            popped: CacheLinePadded::new(AtomicU64::new(0)),
            full_drops: CacheLinePadded::new(AtomicU64::new(0)),
            capacity: capacity_pow2,
            mask: capacity_pow2 - 1,
            slots: slots.into_boxed_slice(),
        })
    }

    /// Lock-free non-blocking push. Returns `Err(item)` if the ring is full.
    #[inline]
    pub fn try_push(&self, item: T) -> std::result::Result<(), T> {
        let mut pos = self.enqueue_pos.value.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[(pos as usize) & self.mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = (seq as i64).wrapping_sub(pos as i64);
            if diff == 0 {
                match self.enqueue_pos.value.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // SAFETY: Winning CAS grants exclusive write access to `slot` until `Release`
                        // store on `slot.sequence = pos + 1`.
                        unsafe {
                            (*slot.data.get()).write(item);
                        }
                        slot.sequence
                            .store(pos.wrapping_add(1), Ordering::Release);
                        self.pushed.value.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    Err(next) => pos = next,
                }
            } else if diff < 0 {
                self.full_drops.value.fetch_add(1, Ordering::Relaxed);
                return Err(item);
            } else {
                pos = self.enqueue_pos.value.load(Ordering::Relaxed);
            }
        }
    }

    /// Lock-free non-blocking pop. Returns `None` if the ring is empty.
    #[inline]
    pub fn try_pop(&self) -> Option<T> {
        let mut pos = self.dequeue_pos.value.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[(pos as usize) & self.mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = (seq as i64).wrapping_sub(pos.wrapping_add(1) as i64);
            if diff == 0 {
                match self.dequeue_pos.value.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // SAFETY: Winning CAS grants exclusive read/move access to initialized `slot`
                        // until `Release` store on `slot.sequence = pos + mask + 1`.
                        let item = unsafe { (*slot.data.get()).assume_init_read() };
                        slot.sequence.store(
                            pos.wrapping_add(self.mask as u64).wrapping_add(1),
                            Ordering::Release,
                        );
                        self.popped.value.fetch_add(1, Ordering::Relaxed);
                        return Some(item);
                    }
                    Err(next) => pos = next,
                }
            } else if diff < 0 {
                return None;
            } else {
                pos = self.dequeue_pos.value.load(Ordering::Relaxed);
            }
        }
    }

    /// Drains up to `max_items` elements non-blockingly.
    pub fn drain_up_to(&self, max_items: usize) -> Vec<T> {
        let mut out = Vec::with_capacity(max_items.min(self.capacity));
        for _ in 0..max_items {
            match self.try_pop() {
                Some(item) => out.push(item),
                None => break,
            }
        }
        out
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    pub fn depth(&self) -> usize {
        let enq = self.enqueue_pos.value.load(Ordering::Acquire);
        let deq = self.dequeue_pos.value.load(Ordering::Acquire);
        enq.saturating_sub(deq).min(self.capacity as u64) as usize
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.depth()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.depth() == 0
    }

    /// Returns a lock-free atomic snapshot of ring buffer throughput and occupancy metrics.
    pub fn metrics(&self) -> LockFreeRingMetrics {
        LockFreeRingMetrics {
            pushed: self.pushed.value.load(Ordering::Relaxed),
            popped: self.popped.value.load(Ordering::Relaxed),
            full_drops: self.full_drops.value.load(Ordering::Relaxed),
            depth: self.depth(),
            capacity: self.capacity,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn test_telemetry_spsc_record_abi_and_crc32() {
        assert_eq!(size_of::<TelemetrySpscRecord>(), 256);
        assert_eq!(std::mem::align_of::<TelemetrySpscRecord>(), 64);

        let rec = TelemetrySpscRecord::new(42, fnv1a_hash64("node-alpha"), 3)
            .with_metrics(71.5, 2.14, 1.2, 0.8, 0.12, 540.0, 185)
            .with_payload(b"span:ast_compile");

        assert!(rec.verify_checksum());
        assert_eq!(rec.payload_str(), Some("span:ast_compile"));

        let bytes = rec.as_bytes();
        let decoded = TelemetrySpscRecord::from_bytes(bytes).expect("decode valid bytes");
        assert_eq!(decoded, rec);

        // Corrupt a payload byte and confirm CRC32 rejects it
        let mut tampered = *bytes;
        tampered[80] ^= 0xFF;
        assert!(TelemetrySpscRecord::from_bytes(&tampered).is_err());
    }

    #[test]
    fn test_lockfree_spsc_threaded_transfer_and_drop() {
        let (prod, cons) = LockFreeSpscTelemetryRing::<TelemetrySpscRecord>::split(64).unwrap();
        let count = 5_000usize;

        let p_handle = std::thread::spawn(move || {
            for i in 0..count {
                let rec = TelemetrySpscRecord::new(i as u64, 7, 1)
                    .with_metrics(i as f32 * 0.1, 1.5, 0.5, 0.2, 0.01, 100.0, i as u64);
                let mut item = rec;
                while let Err(returned) = prod.try_push(returned_or(item)) {
                    item = returned;
                    std::thread::yield_now();
                }
            }
        });

        let c_handle = std::thread::spawn(move || {
            let mut seen = 0usize;
            while seen < count {
                if let Some(rec) = cons.try_pop() {
                    assert_eq!(rec.span_id, seen as u64);
                    assert!(rec.verify_checksum());
                    seen += 1;
                } else {
                    std::thread::yield_now();
                }
            }
            seen
        });

        p_handle.join().unwrap();
        assert_eq!(c_handle.join().unwrap(), count);
    }

    #[inline]
    fn returned_or<T>(x: T) -> T {
        x
    }

    #[test]
    fn test_lockfree_mpmc_stress_and_drop_cleanup() {
        let ring = Arc::new(LockFreeMpmcRingBuffer::<u64>::new(128).unwrap());
        let producers = 4usize;
        let consumers = 4usize;
        let per_producer = 2_500u64;
        let total = producers as u64 * per_producer;
        let consumed_sum = Arc::new(AtomicU64::new(0));
        let consumed_count = Arc::new(AtomicU64::new(0));

        let mut handles = Vec::new();
        for p in 0..producers {
            let r = Arc::clone(&ring);
            handles.push(std::thread::spawn(move || {
                let base = (p as u64) * per_producer + 1;
                for i in 0..per_producer {
                    let mut val = base + i;
                    while let Err(v) = r.try_push(v_ret(val)) {
                        val = v;
                        std::thread::yield_now();
                    }
                }
            }));
        }

        for _ in 0..consumers {
            let r = Arc::clone(&ring);
            let sum = Arc::clone(&consumed_sum);
            let cnt = Arc::clone(&consumed_count);
            handles.push(std::thread::spawn(move || {
                while cnt.load(Ordering::Acquire) < total {
                    if let Some(v) = r.try_pop() {
                        sum.fetch_add(v, Ordering::Relaxed);
                        cnt.fetch_add(1, Ordering::Release);
                    } else {
                        std::thread::yield_now();
                    }
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(consumed_count.load(Ordering::Acquire), total);
        let expected_sum = total * (total + 1) / 2;
        assert_eq!(consumed_sum.load(Ordering::Relaxed), expected_sum);
        let metrics = ring.metrics();
        assert_eq!(metrics.pushed, total);
        assert_eq!(metrics.popped, total);
        assert_eq!(metrics.depth, 0);

        // Verify Drop cleanup drops remaining non-Copy objects
        struct DropTracker(Arc<AtomicUsize>);
        impl Drop for DropTracker {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let drops = Arc::new(AtomicUsize::new(0));
        {
            let tracked = LockFreeMpmcRingBuffer::new(16).unwrap();
            for _ in 0..10 {
                tracked.try_push(DropTracker(Arc::clone(&drops))).ok().unwrap();
            }
            assert!(tracked.try_pop().is_some());
            assert_eq!(drops.load(Ordering::Relaxed), 1);
        }
        assert_eq!(drops.load(Ordering::Relaxed), 10);
    }

    #[inline]
    fn v_ret<T>(x: T) -> T {
        x
    }
}
