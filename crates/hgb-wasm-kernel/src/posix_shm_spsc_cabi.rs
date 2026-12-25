//! # POSIX Shared-Memory SPSC Ring Buffer for WASI 0.2 Component Model Canonical ABI
//!
//! Zero-copy inter-process and host-guest transport pairing:
//! - Lock-free POSIX `MAP_SHARED` Single-Producer Single-Consumer ring buffer (`CabiPosixShmSpscRing`)
//!   with an exact 256-byte cache-line-aligned control header (`CabiPosixShmRingHeader`) and
//!   64-byte cache-line-aligned tensor descriptor slots (`CabiTensorDescriptorSlot`).
//! - Paired `CanonicalLinearArena` (`CABI_ARENA_MAGIC`) holding aligned `f32`/`i8`/`u8`/OTel
//!   payloads directly inside POSIX `mmap` shared memory.
//! - Live Wasmtime guest binding (`WasmZeroCopyShmDispatcher`) that compiles and runs a real
//!   WAT/Wasm module accepting `(slot_offset, arena_offset, len)` and importing zero-copy
//!   host shm accessors (`shm_ring_consume_f32_dot`, `shm_ring_pop_descriptor`,
//!   `shm_arena_f32_read`, `shm_arena_f32_dot`, `shm_arena_verify_adler32`) without serializing
//!   or copying tensor payload bytes across ABI boundaries.
//!
//! Exact binary layout parity with `skills/observability-otel/component_model_cabi.py`.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::canonical_abi_shm_views::{AbiError, CachePadded, PodCopy};
use crate::component_abi_ipc::{
    CabiSlice, CabiTensorElementKind, CanonicalLinearArena, CABI_ABI_VERSION,
    CABI_ARENA_DATA_START, CABI_ARENA_MAGIC, CABI_OP_DOT_PRODUCT,
};
use crate::spsc_ring_buffer::calculate_adler32;

// ============================================================================
// POSIX SHM SPSC CONTROL HEADER & DESCRIPTOR SLOT CONSTANTS
// ============================================================================

/// 64-bit magic for the Canonical ABI POSIX SHM SPSC ring: ASCII `"SPSCCABI"`
pub const CABI_SHM_SPSC_MAGIC: u64 = 0x5350_5343_4341_4249;

/// Protocol version for `CabiPosixShmRingHeader`
pub const CABI_SHM_SPSC_VERSION: u32 = 1;

/// Exact byte size of each `CabiTensorDescriptorSlot` (one 64-byte cache line)
pub const CABI_SHM_SPSC_SLOT_SIZE: u32 = 64;

/// Exact byte size of the 4-cache-line `CabiPosixShmRingHeader`
pub const CABI_SHM_SPSC_HEADER_SIZE: usize = 256;

/// Byte offset of cache-line-padded consumer `head` (`AtomicU64`) inside ring header
pub const CABI_SHM_HEAD_OFFSET: usize = 64;

/// Byte offset of cache-line-padded producer `tail` (`AtomicU64`) inside ring header
pub const CABI_SHM_TAIL_OFFSET: usize = 128;

/// Byte offset of live runtime `active_flags` (`AtomicU32`) inside ring header
pub const CABI_SHM_ACTIVE_FLAGS_OFFSET: usize = 192;

/// Ring control flags
pub const CABI_SHM_FLAG_ACTIVE: u32 = 1 << 0;
pub const CABI_SHM_FLAG_CACHE_PADDED: u32 = 1 << 1;
pub const CABI_SHM_FLAG_MMAP_SHARED: u32 = 1 << 2;
pub const CABI_SHM_FLAG_PAIRED_ARENA: u32 = 1 << 3;
pub const CABI_SHM_FLAG_ADLER32_ENABLED: u32 = 1 << 4;

/// Tensor element dtype tags carried in `CabiTensorDescriptorSlot::dtype_tag`
pub const CABI_SHM_DTYPE_F32: u32 = 0;
pub const CABI_SHM_DTYPE_I8: u32 = 1;
pub const CABI_SHM_DTYPE_U8: u32 = 2;
pub const CABI_SHM_DTYPE_OTEL: u32 = 3;

/// Descriptor slot flags carried in `CabiTensorDescriptorSlot::flags`
pub const CABI_SLOT_FLAG_VALID: u32 = 1 << 0;
pub const CABI_SLOT_FLAG_HAS_ADLER32: u32 = 1 << 1;
pub const CABI_SLOT_FLAG_ZERO_COPY_ARENA: u32 = 1 << 2;
pub const CABI_SLOT_FLAG_WASM_DISPATCH: u32 = 1 << 3;

/// SPSC descriptor operation codes (extends `CABI_OP_*` from `component_abi_ipc`)
pub const CABI_SHM_OP_RAW_TENSOR: u32 = 10;
pub const CABI_SHM_OP_SUM_ACCUMULATE: u32 = 11;
pub const CABI_SHM_OP_OTEL_SPAN: u32 = 12;

/// Dtype tag enum matching `CabiTensorDescriptorSlot::dtype_tag`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CabiShmDtypeTag {
    F32 = CABI_SHM_DTYPE_F32,
    I8 = CABI_SHM_DTYPE_I8,
    U8 = CABI_SHM_DTYPE_U8,
    Otel = CABI_SHM_DTYPE_OTEL,
}

impl CabiShmDtypeTag {
    pub const fn elem_size(self) -> u32 {
        match self {
            Self::F32 => 4,
            Self::I8 | Self::U8 | Self::Otel => 1,
        }
    }

    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            CABI_SHM_DTYPE_F32 => Some(Self::F32),
            CABI_SHM_DTYPE_I8 => Some(Self::I8),
            CABI_SHM_DTYPE_U8 => Some(Self::U8),
            CABI_SHM_DTYPE_OTEL => Some(Self::Otel),
            _ => None,
        }
    }
}

impl From<CabiTensorElementKind> for CabiShmDtypeTag {
    fn from(kind: CabiTensorElementKind) -> Self {
        match kind {
            CabiTensorElementKind::F32 => Self::F32,
            CabiTensorElementKind::I8 => Self::I8,
            CabiTensorElementKind::U8 | CabiTensorElementKind::F16 => Self::U8,
        }
    }
}

// ============================================================================
// CACHE-LINE ALIGNED CONTROL HEADER (256 BYTES) & DESCRIPTOR SLOT (64 BYTES)
// ============================================================================

/// 256-byte (4 x 64-byte cache-line) control header at offset 0 of POSIX shared memory.
///
/// Layout:
/// - `[0..64)`   : Immutable ring metadata, `arena_shm_size`, `ring_shm_size`, `flags`
/// - `[64..128)` : Cache-line isolated consumer `head: AtomicU64`
/// - `[128..192)`: Cache-line isolated producer `tail: AtomicU64`
/// - `[192..256)`: Cache-line isolated runtime `active_flags: AtomicU32` & counters
#[repr(C, align(64))]
pub struct CabiPosixShmRingHeader {
    pub magic: u64,
    pub version: u32,
    pub capacity_slots: u32,
    pub slot_size: u32,
    pub mask: u32,
    pub slots_offset: u32,
    pub flags: u32,
    pub arena_shm_size: u64,
    pub ring_shm_size: u64,
    pub arena_magic: u64,
    pub reserved0: u64,

    pub head: AtomicU64,
    pub _pad_head: [u8; 56],

    pub tail: AtomicU64,
    pub _pad_tail: [u8; 56],

    pub active_flags: AtomicU32,
    pub arena_version: u32,
    pub total_enqueued: AtomicU64,
    pub total_consumed: AtomicU64,
    pub _pad_cl3: [u8; 40],
}

/// Non-atomic snapshot of `CabiPosixShmRingHeader` for safe inspection and parity checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CabiPosixShmRingHeaderSnapshot {
    pub magic: u64,
    pub version: u32,
    pub capacity_slots: u32,
    pub slot_size: u32,
    pub mask: u32,
    pub slots_offset: u32,
    pub flags: u32,
    pub arena_shm_size: u64,
    pub ring_shm_size: u64,
    pub arena_magic: u64,
    pub head: u64,
    pub tail: u64,
    pub active_flags: u32,
    pub arena_version: u32,
    pub total_enqueued: u64,
    pub total_consumed: u64,
}

/// Exact 64-byte cache-line-aligned tensor descriptor slot stored inside the SPSC ring.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CabiTensorDescriptorSlot {
    pub seq: u64,
    pub arena_offset: u32,
    pub elem_count: u32,
    pub elem_size: u32,
    pub dtype_tag: u32,
    pub op_code: u32,
    pub flags: u32,
    pub timestamp_ns: u64,
    pub meta: u64,
    pub payload_adler32: u32,
    pub dim0: u32,
    pub dim1: u32,
    pub reserved: u32,
}

unsafe impl PodCopy for CabiTensorDescriptorSlot {}

impl CabiTensorDescriptorSlot {
    pub const SIZE: usize = CABI_SHM_SPSC_SLOT_SIZE as usize;

    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        seq: u64,
        arena_offset: u32,
        elem_count: u32,
        elem_size: u32,
        dtype_tag: u32,
        op_code: u32,
        flags: u32,
        timestamp_ns: u64,
        payload_adler32: u32,
        dim0: u32,
        dim1: u32,
        meta: u64,
    ) -> Self {
        Self {
            seq,
            arena_offset,
            elem_count,
            elem_size,
            dtype_tag,
            op_code,
            flags,
            timestamp_ns,
            meta,
            payload_adler32,
            dim0,
            dim1,
            reserved: 0,
        }
    }

    #[inline(always)]
    pub const fn payload_byte_len(&self) -> Option<usize> {
        (self.elem_count as usize).checked_mul(self.elem_size as usize)
    }

    pub fn to_le_bytes(&self) -> [u8; Self::SIZE] {
        let mut buf = [0u8; Self::SIZE];
        buf[0..8].copy_from_slice(&self.seq.to_le_bytes());
        buf[8..12].copy_from_slice(&self.arena_offset.to_le_bytes());
        buf[12..16].copy_from_slice(&self.elem_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.elem_size.to_le_bytes());
        buf[20..24].copy_from_slice(&self.dtype_tag.to_le_bytes());
        buf[24..28].copy_from_slice(&self.op_code.to_le_bytes());
        buf[28..32].copy_from_slice(&self.flags.to_le_bytes());
        buf[32..40].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        buf[40..48].copy_from_slice(&self.meta.to_le_bytes());
        buf[48..52].copy_from_slice(&self.payload_adler32.to_le_bytes());
        buf[52..56].copy_from_slice(&self.dim0.to_le_bytes());
        buf[56..60].copy_from_slice(&self.dim1.to_le_bytes());
        buf[60..64].copy_from_slice(&self.reserved.to_le_bytes());
        buf
    }

    pub fn from_le_bytes(buf: &[u8]) -> Result<Self, AbiError> {
        if buf.len() < Self::SIZE {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: Self::SIZE,
                capacity: buf.len(),
            });
        }
        Ok(Self {
            seq: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            arena_offset: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            elem_count: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            elem_size: u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            dtype_tag: u32::from_le_bytes(buf[20..24].try_into().unwrap()),
            op_code: u32::from_le_bytes(buf[24..28].try_into().unwrap()),
            flags: u32::from_le_bytes(buf[28..32].try_into().unwrap()),
            timestamp_ns: u64::from_le_bytes(buf[32..40].try_into().unwrap()),
            meta: u64::from_le_bytes(buf[40..48].try_into().unwrap()),
            payload_adler32: u32::from_le_bytes(buf[48..52].try_into().unwrap()),
            dim0: u32::from_le_bytes(buf[52..56].try_into().unwrap()),
            dim1: u32::from_le_bytes(buf[56..60].try_into().unwrap()),
            reserved: u32::from_le_bytes(buf[60..64].try_into().unwrap()),
        })
    }
}

// Compile-time binary layout parity assertions (must match Python & WAT offsets byte-for-byte)
const _: () = assert!(std::mem::size_of::<CabiPosixShmRingHeader>() == CABI_SHM_SPSC_HEADER_SIZE);
const _: () = assert!(std::mem::align_of::<CabiPosixShmRingHeader>() == 64);
const _: () = assert!(std::mem::offset_of!(CabiPosixShmRingHeader, magic) == 0);
const _: () = assert!(std::mem::offset_of!(CabiPosixShmRingHeader, version) == 8);
const _: () = assert!(std::mem::offset_of!(CabiPosixShmRingHeader, capacity_slots) == 12);
const _: () = assert!(std::mem::offset_of!(CabiPosixShmRingHeader, slot_size) == 16);
const _: () = assert!(std::mem::offset_of!(CabiPosixShmRingHeader, mask) == 20);
const _: () = assert!(std::mem::offset_of!(CabiPosixShmRingHeader, slots_offset) == 24);
const _: () = assert!(std::mem::offset_of!(CabiPosixShmRingHeader, flags) == 28);
const _: () = assert!(std::mem::offset_of!(CabiPosixShmRingHeader, arena_shm_size) == 32);
const _: () = assert!(std::mem::offset_of!(CabiPosixShmRingHeader, ring_shm_size) == 40);
const _: () = assert!(std::mem::offset_of!(CabiPosixShmRingHeader, arena_magic) == 48);
const _: () = assert!(std::mem::offset_of!(CabiPosixShmRingHeader, head) == CABI_SHM_HEAD_OFFSET);
const _: () = assert!(std::mem::offset_of!(CabiPosixShmRingHeader, tail) == CABI_SHM_TAIL_OFFSET);
const _: () =
    assert!(std::mem::offset_of!(CabiPosixShmRingHeader, active_flags) == CABI_SHM_ACTIVE_FLAGS_OFFSET);

const _: () = assert!(std::mem::size_of::<CabiTensorDescriptorSlot>() == 64);
const _: () = assert!(std::mem::align_of::<CabiTensorDescriptorSlot>() == 64);
const _: () = assert!(std::mem::offset_of!(CabiTensorDescriptorSlot, seq) == 0);
const _: () = assert!(std::mem::offset_of!(CabiTensorDescriptorSlot, arena_offset) == 8);
const _: () = assert!(std::mem::offset_of!(CabiTensorDescriptorSlot, elem_count) == 12);
const _: () = assert!(std::mem::offset_of!(CabiTensorDescriptorSlot, elem_size) == 16);
const _: () = assert!(std::mem::offset_of!(CabiTensorDescriptorSlot, dtype_tag) == 20);
const _: () = assert!(std::mem::offset_of!(CabiTensorDescriptorSlot, op_code) == 24);
const _: () = assert!(std::mem::offset_of!(CabiTensorDescriptorSlot, flags) == 28);
const _: () = assert!(std::mem::offset_of!(CabiTensorDescriptorSlot, timestamp_ns) == 32);
const _: () = assert!(std::mem::offset_of!(CabiTensorDescriptorSlot, meta) == 40);
const _: () = assert!(std::mem::offset_of!(CabiTensorDescriptorSlot, payload_adler32) == 48);
const _: () = assert!(std::mem::offset_of!(CabiTensorDescriptorSlot, dim0) == 52);
const _: () = assert!(std::mem::offset_of!(CabiTensorDescriptorSlot, dim1) == 56);
const _: () = assert!(std::mem::offset_of!(CabiTensorDescriptorSlot, reserved) == 60);

// ============================================================================
// POSIX MMAP SHARED BACKING & HELPERS
// ============================================================================

#[inline]
fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Return `/dev/shm` if present and writable, otherwise `std::env::temp_dir()`.
pub fn default_posix_shm_dir() -> PathBuf {
    let dev_shm = Path::new("/dev/shm");
    if dev_shm.is_dir() {
        let probe = dev_shm.join(format!(".hgb_probe_{}", std::process::id()));
        if OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
            .is_ok()
        {
            let _ = std::fs::remove_file(&probe);
            return dev_shm.to_path_buf();
        }
    }
    std::env::temp_dir()
}

struct ShmRingMmapBacking {
    ptr: NonNull<u8>,
    len: usize,
    path: Option<PathBuf>,
    unlink_on_drop: bool,
    _file: Option<File>,
}

unsafe impl Send for ShmRingMmapBacking {}
unsafe impl Sync for ShmRingMmapBacking {}

impl Drop for ShmRingMmapBacking {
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

impl ShmRingMmapBacking {
    fn new_shared_file(path: &Path, len: usize, unlink_on_drop: bool) -> Result<Self, AbiError> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;

        const MAX_SAFE_SHM_BYTES: usize = 64 * 1024 * 1024; // 64 MiB cap for 8GB laptop safety
        if len == 0 || len > MAX_SAFE_SHM_BYTES {
            return Err(AbiError::ExecutionTrapped {
                message: format!(
                    "POSIX shm length {} outside safe bounds [1, {}]",
                    len, MAX_SAFE_SHM_BYTES
                ),
            });
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| AbiError::ExecutionTrapped {
                    message: format!("Failed creating parent dir '{}': {}", parent.display(), e),
                })?;
            }
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Failed opening POSIX shm file '{}': {}", path.display(), e),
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
                message: format!("POSIX MAP_SHARED mmap('{}', {}) failed", path.display(), len),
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
                message: format!("Failed attaching POSIX shm file '{}': {}", path.display(), e),
            })?;
        let meta = file.metadata().map_err(|e| AbiError::ExecutionTrapped {
            message: format!("stat('{}') failed: {}", path.display(), e),
        })?;
        let len = meta.len() as usize;
        if len < CABI_SHM_SPSC_HEADER_SIZE {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: CABI_SHM_SPSC_HEADER_SIZE,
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

    fn new_anonymous(len: usize) -> Result<Self, AbiError> {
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
                message: format!("POSIX anonymous MAP_SHARED mmap({}) failed", len),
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
}

// ============================================================================
// LOCK-FREE POSIX SHM SPSC RING (`CabiPosixShmSpscRing`)
// ============================================================================

/// Lock-free Single-Producer Single-Consumer descriptor ring buffer over POSIX `MAP_SHARED` `mmap`.
///
/// The `head` (`offset 64`) and `tail` (`offset 128`) `AtomicU64` cursors reside directly inside
/// the shared `mmap` control header on isolated 64-byte cache lines, enabling true zero-copy IPC
/// across threads and independent OS processes (Rust, Python, Mojo, Wasmtime).
pub struct CabiPosixShmSpscRing {
    backing: ShmRingMmapBacking,
    capacity_slots: u32,
    mask: u32,
    cached_head: CachePadded<AtomicU64>,
    cached_tail: CachePadded<AtomicU64>,
}

unsafe impl Send for CabiPosixShmSpscRing {}
unsafe impl Sync for CabiPosixShmSpscRing {}

impl CabiPosixShmSpscRing {
    #[inline]
    pub fn required_bytes(capacity_slots: u32) -> Result<usize, AbiError> {
        if capacity_slots == 0 || !capacity_slots.is_power_of_two() {
            return Err(AbiError::InvalidCapacity {
                capacity: capacity_slots as usize,
                reason: "capacity_slots must be a non-zero power of two".to_string(),
            });
        }
        CABI_SHM_SPSC_HEADER_SIZE
            .checked_add((capacity_slots as usize) * (CABI_SHM_SPSC_SLOT_SIZE as usize))
            .ok_or(AbiError::LinearMemoryCapExceeded {
                requested_bytes: usize::MAX,
                cap_bytes: usize::MAX,
            })
    }

    /// Create and initialize a new POSIX file-backed `MAP_SHARED` SPSC ring.
    pub fn new_shared_file(
        path: impl AsRef<Path>,
        capacity_slots: u32,
        arena_shm_size: u64,
        unlink_on_drop: bool,
    ) -> Result<Self, AbiError> {
        let len = Self::required_bytes(capacity_slots)?;
        let backing = ShmRingMmapBacking::new_shared_file(path.as_ref(), len, unlink_on_drop)?;
        Self::init_from_backing(backing, capacity_slots, arena_shm_size, true)
    }

    /// Create and initialize an anonymous `MAP_SHARED | MAP_ANONYMOUS` SPSC ring.
    pub fn new_anonymous(capacity_slots: u32, arena_shm_size: u64) -> Result<Self, AbiError> {
        let len = Self::required_bytes(capacity_slots)?;
        let backing = ShmRingMmapBacking::new_anonymous(len)?;
        Self::init_from_backing(backing, capacity_slots, arena_shm_size, false)
    }

    /// Attach to an existing POSIX `MAP_SHARED` SPSC ring file created by Rust, Python, or Mojo.
    pub fn attach_shared_file(path: impl AsRef<Path>) -> Result<Self, AbiError> {
        let backing = ShmRingMmapBacking::attach_shared_file(path.as_ref())?;
        let hdr = unsafe { &*(backing.ptr.as_ptr() as *const CabiPosixShmRingHeader) };
        if hdr.magic != CABI_SHM_SPSC_MAGIC {
            return Err(AbiError::InvalidMagic {
                expected: CABI_SHM_SPSC_MAGIC,
                found: hdr.magic,
            });
        }
        if hdr.version != CABI_SHM_SPSC_VERSION {
            return Err(AbiError::TypeMismatch {
                expected: "CABI_SHM_SPSC_VERSION == 1",
                found: "unsupported shm ring version",
            });
        }
        if hdr.slot_size != CABI_SHM_SPSC_SLOT_SIZE
            || hdr.slots_offset as usize != CABI_SHM_SPSC_HEADER_SIZE
        {
            return Err(AbiError::TypeMismatch {
                expected: "slot_size == 64 && slots_offset == 256",
                found: "mismatched shm slot geometry",
            });
        }
        let cap = hdr.capacity_slots;
        if cap == 0 || !cap.is_power_of_two() || hdr.mask != cap - 1 {
            return Err(AbiError::InvalidCapacity {
                capacity: cap as usize,
                reason: "Invalid power-of-two capacity or mask in shm header".to_string(),
            });
        }
        let min_len = Self::required_bytes(cap)?;
        if backing.len < min_len {
            return Err(AbiError::OutOfBounds {
                offset: 0,
                len: min_len,
                capacity: backing.len,
            });
        }
        let active = hdr.active_flags.load(Ordering::Acquire);
        if (active & CABI_SHM_FLAG_ACTIVE) == 0 {
            return Err(AbiError::ExecutionTrapped {
                message: "POSIX shm SPSC ring is not active".to_string(),
            });
        }
        let cur_head = hdr.head.load(Ordering::Acquire);
        let cur_tail = hdr.tail.load(Ordering::Acquire);

        Ok(Self {
            backing,
            capacity_slots: cap,
            mask: cap - 1,
            cached_head: CachePadded::new(AtomicU64::new(cur_head)),
            cached_tail: CachePadded::new(AtomicU64::new(cur_tail)),
        })
    }

    fn init_from_backing(
        backing: ShmRingMmapBacking,
        capacity_slots: u32,
        arena_shm_size: u64,
        _is_file: bool,
    ) -> Result<Self, AbiError> {
        let mut flags = CABI_SHM_FLAG_ACTIVE
            | CABI_SHM_FLAG_CACHE_PADDED
            | CABI_SHM_FLAG_MMAP_SHARED
            | CABI_SHM_FLAG_ADLER32_ENABLED;
        let (arena_magic, arena_version) = if arena_shm_size > 0 {
            flags |= CABI_SHM_FLAG_PAIRED_ARENA;
            (CABI_ARENA_MAGIC, CABI_ABI_VERSION)
        } else {
            (0, 0)
        };

        unsafe {
            std::ptr::write_bytes(backing.ptr.as_ptr(), 0, backing.len);
            let hdr_ptr = backing.ptr.as_ptr() as *mut CabiPosixShmRingHeader;
            std::ptr::write(
                hdr_ptr,
                CabiPosixShmRingHeader {
                    magic: CABI_SHM_SPSC_MAGIC,
                    version: CABI_SHM_SPSC_VERSION,
                    capacity_slots,
                    slot_size: CABI_SHM_SPSC_SLOT_SIZE,
                    mask: capacity_slots - 1,
                    slots_offset: CABI_SHM_SPSC_HEADER_SIZE as u32,
                    flags,
                    arena_shm_size,
                    ring_shm_size: backing.len as u64,
                    arena_magic,
                    reserved0: 0,
                    head: AtomicU64::new(0),
                    _pad_head: [0u8; 56],
                    tail: AtomicU64::new(0),
                    _pad_tail: [0u8; 56],
                    active_flags: AtomicU32::new(flags),
                    arena_version,
                    total_enqueued: AtomicU64::new(0),
                    total_consumed: AtomicU64::new(0),
                    _pad_cl3: [0u8; 40],
                },
            );
        }

        std::sync::atomic::fence(Ordering::Release);

        Ok(Self {
            backing,
            capacity_slots,
            mask: capacity_slots - 1,
            cached_head: CachePadded::new(AtomicU64::new(0)),
            cached_tail: CachePadded::new(AtomicU64::new(0)),
        })
    }

    #[inline(always)]
    pub fn as_ptr(&self) -> *const u8 {
        self.backing.ptr.as_ptr()
    }

    #[inline(always)]
    pub fn byte_len(&self) -> usize {
        self.backing.len
    }

    #[inline(always)]
    pub fn path(&self) -> Option<&Path> {
        self.backing.path.as_deref()
    }

    #[inline(always)]
    pub fn capacity_slots(&self) -> u32 {
        self.capacity_slots
    }

    #[inline(always)]
    pub fn mask(&self) -> u32 {
        self.mask
    }

    #[inline(always)]
    pub fn slot_byte_offset(&self, seq: u64) -> usize {
        CABI_SHM_SPSC_HEADER_SIZE
            + ((seq as usize) & (self.mask as usize)) * (CABI_SHM_SPSC_SLOT_SIZE as usize)
    }

    #[inline(always)]
    fn header_ref(&self) -> &CabiPosixShmRingHeader {
        unsafe { &*(self.backing.ptr.as_ptr() as *const CabiPosixShmRingHeader) }
    }

    #[inline(always)]
    pub fn head_ptr(&self) -> *const AtomicU64 {
        &self.header_ref().head as *const AtomicU64
    }

    #[inline(always)]
    pub fn tail_ptr(&self) -> *const AtomicU64 {
        &self.header_ref().tail as *const AtomicU64
    }

    #[inline(always)]
    pub fn load_head(&self) -> u64 {
        self.header_ref().head.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn load_tail(&self) -> u64 {
        self.header_ref().tail.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn available(&self) -> u32 {
        let tail = self.load_tail();
        let head = self.load_head();
        tail.wrapping_sub(head) as u32
    }

    #[inline(always)]
    pub fn remaining_capacity(&self) -> u32 {
        self.capacity_slots.saturating_sub(self.available())
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.available() == 0
    }

    #[inline(always)]
    pub fn is_full(&self) -> bool {
        self.available() >= self.capacity_slots
    }

    pub fn header_snapshot(&self) -> CabiPosixShmRingHeaderSnapshot {
        let hdr = self.header_ref();
        CabiPosixShmRingHeaderSnapshot {
            magic: hdr.magic,
            version: hdr.version,
            capacity_slots: hdr.capacity_slots,
            slot_size: hdr.slot_size,
            mask: hdr.mask,
            slots_offset: hdr.slots_offset,
            flags: hdr.flags,
            arena_shm_size: hdr.arena_shm_size,
            ring_shm_size: hdr.ring_shm_size,
            arena_magic: hdr.arena_magic,
            head: hdr.head.load(Ordering::Acquire),
            tail: hdr.tail.load(Ordering::Acquire),
            active_flags: hdr.active_flags.load(Ordering::Acquire),
            arena_version: hdr.arena_version,
            total_enqueued: hdr.total_enqueued.load(Ordering::Relaxed),
            total_consumed: hdr.total_consumed.load(Ordering::Relaxed),
        }
    }

    /// Producer enqueue: writes `CabiTensorDescriptorSlot` into slot `tail & mask` and publishes
    /// via `Ordering::Release` store on `tail` (offset 128).
    pub fn try_enqueue_slot(&self, mut slot: CabiTensorDescriptorSlot) -> Result<u64, AbiError> {
        let hdr = self.header_ref();
        let tail = hdr.tail.load(Ordering::Relaxed);
        let mut head = self.cached_head.load(Ordering::Relaxed);

        if tail.wrapping_sub(head) >= self.capacity_slots as u64 {
            head = hdr.head.load(Ordering::Acquire);
            self.cached_head.store(head, Ordering::Relaxed);
            if tail.wrapping_sub(head) >= self.capacity_slots as u64 {
                return Err(AbiError::RingFull {
                    capacity: self.capacity_slots as usize,
                });
            }
        }

        slot.seq = tail;
        if slot.timestamp_ns == 0 {
            slot.timestamp_ns = now_unix_nanos();
        }
        if (slot.flags & CABI_SLOT_FLAG_VALID) == 0 {
            slot.flags |= CABI_SLOT_FLAG_VALID;
        }

        let slot_off = self.slot_byte_offset(tail);
        debug_assert!(slot_off + CabiTensorDescriptorSlot::SIZE <= self.backing.len);
        unsafe {
            let dst = self.backing.ptr.as_ptr().add(slot_off) as *mut CabiTensorDescriptorSlot;
            std::ptr::write(dst, slot);
        }

        hdr.tail.store(tail.wrapping_add(1), Ordering::Release);
        hdr.total_enqueued.fetch_add(1, Ordering::Relaxed);
        Ok(tail)
    }

    /// Consumer peek: acquires `tail` and returns `(slot_byte_offset, CabiTensorDescriptorSlot)`
    /// without advancing `head`, allowing zero-copy processing before releasing the slot.
    pub fn peek_slot(&self) -> Result<(usize, CabiTensorDescriptorSlot), AbiError> {
        let hdr = self.header_ref();
        let head = hdr.head.load(Ordering::Relaxed);
        let mut tail = self.cached_tail.load(Ordering::Relaxed);

        let cached_avail = tail.wrapping_sub(head);
        if cached_avail == 0 || cached_avail > self.capacity_slots as u64 {
            tail = hdr.tail.load(Ordering::Acquire);
            self.cached_tail.store(tail, Ordering::Relaxed);
            if head == tail {
                return Err(AbiError::RingEmpty);
            }
        }

        let slot_off = self.slot_byte_offset(head);
        let slot = unsafe {
            let src = self.backing.ptr.as_ptr().add(slot_off) as *const CabiTensorDescriptorSlot;
            std::ptr::read(src)
        };
        Ok((slot_off, slot))
    }

    /// Read a slot at a specific byte offset inside the shared ring (bounds-checked).
    pub fn read_slot_at_offset(&self, slot_offset: usize) -> Result<CabiTensorDescriptorSlot, AbiError> {
        if slot_offset < CABI_SHM_SPSC_HEADER_SIZE
            || (slot_offset - CABI_SHM_SPSC_HEADER_SIZE) % CabiTensorDescriptorSlot::SIZE != 0
            || slot_offset + CabiTensorDescriptorSlot::SIZE > self.backing.len
        {
            return Err(AbiError::OutOfBounds {
                offset: slot_offset,
                len: CabiTensorDescriptorSlot::SIZE,
                capacity: self.backing.len,
            });
        }
        unsafe {
            let src = self.backing.ptr.as_ptr().add(slot_offset) as *const CabiTensorDescriptorSlot;
            Ok(std::ptr::read(src))
        }
    }

    /// Consumer commit: advances `head` (offset 64) via `Ordering::Release` store.
    pub fn commit_consume(&self) -> u64 {
        let hdr = self.header_ref();
        let head = hdr.head.load(Ordering::Relaxed);
        let next_head = head.wrapping_add(1);
        hdr.head.store(next_head, Ordering::Release);
        hdr.total_consumed.fetch_add(1, Ordering::Relaxed);
        head
    }

    /// Consumer dequeue: acquires `tail`, reads descriptor slot, advances `head` via `Release`.
    pub fn try_dequeue_slot(&self) -> Result<CabiTensorDescriptorSlot, AbiError> {
        let (_off, slot) = self.peek_slot()?;
        self.commit_consume();
        Ok(slot)
    }

    /// Mark ring inactive in `active_flags` (useful for clean shutdown signaling).
    pub fn mark_inactive(&self) {
        self.header_ref()
            .active_flags
            .fetch_and(!CABI_SHM_FLAG_ACTIVE, Ordering::AcqRel);
    }
}

// ============================================================================
// PAIRED ZERO-COPY TENSOR BRIDGE (`PosixShmTensorBridge`)
// ============================================================================

/// Zero-copy tensor transport pairing `CabiPosixShmSpscRing` with `CanonicalLinearArena`.
///
/// Tensor payloads are allocated/borrowed and written once directly inside the shared `mmap`
/// `CanonicalLinearArena`. Only 64-byte `CabiTensorDescriptorSlot` descriptors cross the SPSC ring.
pub struct PosixShmTensorBridge {
    pub ring: CabiPosixShmSpscRing,
    pub arena: CanonicalLinearArena,
    ring_path: Option<PathBuf>,
    arena_path: Option<PathBuf>,
}

impl PosixShmTensorBridge {
    /// Create a new paired POSIX shared-memory SPSC ring and `CanonicalLinearArena`.
    pub fn create_shared_files(
        ring_path: impl AsRef<Path>,
        arena_path: impl AsRef<Path>,
        capacity_slots: u32,
        arena_capacity_bytes: usize,
        unlink_on_drop: bool,
    ) -> Result<Self, AbiError> {
        let arena = CanonicalLinearArena::new_shared_file(
            arena_path.as_ref(),
            arena_capacity_bytes,
            unlink_on_drop,
        )?;
        let ring = CabiPosixShmSpscRing::new_shared_file(
            ring_path.as_ref(),
            capacity_slots,
            arena.capacity() as u64,
            unlink_on_drop,
        )?;
        Ok(Self {
            ring,
            arena,
            ring_path: Some(ring_path.as_ref().to_path_buf()),
            arena_path: Some(arena_path.as_ref().to_path_buf()),
        })
    }

    /// Create an anonymous `MAP_SHARED | MAP_ANONYMOUS` paired ring and arena (for same-process tests).
    pub fn create_anonymous(capacity_slots: u32, arena_capacity_bytes: usize) -> Result<Self, AbiError> {
        let arena = CanonicalLinearArena::new_anonymous(arena_capacity_bytes)?;
        let ring = CabiPosixShmSpscRing::new_anonymous(capacity_slots, arena.capacity() as u64)?;
        Ok(Self {
            ring,
            arena,
            ring_path: None,
            arena_path: None,
        })
    }

    /// Attach to an existing paired POSIX shared-memory ring and `CanonicalLinearArena`.
    pub fn attach_shared_files(
        ring_path: impl AsRef<Path>,
        arena_path: impl AsRef<Path>,
    ) -> Result<Self, AbiError> {
        let ring = CabiPosixShmSpscRing::attach_shared_file(ring_path.as_ref())?;
        let arena = CanonicalLinearArena::attach_shared_file(arena_path.as_ref())?;
        let snap = ring.header_snapshot();
        if snap.arena_shm_size != 0 && snap.arena_shm_size != arena.capacity() as u64 {
            return Err(AbiError::TypeMismatch {
                expected: "ring arena_shm_size == arena capacity",
                found: "mismatched arena_shm_size",
            });
        }
        Ok(Self {
            ring,
            arena,
            ring_path: Some(ring_path.as_ref().to_path_buf()),
            arena_path: Some(arena_path.as_ref().to_path_buf()),
        })
    }

    /// Open a second `MAP_SHARED` attachment to the same underlying ring + arena files
    /// (for multi-threaded or consumer-role splits without unlinking on drop).
    pub fn attach_peer_view(&self) -> Result<Self, AbiError> {
        let (r_path, a_path) = match (&self.ring_path, &self.arena_path) {
            (Some(r), Some(a)) => (r, a),
            _ => {
                return Err(AbiError::ExecutionTrapped {
                    message: "Cannot attach peer view to an anonymous bridge".to_string(),
                });
            }
        };
        Self::attach_shared_files(r_path, a_path)
    }

    pub fn ring_path(&self) -> Option<&Path> {
        self.ring_path.as_deref()
    }

    pub fn arena_path(&self) -> Option<&Path> {
        self.arena_path.as_deref()
    }

    /// Validate that a `CabiTensorDescriptorSlot` references a well-aligned in-bounds range in `arena`.
    pub fn validate_slot_arena_range(&self, slot: &CabiTensorDescriptorSlot) -> Result<(usize, usize), AbiError> {
        let byte_len = slot.payload_byte_len().ok_or(AbiError::OutOfBounds {
            offset: slot.arena_offset as usize,
            len: usize::MAX,
            capacity: self.arena.capacity(),
        })?;
        let start = slot.arena_offset as usize;
        if start < CABI_ARENA_DATA_START as usize {
            return Err(AbiError::OutOfBounds {
                offset: start,
                len: byte_len,
                capacity: self.arena.capacity(),
            });
        }
        let end = start.checked_add(byte_len).ok_or(AbiError::OutOfBounds {
            offset: start,
            len: byte_len,
            capacity: self.arena.capacity(),
        })?;
        if end > self.arena.capacity() {
            return Err(AbiError::OutOfBounds {
                offset: start,
                len: byte_len,
                capacity: self.arena.capacity(),
            });
        }
        if slot.dtype_tag == CABI_SHM_DTYPE_F32 && (start % 4 != 0 || slot.elem_size != 4) {
            return Err(AbiError::AlignmentFault {
                ptr_or_offset: start,
                required_alignment: 4,
            });
        }
        Ok((start, end))
    }

    /// Verify Adler-32 over the slot's arena payload bytes without copying.
    pub fn verify_slot_adler32(&self, slot: &CabiTensorDescriptorSlot) -> Result<(), AbiError> {
        let (start, end) = self.validate_slot_arena_range(slot)?;
        let raw = &self.arena.as_slice()[start..end];
        let computed = calculate_adler32(raw);
        if computed != slot.payload_adler32 {
            return Err(AbiError::CryptographicValidationFailed {
                reason: format!(
                    "POSIX SHM SPSC Adler-32 mismatch at seq {}: slot=0x{:08x} != computed=0x{:08x}",
                    slot.seq, slot.payload_adler32, computed
                ),
            });
        }
        Ok(())
    }

    /// Lower `&[f32]` directly into `CanonicalLinearArena` mmap and enqueue its 64-byte descriptor.
    pub fn enqueue_f32_tensor(
        &mut self,
        values: &[f32],
        dim0: u32,
        dim1: u32,
        op_code: u32,
        meta: u64,
        compute_adler32: bool,
    ) -> Result<CabiTensorDescriptorSlot, AbiError> {
        let slice = self.arena.lower_f32_slice(values, 64)?;
        self.enqueue_existing_slice(
            slice,
            4,
            CABI_SHM_DTYPE_F32,
            op_code,
            dim0,
            dim1,
            meta,
            compute_adler32,
        )
    }

    /// Lower `&[i8]` directly into `CanonicalLinearArena` mmap and enqueue its 64-byte descriptor.
    pub fn enqueue_i8_tensor(
        &mut self,
        values: &[i8],
        dim0: u32,
        dim1: u32,
        op_code: u32,
        meta: u64,
        compute_adler32: bool,
    ) -> Result<CabiTensorDescriptorSlot, AbiError> {
        let raw_bytes =
            unsafe { std::slice::from_raw_parts(values.as_ptr() as *const u8, values.len()) };
        let slice = self.arena.lower_bytes(raw_bytes, 64)?;
        self.enqueue_existing_slice(
            slice,
            1,
            CABI_SHM_DTYPE_I8,
            op_code,
            dim0,
            dim1,
            meta,
            compute_adler32,
        )
    }

    /// Lower raw bytes (`U8` or `Otel`) into `CanonicalLinearArena` mmap and enqueue its descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_u8_payload(
        &mut self,
        bytes: &[u8],
        dtype_tag: u32,
        dim0: u32,
        dim1: u32,
        op_code: u32,
        meta: u64,
        compute_adler32: bool,
    ) -> Result<CabiTensorDescriptorSlot, AbiError> {
        let slice = self.arena.lower_bytes(bytes, 64)?;
        self.enqueue_existing_slice(
            slice,
            1,
            dtype_tag,
            op_code,
            dim0,
            dim1,
            meta,
            compute_adler32,
        )
    }

    /// Enqueue an already-populated/borrowed `CabiSlice` in `arena` with zero payload copies.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_existing_slice(
        &self,
        slice: CabiSlice,
        elem_size: u32,
        dtype_tag: u32,
        op_code: u32,
        dim0: u32,
        dim1: u32,
        meta: u64,
        compute_adler32: bool,
    ) -> Result<CabiTensorDescriptorSlot, AbiError> {
        let mut flags = CABI_SLOT_FLAG_VALID | CABI_SLOT_FLAG_ZERO_COPY_ARENA;
        let mut slot = CabiTensorDescriptorSlot::new(
            0,
            slice.ptr,
            slice.len,
            elem_size,
            dtype_tag,
            op_code,
            flags,
            now_unix_nanos(),
            0,
            dim0,
            dim1,
            meta,
        );
        let (start, end) = self.validate_slot_arena_range(&slot)?;
        if compute_adler32 {
            flags |= CABI_SLOT_FLAG_HAS_ADLER32;
            slot.flags = flags;
            slot.payload_adler32 = calculate_adler32(&self.arena.as_slice()[start..end]);
        }
        let seq = self.ring.try_enqueue_slot(slot)?;
        slot.seq = seq;
        Ok(slot)
    }

    /// Zero-copy borrow of `f32` tensor slice directly inside `CanonicalLinearArena` mmap.
    pub fn borrow_slot_f32(&self, slot: &CabiTensorDescriptorSlot) -> Result<&[f32], AbiError> {
        if slot.dtype_tag != CABI_SHM_DTYPE_F32 {
            return Err(AbiError::TypeMismatch {
                expected: "CABI_SHM_DTYPE_F32",
                found: "non-f32 dtype_tag",
            });
        }
        let (start, _) = self.validate_slot_arena_range(slot)?;
        if slot.elem_count == 0 {
            return Ok(&[]);
        }
        let ptr = unsafe { self.arena.as_ptr().add(start) as *const f32 };
        if (ptr as usize) % 4 != 0 {
            return Err(AbiError::AlignmentFault {
                ptr_or_offset: ptr as usize,
                required_alignment: 4,
            });
        }
        unsafe { Ok(std::slice::from_raw_parts(ptr, slot.elem_count as usize)) }
    }

    /// Zero-copy borrow of `i8` tensor slice directly inside `CanonicalLinearArena` mmap.
    pub fn borrow_slot_i8(&self, slot: &CabiTensorDescriptorSlot) -> Result<&[i8], AbiError> {
        if slot.dtype_tag != CABI_SHM_DTYPE_I8 {
            return Err(AbiError::TypeMismatch {
                expected: "CABI_SHM_DTYPE_I8",
                found: "non-i8 dtype_tag",
            });
        }
        let (start, _) = self.validate_slot_arena_range(slot)?;
        if slot.elem_count == 0 {
            return Ok(&[]);
        }
        let ptr = unsafe { self.arena.as_ptr().add(start) as *const i8 };
        unsafe { Ok(std::slice::from_raw_parts(ptr, slot.elem_count as usize)) }
    }

    /// Zero-copy borrow of raw bytes directly inside `CanonicalLinearArena` mmap.
    pub fn borrow_slot_bytes(&self, slot: &CabiTensorDescriptorSlot) -> Result<&[u8], AbiError> {
        let (start, end) = self.validate_slot_arena_range(slot)?;
        Ok(&self.arena.as_slice()[start..end])
    }

    /// Consume the next `f32` tensor slot in-place with zero copy and release `head` after closure `f`.
    pub fn consume_f32_zero_copy<R>(
        &self,
        verify_adler32: bool,
        f: impl FnOnce(&CabiTensorDescriptorSlot, &[f32]) -> Result<R, AbiError>,
    ) -> Result<R, AbiError> {
        let (_off, slot) = self.ring.peek_slot()?;
        if verify_adler32 || (slot.flags & CABI_SLOT_FLAG_HAS_ADLER32) != 0 {
            self.verify_slot_adler32(&slot)?;
        }
        let slice = self.borrow_slot_f32(&slot)?;
        let out = f(&slot, slice)?;
        self.ring.commit_consume();
        Ok(out)
    }

    /// Consume the next `i8` tensor slot in-place with zero copy and release `head` after closure `f`.
    pub fn consume_i8_zero_copy<R>(
        &self,
        verify_adler32: bool,
        f: impl FnOnce(&CabiTensorDescriptorSlot, &[i8]) -> Result<R, AbiError>,
    ) -> Result<R, AbiError> {
        let (_off, slot) = self.ring.peek_slot()?;
        if verify_adler32 || (slot.flags & CABI_SLOT_FLAG_HAS_ADLER32) != 0 {
            self.verify_slot_adler32(&slot)?;
        }
        let slice = self.borrow_slot_i8(&slot)?;
        let out = f(&slot, slice)?;
        self.ring.commit_consume();
        Ok(out)
    }
}

// ============================================================================
// WASMTIME LIVE GUEST BINDING (`WasmZeroCopyShmDispatcher`)
// ============================================================================

/// WAT module executed by `WasmZeroCopyShmDispatcher` over imported zero-copy POSIX mmap views.
pub const WASM_ZERO_COPY_SHM_DISPATCHER_WAT: &str = r#"
(module
    (import "shm" "shm_ring_consume_f32_dot" (func $shm_ring_consume_f32_dot (param i32 i32 i32) (result f32)))
    (import "shm" "shm_ring_pop_descriptor" (func $shm_ring_pop_descriptor (param i32) (result i32)))
    (import "shm" "shm_arena_f32_read" (func $shm_arena_f32_read (param i32 i32) (result f32)))
    (import "shm" "shm_arena_verify_adler32" (func $shm_arena_verify_adler32 (param i32 i32 i32) (result i32)))
    (import "shm" "shm_arena_f32_dot" (func $shm_arena_f32_dot (param i32 i32 i32) (result f32)))

    (memory (export "memory") 1 8)

    (global $consumed_slots (mut i64) (i64.const 0))
    (global $last_arena_offset (mut i32) (i32.const 0))
    (global $last_elem_count (mut i32) (i32.const 0))

    (func (export "wasm_consumed_slots_count") (result i64)
        (global.get $consumed_slots)
    )

    (func (export "wasm_last_arena_offset") (result i32)
        (global.get $last_arena_offset)
    )

    (func (export "wasm_last_elem_count") (result i32)
        (global.get $last_elem_count)
    )

    ;; Dispatch zero-copy dot / energy computation for `(slot_offset, arena_offset, len)`
    (func (export "wasm_consume_slot_f32_dot")
        (param $slot_offset i32)
        (param $arena_offset i32)
        (param $len i32)
        (result f32)
        (local $res f32)
        (local.set $res
            (call $shm_ring_consume_f32_dot
                (local.get $slot_offset)
                (local.get $arena_offset)
                (local.get $len)
            )
        )
        (global.set $last_arena_offset (local.get $arena_offset))
        (global.set $last_elem_count (local.get $len))
        (global.set $consumed_slots (i64.add (global.get $consumed_slots) (i64.const 1)))
        (local.get $res)
    )

    ;; Wasm guest loop reading and accumulating float32 elements directly from POSIX mmap arena
    (func (export "wasm_accumulate_arena_f32")
        (param $arena_offset i32)
        (param $len i32)
        (result f32)
        (local $i i32)
        (local $acc f32)
        (local.set $acc (f32.const 0.0))
        (local.set $i (i32.const 0))
        (block $done
            (loop $loop
                (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
                (local.set $acc
                    (f32.add
                        (local.get $acc)
                        (call $shm_arena_f32_read (local.get $arena_offset) (local.get $i))
                    )
                )
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br $loop)
            )
        )
        (global.set $last_arena_offset (local.get $arena_offset))
        (global.set $last_elem_count (local.get $len))
        (local.get $acc)
    )

    ;; Direct pair dot product over two POSIX mmap arena offsets without payload copies
    (func (export "wasm_arena_f32_dot_pair")
        (param $a_offset i32)
        (param $b_offset i32)
        (param $len i32)
        (result f32)
        (call $shm_arena_f32_dot (local.get $a_offset) (local.get $b_offset) (local.get $len))
    )

    ;; Drain up to `$max_slots` descriptors from the POSIX SPSC ring (64-byte slot only, zero payload copy)
    (func (export "wasm_drain_shm_ring_f32")
        (param $max_slots i32)
        (result f32)
        (local $count i32)
        (local $slot_off i32)
        (local $arena_off i32)
        (local $elem_cnt i32)
        (local $elem_sz i32)
        (local $dtype i32)
        (local $flags i32)
        (local $adler i32)
        (local $total f32)

        (local.set $count (i32.const 0))
        (local.set $total (f32.const 0.0))
        (block $drain_done
            (loop $drain_loop
                (br_if $drain_done (i32.ge_u (local.get $count) (local.get $max_slots)))
                (local.set $slot_off (call $shm_ring_pop_descriptor (i32.const 0)))
                (br_if $drain_done (i32.eq (local.get $slot_off) (i32.const 0)))

                (local.set $arena_off (i32.load (i32.const 8)))
                (local.set $elem_cnt (i32.load (i32.const 12)))
                (local.set $elem_sz (i32.load (i32.const 16)))
                (local.set $dtype (i32.load (i32.const 20)))
                (local.set $flags (i32.load (i32.const 28)))
                (local.set $adler (i32.load (i32.const 48)))

                ;; Verify Adler-32 when CABI_SLOT_FLAG_HAS_ADLER32 (bit 1 = 2) is set
                (if (i32.ne (i32.and (local.get $flags) (i32.const 2)) (i32.const 0))
                    (then
                        (if (i32.eq
                                (call $shm_arena_verify_adler32
                                    (local.get $arena_off)
                                    (i32.mul (local.get $elem_cnt) (local.get $elem_sz))
                                    (local.get $adler))
                                (i32.const 0))
                            (then (unreachable))
                        )
                    )
                )

                ;; Accumulate float32 dot/energy directly over POSIX mmap arena
                (if (i32.eq (local.get $dtype) (i32.const 0))
                    (then
                        (local.set $total
                            (f32.add
                                (local.get $total)
                                (call $shm_ring_consume_f32_dot
                                    (local.get $slot_off)
                                    (local.get $arena_off)
                                    (local.get $elem_cnt)
                                )
                            )
                        )
                    )
                )

                (global.set $last_arena_offset (local.get $arena_off))
                (global.set $last_elem_count (local.get $elem_cnt))
                (global.set $consumed_slots (i64.add (global.get $consumed_slots) (i64.const 1)))
                (local.set $count (i32.add (local.get $count) (i32.const 1)))
                (br $drain_loop)
            )
        )
        (local.get $total)
    )
)
"#;

#[derive(Clone, Copy)]
struct ActiveShmPointers {
    ring_ptr: *const u8,
    ring_len: usize,
    arena_ptr: *const u8,
    arena_len: usize,
    capacity_slots: u32,
    mask: u32,
}

unsafe impl Send for ActiveShmPointers {}
unsafe impl Sync for ActiveShmPointers {}

struct ShmDispatcherStoreData {
    active: Option<ActiveShmPointers>,
}

impl ShmDispatcherStoreData {
    fn require(&self) -> Result<ActiveShmPointers, wasmtime::Error> {
        self.active
            .ok_or_else(|| wasmtime::Error::msg("No active POSIX shm ring/arena view bound"))
    }
}

fn validate_arena_f32_slice<'a>(
    ptrs: &ActiveShmPointers,
    arena_offset: u32,
    len: u32,
) -> Result<&'a [f32], wasmtime::Error> {
    let start = arena_offset as usize;
    if start % 4 != 0 {
        return Err(wasmtime::Error::msg(format!(
            "Unaligned f32 arena_offset {}",
            start
        )));
    }
    let byte_len = (len as usize)
        .checked_mul(4)
        .ok_or_else(|| wasmtime::Error::msg("f32 byte_len overflow"))?;
    let end = start
        .checked_add(byte_len)
        .ok_or_else(|| wasmtime::Error::msg("arena range overflow"))?;
    if end > ptrs.arena_len {
        return Err(wasmtime::Error::msg(format!(
            "Arena f32 range [{}..{}] out of bounds (len={})",
            start, end, ptrs.arena_len
        )));
    }
    if len == 0 {
        return Ok(&[]);
    }
    let f_ptr = unsafe { ptrs.arena_ptr.add(start) as *const f32 };
    if (f_ptr as usize) % 4 != 0 {
        return Err(wasmtime::Error::msg("Host mmap base unaligned for f32"));
    }
    unsafe { Ok(std::slice::from_raw_parts(f_ptr, len as usize)) }
}

/// Live Wasmtime guest runtime binding zero-copy POSIX `mmap` SPSC ring & `CanonicalLinearArena` views.
pub struct WasmZeroCopyShmDispatcher {
    _engine: wasmtime::Engine,
    store: wasmtime::Store<ShmDispatcherStoreData>,
    _instance: wasmtime::Instance,
    memory: wasmtime::Memory,
    fn_consume_slot_f32_dot: wasmtime::TypedFunc<(u32, u32, u32), f32>,
    fn_accumulate_arena_f32: wasmtime::TypedFunc<(u32, u32), f32>,
    fn_arena_f32_dot_pair: wasmtime::TypedFunc<(u32, u32, u32), f32>,
    fn_drain_shm_ring_f32: wasmtime::TypedFunc<u32, f32>,
    fn_consumed_slots_count: wasmtime::TypedFunc<(), u64>,
    fn_last_arena_offset: wasmtime::TypedFunc<(), u32>,
    fn_last_elem_count: wasmtime::TypedFunc<(), u32>,
}

impl WasmZeroCopyShmDispatcher {
    pub fn new(initial_fuel: u64) -> Result<Self, AbiError> {
        let wasm_bytes = wat::parse_str(WASM_ZERO_COPY_SHM_DISPATCHER_WAT).map_err(|e| {
            AbiError::ExecutionTrapped {
                message: format!("WAT parse error: {}", e),
            }
        })?;
        let mut config = wasmtime::Config::new();
        config.consume_fuel(true);
        let engine = wasmtime::Engine::new(&config).map_err(|e| AbiError::ExecutionTrapped {
            message: format!("Wasmtime Engine error: {}", e),
        })?;
        let module = wasmtime::Module::new(&engine, &wasm_bytes).map_err(|e| {
            AbiError::ExecutionTrapped {
                message: format!("Wasmtime Module error: {}", e),
            }
        })?;

        let mut linker: wasmtime::Linker<ShmDispatcherStoreData> = wasmtime::Linker::new(&engine);

        linker
            .func_wrap(
                "shm",
                "shm_ring_consume_f32_dot",
                |caller: wasmtime::Caller<'_, ShmDispatcherStoreData>,
                 slot_offset: i32,
                 arena_offset: i32,
                 len: i32|
                 -> Result<f32, wasmtime::Error> {
                    let ptrs = caller.data().require()?;
                    let a_off = u32::try_from(arena_offset)
                        .map_err(|_| wasmtime::Error::msg("Negative arena_offset"))?;
                    let n = u32::try_from(len)
                        .map_err(|_| wasmtime::Error::msg("Negative len"))?;
                    let a_slice = validate_arena_f32_slice(&ptrs, a_off, n)?;

                    if slot_offset == 0 {
                        let dot: f32 = a_slice.iter().map(|&x| x * x).sum();
                        return Ok(dot);
                    }

                    let s_off = usize::try_from(slot_offset)
                        .map_err(|_| wasmtime::Error::msg("Negative slot_offset"))?;
                    if s_off < CABI_SHM_SPSC_HEADER_SIZE
                        || (s_off - CABI_SHM_SPSC_HEADER_SIZE) % CabiTensorDescriptorSlot::SIZE != 0
                        || s_off + CabiTensorDescriptorSlot::SIZE > ptrs.ring_len
                    {
                        return Err(wasmtime::Error::msg(format!(
                            "Invalid ring slot_offset {}",
                            s_off
                        )));
                    }
                    let slot = unsafe {
                        std::ptr::read(
                            ptrs.ring_ptr.add(s_off) as *const CabiTensorDescriptorSlot
                        )
                    };
                    if slot.arena_offset != a_off || slot.elem_count != n {
                        return Err(wasmtime::Error::msg(
                            "Descriptor slot (arena_offset, elem_count) mismatch",
                        ));
                    }
                    if slot.dtype_tag != CABI_SHM_DTYPE_F32 {
                        return Err(wasmtime::Error::msg("Descriptor slot dtype_tag != F32"));
                    }
                    if (slot.flags & CABI_SLOT_FLAG_HAS_ADLER32) != 0 {
                        let raw_bytes = unsafe {
                            std::slice::from_raw_parts(
                                ptrs.arena_ptr.add(a_off as usize),
                                (n as usize) * 4,
                            )
                        };
                        let adler = calculate_adler32(raw_bytes);
                        if adler != slot.payload_adler32 {
                            return Err(wasmtime::Error::msg(format!(
                                "Adler-32 mismatch: slot=0x{:08x} != computed=0x{:08x}",
                                slot.payload_adler32, adler
                            )));
                        }
                    }

                    if slot.op_code == CABI_OP_DOT_PRODUCT && slot.meta != 0 {
                        let b_off = (slot.meta & 0xFFFF_FFFF) as u32;
                        let b_slice = validate_arena_f32_slice(&ptrs, b_off, n)?;
                        let dot: f32 = a_slice.iter().zip(b_slice.iter()).map(|(&x, &y)| x * y).sum();
                        Ok(dot)
                    } else {
                        let energy: f32 = a_slice.iter().map(|&x| x * x).sum();
                        Ok(energy)
                    }
                },
            )
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Linker wrap shm_ring_consume_f32_dot: {}", e),
            })?;

        linker
            .func_wrap(
                "shm",
                "shm_ring_pop_descriptor",
                |mut caller: wasmtime::Caller<'_, ShmDispatcherStoreData>,
                 guest_slot_ptr: i32|
                 -> Result<i32, wasmtime::Error> {
                    let ptrs = caller.data().require()?;
                    let g_off = usize::try_from(guest_slot_ptr)
                        .map_err(|_| wasmtime::Error::msg("Negative guest_slot_ptr"))?;
                    let hdr = unsafe { &*(ptrs.ring_ptr as *const CabiPosixShmRingHeader) };
                    let head = hdr.head.load(Ordering::Relaxed);
                    let tail = hdr.tail.load(Ordering::Acquire);
                    if head == tail {
                        return Ok(0);
                    }
                    let slot_idx = (head as usize) & (ptrs.mask as usize);
                    let slot_off =
                        CABI_SHM_SPSC_HEADER_SIZE + slot_idx * CabiTensorDescriptorSlot::SIZE;
                    if slot_off + CabiTensorDescriptorSlot::SIZE > ptrs.ring_len {
                        return Err(wasmtime::Error::msg("Ring slot offset out of bounds"));
                    }
                    let slot = unsafe {
                        std::ptr::read(
                            ptrs.ring_ptr.add(slot_off) as *const CabiTensorDescriptorSlot
                        )
                    };
                    let slot_bytes = slot.to_le_bytes();
                    let mem = caller
                        .get_export("memory")
                        .and_then(|e| e.into_memory())
                        .ok_or_else(|| wasmtime::Error::msg("Guest missing memory export"))?;
                    let data = mem.data_mut(&mut caller);
                    let g_end = g_off
                        .checked_add(CabiTensorDescriptorSlot::SIZE)
                        .ok_or_else(|| wasmtime::Error::msg("Guest slot ptr overflow"))?;
                    if g_end > data.len() {
                        return Err(wasmtime::Error::msg("Guest slot write out of bounds"));
                    }
                    data[g_off..g_end].copy_from_slice(&slot_bytes);

                    hdr.head.store(head.wrapping_add(1), Ordering::Release);
                    hdr.total_consumed.fetch_add(1, Ordering::Relaxed);
                    Ok(slot_off as i32)
                },
            )
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Linker wrap shm_ring_pop_descriptor: {}", e),
            })?;

        linker
            .func_wrap(
                "shm",
                "shm_arena_f32_read",
                |caller: wasmtime::Caller<'_, ShmDispatcherStoreData>,
                 arena_offset: i32,
                 idx: i32|
                 -> Result<f32, wasmtime::Error> {
                    let ptrs = caller.data().require()?;
                    let a_off = u32::try_from(arena_offset)
                        .map_err(|_| wasmtime::Error::msg("Negative arena_offset"))?;
                    let i = u32::try_from(idx)
                        .map_err(|_| wasmtime::Error::msg("Negative index"))?;
                    let byte_off = (a_off as usize)
                        .checked_add((i as usize).checked_mul(4).ok_or_else(|| {
                            wasmtime::Error::msg("Index overflow")
                        })?)
                        .ok_or_else(|| wasmtime::Error::msg("Offset overflow"))?;
                    if byte_off % 4 != 0 || byte_off + 4 > ptrs.arena_len {
                        return Err(wasmtime::Error::msg("Arena f32 read out of bounds or unaligned"));
                    }
                    unsafe {
                        Ok(std::ptr::read(ptrs.arena_ptr.add(byte_off) as *const f32))
                    }
                },
            )
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Linker wrap shm_arena_f32_read: {}", e),
            })?;

        linker
            .func_wrap(
                "shm",
                "shm_arena_verify_adler32",
                |caller: wasmtime::Caller<'_, ShmDispatcherStoreData>,
                 arena_offset: i32,
                 byte_len: i32,
                 expected: i32|
                 -> Result<i32, wasmtime::Error> {
                    let ptrs = caller.data().require()?;
                    let a_off = usize::try_from(arena_offset)
                        .map_err(|_| wasmtime::Error::msg("Negative arena_offset"))?;
                    let n_bytes = usize::try_from(byte_len)
                        .map_err(|_| wasmtime::Error::msg("Negative byte_len"))?;
                    let end = a_off
                        .checked_add(n_bytes)
                        .ok_or_else(|| wasmtime::Error::msg("Range overflow"))?;
                    if end > ptrs.arena_len {
                        return Err(wasmtime::Error::msg("Arena Adler-32 range out of bounds"));
                    }
                    let slice = unsafe { std::slice::from_raw_parts(ptrs.arena_ptr.add(a_off), n_bytes) };
                    let computed = calculate_adler32(slice);
                    Ok(if computed == (expected as u32) { 1 } else { 0 })
                },
            )
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Linker wrap shm_arena_verify_adler32: {}", e),
            })?;

        linker
            .func_wrap(
                "shm",
                "shm_arena_f32_dot",
                |caller: wasmtime::Caller<'_, ShmDispatcherStoreData>,
                 a_offset: i32,
                 b_offset: i32,
                 len: i32|
                 -> Result<f32, wasmtime::Error> {
                    let ptrs = caller.data().require()?;
                    let a_off = u32::try_from(a_offset)
                        .map_err(|_| wasmtime::Error::msg("Negative a_offset"))?;
                    let b_off = u32::try_from(b_offset)
                        .map_err(|_| wasmtime::Error::msg("Negative b_offset"))?;
                    let n = u32::try_from(len)
                        .map_err(|_| wasmtime::Error::msg("Negative len"))?;
                    let a = validate_arena_f32_slice(&ptrs, a_off, n)?;
                    let b = validate_arena_f32_slice(&ptrs, b_off, n)?;
                    Ok(a.iter().zip(b.iter()).map(|(&x, &y)| x * y).sum())
                },
            )
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Linker wrap shm_arena_f32_dot: {}", e),
            })?;

        let mut store = wasmtime::Store::new(&engine, ShmDispatcherStoreData { active: None });
        store.set_fuel(initial_fuel).map_err(|e| AbiError::ExecutionTrapped {
            message: format!("Failed setting Wasmtime fuel: {}", e),
        })?;
        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Wasmtime instantiate error: {}", e),
            })?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or_else(|| AbiError::ExecutionTrapped {
                message: "Guest missing exported memory".to_string(),
            })?;
        let fn_consume_slot_f32_dot = instance
            .get_typed_func::<(u32, u32, u32), f32>(&mut store, "wasm_consume_slot_f32_dot")
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing wasm_consume_slot_f32_dot: {}", e),
            })?;
        let fn_accumulate_arena_f32 = instance
            .get_typed_func::<(u32, u32), f32>(&mut store, "wasm_accumulate_arena_f32")
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing wasm_accumulate_arena_f32: {}", e),
            })?;
        let fn_arena_f32_dot_pair = instance
            .get_typed_func::<(u32, u32, u32), f32>(&mut store, "wasm_arena_f32_dot_pair")
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing wasm_arena_f32_dot_pair: {}", e),
            })?;
        let fn_drain_shm_ring_f32 = instance
            .get_typed_func::<u32, f32>(&mut store, "wasm_drain_shm_ring_f32")
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing wasm_drain_shm_ring_f32: {}", e),
            })?;
        let fn_consumed_slots_count = instance
            .get_typed_func::<(), u64>(&mut store, "wasm_consumed_slots_count")
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing wasm_consumed_slots_count: {}", e),
            })?;
        let fn_last_arena_offset = instance
            .get_typed_func::<(), u32>(&mut store, "wasm_last_arena_offset")
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing wasm_last_arena_offset: {}", e),
            })?;
        let fn_last_elem_count = instance
            .get_typed_func::<(), u32>(&mut store, "wasm_last_elem_count")
            .map_err(|e| AbiError::ExecutionTrapped {
                message: format!("Missing wasm_last_elem_count: {}", e),
            })?;

        Ok(Self {
            _engine: engine,
            store,
            _instance: instance,
            memory,
            fn_consume_slot_f32_dot,
            fn_accumulate_arena_f32,
            fn_arena_f32_dot_pair,
            fn_drain_shm_ring_f32,
            fn_consumed_slots_count,
            fn_last_arena_offset,
            fn_last_elem_count,
        })
    }

    pub fn remaining_fuel(&self) -> Result<u64, AbiError> {
        self.store
            .get_fuel()
            .map_err(|e| AbiError::ExecutionTrapped {
                message: e.to_string(),
            })
    }

    pub fn guest_memory_size(&self) -> usize {
        self.memory.data_size(&self.store)
    }

    fn with_bound_shm<R>(
        &mut self,
        ring: &CabiPosixShmSpscRing,
        arena: &CanonicalLinearArena,
        f: impl FnOnce(&mut Self) -> Result<R, AbiError>,
    ) -> Result<R, AbiError> {
        self.store.data_mut().active = Some(ActiveShmPointers {
            ring_ptr: ring.as_ptr(),
            ring_len: ring.byte_len(),
            arena_ptr: arena.as_ptr(),
            arena_len: arena.capacity(),
            capacity_slots: ring.capacity_slots(),
            mask: ring.mask(),
        });
        let res = f(self);
        self.store.data_mut().active = None;
        res
    }

    /// Execute Wasm guest `wasm_consume_slot_f32_dot(slot_offset, arena_offset, len)` directly
    /// over the shared POSIX `mmap` ring & arena.
    pub fn dispatch_slot_f32_dot(
        &mut self,
        ring: &CabiPosixShmSpscRing,
        arena: &CanonicalLinearArena,
        slot_offset: u32,
        arena_offset: u32,
        len: u32,
    ) -> Result<f32, AbiError> {
        self.with_bound_shm(ring, arena, |this| {
            this.fn_consume_slot_f32_dot
                .call(&mut this.store, (slot_offset, arena_offset, len))
                .map_err(|e| AbiError::ExecutionTrapped {
                    message: format!("wasm_consume_slot_f32_dot trapped: {}", e),
                })
        })
    }

    /// Execute Wasm guest loop `wasm_accumulate_arena_f32(arena_offset, len)` reading every
    /// `f32` directly from the POSIX `CanonicalLinearArena` mmap region.
    pub fn accumulate_arena_f32_via_wasm(
        &mut self,
        ring: &CabiPosixShmSpscRing,
        arena: &CanonicalLinearArena,
        arena_offset: u32,
        len: u32,
    ) -> Result<f32, AbiError> {
        self.with_bound_shm(ring, arena, |this| {
            this.fn_accumulate_arena_f32
                .call(&mut this.store, (arena_offset, len))
                .map_err(|e| AbiError::ExecutionTrapped {
                    message: format!("wasm_accumulate_arena_f32 trapped: {}", e),
                })
        })
    }

    /// Compute zero-copy dot product between two `f32` slices inside `CanonicalLinearArena` mmap.
    pub fn dot_pair_via_wasm(
        &mut self,
        ring: &CabiPosixShmSpscRing,
        arena: &CanonicalLinearArena,
        a_offset: u32,
        b_offset: u32,
        len: u32,
    ) -> Result<f32, AbiError> {
        self.with_bound_shm(ring, arena, |this| {
            this.fn_arena_f32_dot_pair
                .call(&mut this.store, (a_offset, b_offset, len))
                .map_err(|e| AbiError::ExecutionTrapped {
                    message: format!("wasm_arena_f32_dot_pair trapped: {}", e),
                })
        })
    }

    /// Drain up to `max_slots` from the POSIX SPSC ring inside the Wasm guest, verifying Adler-32
    /// checksums and accumulating dot/energy across all popped tensor descriptors with zero payload copies.
    pub fn drain_ring_f32_dot_via_wasm(
        &mut self,
        ring: &CabiPosixShmSpscRing,
        arena: &CanonicalLinearArena,
        max_slots: u32,
    ) -> Result<(u64, f32), AbiError> {
        let before = self
            .fn_consumed_slots_count
            .call(&mut self.store, ())
            .map_err(|e| AbiError::ExecutionTrapped {
                message: e.to_string(),
            })?;
        let total = self.with_bound_shm(ring, arena, |this| {
            this.fn_drain_shm_ring_f32
                .call(&mut this.store, max_slots)
                .map_err(|e| AbiError::ExecutionTrapped {
                    message: format!("wasm_drain_shm_ring_f32 trapped: {}", e),
                })
        })?;
        let after = self
            .fn_consumed_slots_count
            .call(&mut self.store, ())
            .map_err(|e| AbiError::ExecutionTrapped {
                message: e.to_string(),
            })?;
        Ok((after.saturating_sub(before), total))
    }

    pub fn last_dispatched_slice(&mut self) -> Result<(u32, u32, u64), AbiError> {
        let off = self
            .fn_last_arena_offset
            .call(&mut self.store, ())
            .map_err(|e| AbiError::ExecutionTrapped {
                message: e.to_string(),
            })?;
        let len = self
            .fn_last_elem_count
            .call(&mut self.store, ())
            .map_err(|e| AbiError::ExecutionTrapped {
                message: e.to_string(),
            })?;
        let count = self
            .fn_consumed_slots_count
            .call(&mut self.store, ())
            .map_err(|e| AbiError::ExecutionTrapped {
                message: e.to_string(),
            })?;
        Ok((off, len, count))
    }
}
