//! # Canonical ABI & Zero-Copy WIT Component Mediator
//! =========================================================================
//! Project Hagibis: Zero-Copy Canonical ABI Shared Memory Views
//!
//! Complete, 100% production-grade implementation of WebAssembly Interface Types
//! defined in `wit/canonical_abi_shm_views.wit`:
//!
//! - `canonical-abi-types`: Zero-copy 64-byte aligned linear memory views
//! - `CanonicalInvocationHeader`: Standard 64-byte aligned ABI frame (magic: `0x4847424142493031`)
//! - `MemoryCapabilityToken`: Cryptographic fine-grained linear memory slicing
//! - `TypedShmViewDescriptor`: Typed element stride and zero-copy tensor descriptors
//! - `SpscShmConduit`: Cache-line padded lock-free single-producer single-consumer ring buffer

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

// ============================================================================
// 1. CONSTANTS & MAGIC BYTES
// ============================================================================

/// Magic signature: ASCII "HGBABI01" (0x4847424142493031)
pub const CANONICAL_ABI_HEADER_MAGIC: u64 = 0x4847424142493031;

/// Exact size of 64-byte aligned invocation header
pub const CANONICAL_HEADER_SIZE: usize = 64;

/// Standard alignment requirement for NPU DMA and Canonical ABI headers
pub const CANONICAL_ALIGNMENT_DEFAULT: usize = 64;

/// Current Protocol Version
pub const PROTOCOL_VERSION_1: u32 = 1;

/// Standard Action Codes
pub const ACTION_PING: u32 = 0x0000;
pub const ACTION_TOOL_INVOKE: u32 = 0x0001;
pub const ACTION_VECTOR_COMPUTE: u32 = 0x0002;
pub const ACTION_NPU_ROUTE: u32 = 0x0003;
pub const ACTION_MEMORY_LEND: u32 = 0x0004;
pub const ACTION_MEMORY_RECLAIM: u32 = 0x0005;

// ============================================================================
// 2. WIT CANONICAL ABI TYPES (wit/canonical_abi_shm_views.wit)
// ============================================================================

/// Access permissions for shared linear memory slices
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryAccessMode {
    ReadOnly,
    ReadWrite,
    ExclusiveWrite,
}

impl MemoryAccessMode {
    /// Encode access mode as a deterministic byte for compact ABI headers and MAC input.
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::ReadOnly => 0,
            Self::ReadWrite => 1,
            Self::ExclusiveWrite => 2,
        }
    }

    /// Decode access mode byte from raw shared-memory header bytes.
    pub const fn try_from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::ReadOnly),
            1 => Some(Self::ReadWrite),
            2 => Some(Self::ExclusiveWrite),
            _ => None,
        }
    }

    /// Check whether `self` (granted permission ceiling) authorizes `requested` access.
    pub const fn permits(self, requested: Self) -> bool {
        match self {
            Self::ReadOnly => matches!(requested, Self::ReadOnly),
            Self::ReadWrite => matches!(requested, Self::ReadOnly | Self::ReadWrite),
            Self::ExclusiveWrite => true,
        }
    }
}

/// Memory capability permission level
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapabilityPermission {
    ReadOnly,
    ReadWrite,
}

/// Primitive data types supported in zero-copy shared memory and tensor views
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TensorDataType {
    F32,
    F16,
    Bf16,
    I32,
    I16,
    I8,
    U32,
    U16,
    U8,
    Q8_0,
    Q4_0,
}

/// Target hardware acceleration engine for pinned tensor routing
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NpuDeviceTarget {
    CpuSimd,
    NpuDirect,
    GpuCompute,
    EphemeralNpu,
}

/// Functional usage role of a linear memory in multi-memory Wasmtime components
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryUsageRole {
    PrivateHeap,
    SharedShmRing,
    TensorDma,
    IoBuffer,
}

/// Low-level slice into WebAssembly linear memory
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalMemorySlice {
    pub ptr: u64,
    pub len: u64,
    pub alignment: u32,
    pub access_mode: MemoryAccessMode,
}

impl CanonicalMemorySlice {
    /// Check if the slice pointer satisfies the required 64-byte alignment
    pub fn is_aligned(&self) -> bool {
        let align = self.alignment.max(1) as u64;
        (self.ptr % align) == 0
    }
}

/// High-level typed shared memory descriptor for cross-component zero-copy exchange
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TypedShmViewDescriptor {
    pub view_id: u64,
    pub slice: CanonicalMemorySlice,
    pub element_type: String,
    pub element_stride: u32,
    pub element_count: u64,
    pub version_epoch: u64,
    pub flags: u32,
}

/// Unforgeable memory capability token for fine-grained linear memory security
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryCapabilityToken {
    pub token_id: u64,
    pub memory_index: u32,
    pub view_id: u64,
    pub permission: CapabilityPermission,
    pub nonce: u64,
    pub signature: Vec<u8>,
    pub allowed_offset: u64,
    pub allowed_len: u64,
}

impl MemoryCapabilityToken {
    /// Sign memory capability token with BLAKE3 secret key
    pub fn sign_token(
        token_id: u64,
        memory_index: u32,
        view_id: u64,
        permission: CapabilityPermission,
        nonce: u64,
        allowed_offset: u64,
        allowed_len: u64,
        secret_key: &[u8; 32],
    ) -> Self {
        let mut hasher = blake3::Hasher::new_keyed(secret_key);
        hasher.update(&token_id.to_le_bytes());
        hasher.update(&memory_index.to_le_bytes());
        hasher.update(&view_id.to_le_bytes());
        hasher.update(&[permission as u8]);
        hasher.update(&nonce.to_le_bytes());
        hasher.update(&allowed_offset.to_le_bytes());
        hasher.update(&allowed_len.to_le_bytes());
        let hash = hasher.finalize();

        Self {
            token_id,
            memory_index,
            view_id,
            permission,
            nonce,
            signature: hash.as_bytes().to_vec(),
            allowed_offset,
            allowed_len,
        }
    }

    /// Verify signature
    pub fn verify_signature(&self, secret_key: &[u8; 32]) -> bool {
        let mut hasher = blake3::Hasher::new_keyed(secret_key);
        hasher.update(&self.token_id.to_le_bytes());
        hasher.update(&self.memory_index.to_le_bytes());
        hasher.update(&self.view_id.to_le_bytes());
        hasher.update(&[self.permission as u8]);
        hasher.update(&self.nonce.to_le_bytes());
        hasher.update(&self.allowed_offset.to_le_bytes());
        hasher.update(&self.allowed_len.to_le_bytes());
        let expected = hasher.finalize();
        self.signature.as_slice() == expected.as_bytes()
    }

    /// Check bounds
    pub fn validate_access(&self, offset: u64, len: u64, is_write: bool) -> bool {
        if is_write && self.permission != CapabilityPermission::ReadWrite {
            return false;
        }
        let end = offset.saturating_add(len);
        let allowed_end = self.allowed_offset.saturating_add(self.allowed_len);
        offset >= self.allowed_offset && end <= allowed_end
    }
}

/// Descriptor for multi-memory WebAssembly components
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinearMemoryDescriptor {
    pub memory_index: u32,
    pub name: String,
    pub initial_pages: u32,
    pub maximum_pages: Option<u32>,
    pub is_shared: bool,
    pub role: MemoryUsageRole,
    pub access_mode: MemoryAccessMode,
    pub size_bytes: u64,
}

// ============================================================================
// 3. 64-BYTE ALIGNED CANONICAL INVOCATION HEADER
// ============================================================================

/// 64-byte aligned Canonical ABI Invocation Header layout.
/// Transferred across component boundaries without serialization overhead.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalInvocationHeader {
    pub magic: u64,
    pub protocol_version: u32,
    pub action_code: u32,
    pub correlation_id: u64,
    pub payload_offset: u64,
    pub payload_len: u64,
    pub return_buffer_offset: u64,
    pub return_buffer_capacity: u64,
    pub status_code: u32,
    pub reserved: u32,
}

impl CanonicalInvocationHeader {
    /// Construct a pristine invocation header
    pub fn new(action_code: u32, correlation_id: u64) -> Self {
        Self {
            magic: CANONICAL_ABI_HEADER_MAGIC,
            protocol_version: PROTOCOL_VERSION_1,
            action_code,
            correlation_id,
            payload_offset: 0,
            payload_len: 0,
            return_buffer_offset: 0,
            return_buffer_capacity: 0,
            status_code: 0,
            reserved: 0,
        }
    }

    /// Validate magic and protocol version
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.magic != CANONICAL_ABI_HEADER_MAGIC {
            return Err("Invalid Canonical ABI magic bytes; expected 0x4847424142493031");
        }
        if self.protocol_version != PROTOCOL_VERSION_1 {
            return Err("Unsupported Canonical ABI protocol version");
        }
        Ok(())
    }

    /// Serialize header to exactly 64 bytes
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[0..8].copy_from_slice(&self.magic.to_le_bytes());
        buf[8..12].copy_from_slice(&self.protocol_version.to_le_bytes());
        buf[12..16].copy_from_slice(&self.action_code.to_le_bytes());
        buf[16..24].copy_from_slice(&self.correlation_id.to_le_bytes());
        buf[24..32].copy_from_slice(&self.payload_offset.to_le_bytes());
        buf[32..40].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[40..48].copy_from_slice(&self.return_buffer_offset.to_le_bytes());
        buf[48..56].copy_from_slice(&self.return_buffer_capacity.to_le_bytes());
        buf[56..60].copy_from_slice(&self.status_code.to_le_bytes());
        buf[60..64].copy_from_slice(&self.reserved.to_le_bytes());
        buf
    }

    /// Deserialize header from 64-byte buffer
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 64 {
            return Err("Input slice must be at least 64 bytes for CanonicalInvocationHeader");
        }

        let magic = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let protocol_version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let action_code = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        let correlation_id = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let payload_offset = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
        let payload_len = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
        let return_buffer_offset = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
        let return_buffer_capacity = u64::from_le_bytes(bytes[48..56].try_into().unwrap());
        let status_code = u32::from_le_bytes(bytes[56..60].try_into().unwrap());
        let reserved = u32::from_le_bytes(bytes[60..64].try_into().unwrap());

        let header = Self {
            magic,
            protocol_version,
            action_code,
            correlation_id,
            payload_offset,
            payload_len,
            return_buffer_offset,
            return_buffer_capacity,
            status_code,
            reserved,
        };

        header.validate()?;
        Ok(header)
    }
}

// ============================================================================
// 4. MEMORY LENDER & BORROW LIFECYCLE TRACKER
// ============================================================================

/// Active borrow record tracking lent memory regions
#[derive(Debug, Clone)]
struct ActiveBorrow {
    view_id: u64,
    offset: usize,
    len: usize,
    access_mode: MemoryAccessMode,
}

/// Thread-safe Canonical Memory Lender managing zero-copy buffer leases
pub struct CanonicalMemoryLender {
    buffer: Arc<RwLock<Vec<u8>>>,
    active_leases: Mutex<HashMap<u64, ActiveBorrow>>,
    view_counter: AtomicU64,
}

impl CanonicalMemoryLender {
    pub fn new(capacity: usize) -> Self {
        Self {
            buffer: Arc::new(RwLock::new(vec![0u8; capacity])),
            active_leases: Mutex::new(HashMap::new()),
            view_counter: AtomicU64::new(100),
        }
    }

    /// Lend a slice of memory with conflict check
    pub fn lend(
        &self,
        offset: usize,
        len: usize,
        access_mode: MemoryAccessMode,
    ) -> Result<TypedShmViewDescriptor, String> {
        let mut leases = self.active_leases.lock().map_err(|e| e.to_string())?;

        // Bounds check
        let buf_len = self.buffer.read().unwrap().len();
        if offset + len > buf_len {
            return Err(format!("Lend bounds exceed buffer capacity (offset={}, len={}, cap={})", offset, len, buf_len));
        }

        // Overlap and collision check
        for active in leases.values() {
            let active_end = active.offset + active.len;
            let target_end = offset + len;

            let overlaps = offset < active_end && target_end > active.offset;
            if overlaps {
                // If either lease is exclusive or read-write, block
                if access_mode != MemoryAccessMode::ReadOnly || active.access_mode != MemoryAccessMode::ReadOnly {
                    return Err(format!(
                        "Borrow conflict: target range [{}..{}] overlaps with active lease ID {} [{}..{}]",
                        offset, target_end, active.view_id, active.offset, active_end
                    ));
                }
            }
        }

        let view_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
        leases.insert(
            view_id,
            ActiveBorrow {
                view_id,
                offset,
                len,
                access_mode,
            },
        );

        Ok(TypedShmViewDescriptor {
            view_id,
            slice: CanonicalMemorySlice {
                ptr: offset as u64,
                len: len as u64,
                alignment: CANONICAL_ALIGNMENT_DEFAULT as u32,
                access_mode,
            },
            element_type: "u8".to_string(),
            element_stride: 1,
            element_count: len as u64,
            version_epoch: 1,
            flags: 0,
        })
    }

    /// Reclaim a previously lent memory view
    pub fn reclaim(&self, view_id: u64) -> Result<(), String> {
        let mut leases = self.active_leases.lock().map_err(|e| e.to_string())?;
        if leases.remove(&view_id).is_some() {
            Ok(())
        } else {
            Err(format!("Memory view ID {} not found or already reclaimed", view_id))
        }
    }

    /// Write data into lent slice
    pub fn write_slice(&self, view_id: u64, data: &[u8]) -> Result<(), String> {
        let leases = self.active_leases.lock().map_err(|e| e.to_string())?;
        let lease = leases.get(&view_id).ok_or_else(|| format!("View ID {} not found", view_id))?;

        if lease.access_mode == MemoryAccessMode::ReadOnly {
            return Err("Cannot write to ReadOnly lent slice".to_string());
        }

        if data.len() > lease.len {
            return Err(format!("Data len {} exceeds slice capacity {}", data.len(), lease.len));
        }

        let mut buf = self.buffer.write().map_err(|e| e.to_string())?;
        buf[lease.offset..lease.offset + data.len()].copy_from_slice(data);

        Ok(())
    }

    /// Read data from lent slice
    pub fn read_slice(&self, view_id: u64) -> Result<Vec<u8>, String> {
        let leases = self.active_leases.lock().map_err(|e| e.to_string())?;
        let lease = leases.get(&view_id).ok_or_else(|| format!("View ID {} not found", view_id))?;

        let buf = self.buffer.read().map_err(|e| e.to_string())?;
        Ok(buf[lease.offset..lease.offset + lease.len].to_vec())
    }
}

// ============================================================================
// 5. GUARDED SHARED MEMORY BOUNDARY INTEGRITY CONSTANTS & CRYPTO HELPERS
// ============================================================================

/// Magic signature for guarded shared memory headers: ASCII "HGBGUARD" (`0x4847424755415244`)
pub const GUARDED_SHM_HEADER_MAGIC: u64 = 0x4847424755415244;

/// Guarded shared memory header format version
pub const GUARDED_SHM_VERSION_1: u16 = 1;

/// Exact byte length of `GuardedShmAllocationHeader`
pub const GUARDED_HEADER_BYTES: usize = 64;

/// Exact byte length of both the pre-redzone and post-redzone canary guards
pub const GUARDED_REDZONE_BYTES: usize = 64;

/// Pre-payload redzone canary 64-bit sentinel (`0xCAFEBABEDEADC0DE`)
pub const GUARDED_PRE_CANARY: u64 = 0xCAFEBABEDEADC0DE;

/// Post-payload redzone canary 64-bit sentinel (`0xFACEFEED8BADF00D`)
pub const GUARDED_POST_CANARY: u64 = 0xFACEFEED8BADF00D;

/// Header flag indicating an actively leased guarded allocation
pub const GUARDED_HEADER_FLAG_ACTIVE: u8 = 0x01;

/// Minimum arena capacity required to house at least one guarded allocation (64B header + 64B pre + payload + 64B post)
pub const MIN_GUARDED_ARENA_CAPACITY: usize = 256;

/// Constant-time slice equality comparison to prevent timing side-channels on MAC checks.
#[inline(never)]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Compute deterministic 64-bit truncated BLAKE3 digest for a `component_id`.
pub fn compute_component_id_hash(component_id: &str) -> u64 {
    let digest = blake3::hash(component_id.as_bytes());
    let b = digest.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{:02x}", byte);
    }
    out
}

fn align_up_64(value: usize) -> Option<usize> {
    let mask = CANONICAL_ALIGNMENT_DEFAULT - 1;
    value.checked_add(mask).map(|v| v & !mask)
}

fn redzone_pattern_64(sentinel: u64) -> [u8; GUARDED_REDZONE_BYTES] {
    let mut out = [0u8; GUARDED_REDZONE_BYTES];
    let word = sentinel.to_le_bytes();
    for chunk in out.chunks_exact_mut(8) {
        chunk.copy_from_slice(&word);
    }
    out
}

fn current_timestamp_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

// ============================================================================
// 6. WIT BOUNDARY VIOLATION TYPES, SEALS, AUDIT INCIDENTS & ERRORS
// ============================================================================

/// Classification of shared memory boundary integrity and WIT contract violations
/// matching `wit-boundary-violation-kind` in `wit/canonical_abi_shm_views.wit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WitBoundaryViolationKind {
    CorruptedHeaderMagic,
    HeaderMacMismatch,
    CanaryOverrun,
    IntegerOverflowOffset,
    OutOfBoundsSlice,
    ContractMethodDenied,
    ComponentQuarantined,
}

/// Identifies which redzone or header canary region detected corruption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CanaryRegion {
    PreRedzone,
    PostRedzone,
    HeaderPreCanary,
    HeaderPostCanary,
}

impl fmt::Display for CanaryRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreRedzone => write!(f, "pre-redzone"),
            Self::PostRedzone => write!(f, "post-redzone"),
            Self::HeaderPreCanary => write!(f, "header-pre-canary"),
            Self::HeaderPostCanary => write!(f, "header-post-canary"),
        }
    }
}

/// Cryptographically sealed metadata describing a guarded linear memory allocation,
/// matching `guarded-allocation-seal` in `wit/canonical_abi_shm_views.wit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardedAllocationSeal {
    pub header_magic: u64,
    pub component_id: String,
    pub offset: u64,
    pub byte_len: u64,
    pub generation: u64,
    pub pre_canary: u64,
    pub post_canary: u64,
    pub blake3_mac_hex: String,
}

/// Tamper-evident audit incident generated upon boundary tampering, canary overrun,
/// integer overflow, or WIT contract violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryAuditIncident {
    pub incident_id: u64,
    pub component_id: String,
    pub interface_name: String,
    pub method_name: String,
    pub violation_kind: WitBoundaryViolationKind,
    pub offset: u64,
    pub byte_len: u64,
    pub evidence_blake3_hex: String,
    pub quarantined: bool,
    pub timestamp_ns: u64,
    pub diagnostic: String,
}

/// Verdict returned by `WitBoundaryEnforcer::validate_guest_host_transition`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardedTransitionVerdict {
    pub allowed: bool,
    pub component_id: String,
    pub seal: GuardedAllocationSeal,
    pub violation_count: u32,
    pub quarantined: bool,
}

/// Specific WIT contract violation reasons enforced by `WitContractRegistry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WitContractViolation {
    UnregisteredComponent {
        component_id: String,
    },
    InterfaceNotAllowed {
        component_id: String,
        interface_name: String,
    },
    MethodNotAllowed {
        component_id: String,
        interface_name: String,
        method_name: String,
    },
    SliceSizeExceedsLimit {
        component_id: String,
        requested_bytes: usize,
        max_slice_bytes: usize,
    },
    ZeroLengthSlice {
        component_id: String,
    },
    MaxActiveBorrowsExceeded {
        component_id: String,
        active_borrows: usize,
        max_active_borrows: usize,
    },
    AccessModeDenied {
        component_id: String,
        allowed_mode: MemoryAccessMode,
        requested_mode: MemoryAccessMode,
    },
}

impl fmt::Display for WitContractViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnregisteredComponent { component_id } => {
                write!(f, "WIT contract missing for component '{}'", component_id)
            }
            Self::InterfaceNotAllowed {
                component_id,
                interface_name,
            } => write!(
                f,
                "WIT interface '{}' denied for component '{}'",
                interface_name, component_id
            ),
            Self::MethodNotAllowed {
                component_id,
                interface_name,
                method_name,
            } => write!(
                f,
                "WIT method '{}::{}' denied for component '{}'",
                interface_name, method_name, component_id
            ),
            Self::SliceSizeExceedsLimit {
                component_id,
                requested_bytes,
                max_slice_bytes,
            } => write!(
                f,
                "Component '{}' slice length {} bytes exceeds contract max {} bytes",
                component_id, requested_bytes, max_slice_bytes
            ),
            Self::ZeroLengthSlice { component_id } => {
                write!(f, "Component '{}' requested zero-length guarded slice", component_id)
            }
            Self::MaxActiveBorrowsExceeded {
                component_id,
                active_borrows,
                max_active_borrows,
            } => write!(
                f,
                "Component '{}' active borrows ({}) exceed contract limit ({})",
                component_id, active_borrows, max_active_borrows
            ),
            Self::AccessModeDenied {
                component_id,
                allowed_mode,
                requested_mode,
            } => write!(
                f,
                "Component '{}' requested {:?} access exceeding permitted {:?}",
                component_id, requested_mode, allowed_mode
            ),
        }
    }
}

impl std::error::Error for WitContractViolation {}

/// Comprehensive error variants produced during guarded linear memory and WIT boundary enforcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WitBoundaryError {
    ComponentQuarantined {
        component_id: String,
        violation_count: u32,
        reason: String,
    },
    ContractViolation(WitContractViolation),
    IntegerOverflowOffset {
        offset: usize,
        len: usize,
    },
    OutOfBoundsSlice {
        offset: usize,
        len: usize,
        capacity: usize,
    },
    AlignmentFault {
        offset: usize,
        required_alignment: usize,
    },
    CorruptedHeaderMagic {
        expected: u64,
        found: u64,
    },
    HeaderMacMismatch {
        component_id: String,
        offset: usize,
    },
    CanaryOverrun {
        component_id: String,
        offset: usize,
        region: CanaryRegion,
        corrupted_byte_index: usize,
    },
    InvalidAllocation {
        reason: String,
    },
    LockPoisoned {
        context: String,
    },
}

impl WitBoundaryError {
    /// Map the boundary error into the canonical WIT violation classification.
    pub fn violation_kind(&self) -> WitBoundaryViolationKind {
        match self {
            Self::ComponentQuarantined { .. } => WitBoundaryViolationKind::ComponentQuarantined,
            Self::ContractViolation(_) => WitBoundaryViolationKind::ContractMethodDenied,
            Self::IntegerOverflowOffset { .. } => WitBoundaryViolationKind::IntegerOverflowOffset,
            Self::OutOfBoundsSlice { .. }
            | Self::AlignmentFault { .. }
            | Self::InvalidAllocation { .. }
            | Self::LockPoisoned { .. } => WitBoundaryViolationKind::OutOfBoundsSlice,
            Self::CorruptedHeaderMagic { .. } => WitBoundaryViolationKind::CorruptedHeaderMagic,
            Self::HeaderMacMismatch { .. } => WitBoundaryViolationKind::HeaderMacMismatch,
            Self::CanaryOverrun { .. } => WitBoundaryViolationKind::CanaryOverrun,
        }
    }
}

impl fmt::Display for WitBoundaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ComponentQuarantined {
                component_id,
                violation_count,
                reason,
            } => write!(
                f,
                "Component '{}' is quarantined after {} violation(s): {}",
                component_id, violation_count, reason
            ),
            Self::ContractViolation(v) => write!(f, "WIT contract violation: {}", v),
            Self::IntegerOverflowOffset { offset, len } => write!(
                f,
                "Integer overflow computing slice bounds: offset={} + len={}",
                offset, len
            ),
            Self::OutOfBoundsSlice {
                offset,
                len,
                capacity,
            } => write!(
                f,
                "Out-of-bounds guarded slice [{}..{}] exceeds linear memory capacity {}",
                offset,
                offset.saturating_add(*len),
                capacity
            ),
            Self::AlignmentFault {
                offset,
                required_alignment,
            } => write!(
                f,
                "Alignment fault: offset 0x{:x} is not {}-byte aligned",
                offset, required_alignment
            ),
            Self::CorruptedHeaderMagic { expected, found } => write!(
                f,
                "Corrupted guarded header magic: expected 0x{:016x}, found 0x{:016x}",
                expected, found
            ),
            Self::HeaderMacMismatch {
                component_id,
                offset,
            } => write!(
                f,
                "Cryptographic BLAKE3 MAC verification failed for component '{}' at offset {}",
                component_id, offset
            ),
            Self::CanaryOverrun {
                component_id,
                offset,
                region,
                corrupted_byte_index,
            } => write!(
                f,
                "Redzone canary overrun in {} for component '{}' at offset {} (byte index {})",
                region, component_id, offset, corrupted_byte_index
            ),
            Self::InvalidAllocation { reason } => write!(f, "Invalid guarded allocation: {}", reason),
            Self::LockPoisoned { context } => write!(f, "Internal synchronization lock poisoned: {}", context),
        }
    }
}

impl std::error::Error for WitBoundaryError {}

// ============================================================================
// 7. 64-BYTE ALIGNED GUARDED SHM ALLOCATION HEADER
// ============================================================================

/// 64-byte aligned cryptographic envelope preceding every guarded guest linear memory slice.
///
/// Layout (`#[repr(C, align(64))]`, exact size 64 bytes):
/// - `0..8`: `magic` (`0x4847424755415244` = `"HGBGUARD"`)
/// - `8..10`: `version` (`1`)
/// - `10`: `access_mode` (`MemoryAccessMode`)
/// - `11`: `flags` (`GUARDED_HEADER_FLAG_ACTIVE`)
/// - `12..16`: `generation`
/// - `16..24`: `component_id_hash`
/// - `24..28`: `offset`
/// - `28..32`: `byte_len`
/// - `32..40`: `pre_canary` (`0xCAFEBABEDEADC0DE`)
/// - `40..48`: `post_canary` (`0xFACEFEED8BADF00D`)
/// - `48..64`: `blake3_mac` (16-byte truncated keyed BLAKE3 MAC)
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardedShmAllocationHeader {
    pub magic: u64,
    pub version: u16,
    pub access_mode: u8,
    pub flags: u8,
    pub generation: u32,
    pub component_id_hash: u64,
    pub offset: u32,
    pub byte_len: u32,
    pub pre_canary: u64,
    pub post_canary: u64,
    pub blake3_mac: [u8; 16],
}

impl GuardedShmAllocationHeader {
    /// Compute the 16-byte truncated keyed BLAKE3 MAC over all guarded allocation metadata.
    pub fn compute_mac(
        host_secret: &[u8; 32],
        component_id: &str,
        offset: u64,
        byte_len: u64,
        generation: u64,
        access_mode: MemoryAccessMode,
        pre_canary: u64,
        post_canary: u64,
    ) -> [u8; 16] {
        let mut hasher = blake3::Hasher::new_keyed(host_secret);
        hasher.update(b"HGB_GUARDED_SHM_HEADER_V1");
        hasher.update(&(component_id.len() as u64).to_le_bytes());
        hasher.update(component_id.as_bytes());
        hasher.update(&offset.to_le_bytes());
        hasher.update(&byte_len.to_le_bytes());
        hasher.update(&generation.to_le_bytes());
        hasher.update(&[access_mode.to_u8()]);
        hasher.update(&pre_canary.to_le_bytes());
        hasher.update(&post_canary.to_le_bytes());
        let digest = hasher.finalize();
        let mut mac = [0u8; 16];
        mac.copy_from_slice(&digest.as_bytes()[..16]);
        mac
    }

    /// Construct and sign a new `GuardedShmAllocationHeader` using the host's secret BLAKE3 key.
    pub fn new_signed(
        host_secret: &[u8; 32],
        component_id: &str,
        offset: u32,
        byte_len: u32,
        generation: u32,
        access_mode: MemoryAccessMode,
    ) -> Self {
        let pre_canary = GUARDED_PRE_CANARY;
        let post_canary = GUARDED_POST_CANARY;
        let blake3_mac = Self::compute_mac(
            host_secret,
            component_id,
            offset as u64,
            byte_len as u64,
            generation as u64,
            access_mode,
            pre_canary,
            post_canary,
        );

        Self {
            magic: GUARDED_SHM_HEADER_MAGIC,
            version: GUARDED_SHM_VERSION_1,
            access_mode: access_mode.to_u8(),
            flags: GUARDED_HEADER_FLAG_ACTIVE,
            generation,
            component_id_hash: compute_component_id_hash(component_id),
            offset,
            byte_len,
            pre_canary,
            post_canary,
            blake3_mac,
        }
    }

    /// Verify the 16-byte keyed BLAKE3 MAC in constant time against `host_secret` and `component_id`.
    pub fn verify_mac(&self, host_secret: &[u8; 32], component_id: &str) -> bool {
        let Some(mode) = MemoryAccessMode::try_from_u8(self.access_mode) else {
            return false;
        };
        let expected = Self::compute_mac(
            host_secret,
            component_id,
            self.offset as u64,
            self.byte_len as u64,
            self.generation as u64,
            mode,
            self.pre_canary,
            self.post_canary,
        );
        constant_time_eq(&self.blake3_mac, &expected)
    }

    /// Encode this header into its exact 64-byte little-endian canonical layout.
    pub fn to_bytes(&self) -> [u8; GUARDED_HEADER_BYTES] {
        let mut buf = [0u8; GUARDED_HEADER_BYTES];
        buf[0..8].copy_from_slice(&self.magic.to_le_bytes());
        buf[8..10].copy_from_slice(&self.version.to_le_bytes());
        buf[10] = self.access_mode;
        buf[11] = self.flags;
        buf[12..16].copy_from_slice(&self.generation.to_le_bytes());
        buf[16..24].copy_from_slice(&self.component_id_hash.to_le_bytes());
        buf[24..28].copy_from_slice(&self.offset.to_le_bytes());
        buf[28..32].copy_from_slice(&self.byte_len.to_le_bytes());
        buf[32..40].copy_from_slice(&self.pre_canary.to_le_bytes());
        buf[40..48].copy_from_slice(&self.post_canary.to_le_bytes());
        buf[48..64].copy_from_slice(&self.blake3_mac);
        buf
    }

    /// Decode raw 64-byte header fields without validating magic or MAC so callers can classify faults precisely.
    pub fn from_bytes_raw(bytes: &[u8]) -> Result<Self, WitBoundaryError> {
        if bytes.len() < GUARDED_HEADER_BYTES {
            return Err(WitBoundaryError::OutOfBoundsSlice {
                offset: 0,
                len: GUARDED_HEADER_BYTES,
                capacity: bytes.len(),
            });
        }
        let mut mac = [0u8; 16];
        mac.copy_from_slice(&bytes[48..64]);
        Ok(Self {
            magic: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            version: u16::from_le_bytes([bytes[8], bytes[9]]),
            access_mode: bytes[10],
            flags: bytes[11],
            generation: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            component_id_hash: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            offset: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
            byte_len: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
            pre_canary: u64::from_le_bytes([
                bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38],
                bytes[39],
            ]),
            post_canary: u64::from_le_bytes([
                bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46],
                bytes[47],
            ]),
            blake3_mac: mac,
        })
    }

    /// Convert authenticated header metadata into a WIT-compatible `GuardedAllocationSeal`.
    pub fn to_seal(&self, component_id: &str) -> GuardedAllocationSeal {
        GuardedAllocationSeal {
            header_magic: self.magic,
            component_id: component_id.to_string(),
            offset: self.offset as u64,
            byte_len: self.byte_len as u64,
            generation: self.generation as u64,
            pre_canary: self.pre_canary,
            post_canary: self.post_canary,
            blake3_mac_hex: encode_hex(&self.blake3_mac),
        }
    }
}

// ============================================================================
// 8. GUARDED REDZONE LINEAR MEMORY ARENA
// ============================================================================

/// Metadata snapshot describing an active guarded allocation inside `GuardedLinearMemoryArena`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardedAllocationRecord {
    pub component_id: String,
    pub header_offset: usize,
    pub pre_redzone_offset: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub post_redzone_offset: usize,
    pub generation: u32,
    pub access_mode: MemoryAccessMode,
    pub seal: GuardedAllocationSeal,
}

#[derive(Debug)]
struct GuardedArenaInner {
    memory: Vec<u8>,
    next_cursor: usize,
    generation_counter: u32,
    live_allocations: HashMap<usize, GuardedAllocationRecord>,
}

/// Redzone guard-canary linear memory arena wrapping guest WASM linear memory.
///
/// Every allocation uses the layout:
/// `[64B header | 64B pre-redzone canary | guest payload (offset, len) | 64B post-redzone canary]`
/// where `header_offset`, `pre_redzone_offset`, and `payload_offset` are 64-byte aligned,
/// and the 64-byte post-redzone starts immediately at `payload_offset + len` so even a
/// 1-byte overflow or underflow immediately corrupts the redzone canary.
pub struct GuardedLinearMemoryArena {
    host_secret: [u8; 32],
    inner: Arc<RwLock<GuardedArenaInner>>,
}

impl GuardedLinearMemoryArena {
    /// Allocate a zero-initialized guarded linear memory arena of `capacity_bytes`.
    pub fn new(capacity_bytes: usize, host_secret: [u8; 32]) -> Result<Self, WitBoundaryError> {
        if capacity_bytes < MIN_GUARDED_ARENA_CAPACITY {
            return Err(WitBoundaryError::InvalidAllocation {
                reason: format!(
                    "Arena capacity {} bytes is below minimum {} bytes",
                    capacity_bytes, MIN_GUARDED_ARENA_CAPACITY
                ),
            });
        }
        Ok(Self {
            host_secret,
            inner: Arc::new(RwLock::new(GuardedArenaInner {
                memory: vec![0u8; capacity_bytes],
                next_cursor: 0,
                generation_counter: 0,
                live_allocations: HashMap::new(),
            })),
        })
    }

    /// Wrap an existing guest linear memory buffer as a guarded arena.
    pub fn from_linear_memory(
        memory: Vec<u8>,
        host_secret: [u8; 32],
    ) -> Result<Self, WitBoundaryError> {
        if memory.len() < MIN_GUARDED_ARENA_CAPACITY {
            return Err(WitBoundaryError::InvalidAllocation {
                reason: format!(
                    "Linear memory length {} bytes is below minimum {} bytes",
                    memory.len(),
                    MIN_GUARDED_ARENA_CAPACITY
                ),
            });
        }
        Ok(Self {
            host_secret,
            inner: Arc::new(RwLock::new(GuardedArenaInner {
                memory,
                next_cursor: 0,
                generation_counter: 0,
                live_allocations: HashMap::new(),
            })),
        })
    }

    /// Total capacity of the wrapped linear memory in bytes.
    pub fn capacity(&self) -> usize {
        self.inner.read().map(|g| g.memory.len()).unwrap_or(0)
    }

    /// Count active guarded allocations currently leased to `component_id`.
    pub fn active_borrows_for_component(&self, component_id: &str) -> usize {
        self.inner
            .read()
            .map(|g| {
                g.live_allocations
                    .values()
                    .filter(|r| r.component_id == component_id)
                    .count()
            })
            .unwrap_or(0)
    }

    /// Return a deterministically sorted snapshot of all live guarded allocations.
    pub fn live_allocations_snapshot(&self) -> Vec<GuardedAllocationRecord> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        let mut out: Vec<GuardedAllocationRecord> =
            guard.live_allocations.values().cloned().collect();
        out.sort_by_key(|r| r.payload_offset);
        out
    }

    /// Allocate a 64-byte aligned, MAC-sealed, redzone-wrapped slice for `component_id`.
    pub fn allocate_guarded(
        &self,
        component_id: &str,
        payload_len: usize,
        access_mode: MemoryAccessMode,
    ) -> Result<GuardedAllocationRecord, WitBoundaryError> {
        if payload_len == 0 {
            return Err(WitBoundaryError::ContractViolation(
                WitContractViolation::ZeroLengthSlice {
                    component_id: component_id.to_string(),
                },
            ));
        }

        let mut inner = self.inner.write().map_err(|_| WitBoundaryError::LockPoisoned {
            context: "GuardedLinearMemoryArena::allocate_guarded".to_string(),
        })?;

        let capacity = inner.memory.len();
        let header_offset =
            align_up_64(inner.next_cursor).ok_or(WitBoundaryError::IntegerOverflowOffset {
                offset: inner.next_cursor,
                len: CANONICAL_ALIGNMENT_DEFAULT,
            })?;
        let pre_redzone_offset = header_offset
            .checked_add(GUARDED_HEADER_BYTES)
            .ok_or(WitBoundaryError::IntegerOverflowOffset {
                offset: header_offset,
                len: GUARDED_HEADER_BYTES,
            })?;
        let payload_offset = pre_redzone_offset
            .checked_add(GUARDED_REDZONE_BYTES)
            .ok_or(WitBoundaryError::IntegerOverflowOffset {
                offset: pre_redzone_offset,
                len: GUARDED_REDZONE_BYTES,
            })?;
        let post_redzone_offset = payload_offset
            .checked_add(payload_len)
            .ok_or(WitBoundaryError::IntegerOverflowOffset {
                offset: payload_offset,
                len: payload_len,
            })?;
        let total_end = post_redzone_offset
            .checked_add(GUARDED_REDZONE_BYTES)
            .ok_or(WitBoundaryError::IntegerOverflowOffset {
                offset: post_redzone_offset,
                len: GUARDED_REDZONE_BYTES,
            })?;

        if total_end > capacity {
            return Err(WitBoundaryError::OutOfBoundsSlice {
                offset: payload_offset,
                len: payload_len,
                capacity,
            });
        }

        let offset_u32 = u32::try_from(payload_offset).map_err(|_| {
            WitBoundaryError::InvalidAllocation {
                reason: format!("Payload offset {} exceeds wasm32 u32 range", payload_offset),
            }
        })?;
        let len_u32 = u32::try_from(payload_len).map_err(|_| {
            WitBoundaryError::InvalidAllocation {
                reason: format!("Payload length {} exceeds wasm32 u32 range", payload_len),
            }
        })?;

        let generation = inner
            .generation_counter
            .checked_add(1)
            .ok_or_else(|| WitBoundaryError::InvalidAllocation {
                reason: "Allocation generation counter exhausted".to_string(),
            })?;
        inner.generation_counter = generation;

        let header = GuardedShmAllocationHeader::new_signed(
            &self.host_secret,
            component_id,
            offset_u32,
            len_u32,
            generation,
            access_mode,
        );
        let header_bytes = header.to_bytes();
        let pre_pattern = redzone_pattern_64(GUARDED_PRE_CANARY);
        let post_pattern = redzone_pattern_64(GUARDED_POST_CANARY);

        inner.memory[header_offset..pre_redzone_offset].copy_from_slice(&header_bytes);
        inner.memory[pre_redzone_offset..payload_offset].copy_from_slice(&pre_pattern);
        inner.memory[payload_offset..post_redzone_offset].fill(0);
        inner.memory[post_redzone_offset..total_end].copy_from_slice(&post_pattern);

        let next_cursor = align_up_64(total_end).unwrap_or(capacity).min(capacity);
        inner.next_cursor = next_cursor;

        let record = GuardedAllocationRecord {
            component_id: component_id.to_string(),
            header_offset,
            pre_redzone_offset,
            payload_offset,
            payload_len,
            post_redzone_offset,
            generation,
            access_mode,
            seal: header.to_seal(component_id),
        };
        inner.live_allocations.insert(payload_offset, record.clone());
        Ok(record)
    }

    /// Write data into a guarded guest payload slice after verifying ownership, access mode, and bounds.
    pub fn write_guest_payload(
        &self,
        component_id: &str,
        payload_offset: usize,
        data: &[u8],
    ) -> Result<(), WitBoundaryError> {
        let mut inner = self.inner.write().map_err(|_| WitBoundaryError::LockPoisoned {
            context: "GuardedLinearMemoryArena::write_guest_payload".to_string(),
        })?;
        let capacity = inner.memory.len();
        let record = inner
            .live_allocations
            .get(&payload_offset)
            .ok_or(WitBoundaryError::OutOfBoundsSlice {
                offset: payload_offset,
                len: data.len(),
                capacity,
            })?
            .clone();

        if record.component_id != component_id {
            return Err(WitBoundaryError::HeaderMacMismatch {
                component_id: component_id.to_string(),
                offset: payload_offset,
            });
        }
        if !record.access_mode.permits(MemoryAccessMode::ReadWrite) {
            return Err(WitBoundaryError::ContractViolation(
                WitContractViolation::AccessModeDenied {
                    component_id: component_id.to_string(),
                    allowed_mode: record.access_mode,
                    requested_mode: MemoryAccessMode::ReadWrite,
                },
            ));
        }
        if data.len() > record.payload_len {
            return Err(WitBoundaryError::OutOfBoundsSlice {
                offset: payload_offset,
                len: data.len(),
                capacity: record.payload_len,
            });
        }
        let end = payload_offset
            .checked_add(data.len())
            .ok_or(WitBoundaryError::IntegerOverflowOffset {
                offset: payload_offset,
                len: data.len(),
            })?;
        inner.memory[payload_offset..end].copy_from_slice(data);
        Ok(())
    }

    /// Safely read `len` bytes from an active guarded guest payload slice.
    pub fn read_guest_payload(
        &self,
        component_id: &str,
        payload_offset: usize,
        len: usize,
    ) -> Result<Vec<u8>, WitBoundaryError> {
        let inner = self.inner.read().map_err(|_| WitBoundaryError::LockPoisoned {
            context: "GuardedLinearMemoryArena::read_guest_payload".to_string(),
        })?;
        let capacity = inner.memory.len();
        let record = inner
            .live_allocations
            .get(&payload_offset)
            .ok_or(WitBoundaryError::OutOfBoundsSlice {
                offset: payload_offset,
                len,
                capacity,
            })?;

        if record.component_id != component_id {
            return Err(WitBoundaryError::HeaderMacMismatch {
                component_id: component_id.to_string(),
                offset: payload_offset,
            });
        }
        if len > record.payload_len {
            return Err(WitBoundaryError::OutOfBoundsSlice {
                offset: payload_offset,
                len,
                capacity: record.payload_len,
            });
        }
        let end = payload_offset
            .checked_add(len)
            .ok_or(WitBoundaryError::IntegerOverflowOffset {
                offset: payload_offset,
                len,
            })?;
        Ok(inner.memory[payload_offset..end].to_vec())
    }

    /// Write raw bytes directly into the guest's linear memory array at `raw_offset`.
    ///
    /// Represents raw in-sandbox guest linear-memory mutations (e.g., Wasmtime memory stores),
    /// allowing tests to simulate adversarial guest buffer overruns or header forgery.
    pub fn raw_linear_memory_write(
        &self,
        raw_offset: usize,
        bytes: &[u8],
    ) -> Result<(), WitBoundaryError> {
        let end = raw_offset
            .checked_add(bytes.len())
            .ok_or(WitBoundaryError::IntegerOverflowOffset {
                offset: raw_offset,
                len: bytes.len(),
            })?;
        let mut inner = self.inner.write().map_err(|_| WitBoundaryError::LockPoisoned {
            context: "GuardedLinearMemoryArena::raw_linear_memory_write".to_string(),
        })?;
        if end > inner.memory.len() {
            return Err(WitBoundaryError::OutOfBoundsSlice {
                offset: raw_offset,
                len: bytes.len(),
                capacity: inner.memory.len(),
            });
        }
        inner.memory[raw_offset..end].copy_from_slice(bytes);
        Ok(())
    }

    /// Read raw bytes from the linear memory array at `raw_offset`.
    pub fn raw_linear_memory_read(
        &self,
        raw_offset: usize,
        len: usize,
    ) -> Result<Vec<u8>, WitBoundaryError> {
        let end = raw_offset
            .checked_add(len)
            .ok_or(WitBoundaryError::IntegerOverflowOffset {
                offset: raw_offset,
                len,
            })?;
        let inner = self.inner.read().map_err(|_| WitBoundaryError::LockPoisoned {
            context: "GuardedLinearMemoryArena::raw_linear_memory_read".to_string(),
        })?;
        if end > inner.memory.len() {
            return Err(WitBoundaryError::OutOfBoundsSlice {
                offset: raw_offset,
                len,
                capacity: inner.memory.len(),
            });
        }
        Ok(inner.memory[raw_offset..end].to_vec())
    }

    /// Execute a closure with mutable access to the arena's full linear memory buffer.
    pub fn with_linear_memory_mut<R>(
        &self,
        f: impl FnOnce(&mut [u8]) -> R,
    ) -> Result<R, WitBoundaryError> {
        let mut inner = self.inner.write().map_err(|_| WitBoundaryError::LockPoisoned {
            context: "GuardedLinearMemoryArena::with_linear_memory_mut".to_string(),
        })?;
        Ok(f(&mut inner.memory))
    }

    /// Copy an external linear memory slice (e.g., from a Wasmtime `Memory` instance) into the arena.
    pub fn sync_from_linear_memory(&self, linear_mem: &[u8]) -> Result<(), WitBoundaryError> {
        let mut inner = self.inner.write().map_err(|_| WitBoundaryError::LockPoisoned {
            context: "GuardedLinearMemoryArena::sync_from_linear_memory".to_string(),
        })?;
        if linear_mem.len() > inner.memory.len() {
            return Err(WitBoundaryError::OutOfBoundsSlice {
                offset: 0,
                len: linear_mem.len(),
                capacity: inner.memory.len(),
            });
        }
        inner.memory[..linear_mem.len()].copy_from_slice(linear_mem);
        Ok(())
    }

    /// Verify integrity before releasing a guarded allocation, then zeroize its header, redzones, and payload.
    pub fn release_guarded(
        &self,
        component_id: &str,
        payload_offset: usize,
    ) -> Result<(), WitBoundaryError> {
        self.release_guarded_with_secret(&self.host_secret, component_id, payload_offset)
            .map_err(|(err, _)| err)
    }

    fn release_guarded_with_secret(
        &self,
        host_secret: &[u8; 32],
        component_id: &str,
        payload_offset: usize,
    ) -> Result<(), (WitBoundaryError, Vec<u8>)> {
        let mut inner = self.inner.write().map_err(|_| {
            (
                WitBoundaryError::LockPoisoned {
                    context: "GuardedLinearMemoryArena::release_guarded".to_string(),
                },
                Vec::new(),
            )
        })?;

        let record = inner.live_allocations.get(&payload_offset).cloned().ok_or_else(|| {
            (
                WitBoundaryError::OutOfBoundsSlice {
                    offset: payload_offset,
                    len: 0,
                    capacity: inner.memory.len(),
                },
                Vec::new(),
            )
        })?;

        if record.component_id != component_id {
            return Err((
                WitBoundaryError::HeaderMacMismatch {
                    component_id: component_id.to_string(),
                    offset: payload_offset,
                },
                Vec::new(),
            ));
        }

        Self::verify_inner_slice_integrity(
            &inner,
            host_secret,
            component_id,
            payload_offset,
            record.payload_len,
            record.access_mode,
        )?;

        let clear_end = record
            .post_redzone_offset
            .checked_add(GUARDED_REDZONE_BYTES)
            .unwrap_or(inner.memory.len())
            .min(inner.memory.len());
        inner.memory[record.header_offset..clear_end].fill(0);
        inner.live_allocations.remove(&payload_offset);
        if inner.live_allocations.is_empty() {
            inner.next_cursor = 0;
        }
        Ok(())
    }

    fn inspect_slice_integrity(
        &self,
        host_secret: &[u8; 32],
        component_id: &str,
        offset: usize,
        len: usize,
        requested_mode: MemoryAccessMode,
    ) -> Result<GuardedAllocationSeal, (WitBoundaryError, Vec<u8>)> {
        let inner = self.inner.read().map_err(|_| {
            (
                WitBoundaryError::LockPoisoned {
                    context: "GuardedLinearMemoryArena::inspect_slice_integrity".to_string(),
                },
                Vec::new(),
            )
        })?;
        Self::verify_inner_slice_integrity(
            &inner,
            host_secret,
            component_id,
            offset,
            len,
            requested_mode,
        )
    }

    fn verify_inner_slice_integrity(
        inner: &GuardedArenaInner,
        host_secret: &[u8; 32],
        component_id: &str,
        offset: usize,
        len: usize,
        requested_mode: MemoryAccessMode,
    ) -> Result<GuardedAllocationSeal, (WitBoundaryError, Vec<u8>)> {
        let capacity = inner.memory.len();
        let end = offset
            .checked_add(len)
            .ok_or_else(|| (WitBoundaryError::IntegerOverflowOffset { offset, len }, Vec::new()))?;
        let post_end = end.checked_add(GUARDED_REDZONE_BYTES).ok_or_else(|| {
            (
                WitBoundaryError::IntegerOverflowOffset {
                    offset: end,
                    len: GUARDED_REDZONE_BYTES,
                },
                Vec::new(),
            )
        })?;

        let min_payload_offset = GUARDED_HEADER_BYTES + GUARDED_REDZONE_BYTES;
        if offset < min_payload_offset || post_end > capacity {
            return Err((
                WitBoundaryError::OutOfBoundsSlice {
                    offset,
                    len,
                    capacity,
                },
                Vec::new(),
            ));
        }

        if offset % CANONICAL_ALIGNMENT_DEFAULT != 0 {
            return Err((
                WitBoundaryError::AlignmentFault {
                    offset,
                    required_alignment: CANONICAL_ALIGNMENT_DEFAULT,
                },
                Vec::new(),
            ));
        }

        let header_offset = offset - min_payload_offset;
        let pre_redzone_offset = offset - GUARDED_REDZONE_BYTES;
        let header_bytes = &inner.memory[header_offset..pre_redzone_offset];
        let header = GuardedShmAllocationHeader::from_bytes_raw(header_bytes)
            .map_err(|e| (e, header_bytes.to_vec()))?;

        if header.magic != GUARDED_SHM_HEADER_MAGIC {
            return Err((
                WitBoundaryError::CorruptedHeaderMagic {
                    expected: GUARDED_SHM_HEADER_MAGIC,
                    found: header.magic,
                },
                header_bytes.to_vec(),
            ));
        }

        if header.version != GUARDED_SHM_VERSION_1
            || header.component_id_hash != compute_component_id_hash(component_id)
            || !header.verify_mac(host_secret, component_id)
            || (header.offset as usize) != offset
        {
            return Err((
                WitBoundaryError::HeaderMacMismatch {
                    component_id: component_id.to_string(),
                    offset,
                },
                header_bytes.to_vec(),
            ));
        }

        let header_byte_len = header.byte_len as usize;
        if len > header_byte_len {
            return Err((
                WitBoundaryError::OutOfBoundsSlice {
                    offset,
                    len,
                    capacity: header_byte_len,
                },
                header_bytes.to_vec(),
            ));
        }

        if header.pre_canary != GUARDED_PRE_CANARY {
            return Err((
                WitBoundaryError::CanaryOverrun {
                    component_id: component_id.to_string(),
                    offset,
                    region: CanaryRegion::HeaderPreCanary,
                    corrupted_byte_index: 32,
                },
                header_bytes.to_vec(),
            ));
        }

        if header.post_canary != GUARDED_POST_CANARY {
            return Err((
                WitBoundaryError::CanaryOverrun {
                    component_id: component_id.to_string(),
                    offset,
                    region: CanaryRegion::HeaderPostCanary,
                    corrupted_byte_index: 40,
                },
                header_bytes.to_vec(),
            ));
        }

        let header_mode = MemoryAccessMode::try_from_u8(header.access_mode).ok_or_else(|| {
            (
                WitBoundaryError::HeaderMacMismatch {
                    component_id: component_id.to_string(),
                    offset,
                },
                header_bytes.to_vec(),
            )
        })?;

        if !header_mode.permits(requested_mode) {
            return Err((
                WitBoundaryError::ContractViolation(WitContractViolation::AccessModeDenied {
                    component_id: component_id.to_string(),
                    allowed_mode: header_mode,
                    requested_mode,
                }),
                header_bytes.to_vec(),
            ));
        }

        let Some(live_record) = inner.live_allocations.get(&offset) else {
            return Err((
                WitBoundaryError::HeaderMacMismatch {
                    component_id: component_id.to_string(),
                    offset,
                },
                header_bytes.to_vec(),
            ));
        };

        if live_record.component_id != component_id || live_record.generation != header.generation {
            return Err((
                WitBoundaryError::HeaderMacMismatch {
                    component_id: component_id.to_string(),
                    offset,
                },
                header_bytes.to_vec(),
            ));
        }

        let pre_redzone = &inner.memory[pre_redzone_offset..offset];
        Self::verify_redzone_bytes(
            component_id,
            offset,
            CanaryRegion::PreRedzone,
            pre_redzone,
            GUARDED_PRE_CANARY,
        )?;

        let post_redzone_offset = offset
            .checked_add(header_byte_len)
            .ok_or_else(|| {
                (
                    WitBoundaryError::IntegerOverflowOffset {
                        offset,
                        len: header_byte_len,
                    },
                    Vec::new(),
                )
            })?;
        let post_redzone_end = post_redzone_offset
            .checked_add(GUARDED_REDZONE_BYTES)
            .ok_or_else(|| {
                (
                    WitBoundaryError::IntegerOverflowOffset {
                        offset: post_redzone_offset,
                        len: GUARDED_REDZONE_BYTES,
                    },
                    Vec::new(),
                )
            })?;
        if post_redzone_end > capacity {
            return Err((
                WitBoundaryError::OutOfBoundsSlice {
                    offset: post_redzone_offset,
                    len: GUARDED_REDZONE_BYTES,
                    capacity,
                },
                Vec::new(),
            ));
        }

        let post_redzone = &inner.memory[post_redzone_offset..post_redzone_end];
        Self::verify_redzone_bytes(
            component_id,
            offset,
            CanaryRegion::PostRedzone,
            post_redzone,
            GUARDED_POST_CANARY,
        )?;

        Ok(header.to_seal(component_id))
    }

    fn verify_redzone_bytes(
        component_id: &str,
        offset: usize,
        region: CanaryRegion,
        slice: &[u8],
        sentinel: u64,
    ) -> Result<(), (WitBoundaryError, Vec<u8>)> {
        let expected = redzone_pattern_64(sentinel);
        for (idx, (&actual, &want)) in slice.iter().zip(expected.iter()).enumerate() {
            if actual != want {
                return Err((
                    WitBoundaryError::CanaryOverrun {
                        component_id: component_id.to_string(),
                        offset,
                        region,
                        corrupted_byte_index: idx,
                    },
                    slice.to_vec(),
                ));
            }
        }
        Ok(())
    }
}

// ============================================================================
// 9. WIT INTERFACE CONTRACT & CONTRACT REGISTRY
// ============================================================================

/// Declarative WIT interface contract constraining a WASM component's shared-memory
/// host-guest calls, allocation sizes, active borrow counts, and access modes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitInterfaceContract {
    pub component_id: String,
    pub allowed_interfaces: Vec<String>,
    pub allowed_methods: Vec<String>,
    pub max_slice_bytes: usize,
    pub max_active_borrows: usize,
    pub required_access_mode: MemoryAccessMode,
}

impl WitInterfaceContract {
    /// Construct a new `WitInterfaceContract`.
    pub fn new(
        component_id: impl Into<String>,
        allowed_interfaces: Vec<String>,
        allowed_methods: Vec<String>,
        max_slice_bytes: usize,
        max_active_borrows: usize,
        required_access_mode: MemoryAccessMode,
    ) -> Self {
        Self {
            component_id: component_id.into(),
            allowed_interfaces,
            allowed_methods,
            max_slice_bytes,
            max_active_borrows,
            required_access_mode,
        }
    }
}

/// Thread-safe registry mapping `component_id` to its `WitInterfaceContract`.
#[derive(Debug, Default)]
pub struct WitContractRegistry {
    contracts: RwLock<HashMap<String, WitInterfaceContract>>,
}

impl WitContractRegistry {
    /// Create an empty WIT contract registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or replace a component's WIT interface contract.
    pub fn register_contract(&self, contract: WitInterfaceContract) {
        if let Ok(mut guard) = self.contracts.write() {
            guard.insert(contract.component_id.clone(), contract);
        }
    }

    /// Remove a component's WIT interface contract.
    pub fn unregister_contract(&self, component_id: &str) -> Option<WitInterfaceContract> {
        self.contracts
            .write()
            .ok()
            .and_then(|mut g| g.remove(component_id))
    }

    /// Fetch a clone of a component's registered WIT interface contract.
    pub fn get_contract(&self, component_id: &str) -> Option<WitInterfaceContract> {
        self.contracts
            .read()
            .ok()
            .and_then(|g| g.get(component_id).cloned())
    }

    /// Validate contract limits before creating a new guarded linear memory borrow.
    pub fn authorize_allocation(
        &self,
        component_id: &str,
        slice_bytes: usize,
        current_active_borrows: usize,
        requested_mode: MemoryAccessMode,
    ) -> Result<WitInterfaceContract, WitContractViolation> {
        let contract = self.lookup_contract(component_id)?;
        Self::check_common_limits(
            &contract,
            component_id,
            slice_bytes,
            requested_mode,
        )?;
        let projected_borrows = current_active_borrows.saturating_add(1);
        if projected_borrows > contract.max_active_borrows {
            return Err(WitContractViolation::MaxActiveBorrowsExceeded {
                component_id: component_id.to_string(),
                active_borrows: projected_borrows,
                max_active_borrows: contract.max_active_borrows,
            });
        }
        Ok(contract)
    }

    /// Validate a WIT interface/method transition against the component's contract.
    pub fn authorize_transition(
        &self,
        component_id: &str,
        interface_name: &str,
        method_name: &str,
        slice_bytes: usize,
        active_borrows: usize,
        requested_mode: MemoryAccessMode,
    ) -> Result<WitInterfaceContract, WitContractViolation> {
        let contract = self.lookup_contract(component_id)?;

        if !contract
            .allowed_interfaces
            .iter()
            .any(|allowed| allowed == interface_name)
        {
            return Err(WitContractViolation::InterfaceNotAllowed {
                component_id: component_id.to_string(),
                interface_name: interface_name.to_string(),
            });
        }

        if !contract
            .allowed_methods
            .iter()
            .any(|allowed| allowed == method_name)
        {
            return Err(WitContractViolation::MethodNotAllowed {
                component_id: component_id.to_string(),
                interface_name: interface_name.to_string(),
                method_name: method_name.to_string(),
            });
        }

        Self::check_common_limits(&contract, component_id, slice_bytes, requested_mode)?;

        if active_borrows > contract.max_active_borrows {
            return Err(WitContractViolation::MaxActiveBorrowsExceeded {
                component_id: component_id.to_string(),
                active_borrows,
                max_active_borrows: contract.max_active_borrows,
            });
        }

        Ok(contract)
    }

    fn lookup_contract(&self, component_id: &str) -> Result<WitInterfaceContract, WitContractViolation> {
        let guard = self.contracts.read().map_err(|_| {
            WitContractViolation::UnregisteredComponent {
                component_id: component_id.to_string(),
            }
        })?;
        guard.get(component_id).cloned().ok_or_else(|| {
            WitContractViolation::UnregisteredComponent {
                component_id: component_id.to_string(),
            }
        })
    }

    fn check_common_limits(
        contract: &WitInterfaceContract,
        component_id: &str,
        slice_bytes: usize,
        requested_mode: MemoryAccessMode,
    ) -> Result<(), WitContractViolation> {
        if slice_bytes == 0 {
            return Err(WitContractViolation::ZeroLengthSlice {
                component_id: component_id.to_string(),
            });
        }
        if slice_bytes > contract.max_slice_bytes {
            return Err(WitContractViolation::SliceSizeExceedsLimit {
                component_id: component_id.to_string(),
                requested_bytes: slice_bytes,
                max_slice_bytes: contract.max_slice_bytes,
            });
        }
        if !contract.required_access_mode.permits(requested_mode) {
            return Err(WitContractViolation::AccessModeDenied {
                component_id: component_id.to_string(),
                allowed_mode: contract.required_access_mode,
                requested_mode,
            });
        }
        Ok(())
    }
}

// ============================================================================
// 10. WIT BOUNDARY ENFORCER & WIT COMPONENT MEDIATOR
// ============================================================================

/// Quarantine threshold configuration for `WitBoundaryEnforcer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitBoundaryPolicy {
    /// Number of cryptographic/memory boundary violations before quarantine (defaults to `1`).
    pub max_violations: u32,
    /// Number of WIT contract breaches before quarantine (defaults to `1`).
    pub max_contract_violations: u32,
}

impl Default for WitBoundaryPolicy {
    fn default() -> Self {
        Self {
            max_violations: 1,
            max_contract_violations: 1,
        }
    }
}

#[derive(Debug, Default, Clone)]
struct ComponentSecurityState {
    total_violations: u32,
    crypto_or_memory_violations: u32,
    contract_violations: u32,
    quarantined: bool,
    quarantine_reason: Option<String>,
}

/// Cryptographic shared-memory boundary integrity & WIT contract enforcer.
pub struct WitBoundaryEnforcer {
    host_secret: [u8; 32],
    policy: WitBoundaryPolicy,
    registry: WitContractRegistry,
    component_states: RwLock<HashMap<String, ComponentSecurityState>>,
    audit_incidents: RwLock<Vec<BoundaryAuditIncident>>,
    last_evidence_hash: Mutex<[u8; 32]>,
    incident_counter: AtomicU64,
}

impl WitBoundaryEnforcer {
    /// Construct a `WitBoundaryEnforcer` with default strict quarantine policy (`max_violations = 1`).
    pub fn new(host_secret: [u8; 32]) -> Self {
        Self::with_policy(host_secret, WitBoundaryPolicy::default())
    }

    /// Construct a `WitBoundaryEnforcer` with an explicit `WitBoundaryPolicy`.
    pub fn with_policy(host_secret: [u8; 32], policy: WitBoundaryPolicy) -> Self {
        Self {
            host_secret,
            policy,
            registry: WitContractRegistry::new(),
            component_states: RwLock::new(HashMap::new()),
            audit_incidents: RwLock::new(Vec::new()),
            last_evidence_hash: Mutex::new([0u8; 32]),
            incident_counter: AtomicU64::new(1),
        }
    }

    /// Access the underlying `WitContractRegistry`.
    pub fn registry(&self) -> &WitContractRegistry {
        &self.registry
    }

    /// Register a component's WIT interface contract.
    pub fn register_contract(&self, contract: WitInterfaceContract) {
        self.registry.register_contract(contract);
    }

    /// Check whether `component_id` is currently quarantined.
    pub fn is_quarantined(&self, component_id: &str) -> bool {
        self.component_states
            .read()
            .ok()
            .and_then(|g| g.get(component_id).map(|s| s.quarantined))
            .unwrap_or(false)
    }

    /// Return total recorded boundary violations for `component_id`.
    pub fn violation_count(&self, component_id: &str) -> u32 {
        self.component_states
            .read()
            .ok()
            .and_then(|g| g.get(component_id).map(|s| s.total_violations))
            .unwrap_or(0)
    }

    /// Return recorded tamper-evident `BoundaryAuditIncident` records, optionally filtered by `component_id`.
    pub fn inspect_boundary_audit(&self, component_id: Option<&str>) -> Vec<BoundaryAuditIncident> {
        let Ok(guard) = self.audit_incidents.read() else {
            return Vec::new();
        };
        match component_id {
            Some(target) => guard
                .iter()
                .filter(|inc| inc.component_id == target)
                .cloned()
                .collect(),
            None => guard.clone(),
        }
    }

    /// Validate a guest-host shared memory transition across WIT contract, bounds,
    /// alignment, BLAKE3 header MAC, and pre/post redzone canaries.
    pub fn validate_guest_host_transition(
        &self,
        component_id: &str,
        interface_name: &str,
        method_name: &str,
        offset: usize,
        len: usize,
        requested_mode: MemoryAccessMode,
        arena: &GuardedLinearMemoryArena,
    ) -> Result<GuardedTransitionVerdict, WitBoundaryError> {
        self.ensure_not_quarantined(component_id, interface_name, method_name, offset, len)?;

        let active_borrows = arena.active_borrows_for_component(component_id);
        if let Err(violation) = self.registry.authorize_transition(
            component_id,
            interface_name,
            method_name,
            len,
            active_borrows,
            requested_mode,
        ) {
            let err = WitBoundaryError::ContractViolation(violation);
            self.record_incident_and_apply_policy(
                component_id,
                interface_name,
                method_name,
                offset,
                len,
                &err,
                &[],
            );
            return Err(err);
        }

        match arena.inspect_slice_integrity(
            &self.host_secret,
            component_id,
            offset,
            len,
            requested_mode,
        ) {
            Ok(seal) => Ok(GuardedTransitionVerdict {
                allowed: true,
                component_id: component_id.to_string(),
                seal,
                violation_count: self.violation_count(component_id),
                quarantined: false,
            }),
            Err((err, evidence_bytes)) => {
                self.record_incident_and_apply_policy(
                    component_id,
                    interface_name,
                    method_name,
                    offset,
                    len,
                    &err,
                    &evidence_bytes,
                );
                Err(err)
            }
        }
    }

    /// Scan all live allocations in `arena` for header forgery or pre/post canary overruns
    /// before deallocation, quarantining any offending component immediately.
    pub fn verify_all_live_canaries(
        &self,
        arena: &GuardedLinearMemoryArena,
    ) -> Result<usize, WitBoundaryError> {
        let snapshot = arena.live_allocations_snapshot();
        let mut first_error: Option<WitBoundaryError> = None;
        let mut verified_count = 0usize;

        for record in snapshot {
            match arena.inspect_slice_integrity(
                &self.host_secret,
                &record.component_id,
                record.payload_offset,
                record.payload_len,
                record.access_mode,
            ) {
                Ok(_) => {
                    verified_count += 1;
                }
                Err((err, evidence_bytes)) => {
                    self.record_incident_and_apply_policy(
                        &record.component_id,
                        "<live-canary-scan>",
                        "verify_all_live_canaries",
                        record.payload_offset,
                        record.payload_len,
                        &err,
                        &evidence_bytes,
                    );
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
        }

        if let Some(err) = first_error {
            Err(err)
        } else {
            Ok(verified_count)
        }
    }

    fn ensure_not_quarantined(
        &self,
        component_id: &str,
        interface_name: &str,
        method_name: &str,
        offset: usize,
        len: usize,
    ) -> Result<(), WitBoundaryError> {
        let quarantined_info = self
            .component_states
            .read()
            .ok()
            .and_then(|g| {
                g.get(component_id).and_then(|s| {
                    if s.quarantined {
                        Some((
                            s.total_violations,
                            s.quarantine_reason
                                .clone()
                                .unwrap_or_else(|| "Quarantined due to boundary violation".to_string()),
                        ))
                    } else {
                        None
                    }
                })
            });

        if let Some((violation_count, reason)) = quarantined_info {
            let err = WitBoundaryError::ComponentQuarantined {
                component_id: component_id.to_string(),
                violation_count,
                reason,
            };
            self.append_audit_incident(
                component_id,
                interface_name,
                method_name,
                WitBoundaryViolationKind::ComponentQuarantined,
                offset,
                len,
                true,
                &err.to_string(),
                &[],
            );
            return Err(err);
        }

        Ok(())
    }

    fn record_incident_and_apply_policy(
        &self,
        component_id: &str,
        interface_name: &str,
        method_name: &str,
        offset: usize,
        len: usize,
        err: &WitBoundaryError,
        evidence_bytes: &[u8],
    ) {
        let violation_kind = err.violation_kind();
        let diagnostic = err.to_string();

        let quarantined = if let Ok(mut states) = self.component_states.write() {
            let entry = states.entry(component_id.to_string()).or_default();
            entry.total_violations = entry.total_violations.saturating_add(1);
            match violation_kind {
                WitBoundaryViolationKind::ContractMethodDenied => {
                    entry.contract_violations = entry.contract_violations.saturating_add(1);
                    let threshold = self.policy.max_contract_violations.max(1);
                    if entry.contract_violations >= threshold && !entry.quarantined {
                        entry.quarantined = true;
                        entry.quarantine_reason = Some(diagnostic.clone());
                    }
                }
                WitBoundaryViolationKind::ComponentQuarantined => {
                    entry.quarantined = true;
                }
                WitBoundaryViolationKind::CorruptedHeaderMagic
                | WitBoundaryViolationKind::HeaderMacMismatch
                | WitBoundaryViolationKind::CanaryOverrun
                | WitBoundaryViolationKind::IntegerOverflowOffset
                | WitBoundaryViolationKind::OutOfBoundsSlice => {
                    entry.crypto_or_memory_violations =
                        entry.crypto_or_memory_violations.saturating_add(1);
                    let threshold = self.policy.max_violations.max(1);
                    if entry.crypto_or_memory_violations >= threshold && !entry.quarantined {
                        entry.quarantined = true;
                        entry.quarantine_reason = Some(diagnostic.clone());
                    }
                }
            }
            entry.quarantined
        } else {
            true
        };

        self.append_audit_incident(
            component_id,
            interface_name,
            method_name,
            violation_kind,
            offset,
            len,
            quarantined,
            &diagnostic,
            evidence_bytes,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn append_audit_incident(
        &self,
        component_id: &str,
        interface_name: &str,
        method_name: &str,
        violation_kind: WitBoundaryViolationKind,
        offset: usize,
        len: usize,
        quarantined: bool,
        diagnostic: &str,
        evidence_bytes: &[u8],
    ) {
        let incident_id = self.incident_counter.fetch_add(1, Ordering::SeqCst);
        let timestamp_ns = current_timestamp_ns();

        let evidence_blake3_hex = {
            let mut prev_guard = self
                .last_evidence_hash
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut hasher = blake3::Hasher::new_keyed(&self.host_secret);
            hasher.update(b"HGB_BOUNDARY_AUDIT_V1");
            hasher.update(&*prev_guard);
            hasher.update(&incident_id.to_le_bytes());
            hasher.update(&(component_id.len() as u64).to_le_bytes());
            hasher.update(component_id.as_bytes());
            hasher.update(interface_name.as_bytes());
            hasher.update(method_name.as_bytes());
            hasher.update(&[violation_kind as u8]);
            hasher.update(&(offset as u64).to_le_bytes());
            hasher.update(&(len as u64).to_le_bytes());
            hasher.update(&[u8::from(quarantined)]);
            hasher.update(&timestamp_ns.to_le_bytes());
            hasher.update(diagnostic.as_bytes());
            hasher.update(evidence_bytes);
            let digest = hasher.finalize();
            *prev_guard = *digest.as_bytes();
            encode_hex(digest.as_bytes())
        };

        let incident = BoundaryAuditIncident {
            incident_id,
            component_id: component_id.to_string(),
            interface_name: interface_name.to_string(),
            method_name: method_name.to_string(),
            violation_kind,
            offset: offset as u64,
            byte_len: len as u64,
            evidence_blake3_hex,
            quarantined,
            timestamp_ns,
            diagnostic: diagnostic.to_string(),
        };

        if let Ok(mut audit) = self.audit_incidents.write() {
            audit.push(incident);
        }
    }
}

/// Top-level WIT component mediator integrating guarded linear memory arenas,
/// `WitBoundaryEnforcer`, `WitContractRegistry`, and zero-copy `CanonicalMemoryLender`.
pub struct WitComponentMediator {
    enforcer: WitBoundaryEnforcer,
    arena: GuardedLinearMemoryArena,
    lender: CanonicalMemoryLender,
}

impl WitComponentMediator {
    /// Construct a new `WitComponentMediator` with a guarded linear memory arena of `arena_capacity_bytes`.
    pub fn new(
        arena_capacity_bytes: usize,
        host_secret: [u8; 32],
    ) -> Result<Self, WitBoundaryError> {
        Self::with_policy(
            arena_capacity_bytes,
            host_secret,
            WitBoundaryPolicy::default(),
        )
    }

    /// Construct a new `WitComponentMediator` using a custom `WitBoundaryPolicy`.
    pub fn with_policy(
        arena_capacity_bytes: usize,
        host_secret: [u8; 32],
        policy: WitBoundaryPolicy,
    ) -> Result<Self, WitBoundaryError> {
        let arena = GuardedLinearMemoryArena::new(arena_capacity_bytes, host_secret)?;
        let enforcer = WitBoundaryEnforcer::with_policy(host_secret, policy);
        let lender = CanonicalMemoryLender::new(arena_capacity_bytes);
        Ok(Self {
            enforcer,
            arena,
            lender,
        })
    }

    /// Register a component's WIT interface contract.
    pub fn register_contract(&self, contract: WitInterfaceContract) {
        self.enforcer.register_contract(contract);
    }

    /// Allocate a 64-byte aligned, MAC-signed, redzone-guarded linear memory slice for `component_id`.
    pub fn allocate_guarded(
        &self,
        component_id: &str,
        len: usize,
        access_mode: MemoryAccessMode,
    ) -> Result<GuardedAllocationRecord, WitBoundaryError> {
        self.enforcer.ensure_not_quarantined(
            component_id,
            "<arena-lifecycle>",
            "allocate_guarded",
            0,
            len,
        )?;

        let active_borrows = self.arena.active_borrows_for_component(component_id);
        if let Err(violation) = self.enforcer.registry().authorize_allocation(
            component_id,
            len,
            active_borrows,
            access_mode,
        ) {
            let err = WitBoundaryError::ContractViolation(violation);
            self.enforcer.record_incident_and_apply_policy(
                component_id,
                "<arena-lifecycle>",
                "allocate_guarded",
                0,
                len,
                &err,
                &[],
            );
            return Err(err);
        }

        self.arena.allocate_guarded(component_id, len, access_mode)
    }

    /// Validate a guest-host shared memory transition through `WitBoundaryEnforcer`.
    pub fn validate_guest_host_transition(
        &self,
        component_id: &str,
        interface_name: &str,
        method_name: &str,
        offset: usize,
        len: usize,
        requested_mode: MemoryAccessMode,
    ) -> Result<GuardedTransitionVerdict, WitBoundaryError> {
        self.enforcer.validate_guest_host_transition(
            component_id,
            interface_name,
            method_name,
            offset,
            len,
            requested_mode,
            &self.arena,
        )
    }

    /// Validate transition and safely read `len` guest bytes into host memory.
    pub fn read_validated_guest_slice(
        &self,
        component_id: &str,
        interface_name: &str,
        method_name: &str,
        offset: usize,
        len: usize,
    ) -> Result<Vec<u8>, WitBoundaryError> {
        self.validate_guest_host_transition(
            component_id,
            interface_name,
            method_name,
            offset,
            len,
            MemoryAccessMode::ReadOnly,
        )?;
        self.arena.read_guest_payload(component_id, offset, len)
    }

    /// Validate transition and write `data` into the guarded guest slice.
    pub fn write_validated_guest_slice(
        &self,
        component_id: &str,
        interface_name: &str,
        method_name: &str,
        offset: usize,
        data: &[u8],
    ) -> Result<GuardedTransitionVerdict, WitBoundaryError> {
        let verdict = self.validate_guest_host_transition(
            component_id,
            interface_name,
            method_name,
            offset,
            data.len(),
            MemoryAccessMode::ReadWrite,
        )?;
        self.arena
            .write_guest_payload(component_id, offset, data)?;
        Ok(verdict)
    }

    /// Scan all live guarded allocations in the arena for canary corruption before deallocation.
    pub fn verify_all_live_canaries(&self) -> Result<usize, WitBoundaryError> {
        self.enforcer.verify_all_live_canaries(&self.arena)
    }

    /// Verify integrity and cleanly release a guarded linear memory allocation.
    pub fn release_guarded(
        &self,
        component_id: &str,
        payload_offset: usize,
    ) -> Result<(), WitBoundaryError> {
        self.enforcer.ensure_not_quarantined(
            component_id,
            "<arena-lifecycle>",
            "release_guarded",
            payload_offset,
            0,
        )?;

        match self.arena.release_guarded_with_secret(
            &self.enforcer.host_secret,
            component_id,
            payload_offset,
        ) {
            Ok(()) => Ok(()),
            Err((err, evidence_bytes)) => {
                self.enforcer.record_incident_and_apply_policy(
                    component_id,
                    "<arena-lifecycle>",
                    "release_guarded",
                    payload_offset,
                    0,
                    &err,
                    &evidence_bytes,
                );
                Err(err)
            }
        }
    }

    /// Inspect recorded tamper-evident boundary audit incidents.
    pub fn inspect_boundary_audit(&self, component_id: Option<&str>) -> Vec<BoundaryAuditIncident> {
        self.enforcer.inspect_boundary_audit(component_id)
    }

    /// Check whether `component_id` has been quarantined.
    pub fn is_component_quarantined(&self, component_id: &str) -> bool {
        self.enforcer.is_quarantined(component_id)
    }

    /// Return violation count for `component_id`.
    pub fn violation_count(&self, component_id: &str) -> u32 {
        self.enforcer.violation_count(component_id)
    }

    /// Access the wrapped `GuardedLinearMemoryArena`.
    pub fn arena(&self) -> &GuardedLinearMemoryArena {
        &self.arena
    }

    /// Access the wrapped `WitBoundaryEnforcer`.
    pub fn enforcer(&self) -> &WitBoundaryEnforcer {
        &self.enforcer
    }

    /// Access the wrapped `WitContractRegistry`.
    pub fn registry(&self) -> &WitContractRegistry {
        self.enforcer.registry()
    }

    /// Access the underlying `CanonicalMemoryLender`.
    pub fn lender(&self) -> &CanonicalMemoryLender {
        &self.lender
    }
}

// ============================================================================
// 11. UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_HOST_SECRET: [u8; 32] = *b"hagibis_wit_boundary_secret_2026";

    fn sample_contract(component_id: &str) -> WitInterfaceContract {
        WitInterfaceContract::new(
            component_id,
            vec!["hagibis:wasm-kernel/canonical-abi-shm".to_string()],
            vec!["npu_tensor_route".to_string(), "route-tensor".to_string()],
            2048,
            2,
            MemoryAccessMode::ReadWrite,
        )
    }

    #[test]
    fn header_size_alignment_and_mac_roundtrip() {
        assert_eq!(std::mem::size_of::<GuardedShmAllocationHeader>(), 64);
        assert_eq!(std::mem::align_of::<GuardedShmAllocationHeader>(), 64);

        let hdr = GuardedShmAllocationHeader::new_signed(
            &TEST_HOST_SECRET,
            "comp_alpha",
            128,
            256,
            1,
            MemoryAccessMode::ReadWrite,
        );
        assert_eq!(hdr.magic, GUARDED_SHM_HEADER_MAGIC);
        assert_eq!(hdr.pre_canary, GUARDED_PRE_CANARY);
        assert_eq!(hdr.post_canary, GUARDED_POST_CANARY);
        assert!(hdr.verify_mac(&TEST_HOST_SECRET, "comp_alpha"));
        assert!(!hdr.verify_mac(&TEST_HOST_SECRET, "comp_beta"));
        assert!(!hdr.verify_mac(&[0x99u8; 32], "comp_alpha"));

        let raw = hdr.to_bytes();
        let decoded = GuardedShmAllocationHeader::from_bytes_raw(&raw).expect("decode raw");
        assert_eq!(decoded, hdr);
    }

    #[test]
    fn constant_time_eq_checks_exact_equality() {
        let a = [0x11u8; 16];
        let mut b = [0x11u8; 16];
        assert!(constant_time_eq(&a, &b));
        b[15] ^= 0x01;
        assert!(!constant_time_eq(&a, &b));
        assert!(!constant_time_eq(&a, &[0x11u8; 15]));
    }

    #[test]
    fn arena_enforces_redzone_layout_and_alignment() {
        let arena = GuardedLinearMemoryArena::new(4096, TEST_HOST_SECRET).expect("arena");
        let rec = arena
            .allocate_guarded("comp_alpha", 77, MemoryAccessMode::ReadWrite)
            .expect("allocate");
        assert_eq!(rec.header_offset, 0);
        assert_eq!(rec.pre_redzone_offset, 64);
        assert_eq!(rec.payload_offset, 128);
        assert_eq!(rec.payload_offset % 64, 0);
        assert_eq!(rec.post_redzone_offset, 128 + 77);

        let rec2 = arena
            .allocate_guarded("comp_alpha", 64, MemoryAccessMode::ReadOnly)
            .expect("allocate second");
        assert_eq!(rec2.payload_offset % 64, 0);
        assert!(rec2.header_offset >= rec.post_redzone_offset + 64);

        arena
            .release_guarded("comp_alpha", rec.payload_offset)
            .expect("release first");
        arena
            .release_guarded("comp_alpha", rec2.payload_offset)
            .expect("release second");
    }

    #[test]
    fn mediator_rejects_unregistered_and_readwrite_escalation() {
        let mediator = WitComponentMediator::new(4096, TEST_HOST_SECRET).expect("mediator");
        let mut contract = sample_contract("comp_ro");
        contract.required_access_mode = MemoryAccessMode::ReadOnly;
        mediator.register_contract(contract);

        let err = mediator
            .allocate_guarded("comp_ro", 64, MemoryAccessMode::ReadWrite)
            .unwrap_err();
        assert!(matches!(
            err,
            WitBoundaryError::ContractViolation(WitContractViolation::AccessModeDenied { .. })
        ));
        assert!(mediator.is_component_quarantined("comp_ro"));
    }
}
