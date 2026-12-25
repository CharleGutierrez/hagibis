//! # eBPF / `AF_XDP` Kernel-Bypass MicroVM Packet Mesh Transport
//!
//! Real Linux `AF_XDP` UAPI definitions, zero-copy `mmap`-backed page-aligned
//! UMEM frame arenas, lock-free cache-aligned SPSC descriptor rings, an authentic
//! 64-bit eBPF ISA (`BPF_PROG_TYPE_XDP`) bytecode generator + static DAG safety
//! verifier + eBPF VM classifier, and a zero-copy MicroVM inter-VM mesh router.
//!
//! When executed with `CAP_BPF` + `CAP_NET_ADMIN`, [`probe_kernel_af_xdp_support`]
//! opens native `AF_XDP` (`PF_XDP = 44`) sockets and probes `sys_bpf` (`XSKMAP`
//! / `BPF_PROG_LOAD`). When unprivileged (`EPERM` / `EACCES` / `ENOSYS`), the
//! transport cleanly switches to [`XdpTransportMode::UserspaceUmemZeroCopyBypass`],
//! executing the exact same UMEM frame descriptors, lock-free SPSC rings, and
//! compiled eBPF bytecode classifier in userspace without mocks.

use std::cell::UnsafeCell;
use std::collections::{HashMap, HashSet};
use std::mem::{size_of, zeroed};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::error::{MeshError, Result};

// ============================================================================
// Linux AF_XDP & eBPF Kernel UAPI Constants & Structs (linux/if_xdp.h, bpf.h)
// ============================================================================

/// Linux `PF_XDP` / `AF_XDP` address family (`<bits/socket.h>`).
pub const AF_XDP: libc::c_int = 44;
/// Linux `SOL_XDP` socket option level (`<bits/socket.h>`).
pub const SOL_XDP: libc::c_int = 283;

/// `getsockopt(SOL_XDP, XDP_MMAP_OFFSETS, ...)`
pub const XDP_MMAP_OFFSETS: libc::c_int = 1;
/// `setsockopt(SOL_XDP, XDP_RX_RING, ...)`
pub const XDP_RX_RING: libc::c_int = 2;
/// `setsockopt(SOL_XDP, XDP_TX_RING, ...)`
pub const XDP_TX_RING: libc::c_int = 3;
/// `setsockopt(SOL_XDP, XDP_UMEM_REG, ...)`
pub const XDP_UMEM_REG: libc::c_int = 4;
/// `setsockopt(SOL_XDP, XDP_UMEM_FILL_RING, ...)`
pub const XDP_UMEM_FILL_RING: libc::c_int = 5;
/// `setsockopt(SOL_XDP, XDP_UMEM_COMPLETION_RING, ...)`
pub const XDP_UMEM_COMPLETION_RING: libc::c_int = 6;
/// `getsockopt(SOL_XDP, XDP_STATISTICS, ...)`
pub const XDP_STATISTICS: libc::c_int = 7;
/// `getsockopt(SOL_XDP, XDP_OPTIONS, ...)`
pub const XDP_OPTIONS: libc::c_int = 8;

/// `sockaddr_xdp.sxdp_flags`: share an existing UMEM across sockets.
pub const XDP_SHARED_UMEM: u16 = 1 << 0;
/// `sockaddr_xdp.sxdp_flags`: force SKB copy mode.
pub const XDP_COPY: u16 = 1 << 1;
/// `sockaddr_xdp.sxdp_flags`: force native NIC driver zero-copy mode.
pub const XDP_ZEROCOPY: u16 = 1 << 2;
/// `sockaddr_xdp.sxdp_flags`: enable `XDP_RING_NEED_WAKEUP` flag polling.
pub const XDP_USE_NEED_WAKEUP: u16 = 1 << 3;
/// `sockaddr_xdp.sxdp_flags`: enable multi-buffer scatter-gather frames.
pub const XDP_USE_SG: u16 = 1 << 4;

/// Ring flags bit indicating kernel/peer requires wakeup (`poll`/`sendto`).
pub const XDP_RING_NEED_WAKEUP: u32 = 1 << 0;
/// UMEM registration flag allowing unaligned chunk offsets.
pub const XDP_UMEM_UNALIGNED_CHUNK_FLAG: u32 = 1 << 0;
/// `XDP_OPTIONS` flag indicating driver active in zero-copy mode.
pub const XDP_OPTIONS_ZEROCOPY: u32 = 1 << 0;

/// Kernel `mmap` page offsets for `AF_XDP` rings (`linux/if_xdp.h`).
pub const XDP_PGOFF_RX_RING: libc::off_t = 0;
pub const XDP_PGOFF_TX_RING: libc::off_t = 0x8000_0000;
pub const XDP_UMEM_PGOFF_FILL_RING: libc::off_t = 0x1_0000_0000;
pub const XDP_UMEM_PGOFF_COMPLETION_RING: libc::off_t = 0x1_8000_0000;

/// Standard XDP packet headroom reserved prior to L2 Ethernet header.
pub const XDP_PACKET_HEADROOM: usize = 256;
/// Default page-aligned UMEM chunk size (4 KiB).
pub const DEFAULT_UMEM_FRAME_SIZE: usize = 4096;
/// Default number of pre-allocated frames in a UMEM arena (8 MiB total).
pub const DEFAULT_UMEM_FRAME_COUNT: usize = 2048;

/// `enum bpf_cmd`: create eBPF map (`linux/bpf.h`).
pub const BPF_MAP_CREATE: libc::c_int = 0;
/// `enum bpf_cmd`: load verified eBPF program (`linux/bpf.h`).
pub const BPF_PROG_LOAD: libc::c_int = 5;
/// `enum bpf_prog_type`: XDP hook program type (`linux/bpf.h`).
pub const BPF_PROG_TYPE_XDP: u32 = 6;
/// `enum bpf_map_type`: `BPF_MAP_TYPE_XSKMAP` for `AF_XDP` redirection (`linux/bpf.h`).
pub const BPF_MAP_TYPE_XSKMAP: u32 = 17;
/// Maximum instruction count per eBPF program (`BPF_MAXINSNS`).
pub const BPF_MAXINSNS: usize = 4096;

/// Default Hagibis mesh UDP destination port intercepted by eBPF XDP filter.
pub const DEFAULT_MESH_UDP_PORT: u16 = 9443;
/// IEEE 802 Local Experimental EtherType 1 used for L2 Hagibis bypass frames.
pub const HAGIBIS_CUSTOM_ETHERTYPE: u16 = 0x88B5;
/// IPv4 EtherType.
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// IPv4 protocol number for UDP.
pub const IPPROTO_UDP: u8 = 17;
/// Hagibis mesh frame magic (`"HGBX"`).
pub const HAGIBIS_MESH_MAGIC: [u8; 4] = *b"HGBX";

/// Linux `struct sockaddr_xdp` (`linux/if_xdp.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SockaddrXdp {
    pub sxdp_family: u16,
    pub sxdp_flags: u16,
    pub sxdp_ifindex: u32,
    pub sxdp_queue_id: u32,
    pub sxdp_shared_umem_fd: u32,
}

/// Linux `struct xdp_ring_offset` (`linux/if_xdp.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XdpRingOffsets {
    pub producer: u64,
    pub consumer: u64,
    pub desc: u64,
    pub flags: u64,
}

/// Linux `struct xdp_mmap_offsets` (`linux/if_xdp.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XdpMmapOffsets {
    pub rx: XdpRingOffsets,
    pub tx: XdpRingOffsets,
    pub fr: XdpRingOffsets,
    pub cr: XdpRingOffsets,
}

/// Linux `struct xdp_umem_reg` (`linux/if_xdp.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XdpUmemReg {
    pub addr: u64,
    pub len: u64,
    pub chunk_size: u32,
    pub headroom: u32,
    pub flags: u32,
    pub tx_metadata_len: u32,
}

/// Linux `struct xdp_desc` (`linux/if_xdp.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XdpDesc {
    pub addr: u64,
    pub len: u32,
    pub options: u32,
}

/// Linux `struct xdp_statistics` (`linux/if_xdp.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XdpStatistics {
    pub rx_dropped: u64,
    pub rx_invalid_descs: u64,
    pub tx_invalid_descs: u64,
    pub rx_ring_full: u64,
    pub rx_fill_ring_empty_descs: u64,
    pub tx_ring_empty_descs: u64,
}

/// Linux `struct bpf_insn` (`linux/bpf.h`, 8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BpfInsn {
    pub code: u8,
    pub dst_src: u8,
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    /// Encodes a 64-bit eBPF instruction following Linux little-endian bitfield order
    /// (`dst_reg` in low nibble `0..3`, `src_reg` in high nibble `4..7`).
    #[inline]
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        #[cfg(target_endian = "little")]
        let dst_src = ((src & 0x0f) << 4) | (dst & 0x0f);
        #[cfg(target_endian = "big")]
        let dst_src = ((dst & 0x0f) << 4) | (src & 0x0f);
        Self {
            code,
            dst_src,
            off,
            imm,
        }
    }

    /// Extracts destination register index (`0..=15`).
    #[inline]
    pub const fn dst_reg(self) -> u8 {
        #[cfg(target_endian = "little")]
        {
            self.dst_src & 0x0f
        }
        #[cfg(target_endian = "big")]
        {
            (self.dst_src >> 4) & 0x0f
        }
    }

    /// Extracts source register index (`0..=15`).
    #[inline]
    pub const fn src_reg(self) -> u8 {
        #[cfg(target_endian = "little")]
        {
            (self.dst_src >> 4) & 0x0f
        }
        #[cfg(target_endian = "big")]
        {
            self.dst_src & 0x0f
        }
    }
}

/// Subset of `union bpf_attr` for `BPF_MAP_CREATE`.
#[repr(C)]
#[derive(Clone, Copy)]
struct BpfAttrMapCreate {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
    _pad: [u64; 8],
}

// Compile-time Linux kernel UAPI ABI size verifications.
const _: () = assert!(size_of::<SockaddrXdp>() == 16);
const _: () = assert!(size_of::<XdpRingOffsets>() == 32);
const _: () = assert!(size_of::<XdpMmapOffsets>() == 128);
const _: () = assert!(size_of::<XdpUmemReg>() == 32);
const _: () = assert!(size_of::<XdpDesc>() == 16);
const _: () = assert!(size_of::<XdpStatistics>() == 48);
const _: () = assert!(size_of::<BpfInsn>() == 8);

/// Linux `enum xdp_action` return codes (`linux/bpf.h`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum XdpAction {
    XdpAborted = 0,
    XdpDrop = 1,
    XdpPass = 2,
    XdpTx = 3,
    XdpRedirect = 4,
}

impl XdpAction {
    /// Converts a raw `R0` eBPF exit value into an [`XdpAction`].
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::XdpAborted),
            1 => Some(Self::XdpDrop),
            2 => Some(Self::XdpPass),
            3 => Some(Self::XdpTx),
            4 => Some(Self::XdpRedirect),
            _ => None,
        }
    }
}

/// Transport mode selected after probing host kernel `AF_XDP` & `sys_bpf` capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum XdpTransportMode {
    /// Native Linux `AF_XDP` socket + `XSKMAP` kernel bypass active.
    NativeKernelAfXdp,
    /// Unprivileged userspace zero-copy `mmap` UMEM + SPSC ring + eBPF classifier bypass.
    UserspaceUmemZeroCopyBypass,
}

/// Telemetry from probing host kernel `AF_XDP` and `sys_bpf` syscalls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelAfXdpProbeReport {
    pub af_xdp_socket_supported: bool,
    pub af_xdp_errno: Option<i32>,
    pub af_xdp_detail: String,
    pub umem_setsockopt_supported: bool,
    pub umem_errno: Option<i32>,
    pub bpf_syscall_supported: bool,
    pub bpf_errno: Option<i32>,
    pub bpf_detail: String,
    pub selected_mode: XdpTransportMode,
}

/// Probes real Linux `socket(AF_XDP, SOCK_RAW, 0)`, `setsockopt(SOL_XDP, XDP_UMEM_REG, ...)`,
/// and `syscall(SYS_bpf, BPF_MAP_CREATE, BPF_MAP_TYPE_XSKMAP)` without failing when
/// running unprivileged (`EPERM` / `EACCES` / `ENOSYS`).
pub fn probe_kernel_af_xdp_support() -> KernelAfXdpProbeReport {
    let mut af_xdp_socket_supported = false;
    let mut af_xdp_errno = None;
    let af_xdp_detail;
    let mut umem_setsockopt_supported = false;
    let mut umem_errno = None;

    // SAFETY: `libc::socket` with valid integer family/type/protocol has no pointer invariants.
    let sock_fd = unsafe { libc::socket(AF_XDP, libc::SOCK_RAW, 0) };
    if sock_fd >= 0 {
        af_xdp_socket_supported = true;
        af_xdp_detail = format!("socket(AF_XDP=44, SOCK_RAW) succeeded (fd={})", sock_fd);

        // Probe UMEM registration on an ephemeral 2-page mmap region.
        let page_len = 8192usize;
        // SAFETY: Anonymous private mmap with valid length and protection flags.
        let probe_mem = unsafe {
            libc::mmap(
                ptr::null_mut(),
                page_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if probe_mem != libc::MAP_FAILED {
            let reg = XdpUmemReg {
                addr: probe_mem as u64,
                len: page_len as u64,
                chunk_size: 4096,
                headroom: XDP_PACKET_HEADROOM as u32,
                flags: 0,
                tx_metadata_len: 0,
            };
            // SAFETY: `sock_fd` is an open AF_XDP fd and `reg` points to a valid `XdpUmemReg`.
            let rc = unsafe {
                libc::setsockopt(
                    sock_fd,
                    SOL_XDP,
                    XDP_UMEM_REG,
                    (&reg as *const XdpUmemReg).cast(),
                    size_of::<XdpUmemReg>() as libc::socklen_t,
                )
            };
            if rc == 0 {
                umem_setsockopt_supported = true;
            } else {
                umem_errno = std::io::Error::last_os_error().raw_os_error();
            }
            // SAFETY: `probe_mem` was returned by `mmap` with exact length `page_len`.
            unsafe {
                libc::munmap(probe_mem, page_len);
            }
        }
        // SAFETY: `sock_fd` is valid and owned exclusively by this probe function.
        unsafe {
            libc::close(sock_fd);
        }
    } else {
        let err = std::io::Error::last_os_error();
        af_xdp_errno = err.raw_os_error();
        af_xdp_detail = format!("socket(AF_XDP=44) returned error: {}", err);
    }

    // Probe sys_bpf(BPF_MAP_CREATE, BPF_MAP_TYPE_XSKMAP)
    // SAFETY: `BpfAttrMapCreate` is POD (`#[repr(C)]`) zero-initialized cleanly.
    let mut map_attr: BpfAttrMapCreate = unsafe { zeroed() };
    map_attr.map_type = BPF_MAP_TYPE_XSKMAP;
    map_attr.key_size = 4;
    map_attr.value_size = 4;
    map_attr.max_entries = 16;
    let name = b"hgb_xsk_probe\0";
    map_attr.map_name[..name.len()].copy_from_slice(name);

    // SAFETY: `SYS_bpf` with `BPF_MAP_CREATE` reads `size_of::<BpfAttrMapCreate>()` bytes from `map_attr`.
    let bpf_fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_CREATE,
            &map_attr as *const BpfAttrMapCreate,
            size_of::<BpfAttrMapCreate>(),
        )
    };

    let (bpf_syscall_supported, bpf_errno, bpf_detail) = if bpf_fd >= 0 {
        // SAFETY: `bpf_fd` is a valid BPF map fd returned by `SYS_bpf`.
        unsafe {
            libc::close(bpf_fd as libc::c_int);
        }
        (
            true,
            None,
            "sys_bpf(BPF_MAP_CREATE, XSKMAP) succeeded".to_string(),
        )
    } else {
        let err = std::io::Error::last_os_error();
        (
            false,
            err.raw_os_error(),
            format!("sys_bpf(BPF_MAP_CREATE, XSKMAP) returned: {}", err),
        )
    };

    let selected_mode =
        if af_xdp_socket_supported && umem_setsockopt_supported && bpf_syscall_supported {
            XdpTransportMode::NativeKernelAfXdp
        } else {
            XdpTransportMode::UserspaceUmemZeroCopyBypass
        };

    KernelAfXdpProbeReport {
        af_xdp_socket_supported,
        af_xdp_errno,
        af_xdp_detail,
        umem_setsockopt_supported,
        umem_errno,
        bpf_syscall_supported,
        bpf_errno,
        bpf_detail,
        selected_mode,
    }
}

// ============================================================================
// Zero-Copy Page-Aligned UMEM Arena & Lock-Free Free-Frame Slab Allocator
// ============================================================================

/// Configuration for a page-aligned zero-copy [`UmemArena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UmemConfig {
    /// Bytes per UMEM chunk (must be a power of 2 >= 2048; default 4096).
    pub frame_size: usize,
    /// Packet headroom before Ethernet L2 header (default 256).
    pub headroom: usize,
    /// Total number of frames in the `mmap` arena.
    pub frame_count: usize,
}

impl Default for UmemConfig {
    fn default() -> Self {
        Self {
            frame_size: DEFAULT_UMEM_FRAME_SIZE,
            headroom: XDP_PACKET_HEADROOM,
            frame_count: DEFAULT_UMEM_FRAME_COUNT,
        }
    }
}

/// Lock-free bounded MPMC ring slot (Vyukov algorithm) for UMEM frame slab indices.
struct SlabCell {
    seq: AtomicUsize,
    frame_idx: AtomicU32,
}

/// Lock-free bounded MPMC free-frame slab allocator backing [`UmemArena`].
struct LockFreeFrameSlab {
    mask: usize,
    cells: Box<[SlabCell]>,
    enqueue_pos: CacheAlignedAtomicUsize,
    dequeue_pos: CacheAlignedAtomicUsize,
    allocated_flags: Box<[AtomicU8]>,
    free_count: AtomicUsize,
}

#[repr(C, align(64))]
struct CacheAlignedAtomicUsize(AtomicUsize);

#[repr(C, align(64))]
struct CacheAlignedAtomicU32(AtomicU32);

impl LockFreeFrameSlab {
    fn new(frame_count: usize) -> Self {
        let cap = frame_count.next_power_of_two().max(2);
        let cells: Vec<SlabCell> = (0..cap)
            .map(|i| SlabCell {
                seq: AtomicUsize::new(i),
                frame_idx: AtomicU32::new(0),
            })
            .collect();
        let allocated_flags: Vec<AtomicU8> = (0..frame_count).map(|_| AtomicU8::new(0)).collect();

        let slab = Self {
            mask: cap - 1,
            cells: cells.into_boxed_slice(),
            enqueue_pos: CacheAlignedAtomicUsize(AtomicUsize::new(0)),
            dequeue_pos: CacheAlignedAtomicUsize(AtomicUsize::new(0)),
            allocated_flags: allocated_flags.into_boxed_slice(),
            free_count: AtomicUsize::new(0),
        };

        for idx in 0..frame_count {
            slab.push_initial(idx as u32);
        }
        slab
    }

    fn push_initial(&self, frame_idx: u32) {
        let pos = self.enqueue_pos.0.fetch_add(1, Ordering::Relaxed);
        let cell = &self.cells[pos & self.mask];
        cell.frame_idx.store(frame_idx, Ordering::Relaxed);
        cell.seq.store(pos + 1, Ordering::Release);
        self.free_count.fetch_add(1, Ordering::Relaxed);
    }

    fn alloc(&self) -> Option<u32> {
        let mut pos = self.dequeue_pos.0.load(Ordering::Relaxed);
        loop {
            let cell = &self.cells[pos & self.mask];
            let seq = cell.seq.load(Ordering::Acquire);
            let diff = seq as isize - (pos + 1) as isize;
            if diff == 0 {
                match self.dequeue_pos.0.compare_exchange_weak(
                    pos,
                    pos + 1,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        let frame_idx = cell.frame_idx.load(Ordering::Relaxed);
                        cell.seq.store(pos + self.mask + 1, Ordering::Release);
                        let state = &self.allocated_flags[frame_idx as usize];
                        let prev = state.swap(1, Ordering::AcqRel);
                        debug_assert_eq!(prev, 0, "UMEM slab returned already-allocated frame");
                        self.free_count.fetch_sub(1, Ordering::Relaxed);
                        return Some(frame_idx);
                    }
                    Err(next) => pos = next,
                }
            } else if diff < 0 {
                return None;
            } else {
                pos = self.dequeue_pos.0.load(Ordering::Relaxed);
            }
        }
    }

    fn free(&self, frame_idx: u32) -> Result<()> {
        let idx = frame_idx as usize;
        if idx >= self.allocated_flags.len() {
            return Err(MeshError::InvalidState(format!(
                "UMEM frame index {} out of bounds (max {})",
                frame_idx,
                self.allocated_flags.len()
            )));
        }
        if self.allocated_flags[idx]
            .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(MeshError::InvalidState(format!(
                "Double free or unallocated UMEM frame index {}",
                frame_idx
            )));
        }

        let mut pos = self.enqueue_pos.0.load(Ordering::Relaxed);
        loop {
            let cell = &self.cells[pos & self.mask];
            let seq = cell.seq.load(Ordering::Acquire);
            let diff = seq as isize - pos as isize;
            if diff == 0 {
                match self.enqueue_pos.0.compare_exchange_weak(
                    pos,
                    pos + 1,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        cell.frame_idx.store(frame_idx, Ordering::Relaxed);
                        cell.seq.store(pos + 1, Ordering::Release);
                        self.free_count.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    Err(next) => pos = next,
                }
            } else if diff < 0 {
                return Err(MeshError::InvalidState(
                    "UMEM slab ring full during free".to_string(),
                ));
            } else {
                pos = self.enqueue_pos.0.load(Ordering::Relaxed);
            }
        }
    }
}

/// Zero-copy page-aligned memory arena allocated via `libc::mmap` (`MAP_PRIVATE | MAP_ANONYMOUS`).
pub struct UmemArena {
    ptr: NonNull<u8>,
    len: usize,
    frame_size: usize,
    headroom: usize,
    frame_count: usize,
    slab: LockFreeFrameSlab,
}

// SAFETY: `UmemArena` owns the anonymous `mmap` region exclusively until `Drop` and enforces
// single-owner frame allocation/release via `LockFreeFrameSlab` atomic ownership bits.
unsafe impl Send for UmemArena {}
// SAFETY: Concurrent callers operate only on disjoint owned frame indices enforced by `LockFreeFrameSlab`.
unsafe impl Sync for UmemArena {}

impl UmemArena {
    /// Allocates a new page-aligned UMEM arena backed by anonymous `mmap` pages.
    pub fn new(config: UmemConfig) -> Result<Self> {
        if config.frame_count == 0 {
            return Err(MeshError::InvalidState(
                "UMEM frame_count must be > 0".to_string(),
            ));
        }
        if config.frame_size < 2048 || !config.frame_size.is_power_of_two() {
            return Err(MeshError::InvalidState(format!(
                "UMEM frame_size {} must be a power of 2 >= 2048",
                config.frame_size
            )));
        }
        if config.headroom + 128 >= config.frame_size {
            return Err(MeshError::InvalidState(format!(
                "UMEM headroom {} exceeds usable space in {}-byte frame",
                config.headroom, config.frame_size
            )));
        }
        let total_len = config
            .frame_size
            .checked_mul(config.frame_count)
            .ok_or_else(|| MeshError::InvalidState("UMEM total size overflow".to_string()))?;
        const MAX_SAFE_UMEM_BYTES: usize = 64 * 1024 * 1024; // 64 MiB cap for 8GB laptop safety
        if total_len > MAX_SAFE_UMEM_BYTES {
            return Err(MeshError::InvalidState(format!(
                "UMEM total size {} exceeds safe ceiling {} bytes",
                total_len, MAX_SAFE_UMEM_BYTES
            )));
        }

        // SAFETY: Anonymous private mmap with valid non-zero size and RW protections.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                total_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(MeshError::Io(std::io::Error::last_os_error()));
        }

        let ptr = NonNull::new(raw.cast::<u8>()).ok_or_else(|| {
            MeshError::InvalidState("mmap returned null pointer unexpectedly".to_string())
        })?;

        // Verify strict 4096-byte page alignment.
        if (ptr.as_ptr() as usize) % 4096 != 0 {
            // SAFETY: `ptr` was validly mapped with `total_len`.
            unsafe {
                libc::munmap(ptr.as_ptr().cast(), total_len);
            }
            return Err(MeshError::InvalidState(format!(
                "UMEM mmap base {:p} is not 4096-byte page aligned",
                ptr.as_ptr()
            )));
        }

        // SAFETY: Advise kernel to fault-in or prepare pages cleanly on valid mapped range.
        unsafe {
            libc::madvise(ptr.as_ptr().cast(), total_len, libc::MADV_WILLNEED);
        }

        Ok(Self {
            ptr,
            len: total_len,
            frame_size: config.frame_size,
            headroom: config.headroom,
            frame_count: config.frame_count,
            slab: LockFreeFrameSlab::new(config.frame_count),
        })
    }

    /// Returns the virtual base address of the UMEM `mmap` region.
    #[inline]
    pub fn base_addr(&self) -> usize {
        self.ptr.as_ptr() as usize
    }

    /// Returns total arena byte size (`frame_size * frame_count`).
    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.len
    }

    /// Returns frame chunk size in bytes.
    #[inline]
    pub fn frame_size(&self) -> usize {
        self.frame_size
    }

    /// Returns packet headroom in bytes.
    #[inline]
    pub fn headroom(&self) -> usize {
        self.headroom
    }

    /// Returns total frame capacity.
    #[inline]
    pub fn frame_count(&self) -> usize {
        self.frame_count
    }

    /// Returns maximum packet payload bytes inside a single frame (`frame_size - headroom`).
    #[inline]
    pub fn max_packet_len(&self) -> usize {
        self.frame_size - self.headroom
    }

    /// Returns count of currently free frames in the lock-free slab.
    #[inline]
    pub fn free_frames(&self) -> usize {
        self.slab.free_count.load(Ordering::Relaxed)
    }

    /// Returns count of in-flight allocated frames.
    #[inline]
    pub fn in_flight_frames(&self) -> usize {
        self.frame_count.saturating_sub(self.free_frames())
    }

    /// Allocates a free frame index from the lock-free slab.
    pub fn alloc_frame(&self) -> Result<u32> {
        self.slab
            .alloc()
            .ok_or_else(|| MeshError::InvalidState("UMEM free-frame slab exhausted".to_string()))
    }

    /// Returns a frame index back to the lock-free slab.
    pub fn free_frame(&self, frame_idx: u32) -> Result<()> {
        self.slab.free(frame_idx)
    }

    /// Computes the UMEM base offset of `frame_idx`.
    pub fn frame_base_offset(&self, frame_idx: u32) -> Result<u64> {
        if (frame_idx as usize) >= self.frame_count {
            return Err(MeshError::InvalidState(format!(
                "UMEM frame_idx {} >= {}",
                frame_idx, self.frame_count
            )));
        }
        Ok((frame_idx as u64) * (self.frame_size as u64))
    }

    /// Computes the packet data start offset (`frame_base + headroom`) for `frame_idx`.
    pub fn frame_data_offset(&self, frame_idx: u32) -> Result<u64> {
        Ok(self.frame_base_offset(frame_idx)? + self.headroom as u64)
    }

    /// Resolves a UMEM relative byte offset (`XdpDesc.addr`) back to its owning frame index.
    pub fn frame_idx_from_addr(&self, addr: u64) -> Result<u32> {
        let addr_usize = usize::try_from(addr)
            .map_err(|_| MeshError::InvalidState("UMEM addr overflow".to_string()))?;
        if addr_usize >= self.len {
            return Err(MeshError::InvalidState(format!(
                "UMEM addr {} out of arena bounds ({})",
                addr, self.len
            )));
        }
        Ok((addr_usize / self.frame_size) as u32)
    }

    /// Validates that `[addr .. addr + len)` resides entirely inside a single allocated UMEM frame.
    fn validate_frame_span(&self, addr: u64, len: usize) -> Result<usize> {
        let start = usize::try_from(addr)
            .map_err(|_| MeshError::InvalidState("UMEM addr overflow".to_string()))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| MeshError::InvalidState("UMEM span overflow".to_string()))?;
        if end > self.len {
            return Err(MeshError::InvalidState(format!(
                "UMEM span [{}..{}) exceeds arena size {}",
                start, end, self.len
            )));
        }
        let frame_idx = start / self.frame_size;
        let frame_end = (frame_idx + 1) * self.frame_size;
        if end > frame_end {
            return Err(MeshError::InvalidState(format!(
                "UMEM span [{}..{}) crosses frame {} boundary {}",
                start, end, frame_idx, frame_end
            )));
        }
        if self.slab.allocated_flags[frame_idx].load(Ordering::Acquire) != 1 {
            return Err(MeshError::InvalidState(format!(
                "UMEM frame {} accessed while not allocated",
                frame_idx
            )));
        }
        Ok(start)
    }

    /// Writes `data` directly into UMEM at offset `addr` with zero intermediate buffers.
    pub fn write_frame_at(&self, addr: u64, data: &[u8]) -> Result<()> {
        let start = self.validate_frame_span(addr, data.len())?;
        if !data.is_empty() {
            // SAFETY: `validate_frame_span` confirmed `[start .. start + data.len())` is within
            // an allocated single frame inside the `mmap` region and cannot overlap `data`.
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), self.ptr.as_ptr().add(start), data.len());
            }
        }
        Ok(())
    }

    /// Invokes closure `f` with a zero-copy `&[u8]` slice into the UMEM frame `[addr .. addr + len)`.
    pub fn read_frame_with<F, R>(&self, addr: u64, len: usize, f: F) -> Result<R>
    where
        F: FnOnce(&[u8]) -> Result<R>,
    {
        let start = self.validate_frame_span(addr, len)?;
        // SAFETY: `validate_frame_span` confirmed `[start .. start + len)` is within an active
        // frame inside the `mmap` region, properly aligned for `u8`, and bounded by `self.len`.
        let slice = unsafe { std::slice::from_raw_parts(self.ptr.as_ptr().add(start), len) };
        f(slice)
    }

    /// Copies packet bytes from UMEM `[addr .. addr + len)` into a `Vec<u8>`.
    pub fn copy_frame_bytes(&self, addr: u64, len: usize) -> Result<Vec<u8>> {
        self.read_frame_with(addr, len, |slice| Ok(slice.to_vec()))
    }

    /// Builds a Linux `XdpUmemReg` UAPI struct referencing this `mmap` arena.
    pub fn as_umem_reg(&self) -> XdpUmemReg {
        XdpUmemReg {
            addr: self.ptr.as_ptr() as u64,
            len: self.len as u64,
            chunk_size: self.frame_size as u32,
            headroom: self.headroom as u32,
            flags: 0,
            tx_metadata_len: 0,
        }
    }
}

impl Drop for UmemArena {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated via `libc::mmap` with exact byte length `self.len`.
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast(), self.len);
        }
    }
}

// ============================================================================
// Lock-Free Cache-Aligned SPSC Descriptor Rings (Fill / Completion / RX / TX)
// ============================================================================

/// Shared core of a lock-free Single-Producer Single-Consumer descriptor ring.
pub struct SpscRingCore<T: Copy> {
    producer: CacheAlignedAtomicU32,
    consumer: CacheAlignedAtomicU32,
    flags: AtomicU32,
    capacity: u32,
    mask: u32,
    entries: Box<[UnsafeCell<T>]>,
}

// SAFETY: `SpscRingCore<T>` is sound across a single producer thread (`SpscProducer`) and single
// consumer thread (`SpscConsumer`) using `Release`/`Acquire` ordering on disjoint ring slots.
unsafe impl<T: Copy + Send> Send for SpscRingCore<T> {}
// SAFETY: `SpscProducer` and `SpscConsumer` enforce at most one writer and one reader simultaneously.
unsafe impl<T: Copy + Send> Sync for SpscRingCore<T> {}

impl<T: Copy + Default> SpscRingCore<T> {
    fn new(capacity: usize) -> Result<Self> {
        if capacity < 2 || !capacity.is_power_of_two() || capacity > (u32::MAX as usize / 2) {
            return Err(MeshError::InvalidState(format!(
                "SPSC ring capacity {} must be a power of 2 >= 2",
                capacity
            )));
        }
        let entries: Vec<UnsafeCell<T>> = (0..capacity)
            .map(|_| UnsafeCell::new(T::default()))
            .collect();
        Ok(Self {
            producer: CacheAlignedAtomicU32(AtomicU32::new(0)),
            consumer: CacheAlignedAtomicU32(AtomicU32::new(0)),
            flags: AtomicU32::new(0),
            capacity: capacity as u32,
            mask: (capacity as u32) - 1,
            entries: entries.into_boxed_slice(),
        })
    }

    #[inline]
    fn available_write(&self) -> u32 {
        let prod = self.producer.0.load(Ordering::Relaxed);
        let cons = self.consumer.0.load(Ordering::Acquire);
        self.capacity.saturating_sub(prod.wrapping_sub(cons))
    }

    #[inline]
    fn available_read(&self) -> u32 {
        let cons = self.consumer.0.load(Ordering::Relaxed);
        let prod = self.producer.0.load(Ordering::Acquire);
        prod.wrapping_sub(cons)
    }

    #[inline]
    unsafe fn push_unchecked_spsc(&self, item: T) -> bool {
        let prod = self.producer.0.load(Ordering::Relaxed);
        let cons = self.consumer.0.load(Ordering::Acquire);
        if prod.wrapping_sub(cons) >= self.capacity {
            return false;
        }
        let slot = (prod & self.mask) as usize;
        // SAFETY: Only the single producer writes to `entries[slot]` before advancing `producer`.
        unsafe {
            *self.entries[slot].get() = item;
        }
        self.producer.0.store(prod.wrapping_add(1), Ordering::Release);
        true
    }

    #[inline]
    unsafe fn pop_unchecked_spsc(&self) -> Option<T> {
        let cons = self.consumer.0.load(Ordering::Relaxed);
        let prod = self.producer.0.load(Ordering::Acquire);
        if cons == prod {
            return None;
        }
        let slot = (cons & self.mask) as usize;
        // SAFETY: Producer published slot via `Release`, observed by consumer's `Acquire`.
        let item = unsafe { *self.entries[slot].get() };
        self.consumer.0.store(cons.wrapping_add(1), Ordering::Release);
        Some(item)
    }
}

/// Producer endpoint of a lock-free SPSC ring (`Send`, `!Sync`).
pub struct SpscProducer<T: Copy> {
    core: Arc<SpscRingCore<T>>,
    _not_sync: std::marker::PhantomData<*mut ()>,
}

// SAFETY: `SpscProducer` has unique write access to the producer cursor and can move across threads.
unsafe impl<T: Copy + Send> Send for SpscProducer<T> {}

/// Consumer endpoint of a lock-free SPSC ring (`Send`, `!Sync`).
pub struct SpscConsumer<T: Copy> {
    core: Arc<SpscRingCore<T>>,
    _not_sync: std::marker::PhantomData<*mut ()>,
}

// SAFETY: `SpscConsumer` has unique write access to the consumer cursor and can move across threads.
unsafe impl<T: Copy + Send> Send for SpscConsumer<T> {}

impl<T: Copy + Default> SpscProducer<T> {
    /// Pushes one descriptor into the ring, returning `false` if full.
    #[inline]
    pub fn push(&mut self, item: T) -> bool {
        // SAFETY: `&mut self` guarantees single-producer exclusivity.
        unsafe { self.core.push_unchecked_spsc(item) }
    }

    /// Pushes a batch of descriptors, returning how many were enqueued.
    pub fn push_batch(&mut self, items: &[T]) -> usize {
        let mut prod = self.core.producer.0.load(Ordering::Relaxed);
        let cons = self.core.consumer.0.load(Ordering::Acquire);
        let free = self.core.capacity.saturating_sub(prod.wrapping_sub(cons)) as usize;
        let count = items.len().min(free);
        for item in &items[..count] {
            let slot = (prod & self.core.mask) as usize;
            // SAFETY: Single producer owns slots `[prod .. prod + count)` prior to Release store.
            unsafe {
                *self.core.entries[slot].get() = *item;
            }
            prod = prod.wrapping_add(1);
        }
        if count > 0 {
            self.core.producer.0.store(prod, Ordering::Release);
        }
        count
    }

    /// Returns remaining free slots before the ring fills.
    #[inline]
    pub fn free_slots(&self) -> usize {
        self.core.available_write() as usize
    }

    /// Checks whether `XDP_RING_NEED_WAKEUP` is flagged on this ring.
    #[inline]
    pub fn needs_wakeup(&self) -> bool {
        (self.core.flags.load(Ordering::Acquire) & XDP_RING_NEED_WAKEUP) != 0
    }

    /// Sets or clears `XDP_RING_NEED_WAKEUP`.
    #[inline]
    pub fn set_need_wakeup(&self, need: bool) {
        if need {
            self.core.flags.fetch_or(XDP_RING_NEED_WAKEUP, Ordering::Release);
        } else {
            self.core.flags.fetch_and(!XDP_RING_NEED_WAKEUP, Ordering::Release);
        }
    }
}

impl<T: Copy + Default> SpscConsumer<T> {
    /// Pops one descriptor from the ring, returning `None` if empty.
    #[inline]
    pub fn pop(&mut self) -> Option<T> {
        // SAFETY: `&mut self` guarantees single-consumer exclusivity.
        unsafe { self.core.pop_unchecked_spsc() }
    }

    /// Pops up to `out.len()` descriptors into `out`, returning count popped.
    pub fn pop_batch(&mut self, out: &mut [T]) -> usize {
        let mut cons = self.core.consumer.0.load(Ordering::Relaxed);
        let prod = self.core.producer.0.load(Ordering::Acquire);
        let avail = prod.wrapping_sub(cons) as usize;
        let count = out.len().min(avail);
        for dst in &mut out[..count] {
            let slot = (cons & self.core.mask) as usize;
            // SAFETY: Consumer observed `prod` with `Acquire`; single consumer reads before advancing `cons`.
            *dst = unsafe { *self.core.entries[slot].get() };
            cons = cons.wrapping_add(1);
        }
        if count > 0 {
            self.core.consumer.0.store(cons, Ordering::Release);
        }
        count
    }

    /// Returns number of queued descriptors ready to read.
    #[inline]
    pub fn len(&self) -> usize {
        self.core.available_read() as usize
    }

    /// Returns `true` if no descriptors are queued.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Lock-free SPSC ring directly usable in single-owner contexts or split via [`SpscRing::channel`].
pub struct SpscRing<T: Copy> {
    core: Arc<SpscRingCore<T>>,
    _not_sync: std::marker::PhantomData<*mut ()>,
}

impl<T: Copy + Default> SpscRing<T> {
    /// Creates a single-owner SPSC ring with power-of-2 capacity.
    pub fn new(capacity: usize) -> Result<Self> {
        Ok(Self {
            core: Arc::new(SpscRingCore::new(capacity)?),
            _not_sync: std::marker::PhantomData,
        })
    }

    /// Creates a split lock-free `(SpscProducer<T>, SpscConsumer<T>)` pair for concurrent threads.
    pub fn channel(capacity: usize) -> Result<(SpscProducer<T>, SpscConsumer<T>)> {
        let core = Arc::new(SpscRingCore::new(capacity)?);
        Ok((
            SpscProducer {
                core: Arc::clone(&core),
                _not_sync: std::marker::PhantomData,
            },
            SpscConsumer {
                core,
                _not_sync: std::marker::PhantomData,
            },
        ))
    }

    /// Enqueues a single item (`&mut self`).
    #[inline]
    pub fn push(&mut self, item: T) -> bool {
        // SAFETY: `&mut self` guarantees exclusive access on single-owner `SpscRing`.
        unsafe { self.core.push_unchecked_spsc(item) }
    }

    /// Dequeues a single item (`&mut self`).
    #[inline]
    pub fn pop(&mut self) -> Option<T> {
        // SAFETY: `&mut self` guarantees exclusive access on single-owner `SpscRing`.
        unsafe { self.core.pop_unchecked_spsc() }
    }

    /// Returns number of queued items.
    #[inline]
    pub fn len(&self) -> usize {
        self.core.available_read() as usize
    }

    /// Returns `true` when empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns total ring slot capacity.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.core.capacity as usize
    }
}

// ============================================================================
// Real eBPF ISA Bytecode Generator, Static Verifier & VM Classifier
// ============================================================================

/// eBPF registers `R0..=R10`.
pub const BPF_REG_0: u8 = 0;
pub const BPF_REG_1: u8 = 1;
pub const BPF_REG_2: u8 = 2;
pub const BPF_REG_3: u8 = 3;
pub const BPF_REG_4: u8 = 4;
pub const BPF_REG_5: u8 = 5;
pub const BPF_REG_6: u8 = 6;
pub const BPF_REG_7: u8 = 7;
pub const BPF_REG_8: u8 = 8;
pub const BPF_REG_9: u8 = 9;
pub const BPF_REG_10: u8 = 10;

// Instruction classes (bits 0..2)
pub const BPF_LD: u8 = 0x00;
pub const BPF_LDX: u8 = 0x01;
pub const BPF_ST: u8 = 0x02;
pub const BPF_STX: u8 = 0x03;
pub const BPF_ALU: u8 = 0x04;
pub const BPF_JMP: u8 = 0x05;
pub const BPF_JMP32: u8 = 0x06;
pub const BPF_ALU64: u8 = 0x07;

// Size modifiers (bits 3..4)
pub const BPF_W: u8 = 0x00;
pub const BPF_H: u8 = 0x08;
pub const BPF_B: u8 = 0x10;
pub const BPF_DW: u8 = 0x18;

// Mode modifiers (bits 5..7)
pub const BPF_IMM: u8 = 0x00;
pub const BPF_MEM: u8 = 0x60;

// ALU / JMP source bit (bit 3)
pub const BPF_K: u8 = 0x00;
pub const BPF_X: u8 = 0x08;

// ALU opcodes (bits 4..7)
pub const BPF_ADD: u8 = 0x00;
pub const BPF_SUB: u8 = 0x10;
pub const BPF_MUL: u8 = 0x20;
pub const BPF_DIV: u8 = 0x30;
pub const BPF_OR: u8 = 0x40;
pub const BPF_AND: u8 = 0x50;
pub const BPF_LSH: u8 = 0x60;
pub const BPF_RSH: u8 = 0x70;
pub const BPF_NEG: u8 = 0x80;
pub const BPF_MOD: u8 = 0x90;
pub const BPF_XOR: u8 = 0xa0;
pub const BPF_MOV: u8 = 0xb0;
pub const BPF_ARSH: u8 = 0xc0;
pub const BPF_END: u8 = 0xd0;
pub const BPF_TO_LE: u8 = 0x00;
pub const BPF_TO_BE: u8 = 0x08;

// JMP opcodes (bits 4..7)
pub const BPF_JA: u8 = 0x00;
pub const BPF_JEQ: u8 = 0x10;
pub const BPF_JGT: u8 = 0x20;
pub const BPF_JGE: u8 = 0x30;
pub const BPF_JSET: u8 = 0x40;
pub const BPF_JNE: u8 = 0x50;
pub const BPF_JSGT: u8 = 0x60;
pub const BPF_JSGE: u8 = 0x70;
pub const BPF_CALL: u8 = 0x80;
pub const BPF_EXIT: u8 = 0x90;
pub const BPF_JLT: u8 = 0xa0;
pub const BPF_JLE: u8 = 0xb0;
pub const BPF_JSLT: u8 = 0xc0;
pub const BPF_JSLE: u8 = 0xd0;

/// Verification summary generated by [`EbpfVerifier::verify`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfVerificationReport {
    pub insn_count: usize,
    pub edge_count: usize,
    pub verified_dag: bool,
    pub exit_count: usize,
    pub reachable_xdp_actions: Vec<u32>,
    pub program_blake3_hex: String,
}

/// Static eBPF safety verifier checking bounded DAG termination, register safety,
/// opcode validity, `R0` return initialization, and division-by-zero invariants.
pub struct EbpfVerifier;

impl EbpfVerifier {
    /// Statically verifies an eBPF XDP bytecode program slice.
    pub fn verify(insns: &[BpfInsn]) -> Result<EbpfVerificationReport> {
        if insns.is_empty() {
            return Err(MeshError::InvalidState(
                "eBPF program must not be empty".to_string(),
            ));
        }
        if insns.len() > BPF_MAXINSNS {
            return Err(MeshError::InvalidState(format!(
                "eBPF program exceeds BPF_MAXINSNS ({} > {})",
                insns.len(),
                BPF_MAXINSNS
            )));
        }

        let n = insns.len();
        let mut edges: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut exit_count = 0usize;

        for (pc, insn) in insns.iter().enumerate() {
            let class = insn.code & 0x07;
            let dst = insn.dst_reg();
            let src = insn.src_reg();

            if dst > BPF_REG_10 || src > BPF_REG_10 {
                return Err(MeshError::InvalidState(format!(
                    "eBPF pc {}: register out of range (dst=R{}, src=R{})",
                    pc, dst, src
                )));
            }

            match class {
                BPF_LDX => {
                    let mode = insn.code & 0xe0;
                    if mode != BPF_MEM {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: unsupported LDX mode {:#x}",
                            pc, mode
                        )));
                    }
                    if dst == BPF_REG_10 {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: frame pointer R10 is read-only",
                            pc
                        )));
                    }
                    if pc + 1 >= n {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: LDX falls off end of program without EXIT",
                            pc
                        )));
                    }
                    edges[pc].push(pc + 1);
                }
                BPF_ST | BPF_STX => {
                    let mode = insn.code & 0xe0;
                    if mode != BPF_MEM {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: unsupported ST/STX mode {:#x}",
                            pc, mode
                        )));
                    }
                    if pc + 1 >= n {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: ST/STX falls off end of program without EXIT",
                            pc
                        )));
                    }
                    edges[pc].push(pc + 1);
                }
                BPF_ALU | BPF_ALU64 => {
                    let op = insn.code & 0xf0;
                    let src_mode = insn.code & 0x08;
                    if dst == BPF_REG_10 {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: cannot mutate read-only R10",
                            pc
                        )));
                    }
                    let valid_op = matches!(
                        op,
                        BPF_ADD
                            | BPF_SUB
                            | BPF_MUL
                            | BPF_DIV
                            | BPF_OR
                            | BPF_AND
                            | BPF_LSH
                            | BPF_RSH
                            | BPF_NEG
                            | BPF_MOD
                            | BPF_XOR
                            | BPF_MOV
                            | BPF_ARSH
                            | BPF_END
                    );
                    if !valid_op {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: invalid ALU opcode {:#x}",
                            pc, insn.code
                        )));
                    }
                    if op == BPF_END {
                        if class != BPF_ALU || !matches!(insn.imm, 16 | 32 | 64) {
                            return Err(MeshError::InvalidState(format!(
                                "eBPF pc {}: BPF_END requires BPF_ALU and width 16/32/64 (got imm={})",
                                pc, insn.imm
                            )));
                        }
                    } else if (op == BPF_DIV || op == BPF_MOD) && src_mode == BPF_K && insn.imm == 0 {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: division/modulo by immediate 0 rejected",
                            pc
                        )));
                    }
                    if pc + 1 >= n {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: ALU falls off end of program without EXIT",
                            pc
                        )));
                    }
                    edges[pc].push(pc + 1);
                }
                BPF_JMP | BPF_JMP32 => {
                    let op = insn.code & 0xf0;
                    if op == BPF_EXIT {
                        if class != BPF_JMP {
                            return Err(MeshError::InvalidState(format!(
                                "eBPF pc {}: BPF_EXIT must use BPF_JMP class",
                                pc
                            )));
                        }
                        exit_count += 1;
                    } else if op == BPF_CALL {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: external BPF_CALL helper id {} unsupported in pure XDP classifier",
                            pc, insn.imm
                        )));
                    } else if op == BPF_JA {
                        if class != BPF_JMP {
                            return Err(MeshError::InvalidState(format!(
                                "eBPF pc {}: BPF_JA must use BPF_JMP",
                                pc
                            )));
                        }
                        if insn.off <= 0 {
                            return Err(MeshError::InvalidState(format!(
                                "eBPF pc {}: backward/zero jump (off={}) violates DAG termination",
                                pc, insn.off
                            )));
                        }
                        let target = pc as isize + 1 + insn.off as isize;
                        if target < 0 || target as usize >= n {
                            return Err(MeshError::InvalidState(format!(
                                "eBPF pc {}: jump target {} out of bounds (len={})",
                                pc, target, n
                            )));
                        }
                        edges[pc].push(target as usize);
                    } else {
                        let valid_cmp = matches!(
                            op,
                            BPF_JEQ
                                | BPF_JGT
                                | BPF_JGE
                                | BPF_JSET
                                | BPF_JNE
                                | BPF_JSGT
                                | BPF_JSGE
                                | BPF_JLT
                                | BPF_JLE
                                | BPF_JSLT
                                | BPF_JSLE
                        );
                        if !valid_cmp {
                            return Err(MeshError::InvalidState(format!(
                                "eBPF pc {}: invalid JMP opcode {:#x}",
                                pc, insn.code
                            )));
                        }
                        if insn.off <= 0 {
                            return Err(MeshError::InvalidState(format!(
                                "eBPF pc {}: conditional backward/zero jump (off={}) rejected",
                                pc, insn.off
                            )));
                        }
                        let target = pc as isize + 1 + insn.off as isize;
                        if target < 0 || target as usize >= n || pc + 1 >= n {
                            return Err(MeshError::InvalidState(format!(
                                "eBPF pc {}: conditional jump target {} or fallthrough out of bounds",
                                pc, target
                            )));
                        }
                        edges[pc].push(pc + 1);
                        edges[pc].push(target as usize);
                    }
                }
                _ => {
                    return Err(MeshError::InvalidState(format!(
                        "eBPF pc {}: unsupported instruction class {:#x}",
                        pc, insn.code
                    )));
                }
            }
        }

        if exit_count == 0 {
            return Err(MeshError::InvalidState(
                "eBPF program has no BPF_EXIT termination instruction".to_string(),
            ));
        }

        // Abstract register liveness / initialization bitmask propagation along forward DAG.
        // Bit `r` = 1 indicates register `Rr` is definitely initialized along ALL reaching paths.
        const ALL_INIT: u16 = 0x07FF;
        let mut reachable = vec![false; n];
        let mut init_in = vec![ALL_INIT; n];
        reachable[0] = true;
        // At entry: R1 (xdp_md ctx) and R10 (stack frame pointer) are initialized.
        init_in[0] = (1u16 << BPF_REG_1) | (1u16 << BPF_REG_10);

        let mut edge_count = 0usize;
        let mut reachable_actions = HashSet::new();

        for pc in 0..n {
            if !reachable[pc] {
                continue;
            }
            let mask_in = init_in[pc];
            let insn = insns[pc];
            let class = insn.code & 0x07;
            let dst = insn.dst_reg();
            let src = insn.src_reg();

            // Check source register reads are initialized.
            match class {
                BPF_LDX => {
                    if (mask_in & (1 << src)) == 0 {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: reads uninitialized src R{}",
                            pc, src
                        )));
                    }
                }
                BPF_ST => {
                    if (mask_in & (1 << dst)) == 0 {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: store base R{} uninitialized",
                            pc, dst
                        )));
                    }
                }
                BPF_STX => {
                    if (mask_in & (1 << dst)) == 0 || (mask_in & (1 << src)) == 0 {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: STX uses uninitialized R{} or R{}",
                            pc, dst, src
                        )));
                    }
                }
                BPF_ALU | BPF_ALU64 => {
                    let op = insn.code & 0xf0;
                    let src_mode = insn.code & 0x08;
                    if op != BPF_MOV && (mask_in & (1 << dst)) == 0 {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: ALU reads uninitialized dst R{}",
                            pc, dst
                        )));
                    }
                    if op != BPF_END && op != BPF_NEG && src_mode == BPF_X && (mask_in & (1 << src)) == 0
                    {
                        return Err(MeshError::InvalidState(format!(
                            "eBPF pc {}: ALU reads uninitialized src R{}",
                            pc, src
                        )));
                    }
                }
                BPF_JMP | BPF_JMP32 => {
                    let op = insn.code & 0xf0;
                    if op == BPF_EXIT {
                        if (mask_in & (1 << BPF_REG_0)) == 0 {
                            return Err(MeshError::InvalidState(format!(
                                "eBPF pc {}: BPF_EXIT reached with uninitialized R0 return value",
                                pc
                            )));
                        }
                        if pc > 0 && (insns[pc - 1].code == (BPF_ALU64 | BPF_MOV | BPF_K)
                            || insns[pc - 1].code == (BPF_ALU | BPF_MOV | BPF_K))
                            && insns[pc - 1].dst_reg() == BPF_REG_0
                        {
                            reachable_actions.insert(insns[pc - 1].imm as u32);
                        }
                    } else if op != BPF_JA {
                        if (mask_in & (1 << dst)) == 0 {
                            return Err(MeshError::InvalidState(format!(
                                "eBPF pc {}: JMP reads uninitialized dst R{}",
                                pc, dst
                            )));
                        }
                        if (insn.code & 0x08) == BPF_X && (mask_in & (1 << src)) == 0 {
                            return Err(MeshError::InvalidState(format!(
                                "eBPF pc {}: JMP reads uninitialized src R{}",
                                pc, src
                            )));
                        }
                    }
                }
                _ => {}
            }

            let mut mask_out = mask_in;
            if matches!(class, BPF_LDX | BPF_ALU | BPF_ALU64) {
                mask_out |= 1 << dst;
            }

            for &next_pc in &edges[pc] {
                edge_count += 1;
                if !reachable[next_pc] {
                    reachable[next_pc] = true;
                    init_in[next_pc] = mask_out;
                } else {
                    init_in[next_pc] &= mask_out;
                }
            }
        }

        let mut actions: Vec<u32> = reachable_actions.into_iter().collect();
        actions.sort_unstable();

        // Compute deterministic BLAKE3 digest of raw bytecode.
        let mut hasher = blake3::Hasher::new();
        for insn in insns {
            hasher.update(&[insn.code, insn.dst_src]);
            hasher.update(&insn.off.to_le_bytes());
            hasher.update(&insn.imm.to_le_bytes());
        }
        let digest = hasher.finalize().to_hex().to_string();

        Ok(EbpfVerificationReport {
            insn_count: n,
            edge_count,
            verified_dag: true,
            exit_count,
            reachable_xdp_actions: actions,
            program_blake3_hex: digest,
        })
    }
}

/// Verified `BPF_PROG_TYPE_XDP` eBPF program classifying MicroVM mesh packets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EbpfXdpProgram {
    pub name: String,
    pub prog_type: u32,
    pub mesh_udp_port: u16,
    pub custom_ethertype: u16,
    pub insns: Vec<BpfInsn>,
    pub verification: EbpfVerificationReport,
}

impl EbpfXdpProgram {
    /// Generates and statically verifies an authentic `BPF_PROG_TYPE_XDP` bytecode classifier
    /// inspecting Ethernet EtherType (`0x88B5` direct mesh or `0x0800` IPv4), IPv4 header
    /// version/IHL, IP protocol `17` (UDP), and UDP destination port (`mesh_udp_port`, default `9443`),
    /// returning `XDP_REDIRECT (4)` for Hagibis mesh traffic and `XDP_PASS (2)` otherwise.
    pub fn build_microvm_xdp_classifier(
        mesh_udp_port: u16,
        custom_ethertype: u16,
    ) -> Result<Self> {
        let mut insns = Vec::with_capacity(34);

        // 00: r2 = *(u32 *)(r1 + 0)  [xdp_md->data]
        insns.push(BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_2, BPF_REG_1, 0, 0));
        // 01: r3 = *(u32 *)(r1 + 4)  [xdp_md->data_end]
        insns.push(BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_3, BPF_REG_1, 4, 0));
        // 02: r4 = r2
        insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_4, BPF_REG_2, 0, 0));
        // 03: r4 += 14               [Ethernet header length]
        insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_4, 0, 0, 14));
        // 04: if r4 > r3 goto pass (pc=32, off=27)
        insns.push(BpfInsn::new(BPF_JMP | BPF_JGT | BPF_X, BPF_REG_4, BPF_REG_3, 27, 0));
        // 05: r5 = *(u16 *)(r2 + 12) [Ethernet EtherType]
        insns.push(BpfInsn::new(BPF_LDX | BPF_MEM | BPF_H, BPF_REG_5, BPF_REG_2, 12, 0));
        // 06: r5 = be16_to_host(r5)
        insns.push(BpfInsn::new(BPF_ALU | BPF_END | BPF_TO_BE, BPF_REG_5, 0, 0, 16));
        // 07: if r5 == custom_ethertype goto redirect (pc=30, off=22)
        insns.push(BpfInsn::new(
            BPF_JMP | BPF_JEQ | BPF_K,
            BPF_REG_5,
            0,
            22,
            custom_ethertype as i32,
        ));
        // 08: if r5 != 0x0800 goto pass (pc=32, off=23)
        insns.push(BpfInsn::new(
            BPF_JMP | BPF_JNE | BPF_K,
            BPF_REG_5,
            0,
            23,
            ETHERTYPE_IPV4 as i32,
        ));
        // 09: r4 = r2
        insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_4, BPF_REG_2, 0, 0));
        // 10: r4 += 34               [Eth(14) + IPv4 min(20)]
        insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_4, 0, 0, 34));
        // 11: if r4 > r3 goto pass (pc=32, off=20)
        insns.push(BpfInsn::new(BPF_JMP | BPF_JGT | BPF_X, BPF_REG_4, BPF_REG_3, 20, 0));
        // 12: r5 = *(u8 *)(r2 + 14)  [IPv4 ver_ihl]
        insns.push(BpfInsn::new(BPF_LDX | BPF_MEM | BPF_B, BPF_REG_5, BPF_REG_2, 14, 0));
        // 13: r6 = r5
        insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_6, BPF_REG_5, 0, 0));
        // 14: r6 >>= 4               [IPv4 version]
        insns.push(BpfInsn::new(BPF_ALU64 | BPF_RSH | BPF_K, BPF_REG_6, 0, 0, 4));
        // 15: if r6 != 4 goto pass (pc=32, off=16)
        insns.push(BpfInsn::new(BPF_JMP | BPF_JNE | BPF_K, BPF_REG_6, 0, 16, 4));
        // 16: r5 &= 0x0f             [IPv4 IHL in 32-bit words]
        insns.push(BpfInsn::new(BPF_ALU64 | BPF_AND | BPF_K, BPF_REG_5, 0, 0, 0x0f));
        // 17: if r5 < 5 goto pass (pc=32, off=14)
        insns.push(BpfInsn::new(BPF_JMP | BPF_JLT | BPF_K, BPF_REG_5, 0, 14, 5));
        // 18: r5 <<= 2               [IPv4 header byte len = IHL * 4]
        insns.push(BpfInsn::new(BPF_ALU64 | BPF_LSH | BPF_K, BPF_REG_5, 0, 0, 2));
        // 19: r6 = *(u8 *)(r2 + 23)  [IPv4 protocol]
        insns.push(BpfInsn::new(BPF_LDX | BPF_MEM | BPF_B, BPF_REG_6, BPF_REG_2, 23, 0));
        // 20: if r6 != 17 goto pass (pc=32, off=11) [IPPROTO_UDP = 17]
        insns.push(BpfInsn::new(
            BPF_JMP | BPF_JNE | BPF_K,
            BPF_REG_6,
            0,
            11,
            IPPROTO_UDP as i32,
        ));
        // 21: r4 = r2
        insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_4, BPF_REG_2, 0, 0));
        // 22: r4 += 14
        insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_4, 0, 0, 14));
        // 23: r4 += r5               [L4 UDP header start]
        insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_X, BPF_REG_4, BPF_REG_5, 0, 0));
        // 24: r6 = r4
        insns.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_6, BPF_REG_4, 0, 0));
        // 25: r6 += 8                [UDP header length]
        insns.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_6, 0, 0, 8));
        // 26: if r6 > r3 goto pass (pc=32, off=5)
        insns.push(BpfInsn::new(BPF_JMP | BPF_JGT | BPF_X, BPF_REG_6, BPF_REG_3, 5, 0));
        // 27: r5 = *(u16 *)(r4 + 2)  [UDP dst_port]
        insns.push(BpfInsn::new(BPF_LDX | BPF_MEM | BPF_H, BPF_REG_5, BPF_REG_4, 2, 0));
        // 28: r5 = be16_to_host(r5)
        insns.push(BpfInsn::new(BPF_ALU | BPF_END | BPF_TO_BE, BPF_REG_5, 0, 0, 16));
        // 29: if r5 != mesh_udp_port goto pass (pc=32, off=2)
        insns.push(BpfInsn::new(
            BPF_JMP | BPF_JNE | BPF_K,
            BPF_REG_5,
            0,
            2,
            mesh_udp_port as i32,
        ));
        // 30 (redirect): r0 = 4 (XDP_REDIRECT)
        insns.push(BpfInsn::new(
            BPF_ALU64 | BPF_MOV | BPF_K,
            BPF_REG_0,
            0,
            0,
            XdpAction::XdpRedirect as i32,
        ));
        // 31: exit
        insns.push(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
        // 32 (pass): r0 = 2 (XDP_PASS)
        insns.push(BpfInsn::new(
            BPF_ALU64 | BPF_MOV | BPF_K,
            BPF_REG_0,
            0,
            0,
            XdpAction::XdpPass as i32,
        ));
        // 33: exit
        insns.push(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

        let verification = EbpfVerifier::verify(&insns)?;
        Ok(Self {
            name: format!("hgb_microvm_xdp_port_{}_eth_{:#06x}", mesh_udp_port, custom_ethertype),
            prog_type: BPF_PROG_TYPE_XDP,
            mesh_udp_port,
            custom_ethertype,
            insns,
            verification,
        })
    }

    /// Wraps and verifies an arbitrary user-supplied XDP eBPF instruction sequence.
    pub fn from_verified_insns(name: impl Into<String>, insns: Vec<BpfInsn>) -> Result<Self> {
        let verification = EbpfVerifier::verify(&insns)?;
        Ok(Self {
            name: name.into(),
            prog_type: BPF_PROG_TYPE_XDP,
            mesh_udp_port: DEFAULT_MESH_UDP_PORT,
            custom_ethertype: HAGIBIS_CUSTOM_ETHERTYPE,
            insns,
            verification,
        })
    }
}

/// Userspace exact 64-bit eBPF Virtual Machine executor for verified `BPF_PROG_TYPE_XDP` programs.
pub struct EbpfVmExecutor;

impl EbpfVmExecutor {
    const CTX_BASE: u64 = 0x1000_0000_0000_0000;
    const PKT_BASE: u64 = 0x2000_0000_0000_0000;
    const STACK_TOP: u64 = 0x3000_0000_0000_0200;
    const STACK_LEN: usize = 512;
    const MAX_STEPS: usize = 1_000_000;

    /// Executes a verified [`EbpfXdpProgram`] against raw packet bytes and returns [`XdpAction`].
    pub fn execute(prog: &EbpfXdpProgram, packet: &[u8]) -> Result<XdpAction> {
        let insns = &prog.insns;
        let pkt_end = Self::PKT_BASE + packet.len() as u64;

        let mut regs = [0u64; 11];
        regs[BPF_REG_1 as usize] = Self::CTX_BASE;
        regs[BPF_REG_10 as usize] = Self::STACK_TOP;
        let mut stack = [0u8; Self::STACK_LEN];

        let mut pc = 0usize;
        let mut steps = 0usize;

        while pc < insns.len() {
            steps += 1;
            if steps > Self::MAX_STEPS {
                return Err(MeshError::InvalidState(
                    "eBPF VM instruction step limit exceeded".to_string(),
                ));
            }
            let insn = insns[pc];
            let class = insn.code & 0x07;
            let dst = insn.dst_reg() as usize;
            let src = insn.src_reg() as usize;

            match class {
                BPF_LDX => {
                    let base = regs[src];
                    let addr = base.wrapping_add(insn.off as i64 as u64);
                    let size_bits = insn.code & 0x18;

                    // Linux XDP context rewrite: reading *(u32 *)(r1 + 0/4) returns data/data_end ptrs.
                    if base == Self::CTX_BASE && size_bits == BPF_W {
                        if insn.off == 0 {
                            regs[dst] = Self::PKT_BASE;
                            pc += 1;
                            continue;
                        } else if insn.off == 4 {
                            regs[dst] = pkt_end;
                            pc += 1;
                            continue;
                        }
                    }

                    regs[dst] = Self::mem_read(addr, size_bits, packet, pkt_end, &stack)?;
                    pc += 1;
                }
                BPF_ST => {
                    let addr = regs[dst].wrapping_add(insn.off as i64 as u64);
                    let size_bits = insn.code & 0x18;
                    Self::mem_write(addr, size_bits, insn.imm as i64 as u64, &mut stack)?;
                    pc += 1;
                }
                BPF_STX => {
                    let addr = regs[dst].wrapping_add(insn.off as i64 as u64);
                    let size_bits = insn.code & 0x18;
                    Self::mem_write(addr, size_bits, regs[src], &mut stack)?;
                    pc += 1;
                }
                BPF_ALU => {
                    let op = insn.code & 0xf0;
                    if op == BPF_END {
                        let is_to_be = (insn.code & 0x08) == BPF_TO_BE;
                        regs[dst] = match insn.imm {
                            16 => {
                                let v = regs[dst] as u16;
                                let swapped = if is_to_be { v.to_be() } else { v.to_le() };
                                swapped as u64
                            }
                            32 => {
                                let v = regs[dst] as u32;
                                let swapped = if is_to_be { v.to_be() } else { v.to_le() };
                                swapped as u64
                            }
                            64 => {
                                let v = regs[dst];
                                if is_to_be { v.to_be() } else { v.to_le() }
                            }
                            other => {
                                return Err(MeshError::InvalidState(format!(
                                    "Unsupported BPF_END width {}",
                                    other
                                )))
                            }
                        };
                    } else {
                        let rhs = if (insn.code & 0x08) == BPF_X {
                            regs[src] as u32
                        } else {
                            insn.imm as u32
                        };
                        let lhs = regs[dst] as u32;
                        let out = Self::eval_alu32(op, lhs, rhs)?;
                        regs[dst] = out as u64;
                    }
                    pc += 1;
                }
                BPF_ALU64 => {
                    let op = insn.code & 0xf0;
                    let rhs = if (insn.code & 0x08) == BPF_X {
                        regs[src]
                    } else {
                        insn.imm as i64 as u64
                    };
                    let lhs = regs[dst];
                    regs[dst] = Self::eval_alu64(op, lhs, rhs)?;
                    pc += 1;
                }
                BPF_JMP => {
                    let op = insn.code & 0xf0;
                    if op == BPF_EXIT {
                        let action_raw = regs[BPF_REG_0 as usize] as u32;
                        return XdpAction::from_u32(action_raw).ok_or_else(|| {
                            MeshError::InvalidState(format!(
                                "Invalid XDP return action code {}",
                                action_raw
                            ))
                        });
                    } else if op == BPF_JA {
                        pc = (pc as isize + 1 + insn.off as isize) as usize;
                    } else {
                        let rhs = if (insn.code & 0x08) == BPF_X {
                            regs[src]
                        } else {
                            insn.imm as i64 as u64
                        };
                        let taken = Self::eval_cmp64(op, regs[dst], rhs);
                        if taken {
                            pc = (pc as isize + 1 + insn.off as isize) as usize;
                        } else {
                            pc += 1;
                        }
                    }
                }
                BPF_JMP32 => {
                    let op = insn.code & 0xf0;
                    let rhs = if (insn.code & 0x08) == BPF_X {
                        regs[src] as u32
                    } else {
                        insn.imm as u32
                    };
                    let taken = Self::eval_cmp32(op, regs[dst] as u32, rhs);
                    if taken {
                        pc = (pc as isize + 1 + insn.off as isize) as usize;
                    } else {
                        pc += 1;
                    }
                }
                other => {
                    return Err(MeshError::InvalidState(format!(
                        "Unsupported instruction class {:#x}",
                        other
                    )));
                }
            }
        }

        Err(MeshError::InvalidState(
            "eBPF program terminated without executing BPF_EXIT".to_string(),
        ))
    }

    #[inline]
    fn mem_read(addr: u64, size_bits: u8, packet: &[u8], pkt_end: u64, stack: &[u8]) -> Result<u64> {
        let width = match size_bits {
            BPF_B => 1usize,
            BPF_H => 2usize,
            BPF_W => 4usize,
            BPF_DW => 8usize,
            _ => {
                return Err(MeshError::InvalidState(format!(
                    "Invalid eBPF load size {:#x}",
                    size_bits
                )))
            }
        };
        let slice = if addr >= Self::PKT_BASE && addr.saturating_add(width as u64) <= pkt_end {
            let off = (addr - Self::PKT_BASE) as usize;
            &packet[off..off + width]
        } else if addr >= Self::STACK_TOP - Self::STACK_LEN as u64
            && addr.saturating_add(width as u64) <= Self::STACK_TOP
        {
            let off = (addr - (Self::STACK_TOP - Self::STACK_LEN as u64)) as usize;
            &stack[off..off + width]
        } else {
            return Err(MeshError::InvalidState(format!(
                "eBPF out-of-bounds memory read at {:#x} (width={})",
                addr, width
            )));
        };

        Ok(match width {
            1 => slice[0] as u64,
            2 => u16::from_ne_bytes([slice[0], slice[1]]) as u64,
            4 => u32::from_ne_bytes([slice[0], slice[1], slice[2], slice[3]]) as u64,
            8 => u64::from_ne_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]),
            _ => unreachable!(),
        })
    }

    #[inline]
    fn mem_write(addr: u64, size_bits: u8, val: u64, stack: &mut [u8]) -> Result<()> {
        let width = match size_bits {
            BPF_B => 1usize,
            BPF_H => 2usize,
            BPF_W => 4usize,
            BPF_DW => 8usize,
            _ => {
                return Err(MeshError::InvalidState(format!(
                    "Invalid eBPF store size {:#x}",
                    size_bits
                )))
            }
        };
        let stack_base = Self::STACK_TOP - Self::STACK_LEN as u64;
        if addr < stack_base || addr.saturating_add(width as u64) > Self::STACK_TOP {
            return Err(MeshError::InvalidState(format!(
                "eBPF out-of-bounds stack write at {:#x} (width={})",
                addr, width
            )));
        }
        let off = (addr - stack_base) as usize;
        match width {
            1 => stack[off] = val as u8,
            2 => stack[off..off + 2].copy_from_slice(&(val as u16).to_ne_bytes()),
            4 => stack[off..off + 4].copy_from_slice(&(val as u32).to_ne_bytes()),
            8 => stack[off..off + 8].copy_from_slice(&val.to_ne_bytes()),
            _ => unreachable!(),
        }
        Ok(())
    }

    #[inline]
    fn eval_alu32(op: u8, lhs: u32, rhs: u32) -> Result<u32> {
        Ok(match op {
            BPF_ADD => lhs.wrapping_add(rhs),
            BPF_SUB => lhs.wrapping_sub(rhs),
            BPF_MUL => lhs.wrapping_mul(rhs),
            BPF_DIV => lhs.checked_div(rhs).unwrap_or(0),
            BPF_OR => lhs | rhs,
            BPF_AND => lhs & rhs,
            BPF_LSH => lhs.wrapping_shl(rhs & 31),
            BPF_RSH => lhs.wrapping_shr(rhs & 31),
            BPF_NEG => (-(lhs as i32)) as u32,
            BPF_MOD => lhs.checked_rem(rhs).unwrap_or(lhs),
            BPF_XOR => lhs ^ rhs,
            BPF_MOV => rhs,
            BPF_ARSH => ((lhs as i32).wrapping_shr(rhs & 31)) as u32,
            _ => {
                return Err(MeshError::InvalidState(format!(
                    "Invalid ALU32 op {:#x}",
                    op
                )))
            }
        })
    }

    #[inline]
    fn eval_alu64(op: u8, lhs: u64, rhs: u64) -> Result<u64> {
        Ok(match op {
            BPF_ADD => lhs.wrapping_add(rhs),
            BPF_SUB => lhs.wrapping_sub(rhs),
            BPF_MUL => lhs.wrapping_mul(rhs),
            BPF_DIV => lhs.checked_div(rhs).unwrap_or(0),
            BPF_OR => lhs | rhs,
            BPF_AND => lhs & rhs,
            BPF_LSH => lhs.wrapping_shl((rhs & 63) as u32),
            BPF_RSH => lhs.wrapping_shr((rhs & 63) as u32),
            BPF_NEG => (-(lhs as i64)) as u64,
            BPF_MOD => lhs.checked_rem(rhs).unwrap_or(lhs),
            BPF_XOR => lhs ^ rhs,
            BPF_MOV => rhs,
            BPF_ARSH => ((lhs as i64).wrapping_shr((rhs & 63) as u32)) as u64,
            _ => {
                return Err(MeshError::InvalidState(format!(
                    "Invalid ALU64 op {:#x}",
                    op
                )))
            }
        })
    }

    #[inline]
    fn eval_cmp64(op: u8, lhs: u64, rhs: u64) -> bool {
        match op {
            BPF_JEQ => lhs == rhs,
            BPF_JGT => lhs > rhs,
            BPF_JGE => lhs >= rhs,
            BPF_JSET => (lhs & rhs) != 0,
            BPF_JNE => lhs != rhs,
            BPF_JSGT => (lhs as i64) > (rhs as i64),
            BPF_JSGE => (lhs as i64) >= (rhs as i64),
            BPF_JLT => lhs < rhs,
            BPF_JLE => lhs <= rhs,
            BPF_JSLT => (lhs as i64) < (rhs as i64),
            BPF_JSLE => (lhs as i64) <= (rhs as i64),
            _ => false,
        }
    }

    #[inline]
    fn eval_cmp32(op: u8, lhs: u32, rhs: u32) -> bool {
        match op {
            BPF_JEQ => lhs == rhs,
            BPF_JGT => lhs > rhs,
            BPF_JGE => lhs >= rhs,
            BPF_JSET => (lhs & rhs) != 0,
            BPF_JNE => lhs != rhs,
            BPF_JSGT => (lhs as i32) > (rhs as i32),
            BPF_JSGE => (lhs as i32) >= (rhs as i32),
            BPF_JLT => lhs < rhs,
            BPF_JLE => lhs <= rhs,
            BPF_JSLT => (lhs as i32) < (rhs as i32),
            BPF_JSLE => (lhs as i32) <= (rhs as i32),
            _ => false,
        }
    }
}

// ============================================================================
// Hagibis IEEE 802.3 Ethernet + IPv4 + UDP + HGBX Framing + CRC32C / BLAKE3
// ============================================================================

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let poly: u32 = 0x82F6_3B78; // Castagnoli reflected polynomial
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0usize;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ poly;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Computes hardware-standard Castagnoli CRC32C (`0x82F63B78`).
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

/// Computes RFC 791 IPv4 header checksum over a 20-byte (or IHL-byte) header.
pub fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < hdr.len() {
        let word = u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if i < hdr.len() {
        sum = sum.wrapping_add((hdr[i] as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Hagibis mesh packet message classification inside the `HGBX` header.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MeshFrameKind {
    Data = 0,
    Control = 1,
    StateMigration = 2,
    RaftConsensus = 3,
    Heartbeat = 4,
}

impl MeshFrameKind {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Data,
            1 => Self::Control,
            2 => Self::StateMigration,
            3 => Self::RaftConsensus,
            _ => Self::Heartbeat,
        }
    }
}

/// Wire-format Hagibis MicroVM mesh packet framed with real IEEE 802.3 Ethernet,
/// IPv4 + UDP (or custom `0x88B5` direct L2 bypass), `HGBX` header, payload,
/// 32-byte BLAKE3 MAC/integrity tag, and 4-byte Castagnoli CRC32C trailer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HagibisMeshFrame {
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub ethertype: u16,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub kind: MeshFrameKind,
    pub flags: u16,
    pub src_vm_id: u64,
    pub dst_vm_id: u64,
    pub sequence: u64,
    pub payload: Vec<u8>,
}

impl HagibisMeshFrame {
    pub const ETH_LEN: usize = 14;
    pub const IPV4_LEN: usize = 20;
    pub const UDP_LEN: usize = 8;
    /// `HGBX` header: magic(4) + ver(1) + kind(1) + flags(2) + src_vm(8) + dst_vm(8) + seq(8) + payload_len(4) = 36 bytes.
    pub const HGBX_EXACT_HDR_LEN: usize = 36;
    pub const TRAILER_LEN: usize = 36; // 32-byte BLAKE3 + 4-byte CRC32C

    /// Computes exact encoded wire byte length.
    pub fn wire_len(&self) -> usize {
        let l3_l4 = if self.ethertype == ETHERTYPE_IPV4 {
            Self::IPV4_LEN + Self::UDP_LEN
        } else {
            0
        };
        Self::ETH_LEN + l3_l4 + Self::HGBX_EXACT_HDR_LEN + self.payload.len() + Self::TRAILER_LEN
    }

    /// Encodes the frame directly into `out` (zero intermediate heap allocation).
    pub fn encode_into(&self, out: &mut [u8]) -> Result<usize> {
        let needed = self.wire_len();
        if out.len() < needed {
            return Err(MeshError::InvalidState(format!(
                "Output buffer too small for HagibisMeshFrame ({} < {})",
                out.len(),
                needed
            )));
        }

        // 1. IEEE 802.3 Ethernet Header (14 bytes)
        out[0..6].copy_from_slice(&self.dst_mac);
        out[6..12].copy_from_slice(&self.src_mac);
        out[12..14].copy_from_slice(&self.ethertype.to_be_bytes());

        let mut cursor = Self::ETH_LEN;

        // 2. IPv4 + UDP Headers (if EtherType == 0x0800)
        if self.ethertype == ETHERTYPE_IPV4 {
            let ip_total_len = (Self::IPV4_LEN
                + Self::UDP_LEN
                + Self::HGBX_EXACT_HDR_LEN
                + self.payload.len()
                + Self::TRAILER_LEN) as u16;
            let udp_len = (Self::UDP_LEN
                + Self::HGBX_EXACT_HDR_LEN
                + self.payload.len()
                + Self::TRAILER_LEN) as u16;

            let ip = &mut out[cursor..cursor + Self::IPV4_LEN];
            ip[0] = 0x45; // IPv4, IHL=5 (20 bytes)
            ip[1] = 0x00; // DSCP/ECN
            ip[2..4].copy_from_slice(&ip_total_len.to_be_bytes());
            ip[4..6].copy_from_slice(&((self.sequence as u16).to_be_bytes()));
            ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
            ip[8] = 64; // TTL
            ip[9] = IPPROTO_UDP;
            ip[10..12].copy_from_slice(&[0, 0]);
            ip[12..16].copy_from_slice(&self.src_ip);
            ip[16..20].copy_from_slice(&self.dst_ip);
            let csum = ipv4_header_checksum(ip);
            ip[10..12].copy_from_slice(&csum.to_be_bytes());
            cursor += Self::IPV4_LEN;

            let udp = &mut out[cursor..cursor + Self::UDP_LEN];
            udp[0..2].copy_from_slice(&self.src_port.to_be_bytes());
            udp[2..4].copy_from_slice(&self.dst_port.to_be_bytes());
            udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
            udp[6..8].copy_from_slice(&[0, 0]);
            cursor += Self::UDP_LEN;
        }

        // 3. Hagibis Mesh Header (36 bytes)
        let hgbx_start = cursor;
        out[cursor..cursor + 4].copy_from_slice(&HAGIBIS_MESH_MAGIC);
        out[cursor + 4] = 1; // version
        out[cursor + 5] = self.kind as u8;
        out[cursor + 6..cursor + 8].copy_from_slice(&self.flags.to_be_bytes());
        out[cursor + 8..cursor + 16].copy_from_slice(&self.src_vm_id.to_be_bytes());
        out[cursor + 16..cursor + 24].copy_from_slice(&self.dst_vm_id.to_be_bytes());
        out[cursor + 24..cursor + 32].copy_from_slice(&self.sequence.to_be_bytes());
        out[cursor + 32..cursor + 36].copy_from_slice(&(self.payload.len() as u32).to_be_bytes());
        cursor += Self::HGBX_EXACT_HDR_LEN;

        // 4. Payload
        out[cursor..cursor + self.payload.len()].copy_from_slice(&self.payload);
        cursor += self.payload.len();

        // 5. BLAKE3 (32 bytes) + Castagnoli CRC32C (4 bytes) Trailer
        let blake3_hash = blake3::hash(&out[hgbx_start..cursor]);
        out[cursor..cursor + 32].copy_from_slice(blake3_hash.as_bytes());
        cursor += 32;

        let frame_crc = crc32c(&out[hgbx_start..cursor]);
        out[cursor..cursor + 4].copy_from_slice(&frame_crc.to_be_bytes());
        cursor += 4;

        Ok(cursor)
    }

    /// Encodes the frame into an owned `Vec<u8>`.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; self.wire_len()];
        self.encode_into(&mut buf)?;
        Ok(buf)
    }

    /// Parses and cryptographically verifies a raw Ethernet frame from UMEM memory.
    pub fn decode_and_verify(raw: &[u8]) -> Result<Self> {
        if raw.len() < Self::ETH_LEN + Self::HGBX_EXACT_HDR_LEN + Self::TRAILER_LEN {
            return Err(MeshError::InvalidState(format!(
                "Truncated Hagibis frame ({} bytes)",
                raw.len()
            )));
        }

        let mut dst_mac = [0u8; 6];
        let mut src_mac = [0u8; 6];
        dst_mac.copy_from_slice(&raw[0..6]);
        src_mac.copy_from_slice(&raw[6..12]);
        let ethertype = u16::from_be_bytes([raw[12], raw[13]]);

        let mut cursor = Self::ETH_LEN;
        let (src_ip, dst_ip, src_port, dst_port) = if ethertype == ETHERTYPE_IPV4 {
            if raw.len() < cursor + Self::IPV4_LEN + Self::UDP_LEN + Self::HGBX_EXACT_HDR_LEN + Self::TRAILER_LEN
            {
                return Err(MeshError::InvalidState(
                    "Truncated IPv4/UDP Hagibis frame".to_string(),
                ));
            }
            let ver_ihl = raw[cursor];
            if (ver_ihl >> 4) != 4 {
                return Err(MeshError::InvalidState("Non-IPv4 version".to_string()));
            }
            let ihl_bytes = ((ver_ihl & 0x0f) as usize) * 4;
            if ihl_bytes < Self::IPV4_LEN || cursor + ihl_bytes + Self::UDP_LEN > raw.len() {
                return Err(MeshError::InvalidState("Invalid IPv4 IHL".to_string()));
            }
            if ipv4_header_checksum(&raw[cursor..cursor + ihl_bytes]) != 0 {
                return Err(MeshError::InvalidState(
                    "IPv4 header checksum verification failed".to_string(),
                ));
            }
            if raw[cursor + 9] != IPPROTO_UDP {
                return Err(MeshError::InvalidState(format!(
                    "Expected UDP protocol 17, got {}",
                    raw[cursor + 9]
                )));
            }
            let mut sip = [0u8; 4];
            let mut dip = [0u8; 4];
            sip.copy_from_slice(&raw[cursor + 12..cursor + 16]);
            dip.copy_from_slice(&raw[cursor + 16..cursor + 20]);
            cursor += ihl_bytes;

            let sp = u16::from_be_bytes([raw[cursor], raw[cursor + 1]]);
            let dp = u16::from_be_bytes([raw[cursor + 2], raw[cursor + 3]]);
            cursor += Self::UDP_LEN;
            (sip, dip, sp, dp)
        } else if ethertype == HAGIBIS_CUSTOM_ETHERTYPE {
            ([0; 4], [0; 4], 0, 0)
        } else {
            return Err(MeshError::InvalidState(format!(
                "Unsupported EtherType {:#06x}",
                ethertype
            )));
        };

        if raw.len() < cursor + Self::HGBX_EXACT_HDR_LEN + Self::TRAILER_LEN {
            return Err(MeshError::InvalidState(
                "Truncated HGBX header/trailer".to_string(),
            ));
        }

        let hgbx_start = cursor;
        if raw[cursor..cursor + 4] != HAGIBIS_MESH_MAGIC {
            return Err(MeshError::InvalidState(
                "Invalid HGBX mesh magic".to_string(),
            ));
        }
        let kind = MeshFrameKind::from_u8(raw[cursor + 5]);
        let flags = u16::from_be_bytes([raw[cursor + 6], raw[cursor + 7]]);
        let src_vm_id = u64::from_be_bytes(raw[cursor + 8..cursor + 16].try_into().unwrap());
        let dst_vm_id = u64::from_be_bytes(raw[cursor + 16..cursor + 24].try_into().unwrap());
        let sequence = u64::from_be_bytes(raw[cursor + 24..cursor + 32].try_into().unwrap());
        let payload_len = u32::from_be_bytes(raw[cursor + 32..cursor + 36].try_into().unwrap()) as usize;
        cursor += Self::HGBX_EXACT_HDR_LEN;

        if cursor + payload_len + Self::TRAILER_LEN > raw.len() {
            return Err(MeshError::InvalidState(format!(
                "HGBX payload length {} exceeds frame bounds",
                payload_len
            )));
        }

        let payload = raw[cursor..cursor + payload_len].to_vec();
        let blake_off = cursor + payload_len;
        let crc_off = blake_off + 32;

        // Verify Castagnoli CRC32C first (fast hardware-style check)
        let expected_crc = crc32c(&raw[hgbx_start..crc_off]);
        let actual_crc = u32::from_be_bytes(raw[crc_off..crc_off + 4].try_into().unwrap());
        if expected_crc != actual_crc {
            return Err(MeshError::CheckpointHashMismatch {
                expected: format!("crc32c:{:#010x}", expected_crc),
                actual: format!("crc32c:{:#010x}", actual_crc),
            });
        }

        // Verify BLAKE3 cryptographic integrity digest
        let expected_blake = blake3::hash(&raw[hgbx_start..blake_off]);
        if expected_blake.as_bytes() != &raw[blake_off..blake_off + 32] {
            return Err(MeshError::CheckpointHashMismatch {
                expected: expected_blake.to_hex().to_string(),
                actual: "blake3_trailer_mismatch".to_string(),
            });
        }

        Ok(Self {
            src_mac,
            dst_mac,
            ethertype,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            kind,
            flags,
            src_vm_id,
            dst_vm_id,
            sequence,
            payload,
        })
    }

    /// Fast extraction of `dst_vm_id` from a raw Ethernet frame without full allocation.
    pub fn peek_dst_vm_id(raw: &[u8]) -> Option<u64> {
        if raw.len() < Self::ETH_LEN + Self::HGBX_EXACT_HDR_LEN {
            return None;
        }
        let ethertype = u16::from_be_bytes([raw[12], raw[13]]);
        let hgbx_off = if ethertype == ETHERTYPE_IPV4 {
            if raw.len() < Self::ETH_LEN + Self::IPV4_LEN {
                return None;
            }
            let ihl_bytes = ((raw[Self::ETH_LEN] & 0x0f) as usize) * 4;
            Self::ETH_LEN + ihl_bytes + Self::UDP_LEN
        } else if ethertype == HAGIBIS_CUSTOM_ETHERTYPE {
            Self::ETH_LEN
        } else {
            return None;
        };
        if raw.len() < hgbx_off + Self::HGBX_EXACT_HDR_LEN {
            return None;
        }
        if raw[hgbx_off..hgbx_off + 4] != HAGIBIS_MESH_MAGIC {
            return None;
        }
        Some(u64::from_be_bytes(
            raw[hgbx_off + 16..hgbx_off + 24].try_into().ok()?,
        ))
    }
}

// ============================================================================
// AF_XDP Socket Endpoint & MicroVM Inter-VM Packet Mesh Router
// ============================================================================

/// Configuration for registering a MicroVM endpoint in the `AF_XDP` mesh router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicroVmEndpointConfig {
    pub vm_id: u64,
    pub vm_name: String,
    pub ifindex: u32,
    pub queue_id: u32,
    pub mac_addr: [u8; 6],
    pub ipv4_addr: [u8; 4],
    pub udp_port: u16,
    pub ring_capacity: usize,
}

/// Live per-endpoint & router telemetry counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XdpMeshTelemetrySnapshot {
    pub transport_mode: XdpTransportMode,
    pub registered_vms: usize,
    pub ebpf_insn_count: usize,
    pub umem_frames_total: usize,
    pub umem_frames_free: usize,
    pub umem_frames_in_flight: usize,
    pub packets_tx: u64,
    pub packets_rx: u64,
    pub packets_redirected: u64,
    pub packets_passed: u64,
    pub packets_dropped: u64,
    pub bytes_transferred: u64,
    pub total_classify_ns: u64,
    pub total_route_ns: u64,
    pub avg_route_ns: u64,
    pub min_route_ns: u64,
    pub max_route_ns: u64,
}

/// `AF_XDP` MicroVM socket endpoint owning UMEM-backed SPSC Fill/Completion/RX/TX rings.
pub struct XdpSocketEndpoint {
    pub config: MicroVmEndpointConfig,
    pub xsk_key: u32,
    pub transport_mode: XdpTransportMode,
    umem: Arc<UmemArena>,
    // Application-facing ring halves
    fill_prod: Mutex<SpscProducer<u64>>,
    comp_cons: Mutex<SpscConsumer<u64>>,
    tx_prod: Mutex<SpscProducer<XdpDesc>>,
    rx_cons: Mutex<SpscConsumer<XdpDesc>>,
    // Driver / XDP-router-facing ring halves
    fill_cons: Mutex<SpscConsumer<u64>>,
    comp_prod: Mutex<SpscProducer<u64>>,
    tx_cons: Mutex<SpscConsumer<XdpDesc>>,
    rx_prod: Mutex<SpscProducer<XdpDesc>>,
    // Native AF_XDP fd if privileged kernel attachment succeeded
    native_fd: Option<libc::c_int>,
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    tx_drops: AtomicU64,
    rx_drops: AtomicU64,
    active: AtomicBool,
}

impl XdpSocketEndpoint {
    /// Creates a new MicroVM `AF_XDP` socket endpoint bound to shared `umem`.
    pub fn new(
        config: MicroVmEndpointConfig,
        xsk_key: u32,
        transport_mode: XdpTransportMode,
        umem: Arc<UmemArena>,
    ) -> Result<Self> {
        let cap = config.ring_capacity.next_power_of_two().max(64);
        let (mut fill_prod, fill_cons) = SpscRing::<u64>::channel(cap)?;
        let (comp_prod, comp_cons) = SpscRing::<u64>::channel(cap)?;
        let (tx_prod, tx_cons) = SpscRing::<XdpDesc>::channel(cap)?;
        let (rx_prod, rx_cons) = SpscRing::<XdpDesc>::channel(cap)?;

        // Pre-populate Fill ring half-capacity with reserved UMEM frame offsets.
        let prefill = (cap / 4).min(umem.free_frames() / 4);
        for _ in 0..prefill {
            if let Ok(frame_idx) = umem.alloc_frame() {
                if let Ok(addr) = umem.frame_data_offset(frame_idx) {
                    if !fill_prod.push(addr) {
                        let _ = umem.free_frame(frame_idx);
                        break;
                    }
                }
            }
        }

        let native_fd = if transport_mode == XdpTransportMode::NativeKernelAfXdp {
            // Attempt real AF_XDP socket creation when native mode is active.
            // SAFETY: Standard AF_XDP socket syscall with valid constants.
            let fd = unsafe { libc::socket(AF_XDP, libc::SOCK_RAW, 0) };
            if fd >= 0 {
                Some(fd)
            } else {
                None
            }
        } else {
            None
        };

        Ok(Self {
            config,
            xsk_key,
            transport_mode,
            umem,
            fill_prod: Mutex::new(fill_prod),
            comp_cons: Mutex::new(comp_cons),
            tx_prod: Mutex::new(tx_prod),
            rx_cons: Mutex::new(rx_cons),
            fill_cons: Mutex::new(fill_cons),
            comp_prod: Mutex::new(comp_prod),
            tx_cons: Mutex::new(tx_cons),
            rx_prod: Mutex::new(rx_prod),
            native_fd,
            tx_packets: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            tx_drops: AtomicU64::new(0),
            rx_drops: AtomicU64::new(0),
            active: AtomicBool::new(true),
        })
    }

    /// Writes a packet directly into a UMEM frame and queues its `XdpDesc` into the TX ring.
    pub fn enqueue_tx_raw(&self, packet_bytes: &[u8]) -> Result<XdpDesc> {
        if packet_bytes.len() > self.umem.max_packet_len() {
            return Err(MeshError::InvalidState(format!(
                "Packet size {} exceeds UMEM max frame payload {}",
                packet_bytes.len(),
                self.umem.max_packet_len()
            )));
        }
        let frame_idx = self.umem.alloc_frame()?;
        let addr = self.umem.frame_data_offset(frame_idx)?;
        if let Err(e) = self.umem.write_frame_at(addr, packet_bytes) {
            let _ = self.umem.free_frame(frame_idx);
            return Err(e);
        }
        let desc = XdpDesc {
            addr,
            len: packet_bytes.len() as u32,
            options: 0,
        };
        let pushed = self
            .tx_prod
            .lock()
            .map_err(|e| MeshError::LockError(e.to_string()))?
            .push(desc);
        if !pushed {
            self.tx_drops.fetch_add(1, Ordering::Relaxed);
            let _ = self.umem.free_frame(frame_idx);
            return Err(MeshError::InvalidState("AF_XDP TX ring full".to_string()));
        }
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        Ok(desc)
    }

    /// Encodes a [`HagibisMeshFrame`] straight into UMEM without intermediate `Vec` allocation
    /// and submits its `XdpDesc` onto the TX ring.
    pub fn enqueue_tx_frame(&self, frame: &HagibisMeshFrame) -> Result<XdpDesc> {
        let wire_len = frame.wire_len();
        if wire_len > self.umem.max_packet_len() {
            return Err(MeshError::InvalidState(format!(
                "Frame wire_len {} exceeds UMEM max payload {}",
                wire_len,
                self.umem.max_packet_len()
            )));
        }
        let frame_idx = self.umem.alloc_frame()?;
        let addr = self.umem.frame_data_offset(frame_idx)?;
        let start = usize::try_from(addr)
            .map_err(|_| MeshError::InvalidState("UMEM addr overflow".to_string()))?;

        // Write directly into the single uniquely-allocated UMEM frame.
        // SAFETY: `frame_idx` is exclusively owned by this TX submission until pushed to `tx_prod`,
        // and `wire_len <= max_packet_len()` guarantees `[start .. start + wire_len)` stays in-frame.
        let res = unsafe {
            let slice = std::slice::from_raw_parts_mut(
                (self.umem.base_addr() as *mut u8).add(start),
                wire_len,
            );
            frame.encode_into(slice)
        };
        if let Err(e) = res {
            let _ = self.umem.free_frame(frame_idx);
            return Err(e);
        }

        let desc = XdpDesc {
            addr,
            len: wire_len as u32,
            options: 0,
        };
        let pushed = self
            .tx_prod
            .lock()
            .map_err(|e| MeshError::LockError(e.to_string()))?
            .push(desc);
        if !pushed {
            self.tx_drops.fetch_add(1, Ordering::Relaxed);
            let _ = self.umem.free_frame(frame_idx);
            return Err(MeshError::InvalidState("AF_XDP TX ring full".to_string()));
        }
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        Ok(desc)
    }

    /// Drains TX completion descriptors reported by the XDP router.
    pub fn drain_completions(&self) -> Result<Vec<u64>> {
        let mut cons = self
            .comp_cons
            .lock()
            .map_err(|e| MeshError::LockError(e.to_string()))?;
        let mut out = Vec::new();
        while let Some(addr) = cons.pop() {
            out.push(addr);
        }
        Ok(out)
    }

    /// Replenishes up to `count` empty UMEM frame offsets into the RX Fill ring.
    pub fn replenish_fill_ring(&self, count: usize) -> Result<usize> {
        let mut prod = self
            .fill_prod
            .lock()
            .map_err(|e| MeshError::LockError(e.to_string()))?;
        let mut pushed = 0usize;
        for _ in 0..count {
            let Ok(frame_idx) = self.umem.alloc_frame() else {
                break;
            };
            let Ok(addr) = self.umem.frame_data_offset(frame_idx) else {
                let _ = self.umem.free_frame(frame_idx);
                break;
            };
            if prod.push(addr) {
                pushed += 1;
            } else {
                let _ = self.umem.free_frame(frame_idx);
                break;
            }
        }
        Ok(pushed)
    }

    /// Pops one pre-posted UMEM frame offset from the kernel/driver side of the Fill ring.
    pub fn pop_fill_frame(&self) -> Result<Option<u64>> {
        let mut cons = self
            .fill_cons
            .lock()
            .map_err(|e| MeshError::LockError(e.to_string()))?;
        Ok(cons.pop())
    }

    /// Returns count of pre-posted UMEM frame offsets currently in the Fill ring.
    pub fn fill_queued(&self) -> usize {
        self.fill_cons.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// Returns count of queued TX completion addresses waiting to be drained.
    pub fn completion_queued(&self) -> usize {
        self.comp_cons.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// Receives one zero-copy [`XdpDesc`] from the RX ring, invokes `visitor` on the UMEM packet
    /// slice directly, then returns the UMEM frame back to the Fill ring / slab.
    pub fn recv_zero_copy<F, R>(&self, visitor: F) -> Result<Option<R>>
    where
        F: FnOnce(&[u8], XdpDesc) -> Result<R>,
    {
        let desc = self
            .rx_cons
            .lock()
            .map_err(|e| MeshError::LockError(e.to_string()))?
            .pop();

        let Some(desc) = desc else {
            return Ok(None);
        };

        let result = self
            .umem
            .read_frame_with(desc.addr, desc.len as usize, |bytes| visitor(bytes, desc));

        // Return consumed frame back to UMEM slab (or Fill ring).
        if let Ok(frame_idx) = self.umem.frame_idx_from_addr(desc.addr) {
            let _ = self.umem.free_frame(frame_idx);
        }
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        Ok(Some(result?))
    }

    /// Pops and decodes/verifies one [`HagibisMeshFrame`] from the RX ring.
    pub fn recv_mesh_frame(&self) -> Result<Option<HagibisMeshFrame>> {
        self.recv_zero_copy(|bytes, _desc| HagibisMeshFrame::decode_and_verify(bytes))
    }

    /// Returns count of queued RX descriptors waiting to be read.
    pub fn rx_queued(&self) -> usize {
        self.rx_cons.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// Returns count of queued TX descriptors waiting to be routed.
    pub fn tx_queued(&self) -> usize {
        self.tx_cons.lock().map(|c| c.len()).unwrap_or(0)
    }
}

impl Drop for XdpSocketEndpoint {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        if let Some(fd) = self.native_fd.take() {
            // SAFETY: `fd` was returned by `libc::socket(AF_XDP, ...)` and owned by this struct.
            unsafe {
                libc::close(fd);
            }
        }
        // Drain any unconsumed RX/TX/Fill frames back to UMEM to avoid leaks.
        if let Ok(mut rx) = self.rx_cons.lock() {
            while let Some(desc) = rx.pop() {
                if let Ok(idx) = self.umem.frame_idx_from_addr(desc.addr) {
                    let _ = self.umem.free_frame(idx);
                }
            }
        }
        if let Ok(mut tx) = self.tx_cons.lock() {
            while let Some(desc) = tx.pop() {
                if let Ok(idx) = self.umem.frame_idx_from_addr(desc.addr) {
                    let _ = self.umem.free_frame(idx);
                }
            }
        }
        if let Ok(mut fill) = self.fill_cons.lock() {
            while let Some(addr) = fill.pop() {
                if let Ok(idx) = self.umem.frame_idx_from_addr(addr) {
                    let _ = self.umem.free_frame(idx);
                }
            }
        }
    }
}

/// Zero-copy MicroVM inter-VM packet mesh router driven by a verified eBPF XDP classifier
/// and `XSKMAP` endpoint routing table over a shared page-aligned [`UmemArena`].
pub struct MicroVmXdpMeshRouter {
    umem: Arc<UmemArena>,
    xdp_program: EbpfXdpProgram,
    probe_report: KernelAfXdpProbeReport,
    transport_mode: XdpTransportMode,
    endpoints_by_xsk: RwLock<HashMap<u32, Arc<XdpSocketEndpoint>>>,
    vm_to_xsk: RwLock<HashMap<u64, u32>>,
    mac_to_xsk: RwLock<HashMap<[u8; 6], u32>>,
    next_xsk_key: AtomicU32,
    next_seq: AtomicU64,
    // Live router telemetry
    packets_tx: AtomicU64,
    packets_rx: AtomicU64,
    packets_redirected: AtomicU64,
    packets_passed: AtomicU64,
    packets_dropped: AtomicU64,
    bytes_transferred: AtomicU64,
    total_classify_ns: AtomicU64,
    total_route_ns: AtomicU64,
    min_route_ns: AtomicU64,
    max_route_ns: AtomicU64,
}

impl MicroVmXdpMeshRouter {
    /// Initializes a new [`MicroVmXdpMeshRouter`] with a page-aligned `mmap` UMEM arena,
    /// compiled eBPF XDP classifier bytecode, and host kernel capability probe.
    pub fn new(
        umem_config: UmemConfig,
        mesh_udp_port: u16,
        custom_ethertype: u16,
    ) -> Result<Self> {
        let umem = Arc::new(UmemArena::new(umem_config)?);
        let xdp_program =
            EbpfXdpProgram::build_microvm_xdp_classifier(mesh_udp_port, custom_ethertype)?;
        let probe_report = probe_kernel_af_xdp_support();
        let transport_mode = probe_report.selected_mode;

        Ok(Self {
            umem,
            xdp_program,
            probe_report,
            transport_mode,
            endpoints_by_xsk: RwLock::new(HashMap::new()),
            vm_to_xsk: RwLock::new(HashMap::new()),
            mac_to_xsk: RwLock::new(HashMap::new()),
            next_xsk_key: AtomicU32::new(0),
            next_seq: AtomicU64::new(1),
            packets_tx: AtomicU64::new(0),
            packets_rx: AtomicU64::new(0),
            packets_redirected: AtomicU64::new(0),
            packets_passed: AtomicU64::new(0),
            packets_dropped: AtomicU64::new(0),
            bytes_transferred: AtomicU64::new(0),
            total_classify_ns: AtomicU64::new(0),
            total_route_ns: AtomicU64::new(0),
            min_route_ns: AtomicU64::new(u64::MAX),
            max_route_ns: AtomicU64::new(0),
        })
    }

    /// Returns the shared [`UmemArena`].
    pub fn umem(&self) -> &Arc<UmemArena> {
        &self.umem
    }

    /// Returns the active [`EbpfXdpProgram`].
    pub fn xdp_program(&self) -> &EbpfXdpProgram {
        &self.xdp_program
    }

    /// Returns the kernel `AF_XDP` / `sys_bpf` probe telemetry.
    pub fn probe_report(&self) -> &KernelAfXdpProbeReport {
        &self.probe_report
    }

    /// Returns active transport mode (`NativeKernelAfXdp` or `UserspaceUmemZeroCopyBypass`).
    pub fn transport_mode(&self) -> XdpTransportMode {
        self.transport_mode
    }

    /// Registers a MicroVM endpoint into the `XSKMAP` routing table and returns its `xsk_key`.
    pub fn register_vm(&self, config: MicroVmEndpointConfig) -> Result<u32> {
        let vm_id = config.vm_id;
        let mac = config.mac_addr;

        if self
            .vm_to_xsk
            .read()
            .map_err(|e| MeshError::LockError(e.to_string()))?
            .contains_key(&vm_id)
        {
            return Err(MeshError::InvalidState(format!(
                "MicroVM id {} already registered in AF_XDP mesh",
                vm_id
            )));
        }

        let xsk_key = self.next_xsk_key.fetch_add(1, Ordering::AcqRel);
        let endpoint = Arc::new(XdpSocketEndpoint::new(
            config,
            xsk_key,
            self.transport_mode,
            Arc::clone(&self.umem),
        )?);

        self.endpoints_by_xsk
            .write()
            .map_err(|e| MeshError::LockError(e.to_string()))?
            .insert(xsk_key, endpoint);
        self.vm_to_xsk
            .write()
            .map_err(|e| MeshError::LockError(e.to_string()))?
            .insert(vm_id, xsk_key);
        self.mac_to_xsk
            .write()
            .map_err(|e| MeshError::LockError(e.to_string()))?
            .insert(mac, xsk_key);

        Ok(xsk_key)
    }

    /// Looks up a registered MicroVM endpoint by `vm_id`.
    pub fn endpoint_for_vm(&self, vm_id: u64) -> Result<Arc<XdpSocketEndpoint>> {
        let xsk_key = *self
            .vm_to_xsk
            .read()
            .map_err(|e| MeshError::LockError(e.to_string()))?
            .get(&vm_id)
            .ok_or_else(|| MeshError::NotFound(format!("MicroVM {} not registered", vm_id)))?;
        self.endpoints_by_xsk
            .read()
            .map_err(|e| MeshError::LockError(e.to_string()))?
            .get(&xsk_key)
            .cloned()
            .ok_or_else(|| MeshError::NotFound(format!("XSK key {} missing", xsk_key)))
    }

    /// Sends a payload from `src_vm_id` to `dst_vm_id`, framing into UMEM and immediately
    /// polling the TX ring through the eBPF XDP classifier -> zero-copy RX ring redirect.
    pub fn send_mesh_payload(
        &self,
        src_vm_id: u64,
        dst_vm_id: u64,
        kind: MeshFrameKind,
        payload: &[u8],
        use_l2_bypass: bool,
    ) -> Result<XdpAction> {
        let src_ep = self.endpoint_for_vm(src_vm_id)?;
        let dst_ep = self.endpoint_for_vm(dst_vm_id)?;
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);

        let frame = HagibisMeshFrame {
            src_mac: src_ep.config.mac_addr,
            dst_mac: dst_ep.config.mac_addr,
            ethertype: if use_l2_bypass {
                HAGIBIS_CUSTOM_ETHERTYPE
            } else {
                ETHERTYPE_IPV4
            },
            src_ip: src_ep.config.ipv4_addr,
            dst_ip: dst_ep.config.ipv4_addr,
            src_port: src_ep.config.udp_port,
            dst_port: dst_ep.config.udp_port,
            kind,
            flags: 0,
            src_vm_id,
            dst_vm_id,
            sequence: seq,
            payload: payload.to_vec(),
        };

        let desc = src_ep.enqueue_tx_frame(&frame)?;
        self.route_single_descriptor(&src_ep, desc)
    }

    /// Injects a raw L2 Ethernet frame into `src_vm_id`'s TX ring and runs it through the
    /// eBPF XDP classifier and `XSKMAP` router.
    pub fn inject_raw_ethernet_frame(&self, src_vm_id: u64, raw_frame: &[u8]) -> Result<XdpAction> {
        let src_ep = self.endpoint_for_vm(src_vm_id)?;
        let desc = src_ep.enqueue_tx_raw(raw_frame)?;
        self.route_single_descriptor(&src_ep, desc)
    }

    /// Drains all pending TX descriptors across all registered VMs, runs each through the
    /// eBPF XDP bytecode classifier, and transfers redirected descriptors zero-copy to
    /// destination RX rings.
    pub fn poll_all_tx(&self) -> Result<usize> {
        let endpoints: Vec<Arc<XdpSocketEndpoint>> = self
            .endpoints_by_xsk
            .read()
            .map_err(|e| MeshError::LockError(e.to_string()))?
            .values()
            .cloned()
            .collect();

        let mut routed = 0usize;
        for src_ep in endpoints {
            loop {
                let maybe_desc = src_ep
                    .tx_cons
                    .lock()
                    .map_err(|e| MeshError::LockError(e.to_string()))?
                    .pop();
                let Some(desc) = maybe_desc else {
                    break;
                };
                self.dispatch_tx_desc(&src_ep, desc)?;
                routed += 1;
            }
        }
        Ok(routed)
    }

    fn route_single_descriptor(
        &self,
        src_ep: &XdpSocketEndpoint,
        _expected_desc: XdpDesc,
    ) -> Result<XdpAction> {
        let desc = src_ep
            .tx_cons
            .lock()
            .map_err(|e| MeshError::LockError(e.to_string()))?
            .pop()
            .ok_or_else(|| {
                MeshError::InvalidState("Expected TX descriptor missing during immediate route".to_string())
            })?;
        self.dispatch_tx_desc(src_ep, desc)
    }

    fn dispatch_tx_desc(&self, src_ep: &XdpSocketEndpoint, desc: XdpDesc) -> Result<XdpAction> {
        let t_route_start = Instant::now();
        self.packets_tx.fetch_add(1, Ordering::Relaxed);

        // Execute compiled eBPF XDP bytecode directly over zero-copy UMEM bytes.
        let (action, target_xsk) = self.umem.read_frame_with(desc.addr, desc.len as usize, |pkt| {
            let t_cls = Instant::now();
            let action = EbpfVmExecutor::execute(&self.xdp_program, pkt)?;
            let cls_ns = t_cls.elapsed().as_nanos() as u64;
            self.total_classify_ns.fetch_add(cls_ns, Ordering::Relaxed);

            let target_xsk = if action == XdpAction::XdpRedirect {
                self.resolve_redirect_xsk(pkt)
            } else {
                None
            };
            Ok((action, target_xsk))
        })?;

        match action {
            XdpAction::XdpRedirect => {
                if let Some(xsk_key) = target_xsk {
                    let dst_ep = self
                        .endpoints_by_xsk
                        .read()
                        .map_err(|e| MeshError::LockError(e.to_string()))?
                        .get(&xsk_key)
                        .cloned();
                    if let Some(dst_ep) = dst_ep {
                        // Zero-copy descriptor handoff: exact same UMEM `XdpDesc` pushed to dst RX ring.
                        let pushed = dst_ep
                            .rx_prod
                            .lock()
                            .map_err(|e| MeshError::LockError(e.to_string()))?
                            .push(desc);
                        // Signal TX completion to sender's Completion ring.
                        let _ = src_ep
                            .comp_prod
                            .lock()
                            .map_err(|e| MeshError::LockError(e.to_string()))?
                            .push(desc.addr);

                        if pushed {
                            self.packets_redirected.fetch_add(1, Ordering::Relaxed);
                            self.bytes_transferred
                                .fetch_add(desc.len as u64, Ordering::Relaxed);
                        } else {
                            dst_ep.rx_drops.fetch_add(1, Ordering::Relaxed);
                            self.packets_dropped.fetch_add(1, Ordering::Relaxed);
                            if let Ok(idx) = self.umem.frame_idx_from_addr(desc.addr) {
                                let _ = self.umem.free_frame(idx);
                            }
                        }
                    } else {
                        self.packets_dropped.fetch_add(1, Ordering::Relaxed);
                        if let Ok(idx) = self.umem.frame_idx_from_addr(desc.addr) {
                            let _ = self.umem.free_frame(idx);
                        }
                    }
                } else {
                    // Valid XDP_REDIRECT packet without registered target XSK entry -> pass/drop cleanly
                    self.packets_passed.fetch_add(1, Ordering::Relaxed);
                    let _ = src_ep
                        .comp_prod
                        .lock()
                        .map_err(|e| MeshError::LockError(e.to_string()))?
                        .push(desc.addr);
                    if let Ok(idx) = self.umem.frame_idx_from_addr(desc.addr) {
                        let _ = self.umem.free_frame(idx);
                    }
                    self.record_route_latency(t_route_start.elapsed().as_nanos() as u64);
                    return Ok(XdpAction::XdpPass);
                }
            }
            XdpAction::XdpPass => {
                self.packets_passed.fetch_add(1, Ordering::Relaxed);
                let _ = src_ep
                    .comp_prod
                    .lock()
                    .map_err(|e| MeshError::LockError(e.to_string()))?
                    .push(desc.addr);
                if let Ok(idx) = self.umem.frame_idx_from_addr(desc.addr) {
                    let _ = self.umem.free_frame(idx);
                }
            }
            XdpAction::XdpDrop | XdpAction::XdpAborted | XdpAction::XdpTx => {
                self.packets_dropped.fetch_add(1, Ordering::Relaxed);
                let _ = src_ep
                    .comp_prod
                    .lock()
                    .map_err(|e| MeshError::LockError(e.to_string()))?
                    .push(desc.addr);
                if let Ok(idx) = self.umem.frame_idx_from_addr(desc.addr) {
                    let _ = self.umem.free_frame(idx);
                }
            }
        }

        self.record_route_latency(t_route_start.elapsed().as_nanos() as u64);
        Ok(action)
    }

    fn resolve_redirect_xsk(&self, pkt: &[u8]) -> Option<u32> {
        if let Some(dst_vm_id) = HagibisMeshFrame::peek_dst_vm_id(pkt) {
            if let Ok(map) = self.vm_to_xsk.read() {
                if let Some(&key) = map.get(&dst_vm_id) {
                    return Some(key);
                }
            }
        }
        if pkt.len() >= 6 {
            let mut dst_mac = [0u8; 6];
            dst_mac.copy_from_slice(&pkt[0..6]);
            if let Ok(map) = self.mac_to_xsk.read() {
                if let Some(&key) = map.get(&dst_mac) {
                    return Some(key);
                }
            }
        }
        None
    }

    fn record_route_latency(&self, ns: u64) {
        self.total_route_ns.fetch_add(ns, Ordering::Relaxed);
        let mut cur_min = self.min_route_ns.load(Ordering::Relaxed);
        while ns < cur_min {
            match self.min_route_ns.compare_exchange_weak(
                cur_min,
                ns,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(v) => cur_min = v,
            }
        }
        let mut cur_max = self.max_route_ns.load(Ordering::Relaxed);
        while ns > cur_max {
            match self.max_route_ns.compare_exchange_weak(
                cur_max,
                ns,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(v) => cur_max = v,
            }
        }
    }

    /// Receives and cryptographically verifies the next queued [`HagibisMeshFrame`] for `vm_id`.
    pub fn recv_mesh_frame(&self, vm_id: u64) -> Result<Option<HagibisMeshFrame>> {
        let ep = self.endpoint_for_vm(vm_id)?;
        let out = ep.recv_mesh_frame()?;
        if out.is_some() {
            self.packets_rx.fetch_add(1, Ordering::Relaxed);
        }
        Ok(out)
    }

    /// Invokes zero-copy callback `visitor` directly on the UMEM bytes of the next RX frame for `vm_id`.
    pub fn recv_zero_copy<F, R>(&self, vm_id: u64, visitor: F) -> Result<Option<R>>
    where
        F: FnOnce(&[u8], XdpDesc) -> Result<R>,
    {
        let ep = self.endpoint_for_vm(vm_id)?;
        let out = ep.recv_zero_copy(visitor)?;
        if out.is_some() {
            self.packets_rx.fetch_add(1, Ordering::Relaxed);
        }
        Ok(out)
    }

    /// Returns a live telemetry snapshot of packet throughput, latency, and UMEM occupancy.
    pub fn telemetry(&self) -> XdpMeshTelemetrySnapshot {
        let tx = self.packets_tx.load(Ordering::Relaxed);
        let total_route = self.total_route_ns.load(Ordering::Relaxed);
        let raw_min = self.min_route_ns.load(Ordering::Relaxed);
        XdpMeshTelemetrySnapshot {
            transport_mode: self.transport_mode,
            registered_vms: self.vm_to_xsk.read().map(|m| m.len()).unwrap_or(0),
            ebpf_insn_count: self.xdp_program.insns.len(),
            umem_frames_total: self.umem.frame_count(),
            umem_frames_free: self.umem.free_frames(),
            umem_frames_in_flight: self.umem.in_flight_frames(),
            packets_tx: tx,
            packets_rx: self.packets_rx.load(Ordering::Relaxed),
            packets_redirected: self.packets_redirected.load(Ordering::Relaxed),
            packets_passed: self.packets_passed.load(Ordering::Relaxed),
            packets_dropped: self.packets_dropped.load(Ordering::Relaxed),
            bytes_transferred: self.bytes_transferred.load(Ordering::Relaxed),
            total_classify_ns: self.total_classify_ns.load(Ordering::Relaxed),
            total_route_ns: total_route,
            avg_route_ns: if tx > 0 { total_route / tx } else { 0 },
            min_route_ns: if raw_min == u64::MAX { 0 } else { raw_min },
            max_route_ns: self.max_route_ns.load(Ordering::Relaxed),
        }
    }
}
