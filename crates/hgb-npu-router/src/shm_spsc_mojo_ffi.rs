//! # Zero-Copy POSIX SHM SPSC Ring Buffer & Omniroute Pareto Mojo FFI
//!
//! Bridges `hgb-npu-router` directly to native Mojo SIMD kernels in `libhgb_mojo_npu.so`:
//! 1. `ShmMojoSpscChannel`: POSIX `/dev/shm` (with temp-dir fallback) Single-Producer
//!    Single-Consumer lock-free ring buffer mapped via `memmap2::MmapMut` with 64-byte
//!    cache-line padded `AtomicU64` indices (`write_idx` at `+0`, `read_idx` at `+64`) and
//!    64-byte aligned slots starting at offset `128`, consumed directly by
//!    `hgb_mojo_npu_shm_spsc_consume_and_route` with zero serialization or copies.
//! 2. `score_omniroute_candidates_mojo`: Hardware-aware Pareto multi-objective model scoring
//!    via `hgb_mojo_npu_omniroute_pareto_score` enforcing secret privacy isolation and
//!    `> 78.0 °C` thermal throttling bias.

use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use memmap2::MmapMut;
use serde::{Deserialize, Serialize};

use crate::error::{NpuRouterError, Result};

pub const SHM_SPSC_WRITE_IDX_OFFSET: usize = 0;
pub const SHM_SPSC_READ_IDX_OFFSET: usize = 64;
pub const SHM_SPSC_SLOTS_OFFSET: usize = 128;
pub const SHM_SPSC_SLOT_HEADER_SIZE: usize = 24;

pub const METRIC_KIND_COSINE: u32 = 0;
pub const METRIC_KIND_DOT: u32 = 1;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
const FNV1A_PRIME: u64 = 0x100000001b3;

type ShmSpscConsumeAndRouteFn = unsafe extern "C" fn(
    ring_base_ptr: *mut u8,
    capacity_slots: u64,
    slot_stride: u64,
    proto_matrix_ptr: *const f32,
    num_protos: i32,
    dim: i32,
    out_processed: *mut u64,
    out_best_proto: *mut i32,
    out_best_score: *mut f32,
    out_checksum: *mut u64,
) -> i32;

type OmnirouteParetoScoreFn = unsafe extern "C" fn(
    candidates_ptr: *const f64,
    num_candidates: i32,
    workload_weights_ptr: *const f64,
    has_secrets: i32,
    thermal_c: f64,
    out_scores_ptr: *mut f64,
) -> i32;

#[inline(always)]
pub const fn align_up_64(n: usize) -> usize {
    (n + 63) & !63
}

#[inline(always)]
fn fnv1a_byte(h: u64, b: u8) -> u64 {
    (h ^ (b as u64)).wrapping_mul(FNV1A_PRIME)
}

#[inline(always)]
fn fnv1a_u32_le(h: u64, v: u32) -> u64 {
    let mut acc = fnv1a_byte(h, (v & 0xFF) as u8);
    acc = fnv1a_byte(acc, ((v >> 8) & 0xFF) as u8);
    acc = fnv1a_byte(acc, ((v >> 16) & 0xFF) as u8);
    fnv1a_byte(acc, ((v >> 24) & 0xFF) as u8)
}

#[inline(always)]
fn fnv1a_u64_le(h: u64, v: u64) -> u64 {
    let acc = fnv1a_u32_le(h, (v & 0xFFFF_FFFF) as u32);
    fnv1a_u32_le(acc, ((v >> 32) & 0xFFFF_FFFF) as u32)
}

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

struct ShmMojoNpuSymbols {
    _handle: DlHandle,
    shm_spsc_consume_and_route_fn: Option<ShmSpscConsumeAndRouteFn>,
    omniroute_pareto_score_fn: Option<OmnirouteParetoScoreFn>,
}

/// Dynamic `libc::dlopen`/`dlsym` bridge to `libhgb_mojo_npu.so` SHM SPSC & Omniroute kernels.
#[derive(Clone)]
pub struct ShmMojoFfiBridge {
    symbols: Option<Arc<ShmMojoNpuSymbols>>,
    loaded_path: Option<PathBuf>,
}

impl Default for ShmMojoFfiBridge {
    fn default() -> Self {
        Self::discover()
    }
}

impl ShmMojoFfiBridge {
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
        candidates.push(PathBuf::from("./libhgb_mojo_npu.so"));

        for path in candidates {
            if path.exists() {
                if let Ok(bridge) = Self::from_path(&path) {
                    return bridge;
                }
            }
        }

        if let Ok(bridge) = Self::from_filename("libhgb_mojo_npu.so") {
            return bridge;
        }

        Self::fallback_only()
    }

    pub fn fallback_only() -> Self {
        Self {
            symbols: None,
            loaded_path: None,
        }
    }

    pub fn from_path(path: &Path) -> Result<Self> {
        let path_str = path.to_string_lossy();
        let c_path = CString::new(path_str.as_ref())
            .map_err(|e| NpuRouterError::MojoAcceleration(format!("Invalid library path: {}", e)))?;

        unsafe {
            let _ = libc::dlerror();
            let handle = libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if handle.is_null() {
                let err_ptr = libc::dlerror();
                let err_msg = if !err_ptr.is_null() {
                    CStr::from_ptr(err_ptr).to_string_lossy().to_string()
                } else {
                    "dlopen failed".to_string()
                };
                return Err(NpuRouterError::MojoAcceleration(format!(
                    "Failed to dlopen '{}': {}",
                    path_str, err_msg
                )));
            }
            let dl_handle = DlHandle { handle };
            let symbols = Self::resolve_symbols(dl_handle);
            Ok(Self {
                symbols: Some(Arc::new(symbols)),
                loaded_path: Some(path.to_path_buf()),
            })
        }
    }

    pub fn from_filename(filename: &str) -> Result<Self> {
        let c_name = CString::new(filename)
            .map_err(|e| NpuRouterError::MojoAcceleration(format!("Invalid filename: {}", e)))?;

        unsafe {
            let _ = libc::dlerror();
            let handle = libc::dlopen(c_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if handle.is_null() {
                return Err(NpuRouterError::MojoAcceleration(format!(
                    "Failed to dlopen '{}'",
                    filename
                )));
            }
            let dl_handle = DlHandle { handle };
            let symbols = Self::resolve_symbols(dl_handle);
            Ok(Self {
                symbols: Some(Arc::new(symbols)),
                loaded_path: Some(PathBuf::from(filename)),
            })
        }
    }

    unsafe fn resolve_symbols(dl_handle: DlHandle) -> ShmMojoNpuSymbols {
        let handle = dl_handle.handle;

        let spsc_ptr = libc::dlsym(
            handle,
            b"hgb_mojo_npu_shm_spsc_consume_and_route\0".as_ptr() as *const libc::c_char,
        );
        let shm_spsc_consume_and_route_fn: Option<ShmSpscConsumeAndRouteFn> =
            if !spsc_ptr.is_null() {
                Some(std::mem::transmute(spsc_ptr))
            } else {
                None
            };

        let pareto_ptr = libc::dlsym(
            handle,
            b"hgb_mojo_npu_omniroute_pareto_score\0".as_ptr() as *const libc::c_char,
        );
        let omniroute_pareto_score_fn: Option<OmnirouteParetoScoreFn> = if !pareto_ptr.is_null() {
            Some(std::mem::transmute(pareto_ptr))
        } else {
            None
        };

        ShmMojoNpuSymbols {
            _handle: dl_handle,
            shm_spsc_consume_and_route_fn,
            omniroute_pareto_score_fn,
        }
    }

    #[inline(always)]
    pub fn has_shm_spsc_mojo(&self) -> bool {
        self.symbols
            .as_ref()
            .is_some_and(|s| s.shm_spsc_consume_and_route_fn.is_some())
    }

    #[inline(always)]
    pub fn has_omniroute_pareto_mojo(&self) -> bool {
        self.symbols
            .as_ref()
            .is_some_and(|s| s.omniroute_pareto_score_fn.is_some())
    }

    pub fn loaded_path(&self) -> Option<&Path> {
        self.loaded_path.as_deref()
    }

    /// Scores Omniroute model candidates via `hgb_mojo_npu_omniroute_pareto_score`
    /// (with pure-Rust parity fallback when `.so` is absent).
    pub fn score_omniroute_candidates(
        &self,
        candidates: &[OmnirouteCandidateInput],
        weights: [f64; 4],
        has_secrets: bool,
        thermal_c: f64,
    ) -> Result<OmnirouteParetoResult> {
        if candidates.is_empty() {
            return Ok(OmnirouteParetoResult {
                scores: Vec::new(),
                best_index: None,
                executed_with_mojo: false,
                latency_ns: 0,
            });
        }

        let mut flat_candidates = Vec::with_capacity(candidates.len() * 6);
        for c in candidates {
            flat_candidates.push(c.cost_per_1m);
            flat_candidates.push(c.p95_ms);
            flat_candidates.push(if c.is_local { 1.0 } else { 0.0 });
            flat_candidates.push(c.privacy_tier);
            flat_candidates.push(c.ctx_fit);
            flat_candidates.push(c.reliability);
        }

        let mut scores = vec![0.0f64; candidates.len()];
        let t0 = Instant::now();
        let mut executed_with_mojo = false;

        if let Some(ref sym) = self.symbols {
            if let Some(pareto_fn) = sym.omniroute_pareto_score_fn {
                let rc = unsafe {
                    pareto_fn(
                        flat_candidates.as_ptr(),
                        candidates.len() as i32,
                        weights.as_ptr(),
                        if has_secrets { 1 } else { 0 },
                        thermal_c,
                        scores.as_mut_ptr(),
                    )
                };
                if rc < 0 {
                    return Err(NpuRouterError::MojoAcceleration(format!(
                        "hgb_mojo_npu_omniroute_pareto_score returned error {}",
                        rc
                    )));
                }
                executed_with_mojo = true;
            }
        }

        if !executed_with_mojo {
            score_omniroute_candidates_fallback(
                candidates,
                weights,
                has_secrets,
                thermal_c,
                &mut scores,
            );
        }

        let latency_ns = t0.elapsed().as_nanos() as u64;
        let best_index = scores
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .map(|(idx, _)| idx);

        Ok(OmnirouteParetoResult {
            scores,
            best_index,
            executed_with_mojo,
            latency_ns,
        })
    }
}

pub fn global_shm_mojo_ffi_bridge() -> &'static ShmMojoFfiBridge {
    static GLOBAL: OnceLock<ShmMojoFfiBridge> = OnceLock::new();
    GLOBAL.get_or_init(ShmMojoFfiBridge::discover)
}

/// Result receipt from zero-copy Mojo SPSC SHM consume & prototype routing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShmSpscRouteReceipt {
    pub processed_frames: u64,
    pub best_proto_index: i32,
    pub best_score: f32,
    pub checksum: u64,
    pub executed_with_mojo: bool,
    pub ring_mmap_ptr_addr: usize,
    pub latency_ns: u64,
}

/// Candidate descriptor passed to `hgb_mojo_npu_omniroute_pareto_score`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct OmnirouteCandidateInput {
    pub cost_per_1m: f64,
    pub p95_ms: f64,
    pub is_local: bool,
    pub privacy_tier: f64,
    pub ctx_fit: f64,
    pub reliability: f64,
}

/// Pareto scoring result returned by `score_omniroute_candidates_mojo`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OmnirouteParetoResult {
    pub scores: Vec<f64>,
    pub best_index: Option<usize>,
    pub executed_with_mojo: bool,
    pub latency_ns: u64,
}

/// Scores Omniroute candidate models using `hgb_mojo_npu_omniroute_pareto_score`.
pub fn score_omniroute_candidates_mojo(
    candidates: &[OmnirouteCandidateInput],
    weights: [f64; 4],
    has_secrets: bool,
    thermal_c: f64,
) -> Result<OmnirouteParetoResult> {
    global_shm_mojo_ffi_bridge().score_omniroute_candidates(
        candidates,
        weights,
        has_secrets,
        thermal_c,
    )
}

/// Zero-copy POSIX shared-memory (`/dev/shm` with temp-dir fallback) SPSC ring buffer
/// mapped directly into `memmap2::MmapMut` and consumed in-place by Mojo.
pub struct ShmMojoSpscChannel {
    path: PathBuf,
    _file: File,
    mmap: MmapMut,
    capacity_slots: usize,
    slot_stride: usize,
    max_dim: usize,
    unlink_on_drop: bool,
    bridge: ShmMojoFfiBridge,
}

impl ShmMojoSpscChannel {
    /// Resolves `/dev/shm/<name>` if writable, falling back to `std::env::temp_dir().join(name)`.
    pub fn resolve_shm_path(channel_name: &str) -> PathBuf {
        let shm_dir = Path::new("/dev/shm");
        if shm_dir.is_dir() {
            let candidate = shm_dir.join(channel_name);
            if OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&candidate)
                .is_ok()
            {
                return candidate;
            }
        }
        std::env::temp_dir().join(channel_name)
    }

    /// Creates or opens a POSIX SHM SPSC ring channel at `/dev/shm/<channel_name>` (or temp fallback).
    pub fn create_default(
        channel_name: &str,
        capacity_slots: usize,
        max_dim: usize,
        unlink_on_drop: bool,
    ) -> Result<Self> {
        let path = Self::resolve_shm_path(channel_name);
        Self::open_at_path(
            &path,
            capacity_slots,
            max_dim,
            true,
            unlink_on_drop,
            ShmMojoFfiBridge::discover(),
        )
    }

    /// Creates or opens a channel at an explicit filesystem path with a custom bridge.
    pub fn open_at_path(
        path: &Path,
        capacity_slots: usize,
        max_dim: usize,
        reset_indices: bool,
        unlink_on_drop: bool,
        bridge: ShmMojoFfiBridge,
    ) -> Result<Self> {
        if capacity_slots == 0 || max_dim == 0 {
            return Err(NpuRouterError::InvalidPayload(
                "SHM SPSC capacity_slots and max_dim must both be > 0".to_string(),
            ));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let slot_stride =
            align_up_64(SHM_SPSC_SLOT_HEADER_SIZE + max_dim * std::mem::size_of::<f32>());
        let total_bytes = SHM_SPSC_SLOTS_OFFSET + capacity_slots * slot_stride;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;

        let meta_len = file.metadata()?.len() as usize;
        let needs_init = meta_len < total_bytes || reset_indices;
        if meta_len < total_bytes {
            file.set_len(total_bytes as u64)?;
        }

        let mut mmap = unsafe { MmapMut::map_mut(&file)? };
        if needs_init {
            mmap[..SHM_SPSC_SLOTS_OFFSET].fill(0);
            unsafe {
                (&*(mmap.as_ptr().add(SHM_SPSC_WRITE_IDX_OFFSET) as *const AtomicU64))
                    .store(0, Ordering::Release);
                (&*(mmap.as_ptr().add(SHM_SPSC_READ_IDX_OFFSET) as *const AtomicU64))
                    .store(0, Ordering::Release);
            }
        }

        Ok(Self {
            path: path.to_path_buf(),
            _file: file,
            mmap,
            capacity_slots,
            slot_stride,
            max_dim,
            unlink_on_drop,
            bridge,
        })
    }

    #[inline(always)]
    unsafe fn write_atomic(&self) -> &AtomicU64 {
        &*(self.mmap.as_ptr().add(SHM_SPSC_WRITE_IDX_OFFSET) as *const AtomicU64)
    }

    #[inline(always)]
    unsafe fn read_atomic(&self) -> &AtomicU64 {
        &*(self.mmap.as_ptr().add(SHM_SPSC_READ_IDX_OFFSET) as *const AtomicU64)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn capacity_slots(&self) -> usize {
        self.capacity_slots
    }

    pub fn slot_stride(&self) -> usize {
        self.slot_stride
    }

    pub fn max_dim(&self) -> usize {
        self.max_dim
    }

    pub fn mmap_ptr_addr(&self) -> usize {
        self.mmap.as_ptr() as usize
    }

    pub fn bridge(&self) -> &ShmMojoFfiBridge {
        &self.bridge
    }

    pub fn write_index(&self) -> u64 {
        unsafe { self.write_atomic().load(Ordering::Acquire) }
    }

    pub fn read_index(&self) -> u64 {
        unsafe { self.read_atomic().load(Ordering::Acquire) }
    }

    pub fn unread_count(&self) -> u64 {
        let w = self.write_index();
        let r = self.read_index();
        w.saturating_sub(r)
    }

    /// Producer side: writes a `f32` tensor slice directly into the SHM slot without heap copies
    /// and publishes via `Release` atomic `write_idx`.
    pub fn push_vector_frame(
        &mut self,
        metric_kind: u32,
        vec: &[f32],
        reserved: u64,
    ) -> Result<u64> {
        if vec.is_empty() || vec.len() > self.max_dim {
            return Err(NpuRouterError::DimensionMismatch {
                expected: self.max_dim,
                actual: vec.len(),
            });
        }

        let (write_idx, read_idx) = unsafe {
            (
                self.write_atomic().load(Ordering::Relaxed),
                self.read_atomic().load(Ordering::Acquire),
            )
        };
        if write_idx.saturating_sub(read_idx) >= self.capacity_slots as u64 {
            return Err(NpuRouterError::ExecutionFailed(format!(
                "SHM SPSC ring buffer full (capacity={})",
                self.capacity_slots
            )));
        }

        let slot_idx = (write_idx as usize) % self.capacity_slots;
        let slot_offset = SHM_SPSC_SLOTS_OFFSET + slot_idx * self.slot_stride;

        let mut hdr = [0u8; SHM_SPSC_SLOT_HEADER_SIZE];
        hdr[0..8].copy_from_slice(&write_idx.to_le_bytes());
        hdr[8..12].copy_from_slice(&metric_kind.to_le_bytes());
        hdr[12..16].copy_from_slice(&(vec.len() as u32).to_le_bytes());
        hdr[16..24].copy_from_slice(&reserved.to_le_bytes());

        unsafe {
            let slot_ptr = self.mmap.as_mut_ptr().add(slot_offset);
            std::ptr::copy_nonoverlapping(hdr.as_ptr(), slot_ptr, SHM_SPSC_SLOT_HEADER_SIZE);
            std::ptr::copy_nonoverlapping(
                vec.as_ptr() as *const u8,
                slot_ptr.add(SHM_SPSC_SLOT_HEADER_SIZE),
                std::mem::size_of_val(vec),
            );
            self.write_atomic().store(write_idx + 1, Ordering::Release);
        }

        Ok(write_idx)
    }

    /// Consumer side: passes the raw `MmapMut` pointer directly to
    /// `hgb_mojo_npu_shm_spsc_consume_and_route` with zero serialization or copies.
    pub fn consume_and_route_mojo(
        &mut self,
        proto_matrix_flat: &[f32],
        num_protos: usize,
        dim: usize,
    ) -> Result<ShmSpscRouteReceipt> {
        if dim == 0 || dim > self.max_dim {
            return Err(NpuRouterError::DimensionMismatch {
                expected: self.max_dim,
                actual: dim,
            });
        }
        let expected_proto_len = num_protos.checked_mul(dim).ok_or_else(|| {
            NpuRouterError::InvalidPayload("Prototype matrix size overflow".to_string())
        })?;
        if proto_matrix_flat.len() < expected_proto_len {
            return Err(NpuRouterError::DimensionMismatch {
                expected: expected_proto_len,
                actual: proto_matrix_flat.len(),
            });
        }

        let ring_ptr_addr = self.mmap.as_ptr() as usize;
        let t0 = Instant::now();

        if let Some(ref sym) = self.bridge.symbols {
            if let Some(consume_fn) = sym.shm_spsc_consume_and_route_fn {
                let mut out_processed: u64 = 0;
                let mut out_best_proto: i32 = -1;
                let mut out_best_score: f32 = 0.0;
                let mut out_checksum: u64 = 0;

                let rc = unsafe {
                    consume_fn(
                        self.mmap.as_mut_ptr(),
                        self.capacity_slots as u64,
                        self.slot_stride as u64,
                        proto_matrix_flat.as_ptr(),
                        num_protos as i32,
                        dim as i32,
                        &mut out_processed,
                        &mut out_best_proto,
                        &mut out_best_score,
                        &mut out_checksum,
                    )
                };
                if rc < 0 {
                    return Err(NpuRouterError::MojoAcceleration(format!(
                        "hgb_mojo_npu_shm_spsc_consume_and_route returned error {}",
                        rc
                    )));
                }

                return Ok(ShmSpscRouteReceipt {
                    processed_frames: out_processed,
                    best_proto_index: out_best_proto,
                    best_score: out_best_score,
                    checksum: out_checksum,
                    executed_with_mojo: true,
                    ring_mmap_ptr_addr: ring_ptr_addr,
                    latency_ns: t0.elapsed().as_nanos() as u64,
                });
            }
        }

        let (processed, best_proto, best_score, checksum) =
            self.consume_and_route_fallback(proto_matrix_flat, num_protos, dim)?;

        Ok(ShmSpscRouteReceipt {
            processed_frames: processed,
            best_proto_index: best_proto,
            best_score,
            checksum,
            executed_with_mojo: false,
            ring_mmap_ptr_addr: ring_ptr_addr,
            latency_ns: t0.elapsed().as_nanos() as u64,
        })
    }

    fn consume_and_route_fallback(
        &mut self,
        proto_matrix_flat: &[f32],
        num_protos: usize,
        dim: usize,
    ) -> Result<(u64, i32, f32, u64)> {
        let (write_idx, read_idx) = unsafe {
            (
                self.write_atomic().load(Ordering::Acquire),
                self.read_atomic().load(Ordering::Relaxed),
            )
        };
        if write_idx <= read_idx {
            return Ok((0, -1, 0.0, 0));
        }

        let avail = write_idx - read_idx;
        if avail > self.capacity_slots as u64 {
            return Err(NpuRouterError::ExecutionFailed(
                "SHM SPSC ring overrun detected".to_string(),
            ));
        }

        let max_slot_f32 = (self.slot_stride - SHM_SPSC_SLOT_HEADER_SIZE) / 4;
        let mut checksum = FNV1A_OFFSET_BASIS;
        let mut best_proto: i32 = -1;
        let mut best_score: f32 = -1e30;
        let mut processed: u64 = 0;

        for step in 0..(avail as usize) {
            let cur_idx = read_idx + (step as u64);
            let slot_idx = (cur_idx as usize) % self.capacity_slots;
            let slot_offset = SHM_SPSC_SLOTS_OFFSET + slot_idx * self.slot_stride;
            let slot_ptr = unsafe { self.mmap.as_ptr().add(slot_offset) };

            let (seq, metric_kind, len_f32, reserved) = unsafe {
                let b = std::slice::from_raw_parts(slot_ptr, SHM_SPSC_SLOT_HEADER_SIZE);
                (
                    u64::from_le_bytes(b[0..8].try_into().unwrap()),
                    u32::from_le_bytes(b[8..12].try_into().unwrap()),
                    u32::from_le_bytes(b[12..16].try_into().unwrap()),
                    u64::from_le_bytes(b[16..24].try_into().unwrap()),
                )
            };

            let active_dim = dim.min(len_f32 as usize).min(max_slot_f32);
            let vec_slice = unsafe {
                std::slice::from_raw_parts(
                    slot_ptr.add(SHM_SPSC_SLOT_HEADER_SIZE) as *const f32,
                    active_dim,
                )
            };

            checksum = fnv1a_u64_le(checksum, seq);
            checksum = fnv1a_u32_le(checksum, metric_kind);
            checksum = fnv1a_u32_le(checksum, len_f32);
            checksum = fnv1a_u64_le(checksum, reserved);
            for &val in vec_slice {
                checksum = fnv1a_u32_le(checksum, val.to_bits());
            }

            if active_dim > 0 && num_protos > 0 {
                for p in 0..num_protos {
                    let proto_row = &proto_matrix_flat[p * dim..p * dim + active_dim];
                    let score = if metric_kind == METRIC_KIND_DOT {
                        dot_f32_scalar(vec_slice, proto_row)
                    } else {
                        cosine_f32_scalar(vec_slice, proto_row)
                    };
                    if score > best_score {
                        best_score = score;
                        best_proto = p as i32;
                    }
                }
            }

            processed += 1;
        }

        unsafe {
            self.read_atomic()
                .store(read_idx + processed, Ordering::Release);
        }

        Ok((
            processed,
            best_proto,
            if best_proto >= 0 { best_score } else { 0.0 },
            checksum,
        ))
    }
}

impl Drop for ShmMojoSpscChannel {
    fn drop(&mut self) {
        if self.unlink_on_drop {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[inline]
fn dot_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    let mut acc = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc += x * y;
    }
    acc
}

#[inline]
fn cosine_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom <= 1e-12 {
        0.0
    } else {
        (dot / denom).clamp(-1.0, 1.0)
    }
}

#[inline]
fn omniroute_candidate_utilities(c: &OmnirouteCandidateInput) -> [f64; 4] {
    let cost = c.cost_per_1m.max(0.0);
    let p95_ms = c.p95_ms.max(0.0);
    let raw_priv = c.privacy_tier.max(0.0);
    let priv_norm = if raw_priv <= 1.0 {
        raw_priv
    } else {
        (raw_priv / 3.0).min(1.0)
    };
    let ctx_fit = c.ctx_fit.clamp(0.0, 1.0);
    let reliability = c.reliability.clamp(0.0, 1.0);

    let u_cost = 1.0 / (1.0 + cost * 0.25);
    let u_lat = 1.0 / (1.0 + p95_ms / 250.0);
    let u_priv = (priv_norm + if c.is_local { 0.20 } else { 0.0 }).min(1.0);
    let u_qual = 0.45 * ctx_fit + 0.55 * reliability;
    [u_cost, u_lat, u_priv, u_qual]
}

fn score_omniroute_candidates_fallback(
    candidates: &[OmnirouteCandidateInput],
    weights: [f64; 4],
    has_secrets: bool,
    thermal_c: f64,
    out_scores: &mut [f64],
) {
    let mut w = [
        weights[0].max(0.0),
        weights[1].max(0.0),
        weights[2].max(0.0),
        weights[3].max(0.0),
    ];
    let w_sum: f64 = w.iter().sum();
    if w_sum <= 1e-12 {
        w = [0.25, 0.25, 0.25, 0.25];
    } else {
        for wi in &mut w {
            *wi /= w_sum;
        }
    }

    let thermal_excess = ((thermal_c - 78.0) / 17.0).clamp(0.0, 1.0);
    let has_thermal_throttle = thermal_c > 78.0;

    for (i, ci) in candidates.iter().enumerate() {
        let u_i = omniroute_candidate_utilities(ci);
        let mut score: f64 = (0..4).map(|k| w[k] * u_i[k]).sum();

        let mut dominated_by = 0usize;
        for (j, cj) in candidates.iter().enumerate() {
            if j == i || (has_secrets && !cj.is_local) {
                continue;
            }
            let u_j = omniroute_candidate_utilities(cj);
            let ge_all = u_j[0] >= u_i[0]
                && u_j[1] >= u_i[1]
                && u_j[2] >= u_i[2]
                && u_j[3] >= u_i[3];
            let gt_any = u_j[0] > u_i[0]
                || u_j[1] > u_i[1]
                || u_j[2] > u_i[2]
                || u_j[3] > u_i[3];
            if ge_all && gt_any {
                dominated_by += 1;
            }
        }

        if dominated_by == 0 && (!has_secrets || ci.is_local) {
            score += 0.08;
        } else {
            score -= 0.04 * (dominated_by as f64);
        }

        if has_secrets && !ci.is_local {
            score -= 10.0;
        }

        if has_thermal_throttle {
            if ci.is_local {
                score -= 0.25 * thermal_excess;
            } else {
                score += 0.12 * thermal_excess;
            }
        }

        out_scores[i] = score;
    }
}
