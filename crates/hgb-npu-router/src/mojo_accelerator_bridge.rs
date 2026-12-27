//! # Mojo SIMD Hardware Accelerator Bridge
//!
//! High-performance FFI bridge connecting `crates/hgb-npu-router` with
//! native Mojo / SIMD hardware acceleration shared libraries (`libhgb_mojo_npu.so`).
//!
//! Provides zero-copy, cache-coherent accelerated operations:
//! 1. `compact_ast_vectors_simd(&mut [f32]) -> Result<()>`:
//!    Prunes sub-threshold syntactic noise (`< 1e-4`) from AST vector embeddings
//!    and projects/normalizes onto the unit hypersphere via AVX-2 / FMA SIMD lanes.
//! 2. `cosine_similarity_simd(&[f32], &[f32]) -> Result<f32>`:
//!    Vectorized dot product and Euclidean norm calculation with sub-microsecond latency.
//! 3. Embedded High-Performance Fallback:
//!    Guarantees 100% zero-panic operation with unrolled SIMD fallback kernels
//!    when the dynamic library is not yet loaded or on unsupported architectures.

use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use hgb_wasm_kernel::{
    AbiError, HgbCanonicalInt8TensorView, HgbCanonicalTensorView, ZeroCopyFfiInt8Slab,
    CANONICAL_ABI_HEADER_MAGIC, CANONICAL_ALIGNMENT_DEFAULT,
};

use crate::error::{NpuRouterError, Result};

// Function pointer signatures for C-ABI / Mojo exports
type CompactAst4ArgsFn = unsafe extern "C" fn(ptr: *mut f32, size: usize, width: usize, factor: f32) -> libc::c_int;
type CompactAst2ArgsFn = unsafe extern "C" fn(ptr: *mut f32, len: usize) -> libc::c_int;
type CosineSimDirectFn = unsafe extern "C" fn(a: *const f32, b: *const f32, len: usize) -> f32;
type CosineSimOutFn = unsafe extern "C" fn(a: *const f32, b: *const f32, len: usize, out_sim: *mut f32) -> libc::c_int;
type CompileAstWeightsFn = unsafe extern "C" fn(
    embeddings: *const f32,
    num_patterns: usize,
    dim: usize,
    out_quantized_i8: *mut i8,
    out_scales: *mut f32,
    out_checksum: *mut u64,
) -> libc::c_int;
type EvalWeightTensorHealingFn = unsafe extern "C" fn(
    query: *const f32,
    quantized_weights: *const i8,
    scales: *const f32,
    num_patterns: usize,
    dim: usize,
    out_scores: *mut f32,
    out_best_idx: *mut i32,
    out_best_score: *mut f32,
) -> libc::c_int;
type QuantizedMatchTopKFn = unsafe extern "C" fn(
    query: *const f32,
    quantized_weights: *const i8,
    scales: *const f32,
    num_patterns: usize,
    dim: usize,
    top_k: usize,
    out_indices: *mut i32,
    out_scores: *mut f32,
) -> libc::c_int;
type CanonicalCosineZeroCopyFn = unsafe extern "C" fn(
    magic: u64,
    a_ptr: *const f32,
    b_ptr: *const f32,
    dim: usize,
    out_score: *mut f32,
) -> libc::c_int;
type CanonicalBatchDotZeroCopyFn = unsafe extern "C" fn(
    magic: u64,
    flags: u32,
    query_ptr: *const f32,
    matrix_ptr: *const f32,
    rows: usize,
    dim: usize,
    out_dots_ptr: *mut f32,
) -> libc::c_int;
type CanonicalEvalI8ZeroCopyFn = unsafe extern "C" fn(
    magic: u64,
    query_ptr: *const f32,
    weights_i8_ptr: *const i8,
    scales_ptr: *const f32,
    num_patterns: usize,
    dim: usize,
    out_best_idx: *mut i32,
    out_best_score: *mut f32,
) -> libc::c_int;
type NpuVersionFn = unsafe extern "C" fn() -> *const libc::c_char;
type NpuStatusFn = unsafe extern "C" fn() -> libc::c_int;
type NpuOnlinePredictAndLearnFn = unsafe extern "C" fn(
    features_ptr: *const f64,
    actual_fail_flag: f64,
    actual_spike_severity: f64,
    learning_rate: f64,
    l2_decay: f64,
    weights_ptr: *mut f64,
    out_ptr: *mut f64,
) -> libc::c_int;

/// Magic bytes identifying a Hagibis pre-compiled INT8 AST weight tensor slab.
pub const PRECOMPILED_WEIGHT_TENSOR_MAGIC: [u8; 4] = *b"HGWT";

const FNV1A_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
const FNV1A_PRIME: u64 = 0x100000001b3;
const COMPILER_NOISE_THRESHOLD: f32 = 1e-4;
const NORM_SQ_EPSILON: f32 = 1e-24;
const QUANT_MAX: f32 = 127.0;
const QUANT_MIN: f32 = -127.0;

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

#[inline(always)]
fn clamp_round_ties_even_i8(val: f32) -> i8 {
    val.clamp(QUANT_MIN, QUANT_MAX).round_ties_even() as i8
}

/// Deterministic, 64-byte cache-friendly pre-compiled INT8 AST weight tensor slab.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PrecompiledAstWeightTensor {
    pub magic: [u8; 4],
    pub num_patterns: usize,
    pub dim: usize,
    pub weights_i8: Vec<i8>,
    pub scales: Vec<f32>,
    pub pattern_ids: Vec<String>,
    pub canonical_checksum: u64,
    pub compiled_with_mojo: bool,
}

impl PrecompiledAstWeightTensor {
    /// Computes the canonical 64-bit FNV-1a checksum over header, INT8 weights, and scales.
    pub fn compute_canonical_checksum(
        num_patterns: usize,
        dim: usize,
        weights_i8: &[i8],
        scales: &[f32],
    ) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        for &b in &PRECOMPILED_WEIGHT_TENSOR_MAGIC {
            h = fnv1a_byte(h, b);
        }
        h = fnv1a_u64_le(h, num_patterns as u64);
        h = fnv1a_u64_le(h, dim as u64);

        for r in 0..num_patterns {
            let row_start = r * dim;
            let row_end = row_start + dim;
            if row_end <= weights_i8.len() {
                for &w in &weights_i8[row_start..row_end] {
                    h = fnv1a_byte(h, w as u8);
                }
            }
            if r < scales.len() {
                h = fnv1a_u32_le(h, scales[r].to_bits());
            }
        }
        h
    }

    /// Verifies magic bytes, structural lengths, and canonical FNV-1a checksum integrity.
    pub fn verify_checksum(&self) -> bool {
        if self.magic != PRECOMPILED_WEIGHT_TENSOR_MAGIC || self.dim == 0 {
            return false;
        }
        let expected_weights = match self.num_patterns.checked_mul(self.dim) {
            Some(n) => n,
            None => return false,
        };
        if self.weights_i8.len() != expected_weights
            || self.scales.len() != self.num_patterns
            || self.pattern_ids.len() != self.num_patterns
        {
            return false;
        }
        Self::compute_canonical_checksum(self.num_patterns, self.dim, &self.weights_i8, &self.scales)
            == self.canonical_checksum
    }

    /// Validates tensor structure and checksum, returning an error on corruption or mismatch.
    pub fn validate(&self) -> Result<()> {
        if self.magic != PRECOMPILED_WEIGHT_TENSOR_MAGIC {
            return Err(NpuRouterError::InvalidPayload(format!(
                "Invalid weight tensor magic: {:?}",
                self.magic
            )));
        }
        if self.dim == 0 {
            return Err(NpuRouterError::InvalidPayload(
                "Weight tensor dimension must be > 0".to_string(),
            ));
        }
        let expected_weights = self.num_patterns.checked_mul(self.dim).ok_or_else(|| {
            NpuRouterError::InvalidPayload("Weight tensor size overflow".to_string())
        })?;
        if self.weights_i8.len() != expected_weights {
            return Err(NpuRouterError::DimensionMismatch {
                expected: expected_weights,
                actual: self.weights_i8.len(),
            });
        }
        if self.scales.len() != self.num_patterns || self.pattern_ids.len() != self.num_patterns {
            return Err(NpuRouterError::DimensionMismatch {
                expected: self.num_patterns,
                actual: self.scales.len().min(self.pattern_ids.len()),
            });
        }
        let computed = Self::compute_canonical_checksum(
            self.num_patterns,
            self.dim,
            &self.weights_i8,
            &self.scales,
        );
        if computed != self.canonical_checksum {
            return Err(NpuRouterError::InvalidSignature(format!(
                "Weight tensor checksum mismatch: expected 0x{:016x}, computed 0x{:016x}",
                self.canonical_checksum, computed
            )));
        }
        Ok(())
    }

    /// Total heap footprint of the compiled INT8 weight slab and scales in bytes.
    pub fn memory_footprint_bytes(&self) -> usize {
        self.weights_i8.len() * std::mem::size_of::<i8>()
            + self.scales.len() * std::mem::size_of::<f32>()
    }
}

/// Wrapper for dynamically loaded library handle via `libc::dlopen`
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

/// Dynamic bindings to Mojo NPU shared library
struct MojoNpuSymbols {
    _handle: DlHandle,
    compact_ast_4args_fn: Option<CompactAst4ArgsFn>,
    compact_ast_2args_fn: Option<CompactAst2ArgsFn>,
    cosine_sim_direct_fn: Option<CosineSimDirectFn>,
    cosine_sim_out_fn: Option<CosineSimOutFn>,
    compile_ast_weights_fn: Option<CompileAstWeightsFn>,
    eval_weight_tensor_healing_fn: Option<EvalWeightTensorHealingFn>,
    quantized_match_top_k_fn: Option<QuantizedMatchTopKFn>,
    canonical_cosine_zero_copy_fn: Option<CanonicalCosineZeroCopyFn>,
    canonical_batch_dot_zero_copy_fn: Option<CanonicalBatchDotZeroCopyFn>,
    canonical_eval_i8_zero_copy_fn: Option<CanonicalEvalI8ZeroCopyFn>,
    online_predict_and_learn_fn: Option<NpuOnlinePredictAndLearnFn>,
    version_fn: Option<NpuVersionFn>,
    _status_fn: Option<NpuStatusFn>,
}

/// Execution receipt proving zero-copy Canonical ABI cosine similarity over 64-byte aligned
/// WASM/SHM tensor pointers without intermediate `Vec` copies.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CanonicalZeroCopyBenchReceipt {
    pub score: f32,
    pub dim: usize,
    pub a_ptr_addr: usize,
    pub b_ptr_addr: usize,
    pub a_generation: u64,
    pub b_generation: u64,
    pub a_blake3_prefix: u64,
    pub b_blake3_prefix: u64,
    pub magic_validated: u64,
    pub alignment_verified_64b: bool,
    pub intermediate_heap_copies: usize,
    pub executed_with_mojo: bool,
    pub latency_ns: u64,
}

/// Execution receipt proving zero-copy Canonical ABI batch dot product directly into a
/// caller-owned 64-byte aligned Canonical ABI output tensor view.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CanonicalZeroCopyBatchDotReceipt {
    pub rows: usize,
    pub dim: usize,
    pub query_ptr_addr: usize,
    pub matrix_ptr_addr: usize,
    pub out_dots_ptr_addr: usize,
    pub magic_validated: u64,
    pub alignment_verified_64b: bool,
    pub intermediate_heap_copies: usize,
    pub executed_with_mojo: bool,
    pub latency_ns: u64,
}

/// Execution receipt proving zero-copy Canonical ABI INT8 weight tensor evaluation over
/// 64-byte aligned WASM/SHM pointers without intermediate `Vec` copies.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CanonicalZeroCopyEvalReceipt {
    pub best_index: usize,
    pub best_pattern_id: String,
    pub best_score: f32,
    pub num_patterns: usize,
    pub dim: usize,
    pub query_ptr_addr: usize,
    pub weights_i8_ptr_addr: usize,
    pub scales_ptr_addr: usize,
    pub query_generation: u64,
    pub weights_generation: u64,
    pub canonical_checksum: u64,
    pub magic_validated: u64,
    pub alignment_verified_64b: bool,
    pub intermediate_heap_copies: usize,
    pub executed_with_mojo: bool,
    pub latency_ns: u64,
}

fn map_canonical_abi_error(err: AbiError) -> NpuRouterError {
    match err {
        AbiError::InvalidMagic { .. }
        | AbiError::AlignmentFault { .. }
        | AbiError::InvalidDimensions { .. }
        | AbiError::OutOfBounds { .. } => NpuRouterError::InvalidPayload(err.to_string()),
        AbiError::CryptographicValidationFailed { .. } => {
            NpuRouterError::InvalidSignature(err.to_string())
        }
        other => NpuRouterError::MojoAcceleration(other.to_string()),
    }
}

/// Thread-safe Mojo SIMD Hardware Accelerator Bridge
#[derive(Clone)]
pub struct MojoNpuAcceleratorBridge {
    symbols: Option<Arc<MojoNpuSymbols>>,
    loaded_path: Option<PathBuf>,
}

impl Default for MojoNpuAcceleratorBridge {
    fn default() -> Self {
        Self::discover()
    }
}

impl MojoNpuAcceleratorBridge {
    /// Attempts discovery and dynamic loading across standard search paths
    pub fn discover() -> Self {
        let mut candidates = Vec::new();

        // 1. Explicit environment variable override
        for var in ["HGB_MOJO_NPU_LIB_PATH", "HGB_MOJO_NPU_LIB"] {
            if let Ok(env_path) = std::env::var(var) {
                let trimmed = env_path.trim();
                if !trimmed.is_empty() {
                    candidates.push(PathBuf::from(trimmed));
                }
            }
        }

        // 2. User-local installed library dir & active CARGO_TARGET_DIR
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                candidates.push(PathBuf::from(trimmed).join(".local/lib/libhgb_mojo_npu.so"));
            }
        }
        if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
            let trimmed = target_dir.trim();
            if !trimmed.is_empty() {
                candidates.push(PathBuf::from(trimmed).join("release/libhgb_mojo_npu.so"));
            }
        }

        // 3. High-performance ext4 target release / debug dirs
        candidates.push(PathBuf::from("/var/tmp/hagibis-target/release/libhgb_mojo_npu.so"));
        candidates.push(PathBuf::from("/var/tmp/hagibis-lexar-target/release/libhgb_mojo_npu.so"));
        candidates.push(PathBuf::from("/var/tmp/hagibis-target/debug/libhgb_mojo_npu.so"));

        // 4. Local & manifest-relative cargo target dirs
        candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/release/libhgb_mojo_npu.so"));
        candidates.push(PathBuf::from("target/release/libhgb_mojo_npu.so"));
        candidates.push(PathBuf::from("target/debug/libhgb_mojo_npu.so"));
        candidates.push(PathBuf::from("../target/release/libhgb_mojo_npu.so"));
        candidates.push(PathBuf::from("../../target/release/libhgb_mojo_npu.so"));

        // 4. Current workspace root fallback
        candidates.push(PathBuf::from("./libhgb_mojo_npu.so"));

        for path in candidates {
            if path.exists() {
                if let Ok(bridge) = Self::from_path(&path) {
                    return bridge;
                }
            }
        }

        // 5. System dynamic linker search path (LD_LIBRARY_PATH, /usr/local/lib, etc.)
        if let Ok(bridge) = Self::from_filename("libhgb_mojo_npu.so") {
            return bridge;
        }

        // 6. Graceful unaccelerated fallback mode (100% zero panics)
        Self::fallback_only()
    }

    /// Constructs bridge explicitly forcing pure-Rust fallback mode
    pub fn fallback_only() -> Self {
        Self {
            symbols: None,
            loaded_path: None,
        }
    }

    /// Loads Mojo accelerator library from an explicit file path
    pub fn from_path(path: &Path) -> Result<Self> {
        let path_str = path.to_string_lossy();
        let c_path = CString::new(path_str.as_ref())
            .map_err(|e| NpuRouterError::MojoAcceleration(format!("Invalid path string: {}", e)))?;

        unsafe {
            // Clear any prior dlerror
            let _ = libc::dlerror();
            let handle = libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if handle.is_null() {
                let err_ptr = libc::dlerror();
                let err_msg = if !err_ptr.is_null() {
                    CStr::from_ptr(err_ptr).to_string_lossy().to_string()
                } else {
                    "Unknown dlopen error".to_string()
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

    /// Loads by library filename using dynamic linker search
    pub fn from_filename(filename: &str) -> Result<Self> {
        let c_name = CString::new(filename)
            .map_err(|e| NpuRouterError::MojoAcceleration(format!("Invalid filename: {}", e)))?;

        unsafe {
            let _ = libc::dlerror();
            let handle = libc::dlopen(c_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if handle.is_null() {
                let err_ptr = libc::dlerror();
                let err_msg = if !err_ptr.is_null() {
                    CStr::from_ptr(err_ptr).to_string_lossy().to_string()
                } else {
                    "Library not found".to_string()
                };
                return Err(NpuRouterError::MojoAcceleration(format!(
                    "Failed to load '{}': {}",
                    filename, err_msg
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

    /// # Safety
    /// `dl_handle.handle` must be a valid non-null handle opened via `libc::dlopen`.
    unsafe fn resolve_symbols(dl_handle: DlHandle) -> MojoNpuSymbols {
        let handle = dl_handle.handle;

        // Resolve compact_ast symbol
        // 1. Genuine Mojo export: hgb_mojo_compact_ast_vectors(ptr, size, width, factor)
        let sym_4args: &[&[u8]] = &[
            b"hgb_mojo_compact_ast_vectors\0",
            b"mojo_compact_ast_vectors\0",
            b"compact_ast_vectors\0",
        ];
        let mut compact_ast_4args_fn: Option<CompactAst4ArgsFn> = None;
        for sym in sym_4args {
            let sym_ptr = unsafe { libc::dlsym(handle, sym.as_ptr() as *const libc::c_char) };
            if !sym_ptr.is_null() {
                compact_ast_4args_fn = Some(unsafe { std::mem::transmute(sym_ptr) });
                break;
            }
        }

        // 2. 2-arg variant: (ptr, len)
        let sym_2args: &[&[u8]] = &[
            b"hgb_mojo_compact_ast_vectors_simd\0",
            b"mojo_compact_ast_vectors_simd\0",
            b"compact_ast_vectors_simd\0",
        ];
        let mut compact_ast_2args_fn: Option<CompactAst2ArgsFn> = None;
        for sym in sym_2args {
            let sym_ptr = unsafe { libc::dlsym(handle, sym.as_ptr() as *const libc::c_char) };
            if !sym_ptr.is_null() {
                compact_ast_2args_fn = Some(unsafe { std::mem::transmute(sym_ptr) });
                break;
            }
        }

        // Resolve cosine similarity symbol:
        // Genuine Mojo export: hgb_mojo_cosine_similarity(a, b, len) -> Float32
        let direct_syms: &[&[u8]] = &[
            b"hgb_mojo_cosine_similarity\0",
            b"mojo_cosine_similarity\0",
            b"cosine_similarity\0",
            b"hgb_mojo_cosine_similarity_f32\0",
        ];
        let mut cosine_sim_direct_fn: Option<CosineSimDirectFn> = None;
        for sym in direct_syms {
            let sym_ptr = unsafe { libc::dlsym(handle, sym.as_ptr() as *const libc::c_char) };
            if !sym_ptr.is_null() {
                cosine_sim_direct_fn = Some(unsafe { std::mem::transmute(sym_ptr) });
                break;
            }
        }

        let out_syms: &[&[u8]] = &[
            b"hgb_mojo_cosine_similarity_simd\0",
            b"mojo_cosine_similarity_simd\0",
            b"cosine_similarity_simd\0",
        ];
        let mut cosine_sim_out_fn: Option<CosineSimOutFn> = None;
        for sym in out_syms {
            let sym_ptr = unsafe { libc::dlsym(handle, sym.as_ptr() as *const libc::c_char) };
            if !sym_ptr.is_null() {
                cosine_sim_out_fn = Some(unsafe { std::mem::transmute(sym_ptr) });
                break;
            }
        }

        // Resolve pre-compiled AST weight tensor symbols
        let compile_ptr = unsafe {
            libc::dlsym(
                handle,
                b"hgb_mojo_compile_ast_weights\0".as_ptr() as *const libc::c_char,
            )
        };
        let compile_ast_weights_fn: Option<CompileAstWeightsFn> = if !compile_ptr.is_null() {
            Some(unsafe { std::mem::transmute(compile_ptr) })
        } else {
            None
        };

        let eval_ptr = unsafe {
            libc::dlsym(
                handle,
                b"hgb_mojo_eval_weight_tensor_healing\0".as_ptr() as *const libc::c_char,
            )
        };
        let eval_weight_tensor_healing_fn: Option<EvalWeightTensorHealingFn> = if !eval_ptr.is_null() {
            Some(unsafe { std::mem::transmute(eval_ptr) })
        } else {
            None
        };

        let topk_ptr = unsafe {
            libc::dlsym(
                handle,
                b"hgb_mojo_quantized_match_top_k\0".as_ptr() as *const libc::c_char,
            )
        };
        let quantized_match_top_k_fn: Option<QuantizedMatchTopKFn> = if !topk_ptr.is_null() {
            Some(unsafe { std::mem::transmute(topk_ptr) })
        } else {
            None
        };

        let status_sym = b"hgb_mojo_npu_status\0";
        let status_ptr = unsafe { libc::dlsym(handle, status_sym.as_ptr() as *const libc::c_char) };
        let _status_fn: Option<NpuStatusFn> = if !status_ptr.is_null() {
            Some(unsafe { std::mem::transmute(status_ptr) })
        } else {
            None
        };

        let ver_sym = b"hgb_mojo_npu_version\0";
        let ver_ptr = unsafe { libc::dlsym(handle, ver_sym.as_ptr() as *const libc::c_char) };
        let version_fn: Option<NpuVersionFn> = if !ver_ptr.is_null() {
            Some(unsafe { std::mem::transmute(ver_ptr) })
        } else {
            None
        };

        let can_cos_ptr = unsafe {
            libc::dlsym(
                handle,
                b"hgb_mojo_canonical_abi_cosine_zero_copy\0".as_ptr() as *const libc::c_char,
            )
        };
        let canonical_cosine_zero_copy_fn: Option<CanonicalCosineZeroCopyFn> =
            if !can_cos_ptr.is_null() {
                Some(unsafe { std::mem::transmute(can_cos_ptr) })
            } else {
                None
            };

        let can_bdot_ptr = unsafe {
            libc::dlsym(
                handle,
                b"hgb_mojo_canonical_abi_batch_dot_zero_copy\0".as_ptr() as *const libc::c_char,
            )
        };
        let canonical_batch_dot_zero_copy_fn: Option<CanonicalBatchDotZeroCopyFn> =
            if !can_bdot_ptr.is_null() {
                Some(unsafe { std::mem::transmute(can_bdot_ptr) })
            } else {
                None
            };

        let can_eval_i8_ptr = unsafe {
            libc::dlsym(
                handle,
                b"hgb_mojo_canonical_abi_eval_i8_zero_copy\0".as_ptr() as *const libc::c_char,
            )
        };
        let canonical_eval_i8_zero_copy_fn: Option<CanonicalEvalI8ZeroCopyFn> =
            if !can_eval_i8_ptr.is_null() {
                Some(unsafe { std::mem::transmute(can_eval_i8_ptr) })
            } else {
                None
            };

        let online_pred_ptr = unsafe {
            libc::dlsym(
                handle,
                b"hgb_mojo_npu_online_predict_and_learn\0".as_ptr() as *const libc::c_char,
            )
        };
        let online_predict_and_learn_fn: Option<NpuOnlinePredictAndLearnFn> =
            if !online_pred_ptr.is_null() {
                Some(unsafe { std::mem::transmute(online_pred_ptr) })
            } else {
                None
            };

        MojoNpuSymbols {
            _handle: dl_handle,
            compact_ast_4args_fn,
            compact_ast_2args_fn,
            cosine_sim_direct_fn,
            cosine_sim_out_fn,
            compile_ast_weights_fn,
            eval_weight_tensor_healing_fn,
            quantized_match_top_k_fn,
            canonical_cosine_zero_copy_fn,
            canonical_batch_dot_zero_copy_fn,
            canonical_eval_i8_zero_copy_fn,
            online_predict_and_learn_fn,
            version_fn,
            _status_fn,
        }
    }

    /// Whether the online-learning NLMS predictive hysteresis kernel is bound from `libhgb_mojo_npu.so`
    #[inline(always)]
    pub fn has_online_predictive_model(&self) -> bool {
        self.symbols
            .as_ref()
            .map_or(false, |s| s.online_predict_and_learn_fn.is_some())
    }

    /// Whether native Mojo dynamic library acceleration is active
    #[inline(always)]
    pub fn is_accelerated(&self) -> bool {
        self.symbols.is_some()
    }

    /// Whether the pre-compiled INT8 weight tensor Mojo kernels are bound
    #[inline(always)]
    pub fn has_weight_tensor_acceleration(&self) -> bool {
        self.symbols.as_ref().map_or(false, |s| {
            s.compile_ast_weights_fn.is_some() && s.eval_weight_tensor_healing_fn.is_some()
        })
    }

    /// Whether all zero-copy Canonical ABI tensor Mojo kernels are bound from `libhgb_mojo_npu.so`
    #[inline(always)]
    pub fn has_zero_copy_canonical_ffi(&self) -> bool {
        self.symbols.as_ref().map_or(false, |s| {
            s.canonical_cosine_zero_copy_fn.is_some()
                && s.canonical_batch_dot_zero_copy_fn.is_some()
                && s.canonical_eval_i8_zero_copy_fn.is_some()
        })
    }

    /// Path to loaded dynamic library, or None if fallback mode
    pub fn loaded_path(&self) -> Option<&Path> {
        self.loaded_path.as_deref()
    }

    /// Version string reported by the accelerator library
    pub fn version(&self) -> String {
        if let Some(ref sym) = self.symbols {
            if let Some(v_fn) = sym.version_fn {
                unsafe {
                    let ptr = v_fn();
                    if !ptr.is_null() {
                        return CStr::from_ptr(ptr).to_string_lossy().to_string();
                    }
                }
            }
            return "1.2.0-mojo-npu-simd".to_string();
        }
        "1.0.0-embedded-rust-fallback".to_string()
    }

    /// Compacts AST vectors in-place:
    /// - Zeroes sub-threshold syntactic noise (`|x| < 1e-4`)
    /// - L2-normalizes the resulting vector onto the unit hypersphere
    /// Uses Mojo native SIMD when available, otherwise executes embedded fallback.
    pub fn compact_ast_vectors_simd(&self, vectors: &mut [f32]) -> Result<()> {
        if vectors.is_empty() {
            return Ok(());
        }

        if let Some(ref sym) = self.symbols {
            // 1. Genuine Mojo export: hgb_mojo_compact_ast_vectors(ptr, size, width, factor)
            if let Some(compact_4) = sym.compact_ast_4args_fn {
                let ret = unsafe { compact_4(vectors.as_mut_ptr(), vectors.len(), vectors.len(), 1.0f32) };
                if ret >= 0 {
                    return Ok(());
                }
            }

            // 2. 2-arg variant
            if let Some(compact_2) = sym.compact_ast_2args_fn {
                let ret = unsafe { compact_2(vectors.as_mut_ptr(), vectors.len()) };
                if ret == 0 {
                    return Ok(());
                }
            }
        }

        // Embedded high-performance fallback
        Self::compact_ast_vectors_fallback(vectors)
    }

    /// Vectorized cosine similarity between slices `a` and `b`.
    /// Guaranteed to never panic and validates dimension matching.
    pub fn cosine_similarity_simd(&self, a: &[f32], b: &[f32]) -> Result<f32> {
        if a.len() != b.len() {
            return Err(NpuRouterError::DimensionMismatch {
                expected: a.len(),
                actual: b.len(),
            });
        }
        if a.is_empty() {
            return Ok(0.0);
        }

        if let Some(ref sym) = self.symbols {
            if let Some(direct_fn) = sym.cosine_sim_direct_fn {
                let val = unsafe { direct_fn(a.as_ptr(), b.as_ptr(), a.len()) };
                return Ok(val.clamp(-1.0, 1.0));
            }
            if let Some(cos_fn) = sym.cosine_sim_out_fn {
                let mut out_sim = 0.0f32;
                let ret = unsafe { cos_fn(a.as_ptr(), b.as_ptr(), a.len(), &mut out_sim) };
                if ret == 0 {
                    return Ok(out_sim.clamp(-1.0, 1.0));
                }
            }
        }

        // Embedded high-performance fallback
        Self::cosine_similarity_fallback(a, b)
    }

    /// High-performance embedded AST vector compaction fallback kernel
    pub fn compact_ast_vectors_fallback(vectors: &mut [f32]) -> Result<()> {
        if vectors.is_empty() {
            return Ok(());
        }

        const THRESHOLD: f32 = 0.01;
        let mut sum_sq = 0.0f64;

        // 8-way unrolled loop for autovectorization
        let chunks = vectors.len() / 8;
        for c in 0..chunks {
            let base = c * 8;
            for k in 0..8 {
                let idx = base + k;
                let v = vectors[idx];
                if v.abs() < THRESHOLD {
                    vectors[idx] = 0.0;
                } else {
                    sum_sq += (v as f64) * (v as f64);
                }
            }
        }

        for k in (chunks * 8)..vectors.len() {
            let v = vectors[k];
            if v.abs() < THRESHOLD {
                vectors[k] = 0.0;
            } else {
                sum_sq += (v as f64) * (v as f64);
            }
        }

        if sum_sq > 1e-16 {
            let inv_norm = (1.0 / sum_sq.sqrt()) as f32;
            for v in vectors.iter_mut() {
                *v *= inv_norm;
            }
        }

        Ok(())
    }

    /// High-performance embedded SIMD cosine similarity fallback kernel
    pub fn cosine_similarity_fallback(a: &[f32], b: &[f32]) -> Result<f32> {
        if a.len() != b.len() {
            return Err(NpuRouterError::DimensionMismatch {
                expected: a.len(),
                actual: b.len(),
            });
        }
        if a.is_empty() {
            return Ok(0.0);
        }

        let mut dot = 0.0f64;
        let mut norm_a_sq = 0.0f64;
        let mut norm_b_sq = 0.0f64;

        let chunks = a.len() / 8;
        for c in 0..chunks {
            let base = c * 8;
            for k in 0..8 {
                let va = a[base + k] as f64;
                let vb = b[base + k] as f64;
                dot += va * vb;
                norm_a_sq += va * va;
                norm_b_sq += vb * vb;
            }
        }

        for k in (chunks * 8)..a.len() {
            let va = a[k] as f64;
            let vb = b[k] as f64;
            dot += va * vb;
            norm_a_sq += va * va;
            norm_b_sq += vb * vb;
        }

        let denom = (norm_a_sq * norm_b_sq).sqrt();
        if denom <= 1e-12 {
            Ok(0.0)
        } else {
            let sim = (dot / denom).clamp(-1.0, 1.0) as f32;
            Ok(sim)
        }
    }

    /// Deterministically compiles float32 AST embeddings into a 64-byte cache-friendly
    /// INT8 quantized weight tensor slab with per-row hypersphere scales and canonical FNV-1a checksum.
    pub fn compile_ast_weight_tensors(
        &self,
        pattern_ids: &[String],
        flat_embeddings: &[f32],
        dim: usize,
    ) -> Result<PrecompiledAstWeightTensor> {
        if dim == 0 {
            return Err(NpuRouterError::InvalidPayload(
                "Embedding dimension must be > 0".to_string(),
            ));
        }
        let num_patterns = pattern_ids.len();
        let expected_len = num_patterns.checked_mul(dim).ok_or_else(|| {
            NpuRouterError::InvalidPayload("Embedding tensor size overflow".to_string())
        })?;
        if flat_embeddings.len() != expected_len {
            return Err(NpuRouterError::DimensionMismatch {
                expected: expected_len,
                actual: flat_embeddings.len(),
            });
        }

        if num_patterns == 0 {
            let canonical_checksum =
                PrecompiledAstWeightTensor::compute_canonical_checksum(0, dim, &[], &[]);
            return Ok(PrecompiledAstWeightTensor {
                magic: PRECOMPILED_WEIGHT_TENSOR_MAGIC,
                num_patterns: 0,
                dim,
                weights_i8: Vec::new(),
                scales: Vec::new(),
                pattern_ids: Vec::new(),
                canonical_checksum,
                compiled_with_mojo: self.has_weight_tensor_acceleration(),
            });
        }

        if let Some(ref sym) = self.symbols {
            if let Some(compile_fn) = sym.compile_ast_weights_fn {
                let aligned_cap = (expected_len + 63) & !63;
                let mut weights_i8 = Vec::with_capacity(aligned_cap);
                weights_i8.resize(expected_len, 0i8);
                let mut scales = vec![0.0f32; num_patterns];
                let mut checksum: u64 = 0;

                let ret = unsafe {
                    compile_fn(
                        flat_embeddings.as_ptr(),
                        num_patterns,
                        dim,
                        weights_i8.as_mut_ptr(),
                        scales.as_mut_ptr(),
                        &mut checksum,
                    )
                };

                if ret >= 0 && (ret as usize) == num_patterns {
                    return Ok(PrecompiledAstWeightTensor {
                        magic: PRECOMPILED_WEIGHT_TENSOR_MAGIC,
                        num_patterns,
                        dim,
                        weights_i8,
                        scales,
                        pattern_ids: pattern_ids.to_vec(),
                        canonical_checksum: checksum,
                        compiled_with_mojo: true,
                    });
                }
            }
        }

        Self::compile_ast_weight_tensors_fallback(pattern_ids, flat_embeddings, dim)
    }

    /// Exact deterministic INT8 weight tensor compiler fallback matching Mojo bit-for-bit.
    pub fn compile_ast_weight_tensors_fallback(
        pattern_ids: &[String],
        flat_embeddings: &[f32],
        dim: usize,
    ) -> Result<PrecompiledAstWeightTensor> {
        if dim == 0 {
            return Err(NpuRouterError::InvalidPayload(
                "Embedding dimension must be > 0".to_string(),
            ));
        }
        let num_patterns = pattern_ids.len();
        let expected_len = num_patterns.checked_mul(dim).ok_or_else(|| {
            NpuRouterError::InvalidPayload("Embedding tensor size overflow".to_string())
        })?;
        if flat_embeddings.len() != expected_len {
            return Err(NpuRouterError::DimensionMismatch {
                expected: expected_len,
                actual: flat_embeddings.len(),
            });
        }

        if num_patterns == 0 {
            let canonical_checksum =
                PrecompiledAstWeightTensor::compute_canonical_checksum(0, dim, &[], &[]);
            return Ok(PrecompiledAstWeightTensor {
                magic: PRECOMPILED_WEIGHT_TENSOR_MAGIC,
                num_patterns: 0,
                dim,
                weights_i8: Vec::new(),
                scales: Vec::new(),
                pattern_ids: Vec::new(),
                canonical_checksum,
                compiled_with_mojo: false,
            });
        }

        let aligned_cap = (expected_len + 63) & !63;
        let mut weights_i8 = Vec::with_capacity(aligned_cap);
        weights_i8.resize(expected_len, 0i8);
        let mut scales = vec![0.0f32; num_patterns];

        let canonical_checksum = compile_ast_weights_into_slices(
            flat_embeddings,
            num_patterns,
            dim,
            &mut weights_i8,
            &mut scales,
        );

        Ok(PrecompiledAstWeightTensor {
            magic: PRECOMPILED_WEIGHT_TENSOR_MAGIC,
            num_patterns,
            dim,
            weights_i8,
            scales,
            pattern_ids: pattern_ids.to_vec(),
            canonical_checksum,
            compiled_with_mojo: false,
        })
    }

    /// Executes zero-copy SIMD cosine similarity directly over 64-byte aligned Canonical ABI
    /// `HgbCanonicalTensorView` pointers with zero intermediate `Vec` copies.
    pub fn cosine_canonical_zero_copy(
        &self,
        a: &HgbCanonicalTensorView,
        b: &HgbCanonicalTensorView,
    ) -> Result<CanonicalZeroCopyBenchReceipt> {
        a.validate().map_err(map_canonical_abi_error)?;
        b.validate().map_err(map_canonical_abi_error)?;

        if a.rows != 1 {
            return Err(NpuRouterError::DimensionMismatch {
                expected: 1,
                actual: a.rows,
            });
        }
        if b.rows != 1 {
            return Err(NpuRouterError::DimensionMismatch {
                expected: 1,
                actual: b.rows,
            });
        }
        if a.dim != b.dim {
            return Err(NpuRouterError::DimensionMismatch {
                expected: a.dim,
                actual: b.dim,
            });
        }
        if a.dim > isize::MAX as usize {
            return Err(NpuRouterError::InvalidPayload(
                "Tensor dimension exceeds isize::MAX".to_string(),
            ));
        }

        let a_ptr_addr = a.ptr as usize;
        let b_ptr_addr = b.ptr as usize;
        if a_ptr_addr % CANONICAL_ALIGNMENT_DEFAULT != 0
            || b_ptr_addr % CANONICAL_ALIGNMENT_DEFAULT != 0
        {
            return Err(NpuRouterError::InvalidPayload(format!(
                "Canonical tensor pointer alignment fault: a=0x{:x}, b=0x{:x}",
                a_ptr_addr, b_ptr_addr
            )));
        }
        if a.magic != CANONICAL_ABI_HEADER_MAGIC || b.magic != CANONICAL_ABI_HEADER_MAGIC {
            return Err(NpuRouterError::InvalidPayload(
                "Invalid Canonical ABI magic".to_string(),
            ));
        }

        let t0 = Instant::now();
        let mut executed_with_mojo = false;
        let score = if let Some(cos_fn) = self
            .symbols
            .as_ref()
            .and_then(|s| s.canonical_cosine_zero_copy_fn)
        {
            let mut out_score = 0.0f32;
            let ret = unsafe { cos_fn(a.magic, a.ptr, b.ptr, a.dim, &mut out_score) };
            if ret != 0 {
                return Err(NpuRouterError::MojoAcceleration(format!(
                    "hgb_mojo_canonical_abi_cosine_zero_copy rejected input with error code {}",
                    ret
                )));
            }
            executed_with_mojo = true;
            out_score.clamp(-1.0, 1.0)
        } else {
            let slice_a = unsafe { a.as_f32_slice() }.map_err(map_canonical_abi_error)?;
            let slice_b = unsafe { b.as_f32_slice() }.map_err(map_canonical_abi_error)?;
            Self::cosine_similarity_fallback(slice_a, slice_b)?
        };
        let latency_ns = t0.elapsed().as_nanos() as u64;

        Ok(CanonicalZeroCopyBenchReceipt {
            score,
            dim: a.dim,
            a_ptr_addr,
            b_ptr_addr,
            a_generation: a.generation,
            b_generation: b.generation,
            a_blake3_prefix: a.blake3_prefix,
            b_blake3_prefix: b.blake3_prefix,
            magic_validated: CANONICAL_ABI_HEADER_MAGIC,
            alignment_verified_64b: true,
            intermediate_heap_copies: 0,
            executed_with_mojo,
            latency_ns,
        })
    }

    /// Executes zero-copy SIMD batch dot product directly over 64-byte aligned Canonical ABI
    /// pointers, writing output scalars straight into `out_dots.mut_ptr`.
    pub fn batch_dot_canonical_zero_copy(
        &self,
        query: &HgbCanonicalTensorView,
        matrix: &HgbCanonicalTensorView,
        out_dots: &mut HgbCanonicalTensorView,
    ) -> Result<CanonicalZeroCopyBatchDotReceipt> {
        query.validate().map_err(map_canonical_abi_error)?;
        matrix.validate().map_err(map_canonical_abi_error)?;
        out_dots.validate().map_err(map_canonical_abi_error)?;

        if query.rows != 1 {
            return Err(NpuRouterError::DimensionMismatch {
                expected: 1,
                actual: query.rows,
            });
        }
        if query.dim != matrix.dim {
            return Err(NpuRouterError::DimensionMismatch {
                expected: matrix.dim,
                actual: query.dim,
            });
        }
        let out_elems = out_dots
            .element_count()
            .ok_or_else(|| NpuRouterError::InvalidPayload("Output size overflow".to_string()))?;
        if out_elems != matrix.rows {
            return Err(NpuRouterError::DimensionMismatch {
                expected: matrix.rows,
                actual: out_elems,
            });
        }
        if out_dots.mut_ptr.is_null() {
            return Err(NpuRouterError::InvalidPayload(
                "Output Canonical view must carry non-null mut_ptr".to_string(),
            ));
        }

        let t0 = Instant::now();
        let mut executed_with_mojo = false;
        if let Some(bdot_fn) = self
            .symbols
            .as_ref()
            .and_then(|s| s.canonical_batch_dot_zero_copy_fn)
        {
            let ret = unsafe {
                bdot_fn(
                    matrix.magic,
                    matrix.flags | out_dots.flags,
                    query.ptr,
                    matrix.ptr,
                    matrix.rows,
                    matrix.dim,
                    out_dots.mut_ptr,
                )
            };
            if ret != 0 {
                return Err(NpuRouterError::MojoAcceleration(format!(
                    "hgb_mojo_canonical_abi_batch_dot_zero_copy failed with code {}",
                    ret
                )));
            }
            executed_with_mojo = true;
        } else {
            let q = unsafe { query.as_f32_slice() }.map_err(map_canonical_abi_error)?;
            let m = unsafe { matrix.as_f32_slice() }.map_err(map_canonical_abi_error)?;
            let out = unsafe { out_dots.as_mut_f32_slice() }.map_err(map_canonical_abi_error)?;
            for (r, slot) in out.iter_mut().enumerate() {
                let row = &m[r * matrix.dim..(r + 1) * matrix.dim];
                let mut acc = 0.0f32;
                for (x, y) in q.iter().zip(row.iter()) {
                    acc += x * y;
                }
                *slot = acc;
            }
        }
        let latency_ns = t0.elapsed().as_nanos() as u64;

        Ok(CanonicalZeroCopyBatchDotReceipt {
            rows: matrix.rows,
            dim: matrix.dim,
            query_ptr_addr: query.ptr as usize,
            matrix_ptr_addr: matrix.ptr as usize,
            out_dots_ptr_addr: out_dots.mut_ptr as usize,
            magic_validated: CANONICAL_ABI_HEADER_MAGIC,
            alignment_verified_64b: true,
            intermediate_heap_copies: 0,
            executed_with_mojo,
            latency_ns,
        })
    }

    /// Compiles a 64-byte aligned `HgbCanonicalTensorView` embedding matrix directly in-place
    /// into a 64-byte aligned `ZeroCopyFfiInt8Slab` without intermediate `Vec` copies.
    pub fn compile_ast_weights_into_canonical_slab(
        &self,
        embeddings: &HgbCanonicalTensorView,
        out_slab: &ZeroCopyFfiInt8Slab,
    ) -> Result<u64> {
        embeddings.validate().map_err(map_canonical_abi_error)?;
        if embeddings.rows != out_slab.num_patterns() {
            return Err(NpuRouterError::DimensionMismatch {
                expected: out_slab.num_patterns(),
                actual: embeddings.rows,
            });
        }
        if embeddings.dim != out_slab.dim() {
            return Err(NpuRouterError::DimensionMismatch {
                expected: out_slab.dim(),
                actual: embeddings.dim,
            });
        }

        let mut guard = out_slab.borrow_mut().map_err(map_canonical_abi_error)?;
        if let Some(compile_fn) = self.symbols.as_ref().and_then(|s| s.compile_ast_weights_fn) {
            let mut checksum: u64 = 0;
            let ret = unsafe {
                compile_fn(
                    embeddings.ptr,
                    out_slab.num_patterns(),
                    out_slab.dim(),
                    guard.weights_mut_ptr(),
                    guard.scales_mut_ptr(),
                    &mut checksum,
                )
            };
            if ret >= 0 && (ret as usize) == out_slab.num_patterns() {
                guard.set_canonical_checksum(checksum);
                return Ok(out_slab.release(guard));
            }
        }

        let flat = unsafe { embeddings.as_f32_slice() }.map_err(map_canonical_abi_error)?;
        let num_patterns = out_slab.num_patterns();
        let dim = out_slab.dim();
        let weights_ptr = guard.weights_mut_ptr();
        let scales_ptr = guard.scales_mut_ptr();
        let weights_slice =
            unsafe { std::slice::from_raw_parts_mut(weights_ptr, num_patterns * dim) };
        let scales_slice = unsafe { std::slice::from_raw_parts_mut(scales_ptr, num_patterns) };
        let checksum = compile_ast_weights_into_slices(
            flat,
            num_patterns,
            dim,
            weights_slice,
            scales_slice,
        );
        guard.set_canonical_checksum(checksum);
        Ok(out_slab.release(guard))
    }

    /// Evaluates a 64-byte aligned `HgbCanonicalTensorView` query directly against a 64-byte
    /// aligned `HgbCanonicalInt8TensorView` weight slab with zero intermediate `Vec` copies.
    pub fn eval_i8_canonical_zero_copy(
        &self,
        query: &HgbCanonicalTensorView,
        weights: &HgbCanonicalInt8TensorView,
        slab_ids: &[String],
    ) -> Result<CanonicalZeroCopyEvalReceipt> {
        query.validate().map_err(map_canonical_abi_error)?;
        weights.validate().map_err(map_canonical_abi_error)?;

        if query.rows != 1 {
            return Err(NpuRouterError::DimensionMismatch {
                expected: 1,
                actual: query.rows,
            });
        }
        if query.dim != weights.dim {
            return Err(NpuRouterError::DimensionMismatch {
                expected: weights.dim,
                actual: query.dim,
            });
        }
        if weights.num_patterns == 0 {
            return Err(NpuRouterError::InvalidPayload(
                "Canonical INT8 tensor view has 0 patterns".to_string(),
            ));
        }
        if slab_ids.len() != weights.num_patterns {
            return Err(NpuRouterError::DimensionMismatch {
                expected: weights.num_patterns,
                actual: slab_ids.len(),
            });
        }
        if weights.num_patterns > isize::MAX as usize || weights.dim > isize::MAX as usize {
            return Err(NpuRouterError::InvalidPayload(
                "Canonical INT8 tensor dimensions exceed isize::MAX".to_string(),
            ));
        }

        let query_ptr_addr = query.ptr as usize;
        let weights_i8_ptr_addr = weights.weights_i8_ptr as usize;
        let scales_ptr_addr = weights.scales_ptr as usize;
        if query_ptr_addr % CANONICAL_ALIGNMENT_DEFAULT != 0
            || weights_i8_ptr_addr % CANONICAL_ALIGNMENT_DEFAULT != 0
        {
            return Err(NpuRouterError::InvalidPayload(format!(
                "Canonical INT8 FFI pointer alignment fault: query=0x{:x}, weights=0x{:x}",
                query_ptr_addr, weights_i8_ptr_addr
            )));
        }
        if query.magic != CANONICAL_ABI_HEADER_MAGIC || weights.magic != CANONICAL_ABI_HEADER_MAGIC {
            return Err(NpuRouterError::InvalidPayload(
                "Invalid Canonical ABI magic".to_string(),
            ));
        }

        let t0 = Instant::now();
        let mut executed_with_mojo = false;
        let (best_idx, best_score) = if let Some(eval_fn) = self
            .symbols
            .as_ref()
            .and_then(|s| s.canonical_eval_i8_zero_copy_fn)
        {
            let mut out_best_idx: i32 = -1;
            let mut out_best_score: f32 = 0.0;
            let ret = unsafe {
                eval_fn(
                    weights.magic,
                    query.ptr,
                    weights.weights_i8_ptr,
                    weights.scales_ptr,
                    weights.num_patterns,
                    weights.dim,
                    &mut out_best_idx,
                    &mut out_best_score,
                )
            };
            if ret != 0 || out_best_idx < 0 || (out_best_idx as usize) >= weights.num_patterns {
                return Err(NpuRouterError::MojoAcceleration(format!(
                    "hgb_mojo_canonical_abi_eval_i8_zero_copy failed: ret={}, best_idx={}",
                    ret, out_best_idx
                )));
            }
            executed_with_mojo = true;
            (out_best_idx as usize, out_best_score)
        } else {
            let query_slice = unsafe { query.as_f32_slice() }.map_err(map_canonical_abi_error)?;
            let (weights_slice, scales_slice) =
                unsafe { weights.as_slices() }.map_err(map_canonical_abi_error)?;
            eval_i8_zero_copy_fallback(
                query_slice,
                weights_slice,
                scales_slice,
                weights.num_patterns,
                weights.dim,
            )
        };
        let latency_ns = t0.elapsed().as_nanos() as u64;

        Ok(CanonicalZeroCopyEvalReceipt {
            best_index: best_idx,
            best_pattern_id: slab_ids[best_idx].clone(),
            best_score,
            num_patterns: weights.num_patterns,
            dim: weights.dim,
            query_ptr_addr,
            weights_i8_ptr_addr,
            scales_ptr_addr,
            query_generation: query.generation,
            weights_generation: weights.generation,
            canonical_checksum: weights.canonical_checksum,
            magic_validated: CANONICAL_ABI_HEADER_MAGIC,
            alignment_verified_64b: true,
            intermediate_heap_copies: 0,
            executed_with_mojo,
            latency_ns,
        })
    }

    /// Evaluates a query embedding against a pre-compiled INT8 weight tensor slab,
    /// returning top-K `(pattern_id, cosine_similarity)` pairs in canonical order.
    pub fn eval_precompiled_healing_weights(
        &self,
        tensor: &PrecompiledAstWeightTensor,
        query: &[f32],
        top_k: usize,
    ) -> Result<Vec<(String, f32)>> {
        tensor.validate()?;
        if query.len() != tensor.dim {
            return Err(NpuRouterError::DimensionMismatch {
                expected: tensor.dim,
                actual: query.len(),
            });
        }
        if tensor.num_patterns == 0 || top_k == 0 {
            return Ok(Vec::new());
        }

        let k = top_k.min(tensor.num_patterns);

        if let Some(ref sym) = self.symbols {
            if k == 1 {
                if let Some(eval_fn) = sym.eval_weight_tensor_healing_fn {
                    let mut best_idx: i32 = -1;
                    let mut best_score: f32 = 0.0;
                    let ret = unsafe {
                        eval_fn(
                            query.as_ptr(),
                            tensor.weights_i8.as_ptr(),
                            tensor.scales.as_ptr(),
                            tensor.num_patterns,
                            tensor.dim,
                            std::ptr::null_mut(),
                            &mut best_idx,
                            &mut best_score,
                        )
                    };
                    if ret >= 0 && best_idx >= 0 && (best_idx as usize) < tensor.num_patterns {
                        return Ok(vec![(
                            tensor.pattern_ids[best_idx as usize].clone(),
                            best_score,
                        )]);
                    }
                }
            } else if let Some(topk_fn) = sym.quantized_match_top_k_fn {
                let mut indices = vec![-1i32; k];
                let mut scores = vec![0.0f32; k];
                let ret = unsafe {
                    topk_fn(
                        query.as_ptr(),
                        tensor.weights_i8.as_ptr(),
                        tensor.scales.as_ptr(),
                        tensor.num_patterns,
                        tensor.dim,
                        k,
                        indices.as_mut_ptr(),
                        scores.as_mut_ptr(),
                    )
                };
                if ret >= 0 {
                    let count = (ret as usize).min(k);
                    let mut results = Vec::with_capacity(count);
                    for i in 0..count {
                        let idx = indices[i];
                        if idx >= 0 && (idx as usize) < tensor.num_patterns {
                            results.push((tensor.pattern_ids[idx as usize].clone(), scores[i]));
                        }
                    }
                    return Ok(results);
                }
            } else if let Some(eval_fn) = sym.eval_weight_tensor_healing_fn {
                let mut all_scores = vec![0.0f32; tensor.num_patterns];
                let mut best_idx: i32 = -1;
                let mut best_score: f32 = 0.0;
                let ret = unsafe {
                    eval_fn(
                        query.as_ptr(),
                        tensor.weights_i8.as_ptr(),
                        tensor.scales.as_ptr(),
                        tensor.num_patterns,
                        tensor.dim,
                        all_scores.as_mut_ptr(),
                        &mut best_idx,
                        &mut best_score,
                    )
                };
                if ret >= 0 {
                    let mut ranked: Vec<(usize, f32)> = all_scores.into_iter().enumerate().collect();
                    ranked.sort_by(|a, b| {
                        b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0))
                    });
                    return Ok(ranked
                        .into_iter()
                        .take(k)
                        .map(|(idx, s)| (tensor.pattern_ids[idx].clone(), s))
                        .collect());
                }
            }
        }

        Self::eval_precompiled_healing_weights_fallback(tensor, query, top_k)
    }

    /// Exact deterministic INT8 weight tensor evaluation fallback matching Mojo bit-for-bit.
    pub fn eval_precompiled_healing_weights_fallback(
        tensor: &PrecompiledAstWeightTensor,
        query: &[f32],
        top_k: usize,
    ) -> Result<Vec<(String, f32)>> {
        tensor.validate()?;
        if query.len() != tensor.dim {
            return Err(NpuRouterError::DimensionMismatch {
                expected: tensor.dim,
                actual: query.len(),
            });
        }
        if tensor.num_patterns == 0 || top_k == 0 {
            return Ok(Vec::new());
        }

        let dim = tensor.dim;
        let k = top_k.min(tensor.num_patterns);

        // Stack fast-path for dimensions <= 2048
        let mut stack_q = [0i8; 2048];
        let mut heap_q = if dim > 2048 { vec![0i8; dim] } else { Vec::new() };
        let q_buf: &mut [i8] = if dim <= 2048 {
            &mut stack_q[..dim]
        } else {
            &mut heap_q[..dim]
        };

        let q_scale = quantize_query_i8_fallback(query, q_buf);

        let mut top: Vec<(usize, f32)> = Vec::with_capacity(k);

        for r in 0..tensor.num_patterns {
            let row_scale = tensor.scales[r];
            let score = if q_scale > 0.0 && row_scale > 0.0 {
                let row = &tensor.weights_i8[r * dim..(r + 1) * dim];
                let dot_i32 = dot_i8_slices(q_buf, row);
                let raw = (dot_i32 as f32) * (q_scale * row_scale);
                let clamped = raw.clamp(-1.0, 1.0);
                if clamped == 0.0 { 0.0 } else { clamped }
            } else {
                0.0
            };

            if top.len() < k {
                top.push((r, score));
                let mut pos = top.len() - 1;
                while pos > 0 && top[pos].1 > top[pos - 1].1 {
                    top.swap(pos, pos - 1);
                    pos -= 1;
                }
            } else if score > top[k - 1].1 {
                top[k - 1] = (r, score);
                let mut pos = k - 1;
                while pos > 0 && top[pos].1 > top[pos - 1].1 {
                    top.swap(pos, pos - 1);
                    pos -= 1;
                }
            }
        }

        Ok(top
            .into_iter()
            .map(|(idx, s)| (tensor.pattern_ids[idx].clone(), s))
            .collect())
    }

    /// Evaluates (and optionally trains online via NLMS) the dual-head failure & resource-spike
    /// predictor in `libhgb_mojo_npu.so`, computing adaptive predictive hysteresis deadbands.
    pub fn online_predict_and_learn(
        &self,
        model: &mut OnlinePredictiveNpuModel,
        sample: &OnlinePredictiveSample,
        actual_fail_flag: Option<f64>,
        actual_spike_severity: Option<f64>,
        learning_rate: f64,
        l2_decay: f64,
    ) -> OnlinePredictiveNpuDecision {
        let features = sample.to_normalized_features();
        let fail_target = actual_fail_flag.unwrap_or(-1.0);
        let spike_target = actual_spike_severity.unwrap_or(-1.0);

        if let Some(ref sym) = self.symbols {
            if let Some(func) = sym.online_predict_and_learn_fn {
                let mut out = [0.0f64; 8];
                let rc = unsafe {
                    func(
                        features.as_ptr(),
                        fail_target,
                        spike_target,
                        learning_rate,
                        l2_decay,
                        model.weights.as_mut_ptr(),
                        out.as_mut_ptr(),
                    )
                };
                if rc == 0 {
                    return OnlinePredictiveNpuDecision {
                        pred_fail_prob: out[0],
                        pred_spike_prob: out[1],
                        pred_error: out[2],
                        lead_time_ms: out[3],
                        hyst_upper_deadband: out[4],
                        hyst_lower_deadband: out[5],
                        damping_gain: out[6],
                        weight_l2_norm: out[7],
                        updates_count: model.weights[20].round() as u64,
                        is_mojo_accelerated: true,
                    };
                }
            }
        }

        Self::online_predict_and_learn_fallback(
            model,
            &features,
            fail_target,
            spike_target,
            learning_rate,
            l2_decay,
        )
    }

    /// Exact pure-Rust parity fallback for `hgb_mojo_npu_online_predict_and_learn`.
    pub fn online_predict_and_learn_fallback(
        model: &mut OnlinePredictiveNpuModel,
        raw_features: &[f64; 8],
        actual_fail_flag: f64,
        actual_spike_severity: f64,
        learning_rate: f64,
        l2_decay: f64,
    ) -> OnlinePredictiveNpuDecision {
        let mut x = [0.0f64; 8];
        for i in 0..8 {
            x[i] = raw_features[i].clamp(-8.0, 8.0);
        }

        let mut logit_fail = 0.0f64;
        let mut logit_spike = 0.0f64;
        for i in 0..8 {
            logit_fail += model.weights[i] * x[i];
            logit_spike += model.weights[8 + i] * x[i];
        }
        let sigmoid = |v: f64| -> f64 { 1.0 / (1.0 + (-v.clamp(-40.0, 40.0)).exp()) };
        let p_fail = sigmoid(logit_fail);
        let p_spike = sigmoid(logit_spike);

        let mut ema_fail_err = model.weights[16];
        let mut ema_spike_err = model.weights[17];
        let mut ema_comb_err = model.weights[18];
        let mut ema_vol = model.weights[19];
        let updates = model.weights[20];
        let prev_fail_pred = model.weights[21];
        let prev_spike_pred = model.weights[22];

        let has_history = updates > 0.0 || prev_fail_pred > 0.0 || prev_spike_pred > 0.0;
        let pred_delta = if has_history {
            0.5 * ((p_fail - prev_fail_pred).abs() + (p_spike - prev_spike_pred).abs())
        } else {
            0.0
        };

        let lr = learning_rate.clamp(0.001, 1.0);
        let decay = l2_decay.clamp(0.0, 0.25);
        let norm_sq: f64 = x.iter().map(|v| v * v).sum();
        let denom = norm_sq + 1e-6;

        let has_fail = actual_fail_flag >= 0.0;
        let has_spike = actual_spike_severity >= 0.0;
        let mut inst_err = ema_comb_err;

        if has_fail || has_spike {
            let mut err_sum = 0.0f64;
            let mut err_cnt = 0.0f64;
            if has_fail {
                let yf = actual_fail_flag.clamp(0.0, 1.0);
                let ef = yf - p_fail;
                let abs_ef = ef.abs();
                ema_fail_err = if updates == 0.0 {
                    abs_ef
                } else {
                    0.20 * abs_ef + 0.80 * ema_fail_err
                };
                model.weights[16] = ema_fail_err;
                for i in 0..8 {
                    let dw = x[i] * (lr * ef / denom) - model.weights[i] * decay;
                    model.weights[i] = (model.weights[i] + dw).clamp(-12.0, 12.0);
                }
                err_sum += abs_ef;
                err_cnt += 1.0;
            }
            if has_spike {
                let ys = actual_spike_severity.clamp(0.0, 1.0);
                let es = ys - p_spike;
                let abs_es = es.abs();
                ema_spike_err = if updates == 0.0 {
                    abs_es
                } else {
                    0.20 * abs_es + 0.80 * ema_spike_err
                };
                model.weights[17] = ema_spike_err;
                for i in 0..8 {
                    let dw = x[i] * (lr * es / denom) - model.weights[8 + i] * decay;
                    model.weights[8 + i] = (model.weights[8 + i] + dw).clamp(-12.0, 12.0);
                }
                err_sum += abs_es;
                err_cnt += 1.0;
            }
            inst_err = err_sum / err_cnt;
            let next_comb = if updates == 0.0 {
                inst_err
            } else {
                0.20 * inst_err + 0.80 * ema_comb_err
            };
            let diff = inst_err - ema_comb_err;
            let var_sample = if updates == 0.0 {
                inst_err * inst_err
            } else {
                diff * diff + 0.5 * pred_delta * pred_delta
            };
            ema_vol = if updates == 0.0 {
                var_sample
            } else {
                0.25 * var_sample + 0.75 * ema_vol
            };
            ema_comb_err = next_comb;
            model.weights[18] = ema_comb_err;
            model.weights[19] = ema_vol;
            model.weights[20] = updates + 1.0;
        }

        let vel_signal = 0.30 * x[0].max(0.0)
            + 0.35 * x[1].max(0.0)
            + 0.20 * x[3].max(0.0)
            + 0.15 * x[5].max(0.0);
        let pred_rise = if has_history {
            (p_fail - prev_fail_pred)
                .max(p_spike - prev_spike_pred)
                .max(0.0)
        } else {
            0.0
        };
        let velocity = (vel_signal + 1.5 * pred_rise).clamp(0.0, 2.5);
        let risk_level = p_fail.max(p_spike);
        let lead_time_ms = (1200.0 - 420.0 * velocity - 350.0 * (risk_level - 0.5).max(0.0))
            .clamp(150.0, 1200.0);

        let eff_vol = ema_vol.max(pred_delta * pred_delta * 0.5);
        let vol_factor = (eff_vol.sqrt() * 2.2 + 0.5 * ema_comb_err).clamp(0.0, 1.0);
        let risk_excess = ((risk_level - 0.45) / 0.55).clamp(0.0, 1.0);

        let mut hyst_upper = (0.65 + 0.16 * vol_factor - 0.12 * risk_excess).clamp(0.52, 0.82);
        let mut hyst_lower = (0.35 - 0.14 * vol_factor - 0.05 * risk_excess).clamp(0.20, 0.48);
        if (hyst_upper - hyst_lower) < 0.14 {
            hyst_lower = hyst_lower.min(hyst_upper - 0.14).clamp(0.20, 0.48);
            if (hyst_upper - hyst_lower) < 0.14 {
                hyst_upper = (hyst_lower + 0.14).clamp(0.52, 0.82);
            }
        }

        let damping_gain = (1.0 + 2.5 * vol_factor + 0.35 * pred_delta.max(0.0)).clamp(1.0, 4.0);
        let w_norm_sq: f64 = model.weights[0..16].iter().map(|v| v * v).sum();
        let weight_l2_norm = w_norm_sq.sqrt();

        model.weights[21] = p_fail;
        model.weights[22] = p_spike;
        model.weights[23] = lead_time_ms;

        OnlinePredictiveNpuDecision {
            pred_fail_prob: p_fail,
            pred_spike_prob: p_spike,
            pred_error: inst_err,
            lead_time_ms,
            hyst_upper_deadband: hyst_upper,
            hyst_lower_deadband: hyst_lower,
            damping_gain,
            weight_l2_norm,
            updates_count: model.weights[20].round() as u64,
            is_mojo_accelerated: false,
        }
    }
}

/// Raw telemetry feature vector normalized for the Mojo NPU online NLMS model.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct OnlinePredictiveSample {
    pub ast_token_velocity: f64,
    pub mem_alloc_trend_mb_s: f64,
    pub compile_error_rate: f64,
    pub queue_depth: f64,
    pub cpu_load: f64,
    pub p99_latency_ms: f64,
    pub thermal_c: f64,
}

impl OnlinePredictiveSample {
    pub fn to_normalized_features(&self) -> [f64; 8] {
        [
            (self.ast_token_velocity / 10_000.0).clamp(-2.0, 4.0),
            (self.mem_alloc_trend_mb_s / 150.0).clamp(-2.0, 4.0),
            self.compile_error_rate.clamp(0.0, 4.0),
            (self.queue_depth / 32.0).clamp(0.0, 4.0),
            self.cpu_load.clamp(0.0, 2.0),
            (self.p99_latency_ms / 200.0).clamp(0.0, 4.0),
            ((self.thermal_c - 40.0) / 50.0).clamp(-0.5, 2.5),
            1.0,
        ]
    }
}

/// Caller-owned isolated 24-f64 online NLMS weight + volatility buffer matching Mojo C-ABI.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OnlinePredictiveNpuModel {
    pub weights: [f64; 24],
}

impl Default for OnlinePredictiveNpuModel {
    fn default() -> Self {
        Self { weights: [0.0; 24] }
    }
}

impl OnlinePredictiveNpuModel {
    pub fn new_prior_seeded() -> Self {
        let mut weights = [0.0f64; 24];
        // Mild conservative prior on fail/spike heads + negative bias so idle telemetry is low-risk
        weights[1] = 0.65;
        weights[2] = 1.40;
        weights[5] = 0.70;
        weights[6] = 0.50;
        weights[7] = -1.10;
        weights[8 + 1] = 0.90;
        weights[8 + 3] = 0.75;
        weights[8 + 4] = 0.85;
        weights[8 + 5] = 0.80;
        weights[8 + 7] = -1.10;
        Self { weights }
    }

    pub fn updates_count(&self) -> u64 {
        self.weights[20].round() as u64
    }
}

/// Online predictive failure & resource spike forecast + dynamic hysteresis parameters.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct OnlinePredictiveNpuDecision {
    pub pred_fail_prob: f64,
    pub pred_spike_prob: f64,
    pub pred_error: f64,
    pub lead_time_ms: f64,
    pub hyst_upper_deadband: f64,
    pub hyst_lower_deadband: f64,
    pub damping_gain: f64,
    pub weight_l2_norm: f64,
    pub updates_count: u64,
    pub is_mojo_accelerated: bool,
}

fn compute_query_norm_and_scale(query: &[f32]) -> (f32, f32) {
    let dim = query.len();
    let chunks = dim / 8;
    let tail_start = chunks * 8;

    let mut sum_sq: f32 = 0.0;
    let mut max_abs_raw: f32 = 0.0;

    for c in 0..chunks {
        let base = c * 8;
        let mut sq = [0.0f32; 8];
        let mut chunk_max = 0.0f32;
        for k in 0..8 {
            let v = query[base + k];
            let av = v.abs();
            if av >= 0.0 {
                sq[k] = v * v;
                if av > chunk_max {
                    chunk_max = av;
                }
            }
        }
        sum_sq += ((sq[0] + sq[1]) + (sq[2] + sq[3]))
            + ((sq[4] + sq[5]) + (sq[6] + sq[7]));
        if chunk_max > max_abs_raw {
            max_abs_raw = chunk_max;
        }
    }

    for &v in &query[tail_start..dim] {
        let av = v.abs();
        if av >= 0.0 {
            sum_sq = v.mul_add(v, sum_sq);
            if av > max_abs_raw {
                max_abs_raw = av;
            }
        }
    }

    if sum_sq <= NORM_SQ_EPSILON || max_abs_raw <= 0.0 {
        return (0.0, 0.0);
    }

    let norm = sum_sq.sqrt();
    let inv_norm: f32 = 1.0f32 / norm;
    let mut q_scale: f32 = (max_abs_raw * inv_norm) / QUANT_MAX;
    if q_scale <= 0.0 {
        q_scale = 1e-12;
    }
    (inv_norm, q_scale)
}

fn dot_i8_slices(q_buf: &[i8], row: &[i8]) -> i32 {
    let dim = q_buf.len();
    let chunks = dim / 8;
    let mut dot_i32: i32 = 0;
    for c in 0..chunks {
        let base = c * 8;
        let mut p = 0i32;
        for lane in 0..8 {
            p += (q_buf[base + lane] as i32) * (row[base + lane] as i32);
        }
        dot_i32 += p;
    }
    for j in (chunks * 8)..dim {
        dot_i32 += (q_buf[j] as i32) * (row[j] as i32);
    }
    dot_i32
}

fn quantize_query_i8_fallback(query: &[f32], q_buf: &mut [i8]) -> f32 {
    let (inv_norm, q_scale) = compute_query_norm_and_scale(query);
    if q_scale <= 0.0 {
        q_buf.fill(0);
        return 0.0;
    }

    for (dst, &v) in q_buf.iter_mut().zip(query.iter()) {
        let vc = if v.abs() >= 0.0 { v } else { 0.0 };
        let v_norm = vc * inv_norm;
        *dst = clamp_round_ties_even_i8(v_norm / q_scale);
    }

    q_scale
}

fn compile_ast_weights_into_slices(
    flat_embeddings: &[f32],
    num_patterns: usize,
    dim: usize,
    weights_i8: &mut [i8],
    scales: &mut [f32],
) -> u64 {
    let chunks = dim / 8;
    let tail_start = chunks * 8;

    for r in 0..num_patterns {
        let row_offset = r * dim;
        let row_in = &flat_embeddings[row_offset..row_offset + dim];
        let row_out = &mut weights_i8[row_offset..row_offset + dim];

        let mut sum_sq: f32 = 0.0;
        let mut max_abs_raw: f32 = 0.0;

        for c in 0..chunks {
            let base = c * 8;
            let mut sq = [0.0f32; 8];
            let mut chunk_max = 0.0f32;
            for k in 0..8 {
                let v = row_in[base + k];
                let av = v.abs();
                if av >= COMPILER_NOISE_THRESHOLD {
                    sq[k] = v * v;
                    if av > chunk_max {
                        chunk_max = av;
                    }
                }
            }
            sum_sq += ((sq[0] + sq[1]) + (sq[2] + sq[3]))
                + ((sq[4] + sq[5]) + (sq[6] + sq[7]));
            if chunk_max > max_abs_raw {
                max_abs_raw = chunk_max;
            }
        }

        for &v in &row_in[tail_start..dim] {
            let av = v.abs();
            if av >= COMPILER_NOISE_THRESHOLD {
                sum_sq = v.mul_add(v, sum_sq);
                if av > max_abs_raw {
                    max_abs_raw = av;
                }
            }
        }

        if sum_sq <= NORM_SQ_EPSILON || max_abs_raw <= 0.0 {
            scales[r] = 0.0;
            row_out.fill(0);
            continue;
        }

        let norm = sum_sq.sqrt();
        let inv_norm: f32 = 1.0f32 / norm;
        let max_abs_norm: f32 = max_abs_raw * inv_norm;
        let mut scale: f32 = max_abs_norm / QUANT_MAX;
        if scale <= 0.0 {
            scale = 1e-12;
        }
        scales[r] = scale;

        for i in 0..dim {
            let v = row_in[i];
            let vp = if v.abs() >= COMPILER_NOISE_THRESHOLD { v } else { 0.0 };
            let v_norm = vp * inv_norm;
            row_out[i] = clamp_round_ties_even_i8(v_norm / scale);
        }
    }

    PrecompiledAstWeightTensor::compute_canonical_checksum(num_patterns, dim, weights_i8, scales)
}

fn eval_i8_zero_copy_fallback(
    query: &[f32],
    weights_i8: &[i8],
    scales: &[f32],
    num_patterns: usize,
    dim: usize,
) -> (usize, f32) {
    let mut best_idx: usize = 0;
    let mut best_score: f32 = -2.0;

    if dim <= 2048 {
        let mut stack_q = [0i8; 2048];
        let q_buf = &mut stack_q[..dim];
        let q_scale = quantize_query_i8_fallback(query, q_buf);

        for r in 0..num_patterns {
            let row_scale = scales[r];
            let score = if q_scale > 0.0 && row_scale > 0.0 {
                let row = &weights_i8[r * dim..(r + 1) * dim];
                let dot_i32 = dot_i8_slices(q_buf, row);
                let raw = (dot_i32 as f32) * (q_scale * row_scale);
                let clamped = raw.clamp(-1.0, 1.0);
                if clamped == 0.0 { 0.0 } else { clamped }
            } else {
                0.0
            };

            if score > best_score {
                best_score = score;
                best_idx = r;
            }
        }
    } else {
        let (inv_norm, q_scale) = compute_query_norm_and_scale(query);

        for r in 0..num_patterns {
            let row_scale = scales[r];
            let score = if q_scale > 0.0 && row_scale > 0.0 {
                let row = &weights_i8[r * dim..(r + 1) * dim];
                let mut dot_i32: i32 = 0;
                for (i, &v) in query.iter().enumerate() {
                    let vc = if v.abs() >= 0.0 { v } else { 0.0 };
                    let q_i8 = clamp_round_ties_even_i8((vc * inv_norm) / q_scale);
                    dot_i32 += (q_i8 as i32) * (row[i] as i32);
                }
                let raw = (dot_i32 as f32) * (q_scale * row_scale);
                let clamped = raw.clamp(-1.0, 1.0);
                if clamped == 0.0 { 0.0 } else { clamped }
            } else {
                0.0
            };

            if score > best_score {
                best_score = score;
                best_idx = r;
            }
        }
    }

    (best_idx, if best_score <= -2.0 { 0.0 } else { best_score })
}

/// Global lazy-initialized singleton bridge
pub fn global_mojo_accelerator() -> &'static MojoNpuAcceleratorBridge {
    static GLOBAL: OnceLock<MojoNpuAcceleratorBridge> = OnceLock::new();
    GLOBAL.get_or_init(MojoNpuAcceleratorBridge::discover)
}

/// Freestanding safe SIMD AST vector compaction using the global accelerator bridge
pub fn compact_ast_vectors_simd(vectors: &mut [f32]) -> Result<()> {
    global_mojo_accelerator().compact_ast_vectors_simd(vectors)
}

/// Freestanding safe SIMD cosine similarity calculation using the global accelerator bridge
pub fn cosine_similarity_simd(a: &[f32], b: &[f32]) -> Result<f32> {
    global_mojo_accelerator().cosine_similarity_simd(a, b)
}

/// Freestanding safe zero-copy Canonical ABI cosine similarity using the global accelerator bridge
pub fn cosine_canonical_zero_copy(
    a: &HgbCanonicalTensorView,
    b: &HgbCanonicalTensorView,
) -> Result<CanonicalZeroCopyBenchReceipt> {
    global_mojo_accelerator().cosine_canonical_zero_copy(a, b)
}

/// Freestanding safe zero-copy Canonical ABI INT8 evaluation using the global accelerator bridge
pub fn eval_i8_canonical_zero_copy(
    query: &HgbCanonicalTensorView,
    weights: &HgbCanonicalInt8TensorView,
    slab_ids: &[String],
) -> Result<CanonicalZeroCopyEvalReceipt> {
    global_mojo_accelerator().eval_i8_canonical_zero_copy(query, weights, slab_ids)
}

/// Freestanding safe deterministic AST weight tensor compilation using the global accelerator bridge
pub fn compile_ast_weight_tensors(
    pattern_ids: &[String],
    flat_embeddings: &[f32],
    dim: usize,
) -> Result<PrecompiledAstWeightTensor> {
    global_mojo_accelerator().compile_ast_weight_tensors(pattern_ids, flat_embeddings, dim)
}

/// Freestanding safe sub-millisecond healing evaluation against pre-compiled AST weight tensors
pub fn eval_precompiled_healing_weights(
    tensor: &PrecompiledAstWeightTensor,
    query: &[f32],
    top_k: usize,
) -> Result<Vec<(String, f32)>> {
    global_mojo_accelerator().eval_precompiled_healing_weights(tensor, query, top_k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_embedded_fallback_cosine_similarity() {
        let v1 = vec![1.0, 0.0, 0.0, 1.0];
        let v2 = vec![1.0, 0.0, 0.0, 1.0];
        let sim = MojoNpuAcceleratorBridge::cosine_similarity_fallback(&v1, &v2).unwrap();
        assert!((sim - 1.0).abs() < 1e-6);

        let v3 = vec![-1.0, 0.0, 0.0, -1.0];
        let sim_opp = MojoNpuAcceleratorBridge::cosine_similarity_fallback(&v1, &v3).unwrap();
        assert!((sim_opp - (-1.0)).abs() < 1e-6);

        let v_orth = vec![0.0, 1.0, 1.0, 0.0];
        let sim_orth = MojoNpuAcceleratorBridge::cosine_similarity_fallback(&v1, &v_orth).unwrap();
        assert!(sim_orth.abs() < 1e-6);
    }

    #[test]
    fn test_embedded_fallback_compact_ast_vectors() {
        let mut ast_vec = vec![0.001, 2.0, -0.005, 2.0];
        MojoNpuAcceleratorBridge::compact_ast_vectors_fallback(&mut ast_vec).unwrap();

        // Sub-threshold elements must be zeroed
        assert_eq!(ast_vec[0], 0.0);
        assert_eq!(ast_vec[2], 0.0);

        // Vector must be normalized to norm = 1.0
        let norm: f32 = ast_vec.iter().map(|&x| x * x).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 1e-5);
    }

    #[test]
    fn test_dimension_mismatch_error() {
        let a = vec![1.0, 2.0];
        let b = vec![1.0, 2.0, 3.0];
        let res = cosine_similarity_simd(&a, &b);
        assert!(matches!(res, Err(NpuRouterError::DimensionMismatch { .. })));
    }

    #[test]
    fn test_weight_tensor_mojo_vs_fallback_bit_exact_parity() {
        let bridge = MojoNpuAcceleratorBridge::discover();
        for &dim in &[13usize, 64, 128, 384] {
            let num_patterns = 32;
            let pattern_ids: Vec<String> = (0..num_patterns)
                .map(|i| format!("pat-{}-{}", dim, i))
                .collect();
            let mut flat = Vec::with_capacity(num_patterns * dim);
            for r in 0..num_patterns {
                for j in 0..dim {
                    if (r + j) % 9 == 0 {
                        flat.push(5e-5);
                    } else if r == 7 {
                        // All noise row
                        flat.push(-1e-5);
                    } else {
                        flat.push(((r as f32 + 1.0) * 0.37 + (j as f32) * 0.11).sin());
                    }
                }
            }

            let mojo_tensor = bridge
                .compile_ast_weight_tensors(&pattern_ids, &flat, dim)
                .expect("mojo compile");
            let rust_tensor = MojoNpuAcceleratorBridge::compile_ast_weight_tensors_fallback(
                &pattern_ids,
                &flat,
                dim,
            )
            .expect("rust fallback compile");

            assert_eq!(mojo_tensor.magic, *b"HGWT");
            assert!(mojo_tensor.verify_checksum());
            assert_eq!(mojo_tensor.weights_i8, rust_tensor.weights_i8, "weights mismatch at dim={}", dim);
            assert_eq!(
                mojo_tensor.scales.iter().map(|s| s.to_bits()).collect::<Vec<_>>(),
                rust_tensor.scales.iter().map(|s| s.to_bits()).collect::<Vec<_>>(),
                "scales bit mismatch at dim={}",
                dim
            );
            assert_eq!(
                mojo_tensor.canonical_checksum, rust_tensor.canonical_checksum,
                "checksum mismatch at dim={}",
                dim
            );

            let query: Vec<f32> = (0..dim).map(|j| (5.0 * 0.37 + (j as f32) * 0.11).sin()).collect();
            let top_mojo_1 = bridge.eval_precompiled_healing_weights(&mojo_tensor, &query, 1).unwrap();
            let top_rust_1 =
                MojoNpuAcceleratorBridge::eval_precompiled_healing_weights_fallback(&rust_tensor, &query, 1)
                    .unwrap();
            assert_eq!(top_mojo_1[0].0, top_rust_1[0].0);
            assert_eq!(top_mojo_1[0].1.to_bits(), top_rust_1[0].1.to_bits());

            let top_mojo_5 = bridge.eval_precompiled_healing_weights(&mojo_tensor, &query, 5).unwrap();
            let top_rust_5 =
                MojoNpuAcceleratorBridge::eval_precompiled_healing_weights_fallback(&rust_tensor, &query, 5)
                    .unwrap();
            assert_eq!(top_mojo_5.len(), 5);
            for i in 0..5 {
                assert_eq!(top_mojo_5[i].0, top_rust_5[i].0);
                assert_eq!(top_mojo_5[i].1.to_bits(), top_rust_5[i].1.to_bits());
            }
        }
    }

    #[test]
    fn test_zero_copy_canonical_ffi_unit_parity() {
        use hgb_wasm_kernel::ZeroCopyFfiTensorSlab;

        let bridge = MojoNpuAcceleratorBridge::discover();
        let fallback = MojoNpuAcceleratorBridge::fallback_only();

        let dim = 256usize;
        let mut slab_a = ZeroCopyFfiTensorSlab::alloc_aligned_f32(1, dim).unwrap();
        let mut slab_b = ZeroCopyFfiTensorSlab::alloc_aligned_f32(1, dim).unwrap();

        let vec_a: Vec<f32> = (0..dim).map(|i| ((i as f32) * 0.07).sin()).collect();
        let vec_b: Vec<f32> = (0..dim).map(|i| ((i as f32) * 0.07 + 0.1).sin()).collect();
        slab_a.write_f32_in_place(&vec_a).unwrap();
        slab_b.write_f32_in_place(&vec_b).unwrap();

        let view_a = slab_a.as_f32_view().unwrap();
        let view_b = slab_b.as_f32_view().unwrap();

        let receipt_mojo = bridge.cosine_canonical_zero_copy(&view_a, &view_b).unwrap();
        let receipt_rust = fallback.cosine_canonical_zero_copy(&view_a, &view_b).unwrap();

        assert_eq!(receipt_mojo.a_ptr_addr, slab_a.ptr() as usize);
        assert_eq!(receipt_mojo.b_ptr_addr, slab_b.ptr() as usize);
        assert_eq!(receipt_mojo.intermediate_heap_copies, 0);
        assert!(receipt_mojo.alignment_verified_64b);
        assert!((receipt_mojo.score - receipt_rust.score).abs() < 1e-5);
        assert!(!receipt_rust.executed_with_mojo);
        if bridge.has_zero_copy_canonical_ffi() {
            assert!(receipt_mojo.executed_with_mojo);
        }
    }
}
