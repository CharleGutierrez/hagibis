//! # Hyper-Dimensional Vector (HDV) Associative Memory Engine (`hdv_memory`)
//!
//! Edge-native binary/bipolar hyperdimensional computing (HDC / VSA) associative memory
//! backed by Mojo SIMD bit-packed kernels (`libhgb_mojo_hdv.so`) with deterministic Rust
//! SWAR/POPCNT fallbacks:
//! - Configurable hypervector dimensionality in 64-bit words (default 2,048 bits = 32 words = 256 bytes).
//! - Deterministic BLAKE3 basis projection (`from_token`, `from_text_ngrams`).
//! - Algebraic role-filler binding (`XOR`), sequence permutation (`rotate`), and majority-vote bundling.
//! - Sub-microsecond Hamming associative similarity search eliminating external vector DB overhead on edge nodes.

use std::collections::HashMap;
use std::ffi::CString;
use std::sync::{Arc, OnceLock, RwLock};

use serde::{Deserialize, Serialize};

use hgb_core::error::{HgbError, Result};

/// Default hypervector bit-width: 2,048 bits (`32 x u64` = 256 bytes per concept).
pub const DEFAULT_HDV_WORDS: usize = 32;

type HdvXorBindFn = unsafe extern "C" fn(*const u64, *const u64, *mut u64, i32) -> i32;
type HdvPermuteShiftFn = unsafe extern "C" fn(*const u64, *mut u64, i32, i32) -> i32;
type HdvBundleMajorityFn = unsafe extern "C" fn(*const u64, i32, i32, *mut u64) -> i32;
type HdvAssociativeLookupFn = unsafe extern "C" fn(
    *const u64,
    *const u64,
    i32,
    i32,
    *mut i32,
    *mut f32,
    *mut f32,
) -> i32;

struct HdvMojoFfiTable {
    xor_bind: Option<HdvXorBindFn>,
    permute_shift: Option<HdvPermuteShiftFn>,
    bundle_majority: Option<HdvBundleMajorityFn>,
    associative_lookup: Option<HdvAssociativeLookupFn>,
}

unsafe impl Send for HdvMojoFfiTable {}
unsafe impl Sync for HdvMojoFfiTable {}

static HDV_FFI: OnceLock<HdvMojoFfiTable> = OnceLock::new();

fn hdv_ffi() -> &'static HdvMojoFfiTable {
    HDV_FFI.get_or_init(|| {
        let candidates = [
            "/home/toshiba/.local/lib/libhgb_mojo_hdv.so",
            "/var/tmp/hagibis-lexar-target/release/libhgb_mojo_hdv.so",
            "/var/tmp/hagibis-target/release/libhgb_mojo_hdv.so",
            "/home/toshiba/hagibis/target/release/libhgb_mojo_hdv.so",
            "target/release/libhgb_mojo_hdv.so",
            "libhgb_mojo_hdv.so",
        ];
        let mut table = HdvMojoFfiTable {
            xor_bind: None,
            permute_shift: None,
            bundle_majority: None,
            associative_lookup: None,
        };
        for path in candidates {
            let Ok(c_path) = CString::new(path) else {
                continue;
            };
            // SAFETY: Standard dlopen of optional Mojo SIMD shared library.
            let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
            if handle.is_null() {
                continue;
            }
            unsafe {
                let s1 = CString::new("hgb_mojo_hdv_xor_bind").unwrap();
                let s2 = CString::new("hgb_mojo_hdv_permute_shift").unwrap();
                let s3 = CString::new("hgb_mojo_hdv_bundle_majority").unwrap();
                let s4 = CString::new("hgb_mojo_hdv_associative_lookup").unwrap();
                let p1 = libc::dlsym(handle, s1.as_ptr());
                let p2 = libc::dlsym(handle, s2.as_ptr());
                let p3 = libc::dlsym(handle, s3.as_ptr());
                let p4 = libc::dlsym(handle, s4.as_ptr());
                if !p1.is_null() && !p2.is_null() && !p3.is_null() && !p4.is_null() {
                    table.xor_bind = Some(std::mem::transmute(p1));
                    table.permute_shift = Some(std::mem::transmute(p2));
                    table.bundle_majority = Some(std::mem::transmute(p3));
                    table.associative_lookup = Some(std::mem::transmute(p4));
                    break;
                }
            }
        }
        table
    })
}

/// Bit-packed dense binary hypervector (`n_words * 64` bits).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HyperVector {
    pub words: Vec<u64>,
}

impl HyperVector {
    pub fn zeros(n_words: usize) -> Self {
        Self {
            words: vec![0u64; n_words.max(1)],
        }
    }

    pub fn from_words(words: Vec<u64>) -> Result<Self> {
        if words.is_empty() {
            return Err(HgbError::InvalidInput("HyperVector cannot be empty".into()));
        }
        Ok(Self { words })
    }

    /// Deterministically projects any symbolic token to a quasi-orthogonal hypervector via BLAKE3 XOF.
    pub fn from_token(token: &str, n_words: usize) -> Self {
        let nw = n_words.max(1);
        let mut out = vec![0u64; nw];
        let mut xof = blake3::Hasher::new();
        xof.update(b"hagibis-hdv-v1:");
        xof.update(token.as_bytes());
        let mut reader = xof.finalize_xof();
        let mut bytes = vec![0u8; nw * 8];
        reader.fill(&mut bytes);
        for (idx, chunk) in bytes.chunks_exact(8).enumerate() {
            out[idx] = u64::from_le_bytes(chunk.try_into().unwrap());
        }
        Self { words: out }
    }

    /// Encodes arbitrary text by sequence-permuting character/word tokens and bundling with majority vote.
    pub fn from_text(text: &str, n_words: usize) -> Result<Self> {
        let nw = n_words.max(1);
        let tokens: Vec<&str> = text.split_whitespace().collect();
        if tokens.is_empty() {
            return Ok(Self::from_token(text, nw));
        }
        let mut shifted_vecs = Vec::with_capacity(tokens.len());
        for (pos, tok) in tokens.iter().enumerate() {
            let base = Self::from_token(tok, nw);
            let perm = base.permute((pos as i32) * 7)?;
            shifted_vecs.push(perm);
        }
        Self::bundle(&shifted_vecs)
    }

    /// Projects a dense `f32` embedding deterministically into binary hypervector space.
    pub fn from_f32_embedding(vec: &[f32], n_words: usize) -> Result<Self> {
        if vec.is_empty() {
            return Err(HgbError::InvalidInput("Empty f32 embedding".into()));
        }
        let nw = n_words.max(1);
        let total_bits = nw * 64;
        let mut out = vec![0u64; nw];
        for bit_idx in 0..total_bits {
            let d = (bit_idx * 131 + 17) % vec.len();
            let d2 = (bit_idx * 257 + 53) % vec.len();
            let sign_val = vec[d] - vec[d2] * 0.5 + ((bit_idx % 3) as f32 - 1.0) * 1e-6;
            if sign_val >= 0.0 {
                out[bit_idx / 64] |= 1u64 << (bit_idx % 64);
            }
        }
        Ok(Self { words: out })
    }

    pub fn n_words(&self) -> usize {
        self.words.len()
    }

    pub fn bit_len(&self) -> usize {
        self.words.len() * 64
    }

    /// Algebraic XOR role-filler binding (`self ^ other`), Mojo SIMD accelerated when available.
    pub fn xor_bind(&self, other: &Self) -> Result<Self> {
        if self.words.len() != other.words.len() {
            return Err(HgbError::InvalidInput(format!(
                "HyperVector dimension mismatch: {} vs {}",
                self.words.len(),
                other.words.len()
            )));
        }
        let nw = self.words.len();
        let mut out = vec![0u64; nw];
        if let Some(f) = hdv_ffi().xor_bind {
            let rc = unsafe { f(self.words.as_ptr(), other.words.as_ptr(), out.as_mut_ptr(), nw as i32) };
            if rc == 0 {
                return Ok(Self { words: out });
            }
        }
        for i in 0..nw {
            out[i] = self.words[i] ^ other.words[i];
        }
        Ok(Self { words: out })
    }

    /// Circular bit-rotation encoding relative sequence/AST tree position.
    pub fn permute(&self, shift_bits: i32) -> Result<Self> {
        let nw = self.words.len();
        let mut out = vec![0u64; nw];
        if let Some(f) = hdv_ffi().permute_shift {
            let rc = unsafe { f(self.words.as_ptr(), out.as_mut_ptr(), nw as i32, shift_bits) };
            if rc == 0 {
                return Ok(Self { words: out });
            }
        }
        let total_bits = (nw * 64) as isize;
        let mut s = (shift_bits as isize) % total_bits;
        if s < 0 {
            s += total_bits;
        }
        let s = s as usize;
        if s == 0 {
            return Ok(self.clone());
        }
        let ws = s / 64;
        let bs = s % 64;
        for i in 0..nw {
            let src0 = (i + nw - ws) % nw;
            out[i] = if bs == 0 {
                self.words[src0]
            } else {
                let src1 = (src0 + nw - 1) % nw;
                (self.words[src0] << bs) | (self.words[src1] >> (64 - bs))
            };
        }
        Ok(Self { words: out })
    }

    /// Bitwise majority-vote bundling into a single compressed binary superposition.
    pub fn bundle(vectors: &[Self]) -> Result<Self> {
        if vectors.is_empty() {
            return Err(HgbError::InvalidInput("Cannot bundle zero hypervectors".into()));
        }
        let nw = vectors[0].words.len();
        if vectors.iter().any(|v| v.words.len() != nw) {
            return Err(HgbError::InvalidInput("HyperVector dimension mismatch in bundle".into()));
        }
        let nv = vectors.len();
        let mut flat = Vec::with_capacity(nv * nw);
        for v in vectors {
            flat.extend_from_slice(&v.words);
        }
        let mut out = vec![0u64; nw];
        if let Some(f) = hdv_ffi().bundle_majority {
            let rc = unsafe { f(flat.as_ptr(), nv as i32, nw as i32, out.as_mut_ptr()) };
            if rc == 0 {
                return Ok(Self { words: out });
            }
        }
        let thresh = nv / 2;
        for w in 0..nw {
            let mut word = 0u64;
            for b in 0..64 {
                let mask = 1u64 << b;
                let ones = vectors.iter().filter(|v| (v.words[w] & mask) != 0).count();
                if ones > thresh || (nv.is_multiple_of(2) && ones == thresh && (w + b).is_multiple_of(2)) {
                    word |= mask;
                }
            }
            out[w] = word;
        }
        Ok(Self { words: out })
    }

    /// Hamming distance in differing bits `[0 .. bit_len]`.
    pub fn hamming_distance(&self, other: &Self) -> Result<u32> {
        if self.words.len() != other.words.len() {
            return Err(HgbError::InvalidInput("HyperVector dimension mismatch".into()));
        }
        Ok(self
            .words
            .iter()
            .zip(other.words.iter())
            .map(|(a, b)| (a ^ b).count_ones())
            .sum())
    }

    /// Cosine-equivalent bipolar similarity `1.0 - 2 * hamming / total_bits` in `[-1.0, 1.0]`.
    pub fn similarity(&self, other: &Self) -> Result<f32> {
        let d = self.hamming_distance(other)?;
        let sim = 1.0 - (2.0 * (d as f32) / (self.bit_len() as f32));
        Ok(sim.clamp(-1.0, 1.0))
    }
}

/// Search match returned by `HdvAssociativeMemory::query`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HdvMatchResult {
    pub key: String,
    pub similarity: f32,
    pub metadata_json: Option<String>,
    pub mojo_accelerated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredHdvRecord {
    key: String,
    metadata_json: Option<String>,
}

/// Edge-native SIMD Hyper-Dimensional Associative Memory store backed by Mojo FFI.
pub struct HdvAssociativeMemory {
    n_words: usize,
    inner: Arc<RwLock<HdvMemState>>,
}

struct HdvMemState {
    records: Vec<StoredHdvRecord>,
    key_to_idx: HashMap<String, usize>,
    codebook_flat: Vec<u64>,
}

impl HdvAssociativeMemory {
    pub fn new(n_words: usize) -> Self {
        Self {
            n_words: n_words.max(1),
            inner: Arc::new(RwLock::new(HdvMemState {
                records: Vec::new(),
                key_to_idx: HashMap::new(),
                codebook_flat: Vec::new(),
            })),
        }
    }

    pub fn n_words(&self) -> usize {
        self.n_words
    }

    pub fn len(&self) -> usize {
        self.inner.read().map(|g| g.records.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn insert(&self, key: impl Into<String>, hv: &HyperVector, metadata_json: Option<String>) -> Result<()> {
        if hv.n_words() != self.n_words {
            return Err(HgbError::InvalidInput(format!(
                "Expected {} HDV words, got {}",
                self.n_words,
                hv.n_words()
            )));
        }
        let key = key.into();
        let mut guard = self
            .inner
            .write()
            .map_err(|_| HgbError::Storage("HDV lock poisoned".into()))?;
        if let Some(&idx) = guard.key_to_idx.get(&key) {
            let start = idx * self.n_words;
            guard.codebook_flat[start..start + self.n_words].copy_from_slice(&hv.words);
            guard.records[idx].metadata_json = metadata_json;
        } else {
            let idx = guard.records.len();
            guard.records.push(StoredHdvRecord {
                key: key.clone(),
                metadata_json,
            });
            guard.key_to_idx.insert(key, idx);
            guard.codebook_flat.extend_from_slice(&hv.words);
        }
        Ok(())
    }

    pub fn insert_text(&self, key: impl Into<String>, text: &str, metadata_json: Option<String>) -> Result<()> {
        let hv = HyperVector::from_text(text, self.n_words)?;
        self.insert(key, &hv, metadata_json)
    }

    /// Retrieves top-K nearest hypervectors using `libhgb_mojo_hdv.so` SIMD lookup.
    pub fn query(&self, query_hv: &HyperVector, top_k: usize) -> Result<Vec<HdvMatchResult>> {
        if query_hv.n_words() != self.n_words {
            return Err(HgbError::InvalidInput("Query HDV dimension mismatch".into()));
        }
        let guard = self
            .inner
            .read()
            .map_err(|_| HgbError::Storage("HDV lock poisoned".into()))?;
        let n_entries = guard.records.len();
        if n_entries == 0 || top_k == 0 {
            return Ok(Vec::new());
        }

        let mut sims = vec![0.0f32; n_entries];
        let mut best_idx = 0i32;
        let mut best_sim = 0.0f32;
        let mut mojo_used = false;

        if let Some(f) = hdv_ffi().associative_lookup {
            let rc = unsafe {
                f(
                    query_hv.words.as_ptr(),
                    guard.codebook_flat.as_ptr(),
                    n_entries as i32,
                    self.n_words as i32,
                    &mut best_idx,
                    &mut best_sim,
                    sims.as_mut_ptr(),
                )
            };
            if rc >= 0 {
                mojo_used = true;
            }
        }

        if !mojo_used {
            let total_bits = (self.n_words * 64) as f32;
            for (idx, row) in guard.codebook_flat.chunks_exact(self.n_words).enumerate() {
                let h: u32 = query_hv
                    .words
                    .iter()
                    .zip(row.iter())
                    .map(|(a, b)| (a ^ b).count_ones())
                    .sum();
                sims[idx] = (1.0 - (2.0 * (h as f32) / total_bits)).clamp(-1.0, 1.0);
            }
        }

        let mut ranked: Vec<(usize, f32)> = sims.into_iter().enumerate().collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
        ranked.truncate(top_k);

        Ok(ranked
            .into_iter()
            .map(|(idx, similarity)| HdvMatchResult {
                key: guard.records[idx].key.clone(),
                similarity,
                metadata_json: guard.records[idx].metadata_json.clone(),
                mojo_accelerated: mojo_used,
            })
            .collect())
    }
}
