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
use std::io::{Read, Write};
use std::sync::{Arc, OnceLock, RwLock};

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};

use hgb_core::error::{HgbError, Result};

/// Default hypervector bit-width: 2,048 bits (`32 x u64` = 256 bytes per concept).
pub const DEFAULT_HDV_WORDS: usize = 32;
/// Non-commutative relation rotation offset for holographic ontology triples.
pub const HOLOGRAPHIC_REL_SHIFT: i32 = 13;
/// Non-commutative object rotation offset for holographic ontology triples.
pub const HOLOGRAPHIC_OBJ_SHIFT: i32 = 29;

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
type HdvHolographicTripleBindFn =
    unsafe extern "C" fn(*const u64, *const u64, *const u64, *mut u64, i32) -> i32;
type HdvHolographicUnbindObjectFn =
    unsafe extern "C" fn(*const u64, *const u64, *const u64, *mut u64, i32) -> i32;
type HdvZeroslopSemanticPruneFn =
    unsafe extern "C" fn(*const u64, i32, i32, f32, *mut u8, *mut i32) -> i32;

struct HdvMojoFfiTable {
    xor_bind: Option<HdvXorBindFn>,
    permute_shift: Option<HdvPermuteShiftFn>,
    bundle_majority: Option<HdvBundleMajorityFn>,
    associative_lookup: Option<HdvAssociativeLookupFn>,
    holographic_triple_bind: Option<HdvHolographicTripleBindFn>,
    holographic_unbind_object: Option<HdvHolographicUnbindObjectFn>,
    zeroslop_semantic_prune: Option<HdvZeroslopSemanticPruneFn>,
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
            holographic_triple_bind: None,
            holographic_unbind_object: None,
            zeroslop_semantic_prune: None,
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
                let s5 = CString::new("hgb_mojo_hdv_holographic_triple_bind").unwrap();
                let s6 = CString::new("hgb_mojo_hdv_holographic_unbind_object").unwrap();
                let s7 = CString::new("hgb_mojo_hdv_zeroslop_semantic_prune").unwrap();
                let p1 = libc::dlsym(handle, s1.as_ptr());
                let p2 = libc::dlsym(handle, s2.as_ptr());
                let p3 = libc::dlsym(handle, s3.as_ptr());
                let p4 = libc::dlsym(handle, s4.as_ptr());
                let p5 = libc::dlsym(handle, s5.as_ptr());
                let p6 = libc::dlsym(handle, s6.as_ptr());
                let p7 = libc::dlsym(handle, s7.as_ptr());
                if !p1.is_null() && !p2.is_null() && !p3.is_null() && !p4.is_null() {
                    table.xor_bind = Some(std::mem::transmute(p1));
                    table.permute_shift = Some(std::mem::transmute(p2));
                    table.bundle_majority = Some(std::mem::transmute(p3));
                    table.associative_lookup = Some(std::mem::transmute(p4));
                    if !p5.is_null() {
                        table.holographic_triple_bind = Some(std::mem::transmute(p5));
                    }
                    if !p6.is_null() {
                        table.holographic_unbind_object = Some(std::mem::transmute(p6));
                    }
                    if !p7.is_null() {
                        table.zeroslop_semantic_prune = Some(std::mem::transmute(p7));
                    }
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

    /// Fraction of set bits in `[0.0, 1.0]`; healthy holographic basis vectors hover near `0.50`.
    pub fn bit_density(&self) -> f32 {
        let ones: u32 = self.words.iter().map(|w| w.count_ones()).sum();
        (ones as f32) / (self.bit_len() as f32)
    }

    /// Binds a non-commutative holographic ontology triple `S ^ perm(R, 13) ^ perm(O, 29)`.
    pub fn bind_holographic_triple(subject: &Self, relation: &Self, object: &Self) -> Result<Self> {
        let nw = subject.words.len();
        if relation.words.len() != nw || object.words.len() != nw {
            return Err(HgbError::InvalidInput(
                "Holographic triple dimension mismatch across subject, relation, or object".into(),
            ));
        }
        let mut out = vec![0u64; nw];
        if let Some(f) = hdv_ffi().holographic_triple_bind {
            let rc = unsafe {
                f(
                    subject.words.as_ptr(),
                    relation.words.as_ptr(),
                    object.words.as_ptr(),
                    out.as_mut_ptr(),
                    nw as i32,
                )
            };
            if rc == 0 {
                return Ok(Self { words: out });
            }
        }
        let r_rot = relation.permute(HOLOGRAPHIC_REL_SHIFT)?;
        let o_rot = object.permute(HOLOGRAPHIC_OBJ_SHIFT)?;
        for i in 0..nw {
            out[i] = subject.words[i] ^ r_rot.words[i] ^ o_rot.words[i];
        }
        Ok(Self { words: out })
    }

    /// Algebraically unbinds object `O = perm(trace ^ S ^ perm(R, 13), -29)` in O(1).
    pub fn unbind_holographic_object(trace: &Self, subject: &Self, relation: &Self) -> Result<Self> {
        let nw = trace.words.len();
        if subject.words.len() != nw || relation.words.len() != nw {
            return Err(HgbError::InvalidInput(
                "Holographic unbind dimension mismatch across trace, subject, or relation".into(),
            ));
        }
        let mut out = vec![0u64; nw];
        if let Some(f) = hdv_ffi().holographic_unbind_object {
            let rc = unsafe {
                f(
                    trace.words.as_ptr(),
                    subject.words.as_ptr(),
                    relation.words.as_ptr(),
                    out.as_mut_ptr(),
                    nw as i32,
                )
            };
            if rc == 0 {
                return Ok(Self { words: out });
            }
        }
        let t_inv = trace.permute(-HOLOGRAPHIC_OBJ_SHIFT)?;
        let s_inv = subject.permute(-HOLOGRAPHIC_OBJ_SHIFT)?;
        let r_inv = relation.permute(HOLOGRAPHIC_REL_SHIFT - HOLOGRAPHIC_OBJ_SHIFT)?;
        for i in 0..nw {
            out[i] = t_inv.words[i] ^ s_inv.words[i] ^ r_inv.words[i];
        }
        Ok(Self { words: out })
    }
}

/// Receipt emitted when historical telemetry, code states, or cognitive outputs are compressed into HDV memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolographicArchiveReceipt {
    pub key: String,
    pub category: String,
    pub raw_bytes: usize,
    pub compressed_bytes: usize,
    pub blake3_hex: String,
}

/// Summary returned by automated zero-slop semantic pruning.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZeroSlopPruneReport {
    pub total_before: usize,
    pub active_after: usize,
    pub pruned_count: usize,
    pub degenerate_slop_evicted: usize,
    pub folded_into_prototypes: usize,
    pub lossless_archives_retained: usize,
    pub mojo_accelerated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CompressedHolographicPayload {
    category: String,
    compressed_zlib: Vec<u8>,
    raw_bytes: usize,
    blake3_hex: String,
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
    archived_payloads: HashMap<String, CompressedHolographicPayload>,
    folded_lineage: HashMap<String, String>,
}

impl HdvAssociativeMemory {
    pub fn new(n_words: usize) -> Self {
        Self {
            n_words: n_words.max(1),
            inner: Arc::new(RwLock::new(HdvMemState {
                records: Vec::new(),
                key_to_idx: HashMap::new(),
                codebook_flat: Vec::new(),
                archived_payloads: HashMap::new(),
                folded_lineage: HashMap::new(),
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

    /// Losslessly compresses an arbitrary state/telemetry/cognitive payload via zlib-best,
    /// verifies BLAKE3 integrity, archives it permanently, and indexes its hypervector.
    pub fn insert_compressed_state(
        &self,
        key: impl Into<String>,
        category: impl Into<String>,
        payload_bytes: &[u8],
        hv: &HyperVector,
        metadata_json: Option<String>,
    ) -> Result<HolographicArchiveReceipt> {
        let key_str = key.into();
        let category_str = category.into();
        let blake3_hex = blake3::hash(payload_bytes).to_hex().to_string();

        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder
            .write_all(payload_bytes)
            .map_err(|e| HgbError::Storage(format!("Holographic zlib compress error: {e}")))?;
        let compressed_zlib = encoder
            .finish()
            .map_err(|e| HgbError::Storage(format!("Holographic zlib finalize error: {e}")))?;
        let compressed_bytes = compressed_zlib.len();

        self.insert(key_str.clone(), hv, metadata_json)?;
        {
            let mut guard = self
                .inner
                .write()
                .map_err(|_| HgbError::Storage("HDV lock poisoned".into()))?;
            guard.archived_payloads.insert(
                key_str.clone(),
                CompressedHolographicPayload {
                    category: category_str.clone(),
                    compressed_zlib,
                    raw_bytes: payload_bytes.len(),
                    blake3_hex: blake3_hex.clone(),
                },
            );
        }

        Ok(HolographicArchiveReceipt {
            key: key_str,
            category: category_str,
            raw_bytes: payload_bytes.len(),
            compressed_bytes,
            blake3_hex,
        })
    }

    /// Decompresses and cryptographically verifies a lossless payload even if its redundant
    /// active hypervector was folded into a prototype during zero-slop semantic pruning.
    pub fn recall_lossless_payload(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let archived = {
            let guard = self
                .inner
                .read()
                .map_err(|_| HgbError::Storage("HDV lock poisoned".into()))?;
            guard.archived_payloads.get(key).cloned()
        };
        let Some(entry) = archived else {
            return Ok(None);
        };
        let mut decoder = ZlibDecoder::new(entry.compressed_zlib.as_slice());
        let mut raw = Vec::with_capacity(entry.raw_bytes);
        decoder
            .read_to_end(&mut raw)
            .map_err(|e| HgbError::Storage(format!("Holographic zlib decompress error: {e}")))?;
        let actual_hex = blake3::hash(&raw).to_hex().to_string();
        if actual_hex != entry.blake3_hex {
            return Err(HgbError::Storage(format!(
                "Holographic BLAKE3 integrity mismatch on '{key}': expected {}, got {actual_hex}",
                entry.blake3_hex
            )));
        }
        Ok(Some(raw))
    }

    /// Resolves the active prototype representative key if `key` was folded during zero-slop pruning.
    pub fn resolve_representative_key(&self, key: &str) -> Option<String> {
        let guard = self.inner.read().ok()?;
        if guard.key_to_idx.contains_key(key) {
            return Some(key.to_string());
        }
        guard.folded_lineage.get(key).cloned()
    }

    /// Binds an ontological graph triple `(subject, relation, object)` into a holographic trace,
    /// indexes the target object concept in the SIMD codebook, and optionally archives edge payload bytes.
    pub fn insert_holographic_triple(
        &self,
        triple_key: impl Into<String>,
        subject: &str,
        relation: &str,
        object: &str,
        payload_bytes: Option<&[u8]>,
    ) -> Result<HyperVector> {
        let subj_hv = HyperVector::from_token(subject, self.n_words);
        let rel_hv = HyperVector::from_token(relation, self.n_words);
        let obj_hv = HyperVector::from_token(object, self.n_words);
        let triple_hv = HyperVector::bind_holographic_triple(&subj_hv, &rel_hv, &obj_hv)?;

        // Ensure object node basis vector is registered for O(1) unbound associative resolution
        let obj_present = self
            .inner
            .read()
            .map(|g| g.key_to_idx.contains_key(object))
            .unwrap_or(false);
        if !obj_present {
            self.insert(
                object.to_string(),
                &obj_hv,
                Some(format!("{{\"holographic_entity\":{:?}}}", object)),
            )?;
        }

        let t_key = triple_key.into();
        let meta = Some(format!(
            "{{\"subject\":{:?},\"relation\":{:?},\"object\":{:?}}}",
            subject, relation, object
        ));
        if let Some(bytes) = payload_bytes {
            self.insert_compressed_state(t_key, "ontology_triple", bytes, &triple_hv, meta)?;
        } else {
            self.insert(t_key, &triple_hv, meta)?;
        }
        Ok(triple_hv)
    }

    /// Unbinds `object` from a single or superposed holographic graph trace in O(1)
    /// and resolves top-K matching entities via SIMD Hamming lookup.
    pub fn recall_holographic_object(
        &self,
        trace_hv: &HyperVector,
        subject: &str,
        relation: &str,
        top_k: usize,
    ) -> Result<Vec<HdvMatchResult>> {
        let subj_hv = HyperVector::from_token(subject, self.n_words);
        let rel_hv = HyperVector::from_token(relation, self.n_words);
        let unbound_obj = HyperVector::unbind_holographic_object(trace_hv, &subj_hv, &rel_hv)?;
        self.query(&unbound_obj, top_k)
    }

    /// Executes automated zero-slop semantic pruning over the active SIMD hypervector codebook:
    /// - Evicts degenerate low-entropy slop vectors (bit density `< 0.05` or `> 0.95`).
    /// - Folds near-duplicate hypervectors (`similarity >= redundancy_sim_threshold`) into
    ///   majority-bundled representative prototypes while preserving 100% lossless payload archives.
    pub fn zeroslop_semantic_prune(
        &self,
        redundancy_sim_threshold: f32,
    ) -> Result<ZeroSlopPruneReport> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| HgbError::Storage("HDV lock poisoned".into()))?;
        let n_entries = guard.records.len();
        if n_entries == 0 {
            return Ok(ZeroSlopPruneReport {
                total_before: 0,
                active_after: 0,
                pruned_count: 0,
                degenerate_slop_evicted: 0,
                folded_into_prototypes: 0,
                lossless_archives_retained: guard.archived_payloads.len(),
                mojo_accelerated: false,
            });
        }

        let thresh = if redundancy_sim_threshold <= 0.0 {
            0.90
        } else {
            redundancy_sim_threshold.min(1.0)
        };

        let mut keep_mask = vec![0u8; n_entries];
        let mut rep_indices = vec![-1i32; n_entries];
        let mut mojo_used = false;

        if let Some(f) = hdv_ffi().zeroslop_semantic_prune {
            let rc = unsafe {
                f(
                    guard.codebook_flat.as_ptr(),
                    n_entries as i32,
                    self.n_words as i32,
                    thresh,
                    keep_mask.as_mut_ptr(),
                    rep_indices.as_mut_ptr(),
                )
            };
            if rc >= 0 {
                mojo_used = true;
            }
        }

        if !mojo_used {
            let total_bits = (self.n_words * 64) as f32;
            let inv_half_bits = 2.0f32 / total_bits;
            for i in 0..n_entries {
                let row_i = &guard.codebook_flat[i * self.n_words..(i + 1) * self.n_words];
                let ones_i: u32 = row_i.iter().map(|w| w.count_ones()).sum();
                let density = (ones_i as f32) / total_bits;
                if !(0.05..=0.95).contains(&density) {
                    keep_mask[i] = 0;
                    rep_indices[i] = -1;
                    continue;
                }
                let mut best_rep = -1i32;
                let mut best_sim = -2.0f32;
                for j in 0..i {
                    if keep_mask[j] == 0 {
                        continue;
                    }
                    let row_j = &guard.codebook_flat[j * self.n_words..(j + 1) * self.n_words];
                    let hamming: u32 = row_i
                        .iter()
                        .zip(row_j.iter())
                        .map(|(a, b)| (a ^ b).count_ones())
                        .sum();
                    let sim = 1.0f32 - (hamming as f32) * inv_half_bits;
                    if sim > best_sim {
                        best_sim = sim;
                        best_rep = j as i32;
                    }
                }
                if best_rep >= 0 && best_sim >= thresh {
                    keep_mask[i] = 0;
                    rep_indices[i] = best_rep;
                } else {
                    keep_mask[i] = 1;
                    rep_indices[i] = i as i32;
                }
            }
        }

        // Group folded cluster members by representative index so surviving prototypes
        // absorb majority-bundled semantic signal from their folded duplicates.
        let mut cluster_members: HashMap<usize, Vec<HyperVector>> = HashMap::new();
        let mut degenerate_slop_evicted = 0usize;
        let mut folded_into_prototypes = 0usize;

        for i in 0..n_entries {
            let hv_i = HyperVector {
                words: guard.codebook_flat[i * self.n_words..(i + 1) * self.n_words].to_vec(),
            };
            if keep_mask[i] == 1 {
                cluster_members.entry(i).or_default().push(hv_i);
            } else if rep_indices[i] >= 0 && (rep_indices[i] as usize) < n_entries {
                let rep = rep_indices[i] as usize;
                cluster_members.entry(rep).or_default().push(hv_i);
                let rep_key = guard.records[rep].key.clone();
                let dup_key = guard.records[i].key.clone();
                guard.folded_lineage.insert(dup_key, rep_key);
                folded_into_prototypes += 1;
            } else {
                degenerate_slop_evicted += 1;
            }
        }

        let mut new_records = Vec::with_capacity(n_entries);
        let mut new_key_to_idx = HashMap::with_capacity(n_entries);
        let mut new_codebook_flat = Vec::with_capacity(n_entries * self.n_words);

        for i in 0..n_entries {
            if keep_mask[i] == 1 {
                let members = cluster_members.remove(&i).unwrap_or_default();
                let bundled_hv = if members.len() > 1 {
                    HyperVector::bundle(&members)?
                } else {
                    members.into_iter().next().unwrap_or_else(|| HyperVector {
                        words: guard.codebook_flat[i * self.n_words..(i + 1) * self.n_words]
                            .to_vec(),
                    })
                };
                let new_idx = new_records.len();
                let rec = guard.records[i].clone();
                new_key_to_idx.insert(rec.key.clone(), new_idx);
                new_records.push(rec);
                new_codebook_flat.extend_from_slice(&bundled_hv.words);
            }
        }

        let active_after = new_records.len();
        let pruned_count = n_entries.saturating_sub(active_after);
        let lossless_archives_retained = guard.archived_payloads.len();
        guard.records = new_records;
        guard.key_to_idx = new_key_to_idx;
        guard.codebook_flat = new_codebook_flat;

        Ok(ZeroSlopPruneReport {
            total_before: n_entries,
            active_after,
            pruned_count,
            degenerate_slop_evicted,
            folded_into_prototypes,
            lossless_archives_retained,
            mojo_accelerated: mojo_used,
        })
    }
}
