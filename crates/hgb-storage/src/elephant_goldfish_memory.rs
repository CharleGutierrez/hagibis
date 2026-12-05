//! # Integration 3: Elephant Goldfish — Infinite Memory & High-Fidelity Recall Buffer
//!
//! Two-tier associative episodic memory pairing a strictly capacity-bounded
//! volatile ring buffer (`GoldfishBuffer`, O(1) bounded RAM) with an infinite
//! persistent associative store (`ElephantStore`: SQLite WAL + FTS5 full-text BM25 +
//! zstd-compressed INT8 quantized vectors + `LanceDbVectorEngine` dense index).
//!
//! ## Architectural Guarantees
//! - **Strict Bounded Hot RAM**: `GoldfishBuffer` holds at most `hot_capacity`
//!   episodes in RAM (`hot_len() <= hot_capacity` invariant). Overflow automatically
//!   evicts the oldest episode into `ElephantStore`.
//! - **Fingerprint Deduplication**: Recurring compiler errors, chaos outcomes, or
//!   OTel spans share a canonical BLAKE3 fingerprint tracking `occurrence_count`,
//!   `first_seen_ms`, and `last_seen_ms` while preserving verified `patch_diff` /
//!   `mitigation` fixes across recurrences.
//! - **Compact Cold Persistence**: Vectors are quantized to symmetric INT8 (`HGQ8`)
//!   and compressed with `zstd` alongside `zstd`-compressed JSON payloads.
//! - **High-Fidelity Fused Recall**: `recall()` combines SQLite FTS5 BM25,
//!   LanceDB dense cosine + INT8 dequantized cosine similarity, and historical
//!   resolution boosts across both hot and consolidated tiers.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use hgb_core::error::{HgbError, Result};

use crate::lancedb_vector_engine::{
    cosine_similarity, DistanceMetric, LanceDbVectorEngine, SearchQuery, VectorRecord,
};

/// Default capacity of the volatile short-term `GoldfishBuffer` in RAM.
pub const DEFAULT_GOLDFISH_HOT_CAPACITY: usize = 64;

/// Default dense embedding vector dimensionality for Elephant Goldfish.
pub const DEFAULT_ELEPHANT_VECTOR_DIM: usize = 128;

/// Partition name used in `LanceDbVectorEngine` for consolidated episodes.
pub const ELEPHANT_LANCE_PARTITION: &str = "elephant_episodes";

/// Magic bytes for binary INT8 quantized vector payloads (`"HGQ8"`).
pub const QUANTIZED_VEC_MAGIC: [u8; 4] = *b"HGQ8";

/// Quantized binary header version.
pub const QUANTIZED_VEC_VERSION: u8 = 1;

/// Default zstd compression level for cold payloads & quantized vectors.
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;

const LANCE_COMPACT_INTERVAL: usize = 128;

// ============================================================================
// INT8 Quantization & Zstd Compression + Deterministic Embedding
// ============================================================================

/// Symmetric INT8 quantized vector representation (`val_f32 ~= (q - zero_point) * scale`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QuantizedInt8Vector {
    pub dim: usize,
    pub scale: f32,
    pub zero_point: i8,
    pub values: Vec<i8>,
}

/// Quantize a dense `f32` embedding into symmetric INT8 (`[-127, 127]`).
pub fn quantize_f32_to_int8(vector: &[f32]) -> QuantizedInt8Vector {
    let max_abs = vector
        .iter()
        .copied()
        .map(f32::abs)
        .fold(0.0f32, f32::max);
    let scale = if max_abs > 1e-12 {
        max_abs / 127.0
    } else {
        1.0
    };
    let inv_scale = 1.0 / scale;
    let values = vector
        .iter()
        .map(|&v| (v * inv_scale).round().clamp(-127.0, 127.0) as i8)
        .collect();
    QuantizedInt8Vector {
        dim: vector.len(),
        scale,
        zero_point: 0,
        values,
    }
}

/// Reconstruct an approximate `f32` embedding from a `QuantizedInt8Vector`.
pub fn dequantize_int8_to_f32(q: &QuantizedInt8Vector) -> Vec<f32> {
    let zp = q.zero_point as i32;
    q.values
        .iter()
        .map(|&v| ((v as i32) - zp) as f32 * q.scale)
        .collect()
}

/// Quantize an `f32` vector to INT8 (`HGQ8` header) and compress with `zstd`.
pub fn encode_quantized_vector_zstd(vector: &[f32], zstd_level: i32) -> Result<Vec<u8>> {
    let q = quantize_f32_to_int8(vector);
    let mut raw = Vec::with_capacity(14 + q.dim);
    raw.extend_from_slice(&QUANTIZED_VEC_MAGIC);
    raw.push(QUANTIZED_VEC_VERSION);
    raw.extend_from_slice(&(q.dim as u32).to_le_bytes());
    raw.extend_from_slice(&q.scale.to_le_bytes());
    raw.push(q.zero_point as u8);
    for &v in &q.values {
        raw.push(v as u8);
    }
    zstd::encode_all(&raw[..], zstd_level)
        .map_err(|e| HgbError::Storage(format!("zstd INT8 vector encode failed: {e}")))
}

/// Decompress a `zstd`-compressed `HGQ8` blob and dequantize back to `Vec<f32>`.
pub fn decode_quantized_vector_zstd(blob: &[u8]) -> Result<Vec<f32>> {
    let raw = zstd::decode_all(blob)
        .map_err(|e| HgbError::Storage(format!("zstd INT8 vector decode failed: {e}")))?;
    if raw.len() < 14 {
        return Err(HgbError::Storage(
            "Truncated HGQ8 quantized vector payload".to_string(),
        ));
    }
    if raw[0..4] != QUANTIZED_VEC_MAGIC {
        return Err(HgbError::Storage(
            "Invalid HGQ8 quantized vector magic".to_string(),
        ));
    }
    let version = raw[4];
    if version != QUANTIZED_VEC_VERSION {
        return Err(HgbError::Storage(format!(
            "Unsupported HGQ8 version: {version}"
        )));
    }
    let dim = u32::from_le_bytes([raw[5], raw[6], raw[7], raw[8]]) as usize;
    let scale = f32::from_le_bytes([raw[9], raw[10], raw[11], raw[12]]);
    let zero_point = raw[13] as i8;
    if raw.len() != 14 + dim {
        return Err(HgbError::Storage(format!(
            "HGQ8 length mismatch: expected {}, got {}",
            14 + dim,
            raw.len()
        )));
    }
    let values: Vec<i8> = raw[14..].iter().map(|&b| b as i8).collect();
    let q = QuantizedInt8Vector {
        dim,
        scale,
        zero_point,
        values,
    };
    Ok(dequantize_int8_to_f32(&q))
}

/// Deterministic normalized embedding generator via BLAKE3 token + bigram hashing.
pub fn compute_elephant_embedding(text: &str, dim: usize) -> Vec<f32> {
    if dim == 0 {
        return Vec::new();
    }
    let mut vec = vec![0.0f32; dim];
    let tokens: Vec<String> = tokenize_words(text);
    if tokens.is_empty() {
        return vec;
    }

    for (pos, tok) in tokens.iter().enumerate() {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"tok:");
        hasher.update(tok.as_bytes());
        let h = hasher.finalize();
        let bytes = h.as_bytes();
        for d in 0..dim {
            let b = bytes[d % bytes.len()] as f32;
            let sign = if (bytes[(d + 5) % bytes.len()] & 1) == 0 {
                1.0
            } else {
                -1.0
            };
            let decay = 1.0 / (1.0 + (pos as f32) * 0.005);
            vec[d] += (b / 255.0) * sign * decay;
        }

        if pos + 1 < tokens.len() {
            let mut bi = blake3::Hasher::new();
            bi.update(tok.as_bytes());
            bi.update(b"__");
            bi.update(tokens[pos + 1].as_bytes());
            let bh = bi.finalize();
            let bbytes = bh.as_bytes();
            let idx = u32::from_le_bytes([bbytes[0], bbytes[1], bbytes[2], bbytes[3]]) as usize % dim;
            let sign = if (bbytes[4] & 1) == 0 { 1.0 } else { -1.0 };
            vec[idx] += sign * 0.65;
        }
    }

    let norm_sq: f32 = vec.iter().map(|v| v * v).sum();
    if norm_sq > 1e-9 {
        let inv = 1.0 / norm_sq.sqrt();
        for v in &mut vec {
            *v *= inv;
        }
    }
    vec
}

fn tokenize_words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .map(|t| t.to_lowercase())
        .collect()
}

fn now_epoch_ms() -> u64 {
    chrono::Utc::now().timestamp_millis().max(0) as u64
}

// ============================================================================
// Domain Episode Models
// ============================================================================

/// Category of historical memory episode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EpisodeKind {
    CompilerError,
    ChaosOutcome,
    OtelEvent,
}

impl EpisodeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CompilerError => "compiler_error",
            Self::ChaosOutcome => "chaos_outcome",
            Self::OtelEvent => "otel_event",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "compiler_error" => Self::CompilerError,
            "chaos_outcome" => Self::ChaosOutcome,
            "otel_event" => Self::OtelEvent,
            _ => Self::CompilerError,
        }
    }
}

/// Structured historical compiler error + optional verified patch diff.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompilerErrorEpisode {
    pub diagnostic_code: String,
    pub crate_name: String,
    pub file_path: String,
    pub error_message: String,
    pub patch_diff: Option<String>,
    pub resolved: bool,
}

/// Structured chaos-testing scenario outcome + root cause & mitigation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChaosOutcomeEpisode {
    pub chaos_scenario: String,
    pub exit_code: i32,
    pub recovery_ms: u64,
    pub root_cause: String,
    pub mitigation: String,
}

/// OpenTelemetry trace/span telemetry frame.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OtelTelemetryEpisode {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub service_name: String,
    pub operation_name: String,
    pub status_code: String,
    pub latency_ms: f64,
    pub attributes: Value,
}

/// Payload variants stored inside `MemoryEpisode`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum EpisodePayload {
    CompilerError(CompilerErrorEpisode),
    ChaosOutcome(ChaosOutcomeEpisode),
    OtelEvent(OtelTelemetryEpisode),
}

/// Unified memory episode flowing from `GoldfishBuffer` into `ElephantStore`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MemoryEpisode {
    pub episode_id: String,
    pub fingerprint: String,
    pub kind: EpisodeKind,
    pub payload: EpisodePayload,
    pub timestamp_ms: u64,
    pub occurrence_count: u64,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub tags: Vec<String>,
    pub vector: Vec<f32>,
}

impl MemoryEpisode {
    pub fn from_compiler_error(
        error: CompilerErrorEpisode,
        timestamp_ms: Option<u64>,
        vector: Option<Vec<f32>>,
    ) -> Self {
        let ts = timestamp_ms.unwrap_or_else(now_epoch_ms);
        let fp = compute_compiler_fingerprint(&error);
        Self {
            episode_id: uuid::Uuid::new_v4().to_string(),
            fingerprint: fp,
            kind: EpisodeKind::CompilerError,
            payload: EpisodePayload::CompilerError(error),
            timestamp_ms: ts,
            occurrence_count: 1,
            first_seen_ms: ts,
            last_seen_ms: ts,
            tags: Vec::new(),
            vector: vector.unwrap_or_default(),
        }
    }

    pub fn from_chaos_outcome(
        outcome: ChaosOutcomeEpisode,
        timestamp_ms: Option<u64>,
        vector: Option<Vec<f32>>,
    ) -> Self {
        let ts = timestamp_ms.unwrap_or_else(now_epoch_ms);
        let fp = compute_chaos_fingerprint(&outcome);
        Self {
            episode_id: uuid::Uuid::new_v4().to_string(),
            fingerprint: fp,
            kind: EpisodeKind::ChaosOutcome,
            payload: EpisodePayload::ChaosOutcome(outcome),
            timestamp_ms: ts,
            occurrence_count: 1,
            first_seen_ms: ts,
            last_seen_ms: ts,
            tags: Vec::new(),
            vector: vector.unwrap_or_default(),
        }
    }

    pub fn from_otel_event(
        otel: OtelTelemetryEpisode,
        timestamp_ms: Option<u64>,
        vector: Option<Vec<f32>>,
    ) -> Self {
        let ts = timestamp_ms.unwrap_or_else(now_epoch_ms);
        let fp = compute_otel_fingerprint(&otel);
        Self {
            episode_id: uuid::Uuid::new_v4().to_string(),
            fingerprint: fp,
            kind: EpisodeKind::OtelEvent,
            payload: EpisodePayload::OtelEvent(otel),
            timestamp_ms: ts,
            occurrence_count: 1,
            first_seen_ms: ts,
            last_seen_ms: ts,
            tags: Vec::new(),
            vector: vector.unwrap_or_default(),
        }
    }

    pub fn with_fingerprint(mut self, fingerprint: impl Into<String>) -> Self {
        self.fingerprint = fingerprint.into();
        self
    }

    pub fn with_tags(mut self, tags: Vec<String>) -> Self {
        self.tags = tags;
        self
    }

    pub fn is_resolved(&self) -> bool {
        match &self.payload {
            EpisodePayload::CompilerError(c) => {
                c.resolved
                    || c.patch_diff
                        .as_ref()
                        .map(|p| !p.trim().is_empty())
                        .unwrap_or(false)
            }
            EpisodePayload::ChaosOutcome(c) => {
                c.exit_code == 0 && !c.mitigation.trim().is_empty()
            }
            EpisodePayload::OtelEvent(o) => o.status_code.eq_ignore_ascii_case("OK"),
        }
    }

    pub fn has_historical_fix(&self) -> bool {
        match &self.payload {
            EpisodePayload::CompilerError(c) => {
                c.resolved
                    || c.patch_diff
                        .as_ref()
                        .map(|p| !p.trim().is_empty())
                        .unwrap_or(false)
            }
            EpisodePayload::ChaosOutcome(c) => !c.mitigation.trim().is_empty(),
            EpisodePayload::OtelEvent(_) => false,
        }
    }

    pub fn searchable_text(&self) -> String {
        match &self.payload {
            EpisodePayload::CompilerError(c) => format!(
                "compiler_error {} {} {} {} {}",
                c.diagnostic_code,
                c.crate_name,
                c.file_path,
                c.error_message,
                c.patch_diff.as_deref().unwrap_or("")
            ),
            EpisodePayload::ChaosOutcome(c) => format!(
                "chaos_outcome {} exit_{} recovery_{}ms {} {}",
                c.chaos_scenario, c.exit_code, c.recovery_ms, c.root_cause, c.mitigation
            ),
            EpisodePayload::OtelEvent(o) => format!(
                "otel_event {} {} {} trace={} span={} latency={}ms {}",
                o.service_name,
                o.operation_name,
                o.status_code,
                o.trace_id,
                o.span_id,
                o.latency_ms,
                o.attributes
            ),
        }
    }

    fn index_columns(&self) -> (String, String, String, String, String) {
        match &self.payload {
            EpisodePayload::CompilerError(c) => (
                c.crate_name.clone(),
                c.diagnostic_code.clone(),
                c.file_path.clone(),
                c.error_message.clone(),
                c.patch_diff.clone().unwrap_or_default(),
            ),
            EpisodePayload::ChaosOutcome(c) => (
                format!("exit_{}", c.exit_code),
                c.chaos_scenario.clone(),
                format!("recovery_{}ms", c.recovery_ms),
                c.root_cause.clone(),
                c.mitigation.clone(),
            ),
            EpisodePayload::OtelEvent(o) => (
                o.service_name.clone(),
                o.operation_name.clone(),
                o.status_code.clone(),
                format!("trace={} span={} {}", o.trace_id, o.span_id, o.attributes),
                format!("latency_ms={:.3}", o.latency_ms),
            ),
        }
    }
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn compute_compiler_fingerprint(err: &CompilerErrorEpisode) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"HGB-FP-COMPILER-V1");
    for part in [
        err.diagnostic_code.trim(),
        err.crate_name.trim(),
        err.file_path.trim(),
        &normalize_ws(&err.error_message),
    ] {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

fn compute_chaos_fingerprint(out: &ChaosOutcomeEpisode) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"HGB-FP-CHAOS-V1");
    for part in [out.chaos_scenario.trim(), &normalize_ws(&out.root_cause)] {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

fn compute_otel_fingerprint(otel: &OtelTelemetryEpisode) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"HGB-FP-OTEL-V1");
    for part in [
        otel.service_name.trim(),
        otel.operation_name.trim(),
        otel.status_code.trim(),
        otel.trace_id.trim(),
        otel.span_id.trim(),
    ] {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

fn merge_episodes(existing: MemoryEpisode, incoming: MemoryEpisode) -> MemoryEpisode {
    let occurrence_count = existing
        .occurrence_count
        .saturating_add(incoming.occurrence_count.max(1));
    let first_seen_ms = existing.first_seen_ms.min(incoming.first_seen_ms);
    let last_seen_ms = existing.last_seen_ms.max(incoming.last_seen_ms);

    let mut seen_tags: HashSet<String> = existing.tags.iter().cloned().collect();
    let mut tags = existing.tags.clone();
    for t in incoming.tags {
        if seen_tags.insert(t.clone()) {
            tags.push(t);
        }
    }

    let (payload, chosen_vec) = match (existing.payload, incoming.payload) {
        (EpisodePayload::CompilerError(e_old), EpisodePayload::CompilerError(e_new)) => {
            let resolved = e_old.resolved || e_new.resolved;
            let patch_diff = if e_new.resolved
                && e_new
                    .patch_diff
                    .as_ref()
                    .map(|p| !p.trim().is_empty())
                    .unwrap_or(false)
            {
                e_new.patch_diff
            } else {
                e_old.patch_diff.or(e_new.patch_diff)
            };
            let vec_choice = if !e_old.resolved && e_new.resolved && !incoming.vector.is_empty() {
                incoming.vector
            } else if !existing.vector.is_empty() {
                existing.vector
            } else {
                incoming.vector
            };
            (
                EpisodePayload::CompilerError(CompilerErrorEpisode {
                    diagnostic_code: e_new.diagnostic_code,
                    crate_name: e_new.crate_name,
                    file_path: e_new.file_path,
                    error_message: e_new.error_message,
                    patch_diff,
                    resolved,
                }),
                vec_choice,
            )
        }
        (EpisodePayload::ChaosOutcome(c_old), EpisodePayload::ChaosOutcome(c_new)) => {
            let has_new_mit = !c_new.mitigation.trim().is_empty();
            let mitigation = if has_new_mit {
                c_new.mitigation
            } else {
                c_old.mitigation
            };
            let exit_code = if c_new.exit_code == 0 || c_old.exit_code != 0 {
                c_new.exit_code
            } else {
                c_old.exit_code
            };
            let vec_choice = if has_new_mit && !incoming.vector.is_empty() {
                incoming.vector
            } else if !existing.vector.is_empty() {
                existing.vector
            } else {
                incoming.vector
            };
            (
                EpisodePayload::ChaosOutcome(ChaosOutcomeEpisode {
                    chaos_scenario: c_new.chaos_scenario,
                    exit_code,
                    recovery_ms: c_new.recovery_ms,
                    root_cause: if c_new.root_cause.trim().is_empty() {
                        c_old.root_cause
                    } else {
                        c_new.root_cause
                    },
                    mitigation,
                }),
                vec_choice,
            )
        }
        (_, newer) => (
            newer,
            if !incoming.vector.is_empty() {
                incoming.vector
            } else {
                existing.vector
            },
        ),
    };

    MemoryEpisode {
        episode_id: incoming.episode_id,
        fingerprint: existing.fingerprint,
        kind: existing.kind,
        payload,
        timestamp_ms: last_seen_ms,
        occurrence_count,
        first_seen_ms,
        last_seen_ms,
        tags,
        vector: chosen_vec,
    }
}

// ============================================================================
// Short-Term Volatile Buffer (`GoldfishBuffer`)
// ============================================================================

/// Strictly capacity-bounded volatile short-term ring buffer in RAM (`len() <= capacity`).
pub struct GoldfishBuffer {
    capacity: usize,
    ring: VecDeque<MemoryEpisode>,
    present_fingerprints: HashSet<String>,
}

impl GoldfishBuffer {
    pub fn new(capacity: usize) -> Result<Self> {
        if capacity == 0 {
            return Err(HgbError::InvalidInput(
                "GoldfishBuffer hot_capacity must be > 0".to_string(),
            ));
        }
        Ok(Self {
            capacity,
            ring: VecDeque::with_capacity(capacity),
            present_fingerprints: HashSet::with_capacity(capacity),
        })
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.ring.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    /// Push an episode into the hot ring buffer.
    ///
    /// - If its fingerprint is already present in RAM, merges in-place (deduplication)
    ///   and returns `(None, true)`.
    /// - Otherwise, if at capacity, evicts the oldest entry from the front and returns
    ///   `(Some(evicted), false)` while guaranteeing `self.ring.len() <= self.capacity`.
    pub fn push(&mut self, episode: MemoryEpisode) -> (Option<MemoryEpisode>, bool) {
        if self.present_fingerprints.contains(&episode.fingerprint) {
            if let Some(pos) = self
                .ring
                .iter()
                .position(|e| e.fingerprint == episode.fingerprint)
            {
                if let Some(existing) = self.ring.remove(pos) {
                    let merged = merge_episodes(existing, episode);
                    self.ring.push_back(merged);
                    return (None, true);
                }
            }
        }

        let evicted = if self.ring.len() >= self.capacity {
            if let Some(oldest) = self.ring.pop_front() {
                self.present_fingerprints.remove(&oldest.fingerprint);
                Some(oldest)
            } else {
                None
            }
        } else {
            None
        };

        self.present_fingerprints.insert(episode.fingerprint.clone());
        self.ring.push_back(episode);
        (evicted, false)
    }

    pub fn drain_all(&mut self) -> Vec<MemoryEpisode> {
        self.present_fingerprints.clear();
        self.ring.drain(..).collect()
    }

    pub fn get_by_fingerprint(&self, fingerprint: &str) -> Option<&MemoryEpisode> {
        if !self.present_fingerprints.contains(fingerprint) {
            return None;
        }
        self.ring.iter().find(|e| e.fingerprint == fingerprint)
    }

    pub fn snapshot(&self) -> Vec<MemoryEpisode> {
        self.ring.iter().cloned().collect()
    }
}

// ============================================================================
// Long-Term Associative Store (`ElephantStore`)
// ============================================================================

/// Infinite persistent associative store combining SQLite WAL + FTS5 +
/// zstd-compressed INT8 vectors & payloads + `LanceDbVectorEngine`.
pub struct ElephantStore {
    storage_dir: PathBuf,
    vector_dim: usize,
    zstd_level: i32,
    fts5_active: bool,
    conn: Arc<Mutex<Connection>>,
    lance_engine: Arc<LanceDbVectorEngine>,
    uncompacted_writes: AtomicUsize,
}

impl ElephantStore {
    pub fn open_or_create<P: AsRef<Path>>(
        storage_dir: P,
        vector_dim: usize,
        zstd_level: i32,
    ) -> Result<Self> {
        if vector_dim == 0 {
            return Err(HgbError::InvalidInput(
                "ElephantStore vector_dim must be > 0".to_string(),
            ));
        }
        let dir = storage_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let db_path = dir.join("elephant_memory.db");
        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_FULL_MUTEX,
        )
        .map_err(|e| HgbError::Storage(format!("Failed to open Elephant SQLite DB: {e}")))?;

        let fts5_active = Self::init_schema(&conn)?;

        let lance_dir = dir.join("elephant_lance");
        let lance_engine =
            LanceDbVectorEngine::open_or_create(&lance_dir, vector_dim, DistanceMetric::Cosine)?;

        if lance_engine.dimension() != vector_dim {
            return Err(HgbError::InvalidInput(format!(
                "Existing elephant_lance dimension {} does not match requested dimension {}",
                lance_engine.dimension(),
                vector_dim
            )));
        }

        Ok(Self {
            storage_dir: dir,
            vector_dim,
            zstd_level,
            fts5_active,
            conn: Arc::new(Mutex::new(conn)),
            lance_engine: Arc::new(lance_engine),
            uncompacted_writes: AtomicUsize::new(0),
        })
    }

    fn init_schema(conn: &Connection) -> Result<bool> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;",
        )
        .map_err(|e| HgbError::Storage(format!("Elephant SQLite PRAGMA init error: {e}")))?;

        let fts5_sql = "CREATE VIRTUAL TABLE IF NOT EXISTS elephant_fts USING fts5(
            primary_key_text,
            diagnostic_or_scenario,
            file_or_component,
            message_and_cause,
            resolution_or_mitigation,
            tags_text,
            tokenize='porter unicode61'
        )";
        let fts5_active = conn.execute(fts5_sql, []).is_ok();

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS elephant_episodes (
                fingerprint TEXT PRIMARY KEY,
                episode_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                primary_key_text TEXT NOT NULL,
                diagnostic_or_scenario TEXT NOT NULL,
                file_or_component TEXT NOT NULL,
                message_and_cause TEXT NOT NULL,
                resolution_or_mitigation TEXT NOT NULL,
                resolved INTEGER NOT NULL,
                occurrence_count INTEGER NOT NULL,
                first_seen_ms INTEGER NOT NULL,
                last_seen_ms INTEGER NOT NULL,
                fts_rowid INTEGER,
                raw_payload_bytes INTEGER NOT NULL,
                payload_zstd BLOB NOT NULL,
                raw_vector_bytes INTEGER NOT NULL,
                quantized_vec_zstd BLOB NOT NULL,
                vector_dim INTEGER NOT NULL,
                tags_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_elephant_kind ON elephant_episodes(kind);
            CREATE INDEX IF NOT EXISTS idx_elephant_resolved ON elephant_episodes(resolved);
            CREATE INDEX IF NOT EXISTS idx_elephant_last_seen ON elephant_episodes(last_seen_ms);
            CREATE INDEX IF NOT EXISTS idx_elephant_fts_rowid ON elephant_episodes(fts_rowid);",
        )
        .map_err(|e| HgbError::Storage(format!("Elephant SQLite schema init error: {e}")))?;

        Ok(fts5_active)
    }

    pub fn is_fts5_active(&self) -> bool {
        self.fts5_active
    }

    pub fn storage_dir(&self) -> &Path {
        &self.storage_dir
    }

    pub fn lance_engine(&self) -> &Arc<LanceDbVectorEngine> {
        &self.lance_engine
    }

    /// Persist a batch of consolidated episodes atomically into SQLite, FTS5,
    /// zstd INT8 blobs, and `LanceDbVectorEngine`, deduplicating recurring fingerprints.
    pub fn upsert_batch(&self, episodes: Vec<MemoryEpisode>) -> Result<usize> {
        if episodes.is_empty() {
            return Ok(0);
        }

        let mut lance_records = Vec::with_capacity(episodes.len());
        let mut persisted_count = 0usize;

        {
            let mut conn = self
                .conn
                .lock()
                .map_err(|_| HgbError::Execution("ElephantStore SQLite lock poisoned".to_string()))?;

            let tx = conn
                .transaction()
                .map_err(|e| HgbError::Storage(format!("Begin transaction error: {e}")))?;

            for mut ep in episodes {
                if ep.vector.is_empty() {
                    ep.vector = compute_elephant_embedding(&ep.searchable_text(), self.vector_dim);
                } else if ep.vector.len() != self.vector_dim {
                    return Err(HgbError::InvalidInput(format!(
                        "Episode '{}' vector dim {} != {}",
                        ep.fingerprint,
                        ep.vector.len(),
                        self.vector_dim
                    )));
                }

                // Check if fingerprint already exists in ElephantStore for deduplication
                let existing_row: Option<(
                    String,
                    String,
                    u64,
                    u64,
                    u64,
                    Option<i64>,
                    Vec<u8>,
                    Vec<u8>,
                    String,
                )> = tx
                    .query_row(
                        "SELECT episode_id, kind, occurrence_count, first_seen_ms, last_seen_ms,
                                fts_rowid, payload_zstd, quantized_vec_zstd, tags_json
                         FROM elephant_episodes WHERE fingerprint = ?1",
                        params![ep.fingerprint],
                        |row| {
                            Ok((
                                row.get(0)?,
                                row.get(1)?,
                                row.get::<_, i64>(2)? as u64,
                                row.get::<_, i64>(3)? as u64,
                                row.get::<_, i64>(4)? as u64,
                                row.get(5)?,
                                row.get(6)?,
                                row.get(7)?,
                                row.get(8)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(|e| HgbError::Storage(format!("Lookup fingerprint error: {e}")))?;

                let merged = if let Some((
                    old_id,
                    old_kind,
                    old_occ,
                    old_first,
                    old_last,
                    old_fts_rowid,
                    old_payload_zstd,
                    old_vec_zstd,
                    old_tags_json,
                )) = existing_row
                {
                    if self.fts5_active {
                        if let Some(rid) = old_fts_rowid {
                            let _ = tx.execute("DELETE FROM elephant_fts WHERE rowid = ?1", params![rid]);
                        }
                    }

                    let old_payload_raw = zstd::decode_all(&old_payload_zstd[..]).map_err(|e| {
                        HgbError::Storage(format!("zstd payload decode error: {e}"))
                    })?;
                    let old_payload: EpisodePayload = serde_json::from_slice(&old_payload_raw)
                        .map_err(|e| HgbError::Serialization(e.to_string()))?;
                    let old_tags: Vec<String> =
                        serde_json::from_str(&old_tags_json).unwrap_or_default();
                    let old_vec = decode_quantized_vector_zstd(&old_vec_zstd).unwrap_or_default();

                    let old_ep = MemoryEpisode {
                        episode_id: old_id,
                        fingerprint: ep.fingerprint.clone(),
                        kind: EpisodeKind::from_str(&old_kind),
                        payload: old_payload,
                        timestamp_ms: old_last,
                        occurrence_count: old_occ,
                        first_seen_ms: old_first,
                        last_seen_ms: old_last,
                        tags: old_tags,
                        vector: old_vec,
                    };
                    merge_episodes(old_ep, ep)
                } else {
                    ep
                };

                let (pk_text, diag_or_scen, file_or_comp, msg_and_cause, res_or_mit) =
                    merged.index_columns();
                let tags_text = merged.tags.join(" ");

                let fts_rowid: Option<i64> = if self.fts5_active {
                    tx.execute(
                        "INSERT INTO elephant_fts (
                            primary_key_text, diagnostic_or_scenario, file_or_component,
                            message_and_cause, resolution_or_mitigation, tags_text
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            pk_text,
                            diag_or_scen,
                            file_or_comp,
                            msg_and_cause,
                            res_or_mit,
                            tags_text
                        ],
                    )
                    .map_err(|e| HgbError::Storage(format!("FTS5 insert error: {e}")))?;
                    Some(tx.last_insert_rowid())
                } else {
                    None
                };

                let payload_raw = serde_json::to_vec(&merged.payload)
                    .map_err(|e| HgbError::Serialization(e.to_string()))?;
                let payload_zstd = zstd::encode_all(&payload_raw[..], self.zstd_level)
                    .map_err(|e| HgbError::Storage(format!("zstd payload encode error: {e}")))?;
                let quantized_vec_zstd =
                    encode_quantized_vector_zstd(&merged.vector, self.zstd_level)?;
                let raw_vec_bytes = (merged.vector.len() * std::mem::size_of::<f32>()) as i64;
                let tags_json = serde_json::to_string(&merged.tags)
                    .map_err(|e| HgbError::Serialization(e.to_string()))?;

                tx.execute(
                    "INSERT OR REPLACE INTO elephant_episodes (
                        fingerprint, episode_id, kind, primary_key_text, diagnostic_or_scenario,
                        file_or_component, message_and_cause, resolution_or_mitigation,
                        resolved, occurrence_count, first_seen_ms, last_seen_ms, fts_rowid,
                        raw_payload_bytes, payload_zstd, raw_vector_bytes, quantized_vec_zstd,
                        vector_dim, tags_json
                     ) VALUES (
                        ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19
                     )",
                    params![
                        merged.fingerprint,
                        merged.episode_id,
                        merged.kind.as_str(),
                        pk_text,
                        diag_or_scen,
                        file_or_comp,
                        msg_and_cause,
                        res_or_mit,
                        i64::from(merged.has_historical_fix()),
                        merged.occurrence_count as i64,
                        merged.first_seen_ms as i64,
                        merged.last_seen_ms as i64,
                        fts_rowid,
                        payload_raw.len() as i64,
                        payload_zstd,
                        raw_vec_bytes,
                        quantized_vec_zstd,
                        merged.vector.len() as i64,
                        tags_json,
                    ],
                )
                .map_err(|e| HgbError::Storage(format!("SQLite upsert episode error: {e}")))?;

                let lance_meta = serde_json::json!({
                    "fingerprint": merged.fingerprint,
                    "episode_id": merged.episode_id,
                    "kind": merged.kind.as_str(),
                    "resolved": merged.has_historical_fix(),
                    "occurrence_count": merged.occurrence_count,
                    "first_seen_ms": merged.first_seen_ms,
                    "last_seen_ms": merged.last_seen_ms,
                });

                lance_records.push(
                    VectorRecord::new(merged.fingerprint.clone(), merged.vector.clone())
                        .with_text(merged.searchable_text())
                        .with_metadata(lance_meta)
                        .with_timestamp(merged.last_seen_ms)
                        .with_partition(ELEPHANT_LANCE_PARTITION),
                );
                persisted_count += 1;
            }

            tx.commit()
                .map_err(|e| HgbError::Storage(format!("Commit transaction error: {e}")))?;
        }

        self.lance_engine.upsert(lance_records)?;
        let prev = self
            .uncompacted_writes
            .fetch_add(persisted_count, Ordering::Relaxed);
        if prev + persisted_count >= LANCE_COMPACT_INTERVAL && self.lance_engine.count() > 0 {
            let _ = self.lance_engine.compact();
            self.uncompacted_writes.store(0, Ordering::Relaxed);
        }

        Ok(persisted_count)
    }

    pub fn get_by_fingerprint(&self, fingerprint: &str) -> Result<Option<MemoryEpisode>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| HgbError::Execution("ElephantStore SQLite lock poisoned".to_string()))?;

        let row_opt = conn
            .query_row(
                "SELECT fingerprint, episode_id, kind, occurrence_count, first_seen_ms, last_seen_ms,
                        payload_zstd, quantized_vec_zstd, tags_json
                 FROM elephant_episodes WHERE fingerprint = ?1",
                params![fingerprint],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)? as u64,
                        row.get::<_, i64>(4)? as u64,
                        row.get::<_, i64>(5)? as u64,
                        row.get::<_, Vec<u8>>(6)?,
                        row.get::<_, Vec<u8>>(7)?,
                        row.get::<_, String>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| HgbError::Storage(format!("Fetch fingerprint error: {e}")))?;

        match row_opt {
            Some((fp, id, kind, occ, first, last, payload_zstd, vec_zstd, tags_json)) => {
                let raw = zstd::decode_all(&payload_zstd[..])
                    .map_err(|e| HgbError::Storage(format!("zstd payload decode error: {e}")))?;
                let payload: EpisodePayload = serde_json::from_slice(&raw)
                    .map_err(|e| HgbError::Serialization(e.to_string()))?;
                let vector = decode_quantized_vector_zstd(&vec_zstd)?;
                let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
                Ok(Some(MemoryEpisode {
                    episode_id: id,
                    fingerprint: fp,
                    kind: EpisodeKind::from_str(&kind),
                    payload,
                    timestamp_ms: last,
                    occurrence_count: occ,
                    first_seen_ms: first,
                    last_seen_ms: last,
                    tags,
                    vector,
                }))
            }
            None => Ok(None),
        }
    }

    fn search_fts5(&self, query_text: &str, limit: usize) -> Result<HashMap<String, f32>> {
        let tokens = tokenize_words(query_text);
        if tokens.is_empty() || limit == 0 {
            return Ok(HashMap::new());
        }

        let conn = self
            .conn
            .lock()
            .map_err(|_| HgbError::Execution("ElephantStore SQLite lock poisoned".to_string()))?;

        let mut scores: HashMap<String, f32> = HashMap::new();

        if self.fts5_active {
            let quoted: Vec<String> = tokens.iter().map(|t| format!("\"{}\"", t)).collect();
            let and_q = quoted.join(" ");
            let or_q = quoted.join(" OR ");
            let queries = if quoted.len() > 1 {
                vec![and_q, or_q]
            } else {
                vec![and_q]
            };

            let sql = "SELECT e.fingerprint, bm25(elephant_fts)
                       FROM elephant_fts f
                       JOIN elephant_episodes e ON f.rowid = e.fts_rowid
                       WHERE elephant_fts MATCH ?1
                       ORDER BY bm25(elephant_fts) ASC
                       LIMIT ?2";

            for (pass, fts_q) in queries.iter().enumerate() {
                if let Ok(mut stmt) = conn.prepare(sql) {
                    if let Ok(rows) = stmt.query_map(params![fts_q, limit as i64], |row| {
                        let fp: String = row.get(0)?;
                        let raw_bm25: f64 = row.get(1)?;
                        Ok((fp, (-raw_bm25).max(0.0) as f32))
                    }) {
                        for item in rows.flatten() {
                            let boost = if pass == 0 { item.1 + 1.0 } else { item.1 };
                            scores
                                .entry(item.0)
                                .and_modify(|s| *s = s.max(boost))
                                .or_insert(boost);
                        }
                    }
                }
                if scores.len() >= limit {
                    break;
                }
            }
        } else {
            let pat = format!("%{}%", tokens[0]);
            if let Ok(mut stmt) = conn.prepare(
                "SELECT fingerprint FROM elephant_episodes
                 WHERE diagnostic_or_scenario LIKE ?1 OR message_and_cause LIKE ?1
                    OR resolution_or_mitigation LIKE ?1
                 LIMIT ?2",
            ) {
                if let Ok(rows) = stmt.query_map(params![pat, limit as i64], |row| {
                    row.get::<_, String>(0)
                }) {
                    for fp in rows.flatten() {
                        scores.insert(fp, 1.0);
                    }
                }
            }
        }

        Ok(scores)
    }
}

// ============================================================================
// Recall Query, Match, Stats & Unified `ElephantGoldfishMemory`
// ============================================================================

/// Which storage tier(s) contributed a recalled memory match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryTier {
    GoldfishHot,
    ElephantCold,
    MergedHotAndCold,
}

/// Fused associative recall query specification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecallQuery {
    pub query_text: String,
    pub query_vector: Option<Vec<f32>>,
    pub kind_filter: Option<Vec<EpisodeKind>>,
    pub resolved_only: bool,
    pub top_k: usize,
    pub fts_weight: f32,
    pub vector_weight: f32,
    pub resolution_boost_weight: f32,
    pub min_score: f32,
}

impl RecallQuery {
    pub fn new(query_text: impl Into<String>, top_k: usize) -> Self {
        Self {
            query_text: query_text.into(),
            query_vector: None,
            kind_filter: None,
            resolved_only: false,
            top_k,
            fts_weight: 0.40,
            vector_weight: 0.45,
            resolution_boost_weight: 0.15,
            min_score: 0.0,
        }
    }

    pub fn with_vector(mut self, vector: Vec<f32>) -> Self {
        self.query_vector = Some(vector);
        self
    }

    pub fn with_kinds(mut self, kinds: Vec<EpisodeKind>) -> Self {
        self.kind_filter = Some(kinds);
        self
    }

    pub fn with_resolved_only(mut self, resolved_only: bool) -> Self {
        self.resolved_only = resolved_only;
        self
    }

    pub fn with_weights(mut self, fts_weight: f32, vector_weight: f32, resolution_boost: f32) -> Self {
        self.fts_weight = fts_weight.max(0.0);
        self.vector_weight = vector_weight.max(0.0);
        self.resolution_boost_weight = resolution_boost.max(0.0);
        self
    }

    pub fn with_min_score(mut self, min_score: f32) -> Self {
        self.min_score = min_score;
        self
    }
}

/// Ranked recall hit returned by `ElephantGoldfishMemory::recall`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RecallMatch {
    pub episode: MemoryEpisode,
    pub fused_score: f32,
    pub fts_bm25_score: f32,
    pub dense_cosine_score: f32,
    pub int8_dequantized_cosine_score: f32,
    pub resolution_boost: f32,
    pub source_tier: MemoryTier,
}

/// Receipt returned upon ingesting an episode into `ElephantGoldfishMemory`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IngestReceipt {
    pub episode_id: String,
    pub fingerprint: String,
    pub deduplicated_in_hot: bool,
    pub evicted_fingerprint: Option<String>,
    pub hot_len: usize,
    pub hot_capacity: usize,
}

/// Summary returned by `consolidate()`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsolidationSummary {
    pub consolidated_episodes: usize,
    pub remaining_hot_len: usize,
}

/// Tiered memory & compression telemetry metrics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ElephantGoldfishStats {
    pub hot_len: usize,
    pub hot_capacity: usize,
    pub elephant_distinct_fingerprints: usize,
    pub elephant_total_occurrences: u64,
    pub resolved_fingerprints: usize,
    pub lance_vector_count: usize,
    pub total_raw_payload_bytes: u64,
    pub total_compressed_payload_bytes: u64,
    pub total_raw_vector_bytes: u64,
    pub total_compressed_int8_vector_bytes: u64,
    pub overall_compression_ratio: f64,
    pub fts5_active: bool,
}

/// Unified Elephant Goldfish infinite associative memory manager.
pub struct ElephantGoldfishMemory {
    goldfish: Arc<RwLock<GoldfishBuffer>>,
    elephant: Arc<ElephantStore>,
    vector_dim: usize,
}

impl ElephantGoldfishMemory {
    /// Open or create an `ElephantGoldfishMemory` instance with a strictly bounded
    /// `hot_capacity` RAM ring buffer and persistent `ElephantStore` on disk.
    pub fn open_or_create<P: AsRef<Path>>(
        storage_dir: P,
        hot_capacity: usize,
        vector_dim: usize,
    ) -> Result<Self> {
        let goldfish = GoldfishBuffer::new(hot_capacity)?;
        let elephant = ElephantStore::open_or_create(storage_dir, vector_dim, DEFAULT_ZSTD_LEVEL)?;
        Ok(Self {
            goldfish: Arc::new(RwLock::new(goldfish)),
            elephant: Arc::new(elephant),
            vector_dim,
        })
    }

    pub fn hot_capacity(&self) -> usize {
        self.goldfish.read().map(|g| g.capacity()).unwrap_or(0)
    }

    pub fn hot_len(&self) -> usize {
        self.goldfish.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn hot_episodes(&self) -> Vec<MemoryEpisode> {
        self.goldfish
            .read()
            .map(|g| g.snapshot())
            .unwrap_or_default()
    }

    pub fn vector_dim(&self) -> usize {
        self.vector_dim
    }

    pub fn elephant_store(&self) -> &Arc<ElephantStore> {
        &self.elephant
    }

    pub fn ingest_compiler_error(
        &self,
        error: CompilerErrorEpisode,
        timestamp_ms: Option<u64>,
        vector: Option<Vec<f32>>,
    ) -> Result<IngestReceipt> {
        let ep = MemoryEpisode::from_compiler_error(error, timestamp_ms, vector);
        self.ingest_episode(ep)
    }

    pub fn ingest_chaos_outcome(
        &self,
        outcome: ChaosOutcomeEpisode,
        timestamp_ms: Option<u64>,
        vector: Option<Vec<f32>>,
    ) -> Result<IngestReceipt> {
        let ep = MemoryEpisode::from_chaos_outcome(outcome, timestamp_ms, vector);
        self.ingest_episode(ep)
    }

    pub fn ingest_otel_event(
        &self,
        otel: OtelTelemetryEpisode,
        timestamp_ms: Option<u64>,
        vector: Option<Vec<f32>>,
    ) -> Result<IngestReceipt> {
        let ep = MemoryEpisode::from_otel_event(otel, timestamp_ms, vector);
        self.ingest_episode(ep)
    }

    /// Ingest a `MemoryEpisode` into the bounded `GoldfishBuffer`.
    /// When the ring buffer reaches `hot_capacity`, automatically evicts the oldest
    /// episode into `ElephantStore` (SQLite + FTS5 + zstd INT8 + LanceDB).
    pub fn ingest_episode(&self, mut episode: MemoryEpisode) -> Result<IngestReceipt> {
        if episode.vector.is_empty() {
            episode.vector =
                compute_elephant_embedding(&episode.searchable_text(), self.vector_dim);
        } else if episode.vector.len() != self.vector_dim {
            return Err(HgbError::InvalidInput(format!(
                "Episode '{}' vector dimension {} != {}",
                episode.fingerprint,
                episode.vector.len(),
                self.vector_dim
            )));
        }

        let episode_id = episode.episode_id.clone();
        let fingerprint = episode.fingerprint.clone();

        let mut gf = self.goldfish.write().map_err(|_| {
            HgbError::Execution("ElephantGoldfishMemory GoldfishBuffer lock poisoned".to_string())
        })?;

        let (evicted, deduplicated_in_hot) = gf.push(episode);
        let evicted_fingerprint = evicted.as_ref().map(|e| e.fingerprint.clone());
        let hot_len = gf.len();
        let hot_capacity = gf.capacity();

        if let Some(evicted_ep) = evicted {
            // Persist evicted entry while holding gf lock so concurrent recall never misses it.
            self.elephant.upsert_batch(vec![evicted_ep])?;
        }

        Ok(IngestReceipt {
            episode_id,
            fingerprint,
            deduplicated_in_hot,
            evicted_fingerprint,
            hot_len,
            hot_capacity,
        })
    }

    /// Explicitly drain all buffered episodes from `GoldfishBuffer` into `ElephantStore`.
    pub fn consolidate(&self) -> Result<ConsolidationSummary> {
        let mut gf = self.goldfish.write().map_err(|_| {
            HgbError::Execution("ElephantGoldfishMemory GoldfishBuffer lock poisoned".to_string())
        })?;
        let drained = gf.drain_all();
        let count = drained.len();
        if count > 0 {
            self.elephant.upsert_batch(drained)?;
        }
        Ok(ConsolidationSummary {
            consolidated_episodes: count,
            remaining_hot_len: gf.len(),
        })
    }

    /// Retrieve an episode by fingerprint across both `GoldfishBuffer` and `ElephantStore`.
    pub fn get_by_fingerprint(&self, fingerprint: &str) -> Result<Option<MemoryEpisode>> {
        let hot_match = self
            .goldfish
            .read()
            .map_err(|_| HgbError::Execution("Goldfish lock poisoned".to_string()))?
            .get_by_fingerprint(fingerprint)
            .cloned();
        let cold_match = self.elephant.get_by_fingerprint(fingerprint)?;
        Ok(match (cold_match, hot_match) {
            (Some(c), Some(h)) => Some(merge_episodes(c, h)),
            (Some(c), None) => Some(c),
            (None, Some(h)) => Some(h),
            (None, None) => None,
        })
    }

    /// Fuse SQLite FTS5 BM25 + LanceDB dense cosine + INT8 dequantized cosine +
    /// historical resolution boost across both hot RAM and infinite cold Elephant storage.
    pub fn recall(&self, query: &RecallQuery) -> Result<Vec<RecallMatch>> {
        if query.top_k == 0 {
            return Ok(Vec::new());
        }

        let q_vec = match &query.query_vector {
            Some(v) => {
                if v.len() != self.vector_dim {
                    return Err(HgbError::InvalidInput(format!(
                        "Recall query vector dim {} != {}",
                        v.len(),
                        self.vector_dim
                    )));
                }
                v.clone()
            }
            None => compute_elephant_embedding(&query.query_text, self.vector_dim),
        };
        let has_vec_signal = q_vec.iter().any(|&v| v.abs() > 1e-9);
        let candidate_limit = (query.top_k * 6).max(48);

        // 1. Cold FTS5 lexical search
        let fts_scores = self.elephant.search_fts5(&query.query_text, candidate_limit)?;

        // 2. Cold LanceDB dense vector search
        let mut lance_scores: HashMap<String, f32> = HashMap::new();
        if has_vec_signal && self.elephant.lance_engine.count() > 0 {
            let sq = SearchQuery::new(q_vec.clone(), candidate_limit)
                .with_partition(ELEPHANT_LANCE_PARTITION)
                .with_metric(DistanceMetric::Cosine);
            for hit in self.elephant.lance_engine.query(&sq)? {
                lance_scores.insert(hit.id, hit.vector_score);
            }
        }

        // 3. Gather candidate fingerprints from FTS5 + LanceDB + Hot GoldfishBuffer
        let hot_snapshot = self.hot_episodes();
        let hot_map: HashMap<String, MemoryEpisode> = hot_snapshot
            .into_iter()
            .map(|e| (e.fingerprint.clone(), e))
            .collect();

        let mut candidate_fps: HashSet<String> = HashSet::new();
        candidate_fps.extend(fts_scores.keys().cloned());
        candidate_fps.extend(lance_scores.keys().cloned());
        candidate_fps.extend(hot_map.keys().cloned());

        let kind_filter_set: Option<HashSet<EpisodeKind>> = query
            .kind_filter
            .as_ref()
            .map(|k| k.iter().copied().collect());
        let query_tokens: HashSet<String> = tokenize_words(&query.query_text).into_iter().collect();

        let mut matches: Vec<RecallMatch> = Vec::new();

        for fp in candidate_fps {
            let cold_opt = self.elephant.get_by_fingerprint(&fp)?;
            let hot_opt = hot_map.get(&fp).cloned();

            let (episode, tier, int8_cos) = match (cold_opt, hot_opt) {
                (Some(c), Some(h)) => {
                    let c_cos = if has_vec_signal && c.vector.len() == self.vector_dim {
                        cosine_similarity(&q_vec, &c.vector)
                    } else {
                        0.0
                    };
                    (merge_episodes(c, h), MemoryTier::MergedHotAndCold, c_cos)
                }
                (Some(c), None) => {
                    let c_cos = if has_vec_signal && c.vector.len() == self.vector_dim {
                        cosine_similarity(&q_vec, &c.vector)
                    } else {
                        0.0
                    };
                    (c, MemoryTier::ElephantCold, c_cos)
                }
                (None, Some(h)) => {
                    let h_cos = if has_vec_signal && h.vector.len() == self.vector_dim {
                        cosine_similarity(&q_vec, &h.vector)
                    } else {
                        0.0
                    };
                    (h, MemoryTier::GoldfishHot, h_cos)
                }
                (None, None) => continue,
            };

            if let Some(ref kf) = kind_filter_set {
                if !kf.contains(&episode.kind) {
                    continue;
                }
            }
            if query.resolved_only && !episode.is_resolved() {
                continue;
            }

            let hot_lex = if !query_tokens.is_empty() && tier != MemoryTier::ElephantCold {
                let doc_tokens: HashSet<String> =
                    tokenize_words(&episode.searchable_text()).into_iter().collect();
                let overlap = query_tokens.intersection(&doc_tokens).count() as f32;
                if overlap > 0.0 {
                    overlap * (1.0 + overlap / query_tokens.len().max(1) as f32)
                } else {
                    0.0
                }
            } else {
                0.0
            };

            let fts_bm25 = fts_scores.get(&fp).copied().unwrap_or(0.0).max(hot_lex);
            let norm_fts = if fts_bm25 > 0.0 {
                fts_bm25 / (fts_bm25 + 1.0)
            } else {
                0.0
            };

            let dense_cos = lance_scores.get(&fp).copied().unwrap_or(int8_cos);
            let effective_cos = if lance_scores.contains_key(&fp) {
                (dense_cos + int8_cos) * 0.5
            } else {
                int8_cos
            };
            let norm_vec = if has_vec_signal {
                ((effective_cos + 1.0) * 0.5).clamp(0.0, 1.0)
            } else {
                0.0
            };

            let resolution_boost = if episode.has_historical_fix() {
                query.resolution_boost_weight
            } else {
                0.0
            };
            let frequency_bonus = 0.015 * (episode.occurrence_count as f32).ln_1p().min(3.0);

            let fused_score = query.fts_weight * norm_fts
                + query.vector_weight * norm_vec
                + resolution_boost
                + frequency_bonus;

            if fused_score < query.min_score {
                continue;
            }

            matches.push(RecallMatch {
                episode,
                fused_score,
                fts_bm25_score: fts_bm25,
                dense_cosine_score: dense_cos,
                int8_dequantized_cosine_score: int8_cos,
                resolution_boost,
                source_tier: tier,
            });
        }

        matches.sort_by(|a, b| {
            b.fused_score
                .partial_cmp(&a.fused_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.episode.has_historical_fix().cmp(&a.episode.has_historical_fix()))
                .then_with(|| b.episode.last_seen_ms.cmp(&a.episode.last_seen_ms))
        });

        matches.truncate(query.top_k);
        Ok(matches)
    }

    pub fn stats(&self) -> Result<ElephantGoldfishStats> {
        let (hot_len, hot_capacity) = {
            let gf = self
                .goldfish
                .read()
                .map_err(|_| HgbError::Execution("Goldfish lock poisoned".to_string()))?;
            (gf.len(), gf.capacity())
        };

        let conn = self
            .elephant
            .conn
            .lock()
            .map_err(|_| HgbError::Execution("Elephant SQLite lock poisoned".to_string()))?;

        let (
            distinct_fps,
            total_occ,
            resolved_fps,
            raw_payload_bytes,
            comp_payload_bytes,
            raw_vec_bytes,
            comp_vec_bytes,
        ): (i64, i64, i64, i64, i64, i64, i64) = conn
            .query_row(
                "SELECT
                    COUNT(*),
                    COALESCE(SUM(occurrence_count), 0),
                    COALESCE(SUM(resolved), 0),
                    COALESCE(SUM(raw_payload_bytes), 0),
                    COALESCE(SUM(LENGTH(payload_zstd)), 0),
                    COALESCE(SUM(raw_vector_bytes), 0),
                    COALESCE(SUM(LENGTH(quantized_vec_zstd)), 0)
                 FROM elephant_episodes",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .map_err(|e| HgbError::Storage(format!("Stats query error: {e}")))?;

        let raw_total = (raw_payload_bytes + raw_vec_bytes).max(0) as f64;
        let comp_total = (comp_payload_bytes + comp_vec_bytes).max(1) as f64;
        let ratio = if raw_total > 0.0 {
            raw_total / comp_total
        } else {
            1.0
        };

        Ok(ElephantGoldfishStats {
            hot_len,
            hot_capacity,
            elephant_distinct_fingerprints: distinct_fps as usize,
            elephant_total_occurrences: total_occ as u64,
            resolved_fingerprints: resolved_fps as usize,
            lance_vector_count: self.elephant.lance_engine.count(),
            total_raw_payload_bytes: raw_payload_bytes as u64,
            total_compressed_payload_bytes: comp_payload_bytes as u64,
            total_raw_vector_bytes: raw_vec_bytes as u64,
            total_compressed_int8_vector_bytes: comp_vec_bytes as u64,
            overall_compression_ratio: ratio,
            fts5_active: self.elephant.is_fts5_active(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_int8_zstd_quantization_fidelity_and_compression() {
        let vec = compute_elephant_embedding(
            "error[E0596] cannot borrow self.slots as mutable behind immutable reference",
            128,
        );
        let blob = encode_quantized_vector_zstd(&vec, DEFAULT_ZSTD_LEVEL).unwrap();
        let restored = decode_quantized_vector_zstd(&blob).unwrap();
        assert_eq!(restored.len(), vec.len());
        let cos = cosine_similarity(&vec, &restored);
        assert!(cos > 0.995, "INT8 cosine fidelity dropped to {cos}");
        assert!(blob.len() < vec.len() * 4);
    }

    #[test]
    fn test_goldfish_overflow_eviction_and_elephant_recall() {
        let dir = tempdir().unwrap();
        let mem = ElephantGoldfishMemory::open_or_create(dir.path(), 4, 64).unwrap();

        mem.ingest_compiler_error(
            CompilerErrorEpisode {
                diagnostic_code: "E0596".to_string(),
                crate_name: "hgb-storage".to_string(),
                file_path: "src/engine.rs".to_string(),
                error_message: "cannot borrow `self.slots` as mutable behind `&` reference"
                    .to_string(),
                patch_diff: Some("let mut slots = self.slots.write()?;".to_string()),
                resolved: true,
            },
            Some(1_000),
            None,
        )
        .unwrap();

        for i in 0..10 {
            mem.ingest_chaos_outcome(
                ChaosOutcomeEpisode {
                    chaos_scenario: format!("chaos_scenario_{i}"),
                    exit_code: 0,
                    recovery_ms: 40 + i,
                    root_cause: "transient timeout".to_string(),
                    mitigation: "retry backoff".to_string(),
                },
                Some(2_000 + i),
                None,
            )
            .unwrap();
            assert!(mem.hot_len() <= 4);
        }

        let hits = mem
            .recall(&RecallQuery::new(
                "E0596 cannot borrow self.slots as mutable",
                3,
            ))
            .unwrap();
        assert!(!hits.is_empty());
        match &hits[0].episode.payload {
            EpisodePayload::CompilerError(c) => {
                assert_eq!(c.diagnostic_code, "E0596");
                assert!(c.resolved);
            }
            other => panic!("Expected CompilerError, got {other:?}"),
        }
    }
}
