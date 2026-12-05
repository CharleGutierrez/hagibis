//! # Oracle Autonomous Database 23ai & APEX Enterprise Storage Bridge
//!
//! Bridges Hagibis local `storage-sqlite` / LanceDB state with **Oracle Autonomous
//! Database 23ai** and **Oracle APEX / ORDS** through:
//! 1. **1-to-1 Transactional SQLite WAL Enterprise Mirror** (`oracle_23ai_enterprise_mirror.db`):
//!    Mirrors `HGB_TELEMETRY_EVENTS`, `HGB_AST_VECTORS`, `HGB_PATCH_AUDIT_LEDGER`,
//!    and `HGB_MICROVM_RESOURCE_STATE` with exact schema & column semantics matching
//!    `integrations/oracle_apex/sql/01_hagibis_23ai_vector_schema.sql`.
//! 2. **Native Oracle 23ai `VECTOR(128, FLOAT32)` Compatibility & SIMD Search**:
//!    - Normalizes embeddings to 128-D `FLOAT32` and serializes `TO_VECTOR('[...]', 128, FLOAT32)` literals.
//!    - Executes SIMD-accelerated exact cosine `VECTOR_DISTANCE` ranking in Rust across
//!      mirrored vectors while synthesizing valid Oracle 23ai SQL and ORDS batch payloads.
//!    - Migrates existing records from `EpisodicVectorMemoryEngine` (`advanced_vector_memory.rs`)
//!      and `LanceDbVectorEngine` (`lancedb_vector_engine.rs`).
//! 3. **Offline-First ORDS REST Synchronization (`sync_to_ords_endpoint`)**:
//!    - Queues every batch transactionally in `HGB_ORDS_OUTBOX` with BLAKE3 digest & HMAC-SHA256
//!      signature (`X-Hagibis-Signature-256`) so zero telemetry, audit, or vector data is lost.
//!    - Dispatches authenticated async HTTP/1.1 POST requests over Tokio TCP when an `http://`
//!      ORDS endpoint is reachable, retaining queued records for retry when offline.
//! 4. **DB Latency Spike -> Firecracker MicroVM Dynamic Reallocation**:
//!    - Evaluates rolling p50/p95/p99 DB transaction latency and emits Firecracker MicroVM
//!      vCPU/RAM scaling directives aligned with `POST /api/v1/apex/scale-microvms`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use regex::Regex;
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use uuid::Uuid;

use hgb_core::{HgbError, Result};

use crate::advanced_vector_memory::EpisodicVectorMemoryEngine;
use crate::lancedb_vector_engine::{DistanceMetric, LanceDbVectorEngine, SearchQuery};
use crate::simd_runtime_dispatch::{simd_cosine_similarity, simd_normalize_inplace};

type HmacSha256 = Hmac<Sha256>;

/// Oracle 23ai `VECTOR(128, FLOAT32)` dimensionality defined in `01_hagibis_23ai_vector_schema.sql`.
pub const ORACLE_23AI_VECTOR_DIM: usize = 128;

/// Default filename for the local transactional SQLite WAL enterprise mirror.
pub const ORACLE_MIRROR_DB_FILENAME: &str = "oracle_23ai_enterprise_mirror.db";

/// Default DB latency threshold (ms) triggering Firecracker MicroVM scale-up.
pub const DEFAULT_LATENCY_SPIKE_THRESHOLD_MS: f64 = 120.0;

// ============================================================================
// 1. 1-to-1 Oracle 23ai Mirror Record Structures
// ============================================================================

/// Mirrors `HGB_TELEMETRY_EVENTS` in `01_hagibis_23ai_vector_schema.sql`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OracleTelemetryEvent {
    pub event_id: String,
    pub tenant_id: String,
    pub node_id: String,
    pub event_type: String,
    pub db_latency_ms: f64,
    pub cpu_temp_c: f64,
    pub p99_exec_us: f64,
    pub payload: Value,
    pub created_at: String,
}

impl OracleTelemetryEvent {
    pub fn new(
        tenant_id: impl Into<String>,
        node_id: impl Into<String>,
        event_type: impl Into<String>,
        db_latency_ms: f64,
        cpu_temp_c: f64,
        p99_exec_us: f64,
        payload: Value,
    ) -> Self {
        Self {
            event_id: Uuid::new_v4().to_string(),
            tenant_id: tenant_id.into(),
            node_id: node_id.into(),
            event_type: event_type.into(),
            db_latency_ms,
            cpu_temp_c,
            p99_exec_us,
            payload,
            created_at: Utc::now().to_rfc3339(),
        }
    }
}

/// Mirrors `HGB_AST_VECTORS` with `VECTOR(128, FLOAT32)` embedding representation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OracleAstVectorRecord {
    pub vector_id: String,
    pub tenant_id: String,
    pub crate_name: String,
    pub file_path: String,
    pub symbol_name: Option<String>,
    pub error_signature: Option<String>,
    pub compiler_code: Option<String>,
    pub ast_snippet: Option<String>,
    pub blake3_hash: String,
    pub patch_diff: String,
    pub cyclomatic_complexity: f64,
    pub verified_first_green: bool,
    pub embedding: Vec<f32>,
    pub embedding_vector_text: String,
    pub created_at: String,
    pub updated_at: String,
}

impl OracleAstVectorRecord {
    /// Constructs a normalized 128-D `OracleAstVectorRecord` ready for local mirror & 23ai sync.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tenant_id: impl Into<String>,
        crate_name: impl Into<String>,
        file_path: impl Into<String>,
        symbol_name: Option<String>,
        error_signature: Option<String>,
        compiler_code: Option<String>,
        ast_snippet: Option<String>,
        patch_diff: impl Into<String>,
        cyclomatic_complexity: f64,
        verified_first_green: bool,
        custom_embedding: Option<Vec<f32>>,
    ) -> Self {
        let tenant = tenant_id.into();
        let crate_n = crate_name.into();
        let file_p = file_path.into();
        let diff = patch_diff.into();

        let corpus = format!(
            "{} {} {} {} {} {}",
            crate_n,
            file_p,
            symbol_name.as_deref().unwrap_or_default(),
            compiler_code.as_deref().unwrap_or_default(),
            error_signature.as_deref().unwrap_or_default(),
            ast_snippet.as_deref().unwrap_or_default(),
        );

        let normalized_vec = match custom_embedding {
            Some(v) => project_or_normalize_embedding_128(&v, Some(&corpus)),
            None => synthesize_ast_error_embedding_128(&corpus),
        };

        let embedding_vector_text = serialize_oracle_vector_text(&normalized_vec);
        let blake3_hash = blake3::hash(
            format!(
                "{}:{}:{}:{}",
                crate_n,
                file_p,
                error_signature.as_deref().unwrap_or_default(),
                diff
            )
            .as_bytes(),
        )
        .to_hex()
        .to_string();

        let now = Utc::now().to_rfc3339();
        Self {
            vector_id: format!("vec-{}", &blake3_hash[..16]),
            tenant_id: tenant,
            crate_name: crate_n,
            file_path: file_p,
            symbol_name,
            error_signature,
            compiler_code,
            ast_snippet,
            blake3_hash,
            patch_diff: diff,
            cyclomatic_complexity,
            verified_first_green,
            embedding: normalized_vec,
            embedding_vector_text,
            created_at: now.clone(),
            updated_at: now,
        }
    }
}

/// Mirrors `HGB_PATCH_AUDIT_LEDGER` in `01_hagibis_23ai_vector_schema.sql`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OracleAuditLedgerMirrorRecord {
    pub patch_id: String,
    pub tenant_id: String,
    pub target_crate: String,
    pub target_file: String,
    pub agent_id: String,
    pub model_name: Option<String>,
    pub pre_hash: String,
    pub post_hash: String,
    pub patch_diff: Option<String>,
    pub ed25519_sig: String,
    pub public_key_hex: Option<String>,
    pub merkle_root: String,
    pub merkle_leaf_hash: Option<String>,
    pub compliance_score: f64,
    pub policy_verdict: String,
    pub policy_violations_json: Value,
    pub llm_rationale: Option<String>,
    pub approved_by: Option<String>,
    pub approved_at: Option<String>,
    pub created_at: String,
}

/// Mirrors `HGB_MICROVM_RESOURCE_STATE` in `01_hagibis_23ai_vector_schema.sql`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OracleMicroVmStateRecord {
    pub vm_id: String,
    pub tenant_id: String,
    pub node_id: String,
    pub isolation_backend: String,
    pub status: String,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub target_vcpu_count: Option<u32>,
    pub target_mem_size_mib: Option<u32>,
    pub p95_db_latency_ms: f64,
    pub p99_db_latency_ms: f64,
    pub cpu_utilization_pct: f64,
    pub scale_action: String,
    pub last_scaled_at: Option<String>,
    pub heartbeat_at: String,
    pub metadata: Value,
}

// ============================================================================
// 2. Vector Search, ORDS Batch Payloads & Scaling Signal Types
// ============================================================================

/// Ranked similarity match mirroring Oracle 23ai `VECTOR_DISTANCE(..., COSINE)`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OracleAstVectorMatch {
    pub record: OracleAstVectorRecord,
    /// `VECTOR_DISTANCE(embedding, query, COSINE) = 1.0 - cosine_similarity` (smaller = closer)
    pub vector_distance: f32,
    /// Cosine similarity in `[-1.0, 1.0]` (higher = closer)
    pub cosine_similarity: f32,
}

/// Result of `vector_similarity_search_oracle_mode`, bundling local exact matches,
/// synthesized Oracle 23ai SQL, and an ORDS REST JSON request payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleVectorSearchResponse {
    pub matches: Vec<OracleAstVectorMatch>,
    pub synthesized_oracle_sql: String,
    pub ords_request_payload: Value,
    pub query_vector_literal: String,
    pub vector_dimension: usize,
}

/// Target ORDS endpoint family for batch synchronization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrdsBatchTarget {
    Telemetry,
    AstVectors,
    AstVectorSearch,
    AuditLedger,
    ScaleCallback,
}

impl OrdsBatchTarget {
    pub fn relative_path(&self) -> &'static str {
        match self {
            Self::Telemetry => "telemetry/",
            Self::AstVectors => "ast-vectors/",
            Self::AstVectorSearch => "ast-vectors/search",
            Self::AuditLedger => "audit-ledger/",
            Self::ScaleCallback => "scale-callback/",
        }
    }
}

/// Configuration for syncing with Oracle REST Data Services (ORDS).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrdsSyncConfig {
    /// Base URL e.g. `http://127.0.0.1:8080/ords/hagibis/hagibis/v1`
    pub base_url: Option<String>,
    /// Optional OAuth2 / ORDS Bearer token
    pub bearer_token: Option<String>,
    /// Optional HMAC-SHA256 signing secret matching `PKG_HGB_AUTONOMOUS_CTRL`
    pub hmac_secret: Option<String>,
    /// TCP/HTTP request timeout in milliseconds
    pub timeout_ms: u64,
}

impl Default for OrdsSyncConfig {
    fn default() -> Self {
        Self {
            base_url: None,
            bearer_token: None,
            hmac_secret: None,
            timeout_ms: 3000,
        }
    }
}

impl OrdsSyncConfig {
    /// Loads ORDS endpoint settings from `HGB_ORACLE_ORDS_URL`, `HGB_ORACLE_ORDS_TOKEN`,
    /// and `HGB_ORACLE_HMAC_SECRET`.
    pub fn from_env() -> Self {
        Self {
            base_url: std::env::var("HGB_ORACLE_ORDS_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            bearer_token: std::env::var("HGB_ORACLE_ORDS_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            hmac_secret: std::env::var("HGB_ORACLE_HMAC_SECRET")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            timeout_ms: 3000,
        }
    }
}

/// Receipt produced by `sync_to_ords_endpoint` or `drain_ords_outbox`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrdsSyncReceipt {
    pub outbox_id: String,
    pub endpoint_url: String,
    pub queued_offline: bool,
    pub dispatched_live: bool,
    pub http_status: Option<u16>,
    pub response_body: Option<String>,
    pub payload_blake3: String,
    pub hmac_signature: String,
    pub pending_outbox_count: usize,
    pub message: String,
}

/// Scaling action recommended for Firecracker MicroVMs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MicroVmScaleAction {
    Hold,
    ScaleUp,
    ScaleDown,
    Quarantine,
}

impl MicroVmScaleAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Hold => "HOLD",
            Self::ScaleUp => "SCALE_UP",
            Self::ScaleDown => "SCALE_DOWN",
            Self::Quarantine => "QUARANTINE",
        }
    }
}

/// Per-MicroVM vCPU/RAM reallocation directive emitted on DB latency spikes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MicroVmScaleDirective {
    pub vm_id: String,
    pub node_id: String,
    pub current_vcpu: u32,
    pub target_vcpu: u32,
    pub current_mem_mib: u32,
    pub target_mem_mib: u32,
    pub action: MicroVmScaleAction,
}

/// Complete DB latency percentile evaluation and MicroVM auto-scaling decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyScaleEvaluation {
    pub tenant_id: String,
    pub sample_count: usize,
    pub p50_db_latency_ms: f64,
    pub p95_db_latency_ms: f64,
    pub p99_db_latency_ms: f64,
    pub avg_cpu_temp_c: f64,
    pub threshold_ms: f64,
    pub threshold_breached: bool,
    pub scale_action: MicroVmScaleAction,
    pub directives: Vec<MicroVmScaleDirective>,
    /// Payload aligned with `POST /api/v1/apex/scale-microvms`
    pub scale_webhook_payload: Value,
}

/// Summary returned when migrating from local `EpisodicVectorMemoryEngine` or `LanceDbVectorEngine`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VectorMigrationReport {
    pub source_engine: String,
    pub records_scanned: usize,
    pub records_migrated: usize,
    pub records_skipped: usize,
}

/// Operational health summary for the Oracle 23ai enterprise SQLite WAL mirror.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleMirrorStats {
    pub db_path: String,
    pub telemetry_events_count: usize,
    pub ast_vectors_count: usize,
    pub audit_ledger_count: usize,
    pub microvm_states_count: usize,
    pub pending_outbox_count: usize,
    pub synced_outbox_count: usize,
}

// ============================================================================
// 3. Vector Math & Oracle 23ai Serialization Helpers
// ============================================================================

/// Projects or pads any embedding slice into a normalized 128-D `FLOAT32` vector
/// compatible with Oracle 23ai `VECTOR(128, FLOAT32)`.
pub fn project_or_normalize_embedding_128(vec: &[f32], context_text: Option<&str>) -> Vec<f32> {
    let mut out = vec![0.0f32; ORACLE_23AI_VECTOR_DIM];

    if vec.is_empty() {
        if let Some(txt) = context_text {
            return synthesize_ast_error_embedding_128(txt);
        }
        out[0] = 1.0;
        return out;
    }

    if vec.len() == ORACLE_23AI_VECTOR_DIM {
        out.copy_from_slice(vec);
    } else if vec.len() < ORACLE_23AI_VECTOR_DIM {
        out[..vec.len()].copy_from_slice(vec);
        if let Some(txt) = context_text {
            let text_vec = synthesize_ast_error_embedding_128(txt);
            for i in vec.len()..ORACLE_23AI_VECTOR_DIM {
                out[i] = text_vec[i] * 0.5;
            }
        } else {
            for i in vec.len()..ORACLE_23AI_VECTOR_DIM {
                out[i] = vec[i % vec.len()] * 0.25;
            }
        }
    } else {
        for (idx, &val) in vec.iter().enumerate() {
            out[idx % ORACLE_23AI_VECTOR_DIM] += val;
        }
    }

    simd_normalize_inplace(&mut out);
    let norm_sq: f32 = out.iter().map(|v| v * v).sum();
    if norm_sq <= 1e-12 {
        out[0] = 1.0;
    }
    out
}

/// Deterministic 128-D L2-normalized semantic embedding synthesis for code ASTs and
/// compiler diagnostics using token + subword trigram hashing.
pub fn synthesize_ast_error_embedding_128(text: &str) -> Vec<f32> {
    let mut vec = vec![0.0f32; ORACLE_23AI_VECTOR_DIM];
    let lower = text.to_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .collect();

    if tokens.is_empty() {
        vec[0] = 1.0;
        return vec;
    }

    let mut add_feature = |feature: &str, weight: f32| {
        let digest = blake3::hash(feature.as_bytes());
        let bytes = digest.as_bytes();
        // Multi-probe signed feature hashing across 8 coordinates per feature
        for k in 0..8 {
            let b0 = bytes[(k * 4) % 32] as usize;
            let b1 = bytes[(k * 4 + 1) % 32];
            let dim_idx = b0 % ORACLE_23AI_VECTOR_DIM;
            let sign = if (b1 & 1) == 0 { 1.0f32 } else { -1.0f32 };
            let mag = 0.5 + ((b1 >> 1) as f32 / 127.0) * 0.5;
            vec[dim_idx] += sign * mag * weight;
        }
    };

    for (pos, tok) in tokens.iter().enumerate() {
        let is_err_code = tok.starts_with('e')
            && tok.len() == 5
            && tok[1..].chars().all(|c| c.is_ascii_digit());
        let base_weight = if is_err_code { 3.0 } else { 1.25 };
        let pos_decay = 1.0 / (1.0 + (pos as f32 * 0.03));
        add_feature(tok, base_weight * pos_decay);

        // Character 3-grams improve resilience to minor identifier/path variations
        let chars: Vec<char> = tok.chars().collect();
        if chars.len() >= 4 {
            for win in chars.windows(3) {
                let trigram: String = win.iter().collect();
                add_feature(&trigram, 0.35 * pos_decay);
            }
        }
    }

    simd_normalize_inplace(&mut vec);
    let norm_sq: f32 = vec.iter().map(|v| v * v).sum();
    if norm_sq <= 1e-12 {
        vec[0] = 1.0;
    }
    vec
}

/// Serializes a 128-D vector into Oracle 23ai `TO_VECTOR('[v0,v1,...]', 128, FLOAT32)` text format.
pub fn serialize_oracle_vector_text(vec: &[f32]) -> String {
    let mut s = String::with_capacity(vec.len() * 11 + 2);
    s.push('[');
    for (idx, val) in vec.iter().enumerate() {
        if idx > 0 {
            s.push(',');
        }
        let clean = if val.is_finite() { *val } else { 0.0 };
        s.push_str(&format!("{:.6}", clean));
    }
    s.push(']');
    s
}

fn encode_f32_blob(v: &[f32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(v.len() * 4);
    for &val in v {
        bytes.extend_from_slice(&val.to_le_bytes());
    }
    bytes
}

fn decode_f32_blob(bytes: &[u8]) -> Vec<f32> {
    let mut out = Vec::with_capacity(bytes.len() / 4);
    for chunk in bytes.chunks_exact(4) {
        out.push(f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    out
}

fn compute_hmac_sha256_hex(payload: &[u8], secret: &str) -> String {
    if secret.is_empty() {
        return String::new();
    }
    let mut mac = match HmacSha256::new_from_slice(secret.as_bytes()) {
        Ok(m) => m,
        Err(_) => return String::new(),
    };
    mac.update(payload);
    hex::encode(mac.finalize().into_bytes())
}

// ============================================================================
// 4. OracleAutonomousBridge
// ============================================================================

/// Enterprise bridge connecting Hagibis local storage/telemetry to Oracle
/// Autonomous Database 23ai & ORDS with a 1-to-1 SQLite WAL mirror and outbox.
pub struct OracleAutonomousBridge {
    pub db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl OracleAutonomousBridge {
    /// Initializes the SQLite WAL enterprise mirror at `<path>/.hgb/oracle_23ai_enterprise_mirror.db`
    /// (or directly at `<path>` if it ends with `.db` or inside `<path>` if it ends with `.hgb`).
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self> {
        let input = path.as_ref();
        let db_path = if input.extension().and_then(|e| e.to_str()) == Some("db") {
            if let Some(parent) = input.parent() {
                fs::create_dir_all(parent)?;
            }
            input.to_path_buf()
        } else if input.ends_with(".hgb") {
            fs::create_dir_all(input)?;
            input.join(ORACLE_MIRROR_DB_FILENAME)
        } else {
            let hgb_dir = input.join(".hgb");
            fs::create_dir_all(&hgb_dir)?;
            hgb_dir.join(ORACLE_MIRROR_DB_FILENAME)
        };

        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;",
        )?;

        Self::init_schema(&conn)?;

        Ok(Self {
            db_path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Creates the 1-to-1 SQLite mirror schema matching `01_hagibis_23ai_vector_schema.sql`.
    fn init_schema(conn: &Connection) -> Result<()> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS HGB_TELEMETRY_EVENTS (
                event_id       TEXT PRIMARY KEY,
                tenant_id      TEXT NOT NULL,
                node_id        TEXT NOT NULL,
                event_type     TEXT NOT NULL,
                db_latency_ms  REAL NOT NULL DEFAULT 0.0,
                cpu_temp_c     REAL NOT NULL DEFAULT 0.0,
                p99_exec_us    REAL NOT NULL DEFAULT 0.0,
                payload        TEXT NOT NULL,
                created_at     TEXT NOT NULL,
                created_at_ms  INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS IDX_HGB_TEL_TENANT_TS
                ON HGB_TELEMETRY_EVENTS (tenant_id, created_at_ms DESC);

            CREATE TABLE IF NOT EXISTS HGB_AST_VECTORS (
                vector_id             TEXT PRIMARY KEY,
                tenant_id             TEXT NOT NULL DEFAULT 'default',
                crate_name            TEXT NOT NULL,
                file_path             TEXT NOT NULL,
                symbol_name           TEXT,
                error_signature       TEXT,
                compiler_code         TEXT,
                ast_snippet           TEXT,
                blake3_hash           TEXT NOT NULL,
                patch_diff            TEXT NOT NULL,
                cyclomatic_complexity REAL NOT NULL DEFAULT 1.0,
                verified_first_green  INTEGER NOT NULL DEFAULT 1,
                embedding             BLOB NOT NULL,
                embedding_vector_text TEXT NOT NULL,
                created_at            TEXT NOT NULL,
                updated_at            TEXT NOT NULL,
                UNIQUE(tenant_id, blake3_hash)
            );
            CREATE INDEX IF NOT EXISTS IDX_HGB_AST_COMPILER_CODE
                ON HGB_AST_VECTORS (tenant_id, compiler_code, verified_first_green);

            CREATE TABLE IF NOT EXISTS HGB_PATCH_AUDIT_LEDGER (
                patch_id               TEXT PRIMARY KEY,
                tenant_id              TEXT NOT NULL DEFAULT 'default',
                target_crate           TEXT NOT NULL DEFAULT 'unknown',
                target_file            TEXT NOT NULL,
                agent_id               TEXT NOT NULL,
                model_name             TEXT,
                pre_hash               TEXT NOT NULL,
                post_hash              TEXT NOT NULL,
                patch_diff             TEXT,
                ed25519_sig            TEXT NOT NULL,
                public_key_hex         TEXT,
                merkle_root            TEXT NOT NULL,
                merkle_leaf_hash       TEXT,
                compliance_score       REAL NOT NULL,
                policy_verdict         TEXT NOT NULL,
                policy_violations_json TEXT NOT NULL,
                llm_rationale          TEXT,
                approved_by            TEXT,
                approved_at            TEXT,
                created_at             TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS IDX_HGB_AUDIT_VERDICT_TS
                ON HGB_PATCH_AUDIT_LEDGER (tenant_id, policy_verdict, created_at DESC);

            CREATE TABLE IF NOT EXISTS HGB_MICROVM_RESOURCE_STATE (
                vm_id               TEXT PRIMARY KEY,
                tenant_id           TEXT NOT NULL DEFAULT 'default',
                node_id             TEXT NOT NULL,
                isolation_backend   TEXT NOT NULL DEFAULT 'FIRECRACKER_KVM',
                status              TEXT NOT NULL,
                vcpu_count          INTEGER NOT NULL,
                mem_size_mib        INTEGER NOT NULL,
                target_vcpu_count   INTEGER,
                target_mem_size_mib INTEGER,
                p95_db_latency_ms   REAL NOT NULL DEFAULT 0.0,
                p99_db_latency_ms   REAL NOT NULL DEFAULT 0.0,
                cpu_utilization_pct REAL NOT NULL DEFAULT 0.0,
                scale_action        TEXT NOT NULL DEFAULT 'HOLD',
                last_scaled_at      TEXT,
                heartbeat_at        TEXT NOT NULL,
                metadata            TEXT
            );

            CREATE TABLE IF NOT EXISTS HGB_ORDS_OUTBOX (
                outbox_id        TEXT PRIMARY KEY,
                endpoint_path    TEXT NOT NULL,
                http_method      TEXT NOT NULL,
                payload_json     TEXT NOT NULL,
                payload_blake3   TEXT NOT NULL,
                hmac_signature   TEXT NOT NULL,
                status           TEXT NOT NULL,
                retry_count      INTEGER NOT NULL DEFAULT 0,
                last_http_status INTEGER,
                last_error       TEXT,
                created_at       TEXT NOT NULL,
                synced_at        TEXT
            );
            CREATE INDEX IF NOT EXISTS IDX_HGB_OUTBOX_STATUS
                ON HGB_ORDS_OUTBOX (status, created_at ASC);

            CREATE TABLE IF NOT EXISTS HGB_PID_GOVERNOR_LOG (
                event_id                TEXT PRIMARY KEY,
                tenant_id               TEXT NOT NULL DEFAULT 'default',
                target_id               TEXT NOT NULL,
                raw_error_rate          REAL NOT NULL,
                ewma_smoothed_level     REAL NOT NULL,
                ewma_trend              REAL NOT NULL DEFAULT 0.0,
                forecast_1_step         REAL NOT NULL,
                pid_output              REAL NOT NULL DEFAULT 0.0,
                circuit_state           TEXT NOT NULL DEFAULT 'CLOSED',
                exhaustion_predicted    INTEGER NOT NULL DEFAULT 0,
                predicted_horizon_steps INTEGER,
                alpha_param             REAL NOT NULL DEFAULT 0.30,
                beta_param              REAL NOT NULL DEFAULT 0.15,
                exhaustion_threshold    REAL NOT NULL DEFAULT 0.85,
                traceparent             TEXT,
                recorded_at             TEXT NOT NULL,
                recorded_at_ms          INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS IDX_HGB_PID_GOV_TENANT_TS
                ON HGB_PID_GOVERNOR_LOG (tenant_id, target_id, recorded_at_ms DESC);

            CREATE TABLE IF NOT EXISTS HGB_VECTOR_METADATA (
                chunk_id              TEXT PRIMARY KEY,
                tenant_id             TEXT NOT NULL DEFAULT 'default',
                namespace             TEXT NOT NULL DEFAULT 'default',
                crate_name            TEXT NOT NULL,
                symbol_name           TEXT,
                file_path             TEXT,
                compiler_code         TEXT,
                vector_dim            INTEGER NOT NULL DEFAULT 128,
                embedding             BLOB NOT NULL,
                embedding_vector_text TEXT NOT NULL,
                ewma_risk_score       REAL NOT NULL DEFAULT 0.0,
                blake3_hash           TEXT,
                metadata              TEXT,
                created_at            TEXT NOT NULL,
                updated_at            TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS IDX_HGB_VEC_META_NS_RISK
                ON HGB_VECTOR_METADATA (tenant_id, namespace, ewma_risk_score DESC);

            CREATE TABLE IF NOT EXISTS HGB_MICROVM_LIFECYCLES (
                vm_id             TEXT PRIMARY KEY,
                tenant_id         TEXT NOT NULL DEFAULT 'default',
                node_id           TEXT NOT NULL DEFAULT 'hgb-node-01',
                isolation_backend TEXT NOT NULL DEFAULT 'FIRECRACKER_KVM',
                lifecycle_state   TEXT NOT NULL DEFAULT 'IDLE',
                previous_state    TEXT,
                status            TEXT NOT NULL DEFAULT 'IDLE',
                vcpu_count        INTEGER NOT NULL DEFAULT 2,
                mem_size_mib      INTEGER NOT NULL DEFAULT 512,
                boot_latency_ms   REAL NOT NULL DEFAULT 0.0,
                seccomp_profile   TEXT NOT NULL DEFAULT 'seccomp-firecracker-strict-v2',
                jail_socket_path  TEXT,
                metadata          TEXT,
                created_at        TEXT NOT NULL,
                updated_at        TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS IDX_HGB_MVM_LC_TENANT_STATUS
                ON HGB_MICROVM_LIFECYCLES (tenant_id, status, updated_at DESC);",
        )?;
        Ok(())
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| HgbError::Storage("OracleAutonomousBridge mutex poisoned".to_string()))
    }

    // ------------------------------------------------------------------------
    // Mirror CRUD Operations
    // ------------------------------------------------------------------------

    /// Inserts a telemetry event into `HGB_TELEMETRY_EVENTS`.
    pub fn record_telemetry_event(&self, event: &OracleTelemetryEvent) -> Result<()> {
        let now_ms = DateTime::parse_from_rfc3339(&event.created_at)
            .map(|dt| dt.timestamp_millis())
            .unwrap_or_else(|_| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as i64
            });
        let payload_str = serde_json::to_string(&event.payload)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;

        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT OR REPLACE INTO HGB_TELEMETRY_EVENTS (
                event_id, tenant_id, node_id, event_type,
                db_latency_ms, cpu_temp_c, p99_exec_us, payload, created_at, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                event.event_id,
                event.tenant_id,
                event.node_id,
                event.event_type,
                event.db_latency_ms,
                event.cpu_temp_c,
                event.p99_exec_us,
                payload_str,
                event.created_at,
                now_ms,
            ],
        )?;
        Ok(())
    }

    /// Upserts an AST / compiler remediation vector into `HGB_AST_VECTORS`.
    pub fn upsert_ast_vector(&self, record: &OracleAstVectorRecord) -> Result<()> {
        let normalized = project_or_normalize_embedding_128(
            &record.embedding,
            record.error_signature.as_deref(),
        );
        let vec_blob = encode_f32_blob(&normalized);
        let vec_text = serialize_oracle_vector_text(&normalized);

        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO HGB_AST_VECTORS (
                vector_id, tenant_id, crate_name, file_path, symbol_name,
                error_signature, compiler_code, ast_snippet, blake3_hash,
                patch_diff, cyclomatic_complexity, verified_first_green,
                embedding, embedding_vector_text, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
             ON CONFLICT(tenant_id, blake3_hash) DO UPDATE SET
                patch_diff            = excluded.patch_diff,
                ast_snippet           = excluded.ast_snippet,
                error_signature       = excluded.error_signature,
                compiler_code         = excluded.compiler_code,
                cyclomatic_complexity = excluded.cyclomatic_complexity,
                verified_first_green  = excluded.verified_first_green,
                embedding             = excluded.embedding,
                embedding_vector_text = excluded.embedding_vector_text,
                updated_at            = excluded.updated_at",
            params![
                record.vector_id,
                record.tenant_id,
                record.crate_name,
                record.file_path,
                record.symbol_name,
                record.error_signature,
                record.compiler_code,
                record.ast_snippet,
                record.blake3_hash,
                record.patch_diff,
                record.cyclomatic_complexity,
                if record.verified_first_green { 1 } else { 0 },
                vec_blob,
                vec_text,
                record.created_at,
                record.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Inserts or updates a governance audit record in `HGB_PATCH_AUDIT_LEDGER`.
    pub fn record_audit_ledger_entry(&self, entry: &OracleAuditLedgerMirrorRecord) -> Result<()> {
        let violations_str = serde_json::to_string(&entry.policy_violations_json)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;

        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT OR REPLACE INTO HGB_PATCH_AUDIT_LEDGER (
                patch_id, tenant_id, target_crate, target_file, agent_id, model_name,
                pre_hash, post_hash, patch_diff, ed25519_sig, public_key_hex,
                merkle_root, merkle_leaf_hash, compliance_score, policy_verdict,
                policy_violations_json, llm_rationale, approved_by, approved_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
            params![
                entry.patch_id,
                entry.tenant_id,
                entry.target_crate,
                entry.target_file,
                entry.agent_id,
                entry.model_name,
                entry.pre_hash,
                entry.post_hash,
                entry.patch_diff,
                entry.ed25519_sig,
                entry.public_key_hex,
                entry.merkle_root,
                entry.merkle_leaf_hash,
                entry.compliance_score,
                entry.policy_verdict,
                violations_str,
                entry.llm_rationale,
                entry.approved_by,
                entry.approved_at,
                entry.created_at,
            ],
        )?;
        Ok(())
    }

    /// Upserts a Firecracker MicroVM state row in `HGB_MICROVM_RESOURCE_STATE`.
    pub fn upsert_microvm_state(&self, vm: &OracleMicroVmStateRecord) -> Result<()> {
        let meta_str = serde_json::to_string(&vm.metadata)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;

        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT OR REPLACE INTO HGB_MICROVM_RESOURCE_STATE (
                vm_id, tenant_id, node_id, isolation_backend, status,
                vcpu_count, mem_size_mib, target_vcpu_count, target_mem_size_mib,
                p95_db_latency_ms, p99_db_latency_ms, cpu_utilization_pct,
                scale_action, last_scaled_at, heartbeat_at, metadata
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                vm.vm_id,
                vm.tenant_id,
                vm.node_id,
                vm.isolation_backend,
                vm.status,
                vm.vcpu_count as i64,
                vm.mem_size_mib as i64,
                vm.target_vcpu_count.map(|v| v as i64),
                vm.target_mem_size_mib.map(|m| m as i64),
                vm.p95_db_latency_ms,
                vm.p99_db_latency_ms,
                vm.cpu_utilization_pct,
                vm.scale_action,
                vm.last_scaled_at,
                vm.heartbeat_at,
                meta_str,
            ],
        )?;
        conn.execute(
            "INSERT INTO HGB_MICROVM_LIFECYCLES (
                vm_id, tenant_id, node_id, isolation_backend, lifecycle_state,
                previous_state, status, vcpu_count, mem_size_mib, boot_latency_ms,
                seccomp_profile, jail_socket_path, metadata, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?5, ?6, ?7, 0.0, 'seccomp-firecracker-strict-v2', NULL, ?8, ?9, ?9)
             ON CONFLICT(vm_id) DO UPDATE SET
                tenant_id         = excluded.tenant_id,
                node_id           = excluded.node_id,
                isolation_backend = excluded.isolation_backend,
                previous_state    = HGB_MICROVM_LIFECYCLES.lifecycle_state,
                lifecycle_state   = excluded.lifecycle_state,
                status            = excluded.status,
                vcpu_count        = excluded.vcpu_count,
                mem_size_mib      = excluded.mem_size_mib,
                metadata          = excluded.metadata,
                updated_at        = excluded.updated_at",
            params![
                vm.vm_id,
                vm.tenant_id,
                vm.node_id,
                vm.isolation_backend,
                vm.status,
                vm.vcpu_count as i64,
                vm.mem_size_mib as i64,
                meta_str,
                vm.heartbeat_at,
            ],
        )?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // SQLite Episodic Memory & LanceDB Migration to Oracle 23ai 128-D Vectors
    // ------------------------------------------------------------------------

    /// Migrates records from `EpisodicVectorMemoryEngine` (`advanced_vector_memory.rs`)
    /// into normalized 128-D `HGB_AST_VECTORS` rows.
    pub fn migrate_from_episodic_memory(
        &self,
        episodic: &EpisodicVectorMemoryEngine,
        tenant_id: &str,
    ) -> Result<VectorMigrationReport> {
        let probe = vec![0.0f32; crate::advanced_vector_memory::DEFAULT_VECTOR_DIM];
        let matches = episodic
            .query_similar_episodes(&probe, usize::MAX)
            .map_err(HgbError::Storage)?;

        let scanned = matches.len();
        let mut migrated = 0usize;
        let mut skipped = 0usize;

        for m in matches {
            let rec = m.record;
            let diff = rec
                .winning_patch
                .clone()
                .unwrap_or_else(|| format!("// lesson: {}", rec.lesson_learned));
            let corpus = format!(
                "{} {} {}",
                rec.task_spec,
                rec.error_signature.as_deref().unwrap_or_default(),
                rec.compiler_diagnostic.as_deref().unwrap_or_default()
            );

            let projected = project_or_normalize_embedding_128(&rec.embedding, Some(&corpus));
            let oracle_rec = OracleAstVectorRecord::new(
                tenant_id,
                "episodic-memory",
                rec.task_spec.clone(),
                Some(rec.episode_id.clone()),
                rec.error_signature.or(rec.compiler_diagnostic),
                None,
                Some(rec.lesson_learned),
                diff,
                1.0,
                rec.success,
                Some(projected),
            );

            if self.upsert_ast_vector(&oracle_rec).is_ok() {
                migrated += 1;
            } else {
                skipped += 1;
            }
        }

        Ok(VectorMigrationReport {
            source_engine: "EpisodicVectorMemoryEngine".to_string(),
            records_scanned: scanned,
            records_migrated: migrated,
            records_skipped: skipped,
        })
    }

    /// Migrates active vectors from `LanceDbVectorEngine` (`lancedb_vector_engine.rs`)
    /// into normalized 128-D `HGB_AST_VECTORS` rows.
    pub fn migrate_from_lancedb(
        &self,
        lance: &LanceDbVectorEngine,
        tenant_id: &str,
    ) -> Result<VectorMigrationReport> {
        let manifest = lance.manifest();
        if lance.count() == 0 {
            return Ok(VectorMigrationReport {
                source_engine: "LanceDbVectorEngine".to_string(),
                records_scanned: 0,
                records_migrated: 0,
                records_skipped: 0,
            });
        }

        let dim = manifest.dimension;
        let probe_val = 1.0f32 / (dim as f32).sqrt();
        let query = SearchQuery::new(vec![probe_val; dim], manifest.total_records.max(10_000))
            .with_metric(DistanceMetric::Cosine);

        let results = lance.query(&query)?;
        let mut seen = HashSet::new();
        let mut scanned = 0usize;
        let mut migrated = 0usize;
        let mut skipped = 0usize;

        for sr in results {
            if !seen.insert(sr.id.clone()) {
                continue;
            }
            scanned += 1;
            if let Some(full_rec) = lance.get(&sr.id)? {
                let file_path = full_rec
                    .metadata
                    .get("file_path")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&full_rec.id)
                    .to_string();
                let compiler_code = full_rec
                    .metadata
                    .get("compiler_code")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let patch_diff = full_rec
                    .metadata
                    .get("patch_diff")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&full_rec.text)
                    .to_string();

                let projected = project_or_normalize_embedding_128(
                    &full_rec.vector,
                    Some(&full_rec.text),
                );
                let oracle_rec = OracleAstVectorRecord::new(
                    tenant_id,
                    full_rec.partition.clone(),
                    file_path,
                    Some(full_rec.id.clone()),
                    Some(full_rec.text.clone()),
                    compiler_code,
                    Some(full_rec.text.clone()),
                    patch_diff,
                    1.0,
                    true,
                    Some(projected),
                );

                if self.upsert_ast_vector(&oracle_rec).is_ok() {
                    migrated += 1;
                } else {
                    skipped += 1;
                }
            } else {
                skipped += 1;
            }
        }

        Ok(VectorMigrationReport {
            source_engine: "LanceDbVectorEngine".to_string(),
            records_scanned: scanned,
            records_migrated: migrated,
            records_skipped: skipped,
        })
    }

    // ------------------------------------------------------------------------
    // Oracle 23ai VECTOR_DISTANCE Cosine Search + SQL/ORDS Payload Synthesis
    // ------------------------------------------------------------------------

    /// Executes exact cosine `VECTOR_DISTANCE` ranking across mirrored `HGB_AST_VECTORS`
    /// using SIMD acceleration, AND synthesizes authentic Oracle Database 23ai SQL
    /// (`VECTOR_DISTANCE(embedding, TO_VECTOR('...', 128, FLOAT32), COSINE)`) plus an
    /// ORDS REST JSON payload (`build_ords_batch_payload`).
    pub fn vector_similarity_search_oracle_mode(
        &self,
        query_embedding: &[f32],
        top_k: usize,
    ) -> Result<OracleVectorSearchResponse> {
        let k = top_k.max(1);
        let norm_query = project_or_normalize_embedding_128(query_embedding, None);
        let query_vector_literal = serialize_oracle_vector_text(&norm_query);

        let synthesized_oracle_sql = format!(
            "SELECT vector_id, tenant_id, crate_name, file_path, symbol_name, \
             error_signature, compiler_code, blake3_hash, patch_diff, \
             cyclomatic_complexity, verified_first_green, \
             VECTOR_DISTANCE(embedding, TO_VECTOR('{}', 128, FLOAT32), COSINE) AS vector_distance, \
             (1 - VECTOR_DISTANCE(embedding, TO_VECTOR('{}', 128, FLOAT32), COSINE)) AS cosine_similarity \
             FROM HGB_AST_VECTORS \
             ORDER BY VECTOR_DISTANCE(embedding, TO_VECTOR('{}', 128, FLOAT32), COSINE) ASC \
             FETCH FIRST {} ROWS ONLY",
            query_vector_literal, query_vector_literal, query_vector_literal, k
        );

        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT vector_id, tenant_id, crate_name, file_path, symbol_name,
                    error_signature, compiler_code, ast_snippet, blake3_hash,
                    patch_diff, cyclomatic_complexity, verified_first_green,
                    embedding, embedding_vector_text, created_at, updated_at
             FROM HGB_AST_VECTORS",
        )?;

        let rows = stmt.query_map([], |row| {
            let blob: Vec<u8> = row.get(12)?;
            let embedding = decode_f32_blob(&blob);
            let verified_int: i64 = row.get(11)?;

            Ok(OracleAstVectorRecord {
                vector_id: row.get(0)?,
                tenant_id: row.get(1)?,
                crate_name: row.get(2)?,
                file_path: row.get(3)?,
                symbol_name: row.get(4)?,
                error_signature: row.get(5)?,
                compiler_code: row.get(6)?,
                ast_snippet: row.get(7)?,
                blake3_hash: row.get(8)?,
                patch_diff: row.get(9)?,
                cyclomatic_complexity: row.get(10)?,
                verified_first_green: verified_int == 1,
                embedding,
                embedding_vector_text: row.get(13)?,
                created_at: row.get(14)?,
                updated_at: row.get(15)?,
            })
        })?;

        let mut matches = Vec::new();
        for rec in rows.flatten() {
            let cos_sim = simd_cosine_similarity(&norm_query, &rec.embedding);
            let vec_dist = (1.0 - cos_sim).clamp(0.0, 2.0);
            matches.push(OracleAstVectorMatch {
                record: rec,
                vector_distance: vec_dist,
                cosine_similarity: cos_sim,
            });
        }

        matches.sort_by(|a, b| {
            a.vector_distance
                .partial_cmp(&b.vector_distance)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        matches.truncate(k);

        let ords_request_payload = Self::build_ords_batch_payload(
            OrdsBatchTarget::AstVectorSearch,
            json!({
                "query_vector": norm_query,
                "query_vector_text": query_vector_literal,
                "top_k": k,
                "only_verified": true,
                "oracle_sql": synthesized_oracle_sql,
                "local_mirror_hits": matches.len()
            }),
        );

        Ok(OracleVectorSearchResponse {
            matches,
            synthesized_oracle_sql,
            ords_request_payload,
            query_vector_literal,
            vector_dimension: ORACLE_23AI_VECTOR_DIM,
        })
    }

    // ------------------------------------------------------------------------
    // ORDS Batch Payload Builder & Offline-First Outbox Sync
    // ------------------------------------------------------------------------

    /// Builds an ORDS REST JSON payload envelope for the specified endpoint target.
    pub fn build_ords_batch_payload(target: OrdsBatchTarget, body: Value) -> Value {
        let now = Utc::now().to_rfc3339();
        match target {
            OrdsBatchTarget::AstVectorSearch => body,
            OrdsBatchTarget::Telemetry
            | OrdsBatchTarget::AstVectors
            | OrdsBatchTarget::ScaleCallback => {
                if body.is_array() {
                    json!({
                        "batch_id": Uuid::new_v4().to_string(),
                        "generated_at": now,
                        "endpoint": target.relative_path(),
                        "items": body
                    })
                } else if body.get("items").is_some() {
                    body
                } else {
                    json!({
                        "batch_id": Uuid::new_v4().to_string(),
                        "generated_at": now,
                        "endpoint": target.relative_path(),
                        "items": [body]
                    })
                }
            }
            OrdsBatchTarget::AuditLedger => body,
        }
    }

    /// Exports a batch payload directly from the local mirror tables ready for ORDS POST.
    pub fn build_mirror_sync_batch(&self, target: OrdsBatchTarget, limit: usize) -> Result<Value> {
        let lim = limit.max(1) as i64;
        let conn = self.lock_conn()?;
        match target {
            OrdsBatchTarget::Telemetry => {
                let mut stmt = conn.prepare(
                    "SELECT event_id, tenant_id, node_id, event_type,
                            db_latency_ms, cpu_temp_c, p99_exec_us, payload, created_at
                     FROM HGB_TELEMETRY_EVENTS
                     ORDER BY created_at_ms DESC LIMIT ?1",
                )?;
                let items: Vec<Value> = stmt
                    .query_map(params![lim], |row| {
                        let payload_raw: String = row.get(7)?;
                        let payload_val: Value =
                            serde_json::from_str(&payload_raw).unwrap_or(Value::Null);
                        Ok(json!({
                            "event_id": row.get::<_, String>(0)?,
                            "tenant_id": row.get::<_, String>(1)?,
                            "node_id": row.get::<_, String>(2)?,
                            "event_type": row.get::<_, String>(3)?,
                            "db_latency_ms": row.get::<_, f64>(4)?,
                            "cpu_temp_c": row.get::<_, f64>(5)?,
                            "p99_exec_us": row.get::<_, f64>(6)?,
                            "payload": payload_val,
                            "created_at": row.get::<_, String>(8)?,
                        }))
                    })?
                    .flatten()
                    .collect();
                Ok(Self::build_ords_batch_payload(target, Value::Array(items)))
            }
            OrdsBatchTarget::AstVectors => {
                let mut stmt = conn.prepare(
                    "SELECT vector_id, tenant_id, crate_name, file_path, symbol_name,
                            error_signature, compiler_code, ast_snippet, blake3_hash,
                            patch_diff, cyclomatic_complexity, verified_first_green,
                            embedding_vector_text
                     FROM HGB_AST_VECTORS
                     ORDER BY updated_at DESC LIMIT ?1",
                )?;
                let items: Vec<Value> = stmt
                    .query_map(params![lim], |row| {
                        Ok(json!({
                            "vector_id": row.get::<_, String>(0)?,
                            "tenant_id": row.get::<_, String>(1)?,
                            "crate_name": row.get::<_, String>(2)?,
                            "file_path": row.get::<_, String>(3)?,
                            "symbol_name": row.get::<_, Option<String>>(4)?,
                            "error_signature": row.get::<_, Option<String>>(5)?,
                            "compiler_code": row.get::<_, Option<String>>(6)?,
                            "ast_snippet": row.get::<_, Option<String>>(7)?,
                            "blake3_hash": row.get::<_, String>(8)?,
                            "patch_diff": row.get::<_, String>(9)?,
                            "cyclomatic_complexity": row.get::<_, f64>(10)?,
                            "verified_first_green": row.get::<_, i64>(11)? == 1,
                            "embedding_vector_text": row.get::<_, String>(12)?,
                        }))
                    })?
                    .flatten()
                    .collect();
                Ok(Self::build_ords_batch_payload(target, Value::Array(items)))
            }
            OrdsBatchTarget::ScaleCallback => {
                let mut stmt = conn.prepare(
                    "SELECT vm_id, tenant_id, node_id, isolation_backend, status,
                            vcpu_count, mem_size_mib, target_vcpu_count, target_mem_size_mib,
                            p95_db_latency_ms, p99_db_latency_ms, cpu_utilization_pct,
                            scale_action, metadata
                     FROM HGB_MICROVM_RESOURCE_STATE
                     ORDER BY heartbeat_at DESC LIMIT ?1",
                )?;
                let items: Vec<Value> = stmt
                    .query_map(params![lim], |row| {
                        let meta_raw: Option<String> = row.get(13)?;
                        let meta_val: Value = meta_raw
                            .and_then(|s| serde_json::from_str(&s).ok())
                            .unwrap_or_else(|| json!({}));
                        Ok(json!({
                            "vm_id": row.get::<_, String>(0)?,
                            "tenant_id": row.get::<_, String>(1)?,
                            "node_id": row.get::<_, String>(2)?,
                            "isolation_backend": row.get::<_, String>(3)?,
                            "status": row.get::<_, String>(4)?,
                            "vcpu_count": row.get::<_, i64>(5)?,
                            "mem_size_mib": row.get::<_, i64>(6)?,
                            "target_vcpu_count": row.get::<_, Option<i64>>(7)?,
                            "target_mem_size_mib": row.get::<_, Option<i64>>(8)?,
                            "p95_db_latency_ms": row.get::<_, f64>(9)?,
                            "p99_db_latency_ms": row.get::<_, f64>(10)?,
                            "cpu_utilization_pct": row.get::<_, f64>(11)?,
                            "scale_action": row.get::<_, String>(12)?,
                            "metadata": meta_val,
                        }))
                    })?
                    .flatten()
                    .collect();
                Ok(Self::build_ords_batch_payload(target, Value::Array(items)))
            }
            OrdsBatchTarget::AuditLedger => {
                let mut stmt = conn.prepare(
                    "SELECT patch_id, tenant_id, target_crate, target_file, agent_id, model_name,
                            pre_hash, post_hash, patch_diff, ed25519_sig, public_key_hex,
                            merkle_root, merkle_leaf_hash, compliance_score, policy_verdict,
                            policy_violations_json, llm_rationale, approved_by
                     FROM HGB_PATCH_AUDIT_LEDGER
                     ORDER BY created_at DESC LIMIT ?1",
                )?;
                let mut rows = stmt.query_map(params![lim], |row| {
                    let viol_raw: String = row.get(15)?;
                    let viol_val: Value =
                        serde_json::from_str(&viol_raw).unwrap_or_else(|_| json!([]));
                    Ok(json!({
                        "patch_id": row.get::<_, String>(0)?,
                        "tenant_id": row.get::<_, String>(1)?,
                        "target_crate": row.get::<_, String>(2)?,
                        "target_file": row.get::<_, String>(3)?,
                        "agent_id": row.get::<_, String>(4)?,
                        "model_name": row.get::<_, Option<String>>(5)?,
                        "pre_hash": row.get::<_, String>(6)?,
                        "post_hash": row.get::<_, String>(7)?,
                        "patch_diff": row.get::<_, Option<String>>(8)?,
                        "ed25519_sig": row.get::<_, String>(9)?,
                        "public_key_hex": row.get::<_, Option<String>>(10)?,
                        "merkle_root": row.get::<_, String>(11)?,
                        "merkle_leaf_hash": row.get::<_, Option<String>>(12)?,
                        "compliance_score": row.get::<_, f64>(13)?,
                        "policy_verdict": row.get::<_, String>(14)?,
                        "policy_violations": viol_val,
                        "llm_rationale": row.get::<_, Option<String>>(16)?,
                        "approved_by": row.get::<_, Option<String>>(17)?,
                    }))
                })?;
                Ok(rows.next().and_then(|r| r.ok()).unwrap_or_else(|| json!({})))
            }
            OrdsBatchTarget::AstVectorSearch => Ok(json!({})),
        }
    }

    /// Generates an authenticated ORDS REST payload, persists it transactionally into
    /// `HGB_ORDS_OUTBOX` (offline-first durability), and dispatches a live async HTTP/1.1 POST
    /// over TCP when `config.base_url` is a reachable `http://` endpoint.
    pub async fn sync_to_ords_endpoint(
        &self,
        config: &OrdsSyncConfig,
        target: OrdsBatchTarget,
        payload: &Value,
    ) -> Result<OrdsSyncReceipt> {
        let batch_payload = Self::build_ords_batch_payload(target, payload.clone());
        let payload_json = serde_json::to_string(&batch_payload)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;
        let payload_blake3 = blake3::hash(payload_json.as_bytes()).to_hex().to_string();
        let hmac_signature = config
            .hmac_secret
            .as_deref()
            .map(|s| compute_hmac_sha256_hex(payload_json.as_bytes(), s))
            .unwrap_or_default();

        let outbox_id = format!("ords-{}", Uuid::new_v4());
        let endpoint_path = target.relative_path().to_string();
        let now = Utc::now().to_rfc3339();

        // 1. Persist transactionally in offline-first outbox BEFORE attempting network I/O
        {
            let conn = self.lock_conn()?;
            conn.execute(
                "INSERT INTO HGB_ORDS_OUTBOX (
                    outbox_id, endpoint_path, http_method, payload_json,
                    payload_blake3, hmac_signature, status, retry_count, created_at
                 ) VALUES (?1, ?2, 'POST', ?3, ?4, ?5, 'QUEUED', 0, ?6)",
                params![
                    outbox_id,
                    endpoint_path,
                    payload_json,
                    payload_blake3,
                    hmac_signature,
                    now,
                ],
            )?;
        }

        let base_url = config
            .base_url
            .clone()
            .unwrap_or_else(|| "offline://local-mirror/ords/hagibis/v1".to_string());
        let full_url = format!("{}/{}", base_url.trim_end_matches('/'), endpoint_path);

        // 2. Attempt live HTTP POST if an `http://` ORDS URL is configured
        let mut dispatched_live = false;
        let mut http_status: Option<u16> = None;
        let mut response_body: Option<String> = None;
        let message: String;

        if let Some(ref url) = config.base_url {
            if url.starts_with("http://") {
                match send_http_post_json(
                    &full_url,
                    &payload_json,
                    config.bearer_token.as_deref(),
                    if hmac_signature.is_empty() {
                        None
                    } else {
                        Some(hmac_signature.as_str())
                    },
                    Duration::from_millis(config.timeout_ms.max(200)),
                )
                .await
                {
                    Ok((status, body)) if (200..300).contains(&status) => {
                        dispatched_live = true;
                        http_status = Some(status);
                        response_body = Some(body);
                        message = format!(
                            "Synced payload '{}' live to ORDS endpoint {} (HTTP {})",
                            outbox_id, full_url, status
                        );
                        let conn = self.lock_conn()?;
                        conn.execute(
                            "UPDATE HGB_ORDS_OUTBOX
                             SET status = 'SYNCED', last_http_status = ?1, synced_at = ?2
                             WHERE outbox_id = ?3",
                            params![status as i64, Utc::now().to_rfc3339(), outbox_id],
                        )?;
                    }
                    Ok((status, body)) => {
                        http_status = Some(status);
                        response_body = Some(body.clone());
                        message = format!(
                            "ORDS endpoint {} returned HTTP {}; retained in offline outbox for retry",
                            full_url, status
                        );
                        let conn = self.lock_conn()?;
                        conn.execute(
                            "UPDATE HGB_ORDS_OUTBOX
                             SET status = 'FAILED_RETRY', retry_count = retry_count + 1,
                                 last_http_status = ?1, last_error = ?2
                             WHERE outbox_id = ?3",
                            params![status as i64, body, outbox_id],
                        )?;
                    }
                    Err(err) => {
                        message = format!(
                            "ORDS endpoint {} unreachable ({}); safely queued in HGB_ORDS_OUTBOX",
                            full_url, err
                        );
                        let conn = self.lock_conn()?;
                        conn.execute(
                            "UPDATE HGB_ORDS_OUTBOX
                             SET status = 'QUEUED', retry_count = retry_count + 1, last_error = ?1
                             WHERE outbox_id = ?2",
                            params![err, outbox_id],
                        )?;
                    }
                }
            } else {
                // HTTPS/TLS or custom URI scheme: safely queued with signed envelope for ORDS relay
                message = format!(
                    "Signed ORDS payload queued in HGB_ORDS_OUTBOX for TLS relay to {}",
                    full_url
                );
            }
        } else {
            message = "Offline mode (HGB_ORACLE_ORDS_URL unset): persisted in HGB_ORDS_OUTBOX".to_string();
        }

        let pending_outbox_count = self.pending_outbox_count()?;
        Ok(OrdsSyncReceipt {
            outbox_id,
            endpoint_url: full_url,
            queued_offline: !dispatched_live,
            dispatched_live,
            http_status,
            response_body,
            payload_blake3,
            hmac_signature,
            pending_outbox_count,
            message,
        })
    }

    /// Replays queued / failed outbox entries against a live ORDS endpoint.
    pub async fn drain_ords_outbox(
        &self,
        config: &OrdsSyncConfig,
        max_items: usize,
    ) -> Result<Vec<OrdsSyncReceipt>> {
        let items: Vec<(String, String, String, String, String)> = {
            let conn = self.lock_conn()?;
            let mut stmt = conn.prepare(
                "SELECT outbox_id, endpoint_path, payload_json, payload_blake3, hmac_signature
                 FROM HGB_ORDS_OUTBOX
                 WHERE status IN ('QUEUED', 'FAILED_RETRY')
                 ORDER BY created_at ASC
                 LIMIT ?1",
            )?;
            let mapped = stmt
                .query_map(params![max_items.max(1) as i64], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                })?
                .flatten()
                .collect();
            mapped
        };

        let mut receipts = Vec::with_capacity(items.len());
        for (outbox_id, endpoint_path, payload_json, payload_blake3, hmac_signature) in items {
            let base_url = config
                .base_url
                .clone()
                .unwrap_or_else(|| "offline://local-mirror/ords/hagibis/v1".to_string());
            let full_url = format!("{}/{}", base_url.trim_end_matches('/'), endpoint_path);

            let mut dispatched_live = false;
            let mut http_status = None;
            let mut response_body = None;
            let message;

            if let Some(ref url) = config.base_url {
                if url.starts_with("http://") {
                    match send_http_post_json(
                        &full_url,
                        &payload_json,
                        config.bearer_token.as_deref(),
                        if hmac_signature.is_empty() {
                            None
                        } else {
                            Some(hmac_signature.as_str())
                        },
                        Duration::from_millis(config.timeout_ms.max(200)),
                    )
                    .await
                    {
                        Ok((status, body)) if (200..300).contains(&status) => {
                            dispatched_live = true;
                            http_status = Some(status);
                            response_body = Some(body);
                            message = format!("Outbox '{}' drained to {} (HTTP {})", outbox_id, full_url, status);
                            let conn = self.lock_conn()?;
                            conn.execute(
                                "UPDATE HGB_ORDS_OUTBOX
                                 SET status = 'SYNCED', last_http_status = ?1, synced_at = ?2
                                 WHERE outbox_id = ?3",
                                params![status as i64, Utc::now().to_rfc3339(), outbox_id],
                            )?;
                        }
                        Ok((status, body)) => {
                            http_status = Some(status);
                            response_body = Some(body.clone());
                            message = format!("Outbox '{}' retry HTTP {}", outbox_id, status);
                            let conn = self.lock_conn()?;
                            conn.execute(
                                "UPDATE HGB_ORDS_OUTBOX
                                 SET status = 'FAILED_RETRY', retry_count = retry_count + 1,
                                     last_http_status = ?1, last_error = ?2
                                 WHERE outbox_id = ?3",
                                params![status as i64, body, outbox_id],
                            )?;
                        }
                        Err(e) => {
                            message = format!("Outbox '{}' remains queued: {}", outbox_id, e);
                        }
                    }
                } else {
                    message = "HTTPS relay queued".to_string();
                }
            } else {
                message = "Offline mode".to_string();
            }

            receipts.push(OrdsSyncReceipt {
                outbox_id,
                endpoint_url: full_url,
                queued_offline: !dispatched_live,
                dispatched_live,
                http_status,
                response_body,
                payload_blake3,
                hmac_signature,
                pending_outbox_count: self.pending_outbox_count()?,
                message,
            });
        }
        Ok(receipts)
    }

    pub fn pending_outbox_count(&self) -> Result<usize> {
        let conn = self.lock_conn()?;
        let cnt: i64 = conn.query_row(
            "SELECT count(*) FROM HGB_ORDS_OUTBOX WHERE status IN ('QUEUED', 'FAILED_RETRY')",
            [],
            |r| r.get(0),
        )?;
        Ok(cnt.max(0) as usize)
    }

    // ------------------------------------------------------------------------
    // DB Latency Evaluation -> Firecracker MicroVM Scaling Signal
    // ------------------------------------------------------------------------

    /// Evaluates rolling DB transaction latency percentiles (`p50`, `p95`, `p99`) in
    /// `HGB_TELEMETRY_EVENTS`, compares against `threshold_ms`, updates target vCPU/RAM
    /// in `HGB_MICROVM_RESOURCE_STATE`, and emits Firecracker scaling directives.
    pub fn evaluate_db_latency_and_scale_signal(
        &self,
        tenant_id: &str,
        threshold_ms: f64,
        window_ms: u64,
    ) -> Result<LatencyScaleEvaluation> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        let cutoff_ms = now_ms.saturating_sub(window_ms as i64);

        let conn = self.lock_conn()?;

        let mut latencies = Vec::new();
        let mut temp_sum = 0.0f64;
        {
            let mut stmt = conn.prepare(
                "SELECT db_latency_ms, cpu_temp_c
                 FROM HGB_TELEMETRY_EVENTS
                 WHERE tenant_id = ?1 AND created_at_ms >= ?2
                 ORDER BY db_latency_ms ASC",
            )?;
            let rows = stmt.query_map(params![tenant_id, cutoff_ms], |row| {
                Ok((row.get::<_, f64>(0)?, row.get::<_, f64>(1)?))
            })?;
            for pair in rows.flatten() {
                latencies.push(pair.0);
                temp_sum += pair.1;
            }
        }

        let sample_count = latencies.len();
        let (p50, p95, p99, avg_temp) = if sample_count == 0 {
            (0.0, 0.0, 0.0, 0.0)
        } else {
            (
                percentile_sorted(&latencies, 0.50),
                percentile_sorted(&latencies, 0.95),
                percentile_sorted(&latencies, 0.99),
                temp_sum / sample_count as f64,
            )
        };

        let threshold_breached = sample_count > 0 && (p99 > threshold_ms || p95 > threshold_ms);
        let scale_action = if threshold_breached {
            MicroVmScaleAction::ScaleUp
        } else if sample_count >= 5 && p99 < threshold_ms * 0.25 {
            MicroVmScaleAction::ScaleDown
        } else {
            MicroVmScaleAction::Hold
        };

        // Read active VMs and compute new allocations
        let mut vm_rows: Vec<(String, String, u32, u32)> = Vec::new();
        {
            let mut vm_stmt = conn.prepare(
                "SELECT vm_id, node_id, vcpu_count, mem_size_mib
                 FROM HGB_MICROVM_RESOURCE_STATE
                 WHERE tenant_id = ?1 AND status IN ('IDLE', 'RUNNING', 'SCALING')
                 ORDER BY cpu_utilization_pct DESC",
            )?;
            let rows = vm_stmt.query_map(params![tenant_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?.max(1) as u32,
                    row.get::<_, i64>(3)?.max(128) as u32,
                ))
            })?;
            for item in rows.flatten() {
                vm_rows.push(item);
            }
        }

        let now_iso = Utc::now().to_rfc3339();
        let mut directives = Vec::with_capacity(vm_rows.len());

        for (vm_id, node_id, cur_vcpu, cur_mem) in vm_rows {
            let (target_vcpu, target_mem) = match scale_action {
                MicroVmScaleAction::ScaleUp => {
                    let bump = ((cur_vcpu as f32) * 0.5).ceil().max(1.0) as u32;
                    ((cur_vcpu + bump).min(16), (cur_mem + 512).min(16_384))
                }
                MicroVmScaleAction::ScaleDown if cur_vcpu > 2 => {
                    (cur_vcpu.saturating_sub(1).max(2), cur_mem.saturating_sub(256).max(512))
                }
                _ => (cur_vcpu, cur_mem),
            };

            conn.execute(
                "UPDATE HGB_MICROVM_RESOURCE_STATE
                 SET target_vcpu_count = ?1,
                     target_mem_size_mib = ?2,
                     p95_db_latency_ms = ?3,
                     p99_db_latency_ms = ?4,
                     scale_action = ?5,
                     last_scaled_at = CASE WHEN ?6 = 1 THEN ?7 ELSE last_scaled_at END
                 WHERE vm_id = ?8",
                params![
                    target_vcpu as i64,
                    target_mem as i64,
                    p95,
                    p99,
                    scale_action.as_str(),
                    if threshold_breached { 1 } else { 0 },
                    now_iso,
                    vm_id,
                ],
            )?;

            directives.push(MicroVmScaleDirective {
                vm_id,
                node_id,
                current_vcpu: cur_vcpu,
                target_vcpu,
                current_mem_mib: cur_mem,
                target_mem_mib: target_mem,
                action: scale_action,
            });
        }

        let scale_webhook_payload = json!({
            "tenant_id": tenant_id,
            "triggered_at": now_iso,
            "reason": if threshold_breached { "DB_LATENCY_THRESHOLD_BREACH" } else { "PERIODIC_EVALUATION" },
            "threshold_ms": threshold_ms,
            "p95_db_latency_ms": p95,
            "p99_db_latency_ms": p99,
            "scale_action": scale_action.as_str(),
            "directives": directives,
        });

        Ok(LatencyScaleEvaluation {
            tenant_id: tenant_id.to_string(),
            sample_count,
            p50_db_latency_ms: p50,
            p95_db_latency_ms: p95,
            p99_db_latency_ms: p99,
            avg_cpu_temp_c: avg_temp,
            threshold_ms,
            threshold_breached,
            scale_action,
            directives,
            scale_webhook_payload,
        })
    }

    /// Returns mirror row counts across all mirrored Oracle 23ai tables.
    pub fn stats(&self) -> Result<OracleMirrorStats> {
        let conn = self.lock_conn()?;
        let tel: i64 = conn.query_row("SELECT count(*) FROM HGB_TELEMETRY_EVENTS", [], |r| r.get(0))?;
        let vecs: i64 = conn.query_row("SELECT count(*) FROM HGB_AST_VECTORS", [], |r| r.get(0))?;
        let audit: i64 = conn.query_row("SELECT count(*) FROM HGB_PATCH_AUDIT_LEDGER", [], |r| r.get(0))?;
        let vms: i64 = conn.query_row("SELECT count(*) FROM HGB_MICROVM_RESOURCE_STATE", [], |r| r.get(0))?;
        let pending: i64 = conn.query_row(
            "SELECT count(*) FROM HGB_ORDS_OUTBOX WHERE status IN ('QUEUED', 'FAILED_RETRY')",
            [],
            |r| r.get(0),
        )?;
        let synced: i64 = conn.query_row(
            "SELECT count(*) FROM HGB_ORDS_OUTBOX WHERE status = 'SYNCED'",
            [],
            |r| r.get(0),
        )?;

        Ok(OracleMirrorStats {
            db_path: self.db_path.display().to_string(),
            telemetry_events_count: tel.max(0) as usize,
            ast_vectors_count: vecs.max(0) as usize,
            audit_ledger_count: audit.max(0) as usize,
            microvm_states_count: vms.max(0) as usize,
            pending_outbox_count: pending.max(0) as usize,
            synced_outbox_count: synced.max(0) as usize,
        })
    }
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let idx = ((sorted.len() - 1) as f64 * p.clamp(0.0, 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Lightweight zero-extra-dependency async HTTP/1.1 JSON POST over Tokio TCP.
async fn send_http_post_json(
    full_url: &str,
    body_json: &str,
    bearer_token: Option<&str>,
    hmac_sig_hex: Option<&str>,
    req_timeout: Duration,
) -> std::result::Result<(u16, String), String> {
    let stripped = full_url
        .strip_prefix("http://")
        .ok_or_else(|| "Only plain http:// URLs supported over raw Tokio TCP".to_string())?;
    let (host_port, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/"),
    };
    let connect_addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{}:80", host_port)
    };

    let mut stream = timeout(req_timeout, TcpStream::connect(&connect_addr))
        .await
        .map_err(|_| format!("Connection timeout to {}", connect_addr))?
        .map_err(|e| format!("TCP connect error: {}", e))?;

    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        path,
        host_port,
        body_json.len()
    );
    if let Some(token) = bearer_token {
        req.push_str(&format!("Authorization: Bearer {}\r\n", token));
    }
    if let Some(sig) = hmac_sig_hex {
        req.push_str(&format!("X-Hagibis-Signature-256: sha256={}\r\n", sig));
    }
    req.push_str("\r\n");
    req.push_str(body_json);

    timeout(req_timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "HTTP write timeout".to_string())?
        .map_err(|e| format!("HTTP write error: {}", e))?;

    let mut raw_resp = Vec::new();
    timeout(req_timeout, stream.read_to_end(&mut raw_resp))
        .await
        .map_err(|_| "HTTP read timeout".to_string())?
        .map_err(|e| format!("HTTP read error: {}", e))?;

    let resp_str = String::from_utf8_lossy(&raw_resp);
    let (head, body) = resp_str
        .split_once("\r\n\r\n")
        .unwrap_or((resp_str.as_ref(), ""));
    let status_line = head.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("Malformed HTTP response status: '{}'", status_line))?;

    Ok((status_code, body.to_string()))
}

// ============================================================================
// 5. Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lancedb_vector_engine::VectorRecord;
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    #[test]
    fn test_oracle_mirror_schema_initialization_and_crud() {
        let dir = tempdir().unwrap();
        let bridge = OracleAutonomousBridge::new(dir.path()).unwrap();
        assert!(bridge.db_path.ends_with(ORACLE_MIRROR_DB_FILENAME));

        let tel = OracleTelemetryEvent::new(
            "tenant-acme",
            "node-kvm-01",
            "DB_TX_METRIC",
            14.25,
            58.5,
            420.0,
            json!({"tx_rate": 1840, "region": "us-ashburn-1"}),
        );
        bridge.record_telemetry_event(&tel).unwrap();

        let vec_rec = OracleAstVectorRecord::new(
            "tenant-acme",
            "hgb-storage",
            "crates/hgb-storage/src/lib.rs",
            Some("get_record".to_string()),
            Some("error[E0308]: mismatched types: expected String, found &str".to_string()),
            Some("E0308".to_string()),
            Some("let key: String = raw_key;".to_string()),
            "+ let key: String = raw_key.to_string();",
            2.5,
            true,
            None,
        );
        assert_eq!(vec_rec.embedding.len(), ORACLE_23AI_VECTOR_DIM);
        assert!(vec_rec.embedding_vector_text.starts_with('['));
        assert!(vec_rec.embedding_vector_text.ends_with(']'));
        bridge.upsert_ast_vector(&vec_rec).unwrap();

        let audit_rec = OracleAuditLedgerMirrorRecord {
            patch_id: "patch-audit-001".to_string(),
            tenant_id: "tenant-acme".to_string(),
            target_crate: "hgb-storage".to_string(),
            target_file: "crates/hgb-storage/src/lib.rs".to_string(),
            agent_id: "hagibis-autopoietic".to_string(),
            model_name: Some("hagibis-slm-coder".to_string()),
            pre_hash: "a".repeat(64),
            post_hash: "b".repeat(64),
            patch_diff: Some("+ .to_string()".to_string()),
            ed25519_sig: "c".repeat(128),
            public_key_hex: Some("d".repeat(64)),
            merkle_root: "e".repeat(64),
            merkle_leaf_hash: Some("f".repeat(64)),
            compliance_score: 98.5,
            policy_verdict: "APPROVED".to_string(),
            policy_violations_json: json!([]),
            llm_rationale: Some("Zero policy violations detected".to_string()),
            approved_by: Some("AUTOPOIETIC_POLICY_GATE".to_string()),
            approved_at: Some(Utc::now().to_rfc3339()),
            created_at: Utc::now().to_rfc3339(),
        };
        bridge.record_audit_ledger_entry(&audit_rec).unwrap();

        let stats = bridge.stats().unwrap();
        assert_eq!(stats.telemetry_events_count, 1);
        assert_eq!(stats.ast_vectors_count, 1);
        assert_eq!(stats.audit_ledger_count, 1);
    }

    #[test]
    fn test_sqlite_and_lancedb_to_oracle_23ai_vector_migration() {
        let dir = tempdir().unwrap();
        let bridge = OracleAutonomousBridge::new(dir.path()).unwrap();

        // 1. EpisodicVectorMemoryEngine (64-D) -> Oracle 23ai (128-D)
        let episodic = EpisodicVectorMemoryEngine::new(dir.path().join("ep")).unwrap();
        episodic
            .record_episode(
                "Fix E0308 mismatched types in storage bridge",
                Some("E0308: mismatched types"),
                Some("error[E0308]: expected String, found &str"),
                Some("+ .to_owned()"),
                "Convert borrowed &str slice to owned String",
                true,
                None,
            )
            .unwrap();

        let ep_report = bridge
            .migrate_from_episodic_memory(&episodic, "tenant-prod")
            .unwrap();
        assert_eq!(ep_report.records_scanned, 1);
        assert_eq!(ep_report.records_migrated, 1);

        // 2. LanceDbVectorEngine (32-D) -> Oracle 23ai (128-D)
        let lance_dir = dir.path().join("lance_db");
        let lance = LanceDbVectorEngine::open_or_create(&lance_dir, 32, DistanceMetric::Cosine).unwrap();
        let rec1 = VectorRecord::new("lance-e0597", vec![0.25f32; 32])
            .with_partition("hgb-core")
            .with_text("error[E0597]: borrowed value does not live long enough")
            .with_metadata(json!({
                "file_path": "crates/hgb-core/src/session.rs",
                "compiler_code": "E0597",
                "patch_diff": "+ let owned = val.clone();"
            }));
        lance.upsert(vec![rec1]).unwrap();

        let lance_report = bridge.migrate_from_lancedb(&lance, "tenant-prod").unwrap();
        assert_eq!(lance_report.records_scanned, 1);
        assert_eq!(lance_report.records_migrated, 1);

        let stats = bridge.stats().unwrap();
        assert_eq!(stats.ast_vectors_count, 2);
    }

    #[test]
    fn test_vector_distance_cosine_ranking_and_23ai_sql_synthesis() {
        let dir = tempdir().unwrap();
        let bridge = OracleAutonomousBridge::new(dir.path()).unwrap();

        let r_type_mismatch = OracleAstVectorRecord::new(
            "default",
            "hgb-core",
            "src/parser.rs",
            Some("parse_token".to_string()),
            Some("error[E0308]: mismatched types expected String found &str".to_string()),
            Some("E0308".to_string()),
            Some("fn parse_token(s: &str) -> String { s }".to_string()),
            "+ s.to_string()",
            1.5,
            true,
            None,
        );
        let r_lifetime = OracleAstVectorRecord::new(
            "default",
            "hgb-mesh",
            "src/peer.rs",
            Some("borrow_frame".to_string()),
            Some("error[E0597]: borrowed value does not live long enough in async move".to_string()),
            Some("E0597".to_string()),
            Some("let r = &buf; tokio::spawn(async move { use_buf(r); });".to_string()),
            "+ let owned = buf.clone();",
            3.0,
            true,
            None,
        );
        let r_deadlock = OracleAstVectorRecord::new(
            "default",
            "hgb-daemon",
            "src/lock.rs",
            Some("update_ring".to_string()),
            Some("RwLock write guard held across await point causing deadlock".to_string()),
            Some("CLIPPY_AWAIT_HOLDING_LOCK".to_string()),
            Some("let g = state.write(); do_io().await;".to_string()),
            "+ { let g = state.write(); } do_io().await;",
            2.0,
            true,
            None,
        );

        bridge.upsert_ast_vector(&r_type_mismatch).unwrap();
        bridge.upsert_ast_vector(&r_lifetime).unwrap();
        bridge.upsert_ast_vector(&r_deadlock).unwrap();

        let query_vec = synthesize_ast_error_embedding_128(
            "error[E0308]: mismatched types expected String found &str in parse_token",
        );
        let resp = bridge
            .vector_similarity_search_oracle_mode(&query_vec, 2)
            .unwrap();

        assert_eq!(resp.vector_dimension, 128);
        assert_eq!(resp.matches.len(), 2);
        assert_eq!(
            resp.matches[0].record.compiler_code.as_deref(),
            Some("E0308"),
            "Expected E0308 mismatched-types patch to rank #1 by cosine VECTOR_DISTANCE"
        );
        assert!(resp.matches[0].vector_distance < resp.matches[1].vector_distance);
        assert!(resp.matches[0].cosine_similarity > resp.matches[1].cosine_similarity);
        assert!(resp.synthesized_oracle_sql.contains("VECTOR_DISTANCE(embedding, TO_VECTOR("));
        assert!(resp.synthesized_oracle_sql.contains("COSINE)"));
        assert!(resp.synthesized_oracle_sql.contains("FETCH FIRST 2 ROWS ONLY"));
        assert_eq!(resp.ords_request_payload["top_k"], 2);
    }

    #[tokio::test]
    async fn test_ords_batch_serialization_offline_outbox_and_live_http_sync() {
        let dir = tempdir().unwrap();
        let bridge = OracleAutonomousBridge::new(dir.path()).unwrap();

        let telemetry_payload = json!({
            "tenant_id": "tenant-prod",
            "node_id": "kvm-node-01",
            "event_type": "DB_TX_METRIC",
            "db_latency_ms": 22.5,
            "cpu_temp_c": 54.0,
            "p99_exec_us": 810.0,
        });

        // 1. Offline mode queues safely in HGB_ORDS_OUTBOX
        let offline_cfg = OrdsSyncConfig {
            base_url: None,
            bearer_token: Some("tok-123".to_string()),
            hmac_secret: Some("super-secret-key".to_string()),
            timeout_ms: 1000,
        };
        let offline_receipt = bridge
            .sync_to_ords_endpoint(&offline_cfg, OrdsBatchTarget::Telemetry, &telemetry_payload)
            .await
            .unwrap();
        assert!(offline_receipt.queued_offline);
        assert!(!offline_receipt.dispatched_live);
        assert!(!offline_receipt.hmac_signature.is_empty());
        assert_eq!(offline_receipt.pending_outbox_count, 1);

        // 2. Spin up real local HTTP TCP server simulating ORDS endpoint & verify live sync + drain
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                assert!(req.contains("POST /ords/hagibis/v1/telemetry/ HTTP/1.1"));
                assert!(req.contains("Authorization: Bearer tok-123"));
                assert!(req.contains("X-Hagibis-Signature-256: sha256="));

                let body = r#"{"status":"accepted","events_ingested":1}"#;
                let resp = format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let live_cfg = OrdsSyncConfig {
            base_url: Some(format!("http://{}/ords/hagibis/v1", addr)),
            bearer_token: Some("tok-123".to_string()),
            hmac_secret: Some("super-secret-key".to_string()),
            timeout_ms: 2000,
        };

        // Drain the queued offline record first
        let drained = bridge.drain_ords_outbox(&live_cfg, 10).await.unwrap();
        assert_eq!(drained.len(), 1);
        assert!(drained[0].dispatched_live);
        assert_eq!(drained[0].http_status, Some(201));

        // Send a second live batch directly
        let live_receipt = bridge
            .sync_to_ords_endpoint(&live_cfg, OrdsBatchTarget::Telemetry, &telemetry_payload)
            .await
            .unwrap();
        assert!(live_receipt.dispatched_live);
        assert_eq!(live_receipt.http_status, Some(201));
        assert_eq!(bridge.pending_outbox_count().unwrap(), 0);

        server_task.await.unwrap();
    }

    #[test]
    fn test_db_latency_spike_triggers_microvm_reallocation() {
        let dir = tempdir().unwrap();
        let bridge = OracleAutonomousBridge::new(dir.path()).unwrap();

        bridge
            .upsert_microvm_state(&OracleMicroVmStateRecord {
                vm_id: "fc-vm-worker-01".to_string(),
                tenant_id: "tenant-prod".to_string(),
                node_id: "host-01".to_string(),
                isolation_backend: "FIRECRACKER_KVM".to_string(),
                status: "RUNNING".to_string(),
                vcpu_count: 2,
                mem_size_mib: 512,
                target_vcpu_count: Some(2),
                target_mem_size_mib: Some(512),
                p95_db_latency_ms: 12.0,
                p99_db_latency_ms: 18.0,
                cpu_utilization_pct: 64.0,
                scale_action: "HOLD".to_string(),
                last_scaled_at: None,
                heartbeat_at: Utc::now().to_rfc3339(),
                metadata: json!({"pool": "autonomous-healer"}),
            })
            .unwrap();

        // Ingest normal baseline samples plus severe latency spikes (> 120ms threshold)
        for lat in [12.0, 15.0, 18.0, 22.0, 25.0, 185.0, 240.0] {
            let ev = OracleTelemetryEvent::new(
                "tenant-prod",
                "host-01",
                "DB_TX_METRIC",
                lat,
                63.0,
                lat * 1000.0,
                json!({"op": "VECTOR_DISTANCE"}),
            );
            bridge.record_telemetry_event(&ev).unwrap();
        }

        let eval = bridge
            .evaluate_db_latency_and_scale_signal(
                "tenant-prod",
                DEFAULT_LATENCY_SPIKE_THRESHOLD_MS,
                60_000,
            )
            .unwrap();

        assert!(eval.threshold_breached);
        assert_eq!(eval.scale_action, MicroVmScaleAction::ScaleUp);
        assert!(eval.p99_db_latency_ms > 120.0);
        assert_eq!(eval.directives.len(), 1);
        assert_eq!(eval.directives[0].current_vcpu, 2);
        assert!(eval.directives[0].target_vcpu > 2);
        assert!(eval.directives[0].target_mem_mib > 512);
        assert_eq!(
            eval.scale_webhook_payload["reason"],
            "DB_LATENCY_THRESHOLD_BREACH"
        );
    }
}

// ============================================================================
// 6. Enterprise Oracle Bridge Job Dispatch & 128-D Vector Sync (Section B)
// ============================================================================

/// Request payload dispatched from Power Platform, Edge Worker, or Oracle APEX
/// into `OracleAutonomousBridge::dispatch_oracle_bridge_job`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OracleBridgeJobRequest {
    pub job_type: String,
    pub payload: Value,
    #[serde(default)]
    pub operator_id: Option<String>,
    #[serde(default)]
    pub trace_id: Option<String>,
}

/// Receipt returned after durable SQLite mirror persistence and ORDS batch queueing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OracleBridgeJobReceipt {
    pub job_id: String,
    pub job_type: String,
    pub status: String,
    pub vector_sync_status: Option<String>,
    pub recorded_at_ms: i64,
    pub mirror_outbox_id: Option<String>,
}

impl OracleAutonomousBridge {
    fn ensure_oracle_bridge_jobs_table(&self) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS oracle_bridge_jobs (
                job_id             TEXT PRIMARY KEY,
                job_type           TEXT NOT NULL,
                status             TEXT NOT NULL,
                vector_sync_status TEXT,
                operator_id        TEXT,
                trace_id           TEXT,
                payload_json       TEXT NOT NULL,
                mirror_outbox_id   TEXT,
                recorded_at_ms     INTEGER NOT NULL,
                created_at         TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS IDX_ORACLE_BRIDGE_JOBS_TYPE_TS
                ON oracle_bridge_jobs (job_type, recorded_at_ms DESC);",
        )?;
        Ok(())
    }

    fn enqueue_ords_batch_record(&self, endpoint_path: &str, body: &Value) -> Result<String> {
        let payload_json =
            serde_json::to_string(body).map_err(|e| HgbError::Serialization(e.to_string()))?;
        let payload_blake3 = blake3::hash(payload_json.as_bytes()).to_hex().to_string();
        let hmac_signature = OrdsSyncConfig::from_env()
            .hmac_secret
            .as_deref()
            .map(|s| compute_hmac_sha256_hex(payload_json.as_bytes(), s))
            .unwrap_or_default();
        let outbox_id = format!("ords-{}", Uuid::new_v4());
        let now_iso = Utc::now().to_rfc3339();

        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO HGB_ORDS_OUTBOX (
                outbox_id, endpoint_path, http_method, payload_json,
                payload_blake3, hmac_signature, status, retry_count, created_at
             ) VALUES (?1, ?2, 'POST', ?3, ?4, ?5, 'QUEUED', 0, ?6)",
            params![
                outbox_id,
                endpoint_path,
                payload_json,
                payload_blake3,
                hmac_signature,
                now_iso,
            ],
        )?;
        Ok(outbox_id)
    }

    /// Dispatches an enterprise Oracle Bridge job (`HEAL`, `ROLLBACK`, `TELEMETRY`,
    /// or `VECTOR_SYNC`), persisting the job in `oracle_bridge_jobs`, normalizing and
    /// deduplicating 128-D vectors on `VECTOR_SYNC`, and queueing an authenticated ORDS
    /// outbox batch entry.
    pub fn dispatch_oracle_bridge_job(
        &self,
        req: &OracleBridgeJobRequest,
    ) -> Result<OracleBridgeJobReceipt> {
        let job_type = req.job_type.trim().to_uppercase();
        if !matches!(
            job_type.as_str(),
            "VECTOR_SYNC" | "HEAL" | "ROLLBACK" | "TELEMETRY"
        ) {
            return Err(HgbError::InvalidInput(format!(
                "Unsupported oracle bridge job_type '{}'; expected HEAL, ROLLBACK, TELEMETRY, or VECTOR_SYNC",
                req.job_type
            )));
        }

        if !req.payload.is_object() {
            return Err(HgbError::InvalidInput(
                "OracleBridgeJobRequest.payload must be a JSON object".to_string(),
            ));
        }

        self.ensure_oracle_bridge_jobs_table()?;

        let recorded_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        let now_iso = Utc::now().to_rfc3339();
        let job_id = format!("bridge-{}", Uuid::new_v4());

        let mut vector_sync_status: Option<String> = None;
        let status: String;
        let mirror_outbox_id: String;

        match job_type.as_str() {
            "VECTOR_SYNC" => {
                let raw_arr = req
                    .payload
                    .get("embedding")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| {
                        HgbError::InvalidInput(
                            "VECTOR_SYNC requires a non-empty numeric 'embedding' array in payload"
                                .to_string(),
                        )
                    })?;

                if raw_arr.is_empty() {
                    return Err(HgbError::InvalidInput(
                        "VECTOR_SYNC 'embedding' array must not be empty".to_string(),
                    ));
                }

                let mut raw_vec = Vec::with_capacity(raw_arr.len());
                for val in raw_arr {
                    let f = val.as_f64().ok_or_else(|| {
                        HgbError::InvalidInput(
                            "VECTOR_SYNC 'embedding' elements must be finite numbers".to_string(),
                        )
                    })?;
                    if !f.is_finite() {
                        return Err(HgbError::InvalidInput(
                            "VECTOR_SYNC 'embedding' contains non-finite value".to_string(),
                        ));
                    }
                    raw_vec.push(f as f32);
                }

                let tenant_id = req
                    .payload
                    .get("tenant_id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("default")
                    .to_string();
                let crate_name = req
                    .payload
                    .get("crate_name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("hagibis")
                    .to_string();
                let file_path = req
                    .payload
                    .get("file_path")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("src/lib.rs")
                    .to_string();
                let chunk_id = req
                    .payload
                    .get("chunk_id")
                    .or_else(|| req.payload.get("symbol_name"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let error_signature = req
                    .payload
                    .get("error_signature")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let compiler_code = req
                    .payload
                    .get("compiler_code")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let ast_snippet = req
                    .payload
                    .get("ast_snippet")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let patch_diff = req
                    .payload
                    .get("patch_diff")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let lancedb_watermark = req
                    .payload
                    .get("lancedb_watermark")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("lancedb-wm-{}", recorded_at_ms));
                let complexity = req
                    .payload
                    .get("cyclomatic_complexity")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(1.0);
                let verified = req
                    .payload
                    .get("verified_first_green")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);

                let corpus = format!(
                    "{} {} {} {} {}",
                    crate_name,
                    file_path,
                    chunk_id.as_deref().unwrap_or_default(),
                    compiler_code.as_deref().unwrap_or_default(),
                    error_signature.as_deref().unwrap_or_default()
                );
                let normalized_128 = project_or_normalize_embedding_128(&raw_vec, Some(&corpus));

                let mut existing_match: Option<(String, String)> = None;
                {
                    let conn = self.lock_conn()?;
                    if let Some(ref cid) = chunk_id {
                        let mut stmt = conn.prepare(
                            "SELECT vector_id, blake3_hash
                             FROM HGB_AST_VECTORS
                             WHERE tenant_id = ?1 AND symbol_name = ?2
                             LIMIT 1",
                        )?;
                        let mut rows = stmt.query(params![tenant_id, cid])?;
                        if let Some(row) = rows.next()? {
                            existing_match = Some((row.get(0)?, row.get(1)?));
                        }
                    }

                    if existing_match.is_none() {
                        let mut stmt = conn.prepare(
                            "SELECT vector_id, blake3_hash, embedding
                             FROM HGB_AST_VECTORS
                             WHERE tenant_id = ?1",
                        )?;
                        let rows = stmt.query_map(params![tenant_id], |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, Vec<u8>>(2)?,
                            ))
                        })?;
                        for item in rows.flatten() {
                            let existing_vec = decode_f32_blob(&item.2);
                            if simd_cosine_similarity(&normalized_128, &existing_vec) >= 0.9999 {
                                existing_match = Some((item.0, item.1));
                                break;
                            }
                        }
                    }
                }

                let mut ast_rec = OracleAstVectorRecord::new(
                    tenant_id.clone(),
                    crate_name.clone(),
                    file_path.clone(),
                    chunk_id.clone(),
                    error_signature.clone(),
                    compiler_code.clone(),
                    ast_snippet,
                    patch_diff.clone(),
                    complexity,
                    verified,
                    Some(normalized_128),
                );

                if let Some((existing_vid, existing_b3)) = existing_match {
                    ast_rec.vector_id = existing_vid;
                    ast_rec.blake3_hash = existing_b3;
                    vector_sync_status = Some("SYNCED_UPDATED".to_string());
                } else {
                    vector_sync_status = Some("SYNCED_NEW".to_string());
                }

                self.upsert_ast_vector(&ast_rec)?;

                let ords_batch = Self::build_ords_batch_payload(
                    OrdsBatchTarget::AstVectors,
                    json!({
                        "chunk_id": chunk_id.unwrap_or_else(|| ast_rec.vector_id.clone()),
                        "vector_id": ast_rec.vector_id,
                        "tenant_id": ast_rec.tenant_id,
                        "crate_name": ast_rec.crate_name,
                        "file_path": ast_rec.file_path,
                        "error_signature": ast_rec.error_signature,
                        "compiler_code": ast_rec.compiler_code,
                        "blake3_hash": ast_rec.blake3_hash,
                        "patch_diff": ast_rec.patch_diff,
                        "lancedb_watermark": lancedb_watermark,
                        "embedding": ast_rec.embedding,
                        "embedding_vector_text": ast_rec.embedding_vector_text,
                        "sync_status": vector_sync_status,
                    }),
                );
                mirror_outbox_id = self.enqueue_ords_batch_record("vectors/sync", &ords_batch)?;
                status = "COMPLETED".to_string();
            }
            "HEAL" | "ROLLBACK" => {
                let tenant_id = req
                    .payload
                    .get("tenant_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("default");
                let node_id = req
                    .payload
                    .get("node_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("oracle-bridge");
                let crate_name = req
                    .payload
                    .get("crate_name")
                    .or_else(|| req.payload.get("target_crate"))
                    .or_else(|| req.payload.get("crate"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("hagibis-core");
                let event_type = if job_type == "HEAL" {
                    "AUTOPOIETIC_CYCLE"
                } else {
                    "COMPLIANCE_ALERT"
                };

                let tel_ev = OracleTelemetryEvent::new(
                    tenant_id,
                    node_id,
                    event_type,
                    req.payload
                        .get("db_latency_ms")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0),
                    req.payload
                        .get("cpu_temp_c")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0),
                    0.0,
                    json!({
                        "job_id": job_id,
                        "job_type": job_type,
                        "crate_name": crate_name,
                        "operator_id": req.operator_id,
                        "trace_id": req.trace_id,
                        "payload": req.payload,
                    }),
                );
                self.record_telemetry_event(&tel_ev)?;

                let ords_job_payload = json!({
                    "job_id": job_id,
                    "job_type": job_type,
                    "crate_name": crate_name,
                    "operator_id": req.operator_id,
                    "trace_id": req.trace_id,
                    "payload": req.payload,
                    "queued_at": now_iso,
                });
                mirror_outbox_id =
                    self.enqueue_ords_batch_record("jobs/trigger", &ords_job_payload)?;
                status = if job_type == "HEAL" {
                    "QUEUED_HEAL".to_string()
                } else {
                    "QUEUED_ROLLBACK".to_string()
                };
            }
            "TELEMETRY" => {
                let tenant_id = req
                    .payload
                    .get("tenant_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("default");
                let node_id = req
                    .payload
                    .get("node_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("oracle-bridge");
                let event_type = req
                    .payload
                    .get("event_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("DB_TX_METRIC");
                let db_latency_ms = req
                    .payload
                    .get("db_latency_ms")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                let cpu_temp_c = req
                    .payload
                    .get("cpu_temp_c")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                let p99_exec_us = req
                    .payload
                    .get("p99_exec_us")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);

                let tel_ev = OracleTelemetryEvent::new(
                    tenant_id,
                    node_id,
                    event_type,
                    db_latency_ms,
                    cpu_temp_c,
                    p99_exec_us,
                    req.payload.clone(),
                );
                self.record_telemetry_event(&tel_ev)?;

                let ords_tel_payload = Self::build_ords_batch_payload(
                    OrdsBatchTarget::Telemetry,
                    serde_json::to_value(&tel_ev)
                        .map_err(|e| HgbError::Serialization(e.to_string()))?,
                );
                mirror_outbox_id =
                    self.enqueue_ords_batch_record("telemetry/ingest", &ords_tel_payload)?;
                status = "RECORDED".to_string();
            }
            _ => unreachable!(),
        }

        let payload_json_str = serde_json::to_string(&req.payload)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;
        {
            let conn = self.lock_conn()?;
            conn.execute(
                "INSERT INTO oracle_bridge_jobs (
                    job_id, job_type, status, vector_sync_status,
                    operator_id, trace_id, payload_json, mirror_outbox_id,
                    recorded_at_ms, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    job_id,
                    job_type,
                    status,
                    vector_sync_status,
                    req.operator_id,
                    req.trace_id,
                    payload_json_str,
                    mirror_outbox_id,
                    recorded_at_ms,
                    now_iso,
                ],
            )?;
        }

        Ok(OracleBridgeJobReceipt {
            job_id,
            job_type,
            status,
            vector_sync_status,
            recorded_at_ms,
            mirror_outbox_id: Some(mirror_outbox_id),
        })
    }

    /// Queries persisted bridge job records from `oracle_bridge_jobs`.
    pub fn list_oracle_bridge_jobs(&self, limit: usize) -> Result<Vec<OracleBridgeJobReceipt>> {
        self.ensure_oracle_bridge_jobs_table()?;
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT job_id, job_type, status, vector_sync_status, recorded_at_ms, mirror_outbox_id
             FROM oracle_bridge_jobs
             ORDER BY recorded_at_ms DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.max(1) as i64], |row| {
            Ok(OracleBridgeJobReceipt {
                job_id: row.get(0)?,
                job_type: row.get(1)?,
                status: row.get(2)?,
                vector_sync_status: row.get(3)?,
                recorded_at_ms: row.get(4)?,
                mirror_outbox_id: row.get(5)?,
            })
        })?;
        Ok(rows.flatten().collect())
    }
}

#[cfg(test)]
mod oracle_bridge_job_tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_dispatch_oracle_bridge_job_vector_sync_and_heal_rollback_telemetry() {
        let dir = tempdir().unwrap();
        let bridge = OracleAutonomousBridge::new(dir.path()).unwrap();

        // 1. VECTOR_SYNC (new 16-D vector normalized to 128-D FLOAT32)
        let vec_req_new = OracleBridgeJobRequest {
            job_type: "VECTOR_SYNC".to_string(),
            operator_id: Some("sre-bot".to_string()),
            trace_id: Some("trace-vec-001".to_string()),
            payload: json!({
                "tenant_id": "tenant-apex",
                "chunk_id": "chunk-e0308-01",
                "crate_name": "hgb-storage",
                "file_path": "crates/hgb-storage/src/oracle_autonomous_bridge.rs",
                "error_signature": "error[E0308]: mismatched types",
                "compiler_code": "E0308",
                "patch_diff": "+ let owned = raw.to_string();",
                "lancedb_watermark": "wm-001",
                "embedding": [0.4, -0.2, 0.8, 0.1, 0.3, -0.5, 0.2, 0.6, 0.1, -0.1, 0.25, 0.35, -0.45, 0.55, 0.15, -0.05]
            }),
        };
        let r1 = bridge.dispatch_oracle_bridge_job(&vec_req_new).unwrap();
        assert_eq!(r1.job_type, "VECTOR_SYNC");
        assert_eq!(r1.status, "COMPLETED");
        assert_eq!(r1.vector_sync_status.as_deref(), Some("SYNCED_NEW"));
        assert!(r1.mirror_outbox_id.is_some());
        assert!(r1.recorded_at_ms > 0);

        // 2. VECTOR_SYNC same chunk_id updates existing vector -> SYNCED_UPDATED
        let mut vec_req_upd = vec_req_new.clone();
        vec_req_upd.payload["lancedb_watermark"] = json!("wm-002");
        let r2 = bridge.dispatch_oracle_bridge_job(&vec_req_upd).unwrap();
        assert_eq!(r2.vector_sync_status.as_deref(), Some("SYNCED_UPDATED"));

        // 3. HEAL job persistence & outbox queueing
        let heal_req = OracleBridgeJobRequest {
            job_type: "HEAL".to_string(),
            operator_id: Some("apex-operator".to_string()),
            trace_id: Some("trace-heal-002".to_string()),
            payload: json!({
                "tenant_id": "tenant-apex",
                "crate_name": "hgb-mesh",
                "severity_level": "CRITICAL",
                "error_signature": "borrow checker E0597"
            }),
        };
        let r3 = bridge.dispatch_oracle_bridge_job(&heal_req).unwrap();
        assert_eq!(r3.job_type, "HEAL");
        assert_eq!(r3.status, "QUEUED_HEAL");
        assert!(r3.vector_sync_status.is_none());
        assert!(r3.mirror_outbox_id.is_some());

        // 4. ROLLBACK job persistence
        let rb_req = OracleBridgeJobRequest {
            job_type: "ROLLBACK".to_string(),
            operator_id: Some("apex-operator".to_string()),
            trace_id: Some("trace-rb-003".to_string()),
            payload: json!({
                "tenant_id": "tenant-apex",
                "crate_name": "hgb-mesh",
                "reason": "operator_override"
            }),
        };
        let r4 = bridge.dispatch_oracle_bridge_job(&rb_req).unwrap();
        assert_eq!(r4.job_type, "ROLLBACK");
        assert_eq!(r4.status, "QUEUED_ROLLBACK");

        // 5. TELEMETRY job persistence
        let tel_req = OracleBridgeJobRequest {
            job_type: "TELEMETRY".to_string(),
            operator_id: Some("apex-collector".to_string()),
            trace_id: Some("trace-tel-004".to_string()),
            payload: json!({
                "tenant_id": "tenant-apex",
                "node_id": "apex-node-1",
                "db_latency_ms": 18.4,
                "cpu_temp_c": 57.2,
                "p99_exec_us": 420.0
            }),
        };
        let r5 = bridge.dispatch_oracle_bridge_job(&tel_req).unwrap();
        assert_eq!(r5.job_type, "TELEMETRY");
        assert_eq!(r5.status, "RECORDED");

        // Verify SQLite mirror & bridge jobs table state
        let jobs = bridge.list_oracle_bridge_jobs(10).unwrap();
        assert_eq!(jobs.len(), 5);
        let stats = bridge.stats().unwrap();
        assert_eq!(stats.ast_vectors_count, 1);
        assert_eq!(stats.telemetry_events_count, 3);
        assert_eq!(stats.pending_outbox_count, 5);

        // 6. Invalid job_type is cleanly rejected
        let bad_req = OracleBridgeJobRequest {
            job_type: "DROP_TABLE".to_string(),
            operator_id: None,
            trace_id: None,
            payload: json!({}),
        };
        assert!(bridge.dispatch_oracle_bridge_job(&bad_req).is_err());
    }
}

// ============================================================================
// 7. Predictive Exhaustion Analytics, PID Governor Mirror & Copilot Correlation
// ============================================================================

/// Mirrors `HGB_PID_GOVERNOR_LOG` in `integrations/oracle_apex/sql/hagibis_schema.sql`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PidGovernorMirrorRecord {
    pub event_id: String,
    pub tenant_id: String,
    pub target_id: String,
    pub raw_error_rate: f64,
    pub ewma_smoothed_level: f64,
    pub ewma_trend: f64,
    pub forecast_1_step: f64,
    pub pid_output: f64,
    pub circuit_state: String,
    pub exhaustion_predicted: bool,
    pub predicted_horizon_steps: Option<u32>,
    pub alpha_param: f64,
    pub beta_param: f64,
    pub exhaustion_threshold: f64,
    pub traceparent: Option<String>,
    pub recorded_at: String,
}

impl PidGovernorMirrorRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tenant_id: impl Into<String>,
        target_id: impl Into<String>,
        raw_error_rate: f64,
        ewma_smoothed_level: f64,
        ewma_trend: f64,
        forecast_1_step: f64,
        pid_output: f64,
        circuit_state: impl Into<String>,
        exhaustion_predicted: bool,
        predicted_horizon_steps: Option<u32>,
        alpha_param: f64,
        beta_param: f64,
        exhaustion_threshold: f64,
        traceparent: Option<String>,
    ) -> Self {
        Self {
            event_id: format!("pid-{}", Uuid::new_v4()),
            tenant_id: tenant_id.into(),
            target_id: target_id.into(),
            raw_error_rate,
            ewma_smoothed_level,
            ewma_trend,
            forecast_1_step,
            pid_output,
            circuit_state: circuit_state.into(),
            exhaustion_predicted,
            predicted_horizon_steps,
            alpha_param,
            beta_param,
            exhaustion_threshold,
            traceparent,
            recorded_at: Utc::now().to_rfc3339(),
        }
    }
}

/// Mirrors `HGB_VECTOR_METADATA` in `integrations/oracle_apex/sql/hagibis_schema.sql`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VectorMetadataMirrorRecord {
    pub chunk_id: String,
    pub tenant_id: String,
    pub namespace: String,
    pub crate_name: String,
    pub symbol_name: Option<String>,
    pub file_path: Option<String>,
    pub compiler_code: Option<String>,
    pub embedding: Vec<f32>,
    pub ewma_risk_score: f64,
    pub blake3_hash: Option<String>,
    pub metadata: Value,
    pub created_at: String,
    pub updated_at: String,
}

/// Mirrors `HGB_MICROVM_LIFECYCLES` in `integrations/oracle_apex/sql/hagibis_schema.sql`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MicroVmLifecycleMirrorRecord {
    pub vm_id: String,
    pub tenant_id: String,
    pub node_id: String,
    pub isolation_backend: String,
    pub lifecycle_state: String,
    pub previous_state: Option<String>,
    pub status: String,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub boot_latency_ms: f64,
    pub seccomp_profile: String,
    pub jail_socket_path: Option<String>,
    pub metadata: Value,
    pub created_at: String,
    pub updated_at: String,
}

/// Output of Holt-Winters double exponential smoothing + predictive exhaustion analytics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PredictiveExhaustionReport {
    pub event_id: String,
    pub tenant_id: String,
    pub target_id: String,
    pub sample_count: usize,
    pub latest_sample: f64,
    pub alpha: f64,
    pub beta: f64,
    pub exhaustion_threshold: f64,
    pub ewma_smoothed_level: f64,
    pub ewma_trend: f64,
    pub forecast_1_step: f64,
    pub forecast_3_step: f64,
    pub pid_output: f64,
    pub circuit_state: String,
    pub exhaustion_predicted: bool,
    pub predicted_horizon_steps: Option<u32>,
    pub embedded_vector_id: String,
    pub embedded_vector_text: String,
    pub recorded_at: String,
}

/// Recent telemetry spike entry surfaced inside `CopilotEnterpriseCorrelationReport`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CopilotTelemetrySpike {
    pub event_id: String,
    pub node_id: String,
    pub event_type: String,
    pub db_latency_ms: f64,
    pub cpu_temp_c: f64,
    pub p99_exec_us: f64,
    pub created_at: String,
}

/// Aggregated autonomous patch healing & compliance metrics for Copilot correlation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CopilotHealingStats {
    pub total_audit_entries: usize,
    pub approved_count: usize,
    pub blocked_count: usize,
    pub pending_count: usize,
    pub healing_success_rate_pct: f64,
    pub avg_compliance_score: f64,
    pub verified_ast_vectors_count: usize,
    pub total_ast_vectors_count: usize,
}

/// Unified operational + 23ai vector correlation report synthesized for Copilot Swarm.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopilotEnterpriseCorrelationReport {
    pub tenant_id: String,
    pub question: String,
    pub generated_at: String,
    pub mirror_stats: OracleMirrorStats,
    pub recent_telemetry_spikes: Vec<CopilotTelemetrySpike>,
    pub active_microvm_lifecycles: Vec<MicroVmLifecycleMirrorRecord>,
    pub latest_pid_governor_events: Vec<PidGovernorMirrorRecord>,
    pub healing_stats: CopilotHealingStats,
    pub similar_vectors: Vec<OracleAstVectorMatch>,
    pub executive_summary: String,
    pub adaptive_card_payload: Value,
}

impl OracleAutonomousBridge {
    /// Persists an EWMA / PID predictive governor log entry into `HGB_PID_GOVERNOR_LOG`.
    pub fn record_pid_governor_adjustment(&self, rec: &PidGovernorMirrorRecord) -> Result<()> {
        if rec.target_id.trim().is_empty() {
            return Err(HgbError::InvalidInput(
                "PidGovernorMirrorRecord.target_id must not be empty".to_string(),
            ));
        }
        let floats = [
            rec.raw_error_rate,
            rec.ewma_smoothed_level,
            rec.ewma_trend,
            rec.forecast_1_step,
            rec.pid_output,
            rec.alpha_param,
            rec.beta_param,
            rec.exhaustion_threshold,
        ];
        if floats.iter().any(|v| !v.is_finite()) {
            return Err(HgbError::InvalidInput(
                "PidGovernorMirrorRecord contains non-finite numeric fields".to_string(),
            ));
        }

        let recorded_at_ms = DateTime::parse_from_rfc3339(&rec.recorded_at)
            .map(|dt| dt.timestamp_millis())
            .unwrap_or_else(|_| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as i64
            });

        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT OR REPLACE INTO HGB_PID_GOVERNOR_LOG (
                event_id, tenant_id, target_id, raw_error_rate, ewma_smoothed_level,
                ewma_trend, forecast_1_step, pid_output, circuit_state,
                exhaustion_predicted, predicted_horizon_steps, alpha_param, beta_param,
                exhaustion_threshold, traceparent, recorded_at, recorded_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                rec.event_id,
                rec.tenant_id,
                rec.target_id,
                rec.raw_error_rate,
                rec.ewma_smoothed_level,
                rec.ewma_trend,
                rec.forecast_1_step,
                rec.pid_output,
                rec.circuit_state,
                if rec.exhaustion_predicted { 1 } else { 0 },
                rec.predicted_horizon_steps.map(|v| v as i64),
                rec.alpha_param,
                rec.beta_param,
                rec.exhaustion_threshold,
                rec.traceparent,
                rec.recorded_at,
                recorded_at_ms,
            ],
        )?;
        Ok(())
    }

    /// Upserts a 128-D metadata vector row into `HGB_VECTOR_METADATA`.
    pub fn upsert_vector_metadata(&self, rec: &VectorMetadataMirrorRecord) -> Result<()> {
        if rec.chunk_id.trim().is_empty() {
            return Err(HgbError::InvalidInput(
                "VectorMetadataMirrorRecord.chunk_id must not be empty".to_string(),
            ));
        }
        let corpus = format!(
            "{} {} {} {}",
            rec.namespace,
            rec.crate_name,
            rec.symbol_name.as_deref().unwrap_or_default(),
            rec.compiler_code.as_deref().unwrap_or_default(),
        );
        let normalized = project_or_normalize_embedding_128(&rec.embedding, Some(&corpus));
        let vec_blob = encode_f32_blob(&normalized);
        let vec_text = serialize_oracle_vector_text(&normalized);
        let meta_str = serde_json::to_string(&rec.metadata)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;

        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO HGB_VECTOR_METADATA (
                chunk_id, tenant_id, namespace, crate_name, symbol_name, file_path,
                compiler_code, vector_dim, embedding, embedding_vector_text,
                ewma_risk_score, blake3_hash, metadata, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(chunk_id) DO UPDATE SET
                namespace             = excluded.namespace,
                crate_name            = excluded.crate_name,
                symbol_name           = excluded.symbol_name,
                file_path             = excluded.file_path,
                compiler_code         = excluded.compiler_code,
                embedding             = excluded.embedding,
                embedding_vector_text = excluded.embedding_vector_text,
                ewma_risk_score       = excluded.ewma_risk_score,
                blake3_hash           = excluded.blake3_hash,
                metadata              = excluded.metadata,
                updated_at            = excluded.updated_at",
            params![
                rec.chunk_id,
                rec.tenant_id,
                rec.namespace,
                rec.crate_name,
                rec.symbol_name,
                rec.file_path,
                rec.compiler_code,
                ORACLE_23AI_VECTOR_DIM as i64,
                vec_blob,
                vec_text,
                rec.ewma_risk_score.max(0.0),
                rec.blake3_hash,
                meta_str,
                rec.created_at,
                rec.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Upserts a Firecracker MicroVM lifecycle row into `HGB_MICROVM_LIFECYCLES`.
    pub fn upsert_microvm_lifecycle(&self, rec: &MicroVmLifecycleMirrorRecord) -> Result<()> {
        if rec.vm_id.trim().is_empty() {
            return Err(HgbError::InvalidInput(
                "MicroVmLifecycleMirrorRecord.vm_id must not be empty".to_string(),
            ));
        }
        let meta_str = serde_json::to_string(&rec.metadata)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;

        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO HGB_MICROVM_LIFECYCLES (
                vm_id, tenant_id, node_id, isolation_backend, lifecycle_state,
                previous_state, status, vcpu_count, mem_size_mib, boot_latency_ms,
                seccomp_profile, jail_socket_path, metadata, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(vm_id) DO UPDATE SET
                tenant_id         = excluded.tenant_id,
                node_id           = excluded.node_id,
                isolation_backend = excluded.isolation_backend,
                previous_state    = COALESCE(excluded.previous_state, HGB_MICROVM_LIFECYCLES.lifecycle_state),
                lifecycle_state   = excluded.lifecycle_state,
                status            = excluded.status,
                vcpu_count        = excluded.vcpu_count,
                mem_size_mib      = excluded.mem_size_mib,
                boot_latency_ms   = excluded.boot_latency_ms,
                seccomp_profile   = excluded.seccomp_profile,
                jail_socket_path  = COALESCE(excluded.jail_socket_path, HGB_MICROVM_LIFECYCLES.jail_socket_path),
                metadata          = excluded.metadata,
                updated_at        = excluded.updated_at",
            params![
                rec.vm_id,
                rec.tenant_id,
                rec.node_id,
                rec.isolation_backend,
                rec.lifecycle_state,
                rec.previous_state,
                rec.status,
                rec.vcpu_count as i64,
                rec.mem_size_mib as i64,
                rec.boot_latency_ms,
                rec.seccomp_profile,
                rec.jail_socket_path,
                meta_str,
                rec.created_at,
                rec.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Computes Holt-Winters double exponential smoothing + trend slope + predicted exhaustion
    /// horizon, embeds the telemetry snapshot into a 128-D FLOAT32 vector in `HGB_AST_VECTORS`
    /// (and `HGB_VECTOR_METADATA`), and persists the forecast in `HGB_PID_GOVERNOR_LOG`.
    pub fn compute_predictive_exhaustion_analytics(
        &self,
        tenant_id: &str,
        samples: &[f64],
        alpha: f64,
        beta: f64,
        exhaustion_threshold: f64,
    ) -> Result<PredictiveExhaustionReport> {
        if samples.is_empty() {
            return Err(HgbError::InvalidInput(
                "samples must not be empty for predictive exhaustion analytics".to_string(),
            ));
        }
        if samples.iter().any(|v| !v.is_finite()) {
            return Err(HgbError::InvalidInput(
                "samples must contain only finite floating-point values".to_string(),
            ));
        }
        if !alpha.is_finite() || !(0.0..=1.0).contains(&alpha) {
            return Err(HgbError::InvalidInput(
                "alpha smoothing factor must be finite and within [0.0, 1.0]".to_string(),
            ));
        }
        if !beta.is_finite() || !(0.0..=1.0).contains(&beta) {
            return Err(HgbError::InvalidInput(
                "beta trend factor must be finite and within [0.0, 1.0]".to_string(),
            ));
        }
        if !exhaustion_threshold.is_finite() || exhaustion_threshold <= 0.0 {
            return Err(HgbError::InvalidInput(
                "exhaustion_threshold must be finite and strictly positive".to_string(),
            ));
        }

        let tenant = if tenant_id.trim().is_empty() {
            "default"
        } else {
            tenant_id.trim()
        };
        let target_id = format!("pid-governor-{}", tenant);

        // Holt-Winters double exponential smoothing (level + linear trend)
        let mut level = samples[0];
        let mut trend = if samples.len() >= 2 {
            samples[1] - samples[0]
        } else {
            0.0
        };
        let setpoint = (exhaustion_threshold * 0.25).min(0.05).max(0.0);
        let mut integral = 0.0f64;

        for &sample in samples.iter().skip(1) {
            let prev_level = level;
            level = alpha * sample + (1.0 - alpha) * (prev_level + trend);
            trend = beta * (level - prev_level) + (1.0 - beta) * trend;
            integral = (integral + (sample - setpoint)).clamp(-2.0, 2.0);
        }

        let latest_sample = *samples.last().unwrap_or(&samples[0]);
        let forecast_1_step = level + trend;
        let forecast_3_step = level + 3.0 * trend;
        let pid_output = 2.0 * (latest_sample - setpoint) + 0.5 * integral + 1.0 * trend;

        let predicted_horizon_steps =
            if latest_sample >= exhaustion_threshold || level >= exhaustion_threshold {
                Some(0)
            } else if trend > 1e-9 {
                let raw_steps = ((exhaustion_threshold - level) / trend).ceil();
                if (1.0..=10_000.0).contains(&raw_steps) {
                    Some(raw_steps as u32)
                } else {
                    None
                }
            } else {
                None
            };

        let exhaustion_predicted = latest_sample >= exhaustion_threshold
            || forecast_1_step >= exhaustion_threshold
            || predicted_horizon_steps.map(|h| h <= 12).unwrap_or(false);

        let circuit_state = if latest_sample >= exhaustion_threshold * 1.15 {
            "QUARANTINED".to_string()
        } else if latest_sample >= exhaustion_threshold {
            "OPEN".to_string()
        } else if exhaustion_predicted {
            "HALF_OPEN".to_string()
        } else {
            "CLOSED".to_string()
        };

        let now_iso = Utc::now().to_rfc3339();
        let traceparent = format!(
            "00-{}-{}-01",
            Uuid::new_v4().simple(),
            &Uuid::new_v4().simple().to_string()[..16]
        );

        let pid_rec = PidGovernorMirrorRecord {
            event_id: format!("pid-{}", Uuid::new_v4()),
            tenant_id: tenant.to_string(),
            target_id: target_id.clone(),
            raw_error_rate: latest_sample,
            ewma_smoothed_level: level,
            ewma_trend: trend,
            forecast_1_step,
            pid_output,
            circuit_state: circuit_state.clone(),
            exhaustion_predicted,
            predicted_horizon_steps,
            alpha_param: alpha,
            beta_param: beta,
            exhaustion_threshold,
            traceparent: Some(traceparent),
            recorded_at: now_iso.clone(),
        };
        self.record_pid_governor_adjustment(&pid_rec)?;

        // Embed telemetry snapshot into a 128-D FLOAT32 vector in HGB_AST_VECTORS
        let snapshot_json = json!({
            "tenant_id": tenant,
            "target_id": target_id,
            "samples": samples,
            "ewma_smoothed_level": level,
            "ewma_trend": trend,
            "forecast_1_step": forecast_1_step,
            "forecast_3_step": forecast_3_step,
            "pid_output": pid_output,
            "circuit_state": circuit_state,
            "exhaustion_predicted": exhaustion_predicted,
            "predicted_horizon_steps": predicted_horizon_steps,
        })
        .to_string();

        let corpus = format!(
            "predictive_exhaustion {} {} state={} level={:.4} trend={:.4} forecast={:.4} risk={}",
            tenant, target_id, circuit_state, level, trend, forecast_1_step, exhaustion_predicted
        );
        let mut raw_features: Vec<f32> = samples
            .iter()
            .take(16)
            .map(|&v| (v / exhaustion_threshold.max(1e-6)) as f32)
            .collect();
        raw_features.push(level as f32);
        raw_features.push(trend as f32);
        raw_features.push(forecast_1_step as f32);
        raw_features.push(pid_output as f32);
        let embedding_128 = project_or_normalize_embedding_128(&raw_features, Some(&corpus));

        let compiler_code = if exhaustion_predicted {
            "PID_EXHAUSTION_RISK".to_string()
        } else {
            "PID_NOMINAL".to_string()
        };
        let ast_vec = OracleAstVectorRecord::new(
            tenant,
            "predictive-telemetry",
            format!("telemetry://{}/ewma-pid/{}", tenant, pid_rec.event_id),
            Some(pid_rec.event_id.clone()),
            Some(format!(
                "EWMA_PID level={:.4} trend={:.4} forecast_1={:.4} circuit={}",
                level, trend, forecast_1_step, circuit_state
            )),
            Some(compiler_code.clone()),
            Some(snapshot_json.clone()),
            format!("// predictive exhaustion snapshot: {}", circuit_state),
            (1.0 + pid_output.abs()).min(100.0),
            !exhaustion_predicted,
            Some(embedding_128.clone()),
        );
        self.upsert_ast_vector(&ast_vec)?;

        let vec_meta = VectorMetadataMirrorRecord {
            chunk_id: ast_vec.vector_id.clone(),
            tenant_id: tenant.to_string(),
            namespace: "predictive-telemetry".to_string(),
            crate_name: "predictive-telemetry".to_string(),
            symbol_name: Some(target_id.clone()),
            file_path: Some(ast_vec.file_path.clone()),
            compiler_code: Some(compiler_code),
            embedding: embedding_128,
            ewma_risk_score: forecast_1_step.max(0.0),
            blake3_hash: Some(ast_vec.blake3_hash.clone()),
            metadata: json!({
                "event_id": pid_rec.event_id,
                "circuit_state": circuit_state,
                "exhaustion_predicted": exhaustion_predicted,
                "predicted_horizon_steps": predicted_horizon_steps,
            }),
            created_at: now_iso.clone(),
            updated_at: now_iso.clone(),
        };
        self.upsert_vector_metadata(&vec_meta)?;

        Ok(PredictiveExhaustionReport {
            event_id: pid_rec.event_id,
            tenant_id: tenant.to_string(),
            target_id,
            sample_count: samples.len(),
            latest_sample,
            alpha,
            beta,
            exhaustion_threshold,
            ewma_smoothed_level: level,
            ewma_trend: trend,
            forecast_1_step,
            forecast_3_step,
            pid_output,
            circuit_state,
            exhaustion_predicted,
            predicted_horizon_steps,
            embedded_vector_id: ast_vec.vector_id,
            embedded_vector_text: ast_vec.embedding_vector_text,
            recorded_at: now_iso,
        })
    }

    /// Queries SQLite mirror operational stats, recent telemetry spikes, active MicroVM
    /// lifecycles, PID governor logs, historical healing success rate, and 23ai cosine
    /// similar vectors to synthesize a unified Copilot Swarm enterprise correlation report.
    pub fn build_copilot_enterprise_report(
        &self,
        tenant_id: &str,
        question: &str,
    ) -> Result<CopilotEnterpriseCorrelationReport> {
        if question.trim().is_empty() {
            return Err(HgbError::InvalidInput(
                "question must not be empty for Copilot enterprise report".to_string(),
            ));
        }

        let tenant = if tenant_id.trim().is_empty() {
            "default"
        } else {
            tenant_id.trim()
        };
        let mirror_stats = self.stats()?;
        let generated_at = Utc::now().to_rfc3339();

        let (
            recent_telemetry_spikes,
            active_microvm_lifecycles,
            latest_pid_governor_events,
            healing_stats,
        ) = {
            let conn = self.lock_conn()?;

            // 1. Recent telemetry spikes for tenant (highest DB latency first)
            let mut spike_stmt = conn.prepare(
                "SELECT event_id, node_id, event_type, db_latency_ms, cpu_temp_c, p99_exec_us, created_at
                 FROM HGB_TELEMETRY_EVENTS
                 WHERE tenant_id = ?1
                 ORDER BY db_latency_ms DESC, created_at_ms DESC
                 LIMIT 10",
            )?;
            let spikes: Vec<CopilotTelemetrySpike> = spike_stmt
                .query_map(params![tenant], |row| {
                    Ok(CopilotTelemetrySpike {
                        event_id: row.get(0)?,
                        node_id: row.get(1)?,
                        event_type: row.get(2)?,
                        db_latency_ms: row.get(3)?,
                        cpu_temp_c: row.get(4)?,
                        p99_exec_us: row.get(5)?,
                        created_at: row.get(6)?,
                    })
                })?
                .flatten()
                .collect();

            // 2. Active MicroVM lifecycles from HGB_MICROVM_LIFECYCLES (with HGB_MICROVM_RESOURCE_STATE fallback)
            let mut vm_stmt = conn.prepare(
                "SELECT vm_id, tenant_id, node_id, isolation_backend, lifecycle_state,
                        previous_state, status, vcpu_count, mem_size_mib, boot_latency_ms,
                        seccomp_profile, jail_socket_path, metadata, created_at, updated_at
                 FROM HGB_MICROVM_LIFECYCLES
                 WHERE tenant_id = ?1 AND UPPER(status) != 'TERMINATED'
                 ORDER BY updated_at DESC
                 LIMIT 25",
            )?;
            let mut active_vms: Vec<MicroVmLifecycleMirrorRecord> = vm_stmt
                .query_map(params![tenant], |row| {
                    let meta_raw: Option<String> = row.get(12)?;
                    let meta_val: Value = meta_raw
                        .and_then(|s| serde_json::from_str(&s).ok())
                        .unwrap_or_else(|| json!({}));
                    Ok(MicroVmLifecycleMirrorRecord {
                        vm_id: row.get(0)?,
                        tenant_id: row.get(1)?,
                        node_id: row.get(2)?,
                        isolation_backend: row.get(3)?,
                        lifecycle_state: row.get(4)?,
                        previous_state: row.get(5)?,
                        status: row.get(6)?,
                        vcpu_count: row.get::<_, i64>(7)?.max(1) as u32,
                        mem_size_mib: row.get::<_, i64>(8)?.max(128) as u32,
                        boot_latency_ms: row.get(9)?,
                        seccomp_profile: row.get(10)?,
                        jail_socket_path: row.get(11)?,
                        metadata: meta_val,
                        created_at: row.get(13)?,
                        updated_at: row.get(14)?,
                    })
                })?
                .flatten()
                .collect();

            if active_vms.is_empty() {
                let mut res_stmt = conn.prepare(
                    "SELECT vm_id, tenant_id, node_id, isolation_backend, status,
                            vcpu_count, mem_size_mib, heartbeat_at, metadata
                     FROM HGB_MICROVM_RESOURCE_STATE
                     WHERE tenant_id = ?1 AND UPPER(status) != 'TERMINATED'
                     ORDER BY heartbeat_at DESC
                     LIMIT 25",
                )?;
                active_vms = res_stmt
                    .query_map(params![tenant], |row| {
                        let meta_raw: Option<String> = row.get(8)?;
                        let meta_val: Value = meta_raw
                            .and_then(|s| serde_json::from_str(&s).ok())
                            .unwrap_or_else(|| json!({}));
                        let status: String = row.get(4)?;
                        let hb: String = row.get(7)?;
                        Ok(MicroVmLifecycleMirrorRecord {
                            vm_id: row.get(0)?,
                            tenant_id: row.get(1)?,
                            node_id: row.get(2)?,
                            isolation_backend: row.get(3)?,
                            lifecycle_state: status.clone(),
                            previous_state: None,
                            status,
                            vcpu_count: row.get::<_, i64>(5)?.max(1) as u32,
                            mem_size_mib: row.get::<_, i64>(6)?.max(128) as u32,
                            boot_latency_ms: 0.0,
                            seccomp_profile: "seccomp-firecracker-strict-v2".to_string(),
                            jail_socket_path: None,
                            metadata: meta_val,
                            created_at: hb.clone(),
                            updated_at: hb,
                        })
                    })?
                    .flatten()
                    .collect();
            }

            // 3. Latest PID governor log entries
            let mut pid_stmt = conn.prepare(
                "SELECT event_id, tenant_id, target_id, raw_error_rate, ewma_smoothed_level,
                        ewma_trend, forecast_1_step, pid_output, circuit_state,
                        exhaustion_predicted, predicted_horizon_steps, alpha_param, beta_param,
                        exhaustion_threshold, traceparent, recorded_at
                 FROM HGB_PID_GOVERNOR_LOG
                 WHERE tenant_id = ?1
                 ORDER BY recorded_at_ms DESC
                 LIMIT 10",
            )?;
            let pid_events: Vec<PidGovernorMirrorRecord> = pid_stmt
                .query_map(params![tenant], |row| {
                    let exhaust_int: i64 = row.get(9)?;
                    let horizon_opt: Option<i64> = row.get(10)?;
                    Ok(PidGovernorMirrorRecord {
                        event_id: row.get(0)?,
                        tenant_id: row.get(1)?,
                        target_id: row.get(2)?,
                        raw_error_rate: row.get(3)?,
                        ewma_smoothed_level: row.get(4)?,
                        ewma_trend: row.get(5)?,
                        forecast_1_step: row.get(6)?,
                        pid_output: row.get(7)?,
                        circuit_state: row.get(8)?,
                        exhaustion_predicted: exhaust_int == 1,
                        predicted_horizon_steps: horizon_opt.and_then(|v| u32::try_from(v).ok()),
                        alpha_param: row.get(11)?,
                        beta_param: row.get(12)?,
                        exhaustion_threshold: row.get(13)?,
                        traceparent: row.get(14)?,
                        recorded_at: row.get(15)?,
                    })
                })?
                .flatten()
                .collect();

            // 4. Historical healing & compliance success rate
            let (total_audit, approved, blocked, pending, avg_score): (i64, i64, i64, i64, f64) =
                conn.query_row(
                    "SELECT
                        COUNT(*),
                        COALESCE(SUM(CASE WHEN policy_verdict IN ('APPROVED', 'OVERRIDDEN') THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN policy_verdict = 'BLOCKED' THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN policy_verdict = 'PENDING_REVIEW' THEN 1 ELSE 0 END), 0),
                        COALESCE(AVG(compliance_score), 0.0)
                     FROM HGB_PATCH_AUDIT_LEDGER
                     WHERE tenant_id = ?1",
                    params![tenant],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )?;

            let (total_vecs, verified_vecs): (i64, i64) = conn.query_row(
                "SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN verified_first_green = 1 THEN 1 ELSE 0 END), 0)
                 FROM HGB_AST_VECTORS
                 WHERE tenant_id = ?1",
                params![tenant],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;

            let total_audit_u = total_audit.max(0) as usize;
            let approved_u = approved.max(0) as usize;
            let total_vecs_u = total_vecs.max(0) as usize;
            let verified_vecs_u = verified_vecs.max(0) as usize;
            let success_rate = if total_audit_u > 0 {
                (approved_u as f64 / total_audit_u as f64) * 100.0
            } else if total_vecs_u > 0 {
                (verified_vecs_u as f64 / total_vecs_u as f64) * 100.0
            } else {
                0.0
            };

            let h_stats = CopilotHealingStats {
                total_audit_entries: total_audit_u,
                approved_count: approved_u,
                blocked_count: blocked.max(0) as usize,
                pending_count: pending.max(0) as usize,
                healing_success_rate_pct: (success_rate * 100.0).round() / 100.0,
                avg_compliance_score: (avg_score * 100.0).round() / 100.0,
                verified_ast_vectors_count: verified_vecs_u,
                total_ast_vectors_count: total_vecs_u,
            };

            (spikes, active_vms, pid_events, h_stats)
        };

        // 5. Oracle 23ai COSINE similarity vector search grounded on question
        let query_vec = synthesize_ast_error_embedding_128(question);
        let search_resp = self.vector_similarity_search_oracle_mode(&query_vec, 25)?;
        let mut tenant_matches: Vec<OracleAstVectorMatch> = search_resp
            .matches
            .iter()
            .filter(|m| m.record.tenant_id == tenant)
            .cloned()
            .collect();
        if tenant_matches.is_empty() {
            tenant_matches = search_resp.matches;
        }
        tenant_matches.truncate(5);

        let peak_latency = recent_telemetry_spikes
            .first()
            .map(|s| s.db_latency_ms)
            .unwrap_or(0.0);
        let exhaustion_alerts = latest_pid_governor_events
            .iter()
            .filter(|p| p.exhaustion_predicted)
            .count();
        let top_vec_summary = tenant_matches
            .first()
            .map(|m| {
                format!(
                    "{} (cosine_sim={:.3})",
                    m.record.compiler_code.as_deref().unwrap_or("AST_PATTERN"),
                    m.cosine_similarity
                )
            })
            .unwrap_or_else(|| "none".to_string());

        let executive_summary = format!(
            "Tenant '{}': peak_db_latency={:.2}ms across {} spikes; {} active MicroVMs; {} PID exhaustion alerts; healing_success_rate={:.2}% ({} approved/{} audits); top 23ai vector match: {}.",
            tenant,
            peak_latency,
            recent_telemetry_spikes.len(),
            active_microvm_lifecycles.len(),
            exhaustion_alerts,
            healing_stats.healing_success_rate_pct,
            healing_stats.approved_count,
            healing_stats.total_audit_entries,
            top_vec_summary,
        );

        let adaptive_card_payload = json!({
            "type": "AdaptiveCard",
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "version": "1.5",
            "body": [
                {
                    "type": "TextBlock",
                    "size": "Medium",
                    "weight": "Bolder",
                    "text": format!("Hagibis Copilot Swarm Enterprise Report [{}]", tenant)
                },
                {
                    "type": "TextBlock",
                    "wrap": true,
                    "text": question
                },
                {
                    "type": "TextBlock",
                    "wrap": true,
                    "isSubtle": true,
                    "text": executive_summary
                },
                {
                    "type": "FactSet",
                    "facts": [
                        { "title": "Peak DB Latency (ms)", "value": format!("{:.2}", peak_latency) },
                        { "title": "Active MicroVMs", "value": active_microvm_lifecycles.len().to_string() },
                        { "title": "PID Exhaustion Alerts", "value": exhaustion_alerts.to_string() },
                        { "title": "Healing Success Rate", "value": format!("{:.2}%", healing_stats.healing_success_rate_pct) },
                        { "title": "23ai Vector Hits", "value": tenant_matches.len().to_string() }
                    ]
                }
            ]
        });

        Ok(CopilotEnterpriseCorrelationReport {
            tenant_id: tenant.to_string(),
            question: question.to_string(),
            generated_at,
            mirror_stats,
            recent_telemetry_spikes,
            active_microvm_lifecycles,
            latest_pid_governor_events,
            healing_stats,
            similar_vectors: tenant_matches,
            executive_summary,
            adaptive_card_payload,
        })
    }
}

// ============================================================================
// 8. Natural-Language PL/SQL MCP Query Bridge (Strict Allowlist + Bind Params)
// ============================================================================

/// Request payload for `OracleAutonomousBridge::translate_and_execute_nl_mcp_query`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NlPlsqlQueryRequest {
    pub nl_prompt: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub max_rows: Option<usize>,
}

/// Strict allowlisted & parameterized Oracle 23ai + SQLite mirror execution plan.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NlPlsqlQueryPlan {
    pub intent_name: String,
    pub target_table: String,
    pub oracle_23ai_sql: String,
    pub sqlite_mirror_sql: String,
    pub oracle_plsql_block: String,
    pub bind_parameters: Value,
    pub parameterized: bool,
}

/// Structured response returned by `translate_and_execute_nl_mcp_query`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NlPlsqlQueryResponse {
    pub status: String,
    pub tenant_id: String,
    pub nl_prompt: String,
    pub plan: NlPlsqlQueryPlan,
    pub rows: Vec<Value>,
    pub row_count: usize,
    pub query_audit_blake3: String,
    pub executed_at: String,
}

impl OracleAutonomousBridge {
    fn validate_nl_mcp_prompt_security(prompt: &str, tenant_id: &str) -> Result<()> {
        if prompt.trim().is_empty() {
            return Err(HgbError::InvalidInput(
                "nl_prompt must not be empty".to_string(),
            ));
        }
        if tenant_id.len() > 128
            || tenant_id.contains(';')
            || tenant_id.contains("--")
            || tenant_id.contains("/*")
            || tenant_id.contains("*/")
            || tenant_id.contains('\'')
            || tenant_id.contains('\0')
        {
            return Err(HgbError::Security(
                "Invalid tenant_id rejected by SQL injection guard".to_string(),
            ));
        }

        if prompt.contains(';')
            || prompt.contains("--")
            || prompt.contains("/*")
            || prompt.contains("*/")
            || prompt.contains('\0')
        {
            return Err(HgbError::Security(
                "SQL injection delimiter rejected in NL-MCP prompt".to_string(),
            ));
        }

        let sqli_kw_re = Regex::new(
            r"(?i)\b(drop|delete|truncate|alter|union|insert|update|merge|exec|execute|grant|revoke|dbms_sql|utl_file|xp_cmdshell|shutdown|create|into\s+outfile|into\s+dumpfile)\b",
        )
        .map_err(|e| HgbError::System(e.to_string()))?;
        if sqli_kw_re.is_match(prompt) {
            return Err(HgbError::Security(
                "Disallowed SQL DDL/DML/injection keyword rejected in NL-MCP prompt".to_string(),
            ));
        }

        let sqli_taut_re = Regex::new(
            r#"(?i)(?:['"]\s*or\s*['"\d]|\bor\s+1\s*=\s*1\b|['"]\s*=\s*['"])"#,
        )
        .map_err(|e| HgbError::System(e.to_string()))?;
        if sqli_taut_re.is_match(prompt) {
            return Err(HgbError::Security(
                "SQL tautology injection pattern rejected in NL-MCP prompt".to_string(),
            ));
        }

        Ok(())
    }

    fn extract_latency_threshold_ms(lower_prompt: &str) -> f64 {
        if let Ok(re_ms) = Regex::new(r"(\d+(?:\.\d+)?)\s*ms\b") {
            if let Some(cap) = re_ms.captures(lower_prompt) {
                if let Some(m) = cap.get(1) {
                    if let Ok(v) = m.as_str().parse::<f64>() {
                        if v.is_finite() && v >= 0.0 {
                            return v;
                        }
                    }
                }
            }
        }
        if let Ok(re_cmp) =
            Regex::new(r"(?:above|over|exceeding|greater\s+than|>=?)\s*(\d+(?:\.\d+)?)")
        {
            if let Some(cap) = re_cmp.captures(lower_prompt) {
                if let Some(m) = cap.get(1) {
                    if let Ok(v) = m.as_str().parse::<f64>() {
                        if v.is_finite() && v >= 0.0 {
                            return v;
                        }
                    }
                }
            }
        }
        100.0
    }

    /// Validates natural-language prompt against SQL injection, maps it onto strict
    /// allowlisted parameterized Oracle 23ai SQL (`:tenant_id`, `:limit_rows`, `:min_latency_ms`),
    /// executes the matching parameterized `rusqlite` `SELECT` against the live enterprise
    /// SQLite mirror, and returns rows + Oracle PL/SQL block + BLAKE3 audit digest.
    pub fn translate_and_execute_nl_mcp_query(
        &self,
        req: NlPlsqlQueryRequest,
    ) -> Result<NlPlsqlQueryResponse> {
        let prompt = req.nl_prompt.trim().to_string();
        let tenant = req
            .tenant_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_string();
        Self::validate_nl_mcp_prompt_security(&prompt, &tenant)?;

        let limit_rows = req.max_rows.unwrap_or(25).clamp(1, 100);
        let lower = prompt.to_lowercase();

        let oracle_plsql_block = "DECLARE\n    l_result CLOB;\nBEGIN\n    l_result := HAGIBIS_BRIDGE.EXECUTE_NL_MCP_QUERY(\n        p_nl_prompt => :nl_prompt,\n        p_tenant_id => :tenant_id,\n        p_max_rows  => :limit_rows\n    );\n    :out_json := l_result;\nEND;".to_string();

        let conn = self.lock_conn()?;
        let (intent_name, target_table, oracle_23ai_sql, sqlite_mirror_sql, bind_parameters, rows) =
            if lower.contains("latency")
                || lower.contains("spike")
                || lower.contains("slow")
                || lower.contains("p99")
                || lower.contains("p95")
                || lower.contains("db_latency")
            {
                let min_latency_ms = Self::extract_latency_threshold_ms(&lower);
                let oracle_sql = "SELECT event_id, tenant_id, node_id, event_type, db_latency_ms, cpu_temp_c, p99_exec_us, created_at FROM HGB_TELEMETRY_EVENTS WHERE tenant_id = :tenant_id AND db_latency_ms >= :min_latency_ms ORDER BY db_latency_ms DESC, created_at DESC FETCH FIRST :limit_rows ROWS ONLY".to_string();
                let sqlite_sql = "SELECT event_id, tenant_id, node_id, event_type, db_latency_ms, cpu_temp_c, p99_exec_us, created_at FROM HGB_TELEMETRY_EVENTS WHERE tenant_id = ?1 AND db_latency_ms >= ?2 ORDER BY db_latency_ms DESC, created_at_ms DESC LIMIT ?3".to_string();
                let mut stmt = conn.prepare(&sqlite_sql)?;
                let collected: Vec<Value> = stmt
                    .query_map(params![tenant, min_latency_ms, limit_rows as i64], |row| {
                        Ok(json!({
                            "event_id": row.get::<_, String>(0)?,
                            "tenant_id": row.get::<_, String>(1)?,
                            "node_id": row.get::<_, String>(2)?,
                            "event_type": row.get::<_, String>(3)?,
                            "db_latency_ms": row.get::<_, f64>(4)?,
                            "cpu_temp_c": row.get::<_, f64>(5)?,
                            "p99_exec_us": row.get::<_, f64>(6)?,
                            "created_at": row.get::<_, String>(7)?,
                        }))
                    })?
                    .flatten()
                    .collect();
                let binds = json!({
                    "nl_prompt": prompt,
                    "tenant_id": tenant,
                    "min_latency_ms": min_latency_ms,
                    "limit_rows": limit_rows,
                });
                (
                    "HIGH_LATENCY_SPIKES".to_string(),
                    "HGB_TELEMETRY_EVENTS".to_string(),
                    oracle_sql,
                    sqlite_sql,
                    binds,
                    collected,
                )
            } else if lower.contains("microvm")
                || lower.contains("firecracker")
                || lower.contains("failed vm")
                || lower.contains("quarantined")
                || lower.contains("terminated")
            {
                let oracle_sql = "SELECT vm_id, tenant_id, node_id, isolation_backend, lifecycle_state, status, vcpu_count, mem_size_mib, boot_latency_ms, updated_at FROM HGB_MICROVM_LIFECYCLES WHERE tenant_id = :tenant_id AND UPPER(status) IN ('QUARANTINED', 'TERMINATED', 'PAUSED', 'FAILED') ORDER BY updated_at DESC FETCH FIRST :limit_rows ROWS ONLY".to_string();
                let sqlite_sql = "SELECT vm_id, tenant_id, node_id, isolation_backend, lifecycle_state, status, vcpu_count, mem_size_mib, boot_latency_ms, updated_at FROM HGB_MICROVM_LIFECYCLES WHERE tenant_id = ?1 AND UPPER(status) IN ('QUARANTINED', 'TERMINATED', 'PAUSED', 'FAILED') ORDER BY updated_at DESC LIMIT ?2".to_string();
                let mut stmt = conn.prepare(&sqlite_sql)?;
                let mut collected: Vec<Value> = stmt
                    .query_map(params![tenant, limit_rows as i64], |row| {
                        Ok(json!({
                            "vm_id": row.get::<_, String>(0)?,
                            "tenant_id": row.get::<_, String>(1)?,
                            "node_id": row.get::<_, String>(2)?,
                            "isolation_backend": row.get::<_, String>(3)?,
                            "lifecycle_state": row.get::<_, String>(4)?,
                            "status": row.get::<_, String>(5)?,
                            "vcpu_count": row.get::<_, i64>(6)?,
                            "mem_size_mib": row.get::<_, i64>(7)?,
                            "boot_latency_ms": row.get::<_, f64>(8)?,
                            "updated_at": row.get::<_, String>(9)?,
                        }))
                    })?
                    .flatten()
                    .collect();

                if collected.is_empty() {
                    let mut fallback_stmt = conn.prepare(
                        "SELECT vm_id, tenant_id, node_id, isolation_backend, status, vcpu_count, mem_size_mib, heartbeat_at
                         FROM HGB_MICROVM_RESOURCE_STATE
                         WHERE tenant_id = ?1 AND UPPER(status) IN ('QUARANTINED', 'TERMINATED', 'PAUSED', 'FAILED')
                         ORDER BY heartbeat_at DESC LIMIT ?2",
                    )?;
                    collected = fallback_stmt
                        .query_map(params![tenant, limit_rows as i64], |row| {
                            let status: String = row.get(4)?;
                            Ok(json!({
                                "vm_id": row.get::<_, String>(0)?,
                                "tenant_id": row.get::<_, String>(1)?,
                                "node_id": row.get::<_, String>(2)?,
                                "isolation_backend": row.get::<_, String>(3)?,
                                "lifecycle_state": status.clone(),
                                "status": status,
                                "vcpu_count": row.get::<_, i64>(5)?,
                                "mem_size_mib": row.get::<_, i64>(6)?,
                                "boot_latency_ms": 0.0,
                                "updated_at": row.get::<_, String>(7)?,
                            }))
                        })?
                        .flatten()
                        .collect();
                }

                let binds = json!({
                    "nl_prompt": prompt,
                    "tenant_id": tenant,
                    "limit_rows": limit_rows,
                });
                (
                    "FAILED_MICROVMS".to_string(),
                    "HGB_MICROVM_LIFECYCLES".to_string(),
                    oracle_sql,
                    sqlite_sql,
                    binds,
                    collected,
                )
            } else if lower.contains("compliance")
                || lower.contains("audit")
                || lower.contains("block")
                || lower.contains("policy")
                || lower.contains("verdict")
                || lower.contains("merkle")
            {
                let oracle_sql = "SELECT patch_id, tenant_id, target_crate, target_file, agent_id, compliance_score, policy_verdict, merkle_root, approved_by, created_at FROM HGB_PATCH_AUDIT_LEDGER WHERE tenant_id = :tenant_id AND UPPER(policy_verdict) IN ('BLOCKED', 'PENDING_REVIEW') ORDER BY created_at DESC FETCH FIRST :limit_rows ROWS ONLY".to_string();
                let sqlite_sql = "SELECT patch_id, tenant_id, target_crate, target_file, agent_id, compliance_score, policy_verdict, merkle_root, approved_by, created_at FROM HGB_PATCH_AUDIT_LEDGER WHERE tenant_id = ?1 AND UPPER(policy_verdict) IN ('BLOCKED', 'PENDING_REVIEW') ORDER BY created_at DESC LIMIT ?2".to_string();
                let mut stmt = conn.prepare(&sqlite_sql)?;
                let collected: Vec<Value> = stmt
                    .query_map(params![tenant, limit_rows as i64], |row| {
                        Ok(json!({
                            "patch_id": row.get::<_, String>(0)?,
                            "tenant_id": row.get::<_, String>(1)?,
                            "target_crate": row.get::<_, String>(2)?,
                            "target_file": row.get::<_, String>(3)?,
                            "agent_id": row.get::<_, String>(4)?,
                            "compliance_score": row.get::<_, f64>(5)?,
                            "policy_verdict": row.get::<_, String>(6)?,
                            "merkle_root": row.get::<_, String>(7)?,
                            "approved_by": row.get::<_, Option<String>>(8)?,
                            "created_at": row.get::<_, String>(9)?,
                        }))
                    })?
                    .flatten()
                    .collect();
                let binds = json!({
                    "nl_prompt": prompt,
                    "tenant_id": tenant,
                    "limit_rows": limit_rows,
                });
                (
                    "COMPLIANCE_AUDIT_BLOCKS".to_string(),
                    "HGB_PATCH_AUDIT_LEDGER".to_string(),
                    oracle_sql,
                    sqlite_sql,
                    binds,
                    collected,
                )
            } else if lower.contains("pid")
                || lower.contains("governor")
                || lower.contains("trip")
                || lower.contains("exhaustion")
                || lower.contains("circuit")
                || lower.contains("hysteresis")
                || lower.contains("throttle")
            {
                let oracle_sql = "SELECT event_id, tenant_id, target_id, raw_error_rate, ewma_smoothed_level, ewma_trend, forecast_1_step, pid_output, circuit_state, exhaustion_predicted, recorded_at FROM HGB_PID_GOVERNOR_LOG WHERE tenant_id = :tenant_id AND (UPPER(circuit_state) != 'CLOSED' OR exhaustion_predicted = 1) ORDER BY recorded_at DESC FETCH FIRST :limit_rows ROWS ONLY".to_string();
                let sqlite_sql = "SELECT event_id, tenant_id, target_id, raw_error_rate, ewma_smoothed_level, ewma_trend, forecast_1_step, pid_output, circuit_state, exhaustion_predicted, recorded_at FROM HGB_PID_GOVERNOR_LOG WHERE tenant_id = ?1 AND (UPPER(circuit_state) != 'CLOSED' OR exhaustion_predicted = 1) ORDER BY recorded_at_ms DESC LIMIT ?2".to_string();
                let mut stmt = conn.prepare(&sqlite_sql)?;
                let collected: Vec<Value> = stmt
                    .query_map(params![tenant, limit_rows as i64], |row| {
                        Ok(json!({
                            "event_id": row.get::<_, String>(0)?,
                            "tenant_id": row.get::<_, String>(1)?,
                            "target_id": row.get::<_, String>(2)?,
                            "raw_error_rate": row.get::<_, f64>(3)?,
                            "ewma_smoothed_level": row.get::<_, f64>(4)?,
                            "ewma_trend": row.get::<_, f64>(5)?,
                            "forecast_1_step": row.get::<_, f64>(6)?,
                            "pid_output": row.get::<_, f64>(7)?,
                            "circuit_state": row.get::<_, String>(8)?,
                            "exhaustion_predicted": row.get::<_, i64>(9)? == 1,
                            "recorded_at": row.get::<_, String>(10)?,
                        }))
                    })?
                    .flatten()
                    .collect();
                let binds = json!({
                    "nl_prompt": prompt,
                    "tenant_id": tenant,
                    "limit_rows": limit_rows,
                });
                (
                    "PID_GOVERNOR_TRIPS".to_string(),
                    "HGB_PID_GOVERNOR_LOG".to_string(),
                    oracle_sql,
                    sqlite_sql,
                    binds,
                    collected,
                )
            } else {
                let oracle_sql = "SELECT vector_id, tenant_id, crate_name, file_path, symbol_name, compiler_code, error_signature, blake3_hash, cyclomatic_complexity, verified_first_green, updated_at FROM HGB_AST_VECTORS WHERE tenant_id = :tenant_id AND verified_first_green = 1 ORDER BY updated_at DESC FETCH FIRST :limit_rows ROWS ONLY".to_string();
                let sqlite_sql = "SELECT vector_id, tenant_id, crate_name, file_path, symbol_name, compiler_code, error_signature, blake3_hash, cyclomatic_complexity, verified_first_green, updated_at FROM HGB_AST_VECTORS WHERE tenant_id = ?1 AND verified_first_green = 1 ORDER BY updated_at DESC LIMIT ?2".to_string();
                let mut stmt = conn.prepare(&sqlite_sql)?;
                let collected: Vec<Value> = stmt
                    .query_map(params![tenant, limit_rows as i64], |row| {
                        Ok(json!({
                            "vector_id": row.get::<_, String>(0)?,
                            "tenant_id": row.get::<_, String>(1)?,
                            "crate_name": row.get::<_, String>(2)?,
                            "file_path": row.get::<_, String>(3)?,
                            "symbol_name": row.get::<_, Option<String>>(4)?,
                            "compiler_code": row.get::<_, Option<String>>(5)?,
                            "error_signature": row.get::<_, Option<String>>(6)?,
                            "blake3_hash": row.get::<_, String>(7)?,
                            "cyclomatic_complexity": row.get::<_, f64>(8)?,
                            "verified_first_green": row.get::<_, i64>(9)? == 1,
                            "updated_at": row.get::<_, String>(10)?,
                        }))
                    })?
                    .flatten()
                    .collect();
                let binds = json!({
                    "nl_prompt": prompt,
                    "tenant_id": tenant,
                    "limit_rows": limit_rows,
                });
                (
                    "VERIFIED_AST_HEALING_VECTORS".to_string(),
                    "HGB_AST_VECTORS".to_string(),
                    oracle_sql,
                    sqlite_sql,
                    binds,
                    collected,
                )
            };

        let row_count = rows.len();
        let query_audit_blake3 = blake3::hash(
            format!(
                "{}|{}|{}|{}|{}",
                tenant, intent_name, oracle_23ai_sql, bind_parameters, row_count
            )
            .as_bytes(),
        )
        .to_hex()
        .to_string();

        Ok(NlPlsqlQueryResponse {
            status: "ok".to_string(),
            tenant_id: tenant,
            nl_prompt: prompt,
            plan: NlPlsqlQueryPlan {
                intent_name,
                target_table,
                oracle_23ai_sql,
                sqlite_mirror_sql,
                oracle_plsql_block,
                bind_parameters,
                parameterized: true,
            },
            rows,
            row_count,
            query_audit_blake3,
            executed_at: Utc::now().to_rfc3339(),
        })
    }
}

#[cfg(test)]
mod part_bc_predictive_copilot_tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_record_pid_governor_adjustment_and_part_bc_mirror_tables() {
        let dir = tempdir().unwrap();
        let bridge = OracleAutonomousBridge::new(dir.path()).unwrap();

        let pid_rec = PidGovernorMirrorRecord::new(
            "tenant-bc",
            "crate::hgb_storage",
            0.42,
            0.38,
            0.09,
            0.47,
            1.28,
            "HALF_OPEN",
            true,
            Some(4),
            0.35,
            0.20,
            0.80,
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string()),
        );
        bridge.record_pid_governor_adjustment(&pid_rec).unwrap();

        let vm_rec = MicroVmLifecycleMirrorRecord {
            vm_id: "fc-lifecycle-01".to_string(),
            tenant_id: "tenant-bc".to_string(),
            node_id: "hgb-node-01".to_string(),
            isolation_backend: "FIRECRACKER_KVM".to_string(),
            lifecycle_state: "RUNNING".to_string(),
            previous_state: Some("SPAWNING".to_string()),
            status: "RUNNING".to_string(),
            vcpu_count: 4,
            mem_size_mib: 1024,
            boot_latency_ms: 82.4,
            seccomp_profile: "seccomp-firecracker-strict-v2".to_string(),
            jail_socket_path: Some("/run/user/1000/hgb-firecracker-01.sock".to_string()),
            metadata: json!({"kernel": "vmlinux-5.10"}),
            created_at: Utc::now().to_rfc3339(),
            updated_at: Utc::now().to_rfc3339(),
        };
        bridge.upsert_microvm_lifecycle(&vm_rec).unwrap();

        let conn = bridge.lock_conn().unwrap();
        let pid_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM HGB_PID_GOVERNOR_LOG WHERE event_id = ?1",
                params![pid_rec.event_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(pid_count, 1);

        let vm_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM HGB_MICROVM_LIFECYCLES WHERE vm_id = 'fc-lifecycle-01' AND boot_latency_ms > 80.0",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(vm_count, 1);

        // Invalid non-finite PID input must be rejected
        let mut bad = pid_rec.clone();
        bad.ewma_trend = f64::NAN;
        assert!(bridge.record_pid_governor_adjustment(&bad).is_err());
    }

    #[test]
    fn test_compute_predictive_exhaustion_analytics() {
        let dir = tempdir().unwrap();
        let bridge = OracleAutonomousBridge::new(dir.path()).unwrap();

        // 1. Rising error rate trajectory approaching exhaustion threshold 0.85
        let rising = [0.10, 0.20, 0.35, 0.55, 0.78];
        let report_rising = bridge
            .compute_predictive_exhaustion_analytics("tenant-pred", &rising, 0.40, 0.20, 0.85)
            .unwrap();

        assert_eq!(report_rising.sample_count, 5);
        assert!((report_rising.latest_sample - 0.78).abs() < 1e-9);
        assert!(report_rising.ewma_trend > 0.05);
        assert!(report_rising.forecast_1_step > report_rising.ewma_smoothed_level);
        assert!(report_rising.forecast_3_step > 0.85);
        assert!(report_rising.exhaustion_predicted);
        assert!(report_rising.predicted_horizon_steps.is_some());
        assert!(report_rising.pid_output > 0.0);
        assert_eq!(report_rising.circuit_state, "HALF_OPEN");
        assert!(report_rising.embedded_vector_text.starts_with('['));

        // Verify 128-D vector persisted in HGB_AST_VECTORS and HGB_VECTOR_METADATA + PID row in HGB_PID_GOVERNOR_LOG
        let stats = bridge.stats().unwrap();
        assert_eq!(stats.ast_vectors_count, 1);
        {
            let conn = bridge.lock_conn().unwrap();
            let pid_rows: i64 = conn
                .query_row(
                    "SELECT count(*) FROM HGB_PID_GOVERNOR_LOG WHERE event_id = ?1 AND exhaustion_predicted = 1",
                    params![report_rising.event_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(pid_rows, 1);

            let meta_rows: i64 = conn
                .query_row(
                    "SELECT count(*) FROM HGB_VECTOR_METADATA WHERE chunk_id = ?1 AND vector_dim = 128",
                    params![report_rising.embedded_vector_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(meta_rows, 1);
        }

        // 2. Declining / recovering trajectory remains CLOSED with no exhaustion predicted
        let declining = [0.40, 0.28, 0.16, 0.08, 0.03];
        let report_declining = bridge
            .compute_predictive_exhaustion_analytics("tenant-pred", &declining, 0.40, 0.20, 0.85)
            .unwrap();

        assert!(report_declining.ewma_trend < 0.0);
        assert!(!report_declining.exhaustion_predicted);
        assert_eq!(report_declining.predicted_horizon_steps, None);
        assert_eq!(report_declining.circuit_state, "CLOSED");

        // 3. Invalid inputs rejected cleanly
        assert!(bridge
            .compute_predictive_exhaustion_analytics("tenant-pred", &[], 0.4, 0.2, 0.85)
            .is_err());
        assert!(bridge
            .compute_predictive_exhaustion_analytics("tenant-pred", &[0.1, f64::NAN], 0.4, 0.2, 0.85)
            .is_err());
        assert!(bridge
            .compute_predictive_exhaustion_analytics("tenant-pred", &[0.1, 0.2], 1.5, 0.2, 0.85)
            .is_err());
    }

    #[test]
    fn test_build_copilot_enterprise_report() {
        let dir = tempdir().unwrap();
        let bridge = OracleAutonomousBridge::new(dir.path()).unwrap();
        let tenant = "tenant-copilot";

        // 1. Seed telemetry events including latency spikes
        for (node, lat) in [("hgb-node-01", 21.5), ("hgb-node-01", 184.2), ("hgb-node-02", 242.7)] {
            let ev = OracleTelemetryEvent::new(
                tenant,
                node,
                "DB_TX_METRIC",
                lat,
                64.5,
                lat * 1000.0,
                json!({"op": "compile_heal"}),
            );
            bridge.record_telemetry_event(&ev).unwrap();
        }

        // 2. Seed active and terminated MicroVM lifecycles
        bridge
            .upsert_microvm_lifecycle(&MicroVmLifecycleMirrorRecord {
                vm_id: "fc-vm-active-01".to_string(),
                tenant_id: tenant.to_string(),
                node_id: "hgb-node-01".to_string(),
                isolation_backend: "FIRECRACKER_KVM".to_string(),
                lifecycle_state: "RUNNING".to_string(),
                previous_state: Some("IDLE".to_string()),
                status: "RUNNING".to_string(),
                vcpu_count: 4,
                mem_size_mib: 1024,
                boot_latency_ms: 74.0,
                seccomp_profile: "seccomp-firecracker-strict-v2".to_string(),
                jail_socket_path: Some("/run/user/1000/hgb-fc-active.sock".to_string()),
                metadata: json!({"role": "healer"}),
                created_at: Utc::now().to_rfc3339(),
                updated_at: Utc::now().to_rfc3339(),
            })
            .unwrap();
        bridge
            .upsert_microvm_lifecycle(&MicroVmLifecycleMirrorRecord {
                vm_id: "fc-vm-dead-99".to_string(),
                tenant_id: tenant.to_string(),
                node_id: "hgb-node-02".to_string(),
                isolation_backend: "FIRECRACKER_KVM".to_string(),
                lifecycle_state: "TERMINATED".to_string(),
                previous_state: Some("RUNNING".to_string()),
                status: "TERMINATED".to_string(),
                vcpu_count: 2,
                mem_size_mib: 512,
                boot_latency_ms: 91.0,
                seccomp_profile: "seccomp-firecracker-strict-v2".to_string(),
                jail_socket_path: None,
                metadata: json!({}),
                created_at: Utc::now().to_rfc3339(),
                updated_at: Utc::now().to_rfc3339(),
            })
            .unwrap();

        // 3. Seed patch audit ledger entries (2 APPROVED, 1 BLOCKED -> 66.67% success rate)
        for (pid, verdict, score) in [
            ("patch-c-1", "APPROVED", 96.0),
            ("patch-c-2", "APPROVED", 92.0),
            ("patch-c-3", "BLOCKED", 40.0),
        ] {
            bridge
                .record_audit_ledger_entry(&OracleAuditLedgerMirrorRecord {
                    patch_id: pid.to_string(),
                    tenant_id: tenant.to_string(),
                    target_crate: "hgb-storage".to_string(),
                    target_file: "crates/hgb-storage/src/oracle_autonomous_bridge.rs".to_string(),
                    agent_id: "hagibis-healer".to_string(),
                    model_name: Some("hagibis-slm".to_string()),
                    pre_hash: "a".repeat(64),
                    post_hash: "b".repeat(64),
                    patch_diff: Some("+ let owned = val.to_string();".to_string()),
                    ed25519_sig: "c".repeat(128),
                    public_key_hex: Some("d".repeat(64)),
                    merkle_root: "e".repeat(64),
                    merkle_leaf_hash: Some("f".repeat(64)),
                    compliance_score: score,
                    policy_verdict: verdict.to_string(),
                    policy_violations_json: json!([]),
                    llm_rationale: Some("Evaluated by enterprise policy".to_string()),
                    approved_by: Some("sre-bot".to_string()),
                    approved_at: Some(Utc::now().to_rfc3339()),
                    created_at: Utc::now().to_rfc3339(),
                })
                .unwrap();
        }

        // 4. Seed AST vector knowledge & predictive PID exhaustion state
        let ast_e0308 = OracleAstVectorRecord::new(
            tenant,
            "hgb-storage",
            "crates/hgb-storage/src/oracle_autonomous_bridge.rs",
            Some("resolve_payload".to_string()),
            Some("error[E0308]: mismatched types expected String found &str".to_string()),
            Some("E0308".to_string()),
            Some("fn resolve_payload(s: &str) -> String { s }".to_string()),
            "+ s.to_string()",
            1.5,
            true,
            None,
        );
        bridge.upsert_ast_vector(&ast_e0308).unwrap();

        bridge
            .compute_predictive_exhaustion_analytics(tenant, &[0.12, 0.25, 0.44, 0.72], 0.4, 0.2, 0.80)
            .unwrap();

        // 5. Build Copilot enterprise correlation report
        let report = bridge
            .build_copilot_enterprise_report(
                tenant,
                "Analyze E0308 compiler errors and latency spikes across Firecracker MicroVMs",
            )
            .unwrap();

        assert_eq!(report.tenant_id, tenant);
        assert_eq!(report.recent_telemetry_spikes.len(), 3);
        assert!((report.recent_telemetry_spikes[0].db_latency_ms - 242.7).abs() < 1e-6);
        assert_eq!(report.active_microvm_lifecycles.len(), 1);
        assert_eq!(report.active_microvm_lifecycles[0].vm_id, "fc-vm-active-01");
        assert_eq!(report.latest_pid_governor_events.len(), 1);
        assert!(report.latest_pid_governor_events[0].exhaustion_predicted);
        assert_eq!(report.healing_stats.total_audit_entries, 3);
        assert_eq!(report.healing_stats.approved_count, 2);
        assert_eq!(report.healing_stats.blocked_count, 1);
        assert!((report.healing_stats.healing_success_rate_pct - 66.67).abs() < 0.05);
        assert!(!report.similar_vectors.is_empty());
        assert_eq!(
            report.similar_vectors[0].record.compiler_code.as_deref(),
            Some("E0308")
        );
        assert!(report.executive_summary.contains("242.70ms"));
        assert_eq!(report.adaptive_card_payload["type"], "AdaptiveCard");
        assert_eq!(report.adaptive_card_payload["version"], "1.5");
    }
}

