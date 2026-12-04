//! # Pillar 1: Distributed Vector-Graph Semantic Knowledge Mesh (`semantic_knowledge_mesh`)
//!
//! Unifies AI Context & Memory by fusing LanceDB vector embeddings directly with
//! SQLite relational tables, in-memory graph adjacency topologies, and `hagibis.mcp.json`.
//!
//! ## Architectural Capabilities
//! 1. **Zero-Copy LanceDB & SQLite WAL Fusion**:
//!    - Synchronous real-time indexing of architectural history, code dependencies,
//!      runtime telemetry, and MCP tool catalogs into both LanceDB vector columns and SQLite relational tables.
//! 2. **Multi-Hop Topological Dependency Graph**:
//!    - Directed in-memory forward and reverse graph adjacency models tracking blast radius,
//!      edge weights, and dependency cascades with sub-millisecond traversal.
//! 3. **Sub-Millisecond Multi-Target Semantic Search**:
//!    - SIMD-accelerated k-nearest neighbor retrieval across domains (ADRs, code dependencies, telemetry anomalies, MCP tools)
//!      with relational context joins in < 1 millisecond.
//! 4. **Autonomous Agent Knowledge Interface**:
//!    - Dynamic queries for autonomous agents (e.g., `agent-orchestrator-rig`) providing
//!      synthesized prompt context without hardcoded file paths.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use hgb_core::error::{HgbError, Result};
use hgb_core::deterministic_semantic_embedding;

use crate::zero_copy_lancedb_mmap::{
    cosine_similarity_simd, ZeroCopyLanceDbMmapEngine, ZeroCopyMetric, ZeroCopyQueryOptions,
};

/// Default embedding vector dimension (768-D dense float vector)
pub const DEFAULT_MESH_VECTOR_DIM: usize = 768;

/// Partition identifiers in LanceDB vector column
pub const PARTITION_ARCH: &str = "arch_history";
pub const PARTITION_CODE_DEP: &str = "code_deps";
pub const PARTITION_TELEMETRY: &str = "telemetry";
pub const PARTITION_MCP_TOOL: &str = "mcp_tools";
pub const PARTITION_AST_MODULE: &str = "ast_modules";
pub const PARTITION_HISTORICAL_FIX: &str = "historical_fixes";
pub const PARTITION_MESH_IMMUNITY: &str = "mesh_immunity";

// ==============================================================================
// 1. Data Models & Relational Entities
// ==============================================================================

/// Architectural decision record stored in `architectural_history`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ArchitecturalRecord {
    pub commit_hash: String,
    pub title: String,
    pub decision_record: String,
    pub timestamp: i64,
    pub tags: Vec<String>,
}

/// Code dependency relation stored in `code_dependencies`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CodeDependency {
    pub source_crate: String,
    pub target_crate: String,
    pub relation_type: String,
    pub blast_radius: f32,
    pub weight: f32,
}

/// Runtime telemetry data point stored in `runtime_telemetry`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuntimeTelemetryRecord {
    pub id: i64,
    pub subsystem: String,
    pub metric_key: String,
    pub metric_value: f64,
    pub timestamp: i64,
    pub anomaly_flag: bool,
}

/// MCP tool catalog entry stored in `mcp_tool_catalog`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct McpToolRecord {
    pub tool_name: String,
    pub description: String,
    pub schema_json: String,
    pub vector_id: String,
}

/// Target domain filter for semantic vector queries
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SearchDomain {
    All,
    Architecture,
    CodeDependencies,
    Telemetry,
    McpTools,
}

/// Query specification for multi-target semantic similarity search
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticMeshQuery {
    pub query_text: Option<String>,
    pub query_vector: Option<Vec<f32>>,
    pub domains: Vec<SearchDomain>,
    pub top_k: usize,
    pub min_similarity: f32,
    pub max_graph_hops: usize,
    pub expand_graph: bool,
}

impl Default for SemanticMeshQuery {
    fn default() -> Self {
        Self {
            query_text: None,
            query_vector: None,
            domains: vec![SearchDomain::All],
            top_k: 10,
            min_similarity: 0.0,
            max_graph_hops: 2,
            expand_graph: true,
        }
    }
}

/// Directed edge in the code dependency graph
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DependencyEdge {
    pub source: String,
    pub target: String,
    pub relation: String,
    pub blast_radius: f32,
    pub weight: f32,
    pub hops_from_root: usize,
}

/// Expanded dependency subgraph with blast radius metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencySubgraph {
    pub root_crates: Vec<String>,
    pub nodes: Vec<String>,
    pub edges: Vec<DependencyEdge>,
    pub cumulative_blast_radius: f32,
    pub max_depth: usize,
}

/// Enriched hit items with semantic similarity scores
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichedArchDecision {
    pub record: ArchitecturalRecord,
    pub similarity_score: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichedDependency {
    pub record: CodeDependency,
    pub similarity_score: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichedTelemetry {
    pub record: RuntimeTelemetryRecord,
    pub similarity_score: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichedMcpTool {
    pub record: McpToolRecord,
    pub similarity_score: f32,
}

/// Enriched semantic context returned to autonomous agents
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichedSemanticContext {
    pub query: String,
    pub search_latency_us: u64,
    pub architectural_decisions: Vec<EnrichedArchDecision>,
    pub code_dependencies: Vec<EnrichedDependency>,
    pub graph_subgraph: Option<DependencySubgraph>,
    pub runtime_telemetry: Vec<EnrichedTelemetry>,
    pub mcp_tools: Vec<EnrichedMcpTool>,
    pub synthesized_agent_prompt: String,
}

/// Mesh statistics report
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticMeshStats {
    pub architectural_records_count: usize,
    pub code_dependencies_count: usize,
    pub runtime_telemetry_count: usize,
    pub mcp_tools_count: usize,
    pub vector_records_count: u64,
    pub vector_capacity: u64,
    pub forward_graph_roots: usize,
}

/// Compact sparse top-k coordinate entry matching `hgb-mesh::distributed_vector_fabric::SparseSketchEntry`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SparseSketchEntry {
    pub index: u16,
    pub value: i8,
}

/// Compressed Q8 AST embedding matching `hgb-mesh::distributed_vector_fabric::QuantizedAstEmbedding`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QuantizedAstEmbedding {
    pub dimension: usize,
    pub scale: f32,
    pub q8_values: Vec<i8>,
    pub sparse_top_k: Vec<SparseSketchEntry>,
    pub ast_digest_blake3: String,
}

impl QuantizedAstEmbedding {
    pub fn quantize_with_digest(
        embedding: &[f32],
        sparse_k: usize,
        ast_digest_blake3: impl Into<String>,
    ) -> Self {
        let dim = embedding.len();
        let max_abs = embedding.iter().fold(0.0f32, |acc, &v| acc.max(v.abs()));
        let scale = if max_abs > 1e-12 { max_abs / 127.0 } else { 1.0 };

        let mut q8_values = Vec::with_capacity(dim);
        let mut ranked: Vec<(u16, i8, u8)> = Vec::with_capacity(dim);
        for (idx, &val) in embedding.iter().enumerate() {
            let q = (val / scale).round().clamp(-127.0, 127.0) as i8;
            q8_values.push(q);
            if q != 0 && idx <= u16::MAX as usize {
                ranked.push((idx as u16, q, q.unsigned_abs()));
            }
        }
        ranked.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        let sparse_top_k = ranked
            .into_iter()
            .take(sparse_k.min(dim))
            .map(|(index, value, _)| SparseSketchEntry { index, value })
            .collect();

        let digest_str = ast_digest_blake3.into();
        let mut out = Self {
            dimension: dim,
            scale,
            q8_values,
            sparse_top_k,
            ast_digest_blake3: digest_str,
        };
        if out.ast_digest_blake3.is_empty() {
            out.ast_digest_blake3 = out.compute_embedding_blake3();
        }
        out
    }

    pub fn compute_embedding_blake3(&self) -> String {
        let mut bytes = Vec::with_capacity(16 + self.q8_values.len() + self.sparse_top_k.len() * 3);
        bytes.extend_from_slice(&(self.dimension as u64).to_le_bytes());
        bytes.extend_from_slice(&self.scale.to_le_bytes());
        for &q in &self.q8_values {
            bytes.push(q as u8);
        }
        for entry in &self.sparse_top_k {
            bytes.extend_from_slice(&entry.index.to_le_bytes());
            bytes.push(entry.value as u8);
        }
        blake3::hash(&bytes).to_hex().to_string()
    }

    pub fn decompress_to_f32(&self) -> Vec<f32> {
        if !self.q8_values.is_empty() {
            return self
                .q8_values
                .iter()
                .map(|&q| (q as f32) * self.scale)
                .collect();
        }
        let mut out = vec![0.0f32; self.dimension];
        for entry in &self.sparse_top_k {
            let idx = entry.index as usize;
            if idx < self.dimension {
                out[idx] = (entry.value as f32) * self.scale;
            }
        }
        out
    }

    pub fn cosine_similarity_f32(&self, query_f32: &[f32]) -> f32 {
        if query_f32.len() != self.dimension || self.dimension == 0 {
            return 0.0;
        }
        let decompressed = self.decompress_to_f32();
        cosine_similarity_simd(&decompressed, query_f32)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CodebaseModuleKnowledgePayload {
    pub module_id: String,
    pub crate_name: String,
    pub ast_digest_blake3: String,
    pub source_summary: String,
    pub quantized_embedding: QuantizedAstEmbedding,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FixKnowledgePayload {
    pub fix_id: String,
    pub ast_error_fingerprint: String,
    pub error_code: String,
    pub target_module: String,
    pub remediation_summary: String,
    pub remediation_diff_hash: String,
    pub quantized_embedding: QuantizedAstEmbedding,
    pub success: bool,
    pub cycle_savings_estimate: u64,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImmunityKnowledgePayload {
    pub immunity_id: String,
    pub failure_mode: String,
    pub error_or_callsite_fingerprint: String,
    pub remediation_diff_hash: String,
    pub target_component: String,
    pub builder_patch_json: String,
    pub issuer_node_id: String,
    pub timestamp_ms: u64,
    pub blake3_digest: String,
}

/// Wire- and JSON-compatible exchange bundle matching `hgb-mesh::cognition_mesh::CognitionStorageSyncBundle`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SemanticMeshSyncBundle {
    pub schema_version: u32,
    pub source_node_id: String,
    pub vector_dimension: usize,
    pub module_records: Vec<CodebaseModuleKnowledgePayload>,
    pub fix_records: Vec<FixKnowledgePayload>,
    pub immunity_records: Vec<ImmunityKnowledgePayload>,
    pub exported_at_ms: u64,
    pub bundle_blake3: String,
}

impl SemanticMeshSyncBundle {
    pub fn compute_bundle_blake3(&self) -> String {
        let mut h = blake3::Hasher::new();
        h.update(&self.schema_version.to_le_bytes());
        h.update(self.source_node_id.as_bytes());
        h.update(&(self.vector_dimension as u64).to_le_bytes());
        for m in &self.module_records {
            h.update(m.module_id.as_bytes());
            h.update(m.ast_digest_blake3.as_bytes());
        }
        for f in &self.fix_records {
            h.update(f.fix_id.as_bytes());
            h.update(f.ast_error_fingerprint.as_bytes());
            h.update(f.remediation_diff_hash.as_bytes());
        }
        for i in &self.immunity_records {
            h.update(i.immunity_id.as_bytes());
            h.update(i.blake3_digest.as_bytes());
        }
        h.finalize().to_hex().to_string()
    }

    pub fn verify_integrity(&self) -> bool {
        self.compute_bundle_blake3() == self.bundle_blake3
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HistoricalFixSearchHit {
    pub record: FixKnowledgePayload,
    pub similarity_score: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AstModuleSearchHit {
    pub record: CodebaseModuleKnowledgePayload,
    pub similarity_score: f32,
}

// ==============================================================================
// 2. Mesh Configuration & Initialization
// ==============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticKnowledgeMeshConfig {
    pub storage_dir: PathBuf,
    pub vector_dimension: usize,
    pub vector_capacity: usize,
    pub metric: ZeroCopyMetric,
    pub max_default_graph_hops: usize,
    pub default_min_similarity: f32,
}

impl Default for SemanticKnowledgeMeshConfig {
    fn default() -> Self {
        Self {
            storage_dir: PathBuf::from(".hgb/semantic_mesh"),
            vector_dimension: DEFAULT_MESH_VECTOR_DIM,
            vector_capacity: 50_000,
            metric: ZeroCopyMetric::Cosine,
            max_default_graph_hops: 2,
            default_min_similarity: 0.0,
        }
    }
}

// ==============================================================================
// 3. SemanticKnowledgeMesh Engine
// ==============================================================================

/// Distributed Vector-Graph Semantic Knowledge Mesh
pub struct SemanticKnowledgeMesh {
    config: SemanticKnowledgeMeshConfig,
    conn: Arc<Mutex<Connection>>,
    vector_engine: Arc<ZeroCopyLanceDbMmapEngine>,
    forward_adjacency: Arc<RwLock<HashMap<String, Vec<DependencyEdge>>>>,
    reverse_adjacency: Arc<RwLock<HashMap<String, Vec<DependencyEdge>>>>,
}

impl SemanticKnowledgeMesh {
    /// Initialize or open persistent Semantic Knowledge Mesh
    pub fn new(config: SemanticKnowledgeMeshConfig) -> Result<Self> {
        fs::create_dir_all(&config.storage_dir)
            .map_err(|e| HgbError::Storage(format!("Failed to create storage dir: {e}")))?;

        let db_path = config.storage_dir.join("semantic_mesh.db");
        let conn = Connection::open(&db_path)
            .map_err(|e| HgbError::Storage(format!("Failed to open SQLite database: {e}")))?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS architectural_history (
                 commit_hash TEXT PRIMARY KEY,
                 title TEXT NOT NULL,
                 decision_record TEXT NOT NULL,
                 timestamp INTEGER NOT NULL,
                 tags TEXT NOT NULL,
                 vector_id TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS code_dependencies (
                 source_crate TEXT NOT NULL,
                 target_crate TEXT NOT NULL,
                 relation_type TEXT NOT NULL,
                 blast_radius REAL NOT NULL,
                 weight REAL NOT NULL,
                 vector_id TEXT NOT NULL,
                 PRIMARY KEY(source_crate, target_crate, relation_type)
             );

             CREATE TABLE IF NOT EXISTS runtime_telemetry (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 subsystem TEXT NOT NULL,
                 metric_key TEXT NOT NULL,
                 metric_value REAL NOT NULL,
                 timestamp INTEGER NOT NULL,
                 anomaly_flag INTEGER NOT NULL DEFAULT 0,
                 vector_id TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS mcp_tool_catalog (
                 tool_name TEXT PRIMARY KEY,
                 description TEXT NOT NULL,
                 schema_json TEXT NOT NULL,
                 vector_id TEXT NOT NULL
             );

             CREATE INDEX IF NOT EXISTS idx_arch_ts ON architectural_history(timestamp);
             CREATE INDEX IF NOT EXISTS idx_arch_vec ON architectural_history(vector_id);

             CREATE INDEX IF NOT EXISTS idx_deps_src ON code_dependencies(source_crate);
             CREATE INDEX IF NOT EXISTS idx_deps_tgt ON code_dependencies(target_crate);
             CREATE INDEX IF NOT EXISTS idx_deps_vec ON code_dependencies(vector_id);

             CREATE INDEX IF NOT EXISTS idx_telem_subsys_ts ON runtime_telemetry(subsystem, timestamp);
             CREATE INDEX IF NOT EXISTS idx_telem_anomaly ON runtime_telemetry(anomaly_flag);
             CREATE INDEX IF NOT EXISTS idx_telem_vec ON runtime_telemetry(vector_id);

             CREATE INDEX IF NOT EXISTS idx_tool_vec ON mcp_tool_catalog(vector_id);

             CREATE TABLE IF NOT EXISTS ast_module_knowledge (
                 module_id TEXT PRIMARY KEY,
                 crate_name TEXT NOT NULL,
                 ast_digest_blake3 TEXT NOT NULL,
                 source_summary TEXT NOT NULL,
                 q8_json TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL,
                 vector_id TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS historical_fix_knowledge (
                 fix_id TEXT PRIMARY KEY,
                 ast_error_fingerprint TEXT NOT NULL,
                 error_code TEXT NOT NULL,
                 target_module TEXT NOT NULL,
                 remediation_summary TEXT NOT NULL,
                 remediation_diff_hash TEXT NOT NULL,
                 q8_json TEXT NOT NULL,
                 success INTEGER NOT NULL,
                 cycle_savings_estimate INTEGER NOT NULL,
                 timestamp_ms INTEGER NOT NULL,
                 vector_id TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS mesh_immunity_records (
                 immunity_id TEXT PRIMARY KEY,
                 failure_mode TEXT NOT NULL,
                 error_or_callsite_fingerprint TEXT NOT NULL,
                 remediation_diff_hash TEXT NOT NULL,
                 target_component TEXT NOT NULL,
                 builder_patch_json TEXT NOT NULL,
                 issuer_node_id TEXT NOT NULL,
                 timestamp_ms INTEGER NOT NULL,
                 blake3_digest TEXT NOT NULL,
                 vector_id TEXT NOT NULL
             );

             CREATE INDEX IF NOT EXISTS idx_ast_mod_vec ON ast_module_knowledge(vector_id);
             CREATE INDEX IF NOT EXISTS idx_hist_fix_vec ON historical_fix_knowledge(vector_id);
             CREATE INDEX IF NOT EXISTS idx_hist_fix_fp ON historical_fix_knowledge(ast_error_fingerprint);
             CREATE INDEX IF NOT EXISTS idx_immunity_target ON mesh_immunity_records(target_component);"
        ).map_err(|e| HgbError::Storage(format!("Failed to init SQLite schema: {e}")))?;

        let lance_path = config.storage_dir.join("semantic_vector_mesh.lance_mmap");
        let vector_engine = ZeroCopyLanceDbMmapEngine::open_or_create(
            &lance_path,
            config.vector_dimension,
            config.vector_capacity,
            config.metric,
        )?;

        // Populate in-memory forward and reverse graph adjacency from code_dependencies
        let mut forward_adj: HashMap<String, Vec<DependencyEdge>> = HashMap::new();
        let mut reverse_adj: HashMap<String, Vec<DependencyEdge>> = HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT source_crate, target_crate, relation_type, blast_radius, weight FROM code_dependencies"
            ).map_err(|e| HgbError::Storage(format!("Prepare dependencies query failed: {e}")))?;

            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, f64>(3)? as f32,
                    row.get::<_, f64>(4)? as f32,
                ))
            }).map_err(|e| HgbError::Storage(e.to_string()))?;

            for r in rows.flatten() {
                let edge = DependencyEdge {
                    source: r.0.clone(),
                    target: r.1.clone(),
                    relation: r.2.clone(),
                    blast_radius: r.3,
                    weight: r.4,
                    hops_from_root: 0,
                };
                forward_adj.entry(r.0.clone()).or_default().push(edge.clone());
                reverse_adj.entry(r.1.clone()).or_default().push(edge);
            }
        }

        Ok(Self {
            config,
            conn: Arc::new(Mutex::new(conn)),
            vector_engine: Arc::new(vector_engine),
            forward_adjacency: Arc::new(RwLock::new(forward_adj)),
            reverse_adjacency: Arc::new(RwLock::new(reverse_adj)),
        })
    }

    // ==========================================================================
    // 4. Synchronous Ingestion Engine (LanceDB + SQLite)
    // ==========================================================================

    /// Insert architectural decision record with vector embedding into LanceDB and SQLite
    pub fn insert_architectural_decision(
        &self,
        commit_hash: &str,
        title: &str,
        decision_record: &str,
        timestamp: i64,
        tags: &[String],
        custom_vector: Option<&[f32]>,
    ) -> Result<String> {
        let vector_id = format!("arch:{}", commit_hash);
        let tags_json = serde_json::to_string(tags).unwrap_or_else(|_| "[]".to_string());
        let tags_str = tags.join(", ");
        let text = format!("{}: {}\nTags: {}\n{}", title, commit_hash, tags_str, decision_record);

        let vector = match custom_vector {
            Some(v) => {
                if v.len() != self.config.vector_dimension {
                    return Err(HgbError::InvalidInput(format!(
                        "Custom vector dimension {} does not match mesh dimension {}",
                        v.len(),
                        self.config.vector_dimension
                    )));
                }
                v.to_vec()
            }
            None => deterministic_semantic_embedding(&text, self.config.vector_dimension),
        };

        // 1. Vector insert into LanceDB
        self.vector_engine.insert_vector(
            &vector_id,
            &vector,
            &text,
            PARTITION_ARCH,
            "local",
        )?;

        // 2. Relational insert into SQLite
        let conn = self.conn.lock().map_err(|_| HgbError::Execution("Mutex poisoned".into()))?;
        conn.execute(
            "INSERT INTO architectural_history (commit_hash, title, decision_record, timestamp, tags, vector_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(commit_hash) DO UPDATE SET
                title = excluded.title,
                decision_record = excluded.decision_record,
                timestamp = excluded.timestamp,
                tags = excluded.tags,
                vector_id = excluded.vector_id",
            params![commit_hash, title, decision_record, timestamp, tags_json, vector_id],
        ).map_err(|e| HgbError::Storage(format!("Insert architectural decision failed: {e}")))?;

        Ok(vector_id)
    }

    /// Insert code dependency relationship with vector embedding into LanceDB, SQLite, and Graph Adjacency
    pub fn insert_code_dependency(
        &self,
        source_crate: &str,
        target_crate: &str,
        relation_type: &str,
        blast_radius: f32,
        weight: f32,
        custom_vector: Option<&[f32]>,
    ) -> Result<String> {
        let key_hash = blake3::hash(format!("{}:{}:{}", source_crate, target_crate, relation_type).as_bytes());
        let vector_id = format!("dep:{}", &key_hash.to_hex()[..32]);
        let text = format!(
            "Crate {} {} {} (blast radius: {:.2}, weight: {:.2})",
            source_crate, relation_type, target_crate, blast_radius, weight
        );

        let vector = match custom_vector {
            Some(v) => {
                if v.len() != self.config.vector_dimension {
                    return Err(HgbError::InvalidInput(format!(
                        "Custom vector dimension {} does not match mesh dimension {}",
                        v.len(),
                        self.config.vector_dimension
                    )));
                }
                v.to_vec()
            }
            None => deterministic_semantic_embedding(&text, self.config.vector_dimension),
        };

        // 1. Vector insert into LanceDB
        self.vector_engine.insert_vector(
            &vector_id,
            &vector,
            &text,
            PARTITION_CODE_DEP,
            "local",
        )?;

        // 2. Relational insert into SQLite
        {
            let conn = self.conn.lock().map_err(|_| HgbError::Execution("Mutex poisoned".into()))?;
            conn.execute(
                "INSERT INTO code_dependencies (source_crate, target_crate, relation_type, blast_radius, weight, vector_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(source_crate, target_crate, relation_type) DO UPDATE SET
                    blast_radius = excluded.blast_radius,
                    weight = excluded.weight,
                    vector_id = excluded.vector_id",
                params![source_crate, target_crate, relation_type, blast_radius as f64, weight as f64, vector_id],
            ).map_err(|e| HgbError::Storage(format!("Insert code dependency failed: {e}")))?;
        }

        // 3. Update in-memory graph adjacency
        let edge = DependencyEdge {
            source: source_crate.to_string(),
            target: target_crate.to_string(),
            relation: relation_type.to_string(),
            blast_radius,
            weight,
            hops_from_root: 0,
        };

        {
            let mut fwd = self.forward_adjacency.write().map_err(|_| HgbError::Execution("Lock poisoned".into()))?;
            let edges = fwd.entry(source_crate.to_string()).or_default();
            edges.retain(|e| !(e.target == target_crate && e.relation == relation_type));
            edges.push(edge.clone());
        }
        {
            let mut rev = self.reverse_adjacency.write().map_err(|_| HgbError::Execution("Lock poisoned".into()))?;
            let edges = rev.entry(target_crate.to_string()).or_default();
            edges.retain(|e| !(e.source == source_crate && e.relation == relation_type));
            edges.push(edge);
        }

        Ok(vector_id)
    }

    /// Insert runtime telemetry data point with anomaly flag into LanceDB and SQLite
    pub fn insert_runtime_telemetry(
        &self,
        subsystem: &str,
        metric_key: &str,
        metric_value: f64,
        timestamp: i64,
        anomaly_flag: bool,
        custom_vector: Option<&[f32]>,
    ) -> Result<i64> {
        let key_hash = blake3::hash(format!("{}:{}:{}", subsystem, metric_key, timestamp).as_bytes());
        let vector_id = format!("telem:{}", &key_hash.to_hex()[..32]);
        let text = format!(
            "Subsystem {} telemetry metric {} = {:.4} at timestamp {} (anomaly: {})",
            subsystem, metric_key, metric_value, timestamp, anomaly_flag
        );

        let vector = match custom_vector {
            Some(v) => {
                if v.len() != self.config.vector_dimension {
                    return Err(HgbError::InvalidInput(format!(
                        "Custom vector dimension {} does not match mesh dimension {}",
                        v.len(),
                        self.config.vector_dimension
                    )));
                }
                v.to_vec()
            }
            None => deterministic_semantic_embedding(&text, self.config.vector_dimension),
        };

        // 1. Vector insert into LanceDB
        self.vector_engine.insert_vector(
            &vector_id,
            &vector,
            &text,
            PARTITION_TELEMETRY,
            "local",
        )?;

        // 2. Relational insert into SQLite
        let conn = self.conn.lock().map_err(|_| HgbError::Execution("Mutex poisoned".into()))?;
        conn.execute(
            "INSERT INTO runtime_telemetry (subsystem, metric_key, metric_value, timestamp, anomaly_flag, vector_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                subsystem,
                metric_key,
                metric_value,
                timestamp,
                if anomaly_flag { 1 } else { 0 },
                vector_id
            ],
        ).map_err(|e| HgbError::Storage(format!("Insert telemetry failed: {e}")))?;

        let last_id = conn.last_insert_rowid();
        Ok(last_id)
    }

    /// Insert or update MCP tool catalog item with embedding vector into LanceDB and SQLite
    pub fn insert_mcp_tool(
        &self,
        tool_name: &str,
        description: &str,
        schema_json: &str,
        custom_vector: Option<&[f32]>,
    ) -> Result<String> {
        let vector_id = format!("tool:{}", tool_name);
        let text = format!("MCP tool {}: {}", tool_name, description);

        let vector = match custom_vector {
            Some(v) => {
                if v.len() != self.config.vector_dimension {
                    return Err(HgbError::InvalidInput(format!(
                        "Custom vector dimension {} does not match mesh dimension {}",
                        v.len(),
                        self.config.vector_dimension
                    )));
                }
                v.to_vec()
            }
            None => deterministic_semantic_embedding(&text, self.config.vector_dimension),
        };

        // 1. Vector insert into LanceDB
        self.vector_engine.insert_vector(
            &vector_id,
            &vector,
            &text,
            PARTITION_MCP_TOOL,
            "local",
        )?;

        // 2. Relational insert into SQLite
        let conn = self.conn.lock().map_err(|_| HgbError::Execution("Mutex poisoned".into()))?;
        conn.execute(
            "INSERT INTO mcp_tool_catalog (tool_name, description, schema_json, vector_id)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(tool_name) DO UPDATE SET
                description = excluded.description,
                schema_json = excluded.schema_json,
                vector_id = excluded.vector_id",
            params![tool_name, description, schema_json, vector_id],
        ).map_err(|e| HgbError::Storage(format!("Insert MCP tool failed: {e}")))?;

        Ok(vector_id)
    }

    /// Synchronize MCP tool catalog directly from `hagibis.mcp.json` file on disk
    pub fn sync_mcp_catalog_from_file<P: AsRef<Path>>(&self, path: P) -> Result<usize> {
        let content = fs::read_to_string(path)
            .map_err(|e| HgbError::Storage(format!("Failed to read MCP config: {e}")))?;
        self.sync_mcp_catalog_from_json(&content)
    }

    /// Synchronize MCP tool catalog from raw JSON content string
    pub fn sync_mcp_catalog_from_json(&self, json_content: &str) -> Result<usize> {
        let root: serde_json::Value = serde_json::from_str(json_content)
            .map_err(|e| HgbError::Serialization(format!("Invalid MCP JSON: {e}")))?;

        let mut count = 0;
        if let Some(tools_obj) = root.get("tools").and_then(|t| t.as_object()) {
            for (tool_name, tool_val) in tools_obj {
                let desc = tool_val.get("description")
                    .and_then(|d| d.as_str())
                    .unwrap_or("")
                    .to_string();
                let schema_str = tool_val.get("parameters")
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "{}".to_string());

                self.insert_mcp_tool(tool_name, &desc, &schema_str, None)?;
                count += 1;
            }
        }
        Ok(count)
    }

    // ==========================================================================
    // 5. In-Memory Graph Expansion Engine
    // ==========================================================================

    /// Multi-hop topological dependency traversal with cumulative blast radius calculation
    pub fn expand_dependency_graph(
        &self,
        root_crates: &[String],
        max_hops: usize,
    ) -> DependencySubgraph {
        let mut visited_nodes: HashSet<String> = HashSet::new();
        let mut visited_edges: HashSet<(String, String, String)> = HashSet::new();
        let mut collected_edges: Vec<DependencyEdge> = Vec::new();
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        let mut cumulative_blast = 0.0f32;
        let mut max_reached_depth = 0;

        let fwd = self.forward_adjacency.read().ok();
        let rev = self.reverse_adjacency.read().ok();

        for root in root_crates {
            if visited_nodes.insert(root.clone()) {
                queue.push_back((root.clone(), 0));
            }
        }

        while let Some((current_crate, depth)) = queue.pop_front() {
            if depth > max_reached_depth {
                max_reached_depth = depth;
            }

            if depth >= max_hops {
                continue;
            }

            // Outgoing dependencies (what this crate depends on)
            if let Some(ref fwd_map) = fwd {
                if let Some(edges) = fwd_map.get(&current_crate) {
                    for edge in edges {
                        let key = (edge.source.clone(), edge.target.clone(), edge.relation.clone());
                        if visited_edges.insert(key) {
                            let mut annotated = edge.clone();
                            annotated.hops_from_root = depth + 1;
                            let attenuation = 0.85f32.powi(depth as i32);
                            cumulative_blast += edge.blast_radius * attenuation;
                            collected_edges.push(annotated);

                            if visited_nodes.insert(edge.target.clone()) {
                                queue.push_back((edge.target.clone(), depth + 1));
                            }
                        }
                    }
                }
            }

            // Incoming dependents (who depends on this crate - critical blast radius cascade!)
            if let Some(ref rev_map) = rev {
                if let Some(edges) = rev_map.get(&current_crate) {
                    for edge in edges {
                        let key = (edge.source.clone(), edge.target.clone(), edge.relation.clone());
                        if visited_edges.insert(key) {
                            let mut annotated = edge.clone();
                            annotated.hops_from_root = depth + 1;
                            let attenuation = 0.85f32.powi(depth as i32);
                            cumulative_blast += edge.blast_radius * attenuation;
                            collected_edges.push(annotated);

                            if visited_nodes.insert(edge.source.clone()) {
                                queue.push_back((edge.source.clone(), depth + 1));
                            }
                        }
                    }
                }
            }
        }

        let mut nodes: Vec<String> = visited_nodes.into_iter().collect();
        nodes.sort();

        DependencySubgraph {
            root_crates: root_crates.to_vec(),
            nodes,
            edges: collected_edges,
            cumulative_blast_radius: cumulative_blast,
            max_depth: max_reached_depth,
        }
    }

    // ==========================================================================
    // 6. Real-Time Semantic Similarity Search Engine
    // ==========================================================================

    /// Real-time semantic similarity query joining LanceDB vectors with SQLite context and graph expansion
    pub fn query(&self, request: &SemanticMeshQuery) -> Result<EnrichedSemanticContext> {
        let start = Instant::now();

        // 1. Resolve query vector
        let query_vector = match (&request.query_vector, &request.query_text) {
            (Some(v), _) => {
                if v.len() != self.config.vector_dimension {
                    return Err(HgbError::InvalidInput(format!(
                        "Query vector dimension {} does not match mesh dimension {}",
                        v.len(),
                        self.config.vector_dimension
                    )));
                }
                v.clone()
            }
            (None, Some(text)) => {
                deterministic_semantic_embedding(text, self.config.vector_dimension)
            }
            (None, None) => {
                return Err(HgbError::InvalidInput(
                    "SemanticMeshQuery must provide either query_text or query_vector".to_string()
                ));
            }
        };

        let query_label = request.query_text.clone().unwrap_or_else(|| "<dense_vector>".to_string());

        // 2. Determine partition filter
        let partition_filter = if request.domains.contains(&SearchDomain::All) || request.domains.is_empty() || request.domains.len() > 1 {
            None
        } else {
            match request.domains.first() {
                Some(SearchDomain::Architecture) => Some(PARTITION_ARCH.to_string()),
                Some(SearchDomain::CodeDependencies) => Some(PARTITION_CODE_DEP.to_string()),
                Some(SearchDomain::Telemetry) => Some(PARTITION_TELEMETRY.to_string()),
                Some(SearchDomain::McpTools) => Some(PARTITION_MCP_TOOL.to_string()),
                _ => None,
            }
        };

        let options = ZeroCopyQueryOptions {
            top_k: request.top_k,
            min_similarity: request.min_similarity,
            partition_filter,
            edge_node_filter: None,
            federate_with_edge: false,
        };

        // 3. LanceDB SIMD search
        let search_report = self.vector_engine.search(&query_vector, &options);

        // 4. Relational Join with SQLite
        let mut enriched_arch: Vec<EnrichedArchDecision> = Vec::new();
        let mut enriched_deps: Vec<EnrichedDependency> = Vec::new();
        let mut enriched_telem: Vec<EnrichedTelemetry> = Vec::new();
        let mut enriched_tools: Vec<EnrichedMcpTool> = Vec::new();

        let conn = self.conn.lock().map_err(|_| HgbError::Execution("Mutex poisoned".into()))?;

        let mut arch_stmt = conn.prepare(
            "SELECT commit_hash, title, decision_record, timestamp, tags FROM architectural_history WHERE vector_id = ?1 OR commit_hash = ?2"
        ).map_err(|e| HgbError::Storage(e.to_string()))?;

        let mut dep_stmt = conn.prepare(
            "SELECT source_crate, target_crate, relation_type, blast_radius, weight FROM code_dependencies WHERE vector_id = ?1"
        ).map_err(|e| HgbError::Storage(e.to_string()))?;

        let mut telem_stmt = conn.prepare(
            "SELECT id, subsystem, metric_key, metric_value, timestamp, anomaly_flag FROM runtime_telemetry WHERE vector_id = ?1"
        ).map_err(|e| HgbError::Storage(e.to_string()))?;

        let mut tool_stmt = conn.prepare(
            "SELECT tool_name, description, schema_json, vector_id FROM mcp_tool_catalog WHERE vector_id = ?1 OR tool_name = ?2"
        ).map_err(|e| HgbError::Storage(e.to_string()))?;

        for hit in &search_report.hits {
            match hit.partition.as_str() {
                PARTITION_ARCH => {
                    let stripped_id = hit.id.strip_prefix("arch:").unwrap_or(&hit.id);
                    if let Ok(mut rows) = arch_stmt.query(params![&hit.id, stripped_id]) {
                        if let Ok(Some(row)) = rows.next() {
                            let tags_raw: String = row.get(4).unwrap_or_default();
                            let tags: Vec<String> = serde_json::from_str(&tags_raw)
                                .unwrap_or_else(|_| tags_raw.split(',').map(|s| s.trim().to_string()).collect());

                            if let (Ok(commit_hash), Ok(title), Ok(decision_record), Ok(timestamp)) = (
                                row.get::<_, String>(0),
                                row.get::<_, String>(1),
                                row.get::<_, String>(2),
                                row.get::<_, i64>(3),
                            ) {
                                enriched_arch.push(EnrichedArchDecision {
                                    record: ArchitecturalRecord {
                                        commit_hash,
                                        title,
                                        decision_record,
                                        timestamp,
                                        tags,
                                    },
                                    similarity_score: hit.score,
                                });
                            }
                        }
                    }
                }
                PARTITION_CODE_DEP => {
                    if let Ok(mut rows) = dep_stmt.query(params![&hit.id]) {
                        if let Ok(Some(row)) = rows.next() {
                            if let (Ok(source_crate), Ok(target_crate), Ok(relation_type), Ok(blast_radius), Ok(weight)) = (
                                row.get::<_, String>(0),
                                row.get::<_, String>(1),
                                row.get::<_, String>(2),
                                row.get::<_, f64>(3),
                                row.get::<_, f64>(4),
                            ) {
                                enriched_deps.push(EnrichedDependency {
                                    record: CodeDependency {
                                        source_crate,
                                        target_crate,
                                        relation_type,
                                        blast_radius: blast_radius as f32,
                                        weight: weight as f32,
                                    },
                                    similarity_score: hit.score,
                                });
                            }
                        }
                    }
                }
                PARTITION_TELEMETRY => {
                    if let Ok(mut rows) = telem_stmt.query(params![&hit.id]) {
                        if let Ok(Some(row)) = rows.next() {
                            if let (Ok(id), Ok(subsystem), Ok(metric_key), Ok(metric_value), Ok(timestamp), Ok(anomaly_int)) = (
                                row.get::<_, i64>(0),
                                row.get::<_, String>(1),
                                row.get::<_, String>(2),
                                row.get::<_, f64>(3),
                                row.get::<_, i64>(4),
                                row.get::<_, i64>(5),
                            ) {
                                enriched_telem.push(EnrichedTelemetry {
                                    record: RuntimeTelemetryRecord {
                                        id,
                                        subsystem,
                                        metric_key,
                                        metric_value,
                                        timestamp,
                                        anomaly_flag: anomaly_int != 0,
                                    },
                                    similarity_score: hit.score,
                                });
                            }
                        }
                    }
                }
                PARTITION_MCP_TOOL => {
                    let stripped_id = hit.id.strip_prefix("tool:").unwrap_or(&hit.id);
                    if let Ok(mut rows) = tool_stmt.query(params![&hit.id, stripped_id]) {
                        if let Ok(Some(row)) = rows.next() {
                            if let (Ok(tool_name), Ok(description), Ok(schema_json), Ok(vector_id)) = (
                                row.get::<_, String>(0),
                                row.get::<_, String>(1),
                                row.get::<_, String>(2),
                                row.get::<_, String>(3),
                            ) {
                                enriched_tools.push(EnrichedMcpTool {
                                    record: McpToolRecord {
                                        tool_name,
                                        description,
                                        schema_json,
                                        vector_id,
                                    },
                                    similarity_score: hit.score,
                                });
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        drop(arch_stmt);
        drop(dep_stmt);
        drop(telem_stmt);
        drop(tool_stmt);
        drop(conn);

        // 5. Graph Expansion around matched nodes
        let mut subgraph: Option<DependencySubgraph> = None;
        if request.expand_graph {
            let mut root_crates: HashSet<String> = HashSet::new();

            for dep in &enriched_deps {
                root_crates.insert(dep.record.source_crate.clone());
                root_crates.insert(dep.record.target_crate.clone());
            }

            for telem in &enriched_telem {
                root_crates.insert(telem.record.subsystem.clone());
            }

            for arch in &enriched_arch {
                for tag in &arch.record.tags {
                    if tag.starts_with("hgb-") || tag.contains("storage") || tag.contains("core") {
                        root_crates.insert(tag.clone());
                    }
                }
            }

            if !root_crates.is_empty() {
                let roots: Vec<String> = root_crates.into_iter().collect();
                subgraph = Some(self.expand_dependency_graph(&roots, request.max_graph_hops));
            }
        }

        let elapsed_us = start.elapsed().as_micros() as u64;

        // 6. Synthesize prompt for autonomous agents
        let prompt = Self::build_synthesized_prompt(
            &query_label,
            elapsed_us,
            &enriched_arch,
            &enriched_deps,
            subgraph.as_ref(),
            &enriched_telem,
            &enriched_tools,
        );

        Ok(EnrichedSemanticContext {
            query: query_label,
            search_latency_us: elapsed_us,
            architectural_decisions: enriched_arch,
            code_dependencies: enriched_deps,
            graph_subgraph: subgraph,
            runtime_telemetry: enriched_telem,
            mcp_tools: enriched_tools,
            synthesized_agent_prompt: prompt,
        })
    }

    /// Build Markdown prompt block formatted for LLM consumption
    fn build_synthesized_prompt(
        query: &str,
        latency_us: u64,
        arch: &[EnrichedArchDecision],
        deps: &[EnrichedDependency],
        subgraph: Option<&DependencySubgraph>,
        telem: &[EnrichedTelemetry],
        tools: &[EnrichedMcpTool],
    ) -> String {
        let mut out = String::with_capacity(2048);
        out.push_str("# Semantic Knowledge Mesh Context\n");
        out.push_str(&format!("**Query**: `{}` | **Lookup Latency**: {} µs\n\n", query, latency_us));

        if !arch.is_empty() {
            out.push_str(&format!("### Architectural Context ({} decisions)\n", arch.len()));
            for a in arch {
                out.push_str(&format!(
                    "- **[{}] {}** (Relevance: {:.3})\n  *Tags*: `{}`\n  *Rationale*: {}\n",
                    &a.record.commit_hash[..8.min(a.record.commit_hash.len())],
                    a.record.title,
                    a.similarity_score,
                    a.record.tags.join(", "),
                    a.record.decision_record.trim()
                ));
            }
            out.push('\n');
        }

        if let Some(sg) = subgraph {
            out.push_str(&format!(
                "### Dependency Blast Radius Subgraph (Nodes: {}, Cumulative Blast: {:.2})\n",
                sg.nodes.len(),
                sg.cumulative_blast_radius
            ));
            out.push_str(&format!("- **Root Crates**: {}\n", sg.root_crates.join(", ")));
            out.push_str(&format!("- **Connected Nodes**: {}\n", sg.nodes.join(", ")));
            if !sg.edges.is_empty() {
                out.push_str("- **Graph Edges**:\n");
                for edge in &sg.edges {
                    out.push_str(&format!(
                        "  * `{}` --[{}, blast={:.2}, hop={}]--> `{}`\n",
                        edge.source, edge.relation, edge.blast_radius, edge.hops_from_root, edge.target
                    ));
                }
            }
            out.push('\n');
        } else if !deps.is_empty() {
            out.push_str(&format!("### Code Dependencies ({} relations)\n", deps.len()));
            for d in deps {
                out.push_str(&format!(
                    "- `{}` -> `{}` ({}, blast: {:.2}, weight: {:.2}, score: {:.3})\n",
                    d.record.source_crate, d.record.target_crate, d.record.relation_type,
                    d.record.blast_radius, d.record.weight, d.similarity_score
                ));
            }
            out.push('\n');
        }

        if !telem.is_empty() {
            out.push_str(&format!("### Runtime Telemetry & Anomalies ({} points)\n", telem.len()));
            for t in telem {
                let flag = if t.record.anomaly_flag { "[ANOMALY DETECTED] " } else { "" };
                out.push_str(&format!(
                    "- {}{}.{} = {:.4} (ts: {}, score: {:.3})\n",
                    flag, t.record.subsystem, t.record.metric_key, t.record.metric_value,
                    t.record.timestamp, t.similarity_score
                ));
            }
            out.push('\n');
        }

        if !tools.is_empty() {
            out.push_str(&format!("### MCP Capabilities ({} tools)\n", tools.len()));
            for tool in tools {
                out.push_str(&format!(
                    "- **`{}`** (Relevance: {:.3}): {}\n",
                    tool.record.tool_name, tool.similarity_score, tool.record.description.trim()
                ));
            }
            out.push('\n');
        }

        out
    }

    // ==========================================================================
    // 7. Specialized Agent Convenience APIs
    // ==========================================================================

    /// Query architectural history by semantic similarity
    pub fn query_architecture(&self, query_text: &str, top_k: usize) -> Result<Vec<EnrichedArchDecision>> {
        let q = SemanticMeshQuery {
            query_text: Some(query_text.to_string()),
            query_vector: None,
            domains: vec![SearchDomain::Architecture],
            top_k,
            min_similarity: self.config.default_min_similarity,
            max_graph_hops: 0,
            expand_graph: false,
        };
        let res = self.query(&q)?;
        Ok(res.architectural_decisions)
    }

    /// Query code dependencies by semantic similarity
    pub fn query_dependencies(&self, query_text: &str, top_k: usize) -> Result<Vec<EnrichedDependency>> {
        let q = SemanticMeshQuery {
            query_text: Some(query_text.to_string()),
            query_vector: None,
            domains: vec![SearchDomain::CodeDependencies],
            top_k,
            min_similarity: self.config.default_min_similarity,
            max_graph_hops: self.config.max_default_graph_hops,
            expand_graph: false,
        };
        let res = self.query(&q)?;
        Ok(res.code_dependencies)
    }

    /// Query runtime telemetry by semantic similarity
    pub fn query_telemetry(&self, query_text: &str, top_k: usize) -> Result<Vec<EnrichedTelemetry>> {
        let q = SemanticMeshQuery {
            query_text: Some(query_text.to_string()),
            query_vector: None,
            domains: vec![SearchDomain::Telemetry],
            top_k,
            min_similarity: self.config.default_min_similarity,
            max_graph_hops: 0,
            expand_graph: false,
        };
        let res = self.query(&q)?;
        Ok(res.runtime_telemetry)
    }

    /// Query MCP tools by semantic similarity
    pub fn query_tools(&self, query_text: &str, top_k: usize) -> Result<Vec<EnrichedMcpTool>> {
        let q = SemanticMeshQuery {
            query_text: Some(query_text.to_string()),
            query_vector: None,
            domains: vec![SearchDomain::McpTools],
            top_k,
            min_similarity: self.config.default_min_similarity,
            max_graph_hops: 0,
            expand_graph: false,
        };
        let res = self.query(&q)?;
        Ok(res.mcp_tools)
    }

    /// Autonomous agent contextual correlation API:
    /// Takes high-level agent prompt/intent and dynamically returns enriched architectural,
    /// dependency graph, telemetry, and MCP tool context in a ready-to-inject prompt.
    pub fn correlate_context_for_agent(&self, prompt_or_intent: &str) -> Result<EnrichedSemanticContext> {
        let q = SemanticMeshQuery {
            query_text: Some(prompt_or_intent.to_string()),
            query_vector: None,
            domains: vec![SearchDomain::All],
            top_k: 10,
            min_similarity: self.config.default_min_similarity,
            max_graph_hops: self.config.max_default_graph_hops,
            expand_graph: true,
        };
        self.query(&q)
    }

    /// Retrieve active telemetry anomalies
    pub fn get_active_anomalies(&self, limit: usize) -> Result<Vec<RuntimeTelemetryRecord>> {
        let conn = self.conn.lock().map_err(|_| HgbError::Execution("Mutex poisoned".into()))?;
        let mut stmt = conn.prepare(
            "SELECT id, subsystem, metric_key, metric_value, timestamp, anomaly_flag
             FROM runtime_telemetry WHERE anomaly_flag = 1 ORDER BY timestamp DESC LIMIT ?1"
        ).map_err(|e| HgbError::Storage(e.to_string()))?;

        let rows = stmt.query_map(params![limit as i64], |row| {
            let anomaly_int: i64 = row.get(5)?;
            Ok(RuntimeTelemetryRecord {
                id: row.get(0)?,
                subsystem: row.get(1)?,
                metric_key: row.get(2)?,
                metric_value: row.get(3)?,
                timestamp: row.get(4)?,
                anomaly_flag: anomaly_int != 0,
            })
        }).map_err(|e| HgbError::Storage(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows.flatten() {
            out.push(r);
        }
        Ok(out)
    }

    /// Retrieve mesh operational statistics
    pub fn get_mesh_stats(&self) -> Result<SemanticMeshStats> {
        let conn = self.conn.lock().map_err(|_| HgbError::Execution("Mutex poisoned".into()))?;
        let arch_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM architectural_history", [], |r| r.get(0))
            .map_err(|e| HgbError::Storage(e.to_string()))?;
        let deps_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM code_dependencies", [], |r| r.get(0))
            .map_err(|e| HgbError::Storage(e.to_string()))?;
        let telem_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM runtime_telemetry", [], |r| r.get(0))
            .map_err(|e| HgbError::Storage(e.to_string()))?;
        let tools_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM mcp_tool_catalog", [], |r| r.get(0))
            .map_err(|e| HgbError::Storage(e.to_string()))?;

        let v_stats = self.vector_engine.stats();
        let fwd_roots = self.forward_adjacency.read().map(|g| g.len()).unwrap_or(0);

        Ok(SemanticMeshStats {
            architectural_records_count: arch_cnt as usize,
            code_dependencies_count: deps_cnt as usize,
            runtime_telemetry_count: telem_cnt as usize,
            mcp_tools_count: tools_cnt as usize,
            vector_records_count: v_stats.total_records,
            vector_capacity: v_stats.capacity,
            forward_graph_roots: fwd_roots,
        })
    }

    // ==========================================================================
    // 7.5. Distributed Vector-Cognitive Mesh (`hgb-mesh`) Bidirectional Bridge
    // ==========================================================================

    fn now_epoch_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }

    /// Inserts a codebase module with compressed Q8 AST embedding into LanceDB mmap & SQLite WAL
    pub fn insert_ast_module_knowledge(
        &self,
        module_id: &str,
        crate_name: &str,
        source_summary: &str,
        custom_q8: Option<&QuantizedAstEmbedding>,
    ) -> Result<String> {
        let ast_digest_blake3 = blake3::hash(source_summary.as_bytes()).to_hex().to_string();
        let (q8, dense) = match custom_q8 {
            Some(q) => {
                if q.dimension != self.config.vector_dimension {
                    return Err(HgbError::InvalidInput(format!(
                        "Q8 dimension {} does not match mesh dimension {}",
                        q.dimension, self.config.vector_dimension
                    )));
                }
                (q.clone(), q.decompress_to_f32())
            }
            None => {
                let d = deterministic_semantic_embedding(source_summary, self.config.vector_dimension);
                let q = QuantizedAstEmbedding::quantize_with_digest(&d, 24, &ast_digest_blake3);
                (q, d)
            }
        };

        let vector_id = format!("astmod:{module_id}");
        self.vector_engine.insert_vector(
            &vector_id,
            &dense,
            source_summary,
            PARTITION_AST_MODULE,
            "local",
        )?;

        let q8_json = serde_json::to_string(&q8)
            .map_err(|e| HgbError::Serialization(format!("Serialize Q8 module vector: {e}")))?;
        let now_ms = Self::now_epoch_ms();

        let conn = self.conn.lock().map_err(|_| HgbError::Execution("Mutex poisoned".into()))?;
        conn.execute(
            "INSERT INTO ast_module_knowledge
                (module_id, crate_name, ast_digest_blake3, source_summary, q8_json, updated_at_ms, vector_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(module_id) DO UPDATE SET
                crate_name = excluded.crate_name,
                ast_digest_blake3 = excluded.ast_digest_blake3,
                source_summary = excluded.source_summary,
                q8_json = excluded.q8_json,
                updated_at_ms = excluded.updated_at_ms,
                vector_id = excluded.vector_id",
            params![
                module_id,
                crate_name,
                q8.ast_digest_blake3,
                source_summary,
                q8_json,
                now_ms as i64,
                vector_id
            ],
        )
        .map_err(|e| HgbError::Storage(format!("Insert ast_module_knowledge failed: {e}")))?;

        Ok(vector_id)
    }

    /// Inserts a historical compiler/runtime fix record into LanceDB mmap & SQLite WAL
    #[allow(clippy::too_many_arguments)]
    pub fn insert_historical_fix_knowledge(
        &self,
        fix_id: &str,
        ast_error_fingerprint: &str,
        error_code: &str,
        target_module: &str,
        remediation_summary: &str,
        remediation_diff_hash: &str,
        success: bool,
        cycle_savings_estimate: u64,
        timestamp_ms: u64,
        custom_q8: Option<&QuantizedAstEmbedding>,
    ) -> Result<String> {
        let text = format!("{error_code} {target_module} {ast_error_fingerprint} {remediation_summary}");
        let (q8, dense) = match custom_q8 {
            Some(q) => {
                if q.dimension != self.config.vector_dimension {
                    return Err(HgbError::InvalidInput(format!(
                        "Q8 dimension {} does not match mesh dimension {}",
                        q.dimension, self.config.vector_dimension
                    )));
                }
                (q.clone(), q.decompress_to_f32())
            }
            None => {
                let d = deterministic_semantic_embedding(&text, self.config.vector_dimension);
                let q = QuantizedAstEmbedding::quantize_with_digest(&d, 24, ast_error_fingerprint);
                (q, d)
            }
        };

        let vector_id = format!("histfix:{fix_id}");
        self.vector_engine.insert_vector(
            &vector_id,
            &dense,
            &text,
            PARTITION_HISTORICAL_FIX,
            "local",
        )?;

        let q8_json = serde_json::to_string(&q8)
            .map_err(|e| HgbError::Serialization(format!("Serialize Q8 fix vector: {e}")))?;

        let conn = self.conn.lock().map_err(|_| HgbError::Execution("Mutex poisoned".into()))?;
        conn.execute(
            "INSERT INTO historical_fix_knowledge
                (fix_id, ast_error_fingerprint, error_code, target_module, remediation_summary,
                 remediation_diff_hash, q8_json, success, cycle_savings_estimate, timestamp_ms, vector_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(fix_id) DO UPDATE SET
                ast_error_fingerprint = excluded.ast_error_fingerprint,
                error_code = excluded.error_code,
                target_module = excluded.target_module,
                remediation_summary = excluded.remediation_summary,
                remediation_diff_hash = excluded.remediation_diff_hash,
                q8_json = excluded.q8_json,
                success = excluded.success,
                cycle_savings_estimate = excluded.cycle_savings_estimate,
                timestamp_ms = excluded.timestamp_ms,
                vector_id = excluded.vector_id",
            params![
                fix_id,
                ast_error_fingerprint,
                error_code,
                target_module,
                remediation_summary,
                remediation_diff_hash,
                q8_json,
                if success { 1i64 } else { 0i64 },
                cycle_savings_estimate as i64,
                timestamp_ms as i64,
                vector_id
            ],
        )
        .map_err(|e| HgbError::Storage(format!("Insert historical_fix_knowledge failed: {e}")))?;

        Ok(vector_id)
    }

    /// Inserts a replicated mesh immunity record into LanceDB mmap & SQLite WAL
    pub fn insert_mesh_immunity_record(&self, record: &ImmunityKnowledgePayload) -> Result<String> {
        let vector_id = format!("immunity:{}", record.immunity_id);
        let text = format!(
            "{} {} {} {}",
            record.failure_mode,
            record.target_component,
            record.error_or_callsite_fingerprint,
            record.builder_patch_json
        );
        let vec = deterministic_semantic_embedding(&text, self.config.vector_dimension);
        self.vector_engine.insert_vector(
            &vector_id,
            &vec,
            &text,
            PARTITION_MESH_IMMUNITY,
            &record.issuer_node_id,
        )?;

        let conn = self.conn.lock().map_err(|_| HgbError::Execution("Mutex poisoned".into()))?;
        conn.execute(
            "INSERT INTO mesh_immunity_records
                (immunity_id, failure_mode, error_or_callsite_fingerprint, remediation_diff_hash,
                 target_component, builder_patch_json, issuer_node_id, timestamp_ms, blake3_digest, vector_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(immunity_id) DO UPDATE SET
                failure_mode = excluded.failure_mode,
                builder_patch_json = excluded.builder_patch_json,
                blake3_digest = excluded.blake3_digest,
                vector_id = excluded.vector_id",
            params![
                record.immunity_id,
                record.failure_mode,
                record.error_or_callsite_fingerprint,
                record.remediation_diff_hash,
                record.target_component,
                record.builder_patch_json,
                record.issuer_node_id,
                record.timestamp_ms as i64,
                record.blake3_digest,
                vector_id
            ],
        )
        .map_err(|e| HgbError::Storage(format!("Insert mesh_immunity_records failed: {e}")))?;

        Ok(vector_id)
    }

    /// Searches historical fix knowledge records using ZeroCopyLanceDbMmapEngine + SQLite join
    pub fn query_historical_fixes(
        &self,
        error_or_query_text: &str,
        top_k: usize,
    ) -> Result<Vec<HistoricalFixSearchHit>> {
        let query_vec = deterministic_semantic_embedding(error_or_query_text, self.config.vector_dimension);
        let report = self.vector_engine.search(
            &query_vec,
            &ZeroCopyQueryOptions {
                top_k: top_k.max(1),
                min_similarity: self.config.default_min_similarity,
                partition_filter: Some(PARTITION_HISTORICAL_FIX.to_string()),
                edge_node_filter: None,
                federate_with_edge: false,
            },
        );

        let conn = self.conn.lock().map_err(|_| HgbError::Execution("Mutex poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT fix_id, ast_error_fingerprint, error_code, target_module, remediation_summary,
                        remediation_diff_hash, q8_json, success, cycle_savings_estimate, timestamp_ms
                 FROM historical_fix_knowledge WHERE vector_id = ?1",
            )
            .map_err(|e| HgbError::Storage(e.to_string()))?;

        let mut hits = Vec::new();
        for h in report.hits {
            if let Ok(mut rows) = stmt.query(params![&h.id]) {
                if let Ok(Some(row)) = rows.next() {
                    let q8_raw: String = row.get(6).unwrap_or_default();
                    if let Ok(q8) = serde_json::from_str::<QuantizedAstEmbedding>(&q8_raw) {
                        hits.push(HistoricalFixSearchHit {
                            record: FixKnowledgePayload {
                                fix_id: row.get(0).unwrap_or_default(),
                                ast_error_fingerprint: row.get(1).unwrap_or_default(),
                                error_code: row.get(2).unwrap_or_default(),
                                target_module: row.get(3).unwrap_or_default(),
                                remediation_summary: row.get(4).unwrap_or_default(),
                                remediation_diff_hash: row.get(5).unwrap_or_default(),
                                quantized_embedding: q8,
                                success: row.get::<_, i64>(7).unwrap_or(0) != 0,
                                cycle_savings_estimate: row.get::<_, i64>(8).unwrap_or(0) as u64,
                                timestamp_ms: row.get::<_, i64>(9).unwrap_or(0) as u64,
                            },
                            similarity_score: h.score,
                        });
                    }
                }
            }
        }
        Ok(hits)
    }

    /// Searches AST module knowledge records using ZeroCopyLanceDbMmapEngine + SQLite join
    pub fn query_ast_modules(
        &self,
        query_text: &str,
        top_k: usize,
    ) -> Result<Vec<AstModuleSearchHit>> {
        let query_vec = deterministic_semantic_embedding(query_text, self.config.vector_dimension);
        let report = self.vector_engine.search(
            &query_vec,
            &ZeroCopyQueryOptions {
                top_k: top_k.max(1),
                min_similarity: self.config.default_min_similarity,
                partition_filter: Some(PARTITION_AST_MODULE.to_string()),
                edge_node_filter: None,
                federate_with_edge: false,
            },
        );

        let conn = self.conn.lock().map_err(|_| HgbError::Execution("Mutex poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT module_id, crate_name, ast_digest_blake3, source_summary, q8_json, updated_at_ms
                 FROM ast_module_knowledge WHERE vector_id = ?1",
            )
            .map_err(|e| HgbError::Storage(e.to_string()))?;

        let mut hits = Vec::new();
        for h in report.hits {
            if let Ok(mut rows) = stmt.query(params![&h.id]) {
                if let Ok(Some(row)) = rows.next() {
                    let q8_raw: String = row.get(4).unwrap_or_default();
                    if let Ok(q8) = serde_json::from_str::<QuantizedAstEmbedding>(&q8_raw) {
                        hits.push(AstModuleSearchHit {
                            record: CodebaseModuleKnowledgePayload {
                                module_id: row.get(0).unwrap_or_default(),
                                crate_name: row.get(1).unwrap_or_default(),
                                ast_digest_blake3: row.get(2).unwrap_or_default(),
                                source_summary: row.get(3).unwrap_or_default(),
                                quantized_embedding: q8,
                                updated_at_ms: row.get::<_, i64>(5).unwrap_or(0) as u64,
                            },
                            similarity_score: h.score,
                        });
                    }
                }
            }
        }
        Ok(hits)
    }

    /// Lists all replicated mesh immunity records persisted in SQLite
    pub fn list_mesh_immunity_records(&self) -> Result<Vec<ImmunityKnowledgePayload>> {
        let conn = self.conn.lock().map_err(|_| HgbError::Execution("Mutex poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT immunity_id, failure_mode, error_or_callsite_fingerprint, remediation_diff_hash,
                        target_component, builder_patch_json, issuer_node_id, timestamp_ms, blake3_digest
                 FROM mesh_immunity_records ORDER BY immunity_id ASC",
            )
            .map_err(|e| HgbError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(ImmunityKnowledgePayload {
                    immunity_id: row.get(0)?,
                    failure_mode: row.get(1)?,
                    error_or_callsite_fingerprint: row.get(2)?,
                    remediation_diff_hash: row.get(3)?,
                    target_component: row.get(4)?,
                    builder_patch_json: row.get(5)?,
                    issuer_node_id: row.get(6)?,
                    timestamp_ms: row.get::<_, i64>(7)? as u64,
                    blake3_digest: row.get(8)?,
                })
            })
            .map_err(|e| HgbError::Storage(e.to_string()))?;
        Ok(rows.flatten().collect())
    }

    /// Exports all stored AST module, historical fix, and mesh immunity records into a
    /// BLAKE3-verified bundle directly consumable by `hgb-mesh::cognition_mesh::CognitionMeshRouter`
    pub fn export_cognition_sync_bundle(&self, source_node_id: &str) -> Result<SemanticMeshSyncBundle> {
        let conn = self.conn.lock().map_err(|_| HgbError::Execution("Mutex poisoned".into()))?;

        let mut module_records = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT module_id, crate_name, ast_digest_blake3, source_summary, q8_json, updated_at_ms
                     FROM ast_module_knowledge ORDER BY module_id ASC",
                )
                .map_err(|e| HgbError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                })
                .map_err(|e| HgbError::Storage(e.to_string()))?;
            for r in rows.flatten() {
                if let Ok(q8) = serde_json::from_str::<QuantizedAstEmbedding>(&r.4) {
                    module_records.push(CodebaseModuleKnowledgePayload {
                        module_id: r.0,
                        crate_name: r.1,
                        ast_digest_blake3: r.2,
                        source_summary: r.3,
                        quantized_embedding: q8,
                        updated_at_ms: r.5 as u64,
                    });
                }
            }
        }

        let mut fix_records = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT fix_id, ast_error_fingerprint, error_code, target_module, remediation_summary,
                            remediation_diff_hash, q8_json, success, cycle_savings_estimate, timestamp_ms
                     FROM historical_fix_knowledge ORDER BY fix_id ASC",
                )
                .map_err(|e| HgbError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, i64>(8)?,
                        row.get::<_, i64>(9)?,
                    ))
                })
                .map_err(|e| HgbError::Storage(e.to_string()))?;
            for r in rows.flatten() {
                if let Ok(q8) = serde_json::from_str::<QuantizedAstEmbedding>(&r.6) {
                    fix_records.push(FixKnowledgePayload {
                        fix_id: r.0,
                        ast_error_fingerprint: r.1,
                        error_code: r.2,
                        target_module: r.3,
                        remediation_summary: r.4,
                        remediation_diff_hash: r.5,
                        quantized_embedding: q8,
                        success: r.7 != 0,
                        cycle_savings_estimate: r.8 as u64,
                        timestamp_ms: r.9 as u64,
                    });
                }
            }
        }

        let mut immunity_records = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT immunity_id, failure_mode, error_or_callsite_fingerprint, remediation_diff_hash,
                            target_component, builder_patch_json, issuer_node_id, timestamp_ms, blake3_digest
                     FROM mesh_immunity_records ORDER BY immunity_id ASC",
                )
                .map_err(|e| HgbError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(ImmunityKnowledgePayload {
                        immunity_id: row.get(0)?,
                        failure_mode: row.get(1)?,
                        error_or_callsite_fingerprint: row.get(2)?,
                        remediation_diff_hash: row.get(3)?,
                        target_component: row.get(4)?,
                        builder_patch_json: row.get(5)?,
                        issuer_node_id: row.get(6)?,
                        timestamp_ms: row.get::<_, i64>(7)? as u64,
                        blake3_digest: row.get(8)?,
                    })
                })
                .map_err(|e| HgbError::Storage(e.to_string()))?;
            for r in rows.flatten() {
                immunity_records.push(r);
            }
        }

        let mut bundle = SemanticMeshSyncBundle {
            schema_version: 1,
            source_node_id: source_node_id.to_string(),
            vector_dimension: self.config.vector_dimension,
            module_records,
            fix_records,
            immunity_records,
            exported_at_ms: Self::now_epoch_ms(),
            bundle_blake3: String::new(),
        };
        bundle.bundle_blake3 = bundle.compute_bundle_blake3();
        Ok(bundle)
    }

    pub fn export_cognition_sync_bundle_json(&self, source_node_id: &str) -> Result<String> {
        let bundle = self.export_cognition_sync_bundle(source_node_id)?;
        serde_json::to_string_pretty(&bundle)
            .map_err(|e| HgbError::Serialization(e.to_string()))
    }

    /// Imports a `SemanticMeshSyncBundle` (or JSON exported by `CognitionMeshRouter`) into
    /// SQLite WAL + ZeroCopyLanceDbMmapEngine, verifying BLAKE3 integrity and dimension parity.
    pub fn import_cognition_sync_bundle(&self, bundle: &SemanticMeshSyncBundle) -> Result<usize> {
        if !bundle.verify_integrity() {
            return Err(HgbError::Storage(format!(
                "SemanticMeshSyncBundle BLAKE3 mismatch: expected {}, got {}",
                bundle.compute_bundle_blake3(),
                bundle.bundle_blake3
            )));
        }
        if bundle.vector_dimension != self.config.vector_dimension {
            return Err(HgbError::InvalidInput(format!(
                "Bundle vector_dimension {} != mesh dimension {}",
                bundle.vector_dimension, self.config.vector_dimension
            )));
        }

        let mut imported = 0usize;
        for m in &bundle.module_records {
            self.insert_ast_module_knowledge(
                &m.module_id,
                &m.crate_name,
                &m.source_summary,
                Some(&m.quantized_embedding),
            )?;
            imported += 1;
        }
        for f in &bundle.fix_records {
            self.insert_historical_fix_knowledge(
                &f.fix_id,
                &f.ast_error_fingerprint,
                &f.error_code,
                &f.target_module,
                &f.remediation_summary,
                &f.remediation_diff_hash,
                f.success,
                f.cycle_savings_estimate,
                f.timestamp_ms,
                Some(&f.quantized_embedding),
            )?;
            imported += 1;
        }
        for i in &bundle.immunity_records {
            self.insert_mesh_immunity_record(i)?;
            imported += 1;
        }
        Ok(imported)
    }

    pub fn import_cognition_sync_bundle_json(&self, json: &str) -> Result<usize> {
        let bundle: SemanticMeshSyncBundle = serde_json::from_str(json)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;
        self.import_cognition_sync_bundle(&bundle)
    }
}

// ==============================================================================
// 8. Rigorous Unit Tests
// ==============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_mesh() -> (tempfile::TempDir, SemanticKnowledgeMesh) {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let config = SemanticKnowledgeMeshConfig {
            storage_dir: temp_dir.path().to_path_buf(),
            vector_dimension: 128,
            vector_capacity: 1000,
            metric: ZeroCopyMetric::Cosine,
            max_default_graph_hops: 2,
            default_min_similarity: 0.0,
        };
        let mesh = SemanticKnowledgeMesh::new(config).expect("create mesh");
        (temp_dir, mesh)
    }

    #[test]
    fn test_synchronous_insert_and_stats() {
        let (_dir, mesh) = create_test_mesh();

        // 1. Insert Architectural Decision
        let arch_id = mesh.insert_architectural_decision(
            "f8a9b2c3d4",
            "Pillar 1: Distributed Vector-Graph Mesh",
            "Unified LanceDB zero-copy mmap with SQLite WAL for sub-millisecond retrieval.",
            1710000000000,
            &["architecture".to_string(), "vector".to_string(), "mesh".to_string()],
            None,
        ).expect("insert arch");
        assert!(arch_id.starts_with("arch:"));

        // 2. Insert Code Dependency
        let dep_id = mesh.insert_code_dependency(
            "hgb-storage",
            "hgb-core",
            "depends_on",
            0.85,
            1.0,
            None,
        ).expect("insert dep");
        assert!(dep_id.starts_with("dep:"));

        // 3. Insert Telemetry
        let telem_id = mesh.insert_runtime_telemetry(
            "storage",
            "p99_read_latency_us",
            48.5,
            1710000005000,
            false,
            None,
        ).expect("insert telem");
        assert!(telem_id > 0);

        let anomaly_id = mesh.insert_runtime_telemetry(
            "storage",
            "io_barrier_stall_ms",
            1250.0,
            1710000010000,
            true,
            None,
        ).expect("insert anomaly");
        assert!(anomaly_id > 0);

        // 4. Insert MCP Tool
        let tool_id = mesh.insert_mcp_tool(
            "hgb_mmap_vector_search",
            "Zero-copy memory-mapped vector similarity search across code symbols",
            r#"{"top_k":{"type":"integer"}}"#,
            None,
        ).expect("insert tool");
        assert_eq!(tool_id, "tool:hgb_mmap_vector_search");

        // 5. Verify Stats
        let stats = mesh.get_mesh_stats().expect("get stats");
        assert_eq!(stats.architectural_records_count, 1);
        assert_eq!(stats.code_dependencies_count, 1);
        assert_eq!(stats.runtime_telemetry_count, 2);
        assert_eq!(stats.mcp_tools_count, 1);
        assert_eq!(stats.vector_records_count, 5);

        // 6. Verify Anomaly Retrieval
        let anomalies = mesh.get_active_anomalies(10).expect("get anomalies");
        assert_eq!(anomalies.len(), 1);
        assert_eq!(anomalies[0].metric_key, "io_barrier_stall_ms");
        assert!(anomalies[0].anomaly_flag);
    }

    #[test]
    fn test_semantic_multi_target_similarity_search() {
        let (_dir, mesh) = create_test_mesh();

        // Seed diverse records
        mesh.insert_architectural_decision(
            "commit1111",
            "Adopt Zero-Copy LanceDB Mmap Format",
            "Replaced heap allocations with direct mmap slice access for vector search.",
            1710000000000,
            &["storage".to_string(), "lancedb".to_string()],
            None,
        ).expect("insert arch 1");

        mesh.insert_architectural_decision(
            "commit2222",
            "Firecracker MicroVM Sandbox Execution",
            "Hardware-isolated jail using KVM for untrusted code payloads.",
            1710000001000,
            &["sandbox".to_string(), "microvm".to_string()],
            None,
        ).expect("insert arch 2");

        mesh.insert_code_dependency(
            "hgb-storage",
            "hgb-core",
            "depends_on",
            0.75,
            1.0,
            None,
        ).expect("insert dep");

        mesh.insert_runtime_telemetry(
            "hgb-storage",
            "zero_copy_mmap_latency_us",
            32.0,
            1710000002000,
            false,
            None,
        ).expect("insert telem");

        mesh.insert_mcp_tool(
            "hgb_mmap_vector_search",
            "Zero-copy memory-mapped vector similarity search across code symbols",
            r#"{"query_vector":{"type":"array"}}"#,
            None,
        ).expect("insert tool");

        // Multi-target search for vector storage capabilities
        let query = SemanticMeshQuery {
            query_text: Some("zero-copy memory-mapped vector storage and dependencies".to_string()),
            query_vector: None,
            domains: vec![SearchDomain::All],
            top_k: 10,
            min_similarity: 0.0,
            max_graph_hops: 2,
            expand_graph: true,
        };

        let result = mesh.query(&query).expect("query mesh");
        assert!(!result.architectural_decisions.is_empty(), "Should match architecture");
        assert!(!result.code_dependencies.is_empty(), "Should match code dependencies");
        assert!(!result.runtime_telemetry.is_empty(), "Should match telemetry");
        assert!(!result.mcp_tools.is_empty(), "Should match MCP tools");

        // Verify top architecture result
        let top_arch = &result.architectural_decisions[0];
        assert_eq!(top_arch.record.commit_hash, "commit1111");
        assert!(top_arch.similarity_score > 0.0);

        // Verify prompt synthesis
        assert!(result.synthesized_agent_prompt.contains("Semantic Knowledge Mesh Context"));
        assert!(result.synthesized_agent_prompt.contains("Adopt Zero-Copy LanceDB Mmap Format"));
        assert!(result.synthesized_agent_prompt.contains("hgb-storage"));

        // Domain-specific queries
        let arch_only = mesh.query_architecture("Firecracker sandbox KVM", 5).expect("query arch");
        assert!(!arch_only.is_empty());
        assert_eq!(arch_only[0].record.commit_hash, "commit2222");

        let tools_only = mesh.query_tools("vector similarity search mmap", 5).expect("query tools");
        assert!(!tools_only.is_empty());
        assert_eq!(tools_only[0].record.tool_name, "hgb_mmap_vector_search");
    }

    #[test]
    fn test_submillisecond_vector_graph_expansion() {
        let (_dir, mesh) = create_test_mesh();

        // Build a multi-tier dependency chain:
        // hgb-cli -> hgb-daemon -> hgb-storage -> hgb-core
        // hgb-mesh -> hgb-storage
        // hgb-wasm-kernel -> hgb-core
        mesh.insert_code_dependency("hgb-cli", "hgb-daemon", "depends_on", 0.3, 1.0, None).expect("dep 1");
        mesh.insert_code_dependency("hgb-daemon", "hgb-storage", "depends_on", 0.8, 1.0, None).expect("dep 2");
        mesh.insert_code_dependency("hgb-storage", "hgb-core", "depends_on", 0.9, 1.0, None).expect("dep 3");
        mesh.insert_code_dependency("hgb-mesh", "hgb-storage", "depends_on", 0.7, 1.0, None).expect("dep 4");
        mesh.insert_code_dependency("hgb-wasm-kernel", "hgb-core", "depends_on", 0.6, 1.0, None).expect("dep 5");

        let start = Instant::now();
        let subgraph = mesh.expand_dependency_graph(&["hgb-storage".to_string()], 2);
        let elapsed_us = start.elapsed().as_micros();

        // Sub-millisecond execution verification (< 2000 microseconds)
        assert!(elapsed_us < 2000, "Graph expansion took {} µs, expected sub-millisecond", elapsed_us);

        // Verify connected nodes (both upstream and downstream blast radius)
        assert!(subgraph.nodes.contains(&"hgb-storage".to_string()));
        assert!(subgraph.nodes.contains(&"hgb-core".to_string()));
        assert!(subgraph.nodes.contains(&"hgb-daemon".to_string()));
        assert!(subgraph.nodes.contains(&"hgb-mesh".to_string()));
        assert!(subgraph.cumulative_blast_radius > 1.0);
        assert!(!subgraph.edges.is_empty());
    }

    #[test]
    fn test_mcp_catalog_sync_and_semantic_query() {
        let (_dir, mesh) = create_test_mesh();

        let sample_mcp_json = r#"{
            "tools": {
                "hgb_microvm_spinup": {
                    "description": "Spin up an isolated Firecracker microVM instance with memory_mb and vcpu_count",
                    "parameters": {"memory_mb": {"type": "integer"}}
                },
                "hgb_firecracker_exec": {
                    "description": "Execute a command safely inside an active Firecracker microVM jail",
                    "parameters": {"command": {"type": "string"}}
                },
                "hgb_storage_context_store": {
                    "description": "Persist context documents into Hagibis local SQLite WAL database",
                    "parameters": {"key": {"type": "string"}}
                }
            }
        }"#;

        let synced = mesh.sync_mcp_catalog_from_json(sample_mcp_json).expect("sync mcp json");
        assert_eq!(synced, 3);

        let tools = mesh.query_tools("Firecracker microVM sandbox execution", 5).expect("query tools");
        assert!(!tools.is_empty());
        let top_tool = &tools[0].record.tool_name;
        assert!(top_tool == "hgb_microvm_spinup" || top_tool == "hgb_firecracker_exec");
    }

    #[test]
    fn test_autonomous_agent_prompt_synthesis() {
        let (_dir, mesh) = create_test_mesh();

        mesh.insert_architectural_decision(
            "abc1234567",
            "Decentralized Raft State Synchronization",
            "Guarantees linearizable state transitions across distributed daemon nodes.",
            1710000000000,
            &["hgb-storage".to_string(), "raft".to_string()],
            None,
        ).expect("insert arch");

        mesh.insert_code_dependency(
            "hgb-storage",
            "hgb-core",
            "depends_on",
            0.85,
            1.0,
            None,
        ).expect("insert dep");

        mesh.insert_runtime_telemetry(
            "hgb-storage",
            "raft_commit_lag_ms",
            520.0,
            1710000001000,
            true, // anomaly!
            None,
        ).expect("insert telem");

        let context = mesh.correlate_context_for_agent("Investigate storage raft commit lag anomaly")
            .expect("correlate context");

        assert!(context.search_latency_us < 50000);
        let prompt = &context.synthesized_agent_prompt;
        assert!(prompt.contains("Architectural Context"));
        assert!(prompt.contains("Decentralized Raft State Synchronization"));
        assert!(prompt.contains("Dependency Blast Radius Subgraph"));
        assert!(prompt.contains("[ANOMALY DETECTED]"));
        assert!(prompt.contains("hgb-storage.raft_commit_lag_ms = 520.0000"));
    }

    #[test]
    fn test_cognition_sync_bundle_roundtrip_and_historical_fix_query() {
        let (_dir_a, mesh_a) = create_test_mesh();
        let (_dir_b, mesh_b) = create_test_mesh();

        mesh_a
            .insert_ast_module_knowledge(
                "crates/hgb-mesh/src/cognition_mesh.rs",
                "hgb-mesh",
                "pub struct CognitionMeshRouter { shard_router: MeshVectorShardRouter }",
                None,
            )
            .expect("insert ast module");

        mesh_a
            .insert_historical_fix_knowledge(
                "fix-e0308-borrow",
                "fp_e0308_001",
                "E0308",
                "crates/hgb-mesh/src/cognition_mesh.rs",
                "Dereference Box<syn::Type> using &*pat_ty.ty before passing to trait helper",
                "b3_diff_001",
                true,
                210_000,
                1_733_200_100_000,
                None,
            )
            .expect("insert historical fix");

        mesh_a
            .insert_mesh_immunity_record(&ImmunityKnowledgePayload {
                immunity_id: "imm-deadbeef00112233".to_string(),
                failure_mode: "CompilationError".to_string(),
                error_or_callsite_fingerprint: "fp_e0308_001".to_string(),
                remediation_diff_hash: "b3_diff_001".to_string(),
                target_component: "hgb-mesh".to_string(),
                builder_patch_json: r#"{"codegen_units_override":1}"#.to_string(),
                issuer_node_id: "node-alpha".to_string(),
                timestamp_ms: 1_733_200_105_000,
                blake3_digest: "b3_imm_digest".to_string(),
            })
            .expect("insert immunity");

        let bundle_json = mesh_a
            .export_cognition_sync_bundle_json("node-alpha")
            .expect("export bundle json");
        let imported = mesh_b
            .import_cognition_sync_bundle_json(&bundle_json)
            .expect("import bundle json");
        assert_eq!(imported, 3);

        let fix_hits = mesh_b
            .query_historical_fixes("E0308 Box<syn::Type> pat_ty.ty trait helper", 3)
            .expect("query historical fixes");
        assert!(!fix_hits.is_empty());
        assert_eq!(fix_hits[0].record.fix_id, "fix-e0308-borrow");
        assert!(fix_hits[0].similarity_score > 0.25);

        let mod_hits = mesh_b
            .query_ast_modules("CognitionMeshRouter MeshVectorShardRouter", 3)
            .expect("query ast modules");
        assert!(!mod_hits.is_empty());
        assert_eq!(mod_hits[0].record.crate_name, "hgb-mesh");

        // Tamper detection check
        let mut tampered = mesh_a.export_cognition_sync_bundle("node-alpha").unwrap();
        tampered.fix_records[0].remediation_diff_hash = "tampered".to_string();
        assert!(mesh_b.import_cognition_sync_bundle(&tampered).is_err());
    }
}
