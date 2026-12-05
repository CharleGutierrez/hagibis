//! # Integration 1: Ponytail — Context & State Manestream (`ponytail_manestream`)
//!
//! Chronological multi-agent AST context vector braiding, causal stream alignment,
//! anti-saturation deduplication with strict AST structural ancestor preservation,
//! and BLAKE3-authenticated handoff braids synchronized with `LanceDbVectorEngine`.
//!
//! ## Key Capabilities
//! - **Chronological & Causal Alignment**: Orders concurrent agent context strands
//!   (`strand_id`, `agent_role`) deterministically by `(lamport_ts, timestamp_ms, sequence_id, node_hash)`.
//! - **Anti-Saturation Braiding (`braid_and_align`)**: Collapses redundant leaf chatter
//!   above `cosine_dedup_threshold` while *never* dropping any AST parent or dependency
//!   node referenced via `parent_hash` or `depends_on` of a retained node, even under
//!   tight `max_vectors` / `max_tokens` capacity budgets.
//! - **Persistent LanceDB Sync**: Synchronizes the in-memory chronological braid with an
//!   on-disk `LanceDbVectorEngine` (`ponytail_manestream` partition) for durable reload
//!   and hybrid semantic + BM25 context retrieval.
//! - **Verifiable Multi-Agent Handoffs**: Emits and imports `MultiAgentHandoffBraid`
//!   bundles sealed with a deterministic `blake3` cryptographic digest, deep AST ancestry
//!   links, and a `ChronologicalAlignmentReceipt`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use hgb_core::error::{HgbError, Result};

use crate::lancedb_vector_engine::{
    cosine_similarity, DistanceMetric, LanceDbVectorEngine, SearchQuery, VectorRecord,
};

/// Partition name used in `LanceDbVectorEngine` for Ponytail Manestream vectors.
pub const PONYTAIL_LANCE_PARTITION: &str = "ponytail_manestream";

/// Default dense embedding dimensionality for Ponytail strand vectors.
pub const DEFAULT_PONYTAIL_VECTOR_DIM: usize = 128;

/// Wire schema version for serialized `MultiAgentHandoffBraid` payloads.
pub const PONYTAIL_BRAID_SCHEMA_VERSION: u32 = 1;

/// Deterministic normalized embedding generator using BLAKE3 token + bigram hashing.
pub fn compute_ponytail_embedding(text: &str, dim: usize) -> Vec<f32> {
    if dim == 0 {
        return Vec::new();
    }
    let mut vec = vec![0.0f32; dim];
    let tokens: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .map(|t| t.to_lowercase())
        .collect();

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
            let sign = if (bytes[(d + 7) % bytes.len()] & 1) == 0 {
                1.0
            } else {
                -1.0
            };
            let pos_decay = 1.0 / (1.0 + (pos as f32) * 0.005);
            vec[d] += (b / 255.0) * sign * pos_decay;
        }

        if pos + 1 < tokens.len() {
            let mut bi_hasher = blake3::Hasher::new();
            bi_hasher.update(tok.as_bytes());
            bi_hasher.update(b"__");
            bi_hasher.update(tokens[pos + 1].as_bytes());
            let bh = bi_hasher.finalize();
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

fn estimate_tokens(text: &str) -> usize {
    let chars = text.chars().count();
    ((chars + 3) / 4).max(1)
}

fn compute_node_blake3_hash(
    strand_id: &str,
    agent_role: &str,
    file_path: &str,
    symbol_path: &str,
    ast_kind: &str,
    ast_summary: &str,
    content_snippet: &str,
    lamport_ts: u64,
    timestamp_ms: u64,
    sequence_id: u64,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"HGB-PONYTAIL-NODE-V1");
    for field in [
        strand_id,
        agent_role,
        file_path,
        symbol_path,
        ast_kind,
        ast_summary,
        content_snippet,
    ] {
        h.update(&(field.len() as u64).to_le_bytes());
        h.update(field.as_bytes());
    }
    h.update(&lamport_ts.to_le_bytes());
    h.update(&timestamp_ms.to_le_bytes());
    h.update(&sequence_id.to_le_bytes());
    h.finalize().to_hex().to_string()
}

/// An AST context node emitted onto an agent strand in the Ponytail Manestream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PonytailStrandNode {
    /// Unique canonical AST node hash / identifier.
    pub node_hash: String,
    /// Parent AST node hash in the structural hierarchy.
    pub parent_hash: Option<String>,
    /// Explicit structural or semantic dependency hashes (e.g. callees, imports, types).
    pub depends_on: Vec<String>,
    /// Concurrent agent stream identifier (e.g. "strand-architect", "strand-patcher").
    pub strand_id: String,
    /// Agent role emitting this context slice (e.g. "architect", "coder", "verifier").
    pub agent_role: String,
    /// Logical Lamport clock timestamp for causal ordering.
    pub lamport_ts: u64,
    /// Wall-clock Unix epoch timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Monotonic per-strand sequence number.
    pub sequence_id: u64,
    /// Source file path for the AST symbol.
    pub file_path: String,
    /// Qualified AST symbol path (e.g. `hgb_storage::ponytail::braid_and_align`).
    pub symbol_path: String,
    /// AST node classification (e.g. "module", "struct", "fn", "impl", "block", "note").
    pub ast_kind: String,
    /// Concise structural summary of the AST node.
    pub ast_summary: String,
    /// Relevant source / AST code snippet.
    pub content_snippet: String,
    /// Estimated LLM context token cost.
    pub token_estimate: usize,
    /// Relative attention salience weight (>= 0.0).
    pub salience: f32,
    /// Dense semantic context vector.
    pub vector: Vec<f32>,
    /// Arbitrary extensible metadata.
    pub metadata: Value,
}

impl PonytailStrandNode {
    /// Construct a new AST context strand node. Empty `node_hash` or `token_estimate == 0`
    /// will be populated automatically during construction/ingestion.
    pub fn new(
        strand_id: impl Into<String>,
        agent_role: impl Into<String>,
        lamport_ts: u64,
        timestamp_ms: u64,
        sequence_id: u64,
        file_path: impl Into<String>,
        symbol_path: impl Into<String>,
        ast_kind: impl Into<String>,
        ast_summary: impl Into<String>,
    ) -> Self {
        let strand_id = strand_id.into();
        let agent_role = agent_role.into();
        let file_path = file_path.into();
        let symbol_path = symbol_path.into();
        let ast_kind = ast_kind.into();
        let ast_summary = ast_summary.into();
        let node_hash = compute_node_blake3_hash(
            &strand_id,
            &agent_role,
            &file_path,
            &symbol_path,
            &ast_kind,
            &ast_summary,
            "",
            lamport_ts,
            timestamp_ms,
            sequence_id,
        );
        let token_estimate = estimate_tokens(&format!("{symbol_path} {ast_summary}"));
        Self {
            node_hash,
            parent_hash: None,
            depends_on: Vec::new(),
            strand_id,
            agent_role,
            lamport_ts,
            timestamp_ms,
            sequence_id,
            file_path,
            symbol_path,
            ast_kind,
            ast_summary,
            content_snippet: String::new(),
            token_estimate,
            salience: 1.0,
            vector: Vec::new(),
            metadata: Value::Null,
        }
    }

    pub fn with_node_hash(mut self, node_hash: impl Into<String>) -> Self {
        self.node_hash = node_hash.into();
        self
    }

    pub fn with_parent_hash(mut self, parent_hash: impl Into<String>) -> Self {
        self.parent_hash = Some(parent_hash.into());
        self
    }

    pub fn with_depends_on(mut self, deps: Vec<String>) -> Self {
        self.depends_on = deps;
        self
    }

    pub fn with_content_snippet(mut self, snippet: impl Into<String>) -> Self {
        let prev_auto = compute_node_blake3_hash(
            &self.strand_id,
            &self.agent_role,
            &self.file_path,
            &self.symbol_path,
            &self.ast_kind,
            &self.ast_summary,
            &self.content_snippet,
            self.lamport_ts,
            self.timestamp_ms,
            self.sequence_id,
        );
        self.content_snippet = snippet.into();
        if self.node_hash == prev_auto || self.node_hash.trim().is_empty() {
            self.node_hash = compute_node_blake3_hash(
                &self.strand_id,
                &self.agent_role,
                &self.file_path,
                &self.symbol_path,
                &self.ast_kind,
                &self.ast_summary,
                &self.content_snippet,
                self.lamport_ts,
                self.timestamp_ms,
                self.sequence_id,
            );
        }
        let text = format!("{} {} {}", self.symbol_path, self.ast_summary, self.content_snippet);
        self.token_estimate = estimate_tokens(&text);
        self
    }

    pub fn with_token_estimate(mut self, tokens: usize) -> Self {
        self.token_estimate = tokens.max(1);
        self
    }

    pub fn with_salience(mut self, salience: f32) -> Self {
        self.salience = salience.max(0.0);
        self
    }

    pub fn with_vector(mut self, vector: Vec<f32>) -> Self {
        self.vector = vector;
        self
    }

    pub fn with_metadata(mut self, metadata: Value) -> Self {
        self.metadata = metadata;
        self
    }

    /// Canonical chronological & causal sort key `(lamport_ts, timestamp_ms, sequence_id, node_hash)`.
    pub fn canonical_order_key(&self) -> (u64, u64, u64, &str) {
        (
            self.lamport_ts,
            self.timestamp_ms,
            self.sequence_id,
            self.node_hash.as_str(),
        )
    }

    /// Combined searchable text representation for embeddings and BM25 lexical matching.
    pub fn searchable_text(&self) -> String {
        format!(
            "{} {} {} {} {} {} {}",
            self.strand_id,
            self.agent_role,
            self.ast_kind,
            self.file_path,
            self.symbol_path,
            self.ast_summary,
            self.content_snippet
        )
    }
}

/// Configuration parameters controlling anti-saturation braiding and structural retention.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BraidConfig {
    /// Maximum number of retained context vectors in the output braid.
    pub max_vectors: usize,
    /// Maximum combined token budget for retained AST nodes.
    pub max_tokens: usize,
    /// Cosine similarity threshold above which redundant leaf nodes are deduplicated.
    pub cosine_dedup_threshold: f32,
    /// Whether AST ancestors (`parent_hash` and `depends_on`) must strictly be preserved.
    pub preserve_ast_ancestors: bool,
    /// Optional subset of `strand_id`s to braid (None = all strands).
    pub strand_filter: Option<Vec<String>>,
    /// Optional focus query text used to boost relevant context branches under tight caps.
    pub focus_query_text: Option<String>,
    /// Optional explicit focus query vector.
    pub focus_query_vector: Option<Vec<f32>>,
    /// Node hashes explicitly pinned for retention (along with their AST ancestors).
    pub pinned_hashes: Vec<String>,
}

impl Default for BraidConfig {
    fn default() -> Self {
        Self {
            max_vectors: 256,
            max_tokens: 8192,
            cosine_dedup_threshold: 0.97,
            preserve_ast_ancestors: true,
            strand_filter: None,
            focus_query_text: None,
            focus_query_vector: None,
            pinned_hashes: Vec::new(),
        }
    }
}

impl BraidConfig {
    pub fn with_max_vectors(mut self, max_vectors: usize) -> Self {
        self.max_vectors = max_vectors;
        self
    }

    pub fn with_max_tokens(mut self, max_tokens: usize) -> Self {
        self.max_tokens = max_tokens;
        self
    }

    pub fn with_cosine_dedup_threshold(mut self, threshold: f32) -> Self {
        self.cosine_dedup_threshold = threshold.clamp(0.0, 1.0);
        self
    }

    pub fn with_preserve_ast_ancestors(mut self, preserve: bool) -> Self {
        self.preserve_ast_ancestors = preserve;
        self
    }

    pub fn with_strand_filter(mut self, strands: Vec<String>) -> Self {
        self.strand_filter = Some(strands);
        self
    }

    pub fn with_focus_query_text(mut self, text: impl Into<String>) -> Self {
        self.focus_query_text = Some(text.into());
        self
    }

    pub fn with_focus_query_vector(mut self, vector: Vec<f32>) -> Self {
        self.focus_query_vector = Some(vector);
        self
    }

    pub fn with_pinned_hashes(mut self, pinned: Vec<String>) -> Self {
        self.pinned_hashes = pinned;
        self
    }
}

/// Chronological watermark summary for an individual agent strand.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StrandWatermark {
    pub strand_id: String,
    pub agent_role: String,
    pub node_count: usize,
    pub min_lamport_ts: u64,
    pub max_lamport_ts: u64,
    pub min_timestamp_ms: u64,
    pub max_timestamp_ms: u64,
    pub max_sequence_id: u64,
}

/// Deep AST structural ancestry edge descriptor included in a handoff braid.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AstAncestryLink {
    pub child_hash: String,
    pub parent_hash: Option<String>,
    pub depends_on: Vec<String>,
    pub depth: usize,
    pub internal_refs_resolved: bool,
}

/// Receipt proving chronological ordering, strand alignment, and AST continuity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChronologicalAlignmentReceipt {
    pub receipt_id: String,
    pub aligned_at_ms: u64,
    pub strand_count: usize,
    pub strand_watermarks: BTreeMap<String, StrandWatermark>,
    pub total_input_nodes: usize,
    pub retained_nodes: usize,
    pub deduplicated_saturated_nodes: usize,
    pub capacity_pruned_nodes: usize,
    pub preserved_ancestor_count: usize,
    pub structural_continuity_verified: bool,
    pub chronological_monotonic_verified: bool,
    pub total_tokens: usize,
}

/// Serializable, BLAKE3-authenticated multi-agent handoff context braid.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MultiAgentHandoffBraid {
    pub schema_version: u32,
    pub braid_id: String,
    pub session_id: String,
    pub vector_dim: usize,
    pub created_at_ms: u64,
    pub nodes: Vec<PonytailStrandNode>,
    pub ancestry_links: Vec<AstAncestryLink>,
    pub alignment_receipt: ChronologicalAlignmentReceipt,
    pub blake3_digest: String,
}

impl MultiAgentHandoffBraid {
    /// Compute the deterministic BLAKE3 digest over canonical braid payload and receipt bytes.
    pub fn compute_blake3(&self) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"HGB-PONYTAIL-BRAID-V1");
        h.update(&self.schema_version.to_le_bytes());
        update_len_str(&mut h, &self.braid_id);
        update_len_str(&mut h, &self.session_id);
        h.update(&(self.vector_dim as u64).to_le_bytes());
        h.update(&self.created_at_ms.to_le_bytes());

        h.update(&(self.nodes.len() as u64).to_le_bytes());
        for n in &self.nodes {
            update_len_str(&mut h, &n.node_hash);
            match &n.parent_hash {
                Some(p) => {
                    h.update(&[1]);
                    update_len_str(&mut h, p);
                }
                None => {
                    h.update(&[0]);
                }
            }
            h.update(&(n.depends_on.len() as u64).to_le_bytes());
            for d in &n.depends_on {
                update_len_str(&mut h, d);
            }
            update_len_str(&mut h, &n.strand_id);
            update_len_str(&mut h, &n.agent_role);
            h.update(&n.lamport_ts.to_le_bytes());
            h.update(&n.timestamp_ms.to_le_bytes());
            h.update(&n.sequence_id.to_le_bytes());
            update_len_str(&mut h, &n.file_path);
            update_len_str(&mut h, &n.symbol_path);
            update_len_str(&mut h, &n.ast_kind);
            update_len_str(&mut h, &n.ast_summary);
            update_len_str(&mut h, &n.content_snippet);
            h.update(&(n.token_estimate as u64).to_le_bytes());
            h.update(&n.salience.to_bits().to_le_bytes());
            h.update(&(n.vector.len() as u64).to_le_bytes());
            for &v in &n.vector {
                h.update(&v.to_bits().to_le_bytes());
            }
            let meta_bytes = serde_json::to_vec(&n.metadata).unwrap_or_else(|_| b"null".to_vec());
            h.update(&(meta_bytes.len() as u64).to_le_bytes());
            h.update(&meta_bytes);
        }

        h.update(&(self.ancestry_links.len() as u64).to_le_bytes());
        for link in &self.ancestry_links {
            update_len_str(&mut h, &link.child_hash);
            match &link.parent_hash {
                Some(p) => {
                    h.update(&[1]);
                    update_len_str(&mut h, p);
                }
                None => {
                    h.update(&[0]);
                }
            }
            h.update(&(link.depends_on.len() as u64).to_le_bytes());
            for d in &link.depends_on {
                update_len_str(&mut h, d);
            }
            h.update(&(link.depth as u64).to_le_bytes());
            h.update(&[u8::from(link.internal_refs_resolved)]);
        }

        let receipt = &self.alignment_receipt;
        update_len_str(&mut h, &receipt.receipt_id);
        h.update(&receipt.aligned_at_ms.to_le_bytes());
        h.update(&(receipt.strand_count as u64).to_le_bytes());
        h.update(&(receipt.strand_watermarks.len() as u64).to_le_bytes());
        for (sid, wm) in &receipt.strand_watermarks {
            update_len_str(&mut h, sid);
            update_len_str(&mut h, &wm.agent_role);
            h.update(&(wm.node_count as u64).to_le_bytes());
            h.update(&wm.min_lamport_ts.to_le_bytes());
            h.update(&wm.max_lamport_ts.to_le_bytes());
            h.update(&wm.min_timestamp_ms.to_le_bytes());
            h.update(&wm.max_timestamp_ms.to_le_bytes());
            h.update(&wm.max_sequence_id.to_le_bytes());
        }
        h.update(&(receipt.total_input_nodes as u64).to_le_bytes());
        h.update(&(receipt.retained_nodes as u64).to_le_bytes());
        h.update(&(receipt.deduplicated_saturated_nodes as u64).to_le_bytes());
        h.update(&(receipt.capacity_pruned_nodes as u64).to_le_bytes());
        h.update(&(receipt.preserved_ancestor_count as u64).to_le_bytes());
        h.update(&[u8::from(receipt.structural_continuity_verified)]);
        h.update(&[u8::from(receipt.chronological_monotonic_verified)]);
        h.update(&(receipt.total_tokens as u64).to_le_bytes());

        h.finalize().to_hex().to_string()
    }

    /// Verify that nodes are strictly ordered by `(lamport_ts, timestamp_ms, sequence_id, node_hash)`.
    pub fn verify_chronological_order(&self) -> bool {
        self.nodes
            .windows(2)
            .all(|w| w[0].canonical_order_key() <= w[1].canonical_order_key())
    }

    /// Verify that all internal AST ancestry links in the braid resolve cleanly inside `self.nodes`.
    pub fn verify_structural_continuity(&self) -> bool {
        let present: HashSet<&str> = self.nodes.iter().map(|n| n.node_hash.as_str()).collect();
        if self.ancestry_links.len() != self.nodes.len() {
            return false;
        }
        for link in &self.ancestry_links {
            if !present.contains(link.child_hash.as_str()) {
                return false;
            }
            if link.internal_refs_resolved {
                if let Some(ref p) = link.parent_hash {
                    if !present.contains(p.as_str()) {
                        return false;
                    }
                }
                for d in &link.depends_on {
                    if !present.contains(d.as_str()) {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Verify cryptographic BLAKE3 integrity, chronological order, and structural continuity.
    pub fn verify_integrity(&self) -> bool {
        self.schema_version == PONYTAIL_BRAID_SCHEMA_VERSION
            && self.compute_blake3() == self.blake3_digest
            && self.verify_chronological_order()
            && self.verify_structural_continuity()
            && self.alignment_receipt.structural_continuity_verified
            && self.alignment_receipt.chronological_monotonic_verified
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|e| HgbError::Serialization(e.to_string()))
    }

    pub fn from_json(raw: &str) -> Result<Self> {
        serde_json::from_str(raw).map_err(|e| HgbError::Serialization(e.to_string()))
    }
}

fn update_len_str(h: &mut blake3::Hasher, s: &str) {
    h.update(&(s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

/// Summary returned upon importing a verified `MultiAgentHandoffBraid`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BraidImportReport {
    pub braid_id: String,
    pub session_id: String,
    pub imported_nodes: usize,
    pub upserted_to_lance: usize,
    pub max_lamport_ts: u64,
    pub blake3_digest: String,
}

/// Individual hit returned by `query_aligned_context`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AlignedContextHit {
    pub node: PonytailStrandNode,
    pub score: f32,
    pub vector_score: f32,
    pub lexical_score: f32,
    pub included_as_ancestor: bool,
}

/// Query result combining hybrid LanceDB ranking with chronological & AST-complete ordering.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AlignedContextQueryResult {
    pub hits: Vec<AlignedContextHit>,
    pub chronological_context: Vec<PonytailStrandNode>,
    pub total_tokens: usize,
    pub structural_continuity_verified: bool,
}

struct PonytailState {
    nodes_by_hash: HashMap<String, PonytailStrandNode>,
    chronological_order: Vec<String>,
    max_lamport_ts: u64,
    receipts: Vec<ChronologicalAlignmentReceipt>,
}

impl PonytailState {
    fn rebuild_order(&mut self) {
        let mut keys: Vec<(u64, u64, u64, String)> = self
            .nodes_by_hash
            .values()
            .map(|n| {
                (
                    n.lamport_ts,
                    n.timestamp_ms,
                    n.sequence_id,
                    n.node_hash.clone(),
                )
            })
            .collect();
        keys.sort();
        self.chronological_order = keys.into_iter().map(|(_, _, _, h)| h).collect();
    }
}

/// Ponytail Context & State Manestream engine synchronizing an in-memory chronological
/// multi-agent AST braid with a persistent `LanceDbVectorEngine` (`ponytail_manestream` partition).
pub struct PonytailManestream {
    storage_dir: PathBuf,
    dimension: usize,
    lance_engine: Arc<LanceDbVectorEngine>,
    state: Arc<RwLock<PonytailState>>,
}

impl PonytailManestream {
    /// Open an existing Ponytail Manestream store or initialize a new one on disk.
    pub fn open_or_create<P: AsRef<Path>>(storage_dir: P, dimension: usize) -> Result<Self> {
        if dimension == 0 {
            return Err(HgbError::InvalidInput(
                "PonytailManestream vector dimension must be > 0".to_string(),
            ));
        }

        let dir = storage_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let lance_dir = dir.join("ponytail_lance");
        let lance_engine =
            LanceDbVectorEngine::open_or_create(&lance_dir, dimension, DistanceMetric::Cosine)?;

        let actual_dim = lance_engine.dimension();
        if actual_dim != dimension {
            return Err(HgbError::InvalidInput(format!(
                "Existing ponytail_lance dimension {} does not match requested dimension {}",
                actual_dim, dimension
            )));
        }

        let mut nodes_by_hash = HashMap::new();
        let mut max_lamport_ts = 0u64;

        for rec in lance_engine.all_records() {
            if rec.partition != PONYTAIL_LANCE_PARTITION {
                continue;
            }
            if let Some(node_val) = rec.metadata.get("ponytail_node") {
                if let Ok(mut node) = serde_json::from_value::<PonytailStrandNode>(node_val.clone())
                {
                    if node.vector.len() != actual_dim && rec.vector.len() == actual_dim {
                        node.vector = rec.vector;
                    }
                    max_lamport_ts = max_lamport_ts.max(node.lamport_ts);
                    nodes_by_hash.insert(node.node_hash.clone(), node);
                }
            }
        }

        let mut state = PonytailState {
            nodes_by_hash,
            chronological_order: Vec::new(),
            max_lamport_ts,
            receipts: Vec::new(),
        };
        state.rebuild_order();

        Ok(Self {
            storage_dir: dir,
            dimension: actual_dim,
            lance_engine: Arc::new(lance_engine),
            state: Arc::new(RwLock::new(state)),
        })
    }

    pub fn storage_dir(&self) -> &Path {
        &self.storage_dir
    }

    pub fn dimension(&self) -> usize {
        self.dimension
    }

    pub fn lance_engine(&self) -> &Arc<LanceDbVectorEngine> {
        &self.lance_engine
    }

    pub fn len(&self) -> usize {
        self.state.read().map(|s| s.nodes_by_hash.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn lance_count(&self) -> usize {
        self.lance_engine.count()
    }

    pub fn current_lamport_ts(&self) -> u64 {
        self.state.read().map(|s| s.max_lamport_ts).unwrap_or(0)
    }

    pub fn get_node(&self, node_hash: &str) -> Option<PonytailStrandNode> {
        self.state
            .read()
            .ok()
            .and_then(|s| s.nodes_by_hash.get(node_hash).cloned())
    }

    pub fn get_chronological_braid(&self) -> Vec<PonytailStrandNode> {
        let Ok(state) = self.state.read() else {
            return Vec::new();
        };
        state
            .chronological_order
            .iter()
            .filter_map(|h| state.nodes_by_hash.get(h).cloned())
            .collect()
    }

    pub fn alignment_receipts(&self) -> Vec<ChronologicalAlignmentReceipt> {
        self.state
            .read()
            .map(|s| s.receipts.clone())
            .unwrap_or_default()
    }

    fn normalize_node(&self, mut node: PonytailStrandNode) -> Result<PonytailStrandNode> {
        if node.strand_id.trim().is_empty() {
            return Err(HgbError::InvalidInput(
                "PonytailStrandNode strand_id must not be empty".to_string(),
            ));
        }
        if node.timestamp_ms == 0 {
            node.timestamp_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
        }
        if node.node_hash.trim().is_empty() {
            node.node_hash = compute_node_blake3_hash(
                &node.strand_id,
                &node.agent_role,
                &node.file_path,
                &node.symbol_path,
                &node.ast_kind,
                &node.ast_summary,
                &node.content_snippet,
                node.lamport_ts,
                node.timestamp_ms,
                node.sequence_id,
            );
        }
        if node.token_estimate == 0 {
            node.token_estimate = estimate_tokens(&format!(
                "{} {} {}",
                node.symbol_path, node.ast_summary, node.content_snippet
            ));
        }
        if node.vector.is_empty() {
            node.vector = compute_ponytail_embedding(&node.searchable_text(), self.dimension);
        } else if node.vector.len() != self.dimension {
            return Err(HgbError::InvalidInput(format!(
                "Node '{}' vector dimension {} does not match PonytailManestream dimension {}",
                node.node_hash,
                node.vector.len(),
                self.dimension
            )));
        }
        Ok(node)
    }

    fn node_to_lance_record(&self, node: &PonytailStrandNode) -> Result<VectorRecord> {
        // Store node without duplicating float vector inside JSON metadata (the dense vector lives in .vec).
        let mut stored_node = node.clone();
        stored_node.vector = Vec::new();
        let node_json =
            serde_json::to_value(&stored_node).map_err(|e| HgbError::Serialization(e.to_string()))?;

        let meta = json!({
            "strand_id": node.strand_id,
            "agent_role": node.agent_role,
            "lamport_ts": node.lamport_ts,
            "timestamp_ms": node.timestamp_ms,
            "sequence_id": node.sequence_id,
            "ast_kind": node.ast_kind,
            "symbol_path": node.symbol_path,
            "parent_hash": node.parent_hash,
            "ponytail_node": node_json,
        });

        Ok(VectorRecord::new(node.node_hash.clone(), node.vector.clone())
            .with_text(node.searchable_text())
            .with_metadata(meta)
            .with_timestamp(node.timestamp_ms)
            .with_partition(PONYTAIL_LANCE_PARTITION))
    }

    /// Ingest a single AST context node onto the manestream and sync to LanceDB.
    pub fn ingest_strand_node(&self, node: PonytailStrandNode) -> Result<String> {
        let hashes = self.ingest_strand_batch(vec![node])?;
        Ok(hashes.into_iter().next().unwrap_or_default())
    }

    /// Atomically ingest a batch of AST context nodes from one or more agent strands.
    pub fn ingest_strand_batch(&self, nodes: Vec<PonytailStrandNode>) -> Result<Vec<String>> {
        if nodes.is_empty() {
            return Ok(Vec::new());
        }

        let mut normalized = Vec::with_capacity(nodes.len());
        let mut lance_batch = Vec::with_capacity(nodes.len());
        let mut hashes = Vec::with_capacity(nodes.len());

        for raw in nodes {
            let norm = self.normalize_node(raw)?;
            lance_batch.push(self.node_to_lance_record(&norm)?);
            hashes.push(norm.node_hash.clone());
            normalized.push(norm);
        }

        let mut state = self
            .state
            .write()
            .map_err(|_| HgbError::Execution("PonytailManestream lock poisoned".to_string()))?;

        // Persist to LanceDB first while holding write lock so in-memory braid & disk remain consistent.
        self.lance_engine.upsert(lance_batch)?;

        for node in normalized {
            state.max_lamport_ts = state.max_lamport_ts.max(node.lamport_ts);
            state.nodes_by_hash.insert(node.node_hash.clone(), node);
        }
        state.rebuild_order();

        Ok(hashes)
    }

    /// Align all (or selected) agent strands chronologically by `(lamport_ts, timestamp_ms, sequence_id)`
    /// without capacity pruning and produce a `ChronologicalAlignmentReceipt`.
    pub fn align_streams(
        &self,
        strand_ids: Option<&[String]>,
    ) -> Result<(Vec<PonytailStrandNode>, ChronologicalAlignmentReceipt)> {
        let state = self
            .state
            .read()
            .map_err(|_| HgbError::Execution("PonytailManestream lock poisoned".to_string()))?;

        let filter_set: Option<HashSet<&str>> =
            strand_ids.map(|ids| ids.iter().map(|s| s.as_str()).collect());

        let mut aligned: Vec<PonytailStrandNode> = state
            .chronological_order
            .iter()
            .filter_map(|h| state.nodes_by_hash.get(h))
            .filter(|n| match &filter_set {
                Some(set) => set.contains(n.strand_id.as_str()),
                None => true,
            })
            .cloned()
            .collect();

        aligned.sort_by(|a, b| a.canonical_order_key().cmp(&b.canonical_order_key()));

        let all_known: HashSet<&str> = state.nodes_by_hash.keys().map(|s| s.as_str()).collect();
        let present: HashSet<&str> = aligned.iter().map(|n| n.node_hash.as_str()).collect();
        let continuity_ok = verify_internal_continuity(&aligned, &present, &all_known);
        let monotonic_ok = aligned
            .windows(2)
            .all(|w| w[0].canonical_order_key() <= w[1].canonical_order_key());

        let watermarks = build_strand_watermarks(&aligned);
        let total_tokens = aligned.iter().map(|n| n.token_estimate).sum();

        let receipt = ChronologicalAlignmentReceipt {
            receipt_id: uuid::Uuid::new_v4().to_string(),
            aligned_at_ms: chrono::Utc::now().timestamp_millis().max(0) as u64,
            strand_count: watermarks.len(),
            strand_watermarks: watermarks,
            total_input_nodes: aligned.len(),
            retained_nodes: aligned.len(),
            deduplicated_saturated_nodes: 0,
            capacity_pruned_nodes: 0,
            preserved_ancestor_count: 0,
            structural_continuity_verified: continuity_ok,
            chronological_monotonic_verified: monotonic_ok,
            total_tokens,
        };

        Ok((aligned, receipt))
    }

    /// Perform anti-saturation braiding and chronological multi-agent alignment.
    ///
    /// - Merges concurrent streams in strict `(lamport_ts, timestamp_ms, sequence_id)` order.
    /// - Deduplicates redundant semantic leaf saturation above `config.cosine_dedup_threshold`.
    /// - Strictly preserves every AST parent (`parent_hash`) and dependency (`depends_on`) of
    ///   any retained node, even under tight `max_vectors` / `max_tokens` capacity budgets.
    /// - Emits a BLAKE3-authenticated `MultiAgentHandoffBraid`.
    pub fn braid_and_align(
        &self,
        session_id: impl Into<String>,
        config: &BraidConfig,
    ) -> Result<MultiAgentHandoffBraid> {
        if config.max_vectors == 0 || config.max_tokens == 0 {
            return Err(HgbError::InvalidInput(
                "BraidConfig max_vectors and max_tokens must both be > 0".to_string(),
            ));
        }

        let focus_vec: Option<Vec<f32>> = if let Some(ref fv) = config.focus_query_vector {
            if fv.len() != self.dimension {
                return Err(HgbError::InvalidInput(format!(
                    "focus_query_vector dimension {} != {}",
                    fv.len(),
                    self.dimension
                )));
            }
            Some(fv.clone())
        } else {
            config
                .focus_query_text
                .as_deref()
                .filter(|t| !t.trim().is_empty())
                .map(|t| compute_ponytail_embedding(t, self.dimension))
        };

        let session_id = session_id.into();
        let mut state = self
            .state
            .write()
            .map_err(|_| HgbError::Execution("PonytailManestream lock poisoned".to_string()))?;

        let filter_set: Option<HashSet<&str>> = config
            .strand_filter
            .as_ref()
            .map(|ids| ids.iter().map(|s| s.as_str()).collect());

        // 1. Collect candidate pool in canonical chronological order
        let mut candidates: Vec<PonytailStrandNode> = state
            .chronological_order
            .iter()
            .filter_map(|h| state.nodes_by_hash.get(h))
            .filter(|n| match &filter_set {
                Some(set) => set.contains(n.strand_id.as_str()),
                None => true,
            })
            .cloned()
            .collect();

        // If strand_filter excluded cross-strand AST ancestors referenced by included nodes,
        // pull those ancestors into the candidate pool when preserve_ast_ancestors is enabled.
        if config.preserve_ast_ancestors && filter_set.is_some() {
            let mut pool_hashes: HashSet<String> =
                candidates.iter().map(|n| n.node_hash.clone()).collect();
            let mut queue: VecDeque<String> = pool_hashes.iter().cloned().collect();
            while let Some(h) = queue.pop_front() {
                if let Some(node) = state.nodes_by_hash.get(&h) {
                    if let Some(ref p) = node.parent_hash {
                        if !pool_hashes.contains(p) {
                            if let Some(parent_node) = state.nodes_by_hash.get(p) {
                                pool_hashes.insert(p.clone());
                                candidates.push(parent_node.clone());
                                queue.push_back(p.clone());
                            }
                        }
                    }
                    for d in &node.depends_on {
                        if !pool_hashes.contains(d) {
                            if let Some(dep_node) = state.nodes_by_hash.get(d) {
                                pool_hashes.insert(d.clone());
                                candidates.push(dep_node.clone());
                                queue.push_back(d.clone());
                            }
                        }
                    }
                }
            }
            candidates.sort_by(|a, b| a.canonical_order_key().cmp(&b.canonical_order_key()));
        }

        let total_input_nodes = candidates.len();
        let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;

        if candidates.is_empty() {
            let receipt = ChronologicalAlignmentReceipt {
                receipt_id: uuid::Uuid::new_v4().to_string(),
                aligned_at_ms: now_ms,
                strand_count: 0,
                strand_watermarks: BTreeMap::new(),
                total_input_nodes: 0,
                retained_nodes: 0,
                deduplicated_saturated_nodes: 0,
                capacity_pruned_nodes: 0,
                preserved_ancestor_count: 0,
                structural_continuity_verified: true,
                chronological_monotonic_verified: true,
                total_tokens: 0,
            };
            state.receipts.push(receipt.clone());
            let mut braid = MultiAgentHandoffBraid {
                schema_version: PONYTAIL_BRAID_SCHEMA_VERSION,
                braid_id: uuid::Uuid::new_v4().to_string(),
                session_id,
                vector_dim: self.dimension,
                created_at_ms: now_ms,
                nodes: Vec::new(),
                ancestry_links: Vec::new(),
                alignment_receipt: receipt,
                blake3_digest: String::new(),
            };
            braid.blake3_digest = braid.compute_blake3();
            return Ok(braid);
        }

        // 2. Build structural protection index: any node referenced via parent_hash or depends_on
        //    must NEVER be eliminated by anti-saturation semantic deduplication.
        let mut protected_refs: HashSet<String> = HashSet::new();
        for c in &candidates {
            if let Some(ref p) = c.parent_hash {
                protected_refs.insert(p.clone());
            }
            for d in &c.depends_on {
                protected_refs.insert(d.clone());
            }
        }
        let pinned_set: HashSet<String> = config.pinned_hashes.iter().cloned().collect();

        // 3. Anti-saturation semantic deduplication on unreferenced leaf nodes.
        //    Iterate from highest salience / latest chronological order so the most informative
        //    representative survives while redundant leaf duplicates are collapsed.
        let mut dedup_order: Vec<usize> = (0..candidates.len()).collect();
        dedup_order.sort_by(|&ia, &ib| {
            let a = &candidates[ia];
            let b = &candidates[ib];
            let pa = protected_refs.contains(&a.node_hash) || pinned_set.contains(&a.node_hash);
            let pb = protected_refs.contains(&b.node_hash) || pinned_set.contains(&b.node_hash);
            pb.cmp(&pa)
                .then_with(|| {
                    b.salience
                        .partial_cmp(&a.salience)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| b.canonical_order_key().cmp(&a.canonical_order_key()))
        });

        let mut kept_after_dedup: Vec<PonytailStrandNode> = Vec::with_capacity(candidates.len());
        let mut deduplicated_saturated_nodes = 0usize;

        for idx in dedup_order {
            let cand = &candidates[idx];
            let is_protected =
                protected_refs.contains(&cand.node_hash) || pinned_set.contains(&cand.node_hash);
            if !is_protected && config.cosine_dedup_threshold < 1.0 {
                let is_saturated_dup = kept_after_dedup.iter().any(|rep| {
                    rep.vector.len() == cand.vector.len()
                        && cosine_similarity(&rep.vector, &cand.vector)
                            >= config.cosine_dedup_threshold
                });
                if is_saturated_dup {
                    deduplicated_saturated_nodes += 1;
                    continue;
                }
            }
            kept_after_dedup.push(cand.clone());
        }

        kept_after_dedup.sort_by(|a, b| a.canonical_order_key().cmp(&b.canonical_order_key()));

        let by_hash: HashMap<String, PonytailStrandNode> = kept_after_dedup
            .iter()
            .map(|n| (n.node_hash.clone(), n.clone()))
            .collect();

        // 4. Priority scoring + Closure-aware capacity packing
        let max_lamport = kept_after_dedup
            .iter()
            .map(|n| n.lamport_ts)
            .max()
            .unwrap_or(1)
            .max(1);

        let mut scored_hashes: Vec<(f32, String)> = kept_after_dedup
            .iter()
            .map(|n| {
                let recency = n.lamport_ts as f32 / max_lamport as f32;
                let focus_bonus = match &focus_vec {
                    Some(fv) if fv.len() == n.vector.len() => {
                        cosine_similarity(fv, &n.vector).max(0.0) * 1.5
                    }
                    _ => 0.0,
                };
                let pin_bonus = if pinned_set.contains(&n.node_hash) {
                    1000.0
                } else {
                    0.0
                };
                let score = pin_bonus + n.salience + recency * 0.35 + focus_bonus;
                (score, n.node_hash.clone())
            })
            .collect();

        scored_hashes.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    let na = &by_hash[&a.1];
                    let nb = &by_hash[&b.1];
                    nb.canonical_order_key().cmp(&na.canonical_order_key())
                })
        });

        let mut selected: HashSet<String> = HashSet::new();
        let mut directly_selected: HashSet<String> = HashSet::new();
        let mut used_tokens = 0usize;

        for (_score, hash) in &scored_hashes {
            if selected.contains(hash) {
                continue;
            }
            let closure = if config.preserve_ast_ancestors {
                collect_ast_closure(hash, &by_hash)
            } else {
                vec![hash.clone()]
            };

            let missing: Vec<String> = closure
                .into_iter()
                .filter(|h| !selected.contains(h))
                .collect();
            let missing_count = missing.len();
            let missing_tokens: usize = missing
                .iter()
                .filter_map(|h| by_hash.get(h))
                .map(|n| n.token_estimate)
                .sum();

            let fits_budget = selected.len() + missing_count <= config.max_vectors
                && used_tokens + missing_tokens <= config.max_tokens;
            let must_admit_pinned =
                config.preserve_ast_ancestors && pinned_set.contains(hash);
            let must_admit_primary = selected.is_empty();

            if fits_budget || must_admit_pinned || must_admit_primary {
                directly_selected.insert(hash.clone());
                for m in missing {
                    if selected.insert(m.clone()) {
                        if let Some(node) = by_hash.get(&m) {
                            used_tokens += node.token_estimate;
                        }
                    }
                }
            }
        }

        // Count nodes preserved specifically due to parent_hash / depends_on closure
        let mut preserved_ancestor_count = 0usize;
        for h in &selected {
            if !directly_selected.contains(h) && protected_refs.contains(h) {
                preserved_ancestor_count += 1;
            }
        }
        // Also check nodes that were directly selected AND serve as ancestor for another retained node
        for h in &selected {
            let has_retained_child = selected.iter().any(|other| {
                if other == h {
                    return false;
                }
                if let Some(n) = by_hash.get(other) {
                    n.parent_hash.as_deref() == Some(h.as_str())
                        || n.depends_on.iter().any(|d| d == h)
                } else {
                    false
                }
            });
            if has_retained_child && directly_selected.contains(h) {
                // Only add if not already counted above; distinguishes explicitly preserved roots
                preserved_ancestor_count += 1;
            }
        }

        let mut retained: Vec<PonytailStrandNode> = selected
            .iter()
            .filter_map(|h| by_hash.get(h).cloned())
            .collect();
        retained.sort_by(|a, b| a.canonical_order_key().cmp(&b.canonical_order_key()));

        let capacity_pruned_nodes = kept_after_dedup.len().saturating_sub(retained.len());
        let retained_set: HashSet<&str> = retained.iter().map(|n| n.node_hash.as_str()).collect();
        let all_known: HashSet<&str> = state.nodes_by_hash.keys().map(|s| s.as_str()).collect();
        let retained_map: HashMap<&str, &PonytailStrandNode> = retained
            .iter()
            .map(|n| (n.node_hash.as_str(), n))
            .collect();

        let mut ancestry_links = Vec::with_capacity(retained.len());
        for node in &retained {
            let depth = compute_ast_depth(node.node_hash.as_str(), &retained_map);
            let parent_ok = match &node.parent_hash {
                Some(p) => !all_known.contains(p.as_str()) || retained_set.contains(p.as_str()),
                None => true,
            };
            let deps_ok = node
                .depends_on
                .iter()
                .all(|d| !all_known.contains(d.as_str()) || retained_set.contains(d.as_str()));
            ancestry_links.push(AstAncestryLink {
                child_hash: node.node_hash.clone(),
                parent_hash: node.parent_hash.clone(),
                depends_on: node.depends_on.clone(),
                depth,
                internal_refs_resolved: parent_ok && deps_ok,
            });
        }

        let structural_continuity_verified =
            verify_internal_continuity(&retained, &retained_set, &all_known);
        let chronological_monotonic_verified = retained
            .windows(2)
            .all(|w| w[0].canonical_order_key() <= w[1].canonical_order_key());

        let watermarks = build_strand_watermarks(&retained);
        let total_tokens: usize = retained.iter().map(|n| n.token_estimate).sum();

        let receipt = ChronologicalAlignmentReceipt {
            receipt_id: uuid::Uuid::new_v4().to_string(),
            aligned_at_ms: now_ms,
            strand_count: watermarks.len(),
            strand_watermarks: watermarks,
            total_input_nodes,
            retained_nodes: retained.len(),
            deduplicated_saturated_nodes,
            capacity_pruned_nodes,
            preserved_ancestor_count,
            structural_continuity_verified,
            chronological_monotonic_verified,
            total_tokens,
        };

        state.receipts.push(receipt.clone());

        let mut braid = MultiAgentHandoffBraid {
            schema_version: PONYTAIL_BRAID_SCHEMA_VERSION,
            braid_id: uuid::Uuid::new_v4().to_string(),
            session_id,
            vector_dim: self.dimension,
            created_at_ms: now_ms,
            nodes: retained,
            ancestry_links,
            alignment_receipt: receipt,
            blake3_digest: String::new(),
        };
        braid.blake3_digest = braid.compute_blake3();
        Ok(braid)
    }

    /// Export a BLAKE3-signed `MultiAgentHandoffBraid` for inter-agent transfer.
    pub fn export_handoff_braid(
        &self,
        session_id: impl Into<String>,
        config: &BraidConfig,
    ) -> Result<MultiAgentHandoffBraid> {
        self.braid_and_align(session_id, config)
    }

    /// Verify and import an incoming `MultiAgentHandoffBraid`, rejecting tampered digests
    /// or broken structural continuity before mutating either in-memory or LanceDB state.
    pub fn import_handoff_braid(&self, braid: &MultiAgentHandoffBraid) -> Result<BraidImportReport> {
        if !braid.verify_integrity() {
            return Err(HgbError::Verification(format!(
                "MultiAgentHandoffBraid '{}' failed BLAKE3 or structural continuity verification",
                braid.braid_id
            )));
        }
        if braid.vector_dim != self.dimension {
            return Err(HgbError::InvalidInput(format!(
                "Handoff braid vector_dim {} does not match engine dimension {}",
                braid.vector_dim, self.dimension
            )));
        }

        let upserted = if braid.nodes.is_empty() {
            0
        } else {
            self.ingest_strand_batch(braid.nodes.clone())?.len()
        };

        if let Ok(mut state) = self.state.write() {
            state.receipts.push(braid.alignment_receipt.clone());
        }

        Ok(BraidImportReport {
            braid_id: braid.braid_id.clone(),
            session_id: braid.session_id.clone(),
            imported_nodes: braid.nodes.len(),
            upserted_to_lance: upserted,
            max_lamport_ts: self.current_lamport_ts(),
            blake3_digest: braid.blake3_digest.clone(),
        })
    }

    /// Query the `ponytail_manestream` LanceDB partition via hybrid vector + BM25 search,
    /// optionally expanding all AST ancestors (`parent_hash`, `depends_on`) and returning
    /// results ordered chronologically.
    pub fn query_aligned_context(
        &self,
        query_text: Option<&str>,
        query_vector: Option<&[f32]>,
        top_k: usize,
        expand_ancestors: bool,
    ) -> Result<AlignedContextQueryResult> {
        if top_k == 0 {
            return Ok(AlignedContextQueryResult {
                hits: Vec::new(),
                chronological_context: Vec::new(),
                total_tokens: 0,
                structural_continuity_verified: true,
            });
        }

        let q_vec = match query_vector {
            Some(v) => {
                if v.len() != self.dimension {
                    return Err(HgbError::InvalidInput(format!(
                        "Query vector dimension {} != {}",
                        v.len(),
                        self.dimension
                    )));
                }
                v.to_vec()
            }
            None => compute_ponytail_embedding(query_text.unwrap_or(""), self.dimension),
        };

        let mut search = SearchQuery::new(q_vec, top_k)
            .with_partition(PONYTAIL_LANCE_PARTITION)
            .with_metric(DistanceMetric::Cosine);
        if let Some(txt) = query_text {
            if !txt.trim().is_empty() {
                search = search.with_text(txt).with_hybrid_alpha(0.65);
            }
        }

        let lance_hits = self.lance_engine.query(&search)?;
        let state = self
            .state
            .read()
            .map_err(|_| HgbError::Execution("PonytailManestream lock poisoned".to_string()))?;

        let mut hits = Vec::new();
        let mut context_hashes: HashSet<String> = HashSet::new();

        for lh in lance_hits {
            if let Some(node) = state.nodes_by_hash.get(&lh.id) {
                context_hashes.insert(node.node_hash.clone());
                hits.push(AlignedContextHit {
                    node: node.clone(),
                    score: lh.score,
                    vector_score: lh.vector_score,
                    lexical_score: lh.lexical_score,
                    included_as_ancestor: false,
                });
            }
        }

        if expand_ancestors {
            let direct_hashes: Vec<String> = context_hashes.iter().cloned().collect();
            for dh in direct_hashes {
                for anc in collect_ast_closure(&dh, &state.nodes_by_hash) {
                    if context_hashes.insert(anc.clone()) {
                        if let Some(anc_node) = state.nodes_by_hash.get(&anc) {
                            hits.push(AlignedContextHit {
                                node: anc_node.clone(),
                                score: 0.0,
                                vector_score: 0.0,
                                lexical_score: 0.0,
                                included_as_ancestor: true,
                            });
                        }
                    }
                }
            }
        }

        let mut chronological_context: Vec<PonytailStrandNode> = context_hashes
            .iter()
            .filter_map(|h| state.nodes_by_hash.get(h).cloned())
            .collect();
        chronological_context.sort_by(|a, b| a.canonical_order_key().cmp(&b.canonical_order_key()));

        let present: HashSet<&str> = chronological_context
            .iter()
            .map(|n| n.node_hash.as_str())
            .collect();
        let all_known: HashSet<&str> = state.nodes_by_hash.keys().map(|s| s.as_str()).collect();
        let structural_continuity_verified =
            verify_internal_continuity(&chronological_context, &present, &all_known);
        let total_tokens = chronological_context.iter().map(|n| n.token_estimate).sum();

        Ok(AlignedContextQueryResult {
            hits,
            chronological_context,
            total_tokens,
            structural_continuity_verified,
        })
    }
}

fn collect_ast_closure(
    start_hash: &str,
    by_hash: &HashMap<String, PonytailStrandNode>,
) -> Vec<String> {
    let mut visited = HashSet::new();
    let mut order = Vec::new();
    let mut queue = VecDeque::new();
    queue.push_back(start_hash.to_string());

    while let Some(curr) = queue.pop_front() {
        if !visited.insert(curr.clone()) {
            continue;
        }
        if let Some(node) = by_hash.get(&curr) {
            order.push(curr);
            if let Some(ref p) = node.parent_hash {
                if by_hash.contains_key(p) && !visited.contains(p) {
                    queue.push_back(p.clone());
                }
            }
            for d in &node.depends_on {
                if by_hash.contains_key(d) && !visited.contains(d) {
                    queue.push_back(d.clone());
                }
            }
        }
    }
    order
}

fn compute_ast_depth(start_hash: &str, by_hash: &HashMap<&str, &PonytailStrandNode>) -> usize {
    let mut depth = 0usize;
    let mut seen = HashSet::new();
    let mut curr = start_hash;
    while seen.insert(curr) {
        let Some(node) = by_hash.get(curr) else {
            break;
        };
        let Some(ref p) = node.parent_hash else {
            break;
        };
        if !by_hash.contains_key(p.as_str()) {
            break;
        }
        depth += 1;
        curr = p.as_str();
    }
    depth
}

fn verify_internal_continuity(
    retained: &[PonytailStrandNode],
    retained_set: &HashSet<&str>,
    all_known: &HashSet<&str>,
) -> bool {
    for node in retained {
        if let Some(ref p) = node.parent_hash {
            if all_known.contains(p.as_str()) && !retained_set.contains(p.as_str()) {
                return false;
            }
        }
        for d in &node.depends_on {
            if all_known.contains(d.as_str()) && !retained_set.contains(d.as_str()) {
                return false;
            }
        }
    }
    true
}

fn build_strand_watermarks(nodes: &[PonytailStrandNode]) -> BTreeMap<String, StrandWatermark> {
    let mut watermarks: BTreeMap<String, StrandWatermark> = BTreeMap::new();
    for n in nodes {
        watermarks
            .entry(n.strand_id.clone())
            .and_modify(|wm| {
                wm.node_count += 1;
                wm.min_lamport_ts = wm.min_lamport_ts.min(n.lamport_ts);
                wm.max_lamport_ts = wm.max_lamport_ts.max(n.lamport_ts);
                wm.min_timestamp_ms = wm.min_timestamp_ms.min(n.timestamp_ms);
                wm.max_timestamp_ms = wm.max_timestamp_ms.max(n.timestamp_ms);
                wm.max_sequence_id = wm.max_sequence_id.max(n.sequence_id);
            })
            .or_insert_with(|| StrandWatermark {
                strand_id: n.strand_id.clone(),
                agent_role: n.agent_role.clone(),
                node_count: 1,
                min_lamport_ts: n.lamport_ts,
                max_lamport_ts: n.lamport_ts,
                min_timestamp_ms: n.timestamp_ms,
                max_timestamp_ms: n.timestamp_ms,
                max_sequence_id: n.sequence_id,
            });
    }
    watermarks
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_ponytail_chronological_braid_and_parent_preservation() {
        let dir = tempdir().unwrap();
        let stream = PonytailManestream::open_or_create(dir.path(), 64).unwrap();

        let root = PonytailStrandNode::new(
            "strand-arch",
            "architect",
            1,
            1000,
            1,
            "src/lib.rs",
            "crate::storage",
            "module",
            "Root storage module definition",
        )
        .with_node_hash("ast-root")
        .with_salience(0.2)
        .with_token_estimate(40);

        let dep = PonytailStrandNode::new(
            "strand-arch",
            "architect",
            2,
            1005,
            2,
            "src/lock.rs",
            "crate::lock::Guard",
            "struct",
            "Write lock guard abstraction",
        )
        .with_node_hash("ast-dep")
        .with_parent_hash("ast-root")
        .with_salience(0.2)
        .with_token_estimate(40);

        let child = PonytailStrandNode::new(
            "strand-patcher",
            "coder",
            10,
            2000,
            1,
            "src/storage.rs",
            "crate::storage::Engine::upsert",
            "fn",
            "Upsert with write guard borrow resolution",
        )
        .with_node_hash("ast-child")
        .with_parent_hash("ast-root")
        .with_depends_on(vec!["ast-dep".to_string()])
        .with_salience(1.5)
        .with_token_estimate(40);

        // Saturate with repetitive noise
        let mut batch = vec![child, root, dep];
        for i in 0..8 {
            batch.push(
                PonytailStrandNode::new(
                    "strand-verifier",
                    "verifier",
                    4 + i as u64,
                    1500 + i as u64,
                    i as u64,
                    "src/check.rs",
                    "crate::check::poll",
                    "note",
                    "Repetitive heartbeat status poll unchanged",
                )
                .with_node_hash(format!("noise-{i}"))
                .with_salience(0.4)
                .with_token_estimate(40)
                .with_vector(compute_ponytail_embedding(
                    "Repetitive heartbeat status poll unchanged",
                    64,
                )),
            );
        }

        stream.ingest_strand_batch(batch).unwrap();

        let braid = stream
            .braid_and_align(
                "sess-1",
                &BraidConfig::default()
                    .with_max_vectors(3)
                    .with_max_tokens(150)
                    .with_cosine_dedup_threshold(0.95),
            )
            .unwrap();

        assert!(braid.verify_integrity());
        let hashes: HashSet<&str> = braid.nodes.iter().map(|n| n.node_hash.as_str()).collect();
        assert!(hashes.contains("ast-child"));
        assert!(hashes.contains("ast-root"));
        assert!(hashes.contains("ast-dep"));
        assert!(braid.alignment_receipt.deduplicated_saturated_nodes >= 1);
    }
}
