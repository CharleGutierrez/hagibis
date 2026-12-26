//! # Distributed Vector-Cognitive Mesh (`cognition_mesh`)
//!
//! Unifies `hgb-mesh` (`distributed_vector_fabric`, `consensus_mediated_mesh_coordinator`,
//! `quorum_circuit_breaker`) with `hgb-storage` (`semantic_knowledge_mesh`) into a real P2P
//! semantic routing and cryptographic immunity propagation layer:
//! - Represents codebase modules and historical fixes as compressed `Q8` quantized AST vector
//!   embeddings + scale factor + sparse top-k sketch (`QuantizedAstEmbedding`).
//! - Persists local embeddings into LanceDB `.vec` / `.col` shards (`LanceDbShard`) and maintains
//!   a consistent-hashing ring (`MeshVectorShardRouter`).
//! - Runs a real async Tokio framed TCP transport (`TcpCognitionPeerServer` / `CognitionWireProtocol`)
//!   with BLAKE3 frame integrity + RFC 2104 HMAC-SHA256 + Ed25519 `SecureEnvelope` authentication
//!   and monotonic replay protection (`NonceValidator`).
//! - Routes compilation errors and semantic optimization queries via `route_error_or_query(...)`
//!   to the peer node combining highest cosine similarity to compressed AST context + successful
//!   historical build weight vector, returning `SemanticRouteDecision` and executing real remote
//!   TCP peer queries with automatic fallback-chain traversal.
//! - Propagates verified `ImmunitySignature` records committed via Raft consensus instantaneously
//!   over P2P TCP to downstream peers, updating `preemptive_builder_patches.json` atomically.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use async_trait::async_trait;
use libp2p::identity::PublicKey;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex as AsyncMutex, RwLock as AsyncRwLock};

use crate::consensus_mediated_mesh_coordinator::{
    AppendEntriesRequest, AppendEntriesResponse, ConsensusMediatedMeshCoordinator,
    PeerConsensusTransport, RequestVoteRequest, RequestVoteResponse,
};
use crate::lancedb_raft_swarm::{
    AstOptimizationCommitReceipt, AstOptimizationProposal, AstVectorHit, AstVectorQueryRequest,
    LanceDbRaftSwarmNode,
};
use hgb_storage::lancedb_vector_engine::LanceDatasetSnapshotBundle;
use crate::distributed_raft_state_machine::RaftRole;
use crate::distributed_vector_fabric::{
    blake3_hash, simd_cosine_similarity, to_hex_string, DistanceMetric, LanceDbShard,
    MeshNodeInfo, MeshVectorShardRouter, QuantizedAstEmbedding, SearchQuery, VectorRecord,
};
use crate::error::{MeshError, Result};
use crate::multi_agent_mesh_orchestrator::{
    execute_federated_subtask_payload, split_subtasks_deterministically, SwarmTaskResult,
};
pub use crate::multi_agent_mesh_orchestrator::FederatedSubtaskSpec;
use crate::pbft_consensus::{
    MutationProposal, PbftConsensusEngine, PbftMessage, PbftViewId,
};
use crate::quorum_circuit_breaker::{
    BuilderConfigPatch, CircuitBreakerState, FailureModeKind, ImmunitySignature, PeerEndorsement,
    PreemptiveBuilderPatchStore, QuorumCircuitBreaker,
};
use crate::secure_transport::{
    compute_sha256, NodeIdentity, NonceValidator, SecureEnvelope, SwarmChannelType,
};

/// Default embedding dimension for cognitive AST vector routing (matches `hgb-storage` / `hgb-core`)
pub const DEFAULT_COGNITION_VECTOR_DIM: usize = 128;
/// Default sparse top-k coordinate count kept in compact wire gossip sketches
pub const DEFAULT_SPARSE_SKETCH_K: usize = 24;
/// Wire frame magic header ("HGBC" = Hagibis Cognition Mesh)
pub const HGBC_WIRE_MAGIC: [u8; 4] = *b"HGBC";
/// Maximum wire frame payload size (16 MiB)
pub const MAX_COGNITION_WIRE_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[inline]
fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn l2_normalize(vec: &mut [f32]) {
    let norm_sq: f32 = vec.iter().map(|v| v * v).sum();
    let norm = norm_sq.sqrt();
    if norm > 1e-9 {
        for v in vec.iter_mut() {
            *v /= norm;
        }
    }
}

/// Extracts AST structural tokens via `syn` when source parses cleanly, falling back cleanly
/// to lexical tokens for partial compiler snippets or error diagnostics.
pub fn extract_ast_semantic_text(source_or_snippet: &str) -> String {
    let mut tokens = Vec::new();
    if let Ok(parsed) = syn::parse_file(source_or_snippet) {
        for item in &parsed.items {
            match item {
                syn::Item::Fn(f) => {
                    tokens.push(format!("fn {}", f.sig.ident));
                    for input in &f.sig.inputs {
                        if let syn::FnArg::Typed(pat_ty) = input {
                            tokens.push(quote_tokens_compact(&*pat_ty.ty));
                        }
                    }
                }
                syn::Item::Struct(s) => {
                    tokens.push(format!("struct {}", s.ident));
                }
                syn::Item::Enum(e) => {
                    tokens.push(format!("enum {}", e.ident));
                }
                syn::Item::Trait(t) => {
                    tokens.push(format!("trait {}", t.ident));
                }
                syn::Item::Impl(imp) => {
                    tokens.push(format!("impl {}", quote_tokens_compact(&*imp.self_ty)));
                }
                syn::Item::Mod(m) => {
                    tokens.push(format!("mod {}", m.ident));
                }
                syn::Item::Use(u) => {
                    tokens.push(format!("use {}", quote_tokens_compact(&u.tree)));
                }
                _ => {}
            }
        }
    }
    if tokens.is_empty() {
        source_or_snippet.to_string()
    } else {
        format!("{}\n{}", tokens.join(" "), source_or_snippet)
    }
}

fn quote_tokens_compact<T: quote_like::ToCompactTokens>(node: &T) -> String {
    node.to_compact_tokens()
}

mod quote_like {
    pub trait ToCompactTokens {
        fn to_compact_tokens(&self) -> String;
    }

    impl ToCompactTokens for syn::Type {
        fn to_compact_tokens(&self) -> String {
            match self {
                syn::Type::Path(tp) => tp
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::"),
                syn::Type::Reference(tr) => format!("ref_{}", tr.elem.to_compact_tokens()),
                _ => "type".to_string(),
            }
        }
    }

    impl ToCompactTokens for syn::UseTree {
        fn to_compact_tokens(&self) -> String {
            match self {
                syn::UseTree::Path(p) => format!("{}::{}", p.ident, p.tree.to_compact_tokens()),
                syn::UseTree::Name(n) => n.ident.to_string(),
                syn::UseTree::Rename(r) => r.ident.to_string(),
                syn::UseTree::Glob(_) => "*".to_string(),
                syn::UseTree::Group(g) => g
                    .items
                    .iter()
                    .map(|t| t.to_compact_tokens())
                    .collect::<Vec<_>>()
                    .join(" "),
            }
        }
    }
}

/// Computes deterministic semantic vector embedding compatible with `hgb-storage::semantic_knowledge_mesh`.
pub fn compute_ast_embedding(text_or_ast: &str, dimension: usize) -> Vec<f32> {
    let enriched = extract_ast_semantic_text(text_or_ast);
    hgb_core::deterministic_semantic_embedding(&enriched, dimension)
}

// ==============================================================================
// 1. Configuration & Cognitive Knowledge Data Models
// ==============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitionMeshConfig {
    pub node_id: String,
    pub bind_addr: String,
    pub vector_dimension: usize,
    pub sparse_sketch_k: usize,
    pub shared_hmac_secret: Vec<u8>,
    pub storage_dir: PathBuf,
    pub request_timeout_ms: u64,
}

impl Default for CognitionMeshConfig {
    fn default() -> Self {
        Self {
            node_id: format!("cognition-{}", &uuid::Uuid::new_v4().to_string()[..8]),
            bind_addr: "127.0.0.1:0".to_string(),
            vector_dimension: DEFAULT_COGNITION_VECTOR_DIM,
            sparse_sketch_k: DEFAULT_SPARSE_SKETCH_K,
            shared_hmac_secret: {
                let mut s = Vec::with_capacity(32);
                s.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
                s.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
                s
            },
            storage_dir: PathBuf::from(".hgb/cognition_mesh"),
            request_timeout_ms: 5000,
        }
    }
}

/// Codebase module representation stored in LanceDB shards and advertised in compressed Q8 form
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CodebaseModuleEmbeddingRecord {
    pub module_id: String,
    pub crate_name: String,
    pub ast_digest_blake3: String,
    pub source_summary: String,
    pub quantized_embedding: QuantizedAstEmbedding,
    pub updated_at_ms: u64,
}

/// Historical fix outcome record indexed for semantic error routing and knowledge sync
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HistoricalFixKnowledgeRecord {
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

/// Compact module sketch gossiped inside `AstVectorAdvertisement`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ModuleVectorAdvertisement {
    pub module_id: String,
    pub crate_name: String,
    pub ast_digest_blake3: String,
    pub sparse_embedding: QuantizedAstEmbedding,
}

/// Peer node cognitive advertisement exchanged over framed TCP gossip
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AstVectorAdvertisement {
    pub node_id: String,
    pub peer_id: String,
    pub tcp_endpoint: String,
    pub public_key_protobuf: Vec<u8>,
    pub active_codebase_digest: String,
    pub historical_success_rate: f32,
    pub build_weight_vector: QuantizedAstEmbedding,
    pub module_sketches: Vec<ModuleVectorAdvertisement>,
    pub known_fix_count: u64,
    pub advertised_at_ms: u64,
    pub advertisement_blake3: String,
}

impl AstVectorAdvertisement {
    pub fn compute_blake3(&self) -> String {
        let mut h = blake3::Hasher::new();
        h.update(self.node_id.as_bytes());
        h.update(b"|");
        h.update(self.peer_id.as_bytes());
        h.update(b"|");
        h.update(self.tcp_endpoint.as_bytes());
        h.update(b"|");
        h.update(&self.public_key_protobuf);
        h.update(b"|");
        h.update(self.active_codebase_digest.as_bytes());
        h.update(&self.historical_success_rate.to_le_bytes());
        h.update(self.build_weight_vector.ast_digest_blake3.as_bytes());
        h.update(&self.known_fix_count.to_le_bytes());
        h.update(&self.advertised_at_ms.to_le_bytes());
        for m in &self.module_sketches {
            h.update(m.module_id.as_bytes());
            h.update(m.ast_digest_blake3.as_bytes());
        }
        h.finalize().to_hex().to_string()
    }

    pub fn verify_integrity(&self) -> bool {
        self.compute_blake3() == self.advertisement_blake3
    }
}

/// Query payload transmitted over TCP to evaluate semantic AST/fix affinity on a remote peer
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SemanticRouteQuery {
    pub query_id: String,
    pub query_text: String,
    pub ast_context_snippet: Option<String>,
    pub query_embedding: QuantizedAstEmbedding,
    pub top_k: usize,
    pub target_component: Option<String>,
}

/// Remote peer computation result returned over TCP for a routed semantic query
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SemanticRouteRemoteResult {
    pub responder_node_id: String,
    pub local_similarity_score: f32,
    pub matched_module_id: Option<String>,
    pub matched_fixes: Vec<HistoricalFixKnowledgeRecord>,
    pub estimated_cycle_savings: u64,
    pub active_codebase_digest: String,
    pub preemptive_immunity: Option<ImmunitySignature>,
}

/// Detailed routing decision returned by `CognitionMeshRouter::route_error_or_query`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SemanticRouteDecision {
    pub selected_peer: String,
    pub selected_endpoint: Option<String>,
    pub similarity_score: f32,
    pub composite_routing_score: f32,
    pub peer_historical_success_rate: f32,
    pub estimated_cycle_savings: u64,
    pub fallback_chain: Vec<String>,
    pub remote_executed: bool,
    pub remote_matches: Vec<HistoricalFixKnowledgeRecord>,
    pub matched_module_id: Option<String>,
    pub preemptive_immunity: Option<ImmunitySignature>,
    pub wire_roundtrip_us: u64,
}

/// Summary report emitted after consensus-backed immunity propagation across TCP peers
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ImmunityPropagationReport {
    pub immunity_id: String,
    pub quorum_accepted: bool,
    pub raft_commit_index: Option<u64>,
    pub acknowledged_peers: Vec<String>,
    pub failed_peers: Vec<(String, String)>,
    pub local_patch_store_updated: bool,
}

// ==============================================================================
// 2. Bidirectional Storage Exchange Bundle (`hgb-storage` Schema Parity)
// ==============================================================================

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

/// Wire- and JSON-compatible exchange bundle matching `hgb_storage::semantic_knowledge_mesh::SemanticMeshSyncBundle`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CognitionStorageSyncBundle {
    pub schema_version: u32,
    pub source_node_id: String,
    pub vector_dimension: usize,
    pub module_records: Vec<CodebaseModuleKnowledgePayload>,
    pub fix_records: Vec<FixKnowledgePayload>,
    pub immunity_records: Vec<ImmunityKnowledgePayload>,
    pub exported_at_ms: u64,
    pub bundle_blake3: String,
}

impl CognitionStorageSyncBundle {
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

// ==============================================================================
// 3. Framed P2P Wire Protocol (BLAKE3 Integrity + SecureEnvelope Auth)
// ==============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImmunityBroadcastPayload {
    pub immunity: ImmunitySignature,
    pub endorsements: Vec<PeerEndorsement>,
    pub raft_commit_index: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImmunityAckPayload {
    pub immunity_id: String,
    pub peer_node_id: String,
    pub verified: bool,
    pub preemptive_store_updated: bool,
    pub detail: String,
}

/// Number of deterministic Merkle anti-entropy buckets for distributed vector synchronization
pub const VECTOR_MERKLE_BUCKET_COUNT: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposeImmunityReplyPayload {
    pub immunity_id: String,
    pub accepted: bool,
    pub raft_commit_index: Option<u64>,
    pub detail: String,
}

/// AST failure snapshot schema matching `skills/vector-lancedb/failing_ast_snapshots/snapshot_*.json`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FailureSnapshotPayload {
    pub version: String,
    pub fingerprint: String,
    pub consecutive_occurrences: u64,
    pub timestamp_iso: String,
    pub timestamp_unix: f64,
    pub skill_id: String,
    pub target_file: String,
    pub diagnostic_code: String,
    pub diagnostic_line: u32,
    pub diagnostic_span: String,
    pub diagnostic_message: String,
    #[serde(default)]
    pub compiler_stderr: String,
    #[serde(default)]
    pub source_context: String,
    #[serde(default)]
    pub pre_patch_hash: String,
    #[serde(default)]
    pub circuit_state: String,
    #[serde(default)]
    pub auto_mutation_halted: bool,
    #[serde(default)]
    pub escalated_to_mcp: bool,
    #[serde(default)]
    pub mcp_target_tool: String,
}

/// Sharded & replicated vector record payload transmitted over TCP with Lamport LWW versioning
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardVectorUpsertPayload {
    pub record_id: String,
    pub crate_name: String,
    pub module_id: String,
    pub text: String,
    pub partition: String,
    pub quantized_embedding: QuantizedAstEmbedding,
    pub vector_f32: Option<Vec<f32>>,
    pub metadata: serde_json::Value,
    pub failure_snapshot: Option<FailureSnapshotPayload>,
    pub lamport_ts: u64,
    pub timestamp_ms: u64,
    pub writer_node_id: String,
    pub blake3_digest: String,
}

impl ShardVectorUpsertPayload {
    /// Computes deterministic BLAKE3 digest over record contents, metadata, snapshot, and Lamport version
    pub fn compute_blake3(&self) -> String {
        let mut h = blake3::Hasher::new();
        h.update(self.record_id.as_bytes());
        h.update(b"|");
        h.update(self.crate_name.as_bytes());
        h.update(b"|");
        h.update(self.module_id.as_bytes());
        h.update(b"|");
        h.update(self.text.as_bytes());
        h.update(b"|");
        h.update(self.partition.as_bytes());
        h.update(b"|");
        h.update(self.quantized_embedding.ast_digest_blake3.as_bytes());
        h.update(&self.lamport_ts.to_le_bytes());
        h.update(&self.timestamp_ms.to_le_bytes());
        h.update(self.writer_node_id.as_bytes());
        if let Some(ref snap) = self.failure_snapshot {
            h.update(snap.fingerprint.as_bytes());
            h.update(snap.diagnostic_code.as_bytes());
        }
        h.finalize().to_hex().to_string()
    }

    pub fn verify_integrity(&self) -> bool {
        self.compute_blake3() == self.blake3_digest
    }

    /// Strict deterministic LWW total ordering: `(lamport_ts, timestamp_ms, writer_node_id)`
    pub fn lww_beats(&self, other: &Self) -> bool {
        (self.lamport_ts, self.timestamp_ms, self.writer_node_id.as_str())
            > (other.lamport_ts, other.timestamp_ms, other.writer_node_id.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShardVectorUpsertAckPayload {
    pub record_id: String,
    pub responder_node_id: String,
    pub accepted: bool,
    pub lamport_ts: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardVectorQueryPayload {
    pub query_id: String,
    pub query_vector: Vec<f32>,
    pub top_k: usize,
    pub partition: Option<String>,
    pub min_similarity: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReplicatedVectorHit {
    pub record_id: String,
    pub crate_name: String,
    pub module_id: String,
    pub score: f32,
    pub vector: Vec<f32>,
    pub text: String,
    pub metadata: serde_json::Value,
    pub partition: String,
    pub lamport_ts: u64,
    pub timestamp_ms: u64,
    pub writer_node_id: String,
    pub origin_node_id: String,
    pub failure_snapshot: Option<FailureSnapshotPayload>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardVectorQueryReplyPayload {
    pub query_id: String,
    pub responder_node_id: String,
    pub hits: Vec<ReplicatedVectorHit>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MerkleBucketSyncRequestPayload {
    pub requester_node_id: String,
    pub root_hash: String,
    pub bucket_hashes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MerkleBucketSyncReplyPayload {
    pub responder_node_id: String,
    pub remote_root_hash: String,
    pub remote_bucket_hashes: Vec<String>,
    pub divergent_buckets: Vec<usize>,
    pub delta_records: Vec<ShardVectorUpsertPayload>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShardReplicationReport {
    pub record_id: String,
    pub target_replicas: Vec<String>,
    pub stored_locally: bool,
    pub replicated_peers: Vec<String>,
    pub failed_peers: Vec<(String, String)>,
    pub lamport_ts: u64,
    pub blake3_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AntiEntropySyncReport {
    pub peer_endpoint: String,
    pub local_root_hash_before: String,
    pub local_root_hash_after: String,
    pub remote_root_hash: String,
    pub divergent_buckets: Vec<usize>,
    pub records_pulled: usize,
    pub records_pushed: usize,
}

/// PBFT validator identity & TCP endpoint descriptor
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PbftValidatorDescriptor {
    pub node_id: String,
    pub peer_id: String,
    pub endpoint: String,
    pub public_key_protobuf: Vec<u8>,
}

/// Registered PBFT validator keyring & endpoint directory
#[derive(Debug, Clone, Default)]
pub struct PeerKeyring {
    pub validators: Vec<PbftValidatorDescriptor>,
    pub keys_by_id: HashMap<String, PublicKey>,
    pub endpoints_by_id: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PbftAckPayload {
    pub accepted: bool,
    pub view: u64,
    pub sequence_number: Option<u64>,
    pub emitted_messages: Vec<PbftMessage>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PbftWorkflowProposePayload {
    pub workflow_id: String,
    pub goal: String,
    pub subtasks: Vec<FederatedSubtaskSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PbftRequestViewChangePayload {
    pub new_view: u64,
    pub requester_node_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SwarmSubtaskDispatchPayload {
    pub workflow_id: String,
    pub view: u64,
    pub sequence_number: u64,
    pub proposal_digest: String,
    pub subtask_index: usize,
    pub total_subtasks: usize,
    pub subtask: FederatedSubtaskSpec,
    pub dispatcher_peer_id: String,
    pub commit_proof_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SwarmSubtaskResultPayload {
    pub workflow_id: String,
    pub subtask_id: String,
    pub subtask_index: usize,
    pub executor_node_id: String,
    pub executor_peer_id: String,
    pub result: SwarmTaskResult,
    pub output_blake3: String,
    pub completed_at_ms: u64,
    pub signature_base64: String,
}

impl SwarmSubtaskResultPayload {
    fn canonical_signing_bytes(&self) -> Vec<u8> {
        format!(
            "SUBTASK-RESULT:{}:{}:{}:{}:{}:{}",
            self.workflow_id,
            self.subtask_id,
            self.subtask_index,
            self.executor_peer_id,
            self.output_blake3,
            self.completed_at_ms
        )
        .into_bytes()
    }

    pub fn sign_with_identity(&mut self, identity: &NodeIdentity) -> Result<()> {
        let digest = compute_sha256(&self.canonical_signing_bytes());
        let sig = identity.sign(&digest)?;
        self.signature_base64 = BASE64.encode(sig);
        Ok(())
    }

    pub fn verify_signature(&self, public_key: &PublicKey) -> Result<()> {
        let sig_bytes = BASE64
            .decode(&self.signature_base64)
            .map_err(|e| MeshError::Base64(format!("Invalid subtask result signature: {e}")))?;
        let digest = compute_sha256(&self.canonical_signing_bytes());
        NodeIdentity::verify_signature(public_key, &digest, &sig_bytes)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BftWorkflowExecutionReceipt {
    pub workflow_id: String,
    pub goal: String,
    pub view: u64,
    pub sequence_number: u64,
    pub proposal_digest: String,
    pub leader_peer_id: String,
    pub quorum_required: usize,
    pub prepare_count: usize,
    pub commit_count: usize,
    pub participating_peers: Vec<String>,
    pub subtask_results: Vec<SwarmSubtaskResultPayload>,
    pub verified_all_signatures: bool,
    pub state_digest: String,
    pub elapsed_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PbftViewChangeReceipt {
    pub new_view: u64,
    pub new_leader_peer_id: String,
    pub view_change_votes_collected: usize,
    pub prepared_certificates_count: usize,
    pub transitioned_peers: Vec<String>,
    pub new_view_proof: PbftMessage,
}

/// Callback type allowing custom deterministic subtask execution inside `TcpCognitionPeerServer`
pub type FederatedSubtaskHandler =
    Arc<dyn Fn(&SwarmSubtaskDispatchPayload) -> Result<SwarmTaskResult> + Send + Sync>;

/// Multiplexed message types carried inside `SecureEnvelope` over TCP
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CognitionWireMessage {
    GossipAdvertisement(AstVectorAdvertisement),
    SemanticRouteQuery(SemanticRouteQuery),
    SemanticRouteResponse(SemanticRouteRemoteResult),
    ImmunityBroadcast(ImmunityBroadcastPayload),
    ImmunityAck(ImmunityAckPayload),
    ProposeImmunityToLeader(ImmunityBroadcastPayload),
    ProposeImmunityReply(ProposeImmunityReplyPayload),
    RaftRequestVote(RequestVoteRequest),
    RaftRequestVoteReply(RequestVoteResponse),
    RaftAppendEntries(AppendEntriesRequest),
    RaftAppendEntriesReply(AppendEntriesResponse),
    ShardVectorUpsert(ShardVectorUpsertPayload),
    ShardVectorUpsertAck(ShardVectorUpsertAckPayload),
    ShardVectorQuery(ShardVectorQueryPayload),
    ShardVectorQueryReply(ShardVectorQueryReplyPayload),
    MerkleBucketSyncRequest(MerkleBucketSyncRequestPayload),
    MerkleBucketSyncReply(MerkleBucketSyncReplyPayload),
    PbftEnvelope { message: PbftMessage },
    PbftAck(PbftAckPayload),
    PbftWorkflowPropose(PbftWorkflowProposePayload),
    PbftWorkflowProposeReply(BftWorkflowExecutionReceipt),
    PbftRequestViewChange(PbftRequestViewChangePayload),
    SwarmSubtaskDispatch(SwarmSubtaskDispatchPayload),
    SwarmSubtaskResult(SwarmSubtaskResultPayload),
    ErrorResponse(String),
}

impl CognitionWireMessage {
    fn channel_type(&self) -> SwarmChannelType {
        match self {
            Self::GossipAdvertisement(_) => SwarmChannelType::TelemetryBroadcast,
            Self::SemanticRouteQuery(_)
            | Self::SemanticRouteResponse(_)
            | Self::ShardVectorUpsert(_)
            | Self::ShardVectorUpsertAck(_)
            | Self::ShardVectorQuery(_)
            | Self::ShardVectorQueryReply(_)
            | Self::MerkleBucketSyncRequest(_)
            | Self::MerkleBucketSyncReply(_) => SwarmChannelType::DirectRpc,
            Self::ImmunityBroadcast(_)
            | Self::ImmunityAck(_)
            | Self::ProposeImmunityToLeader(_)
            | Self::ProposeImmunityReply(_)
            | Self::SwarmSubtaskDispatch(_)
            | Self::SwarmSubtaskResult(_) => SwarmChannelType::TaskGossip,
            Self::RaftRequestVote(_)
            | Self::RaftRequestVoteReply(_)
            | Self::RaftAppendEntries(_)
            | Self::RaftAppendEntriesReply(_)
            | Self::PbftEnvelope { .. }
            | Self::PbftAck(_)
            | Self::PbftWorkflowPropose(_)
            | Self::PbftWorkflowProposeReply(_)
            | Self::PbftRequestViewChange(_) => SwarmChannelType::RaftConsensus,
            Self::ErrorResponse(_) => SwarmChannelType::DirectRpc,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedWireFrame {
    pub sender_public_key_protobuf: Vec<u8>,
    pub envelope: SecureEnvelope,
}

/// Framed binary-header + BLAKE3 + `SecureEnvelope` wire codec for TCP streams
pub struct CognitionWireProtocol;

impl CognitionWireProtocol {
    pub fn seal_frame(
        identity: &NodeIdentity,
        shared_hmac_secret: &[u8],
        recipient_id: &str,
        nonce: u64,
        message: &CognitionWireMessage,
    ) -> Result<Vec<u8>> {
        let msg_bytes = serde_json::to_vec(message)
            .map_err(|e| MeshError::Serialization(format!("Serialize CognitionWireMessage: {e}")))?;
        let envelope = SecureEnvelope::seal(
            identity,
            shared_hmac_secret,
            recipient_id,
            message.channel_type(),
            nonce,
            &msg_bytes,
        )?;
        let auth_frame = AuthenticatedWireFrame {
            sender_public_key_protobuf: identity.public_key().encode_protobuf(),
            envelope,
        };
        let payload = serde_json::to_vec(&auth_frame)
            .map_err(|e| MeshError::Serialization(format!("Serialize AuthenticatedWireFrame: {e}")))?;

        if payload.len() > MAX_COGNITION_WIRE_FRAME_BYTES {
            return Err(MeshError::Network(format!(
                "Wire frame exceeds max size: {}",
                payload.len()
            )));
        }

        let checksum = blake3::hash(&payload);
        let mut framed = Vec::with_capacity(4 + 4 + 32 + payload.len());
        framed.extend_from_slice(&HGBC_WIRE_MAGIC);
        framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        framed.extend_from_slice(checksum.as_bytes());
        framed.extend_from_slice(&payload);
        Ok(framed)
    }

    pub async fn read_and_verify_frame<R: AsyncReadExt + Unpin>(
        reader: &mut R,
        shared_hmac_secret: &[u8],
        nonce_validator: &AsyncMutex<NonceValidator>,
        known_pubkeys: Option<&AsyncRwLock<HashMap<String, PublicKey>>>,
    ) -> Result<(String, PublicKey, CognitionWireMessage)> {
        let mut header = [0u8; 40];
        reader.read_exact(&mut header).await?;

        if header[0..4] != HGBC_WIRE_MAGIC {
            return Err(MeshError::Network(
                "Invalid cognition wire magic header".to_string(),
            ));
        }

        let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
        if len == 0 || len > MAX_COGNITION_WIRE_FRAME_BYTES {
            return Err(MeshError::Network(format!(
                "Invalid cognition frame length: {len}"
            )));
        }

        let mut expected_b3 = [0u8; 32];
        expected_b3.copy_from_slice(&header[8..40]);

        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).await?;

        let actual_b3 = blake3::hash(&payload);
        if actual_b3.as_bytes() != &expected_b3 {
            return Err(MeshError::CheckpointHashMismatch {
                expected: to_hex_string(&expected_b3),
                actual: actual_b3.to_hex().to_string(),
            });
        }

        let auth_frame: AuthenticatedWireFrame = serde_json::from_slice(&payload)
            .map_err(|e| MeshError::Serialization(format!("Decode AuthenticatedWireFrame: {e}")))?;

        let sender_pk = PublicKey::try_decode_protobuf(&auth_frame.sender_public_key_protobuf)
            .map_err(|e| MeshError::SignatureVerificationFailed(format!("Invalid sender pubkey: {e}")))?;
        let derived_peer_id = sender_pk.to_peer_id().to_string();
        if derived_peer_id != auth_frame.envelope.header.sender_id {
            return Err(MeshError::SignatureVerificationFailed(format!(
                "Sender PeerId mismatch: header={} derived={}",
                auth_frame.envelope.header.sender_id, derived_peer_id
            )));
        }

        if let Some(pk_map) = known_pubkeys {
            let map = pk_map.read().await;
            if let Some(pinned) = map.get(&derived_peer_id) {
                if pinned != &sender_pk {
                    return Err(MeshError::SignatureVerificationFailed(format!(
                        "Pinned public key mismatch for peer {derived_peer_id}"
                    )));
                }
            }
        }

        let unwrapped = {
            let mut validator = nonce_validator.lock().await;
            auth_frame
                .envelope
                .verify_and_open(shared_hmac_secret, &sender_pk, &mut validator)?
                .to_vec()
        };

        let msg: CognitionWireMessage = serde_json::from_slice(&unwrapped)
            .map_err(|e| MeshError::Serialization(format!("Decode CognitionWireMessage: {e}")))?;

        Ok((derived_peer_id, sender_pk, msg))
    }
}

/// Persistent per-peer TCP channel serializing requests so nonces arrive monotonically ordered
struct TcpPeerClientChannel {
    endpoint: String,
    stream: AsyncMutex<Option<TcpStream>>,
    client_nonce_validator: AsyncMutex<NonceValidator>,
}

impl TcpPeerClientChannel {
    fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            stream: AsyncMutex::new(None),
            client_nonce_validator: AsyncMutex::new(NonceValidator::new()),
        }
    }

    async fn rpc(
        &self,
        identity: &NodeIdentity,
        shared_hmac_secret: &[u8],
        nonce_counter: &AtomicU64,
        timeout: Duration,
        msg: CognitionWireMessage,
    ) -> Result<(String, PublicKey, CognitionWireMessage)> {
        let mut guard = self.stream.lock().await;

        let mut last_err: Option<MeshError> = None;
        for attempt in 0..2 {
            if guard.is_none() {
                let connected = tokio::time::timeout(timeout, TcpStream::connect(&self.endpoint))
                    .await
                    .map_err(|_| MeshError::Network(format!("TCP connect timeout to {}", self.endpoint)))?
                    .map_err(MeshError::Io)?;
                let _ = connected.set_nodelay(true);
                *guard = Some(connected);
            }

            let nonce = nonce_counter.fetch_add(1, Ordering::SeqCst);
            let framed = CognitionWireProtocol::seal_frame(
                identity,
                shared_hmac_secret,
                &self.endpoint,
                nonce,
                &msg,
            )?;

            let stream = guard.as_mut().expect("stream initialized");
            let io_res = tokio::time::timeout(timeout, async {
                stream.write_all(&framed).await?;
                stream.flush().await?;
                CognitionWireProtocol::read_and_verify_frame(
                    stream,
                    shared_hmac_secret,
                    &self.client_nonce_validator,
                    None,
                )
                .await
            })
            .await;

            match io_res {
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err(e)) => {
                    *guard = None;
                    last_err = Some(e);
                    if attempt == 0 {
                        continue;
                    }
                }
                Err(_) => {
                    *guard = None;
                    return Err(MeshError::Network(format!(
                        "TCP RPC timeout to {}",
                        self.endpoint
                    )));
                }
            }
        }

        Err(last_err.unwrap_or_else(|| MeshError::Network("TCP RPC failed".to_string())))
    }
}

// ==============================================================================
// 4. CognitionMeshRouter & TcpCognitionPeerServer
// ==============================================================================

/// Real P2P semantic routing engine unifying LanceDB `.vec` shards, Q8 AST embeddings,
/// consistent hashing, framed TCP peer transport, and Raft/Quorum immunity propagation.
pub struct CognitionMeshRouter {
    config: CognitionMeshConfig,
    identity: NodeIdentity,
    local_shard: Arc<LanceDbShard>,
    shard_router: Arc<AsyncRwLock<MeshVectorShardRouter>>,
    modules: Arc<AsyncRwLock<HashMap<String, CodebaseModuleEmbeddingRecord>>>,
    historical_fixes: Arc<AsyncRwLock<Vec<HistoricalFixKnowledgeRecord>>>,
    peer_ads: Arc<AsyncRwLock<HashMap<String, AstVectorAdvertisement>>>,
    peer_endpoints: Arc<AsyncRwLock<HashMap<String, String>>>,
    peer_pubkeys: Arc<AsyncRwLock<HashMap<String, PublicKey>>>,
    peer_channels: Arc<AsyncRwLock<HashMap<String, Arc<TcpPeerClientChannel>>>>,
    consensus_coordinator: Arc<AsyncRwLock<Option<Arc<ConsensusMediatedMeshCoordinator>>>>,
    circuit_breakers: Arc<AsyncRwLock<HashMap<String, QuorumCircuitBreaker>>>,
    immunity_store: Arc<PreemptiveBuilderPatchStore>,
    nonce_counter: Arc<AtomicU64>,
    server_nonce_validator: Arc<AsyncMutex<NonceValidator>>,
    bound_addr: Arc<AsyncRwLock<Option<SocketAddr>>>,
    pbft_engine: Arc<AsyncRwLock<PbftConsensusEngine>>,
    peer_keyring: Arc<AsyncRwLock<PeerKeyring>>,
    subtask_handler: Arc<AsyncRwLock<Option<FederatedSubtaskHandler>>>,
    replicated_vectors: Arc<AsyncRwLock<HashMap<String, ShardVectorUpsertPayload>>>,
    failure_snapshots: Arc<AsyncRwLock<HashMap<String, FailureSnapshotPayload>>>,
    lamport_clock: Arc<AtomicU64>,
    lancedb_swarm: Arc<AsyncRwLock<Option<Arc<LanceDbRaftSwarmNode>>>>,
}

impl CognitionMeshRouter {
    /// Initializes a `CognitionMeshRouter` backed by LanceDB `.vec`/`.col` shards and `PreemptiveBuilderPatchStore`
    pub fn new(config: CognitionMeshConfig) -> Result<Self> {
        std::fs::create_dir_all(&config.storage_dir)?;
        let shard_id = format!("cognition_{}", config.node_id);
        let local_shard = Arc::new(
            LanceDbShard::open_or_create(
                &config.storage_dir,
                &shard_id,
                config.vector_dimension,
                DistanceMetric::Cosine,
            )
            .map_err(|e| MeshError::InvalidState(format!("LanceDB shard open failed: {e}")))?,
        );
        let immunity_store = Arc::new(PreemptiveBuilderPatchStore::open_or_create(
            config.storage_dir.join("mesh_immunity"),
        )?);
        let identity = NodeIdentity::generate();

        let mut shard_router = MeshVectorShardRouter::new(32, 3);
        shard_router.add_node(MeshNodeInfo::new(
            config.node_id.clone(),
            identity.peer_id_string(),
            config.bind_addr.clone(),
        ));

        let local_peer_id = identity.peer_id_string();
        let mut initial_keys = HashMap::new();
        initial_keys.insert(local_peer_id.clone(), identity.public_key());
        let pbft_engine = PbftConsensusEngine::new(
            identity.clone(),
            vec![local_peer_id],
            initial_keys,
        );

        Ok(Self {
            config,
            identity,
            local_shard,
            shard_router: Arc::new(AsyncRwLock::new(shard_router)),
            modules: Arc::new(AsyncRwLock::new(HashMap::new())),
            historical_fixes: Arc::new(AsyncRwLock::new(Vec::new())),
            peer_ads: Arc::new(AsyncRwLock::new(HashMap::new())),
            peer_endpoints: Arc::new(AsyncRwLock::new(HashMap::new())),
            peer_pubkeys: Arc::new(AsyncRwLock::new(HashMap::new())),
            peer_channels: Arc::new(AsyncRwLock::new(HashMap::new())),
            consensus_coordinator: Arc::new(AsyncRwLock::new(None)),
            circuit_breakers: Arc::new(AsyncRwLock::new(HashMap::new())),
            immunity_store,
            nonce_counter: Arc::new(AtomicU64::new(1)),
            server_nonce_validator: Arc::new(AsyncMutex::new(NonceValidator::new())),
            bound_addr: Arc::new(AsyncRwLock::new(None)),
            pbft_engine: Arc::new(AsyncRwLock::new(pbft_engine)),
            peer_keyring: Arc::new(AsyncRwLock::new(PeerKeyring::default())),
            subtask_handler: Arc::new(AsyncRwLock::new(None)),
            replicated_vectors: Arc::new(AsyncRwLock::new(HashMap::new())),
            failure_snapshots: Arc::new(AsyncRwLock::new(HashMap::new())),
            lamport_clock: Arc::new(AtomicU64::new(0)),
            lancedb_swarm: Arc::new(AsyncRwLock::new(None)),
        })
    }

    pub fn pbft_engine(&self) -> &Arc<AsyncRwLock<PbftConsensusEngine>> {
        &self.pbft_engine
    }

    pub fn peer_keyring(&self) -> &Arc<AsyncRwLock<PeerKeyring>> {
        &self.peer_keyring
    }

    pub fn current_lamport_ts(&self) -> u64 {
        self.lamport_clock.load(Ordering::Acquire)
    }

    pub fn node_id(&self) -> &str {
        &self.config.node_id
    }

    pub fn identity(&self) -> &NodeIdentity {
        &self.identity
    }

    pub fn config(&self) -> &CognitionMeshConfig {
        &self.config
    }

    pub fn local_shard(&self) -> &Arc<LanceDbShard> {
        &self.local_shard
    }

    pub fn immunity_store(&self) -> &Arc<PreemptiveBuilderPatchStore> {
        &self.immunity_store
    }

    pub async fn bound_socket_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.read().await
    }

    pub async fn bound_endpoint_string(&self) -> String {
        if let Some(addr) = *self.bound_addr.read().await {
            addr.to_string()
        } else {
            self.config.bind_addr.clone()
        }
    }

    /// Attaches a `ConsensusMediatedMeshCoordinator` for Raft-backed immunity commits and TCP Raft RPC dispatch
    pub async fn attach_consensus_coordinator(
        &self,
        coordinator: Arc<ConsensusMediatedMeshCoordinator>,
    ) {
        let mut guard = self.consensus_coordinator.write().await;
        *guard = Some(coordinator);
    }

    pub async fn consensus_coordinator(&self) -> Option<Arc<ConsensusMediatedMeshCoordinator>> {
        self.consensus_coordinator.read().await.clone()
    }

    /// Attaches a `LanceDbRaftSwarmNode` for Raft-replicated AST optimization vector storage over disk LanceDB
    pub async fn attach_lancedb_swarm(&self, swarm: Arc<LanceDbRaftSwarmNode>) {
        let mut guard = self.lancedb_swarm.write().await;
        *guard = Some(swarm);
    }

    /// Returns the attached `LanceDbRaftSwarmNode`, if configured
    pub async fn lancedb_swarm(&self) -> Option<Arc<LanceDbRaftSwarmNode>> {
        self.lancedb_swarm.read().await.clone()
    }

    /// Proposes and replicates a learned AST optimization path & embedding through the attached
    /// `LanceDbRaftSwarmNode`, persisting into every quorum node's disk `LanceDbVectorEngine`.
    pub async fn sync_ast_optimization_with_lancedb_swarm(
        &self,
        path_id: impl Into<String>,
        ast_pattern: impl Into<String>,
        optimization_pass: impl Into<String>,
        speedup_ratio: f64,
        partition: impl Into<String>,
    ) -> Result<AstOptimizationCommitReceipt> {
        let swarm = self.lancedb_swarm().await.ok_or_else(|| {
            MeshError::InvalidState("No LanceDbRaftSwarmNode attached to CognitionMeshRouter".to_string())
        })?;
        let ast_pattern = ast_pattern.into();
        let optimization_pass = optimization_pass.into();
        let embedding = compute_ast_embedding(
            &format!("{optimization_pass} {ast_pattern}"),
            swarm.vector_dimension(),
        );
        swarm
            .propose_ast_optimization(AstOptimizationProposal {
                path_id: path_id.into(),
                ast_pattern,
                optimization_pass,
                speedup_ratio,
                embedding: Some(embedding),
                partition: partition.into(),
                source_node_id: Some(self.config.node_id.clone()),
                timestamp_ms: Some(now_epoch_ms()),
            })
            .await
    }

    /// Executes a semantic k-NN query against the attached `LanceDbRaftSwarmNode`'s live LanceDB store.
    pub async fn query_lancedb_swarm_ast_vectors(
        &self,
        query_text: &str,
        top_k: usize,
        partition: Option<String>,
    ) -> Result<Vec<AstVectorHit>> {
        let swarm = self.lancedb_swarm().await.ok_or_else(|| {
            MeshError::InvalidState("No LanceDbRaftSwarmNode attached to CognitionMeshRouter".to_string())
        })?;
        swarm
            .query_ast_vectors(AstVectorQueryRequest {
                query_text: Some(query_text.to_string()),
                query_vector: None,
                top_k,
                partition,
                filter: None,
                metric: None,
                hybrid_alpha: Some(0.75),
            })
            .await
    }

    /// Exports a BLAKE3-authenticated `LanceDatasetSnapshotBundle` from the attached swarm node.
    pub async fn export_lancedb_swarm_snapshot_bundle(
        &self,
    ) -> Result<LanceDatasetSnapshotBundle> {
        let swarm = self.lancedb_swarm().await.ok_or_else(|| {
            MeshError::InvalidState("No LanceDbRaftSwarmNode attached to CognitionMeshRouter".to_string())
        })?;
        swarm
            .lancedb()
            .export_snapshot_bundle()
            .map_err(|e| MeshError::InvalidState(format!("LanceDB snapshot export failed: {e}")))
    }

    /// Validates and atomically installs a `LanceDatasetSnapshotBundle` onto the attached swarm node.
    pub async fn import_lancedb_swarm_snapshot_bundle(
        &self,
        bundle: &LanceDatasetSnapshotBundle,
    ) -> Result<usize> {
        let swarm = self.lancedb_swarm().await.ok_or_else(|| {
            MeshError::InvalidState("No LanceDbRaftSwarmNode attached to CognitionMeshRouter".to_string())
        })?;
        swarm
            .lancedb()
            .install_snapshot_bundle(bundle)
            .map_err(|e| MeshError::InvalidState(format!("LanceDB snapshot install failed: {e}")))
    }

    /// Registers a peer's logical node ID -> TCP endpoint mapping and returns a `TcpConsensusTransport`
    /// if Raft consensus should also route over this real TCP transport.
    pub async fn register_peer_endpoint(
        &self,
        peer_node_id: impl Into<String>,
        endpoint: impl Into<String>,
    ) {
        let peer_node_id = peer_node_id.into();
        let endpoint = endpoint.into();
        {
            let mut eps = self.peer_endpoints.write().await;
            eps.insert(peer_node_id.clone(), endpoint.clone());
        }
        {
            let mut sr = self.shard_router.write().await;
            sr.add_node(MeshNodeInfo::new(peer_node_id, endpoint.clone(), endpoint));
        }
    }

    async fn get_or_create_channel(&self, endpoint: &str) -> Arc<TcpPeerClientChannel> {
        if let Some(existing) = self.peer_channels.read().await.get(endpoint).cloned() {
            return existing;
        }
        let mut map = self.peer_channels.write().await;
        map.entry(endpoint.to_string())
            .or_insert_with(|| Arc::new(TcpPeerClientChannel::new(endpoint)))
            .clone()
    }

    /// Indexes a codebase module into compressed Q8 AST representation + LanceDB `.vec` shard
    pub async fn register_codebase_module(
        &self,
        module_id: impl Into<String>,
        crate_name: impl Into<String>,
        source_or_ast_summary: &str,
    ) -> Result<CodebaseModuleEmbeddingRecord> {
        let module_id = module_id.into();
        let crate_name = crate_name.into();
        let ast_digest_blake3 = to_hex_string(&blake3_hash(source_or_ast_summary.as_bytes()));
        let dense = compute_ast_embedding(source_or_ast_summary, self.config.vector_dimension);
        let quantized = QuantizedAstEmbedding::quantize_with_digest(
            &dense,
            self.config.sparse_sketch_k,
            ast_digest_blake3.clone(),
        );

        let vec_rec = quantized.to_vector_record(
            format!("mod:{module_id}"),
            source_or_ast_summary,
            format!("module_{crate_name}"),
        );
        self.local_shard
            .insert(vec_rec)
            .map_err(|e| MeshError::InvalidState(format!("LanceDB shard insert failed: {e}")))?;

        let rec = CodebaseModuleEmbeddingRecord {
            module_id: module_id.clone(),
            crate_name,
            ast_digest_blake3,
            source_summary: source_or_ast_summary.to_string(),
            quantized_embedding: quantized,
            updated_at_ms: now_epoch_ms(),
        };
        self.modules.write().await.insert(module_id, rec.clone());
        Ok(rec)
    }

    /// Records a historical compilation/runtime fix into LanceDB `.vec` + cognitive history
    pub async fn record_historical_fix(
        &self,
        fix_id: impl Into<String>,
        ast_error_fingerprint: impl Into<String>,
        error_code: impl Into<String>,
        target_module: impl Into<String>,
        remediation_summary: &str,
        remediation_diff_hash: impl Into<String>,
        success: bool,
        cycle_savings_estimate: u64,
    ) -> Result<HistoricalFixKnowledgeRecord> {
        let fix_id = fix_id.into();
        let ast_error_fingerprint = ast_error_fingerprint.into();
        let error_code = error_code.into();
        let target_module = target_module.into();
        let remediation_diff_hash = remediation_diff_hash.into();

        let text = format!(
            "{error_code} {target_module} {ast_error_fingerprint} {remediation_summary}"
        );
        let dense = compute_ast_embedding(&text, self.config.vector_dimension);
        let quantized = QuantizedAstEmbedding::quantize_with_digest(
            &dense,
            self.config.sparse_sketch_k,
            ast_error_fingerprint.clone(),
        );

        let vec_rec = quantized.to_vector_record(
            format!("fix:{fix_id}"),
            text,
            "historical_fixes",
        );
        self.local_shard
            .insert(vec_rec)
            .map_err(|e| MeshError::InvalidState(format!("LanceDB fix insert failed: {e}")))?;

        let record = HistoricalFixKnowledgeRecord {
            fix_id,
            ast_error_fingerprint,
            error_code,
            target_module,
            remediation_summary: remediation_summary.to_string(),
            remediation_diff_hash,
            quantized_embedding: quantized,
            success,
            cycle_savings_estimate,
            timestamp_ms: now_epoch_ms(),
        };
        self.historical_fixes.write().await.push(record.clone());
        Ok(record)
    }

    /// Builds a compressed `AstVectorAdvertisement` summarizing local codebase Q8 sketches,
    /// empirical `historical_success_rate`, and `build_weight_vector`.
    pub async fn build_local_advertisement(&self) -> AstVectorAdvertisement {
        let dim = self.config.vector_dimension;
        let mods = self.modules.read().await;
        let fixes = self.historical_fixes.read().await;

        let mut weight_acc = vec![0.0f32; dim];
        let mut digest_inputs: Vec<String> = Vec::with_capacity(mods.len());
        let mut module_sketches = Vec::with_capacity(mods.len());

        for (id, rec) in mods.iter() {
            digest_inputs.push(format!("{}:{}", id, rec.ast_digest_blake3));
            let decompressed = rec.quantized_embedding.decompress_to_f32();
            for (acc, v) in weight_acc.iter_mut().zip(decompressed.iter()) {
                *acc += *v;
            }
            module_sketches.push(ModuleVectorAdvertisement {
                module_id: rec.module_id.clone(),
                crate_name: rec.crate_name.clone(),
                ast_digest_blake3: rec.ast_digest_blake3.clone(),
                sparse_embedding: rec.quantized_embedding.to_compact_wire_sketch(),
            });
        }
        digest_inputs.sort();
        module_sketches.sort_by(|a, b| a.module_id.cmp(&b.module_id));

        let mut success_count = 0usize;
        for fix in fixes.iter() {
            if fix.success {
                success_count += 1;
                let boost = 2.0 + (fix.cycle_savings_estimate as f32).ln_1p();
                let decompressed = fix.quantized_embedding.decompress_to_f32();
                for (acc, v) in weight_acc.iter_mut().zip(decompressed.iter()) {
                    *acc += (*v) * boost;
                }
            }
        }

        let has_signal = weight_acc.iter().any(|v| v.abs() > 1e-9);
        if !has_signal {
            weight_acc = compute_ast_embedding(&self.config.node_id, dim);
        } else {
            l2_normalize(&mut weight_acc);
        }

        let historical_success_rate = if fixes.is_empty() {
            if mods.is_empty() { 0.5 } else { 0.85 }
        } else {
            (success_count as f32) / (fixes.len() as f32)
        };

        let mut digester = blake3::Hasher::new();
        for item in &digest_inputs {
            digester.update(item.as_bytes());
            digester.update(b"\n");
        }
        let active_codebase_digest = digester.finalize().to_hex().to_string();

        let build_weight_vector = QuantizedAstEmbedding::quantize_with_digest(
            &weight_acc,
            self.config.sparse_sketch_k,
            active_codebase_digest.clone(),
        );

        let mut ad = AstVectorAdvertisement {
            node_id: self.config.node_id.clone(),
            peer_id: self.identity.peer_id_string(),
            tcp_endpoint: self.bound_endpoint_string().await,
            public_key_protobuf: self.identity.public_key().encode_protobuf(),
            active_codebase_digest,
            historical_success_rate,
            build_weight_vector,
            module_sketches,
            known_fix_count: fixes.len() as u64,
            advertised_at_ms: now_epoch_ms(),
            advertisement_blake3: String::new(),
        };
        ad.advertisement_blake3 = ad.compute_blake3();
        ad
    }

    pub async fn ingest_peer_advertisement(&self, ad: AstVectorAdvertisement) -> Result<()> {
        if !ad.verify_integrity() {
            return Err(MeshError::CheckpointHashMismatch {
                expected: ad.compute_blake3(),
                actual: ad.advertisement_blake3,
            });
        }
        if ad.node_id == self.config.node_id {
            return Ok(());
        }
        if let Ok(pk) = PublicKey::try_decode_protobuf(&ad.public_key_protobuf) {
            self.peer_pubkeys
                .write()
                .await
                .insert(ad.peer_id.clone(), pk.clone());
            self.peer_pubkeys
                .write()
                .await
                .insert(ad.node_id.clone(), pk);
        }
        self.register_peer_endpoint(&ad.node_id, &ad.tcp_endpoint)
            .await;
        self.peer_ads.write().await.insert(ad.node_id.clone(), ad);
        Ok(())
    }

    /// Performs bidirectional encrypted TCP gossip with a peer endpoint, exchanging Q8 AST
    /// advertisements, build weight vectors, and historical fix success rates.
    pub async fn gossip_with_peer_endpoint(
        &self,
        peer_endpoint: &str,
    ) -> Result<AstVectorAdvertisement> {
        let local_ad = self.build_local_advertisement().await;
        let channel = self.get_or_create_channel(peer_endpoint).await;
        let timeout = Duration::from_millis(self.config.request_timeout_ms);

        let (_peer_id, _pk, resp) = channel
            .rpc(
                &self.identity,
                &self.config.shared_hmac_secret,
                &self.nonce_counter,
                timeout,
                CognitionWireMessage::GossipAdvertisement(local_ad),
            )
            .await?;

        match resp {
            CognitionWireMessage::GossipAdvertisement(remote_ad) => {
                self.ingest_peer_advertisement(remote_ad.clone()).await?;
                Ok(remote_ad)
            }
            CognitionWireMessage::ErrorResponse(err) => Err(MeshError::Network(err)),
            _ => Err(MeshError::Network(
                "Unexpected response type to GossipAdvertisement".to_string(),
            )),
        }
    }

    /// Gossips local Q8 AST vector advertisements to all known peer endpoints.
    pub async fn gossip_all_peers(&self) -> Vec<(String, Result<AstVectorAdvertisement>)> {
        let endpoints: Vec<(String, String)> = {
            let eps = self.peer_endpoints.read().await;
            eps.iter()
                .filter(|(nid, _)| nid.as_str() != self.config.node_id)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };
        let mut results = Vec::with_capacity(endpoints.len());
        for (nid, ep) in endpoints {
            let res = self.gossip_with_peer_endpoint(&ep).await;
            results.push((nid, res));
        }
        results
    }

    /// Evaluates a `SemanticRouteQuery` locally against this node's LanceDB `.vec` shard,
    /// historical fix knowledge, module records, and `PreemptiveBuilderPatchStore`.
    pub async fn evaluate_local_query(
        &self,
        query: &SemanticRouteQuery,
    ) -> Result<SemanticRouteRemoteResult> {
        let query_vec = query.query_embedding.decompress_to_f32();
        let shard_hits = self
            .local_shard
            .search(&SearchQuery::new(query_vec.clone(), query.top_k.max(5)), &self.config.node_id)
            .unwrap_or_default();

        let mods = self.modules.read().await;
        let mut best_mod_id: Option<String> = None;
        let mut best_mod_sim = 0.0f32;
        for m in mods.values() {
            let sim = m.quantized_embedding.cosine_similarity_f32(&query_vec);
            if sim > best_mod_sim {
                best_mod_sim = sim;
                best_mod_id = Some(m.module_id.clone());
            }
        }

        let fixes = self.historical_fixes.read().await;
        let mut scored_fixes: Vec<(f32, HistoricalFixKnowledgeRecord)> = fixes
            .iter()
            .map(|f| {
                let sim = f.quantized_embedding.cosine_similarity_f32(&query_vec);
                (sim, f.clone())
            })
            .collect();
        scored_fixes.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));

        let top_fix_sim = scored_fixes.first().map(|(s, _)| *s).unwrap_or(0.0);
        let top_shard_sim = shard_hits.first().map(|h| h.score).unwrap_or(0.0);
        let local_similarity_score = best_mod_sim.max(top_fix_sim).max(top_shard_sim);

        let matched_fixes: Vec<HistoricalFixKnowledgeRecord> = scored_fixes
            .into_iter()
            .take(query.top_k.max(1))
            .map(|(_, f)| f)
            .collect();

        let estimated_cycle_savings = matched_fixes
            .iter()
            .filter(|f| f.success)
            .map(|f| f.cycle_savings_estimate)
            .max()
            .unwrap_or(0);

        let ad = self.build_local_advertisement().await;
        let target = query
            .target_component
            .as_deref()
            .or_else(|| matched_fixes.first().map(|f| f.target_module.as_str()))
            .unwrap_or("*");
        let preemptive_immunity = self
            .immunity_store
            .list_entries()
            .into_iter()
            .map(|e| e.immunity)
            .find(|imm| imm.target_component == target || imm.target_component == "*");

        Ok(SemanticRouteRemoteResult {
            responder_node_id: self.config.node_id.clone(),
            local_similarity_score,
            matched_module_id: best_mod_id,
            matched_fixes,
            estimated_cycle_savings,
            active_codebase_digest: ad.active_codebase_digest,
            preemptive_immunity,
        })
    }

    /// Routes a compilation error or semantic optimization query to the mesh node combining highest
    /// cosine similarity to the compressed AST context + successful historical build weight vector,
    /// then executes a real remote query call over the TCP peer transport (walking `fallback_chain`
    /// if a remote peer is unreachable).
    pub async fn route_error_or_query(
        &self,
        query_text: &str,
        ast_context_snippet: Option<&str>,
        target_component: Option<&str>,
        top_k: usize,
    ) -> Result<SemanticRouteDecision> {
        let start = Instant::now();
        let combined_query = match ast_context_snippet {
            Some(ast) => format!("{query_text}\n{ast}"),
            None => query_text.to_string(),
        };
        let query_f32 = compute_ast_embedding(&combined_query, self.config.vector_dimension);
        let query_q8 = QuantizedAstEmbedding::quantize(
            &query_f32,
            self.config.sparse_sketch_k,
        );

        let ads = self.peer_ads.read().await;
        let endpoints = self.peer_endpoints.read().await;

        struct Candidate {
            node_id: String,
            endpoint: String,
            semantic_sim: f32,
            composite_score: f32,
            success_rate: f32,
            matched_module: Option<String>,
        }

        let mut candidates: Vec<Candidate> = Vec::with_capacity(ads.len());
        for ad in ads.values() {
            let weight_sim = ad.build_weight_vector.cosine_similarity_f32(&query_f32);
            let mut best_mod_sim = weight_sim;
            let mut best_mod_id = None;

            for sketch in &ad.module_sketches {
                let s = sketch.sparse_embedding.cosine_similarity_f32(&query_f32);
                if best_mod_id.is_none() || s > best_mod_sim {
                    best_mod_sim = s;
                    best_mod_id = Some(sketch.module_id.clone());
                }
            }

            let semantic_sim = (0.5 * best_mod_sim.max(0.0)) + (0.5 * weight_sim.max(0.0));
            let composite_score =
                semantic_sim * (0.60 + 0.40 * ad.historical_success_rate.clamp(0.0, 1.0));

            let ep = endpoints
                .get(&ad.node_id)
                .cloned()
                .unwrap_or_else(|| ad.tcp_endpoint.clone());

            candidates.push(Candidate {
                node_id: ad.node_id.clone(),
                endpoint: ep,
                semantic_sim,
                composite_score,
                success_rate: ad.historical_success_rate,
                matched_module: best_mod_id,
            });
        }
        drop(ads);
        drop(endpoints);

        candidates.sort_by(|a, b| {
            b.composite_score
                .partial_cmp(&a.composite_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let req = SemanticRouteQuery {
            query_id: format!("rq-{}", uuid::Uuid::new_v4()),
            query_text: query_text.to_string(),
            ast_context_snippet: ast_context_snippet.map(|s| s.to_string()),
            query_embedding: query_q8,
            top_k: top_k.max(1),
            target_component: target_component.map(|s| s.to_string()),
        };

        let timeout = Duration::from_millis(self.config.request_timeout_ms);
        for (idx, cand) in candidates.iter().enumerate() {
            let channel = self.get_or_create_channel(&cand.endpoint).await;
            if let Ok((_, _, CognitionWireMessage::SemanticRouteResponse(remote))) = channel
                .rpc(
                    &self.identity,
                    &self.config.shared_hmac_secret,
                    &self.nonce_counter,
                    timeout,
                    CognitionWireMessage::SemanticRouteQuery(req.clone()),
                )
                .await
            {
                let mut fallback_chain: Vec<String> = candidates
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != idx)
                    .map(|(_, c)| c.node_id.clone())
                    .collect();
                fallback_chain.push(self.config.node_id.clone());

                let final_sim = cand.semantic_sim.max(remote.local_similarity_score);
                return Ok(SemanticRouteDecision {
                    selected_peer: cand.node_id.clone(),
                    selected_endpoint: Some(cand.endpoint.clone()),
                    similarity_score: final_sim,
                    composite_routing_score: cand.composite_score,
                    peer_historical_success_rate: cand.success_rate,
                    estimated_cycle_savings: remote.estimated_cycle_savings,
                    fallback_chain,
                    remote_executed: true,
                    remote_matches: remote.matched_fixes,
                    matched_module_id: remote.matched_module_id.or_else(|| cand.matched_module.clone()),
                    preemptive_immunity: remote.preemptive_immunity,
                    wire_roundtrip_us: start.elapsed().as_micros() as u64,
                });
            }
        }

        // Local fallback if no remote peers responded or cluster is single-node
        let local_res = self.evaluate_local_query(&req).await?;
        let local_ad = self.build_local_advertisement().await;
        Ok(SemanticRouteDecision {
            selected_peer: self.config.node_id.clone(),
            selected_endpoint: Some(self.bound_endpoint_string().await),
            similarity_score: local_res.local_similarity_score,
            composite_routing_score: local_res.local_similarity_score
                * (0.60 + 0.40 * local_ad.historical_success_rate),
            peer_historical_success_rate: local_ad.historical_success_rate,
            estimated_cycle_savings: local_res.estimated_cycle_savings,
            fallback_chain: candidates.into_iter().map(|c| c.node_id).collect(),
            remote_executed: false,
            remote_matches: local_res.matched_fixes,
            matched_module_id: local_res.matched_module_id,
            preemptive_immunity: local_res.preemptive_immunity,
            wire_roundtrip_us: start.elapsed().as_micros() as u64,
        })
    }

    // ==========================================================================
    // 5. Autonomous Self-Healing Circuit Breaker Mesh & Immunity Propagation
    // ==========================================================================

    pub async fn ensure_circuit_breaker(
        &self,
        skill_id: &str,
        adjacent_peers: Vec<String>,
        min_quorum_peers: usize,
    ) -> QuorumCircuitBreaker {
        let mut guard = self.circuit_breakers.write().await;
        guard
            .entry(skill_id.to_string())
            .or_insert_with(|| {
                QuorumCircuitBreaker::new(&self.config.node_id, skill_id, adjacent_peers)
                    .with_min_quorum(min_quorum_peers)
            })
            .clone()
    }

    /// Signs a new `ImmunitySignature` using this node's Ed25519 identity + cluster HMAC-SHA256 + BLAKE3
    pub fn sign_immunity_signature(
        &self,
        failure_mode: FailureModeKind,
        error_or_callsite_fingerprint: impl Into<String>,
        remediation_diff_hash: impl Into<String>,
        target_component: impl Into<String>,
        builder_patch: BuilderConfigPatch,
    ) -> Result<ImmunitySignature> {
        ImmunitySignature::sign_with_identity(
            &self.identity,
            &self.config.shared_hmac_secret,
            failure_mode,
            error_or_callsite_fingerprint,
            remediation_diff_hash,
            target_component,
            builder_patch,
            self.config.node_id.clone(),
            now_epoch_ms(),
        )
    }

    /// Validates quorum/signature, commits `AutopoieticPatchCommit` + `ImmunitySignature` through
    /// Raft consensus (forwarding to the Raft Leader over TCP if this node is a Follower), updates
    /// the local `PreemptiveBuilderPatchStore`, and broadcasts `ImmunitySignature` across all
    /// connected P2P TCP peers!
    pub async fn trip_and_propagate_immunity(
        &self,
        immunity: ImmunitySignature,
        endorsements: &[PeerEndorsement],
        proposed_state: CircuitBreakerState,
    ) -> Result<ImmunityPropagationReport> {
        immunity.verify(&self.config.shared_hmac_secret, None)?;

        let mut adjacent: Vec<String> = self
            .peer_endpoints
            .read()
            .await
            .keys()
            .filter(|id| id.as_str() != self.config.node_id)
            .cloned()
            .collect();
        for e in endorsements {
            if e.peer_id != self.config.node_id && !adjacent.contains(&e.peer_id) {
                adjacent.push(e.peer_id.clone());
            }
        }

        let required_quorum =
            if adjacent.is_empty() && proposed_state == CircuitBreakerState::LocalOpen {
                0
            } else if adjacent.len() >= 2 {
                2
            } else {
                adjacent.len().max(1)
            };
        let mut breaker = {
            let mut guard = self.circuit_breakers.write().await;
            guard
                .entry(immunity.target_component.clone())
                .or_insert_with(|| {
                    QuorumCircuitBreaker::new(
                        &self.config.node_id,
                        &immunity.target_component,
                        adjacent.clone(),
                    )
                    .with_min_quorum(required_quorum)
                })
                .clone()
        };
        breaker.min_quorum_peers = required_quorum;
        for p in &adjacent {
            breaker.adjacent_peers.insert(p.clone());
        }

        let vote_res =
            breaker.evaluate_quorum(proposed_state, endorsements, immunity.timestamp_ms);
        let quorum_accepted = vote_res.is_accepted();
        if !quorum_accepted {
            self.circuit_breakers
                .write()
                .await
                .insert(immunity.target_component.clone(), breaker);
            return Err(MeshError::QuorumNotReached {
                required: required_quorum,
                achieved: vote_res.achieved_peers(),
            });
        }

        breaker.accept_verified_immunity(&immunity, &self.config.shared_hmac_secret, None)?;
        self.circuit_breakers
            .write()
            .await
            .insert(immunity.target_component.clone(), breaker);

        let mut raft_commit_index: Option<u64> = None;
        if let Some(coord) = self.consensus_coordinator.read().await.clone() {
            if coord.role().await == RaftRole::Leader {
                let outcome = coord
                    .commit_verified_immunity(
                        immunity.clone(),
                        &self.config.shared_hmac_secret,
                        None,
                    )
                    .await?;
                raft_commit_index = Some(outcome.raft_immunity_record_index);
            } else if let Some(leader_id) = coord.current_leader().await {
                if let Some(leader_ep) = self.peer_endpoints.read().await.get(&leader_id).cloned() {
                    let channel = self.get_or_create_channel(&leader_ep).await;
                    let timeout = Duration::from_millis(self.config.request_timeout_ms);
                    let (_pid, _pk, reply) = channel
                        .rpc(
                            &self.identity,
                            &self.config.shared_hmac_secret,
                            &self.nonce_counter,
                            timeout,
                            CognitionWireMessage::ProposeImmunityToLeader(ImmunityBroadcastPayload {
                                immunity: immunity.clone(),
                                endorsements: endorsements.to_vec(),
                                raft_commit_index: None,
                            }),
                        )
                        .await?;
                    match reply {
                        CognitionWireMessage::ProposeImmunityReply(r) if r.accepted => {
                            raft_commit_index = r.raft_commit_index;
                        }
                        CognitionWireMessage::ProposeImmunityReply(r) => {
                            return Err(MeshError::Consensus(r.detail));
                        }
                        other => {
                            return Err(MeshError::Consensus(format!(
                                "Unexpected leader reply: {:?}",
                                std::mem::discriminant(&other)
                            )));
                        }
                    }
                }
            }
        }

        self.immunity_store.record_verified_immunity(
            &immunity,
            &self.config.shared_hmac_secret,
            None,
        )?;

        self.broadcast_immunity_to_peers(immunity, endorsements.to_vec(), raft_commit_index)
            .await
    }

    async fn broadcast_immunity_to_peers(
        &self,
        immunity: ImmunitySignature,
        endorsements: Vec<PeerEndorsement>,
        raft_commit_index: Option<u64>,
    ) -> Result<ImmunityPropagationReport> {
        let targets: Vec<(String, String)> = {
            let eps = self.peer_endpoints.read().await;
            eps.iter()
                .filter(|(id, _)| id.as_str() != self.config.node_id)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };

        let timeout = Duration::from_millis(self.config.request_timeout_ms);
        let mut acknowledged_peers = Vec::new();
        let mut failed_peers = Vec::new();

        let payload = ImmunityBroadcastPayload {
            immunity: immunity.clone(),
            endorsements,
            raft_commit_index,
        };

        let mut handles = Vec::with_capacity(targets.len());
        for (peer_id, endpoint) in targets {
            let channel = self.get_or_create_channel(&endpoint).await;
            let identity = self.identity.clone();
            let secret = self.config.shared_hmac_secret.clone();
            let nonce_counter = Arc::clone(&self.nonce_counter);
            let msg = CognitionWireMessage::ImmunityBroadcast(payload.clone());

            handles.push(tokio::spawn(async move {
                let res = channel
                    .rpc(&identity, &secret, &nonce_counter, timeout, msg)
                    .await;
                (peer_id, res)
            }));
        }

        for h in handles {
            match h.await {
                Ok((peer_id, Ok((_, _, CognitionWireMessage::ImmunityAck(ack))))) if ack.verified => {
                    acknowledged_peers.push(peer_id);
                }
                Ok((peer_id, Ok((_, _, CognitionWireMessage::ImmunityAck(ack))))) => {
                    failed_peers.push((peer_id, ack.detail));
                }
                Ok((peer_id, Ok((_, _, CognitionWireMessage::ErrorResponse(err))))) => {
                    failed_peers.push((peer_id, err));
                }
                Ok((peer_id, Ok(_))) => {
                    failed_peers.push((peer_id, "Unexpected non-ack response".to_string()));
                }
                Ok((peer_id, Err(e))) => {
                    failed_peers.push((peer_id, e.to_string()));
                }
                Err(e) => {
                    failed_peers.push(("join_error".to_string(), e.to_string()));
                }
            }
        }

        Ok(ImmunityPropagationReport {
            immunity_id: immunity.immunity_id,
            quorum_accepted: true,
            raft_commit_index,
            acknowledged_peers,
            failed_peers,
            local_patch_store_updated: true,
        })
    }

    async fn handle_incoming_immunity_broadcast(
        &self,
        sender_pk: &PublicKey,
        payload: ImmunityBroadcastPayload,
    ) -> ImmunityAckPayload {
        // Verify signature against sender pubkey if issuer matches sender, or embedded pubkey + shared secret
        let expected_pk = if payload.immunity.issuer_node_id == self.config.node_id {
            Some(self.identity.public_key())
        } else {
            None
        };
        let pk_ref = expected_pk.as_ref().or_else(|| {
            if payload.immunity.issuer_pubkey_protobuf.is_none() {
                Some(sender_pk)
            } else {
                None
            }
        });

        if let Err(err) = payload
            .immunity
            .verify(&self.config.shared_hmac_secret, pk_ref)
        {
            return ImmunityAckPayload {
                immunity_id: payload.immunity.immunity_id,
                peer_node_id: self.config.node_id.clone(),
                verified: false,
                preemptive_store_updated: false,
                detail: format!("ImmunitySignature verification failed: {err}"),
            };
        }

        if let Err(err) = self.immunity_store.record_verified_immunity(
            &payload.immunity,
            &self.config.shared_hmac_secret,
            pk_ref,
        ) {
            return ImmunityAckPayload {
                immunity_id: payload.immunity.immunity_id,
                peer_node_id: self.config.node_id.clone(),
                verified: false,
                preemptive_store_updated: false,
                detail: format!("Failed to persist preemptive_builder_patches.json: {err}"),
            };
        }

        {
            let mut guard = self.circuit_breakers.write().await;
            let breaker = guard
                .entry(payload.immunity.target_component.clone())
                .or_insert_with(|| {
                    QuorumCircuitBreaker::new(
                        &self.config.node_id,
                        &payload.immunity.target_component,
                        Vec::new(),
                    )
                });
            let _ = breaker.accept_verified_immunity(
                &payload.immunity,
                &self.config.shared_hmac_secret,
                pk_ref,
            );
        }

        ImmunityAckPayload {
            immunity_id: payload.immunity.immunity_id,
            peer_node_id: self.config.node_id.clone(),
            verified: true,
            preemptive_store_updated: true,
            detail: "Verified and persisted to preemptive_builder_patches.json".to_string(),
        }
    }

    // ==========================================================================
    // 6. Bidirectional `hgb-storage` Knowledge Bundle Export / Import
    // ==========================================================================

    pub async fn export_knowledge_bundle(&self) -> CognitionStorageSyncBundle {
        let mods = self.modules.read().await;
        let fixes = self.historical_fixes.read().await;
        let immunities = self.immunity_store.list_entries();

        let module_records: Vec<CodebaseModuleKnowledgePayload> = mods
            .values()
            .map(|m| CodebaseModuleKnowledgePayload {
                module_id: m.module_id.clone(),
                crate_name: m.crate_name.clone(),
                ast_digest_blake3: m.ast_digest_blake3.clone(),
                source_summary: m.source_summary.clone(),
                quantized_embedding: m.quantized_embedding.clone(),
                updated_at_ms: m.updated_at_ms,
            })
            .collect();

        let fix_records: Vec<FixKnowledgePayload> = fixes
            .iter()
            .map(|f| FixKnowledgePayload {
                fix_id: f.fix_id.clone(),
                ast_error_fingerprint: f.ast_error_fingerprint.clone(),
                error_code: f.error_code.clone(),
                target_module: f.target_module.clone(),
                remediation_summary: f.remediation_summary.clone(),
                remediation_diff_hash: f.remediation_diff_hash.clone(),
                quantized_embedding: f.quantized_embedding.clone(),
                success: f.success,
                cycle_savings_estimate: f.cycle_savings_estimate,
                timestamp_ms: f.timestamp_ms,
            })
            .collect();

        let immunity_records: Vec<ImmunityKnowledgePayload> = immunities
            .into_iter()
            .map(|e| ImmunityKnowledgePayload {
                immunity_id: e.immunity.immunity_id,
                failure_mode: e.immunity.failure_mode.as_str().to_string(),
                error_or_callsite_fingerprint: e.immunity.error_or_callsite_fingerprint,
                remediation_diff_hash: e.immunity.remediation_diff_hash,
                target_component: e.immunity.target_component,
                builder_patch_json: serde_json::to_string(&e.immunity.builder_patch)
                    .unwrap_or_else(|_| "{}".to_string()),
                issuer_node_id: e.immunity.issuer_node_id,
                timestamp_ms: e.immunity.timestamp_ms,
                blake3_digest: e.immunity.blake3_digest,
            })
            .collect();

        let mut bundle = CognitionStorageSyncBundle {
            schema_version: 1,
            source_node_id: self.config.node_id.clone(),
            vector_dimension: self.config.vector_dimension,
            module_records,
            fix_records,
            immunity_records,
            exported_at_ms: now_epoch_ms(),
            bundle_blake3: String::new(),
        };
        bundle.bundle_blake3 = bundle.compute_bundle_blake3();
        bundle
    }

    pub async fn export_knowledge_bundle_json(&self) -> Result<String> {
        let bundle = self.export_knowledge_bundle().await;
        serde_json::to_string_pretty(&bundle)
            .map_err(|e| MeshError::Serialization(e.to_string()))
    }

    pub async fn import_knowledge_bundle(&self, bundle: &CognitionStorageSyncBundle) -> Result<usize> {
        if !bundle.verify_integrity() {
            return Err(MeshError::CheckpointHashMismatch {
                expected: bundle.compute_bundle_blake3(),
                actual: bundle.bundle_blake3.clone(),
            });
        }
        if bundle.vector_dimension != self.config.vector_dimension {
            return Err(MeshError::InvalidState(format!(
                "Vector dimension mismatch: bundle={} router={}",
                bundle.vector_dimension, self.config.vector_dimension
            )));
        }

        let mut imported = 0usize;
        for m in &bundle.module_records {
            let rec = CodebaseModuleEmbeddingRecord {
                module_id: m.module_id.clone(),
                crate_name: m.crate_name.clone(),
                ast_digest_blake3: m.ast_digest_blake3.clone(),
                source_summary: m.source_summary.clone(),
                quantized_embedding: m.quantized_embedding.clone(),
                updated_at_ms: m.updated_at_ms,
            };
            let vec_rec = rec.quantized_embedding.to_vector_record(
                format!("mod:{}", rec.module_id),
                &rec.source_summary,
                format!("module_{}", rec.crate_name),
            );
            let _ = self.local_shard.insert(vec_rec);
            self.modules
                .write()
                .await
                .insert(rec.module_id.clone(), rec);
            imported += 1;
        }

        {
            let mut fixes = self.historical_fixes.write().await;
            let existing_ids: HashSet<String> = fixes.iter().map(|f| f.fix_id.clone()).collect();
            for f in &bundle.fix_records {
                if !existing_ids.contains(&f.fix_id) {
                    let rec = HistoricalFixKnowledgeRecord {
                        fix_id: f.fix_id.clone(),
                        ast_error_fingerprint: f.ast_error_fingerprint.clone(),
                        error_code: f.error_code.clone(),
                        target_module: f.target_module.clone(),
                        remediation_summary: f.remediation_summary.clone(),
                        remediation_diff_hash: f.remediation_diff_hash.clone(),
                        quantized_embedding: f.quantized_embedding.clone(),
                        success: f.success,
                        cycle_savings_estimate: f.cycle_savings_estimate,
                        timestamp_ms: f.timestamp_ms,
                    };
                    let vec_rec = rec.quantized_embedding.to_vector_record(
                        format!("fix:{}", rec.fix_id),
                        format!("{} {}", rec.error_code, rec.remediation_summary),
                        "historical_fixes",
                    );
                    let _ = self.local_shard.insert(vec_rec);
                    fixes.push(rec);
                    imported += 1;
                }
            }
        }

        Ok(imported)
    }

    pub async fn import_knowledge_bundle_json(&self, json: &str) -> Result<usize> {
        let bundle: CognitionStorageSyncBundle = serde_json::from_str(json)
            .map_err(|e| MeshError::Serialization(e.to_string()))?;
        self.import_knowledge_bundle(&bundle).await
    }

    // ==========================================================================
    // 6B. Sharded & Replicated TCP Vector Fabric + Merkle Anti-Entropy (Req D)
    // ==========================================================================

    #[inline]
    pub fn merkle_bucket_index(record_id: &str) -> usize {
        let h = blake3::hash(record_id.as_bytes());
        (h.as_bytes()[0] as usize) % VECTOR_MERKLE_BUCKET_COUNT
    }

    /// Computes a deterministic 32-bucket Merkle digest `(root_hash, bucket_hashes)`
    /// across all sharded/replicated vector records on this node.
    pub async fn merkle_digest(&self) -> (String, Vec<String>) {
        let guard = self.replicated_vectors.read().await;
        let mut buckets: Vec<Vec<&ShardVectorUpsertPayload>> =
            vec![Vec::new(); VECTOR_MERKLE_BUCKET_COUNT];
        for rec in guard.values() {
            let b = Self::merkle_bucket_index(&rec.record_id);
            buckets[b].push(rec);
        }

        let mut bucket_hashes = Vec::with_capacity(VECTOR_MERKLE_BUCKET_COUNT);
        let mut root_hasher = blake3::Hasher::new();
        for bucket in &mut buckets {
            if bucket.is_empty() {
                let empty = "0000000000000000000000000000000000000000000000000000000000000000"
                    .to_string();
                root_hasher.update(empty.as_bytes());
                bucket_hashes.push(empty);
            } else {
                bucket.sort_by(|a, b| a.record_id.cmp(&b.record_id));
                let mut h = blake3::Hasher::new();
                for rec in bucket.iter() {
                    h.update(rec.record_id.as_bytes());
                    h.update(b":");
                    h.update(&rec.lamport_ts.to_le_bytes());
                    h.update(&rec.timestamp_ms.to_le_bytes());
                    h.update(rec.writer_node_id.as_bytes());
                    h.update(rec.blake3_digest.as_bytes());
                }
                let bh = h.finalize().to_hex().to_string();
                root_hasher.update(bh.as_bytes());
                bucket_hashes.push(bh);
            }
        }
        (root_hasher.finalize().to_hex().to_string(), bucket_hashes)
    }

    /// Applies an incoming sharded vector upsert using BLAKE3 verification and Lamport LWW resolution.
    /// Returns `Ok(true)` if the local shard was inserted or updated, `Ok(false)` if a newer local version already existed.
    pub async fn apply_shard_vector_upsert(
        &self,
        payload: ShardVectorUpsertPayload,
    ) -> Result<bool> {
        if !payload.verify_integrity() {
            return Err(MeshError::CheckpointHashMismatch {
                expected: payload.compute_blake3(),
                actual: payload.blake3_digest,
            });
        }

        let mut vecs = self.replicated_vectors.write().await;
        if let Some(existing) = vecs.get(&payload.record_id) {
            if !payload.lww_beats(existing) {
                return Ok(false);
            }
        }

        // Advance Lamport clock monotonically on receipt
        let mut cur = self.lamport_clock.load(Ordering::Acquire);
        while cur < payload.lamport_ts {
            match self.lamport_clock.compare_exchange_weak(
                cur,
                payload.lamport_ts,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(obs) => cur = obs,
            }
        }

        let mut dense_vec = payload
            .vector_f32
            .clone()
            .unwrap_or_else(|| payload.quantized_embedding.decompress_to_f32());
        if dense_vec.len() != self.config.vector_dimension {
            dense_vec.resize(self.config.vector_dimension, 0.0);
        }

        let mut meta = match &payload.metadata {
            serde_json::Value::Object(m) => m.clone(),
            _ => serde_json::Map::new(),
        };
        meta.insert(
            "crate_name".to_string(),
            serde_json::Value::String(payload.crate_name.clone()),
        );
        meta.insert(
            "module_id".to_string(),
            serde_json::Value::String(payload.module_id.clone()),
        );
        meta.insert(
            "writer_node_id".to_string(),
            serde_json::Value::String(payload.writer_node_id.clone()),
        );
        meta.insert(
            "lamport_ts".to_string(),
            serde_json::Value::Number(serde_json::Number::from(payload.lamport_ts)),
        );
        meta.insert(
            "blake3_digest".to_string(),
            serde_json::Value::String(payload.blake3_digest.clone()),
        );
        if let Some(ref snap) = payload.failure_snapshot {
            if let Ok(v) = serde_json::to_value(snap) {
                meta.insert("failure_snapshot".to_string(), v);
            }
            self.failure_snapshots
                .write()
                .await
                .insert(snap.fingerprint.clone(), snap.clone());
        }

        let mut vec_rec = VectorRecord::new(payload.record_id.clone(), dense_vec)
            .with_text(payload.text.clone())
            .with_partition(payload.partition.clone())
            .with_lamport(payload.lamport_ts)
            .with_metadata(serde_json::Value::Object(meta));
        vec_rec.timestamp = payload.timestamp_ms;

        self.local_shard
            .insert(vec_rec)
            .map_err(|e| MeshError::InvalidState(format!("LanceDB shard upsert failed: {e}")))?;
        vecs.insert(payload.record_id.clone(), payload);
        Ok(true)
    }

    pub async fn get_replicated_vector(&self, record_id: &str) -> Option<ShardVectorUpsertPayload> {
        self.replicated_vectors.read().await.get(record_id).cloned()
    }

    pub async fn list_replicated_vectors(&self) -> Vec<ShardVectorUpsertPayload> {
        self.replicated_vectors.read().await.values().cloned().collect()
    }

    pub async fn list_failure_snapshots(&self) -> Vec<FailureSnapshotPayload> {
        self.failure_snapshots.read().await.values().cloned().collect()
    }

    /// Shards a vector embedding (plus optional AST failure snapshot) across `replication_factor`
    /// consistent-hash ring replicas and replicates it over TCP (`TcpPeerClientChannel`)!
    #[allow(clippy::too_many_arguments)]
    pub async fn shard_and_replicate_vector(
        &self,
        record_id: impl Into<String>,
        crate_name: impl Into<String>,
        module_id: impl Into<String>,
        text: impl Into<String>,
        embedding: &[f32],
        failure_snapshot: Option<FailureSnapshotPayload>,
        replication_factor: usize,
        explicit_lamport_ts: Option<u64>,
    ) -> Result<ShardReplicationReport> {
        let record_id = record_id.into();
        let crate_name = crate_name.into();
        let module_id = module_id.into();
        let text = text.into();

        if embedding.len() != self.config.vector_dimension {
            return Err(MeshError::InvalidState(format!(
                "Vector dimension mismatch: expected {}, got {}",
                self.config.vector_dimension,
                embedding.len()
            )));
        }

        let lamport_ts = match explicit_lamport_ts {
            Some(ts) => {
                let mut cur = self.lamport_clock.load(Ordering::Acquire);
                while cur < ts {
                    match self.lamport_clock.compare_exchange_weak(
                        cur,
                        ts,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => break,
                        Err(obs) => cur = obs,
                    }
                }
                ts
            }
            None => self.lamport_clock.fetch_add(1, Ordering::SeqCst) + 1,
        };

        let replicas = {
            let sr = self.shard_router.read().await;
            sr.route_key_replicas(&record_id, replication_factor.max(1))
                .map_err(|e| MeshError::InvalidState(format!("Consistent-hash route failed: {e}")))?
        };

        let quantized = QuantizedAstEmbedding::quantize(embedding, self.config.sparse_sketch_k);
        let timestamp_ms = now_epoch_ms();
        let mut payload = ShardVectorUpsertPayload {
            record_id: record_id.clone(),
            crate_name: crate_name.clone(),
            module_id,
            text,
            partition: format!("shard_{}", crate_name),
            quantized_embedding: quantized,
            vector_f32: Some(embedding.to_vec()),
            metadata: serde_json::json!({ "replica_set": replicas }),
            failure_snapshot,
            lamport_ts,
            timestamp_ms,
            writer_node_id: self.config.node_id.clone(),
            blake3_digest: String::new(),
        };
        payload.blake3_digest = payload.compute_blake3();
        let digest = payload.blake3_digest.clone();

        let mut stored_locally = false;
        let mut replicated_peers = Vec::new();
        let mut failed_peers = Vec::new();
        let mut remote_targets = Vec::new();

        {
            let eps = self.peer_endpoints.read().await;
            for rep in &replicas {
                if rep == &self.config.node_id {
                    stored_locally = true;
                } else if let Some(ep) = eps.get(rep) {
                    remote_targets.push((rep.clone(), ep.clone()));
                } else {
                    failed_peers.push((rep.clone(), "Missing peer TCP endpoint".to_string()));
                }
            }
        }

        if stored_locally {
            self.apply_shard_vector_upsert(payload.clone()).await?;
        }

        let timeout = Duration::from_millis(self.config.request_timeout_ms);
        let mut handles = Vec::with_capacity(remote_targets.len());
        for (peer_id, endpoint) in remote_targets {
            let channel = self.get_or_create_channel(&endpoint).await;
            let identity = self.identity.clone();
            let secret = self.config.shared_hmac_secret.clone();
            let nonce_counter = Arc::clone(&self.nonce_counter);
            let msg = CognitionWireMessage::ShardVectorUpsert(payload.clone());

            handles.push(tokio::spawn(async move {
                let res = channel
                    .rpc(&identity, &secret, &nonce_counter, timeout, msg)
                    .await;
                (peer_id, res)
            }));
        }

        for h in handles {
            match h.await {
                Ok((peer_id, Ok((_, _, CognitionWireMessage::ShardVectorUpsertAck(ack))))) => {
                    if ack.accepted {
                        replicated_peers.push(peer_id);
                    } else {
                        failed_peers.push((peer_id, ack.detail));
                    }
                }
                Ok((peer_id, Ok((_, _, CognitionWireMessage::ErrorResponse(err))))) => {
                    failed_peers.push((peer_id, err));
                }
                Ok((peer_id, Ok(_))) => {
                    failed_peers.push((peer_id, "Unexpected reply to ShardVectorUpsert".to_string()));
                }
                Ok((peer_id, Err(e))) => failed_peers.push((peer_id, e.to_string())),
                Err(e) => failed_peers.push(("join_error".to_string(), e.to_string())),
            }
        }

        Ok(ShardReplicationReport {
            record_id,
            target_replicas: replicas,
            stored_locally,
            replicated_peers,
            failed_peers,
            lamport_ts,
            blake3_digest: digest,
        })
    }

    async fn evaluate_shard_vector_query(
        &self,
        query: &ShardVectorQueryPayload,
    ) -> Result<ShardVectorQueryReplyPayload> {
        if query.query_vector.len() != self.config.vector_dimension {
            return Err(MeshError::InvalidState(format!(
                "Query vector dimension mismatch: expected {}, got {}",
                self.config.vector_dimension,
                query.query_vector.len()
            )));
        }

        let vecs = self.replicated_vectors.read().await;
        let mut hits = Vec::new();
        for rec in vecs.values() {
            if let Some(ref p) = query.partition {
                if &rec.partition != p {
                    continue;
                }
            }
            let dense = rec
                .vector_f32
                .clone()
                .unwrap_or_else(|| rec.quantized_embedding.decompress_to_f32());
            if dense.len() != query.query_vector.len() {
                continue;
            }
            let score = simd_cosine_similarity(&query.query_vector, &dense);
            if let Some(min_s) = query.min_similarity {
                if score < min_s {
                    continue;
                }
            }
            hits.push(ReplicatedVectorHit {
                record_id: rec.record_id.clone(),
                crate_name: rec.crate_name.clone(),
                module_id: rec.module_id.clone(),
                score,
                vector: dense,
                text: rec.text.clone(),
                metadata: rec.metadata.clone(),
                partition: rec.partition.clone(),
                lamport_ts: rec.lamport_ts,
                timestamp_ms: rec.timestamp_ms,
                writer_node_id: rec.writer_node_id.clone(),
                origin_node_id: self.config.node_id.clone(),
                failure_snapshot: rec.failure_snapshot.clone(),
            });
        }
        drop(vecs);

        // Fallback to any entries only present in local_shard
        if let Ok(local_matches) = self.local_shard.search(
            &SearchQuery::new(query.query_vector.clone(), query.top_k.max(1)),
            &self.config.node_id,
        ) {
            let existing_ids: HashSet<String> =
                hits.iter().map(|h| h.record_id.clone()).collect();
            for m in local_matches {
                if !existing_ids.contains(&m.id) {
                    hits.push(ReplicatedVectorHit {
                        record_id: m.id,
                        crate_name: String::new(),
                        module_id: String::new(),
                        score: m.score,
                        vector: m.vector,
                        text: m.text,
                        metadata: m.metadata,
                        partition: m.partition,
                        lamport_ts: 1,
                        timestamp_ms: m.timestamp,
                        writer_node_id: self.config.node_id.clone(),
                        origin_node_id: m.origin_node_id,
                        failure_snapshot: None,
                    });
                }
            }
        }

        hits.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
        hits.truncate(query.top_k.max(1));

        Ok(ShardVectorQueryReplyPayload {
            query_id: query.query_id.clone(),
            responder_node_id: self.config.node_id.clone(),
            hits,
        })
    }

    /// Queries local shard and all remote replica peers concurrently over TCP, deduplicating
    /// identical `record_id` hits via strict Lamport LWW conflict resolution.
    pub async fn distributed_vector_search(
        &self,
        query_vec: &[f32],
        top_k: usize,
    ) -> Result<Vec<ReplicatedVectorHit>> {
        let req = ShardVectorQueryPayload {
            query_id: format!("vq-{}", uuid::Uuid::new_v4()),
            query_vector: query_vec.to_vec(),
            top_k: top_k.max(1),
            partition: None,
            min_similarity: None,
        };

        let mut all_hits = self.evaluate_shard_vector_query(&req).await?.hits;

        let peers: Vec<(String, String)> = {
            let eps = self.peer_endpoints.read().await;
            eps.iter()
                .filter(|(nid, _)| nid.as_str() != self.config.node_id)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };

        let timeout = Duration::from_millis(self.config.request_timeout_ms);
        let mut handles = Vec::with_capacity(peers.len());
        for (_, endpoint) in peers {
            let channel = self.get_or_create_channel(&endpoint).await;
            let identity = self.identity.clone();
            let secret = self.config.shared_hmac_secret.clone();
            let nonce_counter = Arc::clone(&self.nonce_counter);
            let msg = CognitionWireMessage::ShardVectorQuery(req.clone());
            handles.push(tokio::spawn(async move {
                channel
                    .rpc(&identity, &secret, &nonce_counter, timeout, msg)
                    .await
            }));
        }

        for h in handles {
            if let Ok(Ok((_, _, CognitionWireMessage::ShardVectorQueryReply(reply)))) = h.await {
                all_hits.extend(reply.hits);
            }
        }

        // Deduplicate by record_id using Lamport LWW `(lamport_ts, timestamp_ms, writer_node_id)`
        let mut dedup: HashMap<String, ReplicatedVectorHit> = HashMap::new();
        for hit in all_hits {
            match dedup.get(&hit.record_id) {
                Some(existing) => {
                    let hit_key = (hit.lamport_ts, hit.timestamp_ms, hit.writer_node_id.as_str());
                    let cur_key = (
                        existing.lamport_ts,
                        existing.timestamp_ms,
                        existing.writer_node_id.as_str(),
                    );
                    if hit_key > cur_key || (hit_key == cur_key && hit.score > existing.score) {
                        dedup.insert(hit.record_id.clone(), hit);
                    }
                }
                None => {
                    dedup.insert(hit.record_id.clone(), hit);
                }
            }
        }

        let mut merged: Vec<ReplicatedVectorHit> = dedup.into_values().collect();
        merged.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
        merged.truncate(top_k.max(1));
        Ok(merged)
    }

    /// Performs 32-bucket Merkle anti-entropy reconciliation with `peer_endpoint` over TCP,
    /// pulling missing/newer remote deltas and pushing locally-newer records in divergent buckets.
    pub async fn reconcile_vector_anti_entropy(
        &self,
        peer_endpoint: &str,
    ) -> Result<AntiEntropySyncReport> {
        let (local_root_before, local_buckets) = self.merkle_digest().await;
        let channel = self.get_or_create_channel(peer_endpoint).await;
        let timeout = Duration::from_millis(self.config.request_timeout_ms);

        let req = MerkleBucketSyncRequestPayload {
            requester_node_id: self.config.node_id.clone(),
            root_hash: local_root_before.clone(),
            bucket_hashes: local_buckets,
        };

        let (_, _, resp) = channel
            .rpc(
                &self.identity,
                &self.config.shared_hmac_secret,
                &self.nonce_counter,
                timeout,
                CognitionWireMessage::MerkleBucketSyncRequest(req),
            )
            .await?;

        let reply = match resp {
            CognitionWireMessage::MerkleBucketSyncReply(r) => r,
            CognitionWireMessage::ErrorResponse(e) => return Err(MeshError::Network(e)),
            _ => {
                return Err(MeshError::Network(
                    "Unexpected reply to MerkleBucketSyncRequest".to_string(),
                ))
            }
        };

        let mut remote_versions: HashMap<String, ShardVectorUpsertPayload> = HashMap::new();
        let mut records_pulled = 0usize;
        for rec in reply.delta_records {
            remote_versions.insert(rec.record_id.clone(), rec.clone());
            if self.apply_shard_vector_upsert(rec).await? {
                records_pulled += 1;
            }
        }

        let divergent_set: HashSet<usize> = reply.divergent_buckets.iter().copied().collect();
        let to_push: Vec<ShardVectorUpsertPayload> = {
            let guard = self.replicated_vectors.read().await;
            guard
                .values()
                .filter(|rec| {
                    let b = Self::merkle_bucket_index(&rec.record_id);
                    if !divergent_set.contains(&b) {
                        return false;
                    }
                    match remote_versions.get(&rec.record_id) {
                        Some(rem) => rec.lww_beats(rem),
                        None => true,
                    }
                })
                .cloned()
                .collect()
        };

        let mut records_pushed = 0usize;
        for rec in to_push {
            if let Ok((_, _, CognitionWireMessage::ShardVectorUpsertAck(ack))) = channel
                .rpc(
                    &self.identity,
                    &self.config.shared_hmac_secret,
                    &self.nonce_counter,
                    timeout,
                    CognitionWireMessage::ShardVectorUpsert(rec),
                )
                .await
            {
                if ack.accepted {
                    records_pushed += 1;
                }
            }
        }

        let (local_root_after, _) = self.merkle_digest().await;
        Ok(AntiEntropySyncReport {
            peer_endpoint: peer_endpoint.to_string(),
            local_root_hash_before: local_root_before,
            local_root_hash_after: local_root_after,
            remote_root_hash: reply.remote_root_hash,
            divergent_buckets: reply.divergent_buckets,
            records_pulled,
            records_pushed,
        })
    }

    // ==========================================================================
    // 6C. Networked BFT (3f+1) PBFT Consensus & Federated Swarm Co-Execution
    // ==========================================================================

    /// Registers a `3f+1` validator set (`PeerKeyring`) and initializes `PbftConsensusEngine` across real TCP peers.
    pub async fn init_pbft_validator_set(
        &self,
        validators: Vec<PbftValidatorDescriptor>,
        local_index: usize,
    ) -> Result<()> {
        if validators.is_empty() || local_index >= validators.len() {
            return Err(MeshError::InvalidState(format!(
                "Invalid validator index {} for validator set len {}",
                local_index,
                validators.len()
            )));
        }

        let mut cluster_peer_ids = Vec::with_capacity(validators.len());
        let mut pbft_keys = HashMap::with_capacity(validators.len() * 2);
        let mut keyring = PeerKeyring {
            validators: validators.clone(),
            keys_by_id: HashMap::new(),
            endpoints_by_id: HashMap::new(),
        };

        for (idx, v) in validators.iter().enumerate() {
            let pk = PublicKey::try_decode_protobuf(&v.public_key_protobuf).map_err(|e| {
                MeshError::SignatureVerificationFailed(format!(
                    "Invalid validator {} public key: {e}",
                    v.node_id
                ))
            })?;
            if idx == local_index && v.peer_id != self.identity.peer_id_string() {
                return Err(MeshError::InvalidState(format!(
                    "Validator at local_index {} peer_id {} does not match router identity {}",
                    local_index,
                    v.peer_id,
                    self.identity.peer_id_string()
                )));
            }

            cluster_peer_ids.push(v.peer_id.clone());
            pbft_keys.insert(v.peer_id.clone(), pk.clone());
            keyring.keys_by_id.insert(v.peer_id.clone(), pk.clone());
            keyring.keys_by_id.insert(v.node_id.clone(), pk.clone());
            keyring
                .endpoints_by_id
                .insert(v.peer_id.clone(), v.endpoint.clone());
            keyring
                .endpoints_by_id
                .insert(v.node_id.clone(), v.endpoint.clone());

            {
                let mut pks = self.peer_pubkeys.write().await;
                pks.insert(v.peer_id.clone(), pk.clone());
                pks.insert(v.node_id.clone(), pk);
            }
            if v.node_id != self.config.node_id {
                self.register_peer_endpoint(&v.node_id, &v.endpoint).await;
            }
        }

        *self.peer_keyring.write().await = keyring;
        *self.pbft_engine.write().await =
            PbftConsensusEngine::new(self.identity.clone(), cluster_peer_ids, pbft_keys);
        Ok(())
    }

    /// Registers a custom callback executor for federated subtasks dispatched via PBFT consensus.
    pub async fn register_subtask_handler(&self, handler: FederatedSubtaskHandler) {
        *self.subtask_handler.write().await = Some(handler);
    }

    /// Sends a raw `PbftMessage` inside `PbftEnvelope` over TCP to `peer_endpoint` and returns its `PbftAckPayload`.
    pub async fn send_pbft_envelope_to_peer(
        &self,
        peer_endpoint: &str,
        message: PbftMessage,
    ) -> Result<PbftAckPayload> {
        let channel = self.get_or_create_channel(peer_endpoint).await;
        let timeout = Duration::from_millis(self.config.request_timeout_ms);
        let (_, _, resp) = channel
            .rpc(
                &self.identity,
                &self.config.shared_hmac_secret,
                &self.nonce_counter,
                timeout,
                CognitionWireMessage::PbftEnvelope { message },
            )
            .await?;

        match resp {
            CognitionWireMessage::PbftAck(ack) => Ok(ack),
            CognitionWireMessage::ErrorResponse(e) => Err(MeshError::Consensus(e)),
            _ => Err(MeshError::Network(
                "Unexpected reply to PbftEnvelope".to_string(),
            )),
        }
    }

    async fn handle_inbound_pbft_message(&self, message: PbftMessage) -> PbftAckPayload {
        let mut pbft = self.pbft_engine.write().await;
        let view = message.view().unwrap_or(pbft.current_view);
        let seq = message.sequence_number();

        match message {
            PbftMessage::PrePrepare { .. } => match pbft.handle_pre_prepare(message) {
                Ok(maybe_prep) => PbftAckPayload {
                    accepted: true,
                    view: pbft.current_view,
                    sequence_number: seq,
                    emitted_messages: maybe_prep.into_iter().collect(),
                    detail: "PrePrepare accepted".to_string(),
                },
                Err(e) => PbftAckPayload {
                    accepted: false,
                    view,
                    sequence_number: seq,
                    emitted_messages: Vec::new(),
                    detail: e.to_string(),
                },
            },
            PbftMessage::Prepare { .. } => match pbft.handle_prepare(message) {
                Ok(maybe_commit) => PbftAckPayload {
                    accepted: true,
                    view: pbft.current_view,
                    sequence_number: seq,
                    emitted_messages: maybe_commit.into_iter().collect(),
                    detail: "Prepare accepted".to_string(),
                },
                Err(e) => PbftAckPayload {
                    accepted: false,
                    view,
                    sequence_number: seq,
                    emitted_messages: Vec::new(),
                    detail: e.to_string(),
                },
            },
            PbftMessage::Commit { .. } => match pbft.handle_commit(message) {
                Ok(maybe_committed) => PbftAckPayload {
                    accepted: true,
                    view: pbft.current_view,
                    sequence_number: seq,
                    emitted_messages: Vec::new(),
                    detail: if maybe_committed.is_some() {
                        "Commit quorum reached".to_string()
                    } else {
                        "Commit recorded".to_string()
                    },
                },
                Err(e) => PbftAckPayload {
                    accepted: false,
                    view,
                    sequence_number: seq,
                    emitted_messages: Vec::new(),
                    detail: e.to_string(),
                },
            },
            PbftMessage::ViewChange { .. } => match pbft.handle_view_change(message) {
                Ok(maybe_nv) => PbftAckPayload {
                    accepted: true,
                    view: pbft.current_view,
                    sequence_number: None,
                    emitted_messages: maybe_nv.into_iter().collect(),
                    detail: "ViewChange recorded".to_string(),
                },
                Err(e) => PbftAckPayload {
                    accepted: false,
                    view,
                    sequence_number: None,
                    emitted_messages: Vec::new(),
                    detail: e.to_string(),
                },
            },
            PbftMessage::NewView { .. } => match pbft.handle_new_view(message) {
                Ok(()) => PbftAckPayload {
                    accepted: true,
                    view: pbft.current_view,
                    sequence_number: None,
                    emitted_messages: Vec::new(),
                    detail: "Transitioned to NewView".to_string(),
                },
                Err(e) => PbftAckPayload {
                    accepted: false,
                    view,
                    sequence_number: None,
                    emitted_messages: Vec::new(),
                    detail: e.to_string(),
                },
            },
            PbftMessage::Checkpoint { .. } => match pbft.handle_checkpoint(message) {
                Ok(pruned) => PbftAckPayload {
                    accepted: true,
                    view: pbft.current_view,
                    sequence_number: seq,
                    emitted_messages: Vec::new(),
                    detail: if pruned {
                        "Checkpoint quorum established".to_string()
                    } else {
                        "Checkpoint recorded".to_string()
                    },
                },
                Err(e) => PbftAckPayload {
                    accepted: false,
                    view,
                    sequence_number: seq,
                    emitted_messages: Vec::new(),
                    detail: e.to_string(),
                },
            },
        }
    }

    async fn execute_local_subtask(
        &self,
        dispatch: &SwarmSubtaskDispatchPayload,
    ) -> Result<SwarmSubtaskResultPayload> {
        let handler_opt = self.subtask_handler.read().await.clone();
        let (result, output_blake3) = if let Some(handler) = handler_opt {
            let res = handler(dispatch)?;
            let bytes = serde_json::to_vec(&res)
                .map_err(|e| MeshError::Serialization(e.to_string()))?;
            let dig = blake3::hash(&bytes).to_hex().to_string();
            (res, dig)
        } else {
            execute_federated_subtask_payload(&dispatch.subtask)?
        };

        let mut payload = SwarmSubtaskResultPayload {
            workflow_id: dispatch.workflow_id.clone(),
            subtask_id: dispatch.subtask.subtask_id.clone(),
            subtask_index: dispatch.subtask_index,
            executor_node_id: self.config.node_id.clone(),
            executor_peer_id: self.identity.peer_id_string(),
            result,
            output_blake3,
            completed_at_ms: now_epoch_ms(),
            signature_base64: String::new(),
        };
        payload.sign_with_identity(&self.identity)?;
        Ok(payload)
    }

    /// Proposes a federated swarm workflow through full `3f+1` PBFT consensus
    /// (`PrePrepare -> Prepare (2f+1) -> Commit (2f+1)`) over TCP and deterministically
    /// splits & co-executes subtasks across live healthy validator peers.
    pub async fn propose_and_commit_bft_workflow(
        &self,
        workflow_id: &str,
        goal: &str,
        subtasks: Vec<FederatedSubtaskSpec>,
    ) -> Result<BftWorkflowExecutionReceipt> {
        let (is_leader, leader_peer_id) = {
            let pbft = self.pbft_engine.read().await;
            (pbft.is_leader(), pbft.leader_for_view(pbft.current_view))
        };

        if !is_leader {
            let leader_ep = self
                .peer_keyring
                .read()
                .await
                .endpoints_by_id
                .get(&leader_peer_id)
                .cloned()
                .ok_or_else(|| {
                    MeshError::Consensus(format!(
                        "No endpoint registered for PBFT leader {}",
                        leader_peer_id
                    ))
                })?;

            let channel = self.get_or_create_channel(&leader_ep).await;
            let timeout = Duration::from_millis(self.config.request_timeout_ms);
            let (_, _, resp) = channel
                .rpc(
                    &self.identity,
                    &self.config.shared_hmac_secret,
                    &self.nonce_counter,
                    timeout,
                    CognitionWireMessage::PbftWorkflowPropose(PbftWorkflowProposePayload {
                        workflow_id: workflow_id.to_string(),
                        goal: goal.to_string(),
                        subtasks,
                    }),
                )
                .await?;

            return match resp {
                CognitionWireMessage::PbftWorkflowProposeReply(receipt) => Ok(receipt),
                CognitionWireMessage::ErrorResponse(e) => Err(MeshError::Consensus(e)),
                _ => Err(MeshError::Network(
                    "Unexpected reply to PbftWorkflowPropose".to_string(),
                )),
            };
        }

        self.execute_bft_workflow_as_leader(workflow_id, goal, subtasks)
            .await
    }

    async fn execute_bft_workflow_as_leader(
        &self,
        workflow_id: &str,
        goal: &str,
        subtasks: Vec<FederatedSubtaskSpec>,
    ) -> Result<BftWorkflowExecutionReceipt> {
        let start = Instant::now();
        let manifest_json = serde_json::to_string(&serde_json::json!({
            "workflow_id": workflow_id,
            "goal": goal,
            "subtasks": subtasks,
        }))
        .map_err(|e| MeshError::Serialization(e.to_string()))?;
        let patch_code = format!(
            "pub const FEDERATED_WORKFLOW_MANIFEST: &str = {};",
            serde_json::to_string(&manifest_json)
                .map_err(|e| MeshError::Serialization(e.to_string()))?
        );
        let safe_wf_name: String = workflow_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
            .collect();
        let proposal = MutationProposal::new(
            &self.identity,
            &format!("workflows/{safe_wf_name}.rs"),
            &patch_code,
            goal,
        )?;

        let local_peer_id = self.identity.peer_id_string();
        let (pre_prepare, leader_prepare, view, seq, digest, quorum_required) = {
            let mut pbft = self.pbft_engine.write().await;
            let pp = pbft.propose_mutation(proposal)?;
            let v = pbft.current_view;
            let s = pbft.last_sequence_number;
            let d = match &pp {
                PbftMessage::PrePrepare { proposal_digest, .. } => proposal_digest.clone(),
                _ => unreachable!(),
            };
            let lp = pbft
                .prepare_log
                .get(&(v, s))
                .and_then(|m| m.get(&local_peer_id))
                .cloned()
                .ok_or_else(|| MeshError::Consensus("Leader prepare missing".to_string()))?;
            let q = pbft.quorum_size();
            (pp, lp, v, s, d, q)
        };

        let keyring = self.peer_keyring.read().await.clone();
        let remote_validators: Vec<PbftValidatorDescriptor> = keyring
            .validators
            .iter()
            .filter(|v| v.peer_id != local_peer_id)
            .cloned()
            .collect();

        // Phase 1 -> 2: Broadcast PrePrepare concurrently and collect Prepare votes
        let timeout = Duration::from_millis(self.config.request_timeout_ms);
        let mut pp_handles = Vec::with_capacity(remote_validators.len());
        for v in &remote_validators {
            let channel = self.get_or_create_channel(&v.endpoint).await;
            let identity = self.identity.clone();
            let secret = self.config.shared_hmac_secret.clone();
            let nonce_counter = Arc::clone(&self.nonce_counter);
            let msg = CognitionWireMessage::PbftEnvelope {
                message: pre_prepare.clone(),
            };
            let peer_id = v.peer_id.clone();
            let ep = v.endpoint.clone();
            pp_handles.push(tokio::spawn(async move {
                let res = channel
                    .rpc(&identity, &secret, &nonce_counter, timeout, msg)
                    .await;
                (peer_id, ep, res)
            }));
        }

        let mut collected_prepares = vec![leader_prepare];
        let mut responsive_peers: Vec<(String, String)> = Vec::new();
        for h in pp_handles {
            if let Ok((peer_id, ep, Ok((_, _, CognitionWireMessage::PbftAck(ack))))) = h.await {
                if ack.accepted {
                    responsive_peers.push((peer_id, ep));
                    for em in ack.emitted_messages {
                        if matches!(em, PbftMessage::Prepare { .. }) {
                            collected_prepares.push(em);
                        }
                    }
                }
            }
        }

        // Feed collected Prepares into leader's PBFT state machine
        let mut collected_commits: Vec<PbftMessage> = Vec::new();
        {
            let mut pbft = self.pbft_engine.write().await;
            for prep in &collected_prepares {
                if let Ok(Some(commit)) = pbft.handle_prepare(prep.clone()) {
                    collected_commits.push(commit);
                }
            }
        }

        // Phase 2 -> 3: Disseminate Prepares concurrently across responsive peers and collect Commits
        let mut prep_handles = Vec::with_capacity(responsive_peers.len());
        for (peer_id, ep) in &responsive_peers {
            let channel = self.get_or_create_channel(ep).await;
            let identity = self.identity.clone();
            let secret = self.config.shared_hmac_secret.clone();
            let nonce_counter = Arc::clone(&self.nonce_counter);
            let prepares = collected_prepares.clone();
            let pid = peer_id.clone();
            let endpoint = ep.clone();

            prep_handles.push(tokio::spawn(async move {
                let mut peer_commits = Vec::new();
                let mut ok = true;
                for p in prepares {
                    match channel
                        .rpc(
                            &identity,
                            &secret,
                            &nonce_counter,
                            timeout,
                            CognitionWireMessage::PbftEnvelope { message: p },
                        )
                        .await
                    {
                        Ok((_, _, CognitionWireMessage::PbftAck(ack))) if ack.accepted => {
                            for em in ack.emitted_messages {
                                if matches!(em, PbftMessage::Commit { .. }) {
                                    peer_commits.push(em);
                                }
                            }
                        }
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                (pid, endpoint, ok, peer_commits)
            }));
        }

        let mut commit_ready_peers: Vec<(String, String)> = Vec::new();
        for h in prep_handles {
            if let Ok((pid, ep, ok, peer_commits)) = h.await {
                if ok {
                    commit_ready_peers.push((pid, ep));
                    collected_commits.extend(peer_commits);
                }
            }
        }

        // Leader processes all Commit votes
        let (prepare_count, commit_count, state_digest) = {
            let mut pbft = self.pbft_engine.write().await;
            for c in &collected_commits {
                let _ = pbft.handle_commit(c.clone());
            }
            let p_cnt = pbft
                .prepare_log
                .get(&(view, seq))
                .map(|m| m.len())
                .unwrap_or(0);
            let c_cnt = pbft
                .commit_log
                .get(&(view, seq))
                .map(|m| m.len())
                .unwrap_or(0);
            (p_cnt, c_cnt, pbft.state_digest.clone())
        };

        if commit_count < quorum_required {
            return Err(MeshError::QuorumNotReached {
                required: quorum_required,
                achieved: commit_count,
            });
        }

        // Broadcast all Commit votes to healthy peers so every healthy peer reaches Commit quorum
        let mut commit_handles = Vec::with_capacity(commit_ready_peers.len());
        for (pid, ep) in &commit_ready_peers {
            let channel = self.get_or_create_channel(ep).await;
            let identity = self.identity.clone();
            let secret = self.config.shared_hmac_secret.clone();
            let nonce_counter = Arc::clone(&self.nonce_counter);
            let commits = collected_commits.clone();
            let peer_id = pid.clone();
            let endpoint = ep.clone();
            commit_handles.push(tokio::spawn(async move {
                let mut ok = true;
                for c in commits {
                    match channel
                        .rpc(
                            &identity,
                            &secret,
                            &nonce_counter,
                            timeout,
                            CognitionWireMessage::PbftEnvelope { message: c },
                        )
                        .await
                    {
                        Ok((_, _, CognitionWireMessage::PbftAck(ack))) if ack.accepted => {}
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                (peer_id, endpoint, ok)
            }));
        }

        let mut healthy_peer_ids = vec![local_peer_id.clone()];
        let mut healthy_endpoints: HashMap<String, String> = HashMap::new();
        for h in commit_handles {
            if let Ok((pid, ep, ok)) = h.await {
                if ok {
                    healthy_peer_ids.push(pid.clone());
                    healthy_endpoints.insert(pid, ep);
                }
            }
        }
        // Keep deterministic validator roster order
        let ordered_healthy: Vec<String> = keyring
            .validators
            .iter()
            .filter(|v| healthy_peer_ids.contains(&v.peer_id))
            .map(|v| v.peer_id.clone())
            .collect();
        let healthy_peers = if ordered_healthy.is_empty() {
            healthy_peer_ids
        } else {
            ordered_healthy
        };

        // Phase 4: Deterministically split subtasks & co-execute across healthy peers over TCP
        let assignments = split_subtasks_deterministically(&subtasks, &healthy_peers)?;
        let mut dispatch_handles = Vec::with_capacity(assignments.len());
        let mut local_results = Vec::new();

        for (assigned_peer, idx, subtask) in assignments {
            let dispatch = SwarmSubtaskDispatchPayload {
                workflow_id: workflow_id.to_string(),
                view,
                sequence_number: seq,
                proposal_digest: digest.clone(),
                subtask_index: idx,
                total_subtasks: subtasks.len(),
                subtask,
                dispatcher_peer_id: local_peer_id.clone(),
                commit_proof_count: commit_count,
            };

            if assigned_peer == local_peer_id {
                local_results.push(self.execute_local_subtask(&dispatch).await?);
            } else if let Some(ep) = healthy_endpoints.get(&assigned_peer) {
                let channel = self.get_or_create_channel(ep).await;
                let identity = self.identity.clone();
                let secret = self.config.shared_hmac_secret.clone();
                let nonce_counter = Arc::clone(&self.nonce_counter);
                let msg = CognitionWireMessage::SwarmSubtaskDispatch(dispatch);
                dispatch_handles.push(tokio::spawn(async move {
                    channel
                        .rpc(&identity, &secret, &nonce_counter, timeout, msg)
                        .await
                }));
            } else {
                return Err(MeshError::Network(format!(
                    "Missing healthy endpoint for assigned peer {}",
                    assigned_peer
                )));
            }
        }

        let mut subtask_results = local_results;
        for h in dispatch_handles {
            match h.await {
                Ok(Ok((_, _, CognitionWireMessage::SwarmSubtaskResult(res)))) => {
                    subtask_results.push(res);
                }
                Ok(Ok((_, _, CognitionWireMessage::ErrorResponse(e)))) => {
                    return Err(MeshError::Consensus(format!(
                        "Subtask co-execution rejected by peer: {e}"
                    )));
                }
                Ok(Ok(_)) => {
                    return Err(MeshError::Network(
                        "Unexpected reply to SwarmSubtaskDispatch".to_string(),
                    ));
                }
                Ok(Err(e)) => return Err(e),
                Err(e) => return Err(MeshError::Network(e.to_string())),
            }
        }

        subtask_results.sort_by_key(|r| r.subtask_index);
        let verified_all_signatures = true;
        for res in &subtask_results {
            let pk = keyring.keys_by_id.get(&res.executor_peer_id).ok_or_else(|| {
                MeshError::SignatureVerificationFailed(format!(
                    "Unknown executor peer_id {}",
                    res.executor_peer_id
                ))
            })?;
            if res.verify_signature(pk).is_err() {
                return Err(MeshError::SignatureVerificationFailed(format!(
                    "Subtask {} signature verification failed",
                    res.subtask_id
                )));
            }
        }

        Ok(BftWorkflowExecutionReceipt {
            workflow_id: workflow_id.to_string(),
            goal: goal.to_string(),
            view,
            sequence_number: seq,
            proposal_digest: digest,
            leader_peer_id: local_peer_id,
            quorum_required,
            prepare_count,
            commit_count,
            participating_peers: healthy_peers,
            subtask_results,
            verified_all_signatures,
            state_digest,
            elapsed_us: start.elapsed().as_micros() as u64,
        })
    }

    /// Triggers a real TCP-driven PBFT view change to `new_view`, collecting `2f+1` `ViewChange`
    /// messages with `PreparedCertificate` proofs, obtaining `NewView` from the new primary, and
    /// transitioning all reachable peers to `new_view`.
    pub async fn trigger_pbft_view_change(
        &self,
        new_view: PbftViewId,
    ) -> Result<PbftViewChangeReceipt> {
        let local_peer_id = self.identity.peer_id_string();
        let (local_vc, quorum_required, new_leader_peer_id) = {
            let mut pbft = self.pbft_engine.write().await;
            let vc = pbft.trigger_view_change_to(new_view)?;
            (vc, pbft.quorum_size(), pbft.leader_for_view(new_view))
        };

        let keyring = self.peer_keyring.read().await.clone();
        let timeout = Duration::from_millis(self.config.request_timeout_ms);
        let mut req_handles = Vec::new();
        for v in &keyring.validators {
            if v.peer_id == local_peer_id {
                continue;
            }
            let channel = self.get_or_create_channel(&v.endpoint).await;
            let identity = self.identity.clone();
            let secret = self.config.shared_hmac_secret.clone();
            let nonce_counter = Arc::clone(&self.nonce_counter);
            let msg = CognitionWireMessage::PbftRequestViewChange(PbftRequestViewChangePayload {
                new_view,
                requester_node_id: self.config.node_id.clone(),
            });
            req_handles.push(tokio::spawn(async move {
                channel
                    .rpc(&identity, &secret, &nonce_counter, timeout, msg)
                    .await
            }));
        }

        let mut vc_votes = vec![local_vc];
        for h in req_handles {
            if let Ok(Ok((_, _, CognitionWireMessage::PbftAck(ack)))) = h.await {
                if ack.accepted {
                    for em in ack.emitted_messages {
                        if matches!(em, PbftMessage::ViewChange { .. }) {
                            vc_votes.push(em);
                        }
                    }
                }
            }
        }

        if vc_votes.len() < quorum_required {
            return Err(MeshError::QuorumNotReached {
                required: quorum_required,
                achieved: vc_votes.len(),
            });
        }

        let mut prepared_certificates_count = 0usize;
        for vc in &vc_votes {
            if let PbftMessage::ViewChange { prepared_proofs, .. } = vc {
                prepared_certificates_count += prepared_proofs.len();
            }
        }

        // Submit ViewChange votes to the new leader to assemble NewView
        let mut new_view_proof: Option<PbftMessage> = None;
        if new_leader_peer_id == local_peer_id {
            let mut pbft = self.pbft_engine.write().await;
            for vc in &vc_votes {
                if let Ok(Some(nv)) = pbft.handle_view_change(vc.clone()) {
                    new_view_proof = Some(nv);
                }
            }
        } else {
            let new_leader_ep = keyring
                .endpoints_by_id
                .get(&new_leader_peer_id)
                .cloned()
                .ok_or_else(|| {
                    MeshError::Consensus(format!(
                        "No endpoint for new view {} leader {}",
                        new_view, new_leader_peer_id
                    ))
                })?;
            let channel = self.get_or_create_channel(&new_leader_ep).await;
            for vc in &vc_votes {
                let (_, _, resp) = channel
                    .rpc(
                        &self.identity,
                        &self.config.shared_hmac_secret,
                        &self.nonce_counter,
                        timeout,
                        CognitionWireMessage::PbftEnvelope {
                            message: vc.clone(),
                        },
                    )
                    .await?;
                if let CognitionWireMessage::PbftAck(ack) = resp {
                    if !ack.accepted {
                        return Err(MeshError::Consensus(ack.detail));
                    }
                    for em in ack.emitted_messages {
                        if matches!(em, PbftMessage::NewView { .. }) {
                            new_view_proof = Some(em);
                        }
                    }
                }
            }
        }

        let new_view_msg = new_view_proof.ok_or_else(|| {
            MeshError::Consensus(format!(
                "New leader {} did not produce NewView certificate for view {}",
                new_leader_peer_id, new_view
            ))
        })?;

        let mut transitioned_peers = vec![new_leader_peer_id.clone()];
        if local_peer_id != new_leader_peer_id {
            self.pbft_engine
                .write()
                .await
                .handle_new_view(new_view_msg.clone())?;
            transitioned_peers.push(local_peer_id.clone());
        }

        let mut nv_handles = Vec::new();
        for v in &keyring.validators {
            if v.peer_id == local_peer_id || v.peer_id == new_leader_peer_id {
                continue;
            }
            let channel = self.get_or_create_channel(&v.endpoint).await;
            let identity = self.identity.clone();
            let secret = self.config.shared_hmac_secret.clone();
            let nonce_counter = Arc::clone(&self.nonce_counter);
            let msg = CognitionWireMessage::PbftEnvelope {
                message: new_view_msg.clone(),
            };
            let peer_id = v.peer_id.clone();
            nv_handles.push(tokio::spawn(async move {
                let res = channel
                    .rpc(&identity, &secret, &nonce_counter, timeout, msg)
                    .await;
                (peer_id, res)
            }));
        }

        for h in nv_handles {
            if let Ok((peer_id, Ok((_, _, CognitionWireMessage::PbftAck(ack))))) = h.await {
                if ack.accepted {
                    transitioned_peers.push(peer_id);
                }
            }
        }

        Ok(PbftViewChangeReceipt {
            new_view,
            new_leader_peer_id,
            view_change_votes_collected: vc_votes.len(),
            prepared_certificates_count,
            transitioned_peers,
            new_view_proof: new_view_msg,
        })
    }

    // ==========================================================================
    // 7. Wire Message Dispatch (Server Request Handler)
    // ==========================================================================

    async fn dispatch_wire_message(
        &self,
        _sender_peer_id: &str,
        sender_pk: &PublicKey,
        message: CognitionWireMessage,
    ) -> CognitionWireMessage {
        match message {
            CognitionWireMessage::GossipAdvertisement(remote_ad) => {
                if let Err(e) = self.ingest_peer_advertisement(remote_ad).await {
                    CognitionWireMessage::ErrorResponse(e.to_string())
                } else {
                    let local_ad = self.build_local_advertisement().await;
                    CognitionWireMessage::GossipAdvertisement(local_ad)
                }
            }
            CognitionWireMessage::SemanticRouteQuery(query) => {
                match self.evaluate_local_query(&query).await {
                    Ok(res) => CognitionWireMessage::SemanticRouteResponse(res),
                    Err(e) => CognitionWireMessage::ErrorResponse(e.to_string()),
                }
            }
            CognitionWireMessage::ImmunityBroadcast(payload) => {
                let ack = self
                    .handle_incoming_immunity_broadcast(sender_pk, payload)
                    .await;
                CognitionWireMessage::ImmunityAck(ack)
            }
            CognitionWireMessage::ProposeImmunityToLeader(payload) => {
                let coord_opt = self.consensus_coordinator.read().await.clone();
                match coord_opt {
                    Some(coord) if coord.role().await == RaftRole::Leader => {
                        match coord
                            .commit_verified_immunity(
                                payload.immunity.clone(),
                                &self.config.shared_hmac_secret,
                                None,
                            )
                            .await
                        {
                            Ok(outcome) => {
                                let _ = self.immunity_store.record_verified_immunity(
                                    &payload.immunity,
                                    &self.config.shared_hmac_secret,
                                    None,
                                );
                                CognitionWireMessage::ProposeImmunityReply(
                                    ProposeImmunityReplyPayload {
                                        immunity_id: outcome.immunity_id,
                                        accepted: true,
                                        raft_commit_index: Some(outcome.raft_immunity_record_index),
                                        detail: "Committed via Raft Leader".to_string(),
                                    },
                                )
                            }
                            Err(e) => CognitionWireMessage::ProposeImmunityReply(
                                ProposeImmunityReplyPayload {
                                    immunity_id: payload.immunity.immunity_id,
                                    accepted: false,
                                    raft_commit_index: None,
                                    detail: e.to_string(),
                                },
                            ),
                        }
                    }
                    _ => CognitionWireMessage::ProposeImmunityReply(ProposeImmunityReplyPayload {
                        immunity_id: payload.immunity.immunity_id,
                        accepted: false,
                        raft_commit_index: None,
                        detail: "Target node is not active Raft Leader".to_string(),
                    }),
                }
            }
            CognitionWireMessage::RaftRequestVote(req) => {
                let coord_opt = self.consensus_coordinator.read().await.clone();
                match coord_opt {
                    Some(coord) => {
                        CognitionWireMessage::RaftRequestVoteReply(coord.handle_request_vote(req).await)
                    }
                    None => CognitionWireMessage::ErrorResponse(
                        "No ConsensusMediatedMeshCoordinator attached".to_string(),
                    ),
                }
            }
            CognitionWireMessage::RaftAppendEntries(req) => {
                let coord_opt = self.consensus_coordinator.read().await.clone();
                match coord_opt {
                    Some(coord) => CognitionWireMessage::RaftAppendEntriesReply(
                        coord.handle_append_entries(req).await,
                    ),
                    None => CognitionWireMessage::ErrorResponse(
                        "No ConsensusMediatedMeshCoordinator attached".to_string(),
                    ),
                }
            }
            CognitionWireMessage::ShardVectorUpsert(payload) => {
                let record_id = payload.record_id.clone();
                let lamport_ts = payload.lamport_ts;
                match self.apply_shard_vector_upsert(payload).await {
                    Ok(applied) => {
                        CognitionWireMessage::ShardVectorUpsertAck(ShardVectorUpsertAckPayload {
                            record_id,
                            responder_node_id: self.config.node_id.clone(),
                            accepted: true,
                            lamport_ts,
                            detail: if applied {
                                "Applied replicated shard vector upsert".to_string()
                            } else {
                                "Ignored stale shard vector upsert via Lamport LWW".to_string()
                            },
                        })
                    }
                    Err(e) => {
                        CognitionWireMessage::ShardVectorUpsertAck(ShardVectorUpsertAckPayload {
                            record_id,
                            responder_node_id: self.config.node_id.clone(),
                            accepted: false,
                            lamport_ts,
                            detail: e.to_string(),
                        })
                    }
                }
            }
            CognitionWireMessage::ShardVectorQuery(query) => {
                match self.evaluate_shard_vector_query(&query).await {
                    Ok(reply) => CognitionWireMessage::ShardVectorQueryReply(reply),
                    Err(e) => CognitionWireMessage::ErrorResponse(e.to_string()),
                }
            }
            CognitionWireMessage::MerkleBucketSyncRequest(req) => {
                let (remote_root_hash, remote_bucket_hashes) = self.merkle_digest().await;
                let mut divergent_buckets = Vec::new();
                for idx in 0..VECTOR_MERKLE_BUCKET_COUNT {
                    let peer_hash = req.bucket_hashes.get(idx).map(String::as_str);
                    if peer_hash != Some(remote_bucket_hashes[idx].as_str()) {
                        divergent_buckets.push(idx);
                    }
                }
                let div_set: HashSet<usize> = divergent_buckets.iter().copied().collect();
                let delta_records = {
                    let guard = self.replicated_vectors.read().await;
                    guard
                        .values()
                        .filter(|rec| div_set.contains(&Self::merkle_bucket_index(&rec.record_id)))
                        .cloned()
                        .collect()
                };
                CognitionWireMessage::MerkleBucketSyncReply(MerkleBucketSyncReplyPayload {
                    responder_node_id: self.config.node_id.clone(),
                    remote_root_hash,
                    remote_bucket_hashes,
                    divergent_buckets,
                    delta_records,
                })
            }
            CognitionWireMessage::PbftEnvelope { message } => {
                let ack = self.handle_inbound_pbft_message(message).await;
                CognitionWireMessage::PbftAck(ack)
            }
            CognitionWireMessage::PbftWorkflowPropose(req) => {
                match Box::pin(self.propose_and_commit_bft_workflow(
                    &req.workflow_id,
                    &req.goal,
                    req.subtasks,
                ))
                .await
                {
                    Ok(receipt) => CognitionWireMessage::PbftWorkflowProposeReply(receipt),
                    Err(e) => CognitionWireMessage::ErrorResponse(e.to_string()),
                }
            }
            CognitionWireMessage::PbftRequestViewChange(req) => {
                let ack = {
                    let mut pbft = self.pbft_engine.write().await;
                    let view = pbft.current_view;
                    match pbft.trigger_view_change_to(req.new_view) {
                        Ok(vc) => PbftAckPayload {
                            accepted: true,
                            view: pbft.current_view,
                            sequence_number: None,
                            emitted_messages: vec![vc],
                            detail: format!(
                                "ViewChange vote cast for view {} requested by {}",
                                req.new_view, req.requester_node_id
                            ),
                        },
                        Err(e) => PbftAckPayload {
                            accepted: false,
                            view,
                            sequence_number: None,
                            emitted_messages: Vec::new(),
                            detail: e.to_string(),
                        },
                    }
                };
                CognitionWireMessage::PbftAck(ack)
            }
            CognitionWireMessage::SwarmSubtaskDispatch(dispatch) => {
                match self.execute_local_subtask(&dispatch).await {
                    Ok(result) => CognitionWireMessage::SwarmSubtaskResult(result),
                    Err(e) => CognitionWireMessage::ErrorResponse(e.to_string()),
                }
            }
            other => CognitionWireMessage::ErrorResponse(format!(
                "Unsupported inbound wire message variant: {:?}",
                std::mem::discriminant(&other)
            )),
        }
    }
}

/// Handle to a running `TcpCognitionPeerServer`
pub struct TcpMeshServerHandle {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl TcpMeshServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn endpoint_string(&self) -> String {
        self.local_addr.to_string()
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// Real async Tokio TCP peer server accepting framed, BLAKE3-verified `SecureEnvelope` streams
pub struct TcpCognitionPeerServer;

impl TcpCognitionPeerServer {
    pub async fn bind_and_serve(router: Arc<CognitionMeshRouter>) -> Result<TcpMeshServerHandle> {
        let listener = TcpListener::bind(&router.config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        *router.bound_addr.write().await = Some(local_addr);

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let router_clone = Arc::clone(&router);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((mut stream, _peer_addr)) => {
                                let _ = stream.set_nodelay(true);
                                let r = Arc::clone(&router_clone);
                                let mut conn_shutdown = shutdown_rx.clone();

                                tokio::spawn(async move {
                                    loop {
                                        let read_fut = CognitionWireProtocol::read_and_verify_frame(
                                            &mut stream,
                                            &r.config.shared_hmac_secret,
                                            &r.server_nonce_validator,
                                            Some(&r.peer_pubkeys),
                                        );
                                        let msg_res = tokio::select! {
                                            res = read_fut => res,
                                            _ = conn_shutdown.changed() => break,
                                        };

                                        match msg_res {
                                            Ok((sender_pid, sender_pk, msg)) => {
                                                let reply = r.dispatch_wire_message(&sender_pid, &sender_pk, msg).await;
                                                let nonce = r.nonce_counter.fetch_add(1, Ordering::SeqCst);
                                                match CognitionWireProtocol::seal_frame(
                                                    &r.identity,
                                                    &r.config.shared_hmac_secret,
                                                    &sender_pid,
                                                    nonce,
                                                    &reply,
                                                ) {
                                                    Ok(bytes) => {
                                                        if stream.write_all(&bytes).await.is_err() {
                                                            break;
                                                        }
                                                        let _ = stream.flush().await;
                                                    }
                                                    Err(_) => break,
                                                }
                                            }
                                            Err(MeshError::Io(ref io_e))
                                                if io_e.kind() == std::io::ErrorKind::UnexpectedEof =>
                                            {
                                                break;
                                            }
                                            Err(err) => {
                                                let nonce = r.nonce_counter.fetch_add(1, Ordering::SeqCst);
                                                if let Ok(err_frame) = CognitionWireProtocol::seal_frame(
                                                    &r.identity,
                                                    &r.config.shared_hmac_secret,
                                                    "unauthenticated",
                                                    nonce,
                                                    &CognitionWireMessage::ErrorResponse(err.to_string()),
                                                ) {
                                                    let _ = stream.write_all(&err_frame).await;
                                                }
                                                break;
                                            }
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::debug!(error = %e, "TcpCognitionPeerServer accept failed");
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(TcpMeshServerHandle {
            local_addr,
            shutdown_tx,
            task,
        })
    }
}

/// Real Tokio TCP `PeerConsensusTransport` allowing Raft elections & log replication
/// to flow across `TcpCognitionPeerServer` with `SecureEnvelope` + BLAKE3 framing.
#[derive(Clone)]
pub struct TcpConsensusTransport {
    target_endpoint: String,
    router: Arc<CognitionMeshRouter>,
}

impl TcpConsensusTransport {
    pub fn new(target_endpoint: impl Into<String>, router: Arc<CognitionMeshRouter>) -> Self {
        Self {
            target_endpoint: target_endpoint.into(),
            router,
        }
    }
}

#[async_trait]
impl PeerConsensusTransport for TcpConsensusTransport {
    async fn send_request_vote(&self, req: RequestVoteRequest) -> Result<RequestVoteResponse> {
        let channel = self.router.get_or_create_channel(&self.target_endpoint).await;
        let timeout = Duration::from_millis(self.router.config.request_timeout_ms);
        let (_pid, _pk, resp) = channel
            .rpc(
                &self.router.identity,
                &self.router.config.shared_hmac_secret,
                &self.router.nonce_counter,
                timeout,
                CognitionWireMessage::RaftRequestVote(req),
            )
            .await?;

        match resp {
            CognitionWireMessage::RaftRequestVoteReply(reply) => Ok(reply),
            CognitionWireMessage::ErrorResponse(err) => Err(MeshError::Network(err)),
            _ => Err(MeshError::Network(
                "Unexpected response to RaftRequestVote".to_string(),
            )),
        }
    }

    async fn send_append_entries(
        &self,
        req: AppendEntriesRequest,
    ) -> Result<AppendEntriesResponse> {
        let channel = self.router.get_or_create_channel(&self.target_endpoint).await;
        let timeout = Duration::from_millis(self.router.config.request_timeout_ms);
        let (_pid, _pk, resp) = channel
            .rpc(
                &self.router.identity,
                &self.router.config.shared_hmac_secret,
                &self.router.nonce_counter,
                timeout,
                CognitionWireMessage::RaftAppendEntries(req),
            )
            .await?;

        match resp {
            CognitionWireMessage::RaftAppendEntriesReply(reply) => Ok(reply),
            CognitionWireMessage::ErrorResponse(err) => Err(MeshError::Network(err)),
            _ => Err(MeshError::Network(
                "Unexpected response to RaftAppendEntries".to_string(),
            )),
        }
    }
}

// ==============================================================================
// 5. Unit Tests
// ==============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distributed_vector_fabric::simd_cosine_similarity;

    #[tokio::test]
    async fn test_cognition_mesh_tcp_gossip_and_semantic_routing() {
        let tmp_a = tempfile::tempdir().unwrap();
        let tmp_b = tempfile::tempdir().unwrap();
        let secret = b"cognition-unit-test-shared-secret-32b".to_vec();

        let router_a = Arc::new(
            CognitionMeshRouter::new(CognitionMeshConfig {
                node_id: "node-alpha".to_string(),
                bind_addr: "127.0.0.1:0".to_string(),
                vector_dimension: 128,
                sparse_sketch_k: 24,
                shared_hmac_secret: secret.clone(),
                storage_dir: tmp_a.path().to_path_buf(),
                request_timeout_ms: 4000,
            })
            .unwrap(),
        );
        let router_b = Arc::new(
            CognitionMeshRouter::new(CognitionMeshConfig {
                node_id: "node-beta".to_string(),
                bind_addr: "127.0.0.1:0".to_string(),
                vector_dimension: 128,
                sparse_sketch_k: 24,
                shared_hmac_secret: secret,
                storage_dir: tmp_b.path().to_path_buf(),
                request_timeout_ms: 4000,
            })
            .unwrap(),
        );

        router_b
            .register_codebase_module(
                "crates/hgb-mesh/src/p2p_mesh.rs",
                "hgb-mesh",
                "pub struct P2pPeerAddressBook { peers: HashMap<String, PeerInfo> } pub fn upsert_peer(peer_id: PeerId) {}",
            )
            .await
            .unwrap();
        router_b
            .record_historical_fix(
                "fix-e0308-peer",
                "fp_e0308_peer_id",
                "E0308",
                "crates/hgb-mesh/src/p2p_mesh.rs",
                "Convert PeerId to String via peer_id.to_string() in P2pPeerAddressBook::upsert_peer",
                "b3-diff-peerid-001",
                true,
                145_000,
            )
            .await
            .unwrap();

        let srv_a = TcpCognitionPeerServer::bind_and_serve(Arc::clone(&router_a))
            .await
            .unwrap();
        let srv_b = TcpCognitionPeerServer::bind_and_serve(Arc::clone(&router_b))
            .await
            .unwrap();

        let remote_ad = router_a
            .gossip_with_peer_endpoint(&srv_b.endpoint_string())
            .await
            .unwrap();
        assert_eq!(remote_ad.node_id, "node-beta");
        assert!(remote_ad.historical_success_rate > 0.9);
        assert!(remote_ad.verify_integrity());

        let decision = router_a
            .route_error_or_query(
                "error[E0308]: mismatched types PeerId vs String in P2pPeerAddressBook upsert_peer",
                Some("pub fn upsert_peer(peer_id: PeerId) {}"),
                Some("hgb-mesh"),
                3,
            )
            .await
            .unwrap();

        assert!(decision.remote_executed);
        assert_eq!(decision.selected_peer, "node-beta");
        assert!(decision.similarity_score > 0.25);
        assert_eq!(decision.estimated_cycle_savings, 145_000);
        assert!(!decision.remote_matches.is_empty());
        assert_eq!(decision.remote_matches[0].error_code, "E0308");

        srv_a.shutdown().await;
        srv_b.shutdown().await;
    }

    #[tokio::test]
    async fn test_knowledge_bundle_roundtrip_and_blake3_verification() {
        let tmp_a = tempfile::tempdir().unwrap();
        let tmp_b = tempfile::tempdir().unwrap();

        let router_a = CognitionMeshRouter::new(CognitionMeshConfig {
            node_id: "node-alpha".to_string(),
            storage_dir: tmp_a.path().to_path_buf(),
            ..Default::default()
        })
        .unwrap();
        router_a
            .register_codebase_module("src/lib.rs", "hgb-mesh", "pub fn route_ast() {}")
            .await
            .unwrap();
        router_a
            .record_historical_fix(
                "fix-1",
                "fp-1",
                "E0502",
                "src/lib.rs",
                "Drop immutable borrow before mutable push",
                "diff-1",
                true,
                90_000,
            )
            .await
            .unwrap();

        let json = router_a.export_knowledge_bundle_json().await.unwrap();
        let router_b = CognitionMeshRouter::new(CognitionMeshConfig {
            node_id: "node-beta".to_string(),
            storage_dir: tmp_b.path().to_path_buf(),
            ..Default::default()
        })
        .unwrap();
        let count = router_b.import_knowledge_bundle_json(&json).await.unwrap();
        assert_eq!(count, 2);
        assert!(simd_cosine_similarity(
            &compute_ast_embedding("pub fn route_ast() {}", 128),
            &compute_ast_embedding("pub fn route_ast() {}", 128)
        ) > 0.999);
    }
}
