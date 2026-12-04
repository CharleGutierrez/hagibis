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
use crate::distributed_raft_state_machine::RaftRole;
use crate::distributed_vector_fabric::{
    blake3_hash, to_hex_string, DistanceMetric, LanceDbShard, MeshNodeInfo,
    MeshVectorShardRouter, QuantizedAstEmbedding, SearchQuery,
};
use crate::error::{MeshError, Result};
use crate::quorum_circuit_breaker::{
    BuilderConfigPatch, CircuitBreakerState, FailureModeKind, ImmunitySignature, PeerEndorsement,
    PreemptiveBuilderPatchStore, QuorumCircuitBreaker,
};
use crate::secure_transport::{NodeIdentity, NonceValidator, SecureEnvelope, SwarmChannelType};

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
            shared_hmac_secret: b"hagibis-cognition-mesh-default-32b".to_vec(),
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposeImmunityReplyPayload {
    pub immunity_id: String,
    pub accepted: bool,
    pub raft_commit_index: Option<u64>,
    pub detail: String,
}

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
    ErrorResponse(String),
}

impl CognitionWireMessage {
    fn channel_type(&self) -> SwarmChannelType {
        match self {
            Self::GossipAdvertisement(_) => SwarmChannelType::TelemetryBroadcast,
            Self::SemanticRouteQuery(_) | Self::SemanticRouteResponse(_) => {
                SwarmChannelType::DirectRpc
            }
            Self::ImmunityBroadcast(_)
            | Self::ImmunityAck(_)
            | Self::ProposeImmunityToLeader(_)
            | Self::ProposeImmunityReply(_) => SwarmChannelType::TaskGossip,
            Self::RaftRequestVote(_)
            | Self::RaftRequestVoteReply(_)
            | Self::RaftAppendEntries(_)
            | Self::RaftAppendEntriesReply(_) => SwarmChannelType::RaftConsensus,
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
        })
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
