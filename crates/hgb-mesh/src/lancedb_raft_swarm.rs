//! # Distributed Swarm Vector Consensus over LanceDB Snapshots (`lancedb_raft_swarm`)
//!
//! Real, zero-mock Raft consensus (`RequestVote`, `AppendEntries`, log compaction, and chunked
//! `InstallSnapshot` RPCs) executing over length-prefixed, BLAKE3-verified async Tokio TCP
//! frames and persisting committed learned AST optimization embeddings directly into on-disk
//! `hgb_storage::lancedb_vector_engine::LanceDbVectorEngine` datasets.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hgb_storage::lancedb_vector_engine::{
    DistanceMetric, LanceDatasetSnapshotBundle, LanceDbVectorEngine, SearchQuery, VectorRecord,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex as TokioMutex, RwLock as TokioRwLock};

use crate::cognition_mesh::{compute_ast_embedding, DEFAULT_COGNITION_VECTOR_DIM};
use crate::distributed_raft_state_machine::{
    AppendEntriesRequest, AppendEntriesResponse, DistributedLogEntry, ElectionStepResult,
    InstallSnapshotRequest, InstallSnapshotResponse, MeshConsensusState, RaftCommand, RaftNode,
    RaftRole, RequestVoteRequest, RequestVoteResponse,
};
use crate::error::{MeshError, Result};

/// Wire frame magic header ("HGLR" = Hagibis LanceDB Raft Swarm)
pub const LANCE_RAFT_WIRE_MAGIC: [u8; 4] = *b"HGLR";

/// Maximum framed payload size accepted by `LanceDbRaftSwarmNode` TCP listeners (32 MiB)
pub const MAX_SWARM_WIRE_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// Default snapshot chunk byte size used during chunked TCP `InstallSnapshot` transfers
pub const DEFAULT_SNAPSHOT_CHUNK_BYTES: usize = 64 * 1024;

#[inline]
fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Configuration for a `LanceDbRaftSwarmNode`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanceDbRaftSwarmConfig {
    pub node_id: String,
    pub bind_addr: String,
    pub lancedb_dir: PathBuf,
    pub vector_dimension: usize,
    pub distance_metric: DistanceMetric,
    /// Optional initial mapping of `peer_node_id -> tcp_endpoint`
    pub peers: HashMap<String, String>,
    /// Byte size per chunk when transmitting `InstallSnapshotRequest` RPCs
    pub snapshot_chunk_bytes: usize,
    /// Optional automatic log compaction threshold (0 = manual compaction only)
    pub auto_compact_threshold: usize,
    /// TCP connect & RPC timeout in milliseconds
    pub rpc_timeout_ms: u64,
    /// Raft election timeout threshold in logical ticks
    pub election_timeout_ticks: u64,
}

impl Default for LanceDbRaftSwarmConfig {
    fn default() -> Self {
        Self {
            node_id: format!("swarm-node-{}", &uuid::Uuid::new_v4().to_string()[..8]),
            bind_addr: "127.0.0.1:0".to_string(),
            lancedb_dir: PathBuf::from(".hgb/lancedb_raft_swarm"),
            vector_dimension: DEFAULT_COGNITION_VECTOR_DIM,
            distance_metric: DistanceMetric::Cosine,
            peers: HashMap::new(),
            snapshot_chunk_bytes: DEFAULT_SNAPSHOT_CHUNK_BYTES,
            auto_compact_threshold: 0,
            rpc_timeout_ms: 5000,
            election_timeout_ticks: RaftNode::DEFAULT_ELECTION_TIMEOUT_TICKS,
        }
    }
}

/// Learned AST optimization path proposal submitted to Raft quorum consensus
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AstOptimizationProposal {
    pub path_id: String,
    pub ast_pattern: String,
    pub optimization_pass: String,
    pub speedup_ratio: f64,
    /// Optional precomputed embedding; when `None`, computed deterministically via `compute_ast_embedding`
    pub embedding: Option<Vec<f32>>,
    pub partition: String,
    pub source_node_id: Option<String>,
    pub timestamp_ms: Option<u64>,
}

/// Quorum commit receipt returned once an `AstOptimizationProposal` is replicated & written to LanceDB
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AstOptimizationCommitReceipt {
    pub path_id: String,
    pub log_index: u64,
    pub term: u64,
    pub leader_id: String,
    pub committed_peers: Vec<String>,
    pub quorum_required: usize,
    pub lancedb_record_count: usize,
}

/// Semantic vector search query executed against a node's live `LanceDbVectorEngine`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AstVectorQueryRequest {
    pub query_text: Option<String>,
    pub query_vector: Option<Vec<f32>>,
    pub top_k: usize,
    pub partition: Option<String>,
    pub filter: Option<String>,
    pub metric: Option<DistanceMetric>,
    pub hybrid_alpha: Option<f32>,
}

/// Semantic k-NN search hit returned from `LanceDbVectorEngine`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AstVectorHit {
    pub path_id: String,
    pub score: f32,
    pub vector_score: f32,
    pub lexical_score: f32,
    pub distance: f32,
    pub ast_pattern: String,
    pub optimization_pass: String,
    pub speedup_ratio: f64,
    pub source_node_id: String,
    pub partition: String,
    pub timestamp_ms: u64,
}

/// Live consensus & LanceDB status snapshot of a `LanceDbRaftSwarmNode`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SwarmNodeStatus {
    pub node_id: String,
    pub bind_addr: String,
    pub role: RaftRole,
    pub current_term: u64,
    pub current_leader: Option<String>,
    pub commit_index: u64,
    pub last_applied: u64,
    pub last_included_index: u64,
    pub last_included_term: u64,
    pub log_len: usize,
    pub lancedb_record_count: usize,
    pub lancedb_manifest_version: u64,
    pub peers: Vec<String>,
}

/// Length-prefixed TCP RPC request variants for `LanceDbRaftSwarmNode`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SwarmRpcRequest {
    RequestVote(RequestVoteRequest),
    AppendEntries(AppendEntriesRequest),
    InstallSnapshot(InstallSnapshotRequest),
    ProposeAstOptimization(AstOptimizationProposal),
    QueryAstVectors(AstVectorQueryRequest),
    GetStatus,
}

/// Length-prefixed TCP RPC response variants for `LanceDbRaftSwarmNode`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SwarmRpcResponse {
    RequestVoteReply(RequestVoteResponse),
    AppendEntriesReply(AppendEntriesResponse),
    InstallSnapshotReply(InstallSnapshotResponse),
    ProposeAstOptimizationReply(std::result::Result<AstOptimizationCommitReceipt, String>),
    QueryAstVectorsReply(std::result::Result<Vec<AstVectorHit>, String>),
    StatusReply(SwarmNodeStatus),
    Error(String),
}

fn seal_swarm_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(msg)
        .map_err(|e| MeshError::Serialization(format!("Serialize swarm RPC frame: {e}")))?;
    if payload.len() > MAX_SWARM_WIRE_FRAME_BYTES {
        return Err(MeshError::Network(format!(
            "Swarm wire frame exceeds limit: {} > {}",
            payload.len(),
            MAX_SWARM_WIRE_FRAME_BYTES
        )));
    }
    let checksum = blake3::hash(&payload);
    let mut framed = Vec::with_capacity(40 + payload.len());
    framed.extend_from_slice(&LANCE_RAFT_WIRE_MAGIC);
    framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(checksum.as_bytes());
    framed.extend_from_slice(&payload);
    Ok(framed)
}

async fn read_swarm_frame<R: AsyncReadExt + Unpin, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<T> {
    let mut header = [0u8; 40];
    reader.read_exact(&mut header).await?;
    if header[0..4] != LANCE_RAFT_WIRE_MAGIC {
        return Err(MeshError::Network(
            "Invalid LanceDB Raft swarm wire frame magic".to_string(),
        ));
    }
    let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len == 0 || len > MAX_SWARM_WIRE_FRAME_BYTES {
        return Err(MeshError::Network(format!(
            "Invalid LanceDB Raft swarm wire frame length: {len}"
        )));
    }
    let mut expected_b3 = [0u8; 32];
    expected_b3.copy_from_slice(&header[8..40]);

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    let actual_b3 = blake3::hash(&payload);
    if actual_b3.as_bytes() != &expected_b3 {
        return Err(MeshError::CheckpointHashMismatch {
            expected: expected_b3.iter().map(|b| format!("{b:02x}")).collect(),
            actual: actual_b3.to_hex().to_string(),
        });
    }

    serde_json::from_slice(&payload)
        .map_err(|e| MeshError::Serialization(format!("Decode swarm RPC frame: {e}")))
}

struct SwarmTcpClientChannel {
    endpoint: String,
    stream: TokioMutex<Option<TcpStream>>,
}

impl SwarmTcpClientChannel {
    fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            stream: TokioMutex::new(None),
        }
    }

    async fn rpc(&self, req: &SwarmRpcRequest, timeout: Duration) -> Result<SwarmRpcResponse> {
        let mut guard = self.stream.lock().await;
        let framed = seal_swarm_frame(req)?;
        let mut last_err: Option<MeshError> = None;

        for attempt in 0..2 {
            if guard.is_none() {
                let conn = tokio::time::timeout(timeout, TcpStream::connect(&self.endpoint))
                    .await
                    .map_err(|_| {
                        MeshError::Network(format!("TCP connect timeout to {}", self.endpoint))
                    })?
                    .map_err(MeshError::Io)?;
                let _ = conn.set_nodelay(true);
                *guard = Some(conn);
            }

            let stream = guard.as_mut().expect("TCP stream initialized");
            let res = tokio::time::timeout(timeout, async {
                stream.write_all(&framed).await?;
                stream.flush().await?;
                read_swarm_frame::<TcpStream, SwarmRpcResponse>(stream).await
            })
            .await;

            match res {
                Ok(Ok(reply)) => return Ok(reply),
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

fn vector_record_from_ast_entry(
    entry: &DistributedLogEntry,
    expected_dim: usize,
) -> Option<VectorRecord> {
    if let RaftCommand::UpsertAstOptimizationVector {
        path_id,
        ast_pattern,
        optimization_pass,
        speedup_ratio,
        embedding,
        partition,
        source_node_id,
        timestamp_ms,
    } = &entry.command
    {
        let dense_vec = if embedding.len() == expected_dim {
            embedding.clone()
        } else {
            compute_ast_embedding(&format!("{optimization_pass} {ast_pattern}"), expected_dim)
        };
        let text = format!("{optimization_pass} {ast_pattern} {path_id}");
        let metadata = serde_json::json!({
            "path_id": path_id,
            "ast_pattern": ast_pattern,
            "optimization_pass": optimization_pass,
            "speedup_ratio": speedup_ratio,
            "source_node_id": source_node_id,
            "raft_index": entry.index,
            "raft_term": entry.term,
        });
        Some(
            VectorRecord::new(path_id.clone(), dense_vec)
                .with_text(text)
                .with_partition(partition.clone())
                .with_timestamp(*timestamp_ms)
                .with_metadata(metadata),
        )
    } else {
        None
    }
}

/// Real async Tokio TCP Raft consensus + disk `LanceDbVectorEngine` swarm node.
pub struct LanceDbRaftSwarmNode {
    config: LanceDbRaftSwarmConfig,
    local_addr: SocketAddr,
    raft: Arc<TokioMutex<RaftNode>>,
    lancedb: Arc<LanceDbVectorEngine>,
    peer_endpoints: Arc<TokioRwLock<HashMap<String, String>>>,
    peer_channels: Arc<TokioRwLock<HashMap<String, Arc<SwarmTcpClientChannel>>>>,
    cached_snapshot: Arc<TokioMutex<Option<(u64, Vec<u8>)>>>,
    shutdown_tx: watch::Sender<bool>,
    server_task: Arc<TokioMutex<Option<tokio::task::JoinHandle<()>>>>,
}

impl LanceDbRaftSwarmNode {
    /// Initializes on-disk `LanceDbVectorEngine`, wires Raft apply/restore callbacks,
    /// and binds the real async Tokio TCP RPC server.
    pub async fn start(config: LanceDbRaftSwarmConfig) -> Result<Arc<Self>> {
        if config.vector_dimension == 0 {
            return Err(MeshError::InvalidState(
                "vector_dimension must be greater than zero".to_string(),
            ));
        }

        let lancedb = Arc::new(
            LanceDbVectorEngine::open_or_create(
                &config.lancedb_dir,
                config.vector_dimension,
                config.distance_metric,
            )
            .map_err(|e| MeshError::InvalidState(format!("Open LanceDbVectorEngine failed: {e}")))?,
        );

        let initial_peers: Vec<String> = config.peers.keys().cloned().collect();
        let mut raft_node = RaftNode::new(&config.node_id, initial_peers);
        raft_node.set_election_timeout_ticks(config.election_timeout_ticks);

        // Synchronous Raft state-machine apply -> disk LanceDB upsert
        let ldb_apply = Arc::clone(&lancedb);
        let dim = config.vector_dimension;
        raft_node.set_command_applied_callback(Arc::new(move |entry| {
            if let Some(rec) = vector_record_from_ast_entry(entry, dim) {
                ldb_apply.upsert(vec![rec]).map(|_| ()).map_err(|e| {
                    MeshError::InvalidState(format!("LanceDB upsert during Raft apply failed: {e}"))
                })?;
            }
            Ok(())
        }));

        // Chunked InstallSnapshot completion -> atomic disk LanceDB restore
        let ldb_restore = Arc::clone(&lancedb);
        raft_node.set_snapshot_restore_callback(Arc::new(move |bundle_bytes| {
            let bundle: LanceDatasetSnapshotBundle = serde_json::from_slice(bundle_bytes)
                .map_err(|e| {
                    MeshError::Serialization(format!("Decode LanceDatasetSnapshotBundle: {e}"))
                })?;
            ldb_restore.install_snapshot_bundle(&bundle).map(|_| ()).map_err(|e| {
                MeshError::InvalidState(format!("LanceDB install_snapshot_bundle failed: {e}"))
            })
        }));

        let listener = TcpListener::bind(&config.bind_addr).await?;
        let local_addr = listener.local_addr()?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let peer_endpoints = Arc::new(TokioRwLock::new(config.peers.clone()));

        let node = Arc::new(Self {
            config,
            local_addr,
            raft: Arc::new(TokioMutex::new(raft_node)),
            lancedb,
            peer_endpoints,
            peer_channels: Arc::new(TokioRwLock::new(HashMap::new())),
            cached_snapshot: Arc::new(TokioMutex::new(None)),
            shutdown_tx,
            server_task: Arc::new(TokioMutex::new(None)),
        });

        let node_for_srv = Arc::clone(&node);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut stream, _addr)) => {
                                let _ = stream.set_nodelay(true);
                                let srv_node = Arc::clone(&node_for_srv);
                                let mut conn_shutdown = shutdown_rx.clone();

                                tokio::spawn(async move {
                                    loop {
                                        let req_res = tokio::select! {
                                            res = read_swarm_frame::<TcpStream, SwarmRpcRequest>(&mut stream) => res,
                                            _ = conn_shutdown.changed() => break,
                                        };
                                        match req_res {
                                            Ok(req) => {
                                                let reply = srv_node.handle_rpc(req).await;
                                                match seal_swarm_frame(&reply) {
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
                                                if let Ok(err_bytes) = seal_swarm_frame(&SwarmRpcResponse::Error(err.to_string())) {
                                                    let _ = stream.write_all(&err_bytes).await;
                                                }
                                                break;
                                            }
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::debug!(error = %e, "LanceDbRaftSwarmNode TCP accept error");
                                break;
                            }
                        }
                    }
                }
            }
        });

        *node.server_task.lock().await = Some(task);
        Ok(node)
    }

    pub fn node_id(&self) -> &str {
        &self.config.node_id
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn endpoint(&self) -> String {
        self.local_addr.to_string()
    }

    pub fn vector_dimension(&self) -> usize {
        self.config.vector_dimension
    }

    pub fn lancedb(&self) -> &Arc<LanceDbVectorEngine> {
        &self.lancedb
    }

    pub fn raft(&self) -> &Arc<TokioMutex<RaftNode>> {
        &self.raft
    }

    /// Registers a peer node ID and its TCP socket endpoint cleanly in both transport and Raft state
    pub async fn register_peer(&self, peer_node_id: impl Into<String>, endpoint: impl Into<String>) {
        let peer_id = peer_node_id.into();
        let ep = endpoint.into();
        if peer_id == self.config.node_id {
            return;
        }
        {
            let mut eps = self.peer_endpoints.write().await;
            eps.insert(peer_id.clone(), ep);
        }
        {
            let mut raft = self.raft.lock().await;
            raft.register_peer(peer_id);
        }
    }

    async fn get_or_create_channel(&self, endpoint: &str) -> Arc<SwarmTcpClientChannel> {
        if let Some(ch) = self.peer_channels.read().await.get(endpoint).cloned() {
            return ch;
        }
        let mut map = self.peer_channels.write().await;
        map.entry(endpoint.to_string())
            .or_insert_with(|| Arc::new(SwarmTcpClientChannel::new(endpoint)))
            .clone()
    }

    async fn send_rpc_to_endpoint(
        &self,
        endpoint: &str,
        req: &SwarmRpcRequest,
    ) -> Result<SwarmRpcResponse> {
        let ch = self.get_or_create_channel(endpoint).await;
        let timeout = Duration::from_millis(self.config.rpc_timeout_ms);
        ch.rpc(req, timeout).await
    }

    async fn handle_rpc(&self, req: SwarmRpcRequest) -> SwarmRpcResponse {
        match req {
            SwarmRpcRequest::RequestVote(rv) => {
                let mut raft = self.raft.lock().await;
                SwarmRpcResponse::RequestVoteReply(raft.handle_request_vote(&rv))
            }
            SwarmRpcRequest::AppendEntries(ae) => {
                let mut raft = self.raft.lock().await;
                SwarmRpcResponse::AppendEntriesReply(raft.handle_append_entries(&ae))
            }
            SwarmRpcRequest::InstallSnapshot(is_req) => {
                let mut raft = self.raft.lock().await;
                SwarmRpcResponse::InstallSnapshotReply(raft.install_snapshot_chunk(is_req))
            }
            SwarmRpcRequest::ProposeAstOptimization(proposal) => {
                let res = self
                    .propose_ast_optimization_as_leader_only(proposal)
                    .await
                    .map_err(|e| e.to_string());
                SwarmRpcResponse::ProposeAstOptimizationReply(res)
            }
            SwarmRpcRequest::QueryAstVectors(q) => {
                let res = self.query_ast_vectors(q).await.map_err(|e| e.to_string());
                SwarmRpcResponse::QueryAstVectorsReply(res)
            }
            SwarmRpcRequest::GetStatus => SwarmRpcResponse::StatusReply(self.status().await),
        }
    }

    /// Returns current Raft + LanceDB status snapshot for this node
    pub async fn status(&self) -> SwarmNodeStatus {
        let raft = self.raft.lock().await;
        let mut peers: Vec<String> = raft.peers.iter().cloned().collect();
        peers.sort();
        SwarmNodeStatus {
            node_id: raft.node_id.clone(),
            bind_addr: self.local_addr.to_string(),
            role: raft.role,
            current_term: raft.current_term,
            current_leader: raft.current_leader.clone(),
            commit_index: raft.commit_index,
            last_applied: raft.last_applied,
            last_included_index: raft.last_included_index,
            last_included_term: raft.last_included_term,
            log_len: raft.log.len(),
            lancedb_record_count: self.lancedb.count(),
            lancedb_manifest_version: self.lancedb.manifest().version,
            peers,
        }
    }

    /// Returns a cloned copy of the replicated Raft `MeshConsensusState`
    pub async fn replicated_state(&self) -> MeshConsensusState {
        self.raft.lock().await.get_replicated_state().clone()
    }

    /// Immediately triggers a real TCP `RequestVote` election round and waits for quorum.
    /// Upon winning leadership, broadcasts an initial heartbeat so followers learn the leader.
    pub async fn elect_leader(&self) -> Result<u64> {
        let step = {
            let mut raft = self.raft.lock().await;
            raft.trigger_election()
        };
        self.finish_election_step(step).await
    }

    /// Advances the logical Raft election timer by 1 tick, running a real TCP election if expired.
    pub async fn step_election_timer_and_maybe_elect(&self) -> Result<Option<u64>> {
        let step = {
            let mut raft = self.raft.lock().await;
            raft.step_election_timer()
        };
        match step {
            ElectionStepResult::Ticked { .. } | ElectionStepResult::LeaderActive { .. } => Ok(None),
            other => Ok(Some(self.finish_election_step(other).await?)),
        }
    }

    async fn finish_election_step(&self, step: ElectionStepResult) -> Result<u64> {
        match step {
            ElectionStepResult::ElectionWon { term, .. } => {
                let _ = self.replicate_to_peers().await;
                Ok(term)
            }
            ElectionStepResult::LeaderActive { term } => Ok(term),
            ElectionStepResult::Ticked { .. } => Err(MeshError::InvalidState(
                "Election timer ticked without triggering election".to_string(),
            )),
            ElectionStepResult::ElectionStarted {
                term,
                vote_request,
                peers,
                ..
            } => {
                let eps = self.peer_endpoints.read().await.clone();
                let mut handles = Vec::with_capacity(peers.len());
                for peer_id in peers {
                    if let Some(ep) = eps.get(&peer_id).cloned() {
                        let ch = self.get_or_create_channel(&ep).await;
                        let req = SwarmRpcRequest::RequestVote(vote_request.clone());
                        let timeout = Duration::from_millis(self.config.rpc_timeout_ms);
                        handles.push(tokio::spawn(async move {
                            let res = ch.rpc(&req, timeout).await;
                            (peer_id, res)
                        }));
                    }
                }

                let mut won = false;
                let (quorum, votes_got) = {
                    let mut raft = self.raft.lock().await;
                    for h in handles {
                        if let Ok((peer_id, Ok(SwarmRpcResponse::RequestVoteReply(resp)))) = h.await
                        {
                            if raft.handle_vote_response(&peer_id, &resp) {
                                won = true;
                            }
                        }
                    }
                    if raft.role == RaftRole::Leader {
                        won = true;
                    }
                    (raft.quorum(), raft.votes_received.len())
                };

                if !won {
                    return Err(MeshError::QuorumNotReached {
                        required: quorum,
                        achieved: votes_got,
                    });
                }

                // Announce leadership immediately over TCP AppendEntries heartbeats
                let _ = self.replicate_to_peers().await;
                Ok(term)
            }
        }
    }

    /// Exports & caches a consistent `LanceDatasetSnapshotBundle` aligned with `raft.last_applied`,
    /// then constructs chunked `InstallSnapshotRequest` frames.
    async fn build_snapshot_chunks_locked(&self, raft: &mut RaftNode) -> Result<Vec<InstallSnapshotRequest>> {
        let target_idx = raft.last_applied;
        let bundle_bytes = {
            let mut cache = self.cached_snapshot.lock().await;
            if let Some((cached_idx, ref bytes)) = *cache {
                if cached_idx == target_idx {
                    bytes.clone()
                } else {
                    let bundle = self.lancedb.export_snapshot_bundle().map_err(|e| {
                        MeshError::InvalidState(format!("LanceDB export_snapshot_bundle failed: {e}"))
                    })?;
                    let encoded = serde_json::to_vec(&bundle).map_err(|e| {
                        MeshError::Serialization(format!("Encode LanceDatasetSnapshotBundle: {e}"))
                    })?;
                    *cache = Some((target_idx, encoded.clone()));
                    encoded
                }
            } else {
                let bundle = self.lancedb.export_snapshot_bundle().map_err(|e| {
                    MeshError::InvalidState(format!("LanceDB export_snapshot_bundle failed: {e}"))
                })?;
                let encoded = serde_json::to_vec(&bundle).map_err(|e| {
                    MeshError::Serialization(format!("Encode LanceDatasetSnapshotBundle: {e}"))
                })?;
                *cache = Some((target_idx, encoded.clone()));
                encoded
            }
        };

        raft.build_install_snapshot_chunks_with_bundle(
            self.config.snapshot_chunk_bytes.max(64),
            Some(bundle_bytes),
        )
    }

    /// Compacts the Raft log up to `last_applied` and exports a verified `LanceDatasetSnapshotBundle`.
    pub async fn compact_and_snapshot(&self) -> Result<(usize, LanceDatasetSnapshotBundle)> {
        let mut raft = self.raft.lock().await;
        let snap = raft.create_snapshot()?;
        let pruned = raft.compact_log(snap.last_included_index)?;
        let bundle = self.lancedb.export_snapshot_bundle().map_err(|e| {
            MeshError::InvalidState(format!("LanceDB export_snapshot_bundle failed: {e}"))
        })?;
        let encoded = serde_json::to_vec(&bundle).map_err(|e| {
            MeshError::Serialization(format!("Encode LanceDatasetSnapshotBundle: {e}"))
        })?;
        *self.cached_snapshot.lock().await = Some((raft.last_applied, encoded));
        Ok((pruned, bundle))
    }

    /// Replicates uncommitted entries, heartbeats, commit notifications, and chunked `InstallSnapshot`
    /// transfers to all registered peers over real Tokio TCP sockets. Returns committed log indices.
    pub async fn replicate_to_peers(&self) -> Result<Vec<u64>> {
        let mut all_committed = Vec::new();
        let eps = self.peer_endpoints.read().await.clone();
        let timeout = Duration::from_millis(self.config.rpc_timeout_ms);

        // Track what leader_commit each peer has already been notified of in this sync cycle
        let mut peer_known_commit: HashMap<String, u64> = HashMap::new();

        for _round in 0..8 {
            enum PeerWork {
                Snapshot(Vec<InstallSnapshotRequest>),
                Append(AppendEntriesRequest),
            }

            let mut work_items: Vec<(String, String, PeerWork)> = Vec::new();
            let (leader_commit_now, leader_last_log) = {
                let mut raft = self.raft.lock().await;
                if raft.role != RaftRole::Leader {
                    return Err(MeshError::NotLeader);
                }
                let l_commit = raft.commit_index;
                let l_last_log = raft.last_log_index();

                let mut peers: Vec<String> = raft.peers.iter().cloned().collect();
                peers.sort();

                let mut cached_chunks: Option<Vec<InstallSnapshotRequest>> = None;

                for peer_id in peers {
                    let Some(ep) = eps.get(&peer_id).cloned() else {
                        continue;
                    };

                    if raft.peer_needs_snapshot(&peer_id) {
                        if cached_chunks.is_none() {
                            cached_chunks = Some(self.build_snapshot_chunks_locked(&mut raft).await?);
                        }
                        if let Some(ref chunks) = cached_chunks {
                            work_items.push((peer_id, ep, PeerWork::Snapshot(chunks.clone())));
                        }
                    } else {
                        let peer_match = *raft.match_index.get(&peer_id).unwrap_or(&0);
                        let peer_commit_notified = *peer_known_commit.get(&peer_id).unwrap_or(&0);
                        let needs_sync = _round == 0
                            || peer_match < l_last_log
                            || peer_commit_notified < l_commit;
                        if needs_sync {
                            if let Some(ae) = raft.build_append_entries_for_peer(&peer_id) {
                                work_items.push((peer_id, ep, PeerWork::Append(ae)));
                            }
                        }
                    }
                }
                (l_commit, l_last_log)
            };
            let _ = leader_last_log;

            if work_items.is_empty() {
                break;
            }

            enum PeerOutcome {
                Snapshot(Result<InstallSnapshotResponse>),
                Append(u64, Result<AppendEntriesResponse>),
            }

            let mut handles = Vec::with_capacity(work_items.len());
            for (peer_id, ep, work) in work_items {
                let ch = self.get_or_create_channel(&ep).await;
                handles.push(tokio::spawn(async move {
                    let outcome = match work {
                        PeerWork::Snapshot(chunks) => {
                            let mut last_resp: Option<InstallSnapshotResponse> = None;
                            let mut err: Option<MeshError> = None;
                            for chunk in chunks {
                                match ch.rpc(&SwarmRpcRequest::InstallSnapshot(chunk), timeout).await {
                                    Ok(SwarmRpcResponse::InstallSnapshotReply(resp)) => {
                                        let ok = resp.success;
                                        let reason = resp.reason.clone();
                                        last_resp = Some(resp);
                                        if !ok {
                                            err = Some(MeshError::Consensus(reason.unwrap_or_else(
                                                || "InstallSnapshot chunk rejected".to_string(),
                                            )));
                                            break;
                                        }
                                    }
                                    Ok(SwarmRpcResponse::Error(e)) => {
                                        err = Some(MeshError::Network(e));
                                        break;
                                    }
                                    Ok(_) => {
                                        err = Some(MeshError::Network(
                                            "Unexpected reply to InstallSnapshot".to_string(),
                                        ));
                                        break;
                                    }
                                    Err(e) => {
                                        err = Some(e);
                                        break;
                                    }
                                }
                            }
                            if let Some(e) = err {
                                PeerOutcome::Snapshot(Err(e))
                            } else {
                                PeerOutcome::Snapshot(last_resp.ok_or_else(|| {
                                    MeshError::Network("Empty InstallSnapshot response".to_string())
                                }))
                            }
                        }
                        PeerWork::Append(ae) => {
                            let sent_commit = ae.leader_commit;
                            let res = match ch.rpc(&SwarmRpcRequest::AppendEntries(ae), timeout).await
                            {
                                Ok(SwarmRpcResponse::AppendEntriesReply(resp)) => Ok(resp),
                                Ok(SwarmRpcResponse::Error(e)) => Err(MeshError::Network(e)),
                                Ok(_) => Err(MeshError::Network(
                                    "Unexpected reply to AppendEntries".to_string(),
                                )),
                                Err(e) => Err(e),
                            };
                            PeerOutcome::Append(sent_commit, res)
                        }
                    };
                    (peer_id, outcome)
                }));
            }

            let mut any_retry_needed = false;
            {
                let mut raft = self.raft.lock().await;
                for h in handles {
                    if let Ok((peer_id, outcome)) = h.await {
                        match outcome {
                            PeerOutcome::Snapshot(Ok(resp)) => {
                                let installed =
                                    raft.handle_install_snapshot_response(&peer_id, &resp)?;
                                if installed {
                                    peer_known_commit.insert(peer_id.clone(), resp.last_included_index);
                                    if resp.last_included_index < raft.last_log_index() {
                                        any_retry_needed = true;
                                    }
                                }
                            }
                            PeerOutcome::Append(sent_commit, Ok(resp)) => {
                                if resp.success {
                                    peer_known_commit.insert(peer_id.clone(), sent_commit);
                                } else {
                                    any_retry_needed = true;
                                }
                                let newly =
                                    raft.handle_append_entries_response(&peer_id, &resp)?;
                                all_committed.extend(newly);
                            }
                            PeerOutcome::Snapshot(Err(_)) | PeerOutcome::Append(_, Err(_)) => {}
                        }
                    }
                }

                if raft.role != RaftRole::Leader {
                    return Err(MeshError::NotLeader);
                }

                // If commit_index advanced this round, ensure reachable peers receive leader_commit
                let new_commit = raft.commit_index;
                if new_commit > leader_commit_now {
                    any_retry_needed = true;
                } else {
                    for peer_id in &raft.peers {
                        if eps.contains_key(peer_id) {
                            let m = *raft.match_index.get(peer_id).unwrap_or(&0);
                            let c = *peer_known_commit.get(peer_id).unwrap_or(&0);
                            if m == raft.last_log_index() && c < new_commit {
                                any_retry_needed = true;
                            }
                        }
                    }
                }
            }

            if !any_retry_needed {
                break;
            }
        }

        Ok(all_committed)
    }

    /// Explicitly synchronizes a single peer (pushing chunked `InstallSnapshot` if behind
    /// `last_included_index` followed by incremental `AppendEntries`), returning the peer's
    /// resulting `match_index`.
    pub async fn sync_peer_with_snapshot(&self, peer_id: &str) -> Result<u64> {
        let ep = self
            .peer_endpoints
            .read()
            .await
            .get(peer_id)
            .cloned()
            .ok_or_else(|| MeshError::NotFound(format!("Unknown peer endpoint for {peer_id}")))?;
        let ch = self.get_or_create_channel(&ep).await;
        let timeout = Duration::from_millis(self.config.rpc_timeout_ms);

        {
            let needs_snap = {
                let raft = self.raft.lock().await;
                if raft.role != RaftRole::Leader {
                    return Err(MeshError::NotLeader);
                }
                raft.peer_needs_snapshot(peer_id)
            };

            if needs_snap {
                let chunks = {
                    let mut raft = self.raft.lock().await;
                    self.build_snapshot_chunks_locked(&mut raft).await?
                };
                let mut last_resp = None;
                for chunk in chunks {
                    match ch.rpc(&SwarmRpcRequest::InstallSnapshot(chunk), timeout).await? {
                        SwarmRpcResponse::InstallSnapshotReply(resp) => {
                            if !resp.success {
                                return Err(MeshError::Consensus(resp.reason.unwrap_or_else(|| {
                                    "InstallSnapshot chunk rejected".to_string()
                                })));
                            }
                            last_resp = Some(resp);
                        }
                        SwarmRpcResponse::Error(e) => return Err(MeshError::Network(e)),
                        _ => {
                            return Err(MeshError::Network(
                                "Unexpected response to InstallSnapshot".to_string(),
                            ))
                        }
                    }
                }
                if let Some(resp) = last_resp {
                    let mut raft = self.raft.lock().await;
                    raft.handle_install_snapshot_response(peer_id, &resp)?;
                }
            }
        }

        // Send incremental AppendEntries if any entries follow the snapshot
        for _ in 0..4 {
            let ae_opt = {
                let raft = self.raft.lock().await;
                let peer_match = *raft.match_index.get(peer_id).unwrap_or(&0);
                if peer_match >= raft.last_log_index() {
                    None
                } else {
                    raft.build_append_entries_for_peer(peer_id)
                }
            };
            let Some(ae) = ae_opt else { break };
            match ch.rpc(&SwarmRpcRequest::AppendEntries(ae), timeout).await? {
                SwarmRpcResponse::AppendEntriesReply(resp) => {
                    let mut raft = self.raft.lock().await;
                    raft.handle_append_entries_response(peer_id, &resp)?;
                    if resp.success && resp.match_index >= raft.last_log_index() {
                        break;
                    }
                }
                SwarmRpcResponse::Error(e) => return Err(MeshError::Network(e)),
                _ => {
                    return Err(MeshError::Network(
                        "Unexpected response to AppendEntries".to_string(),
                    ))
                }
            }
        }

        let raft = self.raft.lock().await;
        Ok(*raft.match_index.get(peer_id).unwrap_or(&0))
    }

    /// Proposes a learned AST optimization path + embedding. If invoked on a follower that
    /// knows the active leader's endpoint, transparently forwards the proposal over TCP to the leader.
    pub async fn propose_ast_optimization(
        &self,
        proposal: AstOptimizationProposal,
    ) -> Result<AstOptimizationCommitReceipt> {
        let (is_leader, known_leader) = {
            let raft = self.raft.lock().await;
            (raft.role == RaftRole::Leader, raft.current_leader.clone())
        };

        if !is_leader {
            let leader_id = known_leader.ok_or(MeshError::NotLeader)?;
            let leader_ep = self
                .peer_endpoints
                .read()
                .await
                .get(&leader_id)
                .cloned()
                .ok_or_else(|| {
                    MeshError::NotFound(format!("No TCP endpoint registered for leader {leader_id}"))
                })?;

            match self
                .send_rpc_to_endpoint(
                    &leader_ep,
                    &SwarmRpcRequest::ProposeAstOptimization(proposal),
                )
                .await?
            {
                SwarmRpcResponse::ProposeAstOptimizationReply(Ok(receipt)) => return Ok(receipt),
                SwarmRpcResponse::ProposeAstOptimizationReply(Err(e)) => {
                    return Err(MeshError::Consensus(e))
                }
                SwarmRpcResponse::Error(e) => return Err(MeshError::Network(e)),
                _ => {
                    return Err(MeshError::Network(
                        "Unexpected reply to ProposeAstOptimization".to_string(),
                    ))
                }
            }
        }

        self.propose_ast_optimization_as_leader_only(proposal).await
    }

    async fn propose_ast_optimization_as_leader_only(
        &self,
        proposal: AstOptimizationProposal,
    ) -> Result<AstOptimizationCommitReceipt> {
        let embedding = match proposal.embedding {
            Some(v) => {
                if v.len() != self.config.vector_dimension {
                    return Err(MeshError::InvalidState(format!(
                        "Embedding dimension {} does not match configured swarm dimension {}",
                        v.len(),
                        self.config.vector_dimension
                    )));
                }
                v
            }
            None => compute_ast_embedding(
                &format!("{} {}", proposal.optimization_pass, proposal.ast_pattern),
                self.config.vector_dimension,
            ),
        };

        let timestamp_ms = proposal.timestamp_ms.unwrap_or_else(now_epoch_ms);
        let source_node_id = proposal
            .source_node_id
            .unwrap_or_else(|| self.config.node_id.clone());
        let partition = if proposal.partition.is_empty() {
            "ast_opt".to_string()
        } else {
            proposal.partition
        };
        let path_id = proposal.path_id.clone();

        let (log_index, term, cluster_size, quorum_required) = {
            let mut raft = self.raft.lock().await;
            let idx = raft.propose(RaftCommand::UpsertAstOptimizationVector {
                path_id: path_id.clone(),
                ast_pattern: proposal.ast_pattern,
                optimization_pass: proposal.optimization_pass,
                speedup_ratio: proposal.speedup_ratio,
                embedding,
                partition,
                source_node_id,
                timestamp_ms,
            })?;
            (idx, raft.current_term, raft.cluster_size(), raft.quorum())
        };

        if cluster_size > 1 {
            let _ = self.replicate_to_peers().await?;
        }

        let (committed, committed_peers, leader_id, should_auto_compact) = {
            let raft = self.raft.lock().await;
            let committed = raft.commit_index >= log_index;
            let mut peers_ok: Vec<String> = raft
                .match_index
                .iter()
                .filter(|(_, &idx)| idx >= log_index)
                .map(|(id, _)| id.clone())
                .collect();
            peers_ok.sort();
            let auto_c = self.config.auto_compact_threshold > 0
                && raft.log.len() >= self.config.auto_compact_threshold;
            (committed, peers_ok, raft.node_id.clone(), auto_c)
        };

        if !committed {
            return Err(MeshError::QuorumNotReached {
                required: quorum_required,
                achieved: committed_peers.len(),
            });
        }

        if should_auto_compact {
            let _ = self.compact_and_snapshot().await?;
        }

        Ok(AstOptimizationCommitReceipt {
            path_id,
            log_index,
            term,
            leader_id,
            committed_peers,
            quorum_required,
            lancedb_record_count: self.lancedb.count(),
        })
    }

    /// Executes a semantic k-NN (or hybrid vector + BM25) search directly against this node's
    /// live on-disk `LanceDbVectorEngine`.
    pub async fn query_ast_vectors(&self, req: AstVectorQueryRequest) -> Result<Vec<AstVectorHit>> {
        let query_vector = match req.query_vector {
            Some(v) => {
                if v.len() != self.config.vector_dimension {
                    return Err(MeshError::InvalidState(format!(
                        "Query vector dimension {} does not match swarm dimension {}",
                        v.len(),
                        self.config.vector_dimension
                    )));
                }
                v
            }
            None => {
                let text = req.query_text.as_deref().unwrap_or("");
                compute_ast_embedding(text, self.config.vector_dimension)
            }
        };

        let mut sq = SearchQuery::new(query_vector, req.top_k.max(1))
            .with_metric(req.metric.unwrap_or(self.config.distance_metric));
        if let Some(ref txt) = req.query_text {
            if !txt.is_empty() {
                sq = sq.with_text(txt.clone());
            }
        }
        if let Some(ref part) = req.partition {
            sq = sq.with_partition(part.clone());
        }
        if let Some(ref filter) = req.filter {
            sq = sq.with_filter(filter.clone());
        }
        if let Some(alpha) = req.hybrid_alpha {
            sq = sq.with_hybrid_alpha(alpha);
        }

        let results = self
            .lancedb
            .query(&sq)
            .map_err(|e| MeshError::InvalidState(format!("LanceDB query failed: {e}")))?;

        Ok(results
            .into_iter()
            .map(|r| {
                let ast_pattern = r
                    .metadata
                    .get("ast_pattern")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let optimization_pass = r
                    .metadata
                    .get("optimization_pass")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let speedup_ratio = r
                    .metadata
                    .get("speedup_ratio")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(1.0);
                let source_node_id = r
                    .metadata
                    .get("source_node_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();

                AstVectorHit {
                    path_id: r.id,
                    score: r.score,
                    vector_score: r.vector_score,
                    lexical_score: r.lexical_score,
                    distance: r.distance,
                    ast_pattern,
                    optimization_pass,
                    speedup_ratio,
                    source_node_id,
                    partition: r.partition,
                    timestamp_ms: r.timestamp,
                }
            })
            .collect())
    }

    /// Queries a remote peer's `LanceDbVectorEngine` directly over TCP (`SwarmRpcRequest::QueryAstVectors`)
    pub async fn query_peer_ast_vectors(
        &self,
        peer_id: &str,
        req: AstVectorQueryRequest,
    ) -> Result<Vec<AstVectorHit>> {
        let ep = self
            .peer_endpoints
            .read()
            .await
            .get(peer_id)
            .cloned()
            .ok_or_else(|| MeshError::NotFound(format!("Unknown peer endpoint for {peer_id}")))?;
        match self
            .send_rpc_to_endpoint(&ep, &SwarmRpcRequest::QueryAstVectors(req))
            .await?
        {
            SwarmRpcResponse::QueryAstVectorsReply(Ok(hits)) => Ok(hits),
            SwarmRpcResponse::QueryAstVectorsReply(Err(e)) => Err(MeshError::InvalidState(e)),
            SwarmRpcResponse::Error(e) => Err(MeshError::Network(e)),
            _ => Err(MeshError::Network(
                "Unexpected response to QueryAstVectors".to_string(),
            )),
        }
    }

    /// Gracefully stops the TCP RPC listener task
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.server_task.lock().await.take() {
            let _ = handle.await;
        }
    }
}
