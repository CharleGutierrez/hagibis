//! # Event-Driven gRPC-Backed Raft Consensus Stream over `hgb-mesh` (`grpc_raft_vector_stream`)
//!
//! Real, zero-mock, zero-polling HTTP/2 (`h2`) + `application/grpc` + Protobuf (`prost`) Raft
//! consensus and server-streaming vector synchronization engine integrated with `NodeIdentity`
//! Ed25519 digital signatures and on-disk `LanceDbVectorEngine`.
//!
//! ## Wire Protocol (`/hagibis.mesh.v1.RaftVectorSync`)
//! - Unary RPC: `/hagibis.mesh.v1.RaftVectorSync/AppendEntries`
//! - Unary RPC: `/hagibis.mesh.v1.RaftVectorSync/RequestVote`
//! - Client-Streaming RPC: `/hagibis.mesh.v1.RaftVectorSync/InstallSnapshot`
//! - Long-Lived Server-Streaming RPC: `/hagibis.mesh.v1.RaftVectorSync/SubscribeLogEvents`
//!
//! Every gRPC message uses standard 5-byte length-prefixed framing (`[compressed: u8, len: u32 BE, protobuf]`)
//! and `grpc-status` HTTP/2 trailers. Upon leader quorum commit, `tokio::sync::broadcast` immediately
//! wakes open `h2::SendStream` server streams to push `CommittedVectorEvent` frames with sub-5ms
//! propagation into follower `LanceDbVectorEngine` datasets (signaled via `tokio::sync::Notify`).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{BufMut, Bytes, BytesMut};
use hgb_storage::lancedb_vector_engine::{
    DistanceMetric, LanceDatasetSnapshotBundle, LanceDbVectorEngine, SearchQuery, VectorRecord,
};
use libp2p::identity::PublicKey;
use prost::Message as ProstMessage;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch, Mutex as TokioMutex, Notify, RwLock as TokioRwLock};

use crate::cognition_mesh::{compute_ast_embedding, DEFAULT_COGNITION_VECTOR_DIM};
use crate::distributed_raft_state_machine::{
    AppendEntriesRequest as RaftAppendEntriesRequest,
    AppendEntriesResponse as RaftAppendEntriesResponse, DistributedLogEntry, ElectionStepResult,
    InstallSnapshotRequest as RaftInstallSnapshotRequest,
    InstallSnapshotResponse as RaftInstallSnapshotResponse, MeshConsensusState, RaftCommand,
    RaftNode, RaftRole, RequestVoteRequest as RaftRequestVoteRequest,
    RequestVoteResponse as RaftRequestVoteResponse,
};
use crate::error::{MeshError, Result};
use crate::lancedb_raft_swarm::{
    AstOptimizationCommitReceipt, AstOptimizationProposal, AstVectorHit, AstVectorQueryRequest,
    DEFAULT_SNAPSHOT_CHUNK_BYTES,
};
use crate::secure_transport::NodeIdentity;

/// Canonical gRPC service name matching Python & Rust wire contracts
pub const GRPC_RAFT_SERVICE_NAME: &str = "hagibis.mesh.v1.RaftVectorSync";
/// Unary Raft log replication RPC path
pub const GRPC_METHOD_APPEND_ENTRIES: &str = "/hagibis.mesh.v1.RaftVectorSync/AppendEntries";
/// Client-streaming (or unary per-chunk) Raft snapshot installation RPC path
pub const GRPC_METHOD_INSTALL_SNAPSHOT: &str = "/hagibis.mesh.v1.RaftVectorSync/InstallSnapshot";
/// Long-lived HTTP/2 server-streaming commit event push RPC path
pub const GRPC_METHOD_SUBSCRIBE_LOG_EVENTS: &str =
    "/hagibis.mesh.v1.RaftVectorSync/SubscribeLogEvents";
/// Unary Raft leader election vote RPC path
pub const GRPC_METHOD_REQUEST_VOTE: &str = "/hagibis.mesh.v1.RaftVectorSync/RequestVote";

/// Maximum gRPC Protobuf message size accepted (32 MiB)
pub const MAX_GRPC_FRAME_BYTES: usize = 32 * 1024 * 1024;

#[inline]
fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// ============================================================================
// Protobuf Schemas (`/hagibis.mesh.v1.RaftVectorSync`) via `prost::Message`
// ============================================================================

pub mod proto {
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct AstVectorPayload {
        #[prost(string, tag = "1")]
        pub path_id: String,
        #[prost(string, tag = "2")]
        pub ast_pattern: String,
        #[prost(string, tag = "3")]
        pub optimization_pass: String,
        #[prost(double, tag = "4")]
        pub speedup_ratio: f64,
        #[prost(float, repeated, tag = "5")]
        pub embedding: Vec<f32>,
        #[prost(string, tag = "6")]
        pub partition: String,
        #[prost(string, tag = "7")]
        pub source_node_id: String,
        #[prost(uint64, tag = "8")]
        pub timestamp_ms: u64,
    }

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct RaftLogEntryProto {
        #[prost(uint64, tag = "1")]
        pub index: u64,
        #[prost(uint64, tag = "2")]
        pub term: u64,
        #[prost(uint64, tag = "3")]
        pub timestamp_ms: u64,
        #[prost(string, tag = "4")]
        pub checksum: String,
        #[prost(message, optional, tag = "5")]
        pub vector_payload: Option<AstVectorPayload>,
        #[prost(string, tag = "6")]
        pub command_json: String,
    }

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct AppendEntriesRequest {
        #[prost(uint64, tag = "1")]
        pub term: u64,
        #[prost(string, tag = "2")]
        pub leader_id: String,
        #[prost(uint64, tag = "3")]
        pub prev_log_index: u64,
        #[prost(uint64, tag = "4")]
        pub prev_log_term: u64,
        #[prost(message, repeated, tag = "5")]
        pub entries: Vec<RaftLogEntryProto>,
        #[prost(uint64, tag = "6")]
        pub leader_commit: u64,
        #[prost(string, tag = "7")]
        pub sender_peer_id: String,
        #[prost(bytes = "vec", tag = "8")]
        pub sender_pubkey_proto: Vec<u8>,
        #[prost(bytes = "vec", tag = "9")]
        pub ed25519_signature: Vec<u8>,
        #[prost(uint64, tag = "10")]
        pub nonce: u64,
    }

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct AppendEntriesReply {
        #[prost(uint64, tag = "1")]
        pub term: u64,
        #[prost(bool, tag = "2")]
        pub success: bool,
        #[prost(uint64, tag = "3")]
        pub match_index: u64,
        #[prost(string, tag = "4")]
        pub reason: String,
        #[prost(string, tag = "5")]
        pub responder_peer_id: String,
    }

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct InstallSnapshotChunk {
        #[prost(uint64, tag = "1")]
        pub term: u64,
        #[prost(string, tag = "2")]
        pub leader_id: String,
        #[prost(uint64, tag = "3")]
        pub last_included_index: u64,
        #[prost(uint64, tag = "4")]
        pub last_included_term: u64,
        #[prost(uint64, tag = "5")]
        pub offset: u64,
        #[prost(bytes = "vec", tag = "6")]
        pub data: Vec<u8>,
        #[prost(bool, tag = "7")]
        pub done: bool,
        #[prost(string, tag = "8")]
        pub snapshot_digest: String,
        #[prost(string, tag = "9")]
        pub sender_peer_id: String,
        #[prost(bytes = "vec", tag = "10")]
        pub sender_pubkey_proto: Vec<u8>,
        #[prost(bytes = "vec", tag = "11")]
        pub ed25519_signature: Vec<u8>,
        #[prost(uint64, tag = "12")]
        pub nonce: u64,
    }

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct InstallSnapshotReply {
        #[prost(uint64, tag = "1")]
        pub term: u64,
        #[prost(bool, tag = "2")]
        pub success: bool,
        #[prost(uint64, tag = "3")]
        pub next_offset: u64,
        #[prost(uint64, tag = "4")]
        pub last_included_index: u64,
        #[prost(string, tag = "5")]
        pub reason: String,
        #[prost(string, tag = "6")]
        pub responder_peer_id: String,
    }

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct SubscribeLogRequest {
        #[prost(string, tag = "1")]
        pub subscriber_id: String,
        #[prost(string, tag = "2")]
        pub subscriber_peer_id: String,
        #[prost(uint64, tag = "3")]
        pub from_index: u64,
        #[prost(uint64, tag = "4")]
        pub current_term: u64,
        #[prost(bytes = "vec", tag = "5")]
        pub subscriber_pubkey_proto: Vec<u8>,
        #[prost(bytes = "vec", tag = "6")]
        pub ed25519_signature: Vec<u8>,
        #[prost(uint64, tag = "7")]
        pub nonce: u64,
    }

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct CommittedVectorEvent {
        #[prost(uint64, tag = "1")]
        pub term: u64,
        #[prost(uint64, tag = "2")]
        pub log_index: u64,
        #[prost(uint64, tag = "3")]
        pub leader_commit: u64,
        #[prost(string, tag = "4")]
        pub leader_id: String,
        #[prost(string, tag = "5")]
        pub leader_peer_id: String,
        #[prost(message, optional, tag = "6")]
        pub vector_payload: Option<AstVectorPayload>,
        #[prost(string, tag = "7")]
        pub entry_checksum: String,
        #[prost(bytes = "vec", tag = "8")]
        pub leader_pubkey_proto: Vec<u8>,
        #[prost(bytes = "vec", tag = "9")]
        pub ed25519_signature: Vec<u8>,
        #[prost(uint64, tag = "10")]
        pub committed_at_ms: u64,
        #[prost(message, optional, tag = "11")]
        pub log_entry: Option<RaftLogEntryProto>,
    }

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct RequestVoteRequest {
        #[prost(uint64, tag = "1")]
        pub term: u64,
        #[prost(string, tag = "2")]
        pub candidate_id: String,
        #[prost(uint64, tag = "3")]
        pub last_log_index: u64,
        #[prost(uint64, tag = "4")]
        pub last_log_term: u64,
        #[prost(string, tag = "5")]
        pub sender_peer_id: String,
        #[prost(bytes = "vec", tag = "6")]
        pub sender_pubkey_proto: Vec<u8>,
        #[prost(bytes = "vec", tag = "7")]
        pub ed25519_signature: Vec<u8>,
        #[prost(uint64, tag = "8")]
        pub nonce: u64,
    }

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct RequestVoteReply {
        #[prost(uint64, tag = "1")]
        pub term: u64,
        #[prost(bool, tag = "2")]
        pub vote_granted: bool,
        #[prost(string, tag = "3")]
        pub reason: String,
        #[prost(string, tag = "4")]
        pub responder_peer_id: String,
    }
}

// ============================================================================
// gRPC Length-Prefixed Framing & HTTP/2 Send Helpers
// ============================================================================

/// Encodes a `prost::Message` into a 5-byte gRPC frame `[0u8, len_be_u32, protobuf_bytes]`.
pub fn encode_grpc_frame<M: ProstMessage>(msg: &M) -> Result<Bytes> {
    let encoded_len = msg.encoded_len();
    if encoded_len > MAX_GRPC_FRAME_BYTES {
        return Err(MeshError::Network(format!(
            "gRPC payload exceeds max size: {} > {}",
            encoded_len, MAX_GRPC_FRAME_BYTES
        )));
    }
    let mut buf = BytesMut::with_capacity(5 + encoded_len);
    buf.put_u8(0); // uncompressed flag
    buf.put_u32(encoded_len as u32);
    msg.encode(&mut buf)
        .map_err(|e| MeshError::Serialization(format!("Protobuf encode failed: {e}")))?;
    Ok(buf.freeze())
}

/// Incremental parser extracting 5-byte length-prefixed gRPC frames across arbitrary HTTP/2 DATA splits.
#[derive(Debug, Default)]
pub struct GrpcFrameDecoder {
    buf: BytesMut,
}

impl GrpcFrameDecoder {
    pub fn new() -> Self {
        Self {
            buf: BytesMut::new(),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    pub fn next_frame(&mut self) -> Result<Option<Bytes>> {
        if self.buf.len() < 5 {
            return Ok(None);
        }
        let compressed = self.buf[0];
        if compressed != 0 {
            return Err(MeshError::Network(format!(
                "Unsupported gRPC compression flag: {compressed}"
            )));
        }
        let msg_len =
            u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
        if msg_len > MAX_GRPC_FRAME_BYTES {
            return Err(MeshError::Network(format!(
                "gRPC frame length exceeds limit: {msg_len}"
            )));
        }
        if self.buf.len() < 5 + msg_len {
            return Ok(None);
        }
        let _hdr = self.buf.split_to(5);
        let payload = self.buf.split_to(msg_len);
        Ok(Some(payload.freeze()))
    }
}

async fn h2_send_all(
    send_stream: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end_stream: bool,
) -> Result<()> {
    if data.is_empty() {
        if end_stream {
            send_stream
                .send_data(Bytes::new(), true)
                .map_err(|e| MeshError::Network(format!("h2 send empty END_STREAM failed: {e}")))?;
        }
        return Ok(());
    }
    while !data.is_empty() {
        send_stream.reserve_capacity(data.len());
        let cap = futures::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await;
        match cap {
            Some(Ok(n)) => {
                let take = n.min(data.len());
                let chunk = data.split_to(take);
                let is_last = data.is_empty() && end_stream;
                send_stream
                    .send_data(chunk, is_last)
                    .map_err(|e| MeshError::Network(format!("h2 send_data failed: {e}")))?;
            }
            Some(Err(e)) => {
                return Err(MeshError::Network(format!("h2 stream capacity error: {e}")));
            }
            None => {
                return Err(MeshError::Network(
                    "h2 stream closed before capacity became available".to_string(),
                ));
            }
        }
    }
    Ok(())
}

async fn h2_read_all_frames(recv: &mut h2::RecvStream) -> Result<Vec<Bytes>> {
    let mut decoder = GrpcFrameDecoder::new();
    let mut frames = Vec::new();
    while let Some(chunk_res) = recv.data().await {
        let chunk =
            chunk_res.map_err(|e| MeshError::Network(format!("h2 recv data failed: {e}")))?;
        let len = chunk.len();
        decoder.push(&chunk);
        if len > 0 {
            let _ = recv.flow_control().release_capacity(len);
        }
        while let Some(f) = decoder.next_frame()? {
            frames.push(f);
        }
    }
    while let Some(f) = decoder.next_frame()? {
        frames.push(f);
    }
    Ok(frames)
}

async fn h2_read_first_frame(recv: &mut h2::RecvStream) -> Result<Option<Bytes>> {
    let mut decoder = GrpcFrameDecoder::new();
    while let Some(chunk_res) = recv.data().await {
        let chunk =
            chunk_res.map_err(|e| MeshError::Network(format!("h2 recv data failed: {e}")))?;
        let len = chunk.len();
        decoder.push(&chunk);
        if len > 0 {
            let _ = recv.flow_control().release_capacity(len);
        }
        if let Some(f) = decoder.next_frame()? {
            return Ok(Some(f));
        }
    }
    decoder.next_frame()
}

fn sanitize_grpc_header_msg(msg: &str) -> String {
    msg.chars()
        .map(|c| {
            if c.is_ascii() && !c.is_ascii_control() {
                c
            } else {
                ' '
            }
        })
        .take(512)
        .collect()
}

// ============================================================================
// Ed25519 Signature & Replay Protection Helpers
// ============================================================================

/// Bounded sliding-window nonce replay detector tolerating concurrent in-flight HTTP/2 RPCs.
#[derive(Debug, Default)]
struct ReplayWindow {
    highest: u64,
    seen: BTreeSet<u64>,
}

impl ReplayWindow {
    const MAX_WINDOW: u64 = 1024;

    fn validate_and_record(&mut self, peer_id: &str, nonce: u64) -> Result<()> {
        if nonce == 0 {
            return Err(MeshError::ReplayDetected {
                peer_id: peer_id.to_string(),
                nonce,
            });
        }
        if self.highest > Self::MAX_WINDOW && nonce <= self.highest - Self::MAX_WINDOW {
            return Err(MeshError::ReplayDetected {
                peer_id: peer_id.to_string(),
                nonce,
            });
        }
        if self.seen.contains(&nonce) {
            return Err(MeshError::ReplayDetected {
                peer_id: peer_id.to_string(),
                nonce,
            });
        }
        self.seen.insert(nonce);
        if nonce > self.highest {
            self.highest = nonce;
            let cutoff = self.highest.saturating_sub(Self::MAX_WINDOW);
            while let Some(&first) = self.seen.iter().next() {
                if first <= cutoff {
                    self.seen.remove(&first);
                } else {
                    break;
                }
            }
        }
        Ok(())
    }
}

fn sign_domain_proto<M: ProstMessage>(
    identity: &NodeIdentity,
    domain: &[u8],
    unsigned_msg: &M,
) -> Result<Vec<u8>> {
    let encoded = unsigned_msg.encode_to_vec();
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(&encoded);
    let digest = h.finalize();
    identity.sign(digest.as_bytes())
}

fn verify_domain_proto<M: ProstMessage>(
    domain: &[u8],
    unsigned_msg: &M,
    sender_peer_id: &str,
    sender_pubkey_proto: &[u8],
    signature: &[u8],
    pinned_key: Option<&PublicKey>,
) -> Result<PublicKey> {
    if sender_peer_id.is_empty() || sender_pubkey_proto.is_empty() || signature.is_empty() {
        return Err(MeshError::SignatureVerificationFailed(
            "Missing sender peer_id, public key, or Ed25519 signature".to_string(),
        ));
    }
    let pk = PublicKey::try_decode_protobuf(sender_pubkey_proto).map_err(|e| {
        MeshError::SignatureVerificationFailed(format!("Invalid protobuf public key: {e}"))
    })?;
    let derived_peer_id = pk.to_peer_id().to_string();
    if derived_peer_id != sender_peer_id {
        return Err(MeshError::SignatureVerificationFailed(format!(
            "PeerId mismatch: claimed {sender_peer_id}, derived {derived_peer_id}"
        )));
    }
    if let Some(expected) = pinned_key {
        if &pk != expected {
            return Err(MeshError::SignatureVerificationFailed(format!(
                "Sender public key does not match pinned peer key for {sender_peer_id}"
            )));
        }
    }
    let encoded = unsigned_msg.encode_to_vec();
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(&encoded);
    let digest = h.finalize();
    NodeIdentity::verify_signature(&pk, digest.as_bytes(), signature)?;
    Ok(pk)
}

// ============================================================================
// Conversion Helpers: RaftNode Types <-> Protobuf
// ============================================================================

fn log_entry_to_proto(entry: &DistributedLogEntry) -> Result<proto::RaftLogEntryProto> {
    match &entry.command {
        RaftCommand::UpsertAstOptimizationVector {
            path_id,
            ast_pattern,
            optimization_pass,
            speedup_ratio,
            embedding,
            partition,
            source_node_id,
            timestamp_ms,
        } => Ok(proto::RaftLogEntryProto {
            index: entry.index,
            term: entry.term,
            timestamp_ms: entry.timestamp_ms,
            checksum: entry.checksum.clone(),
            vector_payload: Some(proto::AstVectorPayload {
                path_id: path_id.clone(),
                ast_pattern: ast_pattern.clone(),
                optimization_pass: optimization_pass.clone(),
                speedup_ratio: *speedup_ratio,
                embedding: embedding.clone(),
                partition: partition.clone(),
                source_node_id: source_node_id.clone(),
                timestamp_ms: *timestamp_ms,
            }),
            command_json: String::new(),
        }),
        other => {
            let json = serde_json::to_string(other)
                .map_err(|e| MeshError::Serialization(format!("Serialize RaftCommand: {e}")))?;
            Ok(proto::RaftLogEntryProto {
                index: entry.index,
                term: entry.term,
                timestamp_ms: entry.timestamp_ms,
                checksum: entry.checksum.clone(),
                vector_payload: None,
                command_json: json,
            })
        }
    }
}

fn proto_to_log_entry(p: &proto::RaftLogEntryProto) -> Result<DistributedLogEntry> {
    let command = if let Some(ref vp) = p.vector_payload {
        RaftCommand::UpsertAstOptimizationVector {
            path_id: vp.path_id.clone(),
            ast_pattern: vp.ast_pattern.clone(),
            optimization_pass: vp.optimization_pass.clone(),
            speedup_ratio: vp.speedup_ratio,
            embedding: vp.embedding.clone(),
            partition: vp.partition.clone(),
            source_node_id: vp.source_node_id.clone(),
            timestamp_ms: vp.timestamp_ms,
        }
    } else if !p.command_json.is_empty() {
        serde_json::from_str(&p.command_json)
            .map_err(|e| MeshError::Serialization(format!("Decode command_json: {e}")))?
    } else {
        return Err(MeshError::Serialization(
            "RaftLogEntryProto missing both vector_payload and command_json".to_string(),
        ));
    };

    Ok(DistributedLogEntry {
        index: p.index,
        term: p.term,
        command,
        timestamp_ms: p.timestamp_ms,
        checksum: p.checksum.clone(),
    })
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

// ============================================================================
// Persistent Multiplexed HTTP/2 (`h2`) gRPC Client
// ============================================================================

struct H2GrpcClient {
    endpoint: String,
    sender: TokioMutex<Option<h2::client::SendRequest<Bytes>>>,
}

impl H2GrpcClient {
    fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            sender: TokioMutex::new(None),
        }
    }

    async fn connect_new(&self, timeout: Duration) -> Result<h2::client::SendRequest<Bytes>> {
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(&self.endpoint))
            .await
            .map_err(|_| MeshError::Network(format!("HTTP/2 connect timeout to {}", self.endpoint)))?
            .map_err(MeshError::Io)?;
        let _ = tcp.set_nodelay(true);

        let mut builder = h2::client::Builder::new();
        builder.initial_window_size(4 * 1024 * 1024);
        builder.initial_connection_window_size(8 * 1024 * 1024);
        builder.max_concurrent_streams(256);

        let (send_req, h2_conn) = builder
            .handshake::<_, Bytes>(tcp)
            .await
            .map_err(|e| MeshError::Network(format!("h2 handshake failed to {}: {e}", self.endpoint)))?;

        tokio::spawn(async move {
            if let Err(e) = h2_conn.await {
                tracing::debug!(error = %e, "h2 client connection driver exited");
            }
        });

        Ok(send_req)
    }

    async fn get_ready_sender(&self, timeout: Duration) -> Result<h2::client::SendRequest<Bytes>> {
        {
            let guard = self.sender.lock().await;
            if let Some(ref existing) = *guard {
                let mut cloned = existing.clone();
                drop(guard);
                if let Ok(Ok(())) =
                    tokio::time::timeout(timeout, futures::future::poll_fn(|cx| cloned.poll_ready(cx))).await
                {
                    return Ok(cloned);
                }
            }
        }
        let mut guard = self.sender.lock().await;
        *guard = None;
        let mut fresh = self.connect_new(timeout).await?;
        *guard = Some(fresh.clone());
        tokio::time::timeout(timeout, futures::future::poll_fn(|cx| fresh.poll_ready(cx)))
            .await
            .map_err(|_| MeshError::Network(format!("h2 client ready timeout to {}", self.endpoint)))?
            .map_err(|e| MeshError::Network(format!("h2 client ready failed: {e}")))?;
        Ok(fresh)
    }

    async fn disconnect(&self) {
        let mut guard = self.sender.lock().await;
        *guard = None;
    }

    fn build_request(&self, path: &str) -> Result<http::Request<()>> {
        let uri = http::Uri::builder()
            .scheme("http")
            .authority(self.endpoint.as_str())
            .path_and_query(path)
            .build()
            .map_err(|e| MeshError::Network(format!("Invalid gRPC URI: {e}")))?;
        http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .map_err(|e| MeshError::Network(format!("Build HTTP/2 gRPC request failed: {e}")))
    }

    async fn call_frames<Resp: ProstMessage + Default>(
        &self,
        path: &str,
        request_frames: Vec<Bytes>,
        timeout: Duration,
    ) -> Result<Resp> {
        let mut last_err = None;
        for attempt in 0..2 {
            let mut sr = match self.get_ready_sender(timeout).await {
                Ok(sr) => sr,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            let req = self.build_request(path)?;
            let send_res = sr.send_request(req, request_frames.is_empty());
            let (resp_fut, mut send_stream) = match send_res {
                Ok(pair) => pair,
                Err(e) => {
                    self.disconnect().await;
                    last_err = Some(MeshError::Network(format!("h2 send_request failed: {e}")));
                    if attempt == 0 {
                        continue;
                    }
                    break;
                }
            };

            let total_frames = request_frames.len();
            let mut send_failed = None;
            for (idx, frame) in request_frames.iter().enumerate() {
                let is_last = idx + 1 == total_frames;
                if let Err(e) = h2_send_all(&mut send_stream, frame.clone(), is_last).await {
                    send_failed = Some(e);
                    break;
                }
            }
            if let Some(e) = send_failed {
                self.disconnect().await;
                last_err = Some(e);
                if attempt == 0 {
                    continue;
                }
                break;
            }

            let res = tokio::time::timeout(timeout, async {
                let response = resp_fut
                    .await
                    .map_err(|e| MeshError::Network(format!("h2 response header error: {e}")))?;
                let (parts, mut recv_stream) = response.into_parts();
                if let Some(status_hdr) = parts.headers.get("grpc-status") {
                    if status_hdr.to_str().unwrap_or("") != "0" {
                        let msg = parts
                            .headers
                            .get("grpc-message")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("gRPC error");
                        return Err(MeshError::Network(format!(
                            "gRPC trailers-only error status={}: {}",
                            status_hdr.to_str().unwrap_or("?"),
                            msg
                        )));
                    }
                }
                let frames = h2_read_all_frames(&mut recv_stream).await?;
                if let Some(trailers) = recv_stream
                    .trailers()
                    .await
                    .map_err(|e| MeshError::Network(format!("h2 trailer error: {e}")))?
                {
                    if let Some(status_hdr) = trailers.get("grpc-status") {
                        if status_hdr.to_str().unwrap_or("") != "0" {
                            let msg = trailers
                                .get("grpc-message")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("gRPC error");
                            return Err(MeshError::Network(format!(
                                "gRPC status={} error: {}",
                                status_hdr.to_str().unwrap_or("?"),
                                msg
                            )));
                        }
                    }
                }
                let raw = frames.into_iter().next().ok_or_else(|| {
                    MeshError::Network(format!("Empty gRPC response body for {path}"))
                })?;
                Resp::decode(raw)
                    .map_err(|e| MeshError::Serialization(format!("Decode gRPC reply {path}: {e}")))
            })
            .await;

            match res {
                Ok(Ok(reply)) => return Ok(reply),
                Ok(Err(e)) => {
                    last_err = Some(e);
                    if attempt == 0 {
                        self.disconnect().await;
                        continue;
                    }
                }
                Err(_) => {
                    self.disconnect().await;
                    return Err(MeshError::Network(format!(
                        "gRPC RPC timeout to {} ({})",
                        self.endpoint, path
                    )));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| MeshError::Network("gRPC RPC failed".to_string())))
    }

    async fn open_subscribe_stream(
        &self,
        sub_req: &proto::SubscribeLogRequest,
        timeout: Duration,
    ) -> Result<h2::RecvStream> {
        let mut sr = self.get_ready_sender(timeout).await?;
        let http_req = self.build_request(GRPC_METHOD_SUBSCRIBE_LOG_EVENTS)?;
        let (resp_fut, mut send_stream) = sr
            .send_request(http_req, false)
            .map_err(|e| MeshError::Network(format!("Open SubscribeLogEvents stream failed: {e}")))?;
        let frame = encode_grpc_frame(sub_req)?;
        h2_send_all(&mut send_stream, frame, true).await?;

        let response = tokio::time::timeout(timeout, resp_fut)
            .await
            .map_err(|_| {
                MeshError::Network("Timeout awaiting SubscribeLogEvents response headers".to_string())
            })?
            .map_err(|e| MeshError::Network(format!("SubscribeLogEvents headers error: {e}")))?;

        let (parts, recv_stream) = response.into_parts();
        if parts.status != http::StatusCode::OK {
            return Err(MeshError::Network(format!(
                "SubscribeLogEvents HTTP status {}",
                parts.status
            )));
        }
        if let Some(status_hdr) = parts.headers.get("grpc-status") {
            if status_hdr.to_str().unwrap_or("") != "0" {
                let msg = parts
                    .headers
                    .get("grpc-message")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("SubscribeLogEvents rejected");
                return Err(MeshError::TransportSecurity(format!(
                    "SubscribeLogEvents rejected (grpc-status={}): {}",
                    status_hdr.to_str().unwrap_or("?"),
                    msg
                )));
            }
        }
        Ok(recv_stream)
    }
}

// ============================================================================
// Configuration, Metrics & Status Types
// ============================================================================

/// Configuration for `GrpcRaftVectorNode`
#[derive(Debug, Clone)]
pub struct GrpcRaftVectorConfig {
    pub node_id: String,
    pub bind_addr: String,
    pub lancedb_dir: PathBuf,
    pub vector_dimension: usize,
    pub distance_metric: DistanceMetric,
    pub peers: HashMap<String, String>,
    pub snapshot_chunk_bytes: usize,
    pub auto_compact_threshold: usize,
    pub rpc_timeout_ms: u64,
    pub election_timeout_ticks: u64,
    pub require_ed25519_auth: bool,
    pub broadcast_capacity: usize,
}

impl Default for GrpcRaftVectorConfig {
    fn default() -> Self {
        Self {
            node_id: format!("grpc-raft-{}", &uuid::Uuid::new_v4().to_string()[..8]),
            bind_addr: "127.0.0.1:0".to_string(),
            lancedb_dir: PathBuf::from(".hgb/grpc_raft_lancedb"),
            vector_dimension: DEFAULT_COGNITION_VECTOR_DIM,
            distance_metric: DistanceMetric::Cosine,
            peers: HashMap::new(),
            snapshot_chunk_bytes: DEFAULT_SNAPSHOT_CHUNK_BYTES,
            auto_compact_threshold: 0,
            rpc_timeout_ms: 4000,
            election_timeout_ticks: RaftNode::DEFAULT_ELECTION_TIMEOUT_TICKS,
            require_ed25519_auth: true,
            broadcast_capacity: 4096,
        }
    }
}

/// Live atomic metrics for event-driven gRPC Raft stream operations
#[derive(Debug, Default)]
pub struct GrpcStreamMetrics {
    pub events_pushed: AtomicU64,
    pub events_received: AtomicU64,
    pub append_entries_handled: AtomicU64,
    pub snapshot_chunks_received: AtomicU64,
    pub rejected_auth_count: AtomicU64,
    pub rejected_term_count: AtomicU64,
    pub rejected_quorum_count: AtomicU64,
}

/// Snapshot of `GrpcRaftVectorNode` consensus, gRPC stream, and LanceDB state
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcNodeStatus {
    pub node_id: String,
    pub peer_id: String,
    pub endpoint: String,
    pub role: RaftRole,
    pub current_term: u64,
    pub current_leader: Option<String>,
    pub commit_index: u64,
    pub last_applied: u64,
    pub last_included_index: u64,
    pub last_included_term: u64,
    pub log_len: usize,
    pub lancedb_record_count: usize,
    pub events_pushed: u64,
    pub events_received: u64,
}

// ============================================================================
// GrpcRaftVectorNode: Real Event-Driven HTTP/2 gRPC + Raft + LanceDB Engine
// ============================================================================

/// Event-driven HTTP/2 gRPC Raft consensus & `LanceDbVectorEngine` peer node.
pub struct GrpcRaftVectorNode {
    config: GrpcRaftVectorConfig,
    identity: NodeIdentity,
    local_addr: SocketAddr,
    raft: Arc<TokioMutex<RaftNode>>,
    lancedb: Arc<LanceDbVectorEngine>,
    peer_endpoints: Arc<TokioRwLock<HashMap<String, String>>>,
    peer_pubkeys: Arc<TokioRwLock<HashMap<String, PublicKey>>>,
    partitioned_peers: Arc<TokioRwLock<HashSet<String>>>,
    h2_clients: Arc<TokioRwLock<HashMap<String, Arc<H2GrpcClient>>>>,
    commit_broadcast_tx: broadcast::Sender<proto::CommittedVectorEvent>,
    apply_notify: Arc<Notify>,
    replay_windows: Arc<TokioMutex<HashMap<String, ReplayWindow>>>,
    nonce_counter: Arc<AtomicU64>,
    cached_snapshot: Arc<TokioMutex<Option<(u64, Vec<u8>)>>>,
    subscription_tasks: Arc<TokioMutex<HashMap<String, tokio::task::JoinHandle<()>>>>,
    shutdown_tx: watch::Sender<bool>,
    server_task: Arc<TokioMutex<Option<tokio::task::JoinHandle<()>>>>,
    metrics: Arc<GrpcStreamMetrics>,
}

impl GrpcRaftVectorNode {
    /// Starts `GrpcRaftVectorNode` with a freshly generated `NodeIdentity`.
    pub async fn start(config: GrpcRaftVectorConfig) -> Result<Arc<Self>> {
        Self::start_with_identity(config, NodeIdentity::generate()).await
    }

    /// Starts `GrpcRaftVectorNode` using an explicit `NodeIdentity` Ed25519 keypair.
    pub async fn start_with_identity(
        config: GrpcRaftVectorConfig,
        identity: NodeIdentity,
    ) -> Result<Arc<Self>> {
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

        let apply_notify = Arc::new(Notify::new());
        let initial_peers: Vec<String> = config.peers.keys().cloned().collect();
        let mut raft_node = RaftNode::new(&config.node_id, initial_peers);
        raft_node.set_election_timeout_ticks(config.election_timeout_ticks);

        // Synchronous Raft state-machine apply -> disk LanceDB upsert + instant Notify wakeup
        let ldb_apply = Arc::clone(&lancedb);
        let notify_apply = Arc::clone(&apply_notify);
        let dim = config.vector_dimension;
        raft_node.set_command_applied_callback(Arc::new(move |entry| {
            if let Some(rec) = vector_record_from_ast_entry(entry, dim) {
                ldb_apply.upsert(vec![rec]).map(|_| ()).map_err(|e| {
                    MeshError::InvalidState(format!("LanceDB upsert during Raft apply failed: {e}"))
                })?;
            }
            notify_apply.notify_waiters();
            Ok(())
        }));

        // Chunked InstallSnapshot completion -> atomic LanceDB restore + instant Notify wakeup
        let ldb_restore = Arc::clone(&lancedb);
        let notify_restore = Arc::clone(&apply_notify);
        raft_node.set_snapshot_restore_callback(Arc::new(move |bundle_bytes| {
            let bundle: LanceDatasetSnapshotBundle = serde_json::from_slice(bundle_bytes)
                .map_err(|e| {
                    MeshError::Serialization(format!("Decode LanceDatasetSnapshotBundle: {e}"))
                })?;
            ldb_restore
                .install_snapshot_bundle(&bundle)
                .map(|_| ())
                .map_err(|e| {
                    MeshError::InvalidState(format!("LanceDB install_snapshot_bundle failed: {e}"))
                })?;
            notify_restore.notify_waiters();
            Ok(())
        }));

        let listener = TcpListener::bind(&config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (commit_broadcast_tx, _) = broadcast::channel(config.broadcast_capacity.max(64));
        let peer_endpoints = Arc::new(TokioRwLock::new(config.peers.clone()));

        let node = Arc::new(Self {
            config,
            identity,
            local_addr,
            raft: Arc::new(TokioMutex::new(raft_node)),
            lancedb,
            peer_endpoints,
            peer_pubkeys: Arc::new(TokioRwLock::new(HashMap::new())),
            partitioned_peers: Arc::new(TokioRwLock::new(HashSet::new())),
            h2_clients: Arc::new(TokioRwLock::new(HashMap::new())),
            commit_broadcast_tx,
            apply_notify,
            replay_windows: Arc::new(TokioMutex::new(HashMap::new())),
            nonce_counter: Arc::new(AtomicU64::new(1)),
            cached_snapshot: Arc::new(TokioMutex::new(None)),
            subscription_tasks: Arc::new(TokioMutex::new(HashMap::new())),
            shutdown_tx,
            server_task: Arc::new(TokioMutex::new(None)),
            metrics: Arc::new(GrpcStreamMetrics::default()),
        });

        let srv_node = Arc::clone(&node);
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
                            Ok((stream, _addr)) => {
                                let _ = stream.set_nodelay(true);
                                let conn_node = Arc::clone(&srv_node);
                                let conn_shutdown = shutdown_rx.clone();
                                tokio::spawn(async move {
                                    conn_node.serve_h2_connection(stream, conn_shutdown).await;
                                });
                            }
                            Err(e) => {
                                tracing::debug!(error = %e, "GrpcRaftVectorNode accept error");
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

    pub fn identity(&self) -> &NodeIdentity {
        &self.identity
    }

    pub fn peer_id_string(&self) -> String {
        self.identity.peer_id_string()
    }

    pub fn public_key(&self) -> PublicKey {
        self.identity.public_key()
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn endpoint(&self) -> String {
        self.local_addr.to_string()
    }

    pub fn lancedb(&self) -> &Arc<LanceDbVectorEngine> {
        &self.lancedb
    }

    pub fn raft(&self) -> &Arc<TokioMutex<RaftNode>> {
        &self.raft
    }

    pub fn apply_notify(&self) -> &Arc<Notify> {
        &self.apply_notify
    }

    pub fn metrics(&self) -> &Arc<GrpcStreamMetrics> {
        &self.metrics
    }

    /// Registers a peer node ID, HTTP/2 gRPC endpoint, and optional pinned Ed25519 public key.
    pub async fn register_peer(
        &self,
        peer_node_id: impl Into<String>,
        endpoint: impl Into<String>,
        public_key: Option<PublicKey>,
    ) {
        let peer_id = peer_node_id.into();
        let ep = endpoint.into();
        if peer_id == self.config.node_id {
            return;
        }
        {
            self.peer_endpoints.write().await.insert(peer_id.clone(), ep);
        }
        if let Some(pk) = public_key {
            let mut pks = self.peer_pubkeys.write().await;
            pks.insert(peer_id.clone(), pk.clone());
            pks.insert(pk.to_peer_id().to_string(), pk);
        }
        {
            self.raft.lock().await.register_peer(peer_id);
        }
    }

    /// Isolates or restores a peer at the real HTTP/2 transport & RPC boundary.
    pub async fn set_peer_partitioned(&self, peer_id: &str, partitioned: bool) {
        {
            let mut set = self.partitioned_peers.write().await;
            if partitioned {
                set.insert(peer_id.to_string());
            } else {
                set.remove(peer_id);
            }
        }
        if partitioned {
            if let Some(ep) = self.peer_endpoints.read().await.get(peer_id).cloned() {
                if let Some(client) = self.h2_clients.read().await.get(&ep).cloned() {
                    client.disconnect().await;
                }
            }
        }
    }

    async fn is_peer_partitioned(&self, id_a: &str, id_b: &str) -> bool {
        let set = self.partitioned_peers.read().await;
        (!id_a.is_empty() && set.contains(id_a)) || (!id_b.is_empty() && set.contains(id_b))
    }

    async fn get_h2_client(&self, endpoint: &str) -> Arc<H2GrpcClient> {
        if let Some(c) = self.h2_clients.read().await.get(endpoint).cloned() {
            return c;
        }
        let mut map = self.h2_clients.write().await;
        map.entry(endpoint.to_string())
            .or_insert_with(|| Arc::new(H2GrpcClient::new(endpoint)))
            .clone()
    }

    fn next_nonce(&self) -> u64 {
        self.nonce_counter.fetch_add(1, Ordering::Relaxed)
    }

    fn rpc_timeout(&self) -> Duration {
        Duration::from_millis(self.config.rpc_timeout_ms)
    }

    /// Pure event-driven wait until `last_applied >= target_index` (backed by `tokio::sync::Notify`, zero polling!).
    pub async fn wait_for_applied_index(&self, target_index: u64, timeout: Duration) -> Result<u64> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.apply_notify.notified();
            {
                let raft = self.raft.lock().await;
                if raft.last_applied >= target_index {
                    return Ok(raft.last_applied);
                }
            }
            tokio::time::timeout_at(deadline, notified)
                .await
                .map_err(|_| {
                    MeshError::Network(format!(
                        "Timed out waiting for node {} to apply log index {target_index}",
                        self.config.node_id
                    ))
                })?;
        }
    }

    /// Returns a live status snapshot of Raft + HTTP/2 gRPC + LanceDB state.
    pub async fn status(&self) -> GrpcNodeStatus {
        let raft = self.raft.lock().await;
        GrpcNodeStatus {
            node_id: raft.node_id.clone(),
            peer_id: self.identity.peer_id_string(),
            endpoint: self.local_addr.to_string(),
            role: raft.role,
            current_term: raft.current_term,
            current_leader: raft.current_leader.clone(),
            commit_index: raft.commit_index,
            last_applied: raft.last_applied,
            last_included_index: raft.last_included_index,
            last_included_term: raft.last_included_term,
            log_len: raft.log.len(),
            lancedb_record_count: self.lancedb.count(),
            events_pushed: self.metrics.events_pushed.load(Ordering::Relaxed),
            events_received: self.metrics.events_received.load(Ordering::Relaxed),
        }
    }

    pub async fn replicated_state(&self) -> MeshConsensusState {
        self.raft.lock().await.get_replicated_state().clone()
    }

    // ========================================================================
    // Server-Side HTTP/2 (`h2`) Request Dispatch
    // ========================================================================

    async fn serve_h2_connection<S>(&self, stream: S, mut shutdown_rx: watch::Receiver<bool>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut builder = h2::server::Builder::new();
        builder.initial_window_size(4 * 1024 * 1024);
        builder.initial_connection_window_size(8 * 1024 * 1024);
        builder.max_concurrent_streams(256);

        let mut h2_conn = match builder.handshake::<_, Bytes>(stream).await {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(error = %e, "h2 server handshake failed");
                return;
            }
        };

        loop {
            let next = tokio::select! {
                res = h2_conn.accept() => res,
                _ = shutdown_rx.changed() => {
                    h2_conn.graceful_shutdown();
                    None
                }
            };
            let Some(res) = next else { break };
            match res {
                Ok((req, respond)) => {
                    let srv = self.clone_arc_refs();
                    let sd = shutdown_rx.clone();
                    tokio::spawn(async move {
                        srv.handle_h2_stream(req, respond, sd).await;
                    });
                }
                Err(e) => {
                    tracing::debug!(error = %e, "h2 server accept frame error");
                    break;
                }
            }
        }
    }

    fn clone_arc_refs(&self) -> Self {
        Self {
            config: self.config.clone(),
            identity: self.identity.clone(),
            local_addr: self.local_addr,
            raft: Arc::clone(&self.raft),
            lancedb: Arc::clone(&self.lancedb),
            peer_endpoints: Arc::clone(&self.peer_endpoints),
            peer_pubkeys: Arc::clone(&self.peer_pubkeys),
            partitioned_peers: Arc::clone(&self.partitioned_peers),
            h2_clients: Arc::clone(&self.h2_clients),
            commit_broadcast_tx: self.commit_broadcast_tx.clone(),
            apply_notify: Arc::clone(&self.apply_notify),
            replay_windows: Arc::clone(&self.replay_windows),
            nonce_counter: Arc::clone(&self.nonce_counter),
            cached_snapshot: Arc::clone(&self.cached_snapshot),
            subscription_tasks: Arc::clone(&self.subscription_tasks),
            shutdown_tx: self.shutdown_tx.clone(),
            server_task: Arc::clone(&self.server_task),
            metrics: Arc::clone(&self.metrics),
        }
    }

    async fn send_grpc_error(
        respond: h2::server::SendResponse<Bytes>,
        grpc_status: u32,
        message: &str,
    ) {
        let resp = http::Response::builder()
            .status(http::StatusCode::OK)
            .header("content-type", "application/grpc")
            .header("grpc-status", grpc_status.to_string())
            .header("grpc-message", sanitize_grpc_header_msg(message))
            .body(())
            .unwrap();
        let mut respond = respond;
        let _ = respond.send_response(resp, true);
    }

    async fn send_grpc_unary<M: ProstMessage>(
        respond: h2::server::SendResponse<Bytes>,
        msg: &M,
    ) {
        let framed = match encode_grpc_frame(msg) {
            Ok(b) => b,
            Err(e) => {
                Self::send_grpc_error(respond, 13, &e.to_string()).await;
                return;
            }
        };
        let resp = http::Response::builder()
            .status(http::StatusCode::OK)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let mut respond = respond;
        let Ok(mut send_stream) = respond.send_response(resp, false) else {
            return;
        };
        if h2_send_all(&mut send_stream, framed, false).await.is_ok() {
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            let _ = send_stream.send_trailers(trailers);
        }
    }

    async fn handle_h2_stream(
        &self,
        req: http::Request<h2::RecvStream>,
        respond: h2::server::SendResponse<Bytes>,
        shutdown_rx: watch::Receiver<bool>,
    ) {
        let (parts, mut recv_stream) = req.into_parts();
        let path = parts.uri.path().to_string();

        match path.as_str() {
            GRPC_METHOD_APPEND_ENTRIES => {
                let frames = match h2_read_all_frames(&mut recv_stream).await {
                    Ok(f) => f,
                    Err(e) => {
                        Self::send_grpc_error(respond, 3, &e.to_string()).await;
                        return;
                    }
                };
                let Some(raw) = frames.into_iter().next() else {
                    Self::send_grpc_error(respond, 3, "Missing AppendEntriesRequest").await;
                    return;
                };
                let rpc = match proto::AppendEntriesRequest::decode(raw) {
                    Ok(r) => r,
                    Err(e) => {
                        Self::send_grpc_error(respond, 3, &format!("Protobuf decode error: {e}"))
                            .await;
                        return;
                    }
                };
                match self.handle_append_entries_rpc(rpc).await {
                    Ok(reply) => Self::send_grpc_unary(respond, &reply).await,
                    Err((code, msg)) => Self::send_grpc_error(respond, code, &msg).await,
                }
            }
            GRPC_METHOD_REQUEST_VOTE => {
                let frames = match h2_read_all_frames(&mut recv_stream).await {
                    Ok(f) => f,
                    Err(e) => {
                        Self::send_grpc_error(respond, 3, &e.to_string()).await;
                        return;
                    }
                };
                let Some(raw) = frames.into_iter().next() else {
                    Self::send_grpc_error(respond, 3, "Missing RequestVoteRequest").await;
                    return;
                };
                let rpc = match proto::RequestVoteRequest::decode(raw) {
                    Ok(r) => r,
                    Err(e) => {
                        Self::send_grpc_error(respond, 3, &format!("Protobuf decode error: {e}"))
                            .await;
                        return;
                    }
                };
                match self.handle_request_vote_rpc(rpc).await {
                    Ok(reply) => Self::send_grpc_unary(respond, &reply).await,
                    Err((code, msg)) => Self::send_grpc_error(respond, code, &msg).await,
                }
            }
            GRPC_METHOD_INSTALL_SNAPSHOT => {
                let frames = match h2_read_all_frames(&mut recv_stream).await {
                    Ok(f) => f,
                    Err(e) => {
                        Self::send_grpc_error(respond, 3, &e.to_string()).await;
                        return;
                    }
                };
                if frames.is_empty() {
                    Self::send_grpc_error(respond, 3, "Missing InstallSnapshotChunk").await;
                    return;
                }
                let mut chunks = Vec::with_capacity(frames.len());
                for f in frames {
                    match proto::InstallSnapshotChunk::decode(f) {
                        Ok(c) => chunks.push(c),
                        Err(e) => {
                            Self::send_grpc_error(
                                respond,
                                3,
                                &format!("Decode InstallSnapshotChunk: {e}"),
                            )
                            .await;
                            return;
                        }
                    }
                }
                match self.handle_install_snapshot_rpc(chunks).await {
                    Ok(reply) => Self::send_grpc_unary(respond, &reply).await,
                    Err((code, msg)) => Self::send_grpc_error(respond, code, &msg).await,
                }
            }
            GRPC_METHOD_SUBSCRIBE_LOG_EVENTS => {
                let first = match h2_read_first_frame(&mut recv_stream).await {
                    Ok(Some(f)) => f,
                    Ok(None) => {
                        Self::send_grpc_error(respond, 3, "Missing SubscribeLogRequest").await;
                        return;
                    }
                    Err(e) => {
                        Self::send_grpc_error(respond, 3, &e.to_string()).await;
                        return;
                    }
                };
                let sub_req = match proto::SubscribeLogRequest::decode(first) {
                    Ok(r) => r,
                    Err(e) => {
                        Self::send_grpc_error(
                            respond,
                            3,
                            &format!("Decode SubscribeLogRequest: {e}"),
                        )
                        .await;
                        return;
                    }
                };
                self.handle_subscribe_log_events_stream(sub_req, respond, shutdown_rx)
                    .await;
            }
            _ => {
                Self::send_grpc_error(respond, 12, &format!("Unimplemented RPC method: {path}"))
                    .await;
            }
        }
    }

    async fn verify_incoming_auth<M: ProstMessage>(
        &self,
        domain: &[u8],
        unsigned_msg: &M,
        node_id: &str,
        peer_id: &str,
        pubkey_proto: &[u8],
        sig: &[u8],
        nonce: u64,
    ) -> std::result::Result<(), (u32, String)> {
        if self.is_peer_partitioned(node_id, peer_id).await {
            return Err((14, format!("Peer {node_id} partitioned")));
        }
        if !self.config.require_ed25519_auth {
            return Ok(());
        }
        let pinned = {
            let keys = self.peer_pubkeys.read().await;
            keys.get(node_id).or_else(|| keys.get(peer_id)).cloned()
        };
        if let Err(e) = verify_domain_proto(
            domain,
            unsigned_msg,
            peer_id,
            pubkey_proto,
            sig,
            pinned.as_ref(),
        ) {
            self.metrics.rejected_auth_count.fetch_add(1, Ordering::Relaxed);
            return Err((16, e.to_string()));
        }
        if nonce > 0 {
            let mut windows = self.replay_windows.lock().await;
            let win = windows.entry(peer_id.to_string()).or_default();
            if let Err(e) = win.validate_and_record(peer_id, nonce) {
                self.metrics.rejected_auth_count.fetch_add(1, Ordering::Relaxed);
                return Err((16, e.to_string()));
            }
        }
        Ok(())
    }

    async fn handle_append_entries_rpc(
        &self,
        req: proto::AppendEntriesRequest,
    ) -> std::result::Result<proto::AppendEntriesReply, (u32, String)> {
        let mut unsigned = req.clone();
        unsigned.ed25519_signature.clear();
        self.verify_incoming_auth(
            b"HGB_GRPC_APPEND_V1:",
            &unsigned,
            &req.leader_id,
            &req.sender_peer_id,
            &req.sender_pubkey_proto,
            &req.ed25519_signature,
            req.nonce,
        )
        .await?;

        let mut raft_entries = Vec::with_capacity(req.entries.len());
        for pe in &req.entries {
            match proto_to_log_entry(pe) {
                Ok(e) => raft_entries.push(e),
                Err(e) => return Err((3, e.to_string())),
            }
        }
        let raft_req = RaftAppendEntriesRequest {
            term: req.term,
            leader_id: req.leader_id,
            prev_log_index: req.prev_log_index,
            prev_log_term: req.prev_log_term,
            entries: raft_entries,
            leader_commit: req.leader_commit,
        };

        let resp = {
            let mut raft = self.raft.lock().await;
            raft.handle_append_entries(&raft_req)
        };
        self.metrics
            .append_entries_handled
            .fetch_add(1, Ordering::Relaxed);
        if !resp.success && resp.term > req.term {
            self.metrics.rejected_term_count.fetch_add(1, Ordering::Relaxed);
        }

        Ok(proto::AppendEntriesReply {
            term: resp.term,
            success: resp.success,
            match_index: resp.match_index,
            reason: resp.reason.unwrap_or_default(),
            responder_peer_id: self.identity.peer_id_string(),
        })
    }

    async fn handle_request_vote_rpc(
        &self,
        req: proto::RequestVoteRequest,
    ) -> std::result::Result<proto::RequestVoteReply, (u32, String)> {
        let mut unsigned = req.clone();
        unsigned.ed25519_signature.clear();
        self.verify_incoming_auth(
            b"HGB_GRPC_VOTE_V1:",
            &unsigned,
            &req.candidate_id,
            &req.sender_peer_id,
            &req.sender_pubkey_proto,
            &req.ed25519_signature,
            req.nonce,
        )
        .await?;

        let raft_req = RaftRequestVoteRequest {
            term: req.term,
            candidate_id: req.candidate_id,
            last_log_index: req.last_log_index,
            last_log_term: req.last_log_term,
        };
        let resp = self.raft.lock().await.handle_request_vote(&raft_req);
        Ok(proto::RequestVoteReply {
            term: resp.term,
            vote_granted: resp.vote_granted,
            reason: resp.reason.unwrap_or_default(),
            responder_peer_id: self.identity.peer_id_string(),
        })
    }

    async fn handle_install_snapshot_rpc(
        &self,
        chunks: Vec<proto::InstallSnapshotChunk>,
    ) -> std::result::Result<proto::InstallSnapshotReply, (u32, String)> {
        let mut last_resp = RaftInstallSnapshotResponse {
            term: 0,
            success: false,
            next_offset: 0,
            last_included_index: 0,
            reason: Some("No snapshot chunks".to_string()),
        };

        for ch in chunks {
            let mut unsigned = ch.clone();
            unsigned.ed25519_signature.clear();
            self.verify_incoming_auth(
                b"HGB_GRPC_SNAP_V1:",
                &unsigned,
                &ch.leader_id,
                &ch.sender_peer_id,
                &ch.sender_pubkey_proto,
                &ch.ed25519_signature,
                ch.nonce,
            )
            .await?;

            self.metrics
                .snapshot_chunks_received
                .fetch_add(1, Ordering::Relaxed);

            let raft_req = RaftInstallSnapshotRequest {
                term: ch.term,
                leader_id: ch.leader_id,
                last_included_index: ch.last_included_index,
                last_included_term: ch.last_included_term,
                offset: ch.offset,
                data: ch.data,
                done: ch.done,
                snapshot_digest: ch.snapshot_digest,
            };

            let resp = self.raft.lock().await.install_snapshot_chunk(raft_req);
            let ok = resp.success;
            last_resp = resp;
            if !ok {
                break;
            }
        }

        Ok(proto::InstallSnapshotReply {
            term: last_resp.term,
            success: last_resp.success,
            next_offset: last_resp.next_offset,
            last_included_index: last_resp.last_included_index,
            reason: last_resp.reason.unwrap_or_default(),
            responder_peer_id: self.identity.peer_id_string(),
        })
    }

    async fn handle_subscribe_log_events_stream(
        &self,
        req: proto::SubscribeLogRequest,
        respond: h2::server::SendResponse<Bytes>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut unsigned = req.clone();
        unsigned.ed25519_signature.clear();
        if let Err((code, msg)) = self
            .verify_incoming_auth(
                b"HGB_GRPC_SUB_V1:",
                &unsigned,
                &req.subscriber_id,
                &req.subscriber_peer_id,
                &req.subscriber_pubkey_proto,
                &req.ed25519_signature,
                req.nonce,
            )
            .await
        {
            Self::send_grpc_error(respond, code, &msg).await;
            return;
        }

        // Subscribe BEFORE snapshotting applied_history so zero commits are missed in between.
        let mut rx = self.commit_broadcast_tx.subscribe();

        let (backlog_events, mut last_pushed_idx) = {
            let raft = self.raft.lock().await;
            let mut backlog = Vec::new();
            let mut max_idx = req.from_index.saturating_sub(1);
            for entry in &raft.applied_history {
                if entry.index >= req.from_index {
                    if let Ok(evt) = self.build_committed_event(entry, raft.commit_index) {
                        max_idx = max_idx.max(entry.index);
                        backlog.push(evt);
                    }
                }
            }
            (backlog, max_idx)
        };

        let response = http::Response::builder()
            .status(http::StatusCode::OK)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let mut respond = respond;
        let Ok(mut send_stream) = respond.send_response(response, false) else {
            return;
        };

        for evt in backlog_events {
            if let Ok(frame) = encode_grpc_frame(&evt) {
                if h2_send_all(&mut send_stream, frame, false).await.is_err() {
                    return;
                }
                self.metrics.events_pushed.fetch_add(1, Ordering::Relaxed);
            }
        }

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                recv_res = rx.recv() => {
                    match recv_res {
                        Ok(evt) => {
                            if self.is_peer_partitioned(&req.subscriber_id, &req.subscriber_peer_id).await {
                                continue;
                            }
                            if evt.log_index > last_pushed_idx {
                                last_pushed_idx = evt.log_index;
                                let Ok(frame) = encode_grpc_frame(&evt) else { continue };
                                if h2_send_all(&mut send_stream, frame, false).await.is_err() {
                                    break;
                                }
                                self.metrics.events_pushed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let catchup = {
                                let raft = self.raft.lock().await;
                                let mut items = Vec::new();
                                for entry in &raft.applied_history {
                                    if entry.index > last_pushed_idx {
                                        if let Ok(evt) = self.build_committed_event(entry, raft.commit_index) {
                                            items.push(evt);
                                        }
                                    }
                                }
                                items
                            };
                            for evt in catchup {
                                last_pushed_idx = last_pushed_idx.max(evt.log_index);
                                let Ok(frame) = encode_grpc_frame(&evt) else { continue };
                                if h2_send_all(&mut send_stream, frame, false).await.is_err() {
                                    return;
                                }
                                self.metrics.events_pushed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }

        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        let _ = send_stream.send_trailers(trailers);
    }

    // ========================================================================
    // Signed Request Builders & Event Push Helpers
    // ========================================================================

    fn sign_append_request(
        &self,
        req: &RaftAppendEntriesRequest,
    ) -> Result<proto::AppendEntriesRequest> {
        let mut entries = Vec::with_capacity(req.entries.len());
        for e in &req.entries {
            entries.push(log_entry_to_proto(e)?);
        }
        let mut msg = proto::AppendEntriesRequest {
            term: req.term,
            leader_id: req.leader_id.clone(),
            prev_log_index: req.prev_log_index,
            prev_log_term: req.prev_log_term,
            entries,
            leader_commit: req.leader_commit,
            sender_peer_id: self.identity.peer_id_string(),
            sender_pubkey_proto: self.identity.public_key().encode_protobuf(),
            ed25519_signature: Vec::new(),
            nonce: self.next_nonce(),
        };
        msg.ed25519_signature = sign_domain_proto(&self.identity, b"HGB_GRPC_APPEND_V1:", &msg)?;
        Ok(msg)
    }

    fn sign_vote_request(
        &self,
        req: &RaftRequestVoteRequest,
    ) -> Result<proto::RequestVoteRequest> {
        let mut msg = proto::RequestVoteRequest {
            term: req.term,
            candidate_id: req.candidate_id.clone(),
            last_log_index: req.last_log_index,
            last_log_term: req.last_log_term,
            sender_peer_id: self.identity.peer_id_string(),
            sender_pubkey_proto: self.identity.public_key().encode_protobuf(),
            ed25519_signature: Vec::new(),
            nonce: self.next_nonce(),
        };
        msg.ed25519_signature = sign_domain_proto(&self.identity, b"HGB_GRPC_VOTE_V1:", &msg)?;
        Ok(msg)
    }

    fn sign_snapshot_chunk(
        &self,
        req: &RaftInstallSnapshotRequest,
    ) -> Result<proto::InstallSnapshotChunk> {
        let mut msg = proto::InstallSnapshotChunk {
            term: req.term,
            leader_id: req.leader_id.clone(),
            last_included_index: req.last_included_index,
            last_included_term: req.last_included_term,
            offset: req.offset,
            data: req.data.clone(),
            done: req.done,
            snapshot_digest: req.snapshot_digest.clone(),
            sender_peer_id: self.identity.peer_id_string(),
            sender_pubkey_proto: self.identity.public_key().encode_protobuf(),
            ed25519_signature: Vec::new(),
            nonce: self.next_nonce(),
        };
        msg.ed25519_signature = sign_domain_proto(&self.identity, b"HGB_GRPC_SNAP_V1:", &msg)?;
        Ok(msg)
    }

    fn sign_subscribe_request(
        &self,
        from_index: u64,
        current_term: u64,
    ) -> Result<proto::SubscribeLogRequest> {
        let mut msg = proto::SubscribeLogRequest {
            subscriber_id: self.config.node_id.clone(),
            subscriber_peer_id: self.identity.peer_id_string(),
            from_index,
            current_term,
            subscriber_pubkey_proto: self.identity.public_key().encode_protobuf(),
            ed25519_signature: Vec::new(),
            nonce: self.next_nonce(),
        };
        msg.ed25519_signature = sign_domain_proto(&self.identity, b"HGB_GRPC_SUB_V1:", &msg)?;
        Ok(msg)
    }

    fn build_committed_event(
        &self,
        entry: &DistributedLogEntry,
        leader_commit: u64,
    ) -> Result<proto::CommittedVectorEvent> {
        let proto_entry = log_entry_to_proto(entry)?;
        let mut evt = proto::CommittedVectorEvent {
            term: entry.term,
            log_index: entry.index,
            leader_commit,
            leader_id: self.config.node_id.clone(),
            leader_peer_id: self.identity.peer_id_string(),
            vector_payload: proto_entry.vector_payload.clone(),
            entry_checksum: entry.checksum.clone(),
            leader_pubkey_proto: self.identity.public_key().encode_protobuf(),
            ed25519_signature: Vec::new(),
            committed_at_ms: now_epoch_ms(),
            log_entry: Some(proto_entry),
        };
        evt.ed25519_signature = sign_domain_proto(&self.identity, b"HGB_GRPC_EVT_V1:", &evt)?;
        Ok(evt)
    }

    fn publish_committed_indices(&self, raft: &RaftNode, committed_indices: &[u64]) {
        for &idx in committed_indices {
            if idx <= raft.last_included_index {
                continue;
            }
            let off = (idx - raft.last_included_index - 1) as usize;
            if let Some(entry) = raft.log.get(off) {
                if let Ok(evt) = self.build_committed_event(entry, raft.commit_index) {
                    let _ = self.commit_broadcast_tx.send(evt);
                }
            }
        }
    }

    // ========================================================================
    // Follower Server-Streaming Subscription Client (`SubscribeLogEvents`)
    // ========================================================================

    /// Opens a persistent HTTP/2 gRPC server-streaming subscription to `peer_id` and awaits
    /// initial `200 OK` response headers (guaranteeing leader subscription registration).
    pub async fn subscribe_to_peer(&self, peer_id: &str) -> Result<()> {
        let ep = self
            .peer_endpoints
            .read()
            .await
            .get(peer_id)
            .cloned()
            .ok_or_else(|| MeshError::NotFound(format!("Unknown peer endpoint for {peer_id}")))?;
        let (from_index, current_term) = {
            let raft = self.raft.lock().await;
            (raft.last_applied + 1, raft.current_term)
        };
        let client = self.get_h2_client(&ep).await;
        let sub_req = self.sign_subscribe_request(from_index, current_term)?;
        let mut recv_stream = client
            .open_subscribe_stream(&sub_req, self.rpc_timeout())
            .await?;

        let node = self.clone_arc_refs();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let peer_key = peer_id.to_string();

        let handle = tokio::spawn(async move {
            let mut decoder = GrpcFrameDecoder::new();
            loop {
                let chunk_opt = tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    c = recv_stream.data() => c,
                };
                let Some(chunk_res) = chunk_opt else { break };
                let Ok(chunk) = chunk_res else { break };
                let len = chunk.len();
                decoder.push(&chunk);
                if len > 0 {
                    let _ = recv_stream.flow_control().release_capacity(len);
                }
                while let Ok(Some(raw)) = decoder.next_frame() {
                    if let Ok(evt) = proto::CommittedVectorEvent::decode(raw) {
                        let _ = node.apply_pushed_commit_event(evt).await;
                    }
                }
            }
        });

        let mut tasks = self.subscription_tasks.lock().await;
        if let Some(prev) = tasks.insert(peer_key, handle) {
            prev.abort();
        }
        Ok(())
    }

    async fn apply_pushed_commit_event(&self, evt: proto::CommittedVectorEvent) -> Result<()> {
        if self
            .is_peer_partitioned(&evt.leader_id, &evt.leader_peer_id)
            .await
        {
            return Err(MeshError::Network(format!(
                "Ignoring event from partitioned leader {}",
                evt.leader_id
            )));
        }

        if self.config.require_ed25519_auth {
            let mut unsigned = evt.clone();
            unsigned.ed25519_signature.clear();
            let pinned = {
                let keys = self.peer_pubkeys.read().await;
                keys.get(&evt.leader_id)
                    .or_else(|| keys.get(&evt.leader_peer_id))
                    .cloned()
            };
            verify_domain_proto(
                b"HGB_GRPC_EVT_V1:",
                &unsigned,
                &evt.leader_peer_id,
                &evt.leader_pubkey_proto,
                &evt.ed25519_signature,
                pinned.as_ref(),
            )
            .map_err(|e| {
                self.metrics.rejected_auth_count.fetch_add(1, Ordering::Relaxed);
                e
            })?;
        }

        self.metrics.events_received.fetch_add(1, Ordering::Relaxed);

        let mut raft = self.raft.lock().await;
        if evt.term < raft.current_term {
            self.metrics.rejected_term_count.fetch_add(1, Ordering::Relaxed);
            return Err(MeshError::Consensus(format!(
                "Stale CommittedVectorEvent term {} < local {}",
                evt.term, raft.current_term
            )));
        }
        if evt.term > raft.current_term {
            raft.current_term = evt.term;
            raft.role = RaftRole::Follower;
            raft.voted_for = None;
        }
        if !evt.leader_id.is_empty() {
            raft.current_leader = Some(evt.leader_id.clone());
        }

        if evt.log_index <= raft.last_applied {
            return Ok(());
        }

        let term_at_idx = raft.get_entry_term(evt.log_index);
        if term_at_idx.is_none() && evt.log_index == raft.last_log_index() + 1 {
            if let Some(ref proto_entry) = evt.log_entry {
                let entry = proto_to_log_entry(proto_entry)?;
                if !entry.verify_checksum() {
                    return Err(MeshError::Consensus(format!(
                        "CommittedVectorEvent entry checksum mismatch at index {}",
                        entry.index
                    )));
                }
                raft.log.push(entry);
            }
        }

        if raft.get_entry_term(evt.log_index) == Some(evt.term) {
            raft.commit_index = raft.commit_index.max(evt.log_index);
            raft.apply_committed_entries();
        }
        Ok(())
    }

    // ========================================================================
    // Raft Leader Election, Replication, Snapshot Streaming & Vector API
    // ========================================================================

    /// Conducts a real HTTP/2 gRPC `RequestVote` election and announces leadership.
    pub async fn elect_leader(&self) -> Result<u64> {
        let step = self.raft.lock().await.trigger_election();
        self.finish_election_step(step).await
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
                let timeout = self.rpc_timeout();
                let mut handles = Vec::with_capacity(peers.len());

                for peer_id in peers {
                    if self.is_peer_partitioned(&peer_id, "").await {
                        continue;
                    }
                    let Some(ep) = eps.get(&peer_id).cloned() else {
                        continue;
                    };
                    let proto_req = self.sign_vote_request(&vote_request)?;
                    let client = self.get_h2_client(&ep).await;
                    handles.push(tokio::spawn(async move {
                        let Ok(frame) = encode_grpc_frame(&proto_req) else {
                            return (peer_id, Err(MeshError::Serialization("encode vote".into())));
                        };
                        let res = client
                            .call_frames::<proto::RequestVoteReply>(
                                GRPC_METHOD_REQUEST_VOTE,
                                vec![frame],
                                timeout,
                            )
                            .await;
                        (peer_id, res)
                    }));
                }

                let mut won = false;
                let (quorum, votes_got) = {
                    let mut raft = self.raft.lock().await;
                    for h in handles {
                        if let Ok((peer_id, Ok(rep))) = h.await {
                            let resp = RaftRequestVoteResponse {
                                term: rep.term,
                                vote_granted: rep.vote_granted,
                                reason: if rep.reason.is_empty() {
                                    None
                                } else {
                                    Some(rep.reason)
                                },
                            };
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
                    self.metrics
                        .rejected_quorum_count
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(MeshError::QuorumNotReached {
                        required: quorum,
                        achieved: votes_got,
                    });
                }

                let _ = self.replicate_to_peers().await;
                Ok(term)
            }
        }
    }

    async fn build_snapshot_chunks_locked(
        &self,
        raft: &mut RaftNode,
    ) -> Result<Vec<RaftInstallSnapshotRequest>> {
        let target_idx = raft.last_applied;
        let bundle_bytes = {
            let mut cache = self.cached_snapshot.lock().await;
            if let Some((cached_idx, ref bytes)) = *cache {
                if cached_idx == target_idx {
                    bytes.clone()
                } else {
                    let bundle = self.lancedb.export_snapshot_bundle().map_err(|e| {
                        MeshError::InvalidState(format!(
                            "LanceDB export_snapshot_bundle failed: {e}"
                        ))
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

    /// Compacts the Raft log up to `last_applied` and exports a BLAKE3-verified `LanceDatasetSnapshotBundle`.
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

    /// Replicates uncommitted entries, commits on quorum, and immediately broadcasts `CommittedVectorEvent`s
    /// over open HTTP/2 `SubscribeLogEvents` streams (plus `InstallSnapshot` streaming for lagging peers).
    pub async fn replicate_to_peers(&self) -> Result<Vec<u64>> {
        let mut all_committed = Vec::new();
        let eps = self.peer_endpoints.read().await.clone();
        let timeout = self.rpc_timeout();

        for _round in 0..8 {
            enum PeerWork {
                Snapshot(Vec<RaftInstallSnapshotRequest>),
                Append(RaftAppendEntriesRequest),
            }

            let mut work_items: Vec<(String, String, PeerWork)> = Vec::new();
            {
                let mut raft = self.raft.lock().await;
                if raft.role != RaftRole::Leader {
                    return Err(MeshError::NotLeader);
                }
                let l_last_log = raft.last_log_index();
                let mut peers: Vec<String> = raft.peers.iter().cloned().collect();
                peers.sort();
                let mut cached_chunks: Option<Vec<RaftInstallSnapshotRequest>> = None;

                for peer_id in peers {
                    if self.is_peer_partitioned(&peer_id, "").await {
                        continue;
                    }
                    let Some(ep) = eps.get(&peer_id).cloned() else {
                        continue;
                    };
                    if raft.peer_needs_snapshot(&peer_id) {
                        if cached_chunks.is_none() {
                            cached_chunks =
                                Some(self.build_snapshot_chunks_locked(&mut raft).await?);
                        }
                        if let Some(ref chunks) = cached_chunks {
                            work_items.push((peer_id, ep, PeerWork::Snapshot(chunks.clone())));
                        }
                    } else {
                        let peer_match = *raft.match_index.get(&peer_id).unwrap_or(&0);
                        if _round == 0 || peer_match < l_last_log {
                            if let Some(ae) = raft.build_append_entries_for_peer(&peer_id) {
                                work_items.push((peer_id, ep, PeerWork::Append(ae)));
                            }
                        }
                    }
                }
            }

            if work_items.is_empty() {
                break;
            }

            enum PeerOutcome {
                Snapshot(Result<proto::InstallSnapshotReply>),
                Append(Result<proto::AppendEntriesReply>),
            }

            let mut handles = Vec::with_capacity(work_items.len());
            for (peer_id, ep, work) in work_items {
                let client = self.get_h2_client(&ep).await;
                let signed_work = match work {
                    PeerWork::Snapshot(chunks) => {
                        let mut frames = Vec::with_capacity(chunks.len());
                        for ch in &chunks {
                            let p = self.sign_snapshot_chunk(ch)?;
                            frames.push(encode_grpc_frame(&p)?);
                        }
                        Ok(frames)
                    }
                    PeerWork::Append(ae) => {
                        let p = self.sign_append_request(&ae)?;
                        Err(encode_grpc_frame(&p)?)
                    }
                };

                handles.push(tokio::spawn(async move {
                    let outcome = match signed_work {
                        Ok(snap_frames) => PeerOutcome::Snapshot(
                            client
                                .call_frames::<proto::InstallSnapshotReply>(
                                    GRPC_METHOD_INSTALL_SNAPSHOT,
                                    snap_frames,
                                    timeout,
                                )
                                .await,
                        ),
                        Err(ae_frame) => PeerOutcome::Append(
                            client
                                .call_frames::<proto::AppendEntriesReply>(
                                    GRPC_METHOD_APPEND_ENTRIES,
                                    vec![ae_frame],
                                    timeout,
                                )
                                .await,
                        ),
                    };
                    (peer_id, outcome)
                }));
            }

            let mut any_retry = false;
            {
                let mut raft = self.raft.lock().await;
                for h in handles {
                    if let Ok((peer_id, outcome)) = h.await {
                        match outcome {
                            PeerOutcome::Snapshot(Ok(rep)) => {
                                let resp = RaftInstallSnapshotResponse {
                                    term: rep.term,
                                    success: rep.success,
                                    next_offset: rep.next_offset,
                                    last_included_index: rep.last_included_index,
                                    reason: if rep.reason.is_empty() {
                                        None
                                    } else {
                                        Some(rep.reason)
                                    },
                                };
                                let installed =
                                    raft.handle_install_snapshot_response(&peer_id, &resp)?;
                                if installed && resp.last_included_index < raft.last_log_index() {
                                    any_retry = true;
                                }
                            }
                            PeerOutcome::Append(Ok(rep)) => {
                                let resp = RaftAppendEntriesResponse {
                                    term: rep.term,
                                    success: rep.success,
                                    match_index: rep.match_index,
                                    reason: if rep.reason.is_empty() {
                                        None
                                    } else {
                                        Some(rep.reason)
                                    },
                                };
                                if !resp.success {
                                    any_retry = true;
                                }
                                let newly =
                                    raft.handle_append_entries_response(&peer_id, &resp)?;
                                if !newly.is_empty() {
                                    self.publish_committed_indices(&raft, &newly);
                                    all_committed.extend(newly);
                                }
                            }
                            PeerOutcome::Snapshot(Err(_)) | PeerOutcome::Append(Err(_)) => {}
                        }
                    }
                }
                if raft.role != RaftRole::Leader {
                    return Err(MeshError::NotLeader);
                }
            }

            if !any_retry {
                break;
            }
        }

        Ok(all_committed)
    }

    /// Streams chunked `InstallSnapshotChunk` frames over HTTP/2 `/hagibis.mesh.v1.RaftVectorSync/InstallSnapshot`
    /// to synchronize a lagging peer, followed by any incremental log entries.
    pub async fn sync_peer_with_snapshot(&self, peer_id: &str) -> Result<u64> {
        if self.is_peer_partitioned(peer_id, "").await {
            return Err(MeshError::Network(format!("Peer {peer_id} is partitioned")));
        }
        let ep = self
            .peer_endpoints
            .read()
            .await
            .get(peer_id)
            .cloned()
            .ok_or_else(|| MeshError::NotFound(format!("Unknown peer endpoint for {peer_id}")))?;
        let client = self.get_h2_client(&ep).await;
        let timeout = self.rpc_timeout();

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
            let mut frames = Vec::with_capacity(chunks.len());
            for ch in &chunks {
                let signed = self.sign_snapshot_chunk(ch)?;
                frames.push(encode_grpc_frame(&signed)?);
            }
            let rep = client
                .call_frames::<proto::InstallSnapshotReply>(
                    GRPC_METHOD_INSTALL_SNAPSHOT,
                    frames,
                    timeout,
                )
                .await?;
            let resp = RaftInstallSnapshotResponse {
                term: rep.term,
                success: rep.success,
                next_offset: rep.next_offset,
                last_included_index: rep.last_included_index,
                reason: if rep.reason.is_empty() {
                    None
                } else {
                    Some(rep.reason)
                },
            };
            if !resp.success {
                return Err(MeshError::Consensus(
                    resp.reason
                        .unwrap_or_else(|| "InstallSnapshot rejected".to_string()),
                ));
            }
            let mut raft = self.raft.lock().await;
            raft.handle_install_snapshot_response(peer_id, &resp)?;
        }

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
            let signed = self.sign_append_request(&ae)?;
            let frame = encode_grpc_frame(&signed)?;
            let rep = client
                .call_frames::<proto::AppendEntriesReply>(
                    GRPC_METHOD_APPEND_ENTRIES,
                    vec![frame],
                    timeout,
                )
                .await?;
            let resp = RaftAppendEntriesResponse {
                term: rep.term,
                success: rep.success,
                match_index: rep.match_index,
                reason: if rep.reason.is_empty() {
                    None
                } else {
                    Some(rep.reason)
                },
            };
            let mut raft = self.raft.lock().await;
            let newly = raft.handle_append_entries_response(peer_id, &resp)?;
            if !newly.is_empty() {
                self.publish_committed_indices(&raft, &newly);
            }
            if resp.success && resp.match_index >= raft.last_log_index() {
                break;
            }
        }

        let raft = self.raft.lock().await;
        Ok(*raft.match_index.get(peer_id).unwrap_or(&0))
    }

    /// Sends a direct signed `AppendEntriesRequest` over HTTP/2 gRPC (e.g., to verify lower-term rejection).
    pub async fn send_raw_append_entries(
        &self,
        peer_id: &str,
        req: &RaftAppendEntriesRequest,
    ) -> Result<RaftAppendEntriesResponse> {
        let ep = self
            .peer_endpoints
            .read()
            .await
            .get(peer_id)
            .cloned()
            .ok_or_else(|| MeshError::NotFound(format!("Unknown peer endpoint for {peer_id}")))?;
        let client = self.get_h2_client(&ep).await;
        let signed = self.sign_append_request(req)?;
        let frame = encode_grpc_frame(&signed)?;
        let rep = client
            .call_frames::<proto::AppendEntriesReply>(
                GRPC_METHOD_APPEND_ENTRIES,
                vec![frame],
                self.rpc_timeout(),
            )
            .await?;
        Ok(RaftAppendEntriesResponse {
            term: rep.term,
            success: rep.success,
            match_index: rep.match_index,
            reason: if rep.reason.is_empty() {
                None
            } else {
                Some(rep.reason)
            },
        })
    }

    /// Sends an arbitrary `proto::AppendEntriesRequest` (for testing Ed25519 signature rejection).
    pub async fn send_raw_proto_append_entries(
        &self,
        peer_id: &str,
        proto_req: &proto::AppendEntriesRequest,
    ) -> Result<proto::AppendEntriesReply> {
        let ep = self
            .peer_endpoints
            .read()
            .await
            .get(peer_id)
            .cloned()
            .ok_or_else(|| MeshError::NotFound(format!("Unknown peer endpoint for {peer_id}")))?;
        let client = self.get_h2_client(&ep).await;
        let frame = encode_grpc_frame(proto_req)?;
        client
            .call_frames::<proto::AppendEntriesReply>(
                GRPC_METHOD_APPEND_ENTRIES,
                vec![frame],
                self.rpc_timeout(),
            )
            .await
    }

    /// Proposes an AST optimization vector directly on this node (Leader only).
    /// Commits via HTTP/2 gRPC quorum replication and immediately pushes `CommittedVectorEvent`s
    /// to all active `SubscribeLogEvents` streams.
    pub async fn propose_ast_optimization(
        &self,
        proposal: AstOptimizationProposal,
    ) -> Result<AstOptimizationCommitReceipt> {
        let embedding = match proposal.embedding {
            Some(v) => {
                if v.len() != self.config.vector_dimension {
                    return Err(MeshError::InvalidState(format!(
                        "Embedding dimension {} does not match configured dimension {}",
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
            if raft.cluster_size() == 1 {
                self.publish_committed_indices(&raft, &[idx]);
            }
            (idx, raft.current_term, raft.cluster_size(), raft.quorum())
        };

        if cluster_size > 1 {
            self.replicate_to_peers().await?;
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
            self.metrics
                .rejected_quorum_count
                .fetch_add(1, Ordering::Relaxed);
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

    /// Executes a semantic k-NN (or hybrid vector + BM25) search against this node's live `LanceDbVectorEngine`.
    pub async fn query_ast_vectors(&self, req: AstVectorQueryRequest) -> Result<Vec<AstVectorHit>> {
        let query_vector = match req.query_vector {
            Some(v) => {
                if v.len() != self.config.vector_dimension {
                    return Err(MeshError::InvalidState(format!(
                        "Query vector dimension {} does not match dimension {}",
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

    /// Gracefully stops all active subscription streams, HTTP/2 clients, and the HTTP/2 server.
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        {
            let mut tasks = self.subscription_tasks.lock().await;
            for (_, handle) in tasks.drain() {
                handle.abort();
            }
        }
        {
            let mut clients = self.h2_clients.write().await;
            clients.clear();
        }
        if let Some(handle) = self.server_task.lock().await.take() {
            let _ = handle.await;
        }
    }
}
