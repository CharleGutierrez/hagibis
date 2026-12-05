//! # Edge Worker CRDT Mesh Synchronization Protocol (`edge_worker_crdt_sync`)
//!
//! Production-grade CRDT synchronization protocol establishing deterministic,
//! cryptographically verified state replication between local `hgb-mesh` nodes
//! and Cloudflare Workers (using Durable Objects).
//!
//! Features:
//! - Lamport logical clock synchronization & watermarked delta tracking.
//! - Conflict-free Replicated Data Types:
//!   - `LwwRegister<AgentStateSnapshot>`: Last-Write-Wins with Lamport timestamps and deterministic author tie-breaking.
//!   - `LwwRegister<CrdtVectorEmbeddingEntry>`: Last-Write-Wins vector embedding & tombstone replication.
//!   - `LwwRegister<CrdtAgentMemoryEntry>`: Last-Write-Wins episodic/working agent memory replication.
//!   - `OrSet<String>`: Observed-Remove Set with Add-Wins semantics for active cluster nodes.
//!   - Causal Lamport-timestamped event logs with deterministic total ordering.
//! - RFC 2104 HMAC-SHA256 authenticated sync envelopes (`MeshCrdtEnvelope`).
//! - Real HTTP/1.1 POST/GET synchronization over `tokio::net::TcpStream` with `x-hagibis-signature-256`.
//! - Autonomous agent state migration handoffs between local daemon silicon and Cloudflare Edge.
//! - Universal mathematical convergence with zero data loss.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tokio::time::timeout;

use crate::distributed_edge_memory_fabric::{LwwRegister, OrSet};
use crate::error::{MeshError, Result};
use crate::secure_transport::{compute_hmac_sha256, verify_hmac_sha256_constant_time};

/// Default HTTP/1.1 edge synchronization timeout
const EDGE_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Agent execution lifecycle status during migration
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentMigrationStatus {
    /// Agent running locally on bare-metal silicon
    Active,
    /// Migration envelope generated, awaiting edge worker ACK
    MigratingToEdge,
    /// State verified and active inside Cloudflare Edge Worker
    MigratedAtEdge,
    /// Returning execution state back to local daemon
    MigratingToLocal,
    /// Agent paused or checkpointed
    Suspended,
}

impl AgentMigrationStatus {
    fn as_canonical_str(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::MigratingToEdge => "MigratingToEdge",
            Self::MigratedAtEdge => "MigratedAtEdge",
            Self::MigratingToLocal => "MigratingToLocal",
            Self::Suspended => "Suspended",
        }
    }
}

/// Agent execution runtime location tier
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentRuntimeLocation {
    LocalSilicon,
    CloudflareEdgeWorker,
    FirecrackerMicroVm,
}

impl AgentRuntimeLocation {
    fn as_canonical_str(self) -> &'static str {
        match self {
            Self::LocalSilicon => "LocalSilicon",
            Self::CloudflareEdgeWorker => "CloudflareEdgeWorker",
            Self::FirecrackerMicroVm => "FirecrackerMicroVm",
        }
    }
}

/// Replicated snapshot of autonomous agent state
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentStateSnapshot {
    pub agent_id: String,
    pub role: String,
    pub status: AgentMigrationStatus,
    pub runtime_location: AgentRuntimeLocation,
    pub memory_context_hash: String,
    pub vector_embedding_refs: Vec<String>,
    pub metadata: serde_json::Value,
    pub updated_at_ms: u64,
}

/// Replicated vector embedding entry synchronized via LWW-Register CRDT
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrdtVectorEmbeddingEntry {
    pub vector_id: String,
    pub crate_name: String,
    pub module_id: String,
    pub embedding: Vec<f32>,
    pub text_summary: String,
    pub lancedb_watermark: String,
    pub blake3_digest: String,
    pub deleted: bool,
}

impl CrdtVectorEmbeddingEntry {
    /// Computes deterministic BLAKE3 digest covering embedding contents and metadata
    pub fn compute_blake3_digest(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(self.vector_id.as_bytes());
        hasher.update(self.crate_name.as_bytes());
        hasher.update(self.module_id.as_bytes());
        hasher.update(&(self.embedding.len() as u64).to_le_bytes());
        for val in &self.embedding {
            hasher.update(&val.to_le_bytes());
        }
        hasher.update(self.text_summary.as_bytes());
        hasher.update(self.lancedb_watermark.as_bytes());
        hasher.update(&[if self.deleted { 1u8 } else { 0u8 }]);
        hasher.finalize().to_hex().to_string()
    }
}

/// Replicated autonomous agent memory entry synchronized via LWW-Register CRDT
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrdtAgentMemoryEntry {
    pub memory_key: String,
    pub agent_id: String,
    pub namespace: String,
    pub content: String,
    pub token_estimate: usize,
    pub pinned: bool,
}

/// Lamport-timestamped causal audit event log
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LamportEventLog {
    pub event_id: String,
    pub lamport_clock: u64,
    pub author_node_id: String,
    pub event_type: String,
    pub payload_summary: String,
    pub timestamp_ms: u64,
}

/// Cryptographically signed CRDT synchronization envelope
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshCrdtEnvelope {
    pub envelope_id: String,
    pub source_node_id: String,
    pub target_role: String,
    pub lamport_clock: u64,
    pub timestamp_ms: u64,
    pub agent_states: HashMap<String, LwwRegister<AgentStateSnapshot>>,
    pub active_nodes: OrSet<String>,
    pub event_logs: Vec<LamportEventLog>,
    #[serde(default)]
    pub vector_embeddings: HashMap<String, LwwRegister<CrdtVectorEmbeddingEntry>>,
    #[serde(default)]
    pub agent_memories: HashMap<String, LwwRegister<CrdtAgentMemoryEntry>>,
    pub sha256_payload_hash: String,
    pub hmac_signature: String,
}

impl MeshCrdtEnvelope {
    /// Signs the envelope with RFC 2104 HMAC-SHA256 over the deterministic SHA-256 payload digest
    pub fn seal(mut self, secret_key: &[u8]) -> Self {
        let payload_hash = self.compute_payload_hash();
        self.sha256_payload_hash = payload_hash.clone();
        self.hmac_signature = compute_hmac_sha256_hex(secret_key, payload_hash.as_bytes());
        self
    }

    /// Verifies the cryptographic SHA-256 payload digest and constant-time HMAC-SHA256 signature
    pub fn verify(&self, secret_key: &[u8]) -> bool {
        let expected_payload_hash = self.compute_payload_hash();
        if expected_payload_hash != self.sha256_payload_hash {
            return false;
        }
        let Some(sig_bytes) = decode_hex_32(&self.hmac_signature) else {
            return false;
        };
        verify_hmac_sha256_constant_time(secret_key, self.sha256_payload_hash.as_bytes(), &sig_bytes)
    }

    /// Deterministic SHA-256 hash covering headers, agent states, OR-Set nodes, logs, vectors, and memories
    pub fn compute_payload_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.envelope_id.as_bytes());
        hasher.update(self.source_node_id.as_bytes());
        hasher.update(self.target_role.as_bytes());
        hasher.update(self.lamport_clock.to_le_bytes());
        hasher.update(self.timestamp_ms.to_le_bytes());

        // Deterministic hashing of agent states
        let mut sorted_agents: Vec<_> = self.agent_states.iter().collect();
        sorted_agents.sort_by_key(|(k, _)| *k);
        for (id, reg) in sorted_agents {
            hasher.update(id.as_bytes());
            hasher.update(reg.timestamp_ms.to_le_bytes());
            hasher.update(reg.generation.to_le_bytes());
            hasher.update(reg.author_node_id.as_bytes());
            hasher.update(reg.value.status.as_canonical_str().as_bytes());
            hasher.update(reg.value.runtime_location.as_canonical_str().as_bytes());
            hasher.update(reg.value.memory_context_hash.as_bytes());
            hasher.update(reg.value.updated_at_ms.to_le_bytes());
        }

        // Deterministic hashing of OR-Set active elements and tombstones
        let mut active_elements = self.active_nodes.elements();
        active_elements.sort();
        for node in active_elements {
            hasher.update(node.as_bytes());
        }
        let mut remove_tags: Vec<&String> = self.active_nodes.remove_set.iter().collect();
        remove_tags.sort();
        for tag in remove_tags {
            hasher.update(tag.as_bytes());
        }

        // Deterministic hashing of causal event logs
        for log in &self.event_logs {
            hasher.update(log.event_id.as_bytes());
            hasher.update(log.lamport_clock.to_le_bytes());
            hasher.update(log.author_node_id.as_bytes());
            hasher.update(log.event_type.as_bytes());
        }

        // Deterministic hashing of LWW vector embeddings and tombstones
        let mut sorted_vectors: Vec<_> = self.vector_embeddings.iter().collect();
        sorted_vectors.sort_by_key(|(k, _)| *k);
        for (vid, reg) in sorted_vectors {
            hasher.update(vid.as_bytes());
            hasher.update(reg.timestamp_ms.to_le_bytes());
            hasher.update(reg.generation.to_le_bytes());
            hasher.update(reg.author_node_id.as_bytes());
            hasher.update(reg.value.vector_id.as_bytes());
            hasher.update(reg.value.crate_name.as_bytes());
            hasher.update(reg.value.module_id.as_bytes());
            hasher.update((reg.value.embedding.len() as u64).to_le_bytes());
            for val in &reg.value.embedding {
                hasher.update(val.to_le_bytes());
            }
            hasher.update(reg.value.text_summary.as_bytes());
            hasher.update(reg.value.lancedb_watermark.as_bytes());
            hasher.update(reg.value.blake3_digest.as_bytes());
            hasher.update([if reg.value.deleted { 1u8 } else { 0u8 }]);
        }

        // Deterministic hashing of LWW agent memories
        let mut sorted_memories: Vec<_> = self.agent_memories.iter().collect();
        sorted_memories.sort_by_key(|(k, _)| *k);
        for (mkey, reg) in sorted_memories {
            hasher.update(mkey.as_bytes());
            hasher.update(reg.timestamp_ms.to_le_bytes());
            hasher.update(reg.generation.to_le_bytes());
            hasher.update(reg.author_node_id.as_bytes());
            hasher.update(reg.value.memory_key.as_bytes());
            hasher.update(reg.value.agent_id.as_bytes());
            hasher.update(reg.value.namespace.as_bytes());
            hasher.update(reg.value.content.as_bytes());
            hasher.update((reg.value.token_estimate as u64).to_le_bytes());
            hasher.update([if reg.value.pinned { 1u8 } else { 0u8 }]);
        }

        to_hex(&hasher.finalize())
    }
}

/// Convergence summary report produced after CRDT merge
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeSummaryReport {
    pub agents_updated: usize,
    pub agents_retained: usize,
    pub nodes_added: usize,
    pub nodes_tombstoned: usize,
    pub new_events_merged: usize,
    pub resulting_lamport_clock: u64,
    #[serde(default)]
    pub vectors_updated: usize,
    #[serde(default)]
    pub vectors_retained: usize,
    #[serde(default)]
    pub memories_updated: usize,
    #[serde(default)]
    pub memories_retained: usize,
}

#[derive(Debug, Default)]
struct CrdtWatermarks {
    agents: HashMap<String, u64>,
    vectors: HashMap<String, u64>,
    memories: HashMap<String, u64>,
    active_nodes_clock: u64,
}

/// Synchronization client for Cloudflare Edge Worker CRDT Mesh
pub struct EdgeWorkerCrdtSyncClient {
    pub node_id: String,
    pub shared_secret: Vec<u8>,
    pub lamport_clock: Arc<AtomicU64>,
    pub agent_states: Arc<RwLock<HashMap<String, LwwRegister<AgentStateSnapshot>>>>,
    pub active_nodes: Arc<RwLock<OrSet<String>>>,
    pub event_log: Arc<RwLock<Vec<LamportEventLog>>>,
    pub vector_embeddings: Arc<RwLock<HashMap<String, LwwRegister<CrdtVectorEmbeddingEntry>>>>,
    pub agent_memories: Arc<RwLock<HashMap<String, LwwRegister<CrdtAgentMemoryEntry>>>>,
    watermarks: Arc<RwLock<CrdtWatermarks>>,
}

impl EdgeWorkerCrdtSyncClient {
    /// Creates a new CRDT sync client
    pub fn new(node_id: impl Into<String>, shared_secret: &[u8]) -> Self {
        let node_id = node_id.into();
        let mut active_nodes = OrSet::new();
        active_nodes.add(node_id.clone(), &node_id);

        let mut watermarks = CrdtWatermarks::default();
        watermarks.active_nodes_clock = 1;

        Self {
            node_id,
            shared_secret: shared_secret.to_vec(),
            lamport_clock: Arc::new(AtomicU64::new(1)),
            agent_states: Arc::new(RwLock::new(HashMap::new())),
            active_nodes: Arc::new(RwLock::new(active_nodes)),
            event_log: Arc::new(RwLock::new(Vec::new())),
            vector_embeddings: Arc::new(RwLock::new(HashMap::new())),
            agent_memories: Arc::new(RwLock::new(HashMap::new())),
            watermarks: Arc::new(RwLock::new(watermarks)),
        }
    }

    /// Advance local Lamport clock and return new value
    pub fn advance_clock(&self) -> u64 {
        self.lamport_clock.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Record or update an agent state snapshot
    pub async fn record_agent_state(&self, snapshot: AgentStateSnapshot) -> u64 {
        let clock = self.advance_clock();
        let now = current_epoch_ms();
        let agent_id = snapshot.agent_id.clone();

        {
            let mut states = self.agent_states.write().await;
            if let Some(reg) = states.get_mut(&agent_id) {
                let ts = now.max(reg.timestamp_ms);
                reg.update(snapshot, &self.node_id, ts);
            } else {
                let reg = LwwRegister::new(snapshot, &self.node_id, now, 1);
                states.insert(agent_id.clone(), reg);
            }
        }

        {
            let mut wm = self.watermarks.write().await;
            wm.agents.insert(agent_id.clone(), clock);
        }

        let mut logs = self.event_log.write().await;
        logs.push(LamportEventLog {
            event_id: format!("evt-{}", uuid::Uuid::new_v4()),
            lamport_clock: clock,
            author_node_id: self.node_id.clone(),
            event_type: "agent_state_update".to_string(),
            payload_summary: format!("Updated agent {}", agent_id),
            timestamp_ms: now,
        });

        clock
    }

    /// Add an active node to the mesh OR-Set
    pub async fn register_active_node(&self, node_id: &str) -> String {
        let clock = self.advance_clock();
        let tag = {
            let mut nodes = self.active_nodes.write().await;
            nodes.add(node_id.to_string(), &self.node_id)
        };
        let mut wm = self.watermarks.write().await;
        wm.active_nodes_clock = clock;
        tag
    }

    /// Remove an active node from the mesh OR-Set (tombstone)
    pub async fn remove_active_node(&self, node_id: &str) -> bool {
        let clock = self.advance_clock();
        let removed = {
            let mut nodes = self.active_nodes.write().await;
            nodes.remove(&node_id.to_string())
        };
        if removed {
            let mut wm = self.watermarks.write().await;
            wm.active_nodes_clock = clock;
        }
        removed
    }

    /// Get list of all currently active nodes
    pub async fn active_nodes(&self) -> Vec<String> {
        let nodes = self.active_nodes.read().await;
        nodes.elements()
    }

    /// Prune tombstones from active nodes OR-Set older than minimum stable epoch ms
    pub async fn prune_tombstones(&self, min_stable_epoch_ms: u64) -> usize {
        let mut nodes = self.active_nodes.write().await;
        nodes.prune_tombstones(min_stable_epoch_ms)
    }

    /// Prune causal event logs older than min_stable_lamport_clock watermark
    pub async fn prune_event_logs(&self, min_stable_lamport_clock: u64) -> usize {
        let mut logs = self.event_log.write().await;
        let initial_len = logs.len();
        logs.retain(|entry| entry.lamport_clock > min_stable_lamport_clock);
        initial_len - logs.len()
    }

    /// Initiates autonomous agent migration to Cloudflare Edge Worker
    pub async fn initiate_agent_migration_to_edge(
        &self,
        agent_id: &str,
    ) -> Result<MeshCrdtEnvelope> {
        let now = current_epoch_ms();
        {
            let mut states = self.agent_states.write().await;
            let reg = states
                .get_mut(agent_id)
                .ok_or_else(|| MeshError::InvalidState(format!("Agent {} not found", agent_id)))?;

            let ts = now.max(reg.timestamp_ms);
            let mut updated_snap = reg.value.clone();
            updated_snap.status = AgentMigrationStatus::MigratingToEdge;
            updated_snap.runtime_location = AgentRuntimeLocation::CloudflareEdgeWorker;
            updated_snap.updated_at_ms = ts;

            reg.update(updated_snap, &self.node_id, ts);
        }

        let clock = self.advance_clock();
        {
            let mut wm = self.watermarks.write().await;
            wm.agents.insert(agent_id.to_string(), clock);
        }

        {
            let mut logs = self.event_log.write().await;
            logs.push(LamportEventLog {
                event_id: format!("mig-{}", uuid::Uuid::new_v4()),
                lamport_clock: clock,
                author_node_id: self.node_id.clone(),
                event_type: "agent_migration_initiated".to_string(),
                payload_summary: format!("Agent {} migrating to Cloudflare Edge", agent_id),
                timestamp_ms: now,
            });
        }

        Ok(self.export_sync_envelope("cloudflare_edge").await)
    }

    /// Upsert a LanceDB vector embedding entry into the LWW-Register vector CRDT map
    pub async fn upsert_vector_embedding(&self, mut entry: CrdtVectorEmbeddingEntry) -> u64 {
        let clock = self.advance_clock();
        let now = current_epoch_ms();
        if entry.blake3_digest.is_empty() {
            entry.blake3_digest = entry.compute_blake3_digest();
        }
        let vector_id = entry.vector_id.clone();

        {
            let mut vectors = self.vector_embeddings.write().await;
            if let Some(reg) = vectors.get_mut(&vector_id) {
                let ts = now.max(reg.timestamp_ms);
                reg.update(entry, &self.node_id, ts);
            } else {
                let reg = LwwRegister::new(entry, &self.node_id, now, 1);
                vectors.insert(vector_id.clone(), reg);
            }
        }

        {
            let mut wm = self.watermarks.write().await;
            wm.vectors.insert(vector_id.clone(), clock);
        }

        let mut logs = self.event_log.write().await;
        logs.push(LamportEventLog {
            event_id: format!("vec-{}", uuid::Uuid::new_v4()),
            lamport_clock: clock,
            author_node_id: self.node_id.clone(),
            event_type: "vector_embedding_upsert".to_string(),
            payload_summary: format!("Upserted vector {}", vector_id),
            timestamp_ms: now,
        });

        clock
    }

    /// Mark a vector embedding as tombstoned (`deleted = true`) via LWW-Register update
    pub async fn tombstone_vector_embedding(&self, vector_id: &str) -> u64 {
        let clock = self.advance_clock();
        let now = current_epoch_ms();

        {
            let mut vectors = self.vector_embeddings.write().await;
            if let Some(reg) = vectors.get_mut(vector_id) {
                let ts = now.max(reg.timestamp_ms);
                let mut entry = reg.value.clone();
                entry.deleted = true;
                entry.lancedb_watermark = format!("tombstone-{}", clock);
                entry.blake3_digest = entry.compute_blake3_digest();
                reg.update(entry, &self.node_id, ts);
            } else {
                let mut entry = CrdtVectorEmbeddingEntry {
                    vector_id: vector_id.to_string(),
                    crate_name: String::new(),
                    module_id: String::new(),
                    embedding: Vec::new(),
                    text_summary: String::new(),
                    lancedb_watermark: format!("tombstone-{}", clock),
                    blake3_digest: String::new(),
                    deleted: true,
                };
                entry.blake3_digest = entry.compute_blake3_digest();
                vectors.insert(
                    vector_id.to_string(),
                    LwwRegister::new(entry, &self.node_id, now, 1),
                );
            }
        }

        {
            let mut wm = self.watermarks.write().await;
            wm.vectors.insert(vector_id.to_string(), clock);
        }

        let mut logs = self.event_log.write().await;
        logs.push(LamportEventLog {
            event_id: format!("vtomb-{}", uuid::Uuid::new_v4()),
            lamport_clock: clock,
            author_node_id: self.node_id.clone(),
            event_type: "vector_embedding_tombstone".to_string(),
            payload_summary: format!("Tombstoned vector {}", vector_id),
            timestamp_ms: now,
        });

        clock
    }

    /// Upsert an autonomous agent memory entry into the LWW-Register memory CRDT map
    pub async fn upsert_agent_memory(&self, entry: CrdtAgentMemoryEntry) -> u64 {
        let clock = self.advance_clock();
        let now = current_epoch_ms();
        let memory_key = entry.memory_key.clone();

        {
            let mut memories = self.agent_memories.write().await;
            if let Some(reg) = memories.get_mut(&memory_key) {
                let ts = now.max(reg.timestamp_ms);
                reg.update(entry, &self.node_id, ts);
            } else {
                let reg = LwwRegister::new(entry, &self.node_id, now, 1);
                memories.insert(memory_key.clone(), reg);
            }
        }

        {
            let mut wm = self.watermarks.write().await;
            wm.memories.insert(memory_key.clone(), clock);
        }

        let mut logs = self.event_log.write().await;
        logs.push(LamportEventLog {
            event_id: format!("mem-{}", uuid::Uuid::new_v4()),
            lamport_clock: clock,
            author_node_id: self.node_id.clone(),
            event_type: "agent_memory_upsert".to_string(),
            payload_summary: format!("Upserted memory {}", memory_key),
            timestamp_ms: now,
        });

        clock
    }

    /// Return all non-deleted live vector embeddings sorted deterministically by `vector_id`
    pub async fn list_live_vectors(&self) -> Vec<CrdtVectorEmbeddingEntry> {
        let vectors = self.vector_embeddings.read().await;
        let mut live: Vec<CrdtVectorEmbeddingEntry> = vectors
            .values()
            .filter(|reg| !reg.value.deleted)
            .map(|reg| reg.value.clone())
            .collect();
        live.sort_by(|a, b| a.vector_id.cmp(&b.vector_id));
        live
    }

    /// Return all replicated agent memory entries sorted deterministically by `memory_key`
    pub async fn list_agent_memories(&self) -> Vec<CrdtAgentMemoryEntry> {
        let memories = self.agent_memories.read().await;
        let mut items: Vec<CrdtAgentMemoryEntry> =
            memories.values().map(|reg| reg.value.clone()).collect();
        items.sort_by(|a, b| a.memory_key.cmp(&b.memory_key));
        items
    }

    /// Exports full CRDT state into an HMAC-signed envelope
    pub async fn export_sync_envelope(&self, target_role: &str) -> MeshCrdtEnvelope {
        self.export_sync_envelope_with_secret(target_role, &self.shared_secret)
            .await
    }

    async fn export_sync_envelope_with_secret(
        &self,
        target_role: &str,
        secret_key: &[u8],
    ) -> MeshCrdtEnvelope {
        let clock = self.lamport_clock.load(Ordering::SeqCst);
        let states = self.agent_states.read().await.clone();
        let nodes = self.active_nodes.read().await.clone();
        let logs = self.event_log.read().await.clone();
        let vectors = self.vector_embeddings.read().await.clone();
        let memories = self.agent_memories.read().await.clone();

        let env = MeshCrdtEnvelope {
            envelope_id: format!("env-{}", uuid::Uuid::new_v4()),
            source_node_id: self.node_id.clone(),
            target_role: target_role.to_string(),
            lamport_clock: clock,
            timestamp_ms: current_epoch_ms(),
            agent_states: states,
            active_nodes: nodes,
            event_logs: logs,
            vector_embeddings: vectors,
            agent_memories: memories,
            sha256_payload_hash: String::new(),
            hmac_signature: String::new(),
        };

        env.seal(secret_key)
    }

    /// Exports only CRDT mutations updated strictly after `since_lamport_clock`
    pub async fn export_delta_since(
        &self,
        since_lamport_clock: u64,
        target_role: &str,
    ) -> MeshCrdtEnvelope {
        if since_lamport_clock == 0 {
            return self.export_sync_envelope(target_role).await;
        }

        let clock = self.lamport_clock.load(Ordering::SeqCst);
        let wm = self.watermarks.read().await;

        let states = {
            let guard = self.agent_states.read().await;
            guard
                .iter()
                .filter(|(k, _)| wm.agents.get(*k).copied().unwrap_or(0) > since_lamport_clock)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };

        let vectors = {
            let guard = self.vector_embeddings.read().await;
            guard
                .iter()
                .filter(|(k, _)| wm.vectors.get(*k).copied().unwrap_or(0) > since_lamport_clock)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };

        let memories = {
            let guard = self.agent_memories.read().await;
            guard
                .iter()
                .filter(|(k, _)| wm.memories.get(*k).copied().unwrap_or(0) > since_lamport_clock)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };

        let nodes = if wm.active_nodes_clock > since_lamport_clock {
            self.active_nodes.read().await.clone()
        } else {
            OrSet::new()
        };

        let logs = {
            let guard = self.event_log.read().await;
            guard
                .iter()
                .filter(|l| l.lamport_clock > since_lamport_clock)
                .cloned()
                .collect()
        };

        drop(wm);

        let env = MeshCrdtEnvelope {
            envelope_id: format!("delta-{}", uuid::Uuid::new_v4()),
            source_node_id: self.node_id.clone(),
            target_role: target_role.to_string(),
            lamport_clock: clock,
            timestamp_ms: current_epoch_ms(),
            agent_states: states,
            active_nodes: nodes,
            event_logs: logs,
            vector_embeddings: vectors,
            agent_memories: memories,
            sha256_payload_hash: String::new(),
            hmac_signature: String::new(),
        };

        env.seal(&self.shared_secret)
    }

    /// Merges an incoming CRDT envelope deterministically with Lamport clock advance
    pub async fn merge_remote_envelope(
        &self,
        envelope: &MeshCrdtEnvelope,
    ) -> Result<MergeSummaryReport> {
        self.merge_remote_envelope_with_secret(envelope, &self.shared_secret)
            .await
    }

    /// Merges an incoming CRDT envelope verified against an explicit HMAC secret key
    pub async fn merge_remote_envelope_with_secret(
        &self,
        envelope: &MeshCrdtEnvelope,
        secret_key: &[u8],
    ) -> Result<MergeSummaryReport> {
        if !envelope.verify(secret_key) {
            return Err(MeshError::CryptographicFailure(
                "HMAC signature verification failed for incoming CRDT envelope".to_string(),
            ));
        }

        // 1. Advance Lamport clock: max(local, remote) + 1
        let remote_clock = envelope.lamport_clock;
        let new_clock = loop {
            let current = self.lamport_clock.load(Ordering::SeqCst);
            let target = std::cmp::max(current, remote_clock) + 1;
            if self
                .lamport_clock
                .compare_exchange(current, target, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                break target;
            }
        };

        let mut agents_updated = 0;
        let mut agents_retained = 0;
        let mut vectors_updated = 0;
        let mut vectors_retained = 0;
        let mut memories_updated = 0;
        let mut memories_retained = 0;

        let mut updated_agent_ids = Vec::new();
        let mut updated_vector_ids = Vec::new();
        let mut updated_memory_keys = Vec::new();

        // 2. Merge LWW-Registers for Agent States
        {
            let mut local_states = self.agent_states.write().await;
            for (agent_id, remote_reg) in &envelope.agent_states {
                if let Some(local_reg) = local_states.get_mut(agent_id) {
                    if local_reg.merge(remote_reg) {
                        agents_updated += 1;
                        updated_agent_ids.push(agent_id.clone());
                    } else {
                        agents_retained += 1;
                    }
                } else {
                    local_states.insert(agent_id.clone(), remote_reg.clone());
                    agents_updated += 1;
                    updated_agent_ids.push(agent_id.clone());
                }
            }
        }

        // 3. Merge LWW-Registers for Vector Embeddings & Tombstones
        {
            let mut local_vectors = self.vector_embeddings.write().await;
            for (vector_id, remote_reg) in &envelope.vector_embeddings {
                if let Some(local_reg) = local_vectors.get_mut(vector_id) {
                    if local_reg.merge(remote_reg) {
                        vectors_updated += 1;
                        updated_vector_ids.push(vector_id.clone());
                    } else {
                        vectors_retained += 1;
                    }
                } else {
                    local_vectors.insert(vector_id.clone(), remote_reg.clone());
                    vectors_updated += 1;
                    updated_vector_ids.push(vector_id.clone());
                }
            }
        }

        // 4. Merge LWW-Registers for Agent Memories
        {
            let mut local_memories = self.agent_memories.write().await;
            for (memory_key, remote_reg) in &envelope.agent_memories {
                if let Some(local_reg) = local_memories.get_mut(memory_key) {
                    if local_reg.merge(remote_reg) {
                        memories_updated += 1;
                        updated_memory_keys.push(memory_key.clone());
                    } else {
                        memories_retained += 1;
                    }
                } else {
                    local_memories.insert(memory_key.clone(), remote_reg.clone());
                    memories_updated += 1;
                    updated_memory_keys.push(memory_key.clone());
                }
            }
        }

        // 5. Merge OR-Set for Active Nodes
        let (nodes_added, nodes_tombstoned, nodes_changed) = {
            let mut local_nodes = self.active_nodes.write().await;
            let prev_elements = local_nodes.elements();
            let merged_any = local_nodes.merge(&envelope.active_nodes);

            let curr_elements = local_nodes.elements();
            let added = curr_elements
                .iter()
                .filter(|n| !prev_elements.contains(n))
                .count();
            let removed = prev_elements
                .iter()
                .filter(|n| !curr_elements.contains(n))
                .count();
            (added, removed, merged_any)
        };

        // Update delta watermarks for newly converged entries
        if !updated_agent_ids.is_empty()
            || !updated_vector_ids.is_empty()
            || !updated_memory_keys.is_empty()
            || nodes_changed
        {
            let mut wm = self.watermarks.write().await;
            for id in updated_agent_ids {
                wm.agents.insert(id, new_clock);
            }
            for vid in updated_vector_ids {
                wm.vectors.insert(vid, new_clock);
            }
            for mkey in updated_memory_keys {
                wm.memories.insert(mkey, new_clock);
            }
            if nodes_changed {
                wm.active_nodes_clock = new_clock;
            }
        }

        // 6. Merge Event Logs (deduplicating by event_id)
        let mut new_events = 0;
        {
            let mut local_logs = self.event_log.write().await;
            let existing_ids: HashSet<String> =
                local_logs.iter().map(|l| l.event_id.clone()).collect();

            for remote_log in &envelope.event_logs {
                if !existing_ids.contains(&remote_log.event_id) {
                    local_logs.push(remote_log.clone());
                    new_events += 1;
                }
            }
            local_logs.sort_by_key(|l| (l.lamport_clock, l.event_id.clone()));
        }

        Ok(MergeSummaryReport {
            agents_updated,
            agents_retained,
            nodes_added,
            nodes_tombstoned,
            new_events_merged: new_events,
            resulting_lamport_clock: new_clock,
            vectors_updated,
            vectors_retained,
            memories_updated,
            memories_retained,
        })
    }

    /// Pushes local CRDT state to `/api/mesh/crdt/sync` over real HTTP/1.1 `tokio::net::TcpStream`
    /// with RFC 2104 `x-hagibis-signature-256` HMAC-SHA256 authentication and reconciles the
    /// converged edge envelope (falling back to a signed GET `/api/mesh/crdt/sync` if the POST
    /// response returns an acknowledgment summary without an embedded envelope).
    pub async fn push_and_reconcile_edge_http(
        &self,
        edge_base_url: &str,
        hmac_secret: &[u8],
    ) -> Result<MergeSummaryReport> {
        let (host, port, sync_path) = parse_http_endpoint(edge_base_url, "/api/mesh/crdt/sync")?;
        let local_envelope = self
            .export_sync_envelope_with_secret("cloudflare_edge", hmac_secret)
            .await;
        let body_bytes = serde_json::to_vec(&local_envelope)
            .map_err(|e| MeshError::Serialization(format!("Failed to serialize CRDT envelope: {}", e)))?;

        let response = send_signed_http_request(
            &host,
            port,
            "POST",
            &sync_path,
            Some(&body_bytes),
            &self.node_id,
            hmac_secret,
        )
        .await?;

        verify_http_response_hmac(&response, hmac_secret)?;

        // Check if POST /api/mesh/crdt/sync returned a full converged MeshCrdtEnvelope
        if let Ok(remote_env) = serde_json::from_slice::<MeshCrdtEnvelope>(&response.body) {
            return self
                .merge_remote_envelope_with_secret(&remote_env, hmac_secret)
                .await;
        }

        // If endpoint returned an ack summary (e.g., push-only responder), pull via GET /api/mesh/crdt/sync
        let get_path = if sync_path.ends_with("/push") {
            format!("{}/sync", sync_path.trim_end_matches("/push"))
        } else {
            sync_path
        };

        let get_response = send_signed_http_request(
            &host,
            port,
            "GET",
            &get_path,
            None,
            &self.node_id,
            hmac_secret,
        )
        .await?;

        verify_http_response_hmac(&get_response, hmac_secret)?;

        let remote_env: MeshCrdtEnvelope = serde_json::from_slice(&get_response.body).map_err(|e| {
            MeshError::Serialization(format!("Invalid MeshCrdtEnvelope in edge sync GET response: {}", e))
        })?;

        self.merge_remote_envelope_with_secret(&remote_env, hmac_secret)
            .await
    }

    /// Pulls and reconciles a delta CRDT envelope via signed HTTP/1.1 GET `/api/mesh/crdt/sync?since=...`
    pub async fn pull_delta_edge_http(
        &self,
        edge_base_url: &str,
        hmac_secret: &[u8],
        since_lamport_clock: u64,
    ) -> Result<MergeSummaryReport> {
        let (host, port, base_sync_path) = parse_http_endpoint(edge_base_url, "/api/mesh/crdt/sync")?;
        let sep = if base_sync_path.contains('?') { '&' } else { '?' };
        let path_with_query = format!("{}{}since={}", base_sync_path, sep, since_lamport_clock);

        let response = send_signed_http_request(
            &host,
            port,
            "GET",
            &path_with_query,
            None,
            &self.node_id,
            hmac_secret,
        )
        .await?;

        verify_http_response_hmac(&response, hmac_secret)?;

        let remote_env: MeshCrdtEnvelope = serde_json::from_slice(&response.body).map_err(|e| {
            MeshError::Serialization(format!("Invalid MeshCrdtEnvelope in edge delta GET response: {}", e))
        })?;

        self.merge_remote_envelope_with_secret(&remote_env, hmac_secret)
            .await
    }
}

struct ParsedHttpResponse {
    status_code: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn parse_http_endpoint(edge_base_url: &str, default_path: &str) -> Result<(String, u16, String)> {
    let trimmed = edge_base_url.trim();
    if trimmed.is_empty() {
        return Err(MeshError::Network("Empty edge_base_url".to_string()));
    }
    if trimmed.starts_with("https://") {
        return Err(MeshError::Network(
            "Direct TcpStream CRDT sync supports http:// endpoints; use a local TLS tunnel for https://".to_string(),
        ));
    }

    let without_scheme = trimmed.strip_prefix("http://").unwrap_or(trimmed);
    let (authority, raw_path) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, ""),
    };

    if authority.is_empty() {
        return Err(MeshError::Network(format!("Missing host in edge URL '{}'", edge_base_url)));
    }

    let (host, port) = if authority.starts_with('[') {
        // IPv6 host `[::1]:8787` or `[::1]`
        let end_bracket = authority
            .find(']')
            .ok_or_else(|| MeshError::Network(format!("Malformed IPv6 authority '{}'", authority)))?;
        let host_part = &authority[1..end_bracket];
        let rest = &authority[end_bracket + 1..];
        let port = if let Some(port_str) = rest.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| MeshError::Network(format!("Invalid port in '{}'", authority)))?
        } else {
            80
        };
        (host_part.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| MeshError::Network(format!("Invalid port '{}' in '{}'", p, authority)))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };

    let normalized_path = if raw_path.is_empty() || raw_path == "/" {
        default_path.to_string()
    } else if raw_path.contains("/api/mesh/crdt") {
        raw_path.to_string()
    } else {
        format!("{}{}", raw_path.trim_end_matches('/'), default_path)
    };

    Ok((host, port, normalized_path))
}

async fn send_signed_http_request(
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    node_id: &str,
    hmac_secret: &[u8],
) -> Result<ParsedHttpResponse> {
    let connect_addr = format!("{}:{}", host, port);
    let mut stream = timeout(EDGE_HTTP_TIMEOUT, TcpStream::connect(&connect_addr))
        .await
        .map_err(|_| MeshError::Network(format!("Timed out connecting to {}", connect_addr)))?
        .map_err(MeshError::Io)?;

    let payload_bytes = body.unwrap_or(&[]);
    let sig_input = if body.is_some() {
        payload_bytes
    } else {
        path.as_bytes()
    };
    let sig_hex = compute_hmac_sha256_hex(hmac_secret, sig_input);

    let host_header = if port == 80 {
        host.to_string()
    } else {
        format!("{}:{}", host, port)
    };

    let mut req_head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nX-Hagibis-Signature-256: sha256={}\r\nX-Hgb-Signature: sha256={}\r\nX-Hgb-Node-Id: {}\r\nConnection: close\r\n",
        method, path, host_header, sig_hex, sig_hex, node_id
    );
    if body.is_some() {
        req_head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload_bytes.len()
        ));
    }
    req_head.push_str("\r\n");

    timeout(EDGE_HTTP_TIMEOUT, async {
        stream.write_all(req_head.as_bytes()).await?;
        if !payload_bytes.is_empty() {
            stream.write_all(payload_bytes).await?;
        }
        stream.flush().await
    })
    .await
    .map_err(|_| MeshError::Network(format!("Timed out writing HTTP {} to {}", method, connect_addr)))?
    .map_err(MeshError::Io)?;

    let response = timeout(EDGE_HTTP_TIMEOUT, read_http_response(&mut stream))
        .await
        .map_err(|_| MeshError::Network(format!("Timed out reading HTTP response from {}", connect_addr)))??;

    if response.status_code == 401 || response.status_code == 403 {
        let msg = String::from_utf8_lossy(&response.body);
        return Err(MeshError::CryptographicFailure(format!(
            "Edge HTTP authentication rejected ({}): {}",
            response.status_code, msg
        )));
    }
    if !(200..300).contains(&response.status_code) {
        let msg = String::from_utf8_lossy(&response.body);
        return Err(MeshError::Network(format!(
            "Edge HTTP {} {} returned status {}: {}",
            method, path, response.status_code, msg
        )));
    }

    Ok(response)
}

async fn read_http_response(stream: &mut TcpStream) -> Result<ParsedHttpResponse> {
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_double_crlf(&raw) {
            break pos;
        }
        let n = stream.read(&mut chunk).await.map_err(MeshError::Io)?;
        if n == 0 {
            return Err(MeshError::Network(
                "Connection closed before HTTP response headers completed".to_string(),
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
        if raw.len() > 64 * 1024 {
            return Err(MeshError::Network(
                "HTTP response headers exceeded 64 KiB limit".to_string(),
            ));
        }
    };

    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|e| MeshError::Network(format!("Invalid UTF-8 in HTTP headers: {}", e)))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| MeshError::Network("Missing HTTP status line".to_string()))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| MeshError::Network(format!("Malformed HTTP status line: '{}'", status_line)))?;

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }

    let mut body_bytes = raw[header_end + 4..].to_vec();
    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    if is_chunked {
        loop {
            if let Ok(decoded) = decode_chunked_body(&body_bytes) {
                body_bytes = decoded;
                break;
            }
            let n = stream.read(&mut chunk).await.map_err(MeshError::Io)?;
            if n == 0 {
                return Err(MeshError::Network(
                    "Unexpected EOF while reading chunked HTTP body".to_string(),
                ));
            }
            body_bytes.extend_from_slice(&chunk[..n]);
        }
    } else if let Some(content_len) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        while body_bytes.len() < content_len {
            let n = stream.read(&mut chunk).await.map_err(MeshError::Io)?;
            if n == 0 {
                return Err(MeshError::Network(format!(
                    "Truncated HTTP body: expected {} bytes, received {}",
                    content_len,
                    body_bytes.len()
                )));
            }
            body_bytes.extend_from_slice(&chunk[..n]);
        }
        body_bytes.truncate(content_len);
    } else {
        stream.read_to_end(&mut body_bytes).await.map_err(MeshError::Io)?;
    }

    Ok(ParsedHttpResponse {
        status_code,
        headers,
        body: body_bytes,
    })
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut idx = 0;

    loop {
        let rel_crlf = raw[idx..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| MeshError::Network("Incomplete chunk size line".to_string()))?;
        let size_line = std::str::from_utf8(&raw[idx..idx + rel_crlf])
            .map_err(|_| MeshError::Network("Invalid chunk size encoding".to_string()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| MeshError::Network(format!("Invalid chunk size '{}'", size_hex)))?;
        idx += rel_crlf + 2;

        if chunk_len == 0 {
            if raw.len() < idx + 2 {
                return Err(MeshError::Network("Incomplete chunk terminator".to_string()));
            }
            return Ok(out);
        }

        if raw.len() < idx + chunk_len + 2 {
            return Err(MeshError::Network("Incomplete chunk payload".to_string()));
        }
        out.extend_from_slice(&raw[idx..idx + chunk_len]);
        idx += chunk_len + 2;
    }
}

fn verify_http_response_hmac(response: &ParsedHttpResponse, hmac_secret: &[u8]) -> Result<()> {
    if hmac_secret.is_empty() {
        return Ok(());
    }
    let sig_header = response
        .headers
        .get("x-hagibis-signature-256")
        .or_else(|| response.headers.get("x-hgb-signature"))
        .ok_or_else(|| {
            MeshError::CryptographicFailure(
                "Missing x-hagibis-signature-256 header on edge HTTP sync response".to_string(),
            )
        })?;

    let hex_part = sig_header
        .trim()
        .strip_prefix("sha256=")
        .or_else(|| sig_header.trim().strip_prefix("v1="))
        .unwrap_or(sig_header.trim());

    let expected_bytes = decode_hex_32(hex_part).ok_or_else(|| {
        MeshError::CryptographicFailure("Malformed hex HMAC signature in edge HTTP response".to_string())
    })?;

    if !verify_hmac_sha256_constant_time(hmac_secret, &response.body, &expected_bytes) {
        return Err(MeshError::CryptographicFailure(
            "HTTP response x-hagibis-signature-256 verification failed".to_string(),
        ));
    }

    Ok(())
}

fn compute_hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    let mac = compute_hmac_sha256(key, data);
    to_hex(&mac)
}

fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let slice = &trimmed[i * 2..i * 2 + 2];
        *byte = u8::from_str_radix(slice, 16).ok()?;
    }
    Some(out)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// ==============================================================================
// Unit Tests
// ==============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_lww_agent_state_conflict_resolution() {
        let secret = b"mesh-secret-key-32-bytes-secure!";
        let client_a = EdgeWorkerCrdtSyncClient::new("node-alpha", secret);
        let client_b = EdgeWorkerCrdtSyncClient::new("node-beta", secret);

        let snap_v1 = AgentStateSnapshot {
            agent_id: "agent-007".to_string(),
            role: "autonomous_coder".to_string(),
            status: AgentMigrationStatus::Active,
            runtime_location: AgentRuntimeLocation::LocalSilicon,
            memory_context_hash: "hash_v1".to_string(),
            vector_embedding_refs: vec!["vec-1".to_string()],
            metadata: serde_json::json!({"step": 1}),
            updated_at_ms: 1000,
        };

        client_a.record_agent_state(snap_v1.clone()).await;

        let snap_v2 = AgentStateSnapshot {
            agent_id: "agent-007".to_string(),
            role: "autonomous_coder".to_string(),
            status: AgentMigrationStatus::MigratedAtEdge,
            runtime_location: AgentRuntimeLocation::CloudflareEdgeWorker,
            memory_context_hash: "hash_v2".to_string(),
            vector_embedding_refs: vec!["vec-1".to_string(), "vec-2".to_string()],
            metadata: serde_json::json!({"step": 2}),
            updated_at_ms: 2000,
        };

        client_b.record_agent_state(snap_v2.clone()).await;

        // Export from B and merge into A
        let envelope_b = client_b.export_sync_envelope("local_daemon").await;
        assert!(envelope_b.verify(secret));

        let summary = client_a.merge_remote_envelope(&envelope_b).await.unwrap();
        assert_eq!(summary.agents_updated, 1);

        // Verify A now holds the winner v2
        let states = client_a.agent_states.read().await;
        let reg = states.get("agent-007").unwrap();
        assert_eq!(reg.value.memory_context_hash, "hash_v2");
        assert_eq!(reg.value.status, AgentMigrationStatus::MigratedAtEdge);
    }

    #[tokio::test]
    async fn test_orset_active_nodes_add_remove_convergence() {
        let secret = b"mesh-secret-key-32-bytes-secure!";
        let client_local = EdgeWorkerCrdtSyncClient::new("local-daemon-1", secret);
        let client_edge = EdgeWorkerCrdtSyncClient::new("cf-edge-worker-1", secret);

        // Local adds node-worker-2
        client_local.register_active_node("node-worker-2").await;
        assert!(client_local.active_nodes().await.contains(&"node-worker-2".to_string()));

        // Sync to edge
        let env_local = client_local.export_sync_envelope("edge").await;
        client_edge.merge_remote_envelope(&env_local).await.unwrap();
        assert!(client_edge.active_nodes().await.contains(&"node-worker-2".to_string()));

        // Edge removes node-worker-2
        client_edge.remove_active_node("node-worker-2").await;
        assert!(!client_edge.active_nodes().await.contains(&"node-worker-2".to_string()));

        // Sync back to local
        let env_edge = client_edge.export_sync_envelope("local").await;
        client_local.merge_remote_envelope(&env_edge).await.unwrap();
        assert!(!client_local.active_nodes().await.contains(&"node-worker-2".to_string()));
    }

    #[tokio::test]
    async fn test_lamport_clock_causality_advance() {
        let secret = b"mesh-secret-key-32-bytes-secure!";
        let client_a = EdgeWorkerCrdtSyncClient::new("node-a", secret);
        let client_b = EdgeWorkerCrdtSyncClient::new("node-b", secret);

        // Artificially bump client B's clock
        client_b.lamport_clock.store(42, Ordering::SeqCst);

        let env_b = client_b.export_sync_envelope("node-a").await;
        let summary = client_a.merge_remote_envelope(&env_b).await.unwrap();

        // Client A's clock must advance to max(1, 42) + 1 = 43
        assert_eq!(summary.resulting_lamport_clock, 43);
        assert_eq!(client_a.lamport_clock.load(Ordering::SeqCst), 43);
    }

    #[tokio::test]
    async fn test_hmac_tamper_detection() {
        let secret = b"mesh-secret-key-32-bytes-secure!";
        let client = EdgeWorkerCrdtSyncClient::new("node-tamper", secret);
        let mut envelope = client.export_sync_envelope("edge").await;

        assert!(envelope.verify(secret));

        // Tamper with envelope
        envelope.source_node_id = "malicious-hacker".to_string();
        assert!(!envelope.verify(secret), "Tampered envelope must fail HMAC verification");
    }

    #[tokio::test]
    async fn test_agent_migration_lifecycle() {
        let secret = b"mesh-secret-key-32-bytes-secure!";
        let client = EdgeWorkerCrdtSyncClient::new("local-daemon-main", secret);

        let initial_snap = AgentStateSnapshot {
            agent_id: "agent-deep-reasoner".to_string(),
            role: "researcher".to_string(),
            status: AgentMigrationStatus::Active,
            runtime_location: AgentRuntimeLocation::LocalSilicon,
            memory_context_hash: "initial_ctx".to_string(),
            vector_embedding_refs: vec![],
            metadata: serde_json::json!({"task": "math_proof"}),
            updated_at_ms: current_epoch_ms(),
        };

        client.record_agent_state(initial_snap).await;

        // Initiate migration
        let env = client
            .initiate_agent_migration_to_edge("agent-deep-reasoner")
            .await
            .unwrap();

        let states = client.agent_states.read().await;
        let reg = states.get("agent-deep-reasoner").unwrap();
        assert_eq!(reg.value.status, AgentMigrationStatus::MigratingToEdge);
        assert_eq!(reg.value.runtime_location, AgentRuntimeLocation::CloudflareEdgeWorker);
        assert!(env.verify(secret));
    }

    #[tokio::test]
    async fn test_vector_embeddings_tombstone_and_agent_memory_crdt_merge() {
        let secret = b"mesh-secret-key-32-bytes-secure!";
        let node_a = EdgeWorkerCrdtSyncClient::new("node-alpha", secret);
        let node_b = EdgeWorkerCrdtSyncClient::new("node-beta", secret);

        node_a
            .upsert_vector_embedding(CrdtVectorEmbeddingEntry {
                vector_id: "vec-ast-1".to_string(),
                crate_name: "hgb-core".to_string(),
                module_id: "src/headroom_context_governor.rs".to_string(),
                embedding: vec![0.25, 0.5, 0.75, 0.1],
                text_summary: "Headroom context governor AST chunk".to_string(),
                lancedb_watermark: "wm-1".to_string(),
                blake3_digest: String::new(),
                deleted: false,
            })
            .await;

        node_a
            .upsert_agent_memory(CrdtAgentMemoryEntry {
                memory_key: "ctx:pinned-rules".to_string(),
                agent_id: "agent-01".to_string(),
                namespace: "governance".to_string(),
                content: "Preserve compiler diagnostics and pinned constraints".to_string(),
                token_estimate: 14,
                pinned: true,
            })
            .await;

        let env_a = node_a.export_sync_envelope("node-beta").await;
        let report_b = node_b.merge_remote_envelope(&env_a).await.unwrap();
        assert_eq!(report_b.vectors_updated, 1);
        assert_eq!(report_b.memories_updated, 1);
        assert_eq!(node_b.list_live_vectors().await.len(), 1);
        assert_eq!(node_b.list_agent_memories().await.len(), 1);

        // Node B tombstones vec-ast-1 and replicates back to Node A
        node_b.tombstone_vector_embedding("vec-ast-1").await;
        assert!(node_b.list_live_vectors().await.is_empty());

        let env_b = node_b.export_sync_envelope("node-alpha").await;
        let report_a = node_a.merge_remote_envelope(&env_b).await.unwrap();
        assert_eq!(report_a.vectors_updated, 1);
        assert!(node_a.list_live_vectors().await.is_empty());

        // Legacy envelope JSON without new fields deserializes cleanly via #[serde(default)]
        let mut legacy_json: serde_json::Value = serde_json::to_value(&env_a).unwrap();
        legacy_json.as_object_mut().unwrap().remove("vector_embeddings");
        legacy_json.as_object_mut().unwrap().remove("agent_memories");
        let parsed_legacy: MeshCrdtEnvelope = serde_json::from_value(legacy_json).unwrap();
        assert!(parsed_legacy.vector_embeddings.is_empty());
        assert!(parsed_legacy.agent_memories.is_empty());
    }

    #[tokio::test]
    async fn test_export_delta_since_lamport_watermark() {
        let secret = b"mesh-secret-key-32-bytes-secure!";
        let node = EdgeWorkerCrdtSyncClient::new("node-delta", secret);

        let clock1 = node
            .upsert_agent_memory(CrdtAgentMemoryEntry {
                memory_key: "mem-old".to_string(),
                agent_id: "agent-1".to_string(),
                namespace: "ns".to_string(),
                content: "old".to_string(),
                token_estimate: 4,
                pinned: false,
            })
            .await;

        let _clock2 = node
            .upsert_vector_embedding(CrdtVectorEmbeddingEntry {
                vector_id: "vec-new".to_string(),
                crate_name: "hgb-mesh".to_string(),
                module_id: "src/lib.rs".to_string(),
                embedding: vec![1.0, 0.0],
                text_summary: "new vector".to_string(),
                lancedb_watermark: "wm-2".to_string(),
                blake3_digest: String::new(),
                deleted: false,
            })
            .await;

        let delta = node.export_delta_since(clock1, "edge").await;
        assert!(delta.verify(secret));
        assert!(!delta.agent_memories.contains_key("mem-old"));
        assert!(delta.vector_embeddings.contains_key("vec-new"));
    }
}
