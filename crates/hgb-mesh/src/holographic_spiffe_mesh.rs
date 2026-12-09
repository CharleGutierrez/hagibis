//! Distributed Holographic Mesh Consensus, SPIFFE/SPIRE mTLS Identity & Offload.
//!
//! Unifies:
//! - Cryptographic SPIFFE/SPIRE workload SVID issuance, verification, revocation, and
//!   mutual Ed25519 TLS-style handshake (`mTLS`) for microVM & Wasm agents.
//! - Multi-node agent discovery, failure-detecting gossip heartbeats, and quorum state
//!   synchronization.
//! - Automated idle-node offloading for AST compilation and neural weight updates via
//!   Firecracker microVMs (`microvm-orchestrator.sh`) or `hgb-wasm-kernel`.
//! - P2P Apache Arrow IPC + FlatBuffers (`"HGBF"`) vector synchronization directly into
//!   [`HdvAssociativeMemory`] with optional Mojo SIMD checksum verification.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, RwLock};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hgb_core::arrow_flatbuffers_ipc::{
    build_arrow_ipc_stream, build_ast_vector_envelope, parse_arrow_ipc_stream_metadata,
    verify_and_read_ast_vector_envelope, ArrowIpcColumnData, ArrowIpcFieldKind, ArrowIpcFieldSpec,
    AstVectorEnvelope, MojoArrowIpcFfi, HGB_FRAME_KIND_AST_VECTOR,
};
use hgb_core::error::{HgbError, Result};
use hgb_storage::hdv_memory::{HdvAssociativeMemory, HyperVector};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const DEFAULT_SPIFFE_TRUST_DOMAIN: &str = "hagibis.mesh";

/// Signed SPIFFE Verifiable Identity Document (SVID) issued to an agent or mesh peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadSvid {
    pub spiffe_id: String,
    pub trust_domain: String,
    pub tenant: String,
    pub agent_id: String,
    pub serial_number: u64,
    pub workload_pubkey_hex: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub ca_signature_hex: String,
}

impl WorkloadSvid {
    pub fn canonical_claims_bytes(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.spiffe_id,
            self.trust_domain,
            self.tenant,
            self.agent_id,
            self.serial_number,
            self.workload_pubkey_hex,
            self.issued_at_ms,
            self.expires_at_ms
        )
        .into_bytes()
    }
}

/// Receipt proving bidirectional SPIFFE authentication and derived session secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtlsHandshakeReceipt {
    pub initiator_spiffe_id: String,
    pub responder_spiffe_id: String,
    pub trust_domain: String,
    pub session_key_blake3: String,
    pub handshake_timestamp_ms: u64,
    pub verified: bool,
}

/// Local SPIFFE/SPIRE-compatible trust authority with SVID issuance & revocation list.
pub struct SpiffeTrustAuthority {
    trust_domain: String,
    ca_signing_key: SigningKey,
    ca_verifying_key: VerifyingKey,
    next_serial: Arc<RwLock<u64>>,
    revoked_spiffe_ids: Arc<RwLock<HashSet<String>>>,
}

impl SpiffeTrustAuthority {
    pub fn new(trust_domain: impl Into<String>, root_seed_label: &str) -> Self {
        let mut h = Sha256::new();
        h.update(b"hagibis-spiffe-ca-v1:");
        h.update(root_seed_label.as_bytes());
        let seed: [u8; 32] = h.finalize().into();
        let ca_signing_key = SigningKey::from_bytes(&seed);
        let ca_verifying_key = ca_signing_key.verifying_key();
        Self {
            trust_domain: trust_domain.into(),
            ca_signing_key,
            ca_verifying_key,
            next_serial: Arc::new(RwLock::new(1)),
            revoked_spiffe_ids: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    pub fn issue_svid(
        &self,
        tenant: &str,
        agent_id: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<(WorkloadSvid, SigningKey)> {
        let clean_tenant = validate_spiffe_segment(tenant, "tenant")?;
        let clean_agent = validate_spiffe_segment(agent_id, "agent_id")?;

        let mut serial_guard = self
            .next_serial
            .write()
            .map_err(|_| HgbError::System("SPIFFE serial lock poisoned".into()))?;
        let serial = *serial_guard;
        *serial_guard += 1;

        let mut wh = Sha256::new();
        wh.update(b"hagibis-spiffe-workload-v1:");
        wh.update(self.trust_domain.as_bytes());
        wh.update(clean_tenant.as_bytes());
        wh.update(clean_agent.as_bytes());
        wh.update(serial.to_le_bytes());
        let w_seed: [u8; 32] = wh.finalize().into();
        let workload_signing_key = SigningKey::from_bytes(&w_seed);
        let workload_pubkey_hex = hex::encode(workload_signing_key.verifying_key().as_bytes());

        let spiffe_id = format!(
            "spiffe://{}/ns/{}/sa/{}",
            self.trust_domain, clean_tenant, clean_agent
        );

        let mut svid = WorkloadSvid {
            spiffe_id,
            trust_domain: self.trust_domain.clone(),
            tenant: clean_tenant,
            agent_id: clean_agent,
            serial_number: serial,
            workload_pubkey_hex,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_ms.max(1)),
            ca_signature_hex: String::new(),
        };
        let sig = self.ca_signing_key.sign(&svid.canonical_claims_bytes());
        svid.ca_signature_hex = hex::encode(sig.to_bytes());
        Ok((svid, workload_signing_key))
    }

    pub fn revoke_spiffe_id(&self, spiffe_id: &str) -> Result<()> {
        let mut rev = self
            .revoked_spiffe_ids
            .write()
            .map_err(|_| HgbError::System("SPIFFE CRL lock poisoned".into()))?;
        rev.insert(spiffe_id.to_string());
        Ok(())
    }

    pub fn verify_svid(&self, svid: &WorkloadSvid, now_ms: u64) -> Result<VerifyingKey> {
        if svid.trust_domain != self.trust_domain {
            return Err(HgbError::Authentication(format!(
                "SPIFFE trust domain mismatch: expected '{}', got '{}'",
                self.trust_domain, svid.trust_domain
            )));
        }
        let expected_id = format!(
            "spiffe://{}/ns/{}/sa/{}",
            self.trust_domain, svid.tenant, svid.agent_id
        );
        if svid.spiffe_id != expected_id {
            return Err(HgbError::Authentication(format!(
                "SPIFFE ID '{}' does not match claims '{}'",
                svid.spiffe_id, expected_id
            )));
        }
        if now_ms >= svid.expires_at_ms {
            return Err(HgbError::Authentication(format!(
                "SPIFFE SVID '{}' expired at {} (now={})",
                svid.spiffe_id, svid.expires_at_ms, now_ms
            )));
        }
        let rev = self
            .revoked_spiffe_ids
            .read()
            .map_err(|_| HgbError::System("SPIFFE CRL lock poisoned".into()))?;
        if rev.contains(&svid.spiffe_id) {
            return Err(HgbError::Authentication(format!(
                "SPIFFE SVID '{}' has been revoked",
                svid.spiffe_id
            )));
        }
        let sig_bytes = hex::decode(&svid.ca_signature_hex)
            .map_err(|e| HgbError::Authentication(format!("Malformed CA signature hex: {}", e)))?;
        let sig = Signature::from_slice(&sig_bytes)
            .map_err(|e| HgbError::Authentication(format!("Invalid CA Ed25519 sig: {}", e)))?;
        self.ca_verifying_key
            .verify(&svid.canonical_claims_bytes(), &sig)
            .map_err(|e| HgbError::Authentication(format!("CA signature verification failed: {}", e)))?;

        decode_verifying_key(&svid.workload_pubkey_hex)
    }

    /// Performs zero-trust mutual Ed25519 SPIFFE authentication between two workloads.
    pub fn perform_mutual_tls_handshake(
        &self,
        initiator_svid: &WorkloadSvid,
        responder_svid: &WorkloadSvid,
        initiator_key: &SigningKey,
        responder_key: &SigningKey,
        nonce_challenge: &[u8],
        now_ms: u64,
    ) -> Result<MtlsHandshakeReceipt> {
        let init_vk = self.verify_svid(initiator_svid, now_ms)?;
        let resp_vk = self.verify_svid(responder_svid, now_ms)?;

        let mut transcript = Vec::with_capacity(64 + nonce_challenge.len());
        transcript.extend_from_slice(nonce_challenge);
        transcript.extend_from_slice(initiator_svid.spiffe_id.as_bytes());
        transcript.extend_from_slice(responder_svid.spiffe_id.as_bytes());
        transcript.extend_from_slice(&now_ms.to_le_bytes());

        let sig_a = initiator_key.sign(&transcript);
        let sig_b = responder_key.sign(&transcript);

        init_vk
            .verify(&transcript, &sig_a)
            .map_err(|e| HgbError::Authentication(format!("Initiator mTLS proof invalid: {}", e)))?;
        resp_vk
            .verify(&transcript, &sig_b)
            .map_err(|e| HgbError::Authentication(format!("Responder mTLS proof invalid: {}", e)))?;

        let mut sess_hasher = blake3::Hasher::new();
        sess_hasher.update(b"hgb-spiffe-mtls-session-v1:");
        sess_hasher.update(&transcript);
        sess_hasher.update(sig_a.to_bytes().as_slice());
        sess_hasher.update(sig_b.to_bytes().as_slice());
        let session_key_blake3 = sess_hasher.finalize().to_hex().to_string();

        Ok(MtlsHandshakeReceipt {
            initiator_spiffe_id: initiator_svid.spiffe_id.clone(),
            responder_spiffe_id: responder_svid.spiffe_id.clone(),
            trust_domain: self.trust_domain.clone(),
            session_key_blake3,
            handshake_timestamp_ms: now_ms,
            verified: true,
        })
    }
}

/// Execution environment advertised by a peer node for offload placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerRuntimeKind {
    FirecrackerMicroVm,
    WasmComponent,
    NativeNpu,
}

impl PeerRuntimeKind {
    pub fn offload_driver(&self) -> &'static str {
        match self {
            Self::FirecrackerMicroVm => "scripts/microvm-orchestrator.sh",
            Self::WasmComponent => "hgb-wasm-kernel",
            Self::NativeNpu => "hgb-npu-router",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerLivenessState {
    Alive,
    Suspect,
    Dead,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshAgentMember {
    pub node_id: String,
    pub spiffe_id: String,
    pub endpoint: String,
    pub runtime_kind: PeerRuntimeKind,
    pub idle_cpu_pct: f64,
    pub idle_npu_pct: f64,
    pub available_ram_mb: u64,
    pub heartbeat_seq: u64,
    pub last_heartbeat_ms: u64,
    pub liveness: PeerLivenessState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OffloadComputeRequest {
    pub job_id: String,
    pub requester_spiffe_id: String,
    pub task_kind: String, // e.g. "ast_compile", "neural_weight_tune"
    pub preferred_runtime: Option<PeerRuntimeKind>,
    pub min_ram_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdleNodeOffloadPlan {
    pub job_id: String,
    pub target_node_id: String,
    pub target_spiffe_id: String,
    pub target_endpoint: String,
    pub runtime_kind: PeerRuntimeKind,
    pub offload_driver: String,
    pub mtls_session_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsensusProposalOutcome {
    pub proposal_id: String,
    pub term: u64,
    pub committed_index: u64,
    pub votes_received: usize,
    pub quorum_required: usize,
    pub committed: bool,
    pub state_digest_sha256: String,
}

/// Authenticated Apache Arrow IPC + FlatBuffers `"HGBF"` holographic vector sync packet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HolographicVectorSyncPacket {
    pub sender_node_id: String,
    pub sender_svid: WorkloadSvid,
    pub state_epoch: u64,
    pub symbol_name: String,
    pub file_path: String,
    pub arrow_ipc_bytes: Vec<u8>,
    pub flatbuf_bytes: Vec<u8>,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HolographicSyncIngestReceipt {
    pub sender_spiffe_id: String,
    pub symbol_name: String,
    pub vector_dim: usize,
    pub arrow_rows: usize,
    pub flatbuf_sum: f64,
    pub mojo_verified: bool,
    pub hdv_stored: bool,
}

/// Stateful holographic cluster coordinator combining SPIFFE mTLS, gossip discovery,
/// Raft-like quorum consensus, idle-node offloading, and Arrow+HDV P2P sync.
pub struct HolographicMeshCluster {
    local_node_id: String,
    authority: Arc<SpiffeTrustAuthority>,
    peers: Arc<RwLock<BTreeMap<String, (MeshAgentMember, WorkloadSvid)>>>,
    committed_state: Arc<RwLock<BTreeMap<String, String>>>,
    consensus_term: Arc<RwLock<u64>>,
    consensus_index: Arc<RwLock<u64>>,
    hdv_memory: Arc<HdvAssociativeMemory>,
}

impl HolographicMeshCluster {
    pub fn new(
        local_node_id: impl Into<String>,
        authority: Arc<SpiffeTrustAuthority>,
        hdv_words: usize,
    ) -> Self {
        Self {
            local_node_id: local_node_id.into(),
            authority,
            peers: Arc::new(RwLock::new(BTreeMap::new())),
            committed_state: Arc::new(RwLock::new(BTreeMap::new())),
            consensus_term: Arc::new(RwLock::new(1)),
            consensus_index: Arc::new(RwLock::new(0)),
            hdv_memory: Arc::new(HdvAssociativeMemory::new(hdv_words)),
        }
    }

    pub fn hdv_memory(&self) -> &Arc<HdvAssociativeMemory> {
        &self.hdv_memory
    }

    /// Registers or refreshes a peer via authenticated SPIFFE SVID + heartbeat metrics.
    pub fn upsert_peer_heartbeat(
        &self,
        mut member: MeshAgentMember,
        svid: WorkloadSvid,
        now_ms: u64,
    ) -> Result<()> {
        let _ = self.authority.verify_svid(&svid, now_ms)?;
        if member.spiffe_id != svid.spiffe_id {
            return Err(HgbError::Authentication(format!(
                "Peer heartbeat spiffe_id '{}' != SVID '{}'",
                member.spiffe_id, svid.spiffe_id
            )));
        }
        member.last_heartbeat_ms = now_ms;
        member.liveness = PeerLivenessState::Alive;

        let mut peers = self
            .peers
            .write()
            .map_err(|_| HgbError::System("Peer table lock poisoned".into()))?;
        peers.insert(member.node_id.clone(), (member, svid));
        Ok(())
    }

    /// Gossip failure detector marking stale nodes Suspect -> Dead.
    pub fn tick_failure_detector(
        &self,
        now_ms: u64,
        suspect_after_ms: u64,
        dead_after_ms: u64,
    ) -> Result<Vec<(String, PeerLivenessState)>> {
        let mut peers = self
            .peers
            .write()
            .map_err(|_| HgbError::System("Peer table lock poisoned".into()))?;
        let mut transitions = Vec::new();
        for (node_id, (member, _)) in peers.iter_mut() {
            let age = now_ms.saturating_sub(member.last_heartbeat_ms);
            let next = if age >= dead_after_ms {
                PeerLivenessState::Dead
            } else if age >= suspect_after_ms {
                PeerLivenessState::Suspect
            } else {
                PeerLivenessState::Alive
            };
            if next != member.liveness {
                member.liveness = next;
                transitions.push((node_id.clone(), next));
            }
        }
        Ok(transitions)
    }

    /// Merges gossip peer tables from another cluster view using monotonic heartbeat sequence.
    pub fn merge_gossip_members(
        &self,
        remote_members: Vec<(MeshAgentMember, WorkloadSvid)>,
        now_ms: u64,
    ) -> Result<usize> {
        let mut applied = 0usize;
        let mut peers = self
            .peers
            .write()
            .map_err(|_| HgbError::System("Peer table lock poisoned".into()))?;
        for (member, svid) in remote_members {
            if self.authority.verify_svid(&svid, now_ms).is_err() {
                continue;
            }
            if member.spiffe_id != svid.spiffe_id {
                continue;
            }
            let replace = match peers.get(&member.node_id) {
                Some((existing, _)) => member.heartbeat_seq > existing.heartbeat_seq,
                None => true,
            };
            if replace {
                peers.insert(member.node_id.clone(), (member, svid));
                applied += 1;
            }
        }
        Ok(applied)
    }

    /// Commits a key/value cluster state entry iff an authentic Alive peer majority quorum votes yes.
    pub fn commit_quorum_state(
        &self,
        proposal_id: &str,
        key: &str,
        value: &str,
        affirming_node_ids: &[String],
    ) -> Result<ConsensusProposalOutcome> {
        let peers = self
            .peers
            .read()
            .map_err(|_| HgbError::System("Peer table lock poisoned".into()))?;
        let alive_set: HashSet<&String> = peers
            .iter()
            .filter_map(|(id, (m, _))| {
                if m.liveness != PeerLivenessState::Dead {
                    Some(id)
                } else {
                    None
                }
            })
            .collect();

        let cluster_size = alive_set.len().max(1);
        let quorum_required = (cluster_size / 2) + 1;
        let unique_valid_votes: HashSet<&String> = affirming_node_ids
            .iter()
            .filter(|id| alive_set.contains(*id) || **id == self.local_node_id)
            .collect();
        let votes_received = unique_valid_votes.len();
        let committed = votes_received >= quorum_required;

        let term = *self
            .consensus_term
            .read()
            .map_err(|_| HgbError::System("Term lock poisoned".into()))?;
        let mut idx_guard = self
            .consensus_index
            .write()
            .map_err(|_| HgbError::System("Index lock poisoned".into()))?;
        if committed {
            *idx_guard += 1;
            let mut state = self
                .committed_state
                .write()
                .map_err(|_| HgbError::System("State lock poisoned".into()))?;
            state.insert(key.to_string(), value.to_string());
        }

        let mut h = Sha256::new();
        h.update(proposal_id.as_bytes());
        h.update(key.as_bytes());
        h.update(value.as_bytes());
        h.update(idx_guard.to_le_bytes());
        let state_digest_sha256 = hex::encode(h.finalize());

        Ok(ConsensusProposalOutcome {
            proposal_id: proposal_id.to_string(),
            term,
            committed_index: *idx_guard,
            votes_received,
            quorum_required,
            committed,
            state_digest_sha256,
        })
    }

    pub fn get_committed_state(&self, key: &str) -> Option<String> {
        self.committed_state
            .read()
            .ok()
            .and_then(|s| s.get(key).cloned())
    }

    /// Selects the highest-headroom idle node and executes mutual SPIFFE verification for offload.
    pub fn plan_idle_node_offload(
        &self,
        req: &OffloadComputeRequest,
        requester_svid: &WorkloadSvid,
        requester_key: &SigningKey,
        target_key_lookup: &HashMap<String, SigningKey>,
        now_ms: u64,
    ) -> Result<IdleNodeOffloadPlan> {
        let peers = self
            .peers
            .read()
            .map_err(|_| HgbError::System("Peer table lock poisoned".into()))?;

        let mut candidates: Vec<(&MeshAgentMember, &WorkloadSvid, f64)> = peers
            .values()
            .filter(|(m, svid)| {
                m.liveness == PeerLivenessState::Alive
                    && m.available_ram_mb >= req.min_ram_mb
                    && req
                        .preferred_runtime
                        .map(|rt| rt == m.runtime_kind)
                        .unwrap_or(true)
                    && self.authority.verify_svid(svid, now_ms).is_ok()
            })
            .map(|(m, svid)| {
                let score = m.idle_npu_pct * 1.5 + m.idle_cpu_pct + (m.available_ram_mb as f64) * 0.01;
                (m, svid, score)
            })
            .collect();

        candidates.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
        let (target_member, target_svid, _) = candidates.into_iter().next().ok_or_else(|| {
            HgbError::NotFound(format!(
                "No eligible Alive idle node satisfies offload job '{}'",
                req.job_id
            ))
        })?;

        let target_key = target_key_lookup
            .get(&target_member.node_id)
            .ok_or_else(|| {
                HgbError::Authentication(format!(
                    "Missing peer signing proof for '{}'",
                    target_member.node_id
                ))
            })?;

        let receipt = self.authority.perform_mutual_tls_handshake(
            requester_svid,
            target_svid,
            requester_key,
            target_key,
            req.job_id.as_bytes(),
            now_ms,
        )?;

        Ok(IdleNodeOffloadPlan {
            job_id: req.job_id.clone(),
            target_node_id: target_member.node_id.clone(),
            target_spiffe_id: target_member.spiffe_id.clone(),
            target_endpoint: target_member.endpoint.clone(),
            runtime_kind: target_member.runtime_kind,
            offload_driver: target_member.runtime_kind.offload_driver().to_string(),
            mtls_session_key: receipt.session_key_blake3,
        })
    }

    /// Encodes a signed P2P Arrow IPC + FlatBuffers `"HGBF"` tensor sync envelope.
    pub fn encode_holographic_sync_packet(
        &self,
        sender_node_id: &str,
        sender_svid: &WorkloadSvid,
        sender_key: &SigningKey,
        symbol_name: &str,
        file_path: &str,
        vector: &[f32],
        state_epoch: u64,
        timestamp_ns: u64,
    ) -> Result<HolographicVectorSyncPacket> {
        if vector.is_empty() {
            return Err(HgbError::InvalidInput("Sync vector cannot be empty".into()));
        }

        let env = AstVectorEnvelope {
            symbol_name: symbol_name.to_string(),
            file_path: file_path.to_string(),
            dim: vector.len() as u32,
            num_vectors: 1,
            vectors: vector.to_vec(),
            flags: 1,
            timestamp_ns,
            frame_kind: HGB_FRAME_KIND_AST_VECTOR,
        };
        let flatbuf_bytes = build_ast_vector_envelope(&env)?;

        let fields = [ArrowIpcFieldSpec::new(
            "embedding",
            ArrowIpcFieldKind::FixedSizeListF32(vector.len() as i32),
            false,
        )];
        let cols = [ArrowIpcColumnData::FixedSizeListF32(vector)];
        let arrow_ipc_bytes = build_arrow_ipc_stream(&fields, &cols, 1)?;

        let digest = packet_signing_digest(&arrow_ipc_bytes, &flatbuf_bytes, state_epoch);
        let sig = sender_key.sign(&digest);

        Ok(HolographicVectorSyncPacket {
            sender_node_id: sender_node_id.to_string(),
            sender_svid: sender_svid.clone(),
            state_epoch,
            symbol_name: symbol_name.to_string(),
            file_path: file_path.to_string(),
            arrow_ipc_bytes,
            flatbuf_bytes,
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }

    /// Verifies sender SVID, signature, Arrow IPC stream, and `"HGBF"` FlatBuffer before
    /// ingesting the learned vector into local [`HdvAssociativeMemory`].
    pub fn ingest_holographic_sync_packet(
        &self,
        packet: &HolographicVectorSyncPacket,
        now_ms: u64,
    ) -> Result<HolographicSyncIngestReceipt> {
        let sender_vk = self.authority.verify_svid(&packet.sender_svid, now_ms)?;
        let sig_bytes = hex::decode(&packet.signature_hex)
            .map_err(|e| HgbError::Authentication(format!("Malformed packet signature hex: {}", e)))?;
        let sig = Signature::from_slice(&sig_bytes)
            .map_err(|e| HgbError::Authentication(format!("Invalid packet signature: {}", e)))?;
        let digest = packet_signing_digest(
            &packet.arrow_ipc_bytes,
            &packet.flatbuf_bytes,
            packet.state_epoch,
        );
        sender_vk
            .verify(&digest, &sig)
            .map_err(|e| HgbError::Authentication(format!("Sync packet signature invalid: {}", e)))?;

        let (schema_fields, batches) = parse_arrow_ipc_stream_metadata(&packet.arrow_ipc_bytes)?;
        if schema_fields.is_empty() || batches.is_empty() {
            return Err(HgbError::Verification(
                "Arrow IPC packet missing schema fields or record batch".into(),
            ));
        }

        let (decoded_env, zero_copy_vec) =
            verify_and_read_ast_vector_envelope(&packet.flatbuf_bytes)?;

        let mut flatbuf_sum = zero_copy_vec.iter().map(|v| *v as f64).sum::<f64>();
        let mut mojo_verified = false;
        if let Ok(ffi) = MojoArrowIpcFfi::discover() {
            if let Ok((_rc, mojo_sum)) = ffi.flatbuf_verify_and_sum_f32(&packet.flatbuf_bytes) {
                flatbuf_sum = mojo_sum;
                mojo_verified = true;
            }
        }

        let hv = HyperVector::from_f32_embedding(&zero_copy_vec, self.hdv_memory.n_words())?;
        let meta = serde_json::json!({
            "sender": packet.sender_svid.spiffe_id,
            "file_path": decoded_env.file_path,
            "epoch": packet.state_epoch,
            "flatbuf_sum": flatbuf_sum,
        })
        .to_string();
        self.hdv_memory
            .insert(&decoded_env.symbol_name, &hv, Some(meta))?;

        Ok(HolographicSyncIngestReceipt {
            sender_spiffe_id: packet.sender_svid.spiffe_id.clone(),
            symbol_name: decoded_env.symbol_name,
            vector_dim: zero_copy_vec.len(),
            arrow_rows: batches[0].num_rows.max(0) as usize,
            flatbuf_sum,
            mojo_verified,
            hdv_stored: true,
        })
    }
}

fn packet_signing_digest(arrow: &[u8], flatbuf: &[u8], epoch: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"hgb-holo-sync-v1:");
    h.update(blake3::hash(arrow).as_bytes());
    h.update(blake3::hash(flatbuf).as_bytes());
    h.update(epoch.to_le_bytes());
    h.finalize().into()
}

fn validate_spiffe_segment(seg: &str, field: &str) -> Result<String> {
    let trimmed = seg.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(HgbError::InvalidInput(format!(
            "Invalid SPIFFE {} segment '{}'",
            field, seg
        )));
    }
    Ok(trimmed.to_string())
}

fn decode_verifying_key(pub_hex: &str) -> Result<VerifyingKey> {
    let raw = hex::decode(pub_hex)
        .map_err(|e| HgbError::Authentication(format!("Invalid pubkey hex: {}", e)))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| HgbError::Authentication("Workload Ed25519 key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| HgbError::Authentication(format!("Invalid Ed25519 pubkey: {}", e)))
}
