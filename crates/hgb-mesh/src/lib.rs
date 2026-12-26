//! # `hgb-mesh`: P2P Secure Node Federation & Raft Consensus for Hagibis
//!
//! Module 1 of the Hagibis Autonomous Distributed Computing Engine.
//!
//! Provides zero-mock, production-grade distributed infrastructure:
//! - **P2P Node Federation (`p2p_mesh`)**: libp2p swarm orchestration with Tokio TCP transport,
//!   Noise protocol Ed25519 encrypted handshakes, Yamux stream multiplexing, automatic local
//!   mDNS discovery (`mdns::tokio::Behaviour`), and WAN hole punching (DCUtR / relay).
//! - **MicroVM Raft Consensus (`microvm_raft_consensus`)**: Full Raft state machine handling
//!   cluster membership, leader elections, log replication, and deterministic leader-enforced
//!   quorum commits over `MicroVmStateMigration` state handoffs. Cryptographic verification of
//!   memory checkpoints using SHA-256 and Ed25519 digital signatures.
//! - **Encrypted Swarm Transport Channels (`secure_transport`)**: Authenticated inter-node RPC
//!   envelopes with RFC 2104 HMAC-SHA256, Ed25519 digital signatures, monotonic nonces for strict
//!   replay attack prevention, and multiplexed swarm channels for task gossip, telemetry, and work stealing.

pub mod error;
pub mod causal_quorum;
pub mod microvm_raft_consensus;
pub mod p2p_mesh;
pub mod secure_transport;
pub mod distributed_edge_memory_fabric;
pub mod edge_worker_crdt_sync;
pub mod quic_distributed_compute_grid;
pub mod edge_websocket_quic_federation;
pub mod distributed_vector_fabric;
pub mod quorum_circuit_breaker;
pub mod pbft_consensus;
pub mod multi_agent_mesh_orchestrator;
pub mod distributed_raft_state_machine;
pub mod consensus_mediated_mesh_coordinator;
pub mod ebpf_af_xdp_transport;
pub mod raft_persistent_log;
pub mod cognition_mesh;
pub mod lockfree_telemetry_ring;
pub mod lancedb_raft_swarm;
pub mod agent_reach;
pub mod grpc_raft_vector_stream;
pub mod federated_privacy;

// Public re-exports
pub use error::{MeshError, Result};
pub use agent_reach::{
    AgentReachNode, AgentReachNodeConfig, AgentReachRole, AgentReachServerHandle,
    AgentReachTaskHandler, AgentReachWireEnvelope, AgentReachWireMessage, BidAuditRecord,
    BuiltinSynTaskHandler, CompilerHealReport, DiscoveredPeerRecord, ExtractedFunctionSymbol,
    HealFinding, NodeCapabilityAdvert, NodeTelemetryState, ParallelTestReport,
    ParallelWorkflowReport, RemoteTaskOutcome, ReverseEngineerReport, SwarmDiscoverySource,
    SynthesizedBoundaryTest, SyntaxDiagnostic, TaskAwardLease, TaskBid, TaskExecutionDetail,
    TaskKind, TaskRfp, AGENT_REACH_WIRE_MAGIC, MAX_AGENT_REACH_FRAME_BYTES,
};
pub use lockfree_telemetry_ring::{
    CacheLinePadded, LockFreeMpmcRingBuffer, LockFreeRingMetrics, LockFreeSpscTelemetryRing,
    SpscRingConsumer, SpscRingProducer, TelemetryMetricKind, TelemetrySpscRecord,
    TELEMETRY_RECORD_MAGIC, TELEMETRY_RECORD_PAYLOAD_MAX,
};
pub use cognition_mesh::{
    compute_ast_embedding, extract_ast_semantic_text, AstVectorAdvertisement,
    AuthenticatedWireFrame, BftWorkflowExecutionReceipt, CodebaseModuleEmbeddingRecord,
    CodebaseModuleKnowledgePayload, CognitionMeshConfig, CognitionMeshRouter,
    CognitionStorageSyncBundle, CognitionWireMessage, CognitionWireProtocol,
    FailureSnapshotPayload, FederatedSubtaskHandler, FederatedSubtaskSpec, FixKnowledgePayload,
    HistoricalFixKnowledgeRecord, ImmunityAckPayload, ImmunityBroadcastPayload,
    ImmunityKnowledgePayload, ImmunityPropagationReport, MerkleBucketSyncReplyPayload,
    MerkleBucketSyncRequestPayload, ModuleVectorAdvertisement, PbftAckPayload,
    PbftRequestViewChangePayload, PbftValidatorDescriptor, PbftViewChangeReceipt,
    PbftWorkflowProposePayload, ProposeImmunityReplyPayload, ReplicatedVectorHit,
    SemanticRouteDecision, SemanticRouteQuery, SemanticRouteRemoteResult,
    ShardReplicationReport, ShardVectorQueryPayload, ShardVectorQueryReplyPayload,
    ShardVectorUpsertAckPayload, ShardVectorUpsertPayload, SwarmSubtaskDispatchPayload,
    SwarmSubtaskResultPayload, TcpCognitionPeerServer, TcpConsensusTransport,
    TcpMeshServerHandle, DEFAULT_COGNITION_VECTOR_DIM, DEFAULT_SPARSE_SKETCH_K,
    HGBC_WIRE_MAGIC, MAX_COGNITION_WIRE_FRAME_BYTES,
};
pub use ebpf_af_xdp_transport::{
    crc32c, ipv4_header_checksum, probe_kernel_af_xdp_support, BpfInsn, EbpfVerificationReport,
    EbpfVerifier, EbpfVmExecutor, EbpfXdpProgram, HagibisMeshFrame, KernelAfXdpProbeReport,
    MeshFrameKind, MicroVmEndpointConfig, MicroVmXdpMeshRouter, SockaddrXdp, SpscConsumer,
    SpscProducer, SpscRing, UmemArena, UmemConfig, XdpAction, XdpDesc, XdpMeshTelemetrySnapshot,
    XdpMmapOffsets, XdpRingOffsets, XdpSocketEndpoint, XdpStatistics, XdpTransportMode,
    XdpUmemReg, AF_XDP, BPF_MAXINSNS, BPF_PROG_TYPE_XDP, DEFAULT_MESH_UDP_PORT,
    DEFAULT_UMEM_FRAME_COUNT, DEFAULT_UMEM_FRAME_SIZE, HAGIBIS_CUSTOM_ETHERTYPE, SOL_XDP,
    XDP_COPY, XDP_MMAP_OFFSETS, XDP_PACKET_HEADROOM, XDP_RX_RING, XDP_STATISTICS, XDP_TX_RING,
    XDP_UMEM_COMPLETION_RING, XDP_UMEM_FILL_RING, XDP_UMEM_REG, XDP_ZEROCOPY,
};
pub use distributed_raft_state_machine::*;
pub use consensus_mediated_mesh_coordinator::{
    ConsensusCoordinatorConfig, ConsensusMediatedMeshCoordinator, ImmunityCommitOutcome,
    InMemoryConsensusTransport, PartitionableConsensusTransport, PeerConsensusTransport,
    IMMUNITY_MEMORY_AGENT_ID,
};
pub use pbft_consensus::*;
pub use multi_agent_mesh_orchestrator::{
    CodeAuditReport, CweFinding, DistributedAgentOrchestrator, GeneratedTestCase,
    PerformanceTuningReport, PgoMetrics, SwarmAgentRole, SwarmConsensusReport,
    SwarmConsensusVote, SwarmNodeDescriptor, SwarmProposalDebate, SwarmTask,
    SwarmTaskPayload, SwarmTaskResult, TaskPriority, TaskStatus, VoteDecision,
    WasmComponentGuestRunner,
};
pub use quorum_circuit_breaker::{
    BuilderConfigPatch, CircuitBreakerState, FailureModeKind, ImmunitySignature, PeerEndorsement,
    PreemptiveBuilderPatchEntry, PreemptiveBuilderPatchStore, QuorumCircuitBreaker,
    QuorumVoteResult,
};
pub use distributed_vector_fabric::{
    simd_cosine_similarity, simd_dot_product, AgentEpisodicMemoryCluster,
    DistributedRagSearchResult, EpisodicMemoryRecord, LanceDbShard, LanceVecHeader, MeshNodeInfo,
    MeshVectorShardRouter, MockableMeshTransport, NodeStatus as MeshNodeStatus, P2pRagQueryEngine,
    QuantizedAstEmbedding, ShardRebalanceDelta, SparseSketchEntry, VectorFabricError,
    VectorFabricQuorum,
};
pub use edge_websocket_quic_federation::{
    EdgeFederationConfig, EdgeTunnelEnvelope, EdgeTunnelMessageType,
    EdgeWebSocketFederationClient, FederatedTaskRequest, FederatedTaskResult,
    HardwareCapabilityProfile, LocalTaskExecutor, TaskExecutionEngine, TunnelState,
};
pub use quic_distributed_compute_grid::{
    ComputeCapability, MemoryPoolMetrics, NatTraversalManager, NodeComputeCapacity,
    QuicDistributedComputeGrid, QuicFrame, QuicGridConfig, QuicHeader, QuicNodeSession,
    QuicPacket, QuicPacketType, QuicSessionState, RemoteMemoryBlock, StunEndpoint, StunNatType,
    StunProtocol, TargetHardware, TaskExecutionResult, TaskWorkload, WorkloadRouteDecision,
    DEFAULT_HEARTBEAT_INTERVAL_MS, HGB_QUIC_VERSION, MAX_MISSED_HEARTBEATS,
    MAX_QUIC_DATAGRAM_SIZE, STUN_MAGIC_COOKIE,
};
pub use edge_worker_crdt_sync::{
    AgentMigrationStatus, AgentRuntimeLocation, AgentStateSnapshot, CrdtAgentMemoryEntry,
    CrdtVectorEmbeddingEntry, EdgeWorkerCrdtSyncClient, LamportEventLog, MergeSummaryReport,
    MeshCrdtEnvelope,
};
pub use microvm_raft_consensus::{
    AppendEntriesArgs, AppendEntriesReply, MicroVmRaftEngine, MicroVmStateMigration,
    MigrationStatus, RaftLogEntry, RaftPayload, RaftRole, RequestVoteArgs, RequestVoteReply,
};
pub use p2p_mesh::{
    DiscoverySource, HgbMeshNode, HgbSwarmConfig, P2pPeerAddressBook, PeerAddressExchangeMessage,
    PeerConnectionStatus, PeerInfo,
};
pub use secure_transport::{
    compute_hmac_sha256, compute_sha256, compute_sha256_hex, verify_hmac_sha256_constant_time,
    HgbSecurityHeader, NodeIdentity, NonceValidator, SecureEnvelope, SwarmChannelType,
    MAX_TIMESTAMP_SKEW_MS,
};
pub use distributed_edge_memory_fabric::{
    DistributedEdgeMemoryFabric, EdgeMemoryWireMessage, LanceDbVectorIndex, LwwRegister,
    MemoryRecord, MergeSummary, MerkleAntiEntropyEngine, MerkleDigest, OrSet,
    MERKLE_BUCKET_COUNT,
};
pub use raft_persistent_log::{
    cosine_similarity_f32, crc32_ieee, decode_lance_segment, encode_lance_segment,
    normalize_embedding, synthesize_healing_embedding, AstVectorSnapshotRecord,
    HealingConsensusSearchHit, HealingCoordinationReceipt, HealingLeaseRecord,
    HealingLeaseStatus, LanceRaftLogMirror, LanceRaftRecord, LanceRaftSegmentHeader,
    LanceSegmentVerification, PersistentAppendEntriesArgs, PersistentAppendEntriesReply,
    PersistentRaftLogEntry, PersistentRaftNode, PersistentRequestVoteArgs,
    PersistentRequestVoteReply, RaftMetaRecord, RaftSnapshotRecord, RaftSwarmCommand,
    ReplicationOutcome, SelfHealingCoordinationRequest, SqliteRaftLogStore, SwarmNodeRecord,
    SwarmSelfHealingCluster, HEALING_EMBEDDING_DIM, LANCE_RAFT_FOOTER_MAGIC,
    LANCE_RAFT_FORMAT_VERSION, LANCE_RAFT_MAGIC,
};
pub use lancedb_raft_swarm::{
    AstOptimizationCommitReceipt, AstOptimizationProposal, AstVectorHit, AstVectorQueryRequest,
    LanceDbRaftSwarmConfig, LanceDbRaftSwarmNode, SwarmNodeStatus, SwarmRpcRequest,
    SwarmRpcResponse, DEFAULT_SNAPSHOT_CHUNK_BYTES, LANCE_RAFT_WIRE_MAGIC,
    MAX_SWARM_WIRE_FRAME_BYTES,
};
pub use grpc_raft_vector_stream::{
    encode_grpc_frame, proto, GrpcFrameDecoder, GrpcNodeStatus, GrpcRaftVectorConfig,
    GrpcRaftVectorNode, GrpcStreamMetrics, GRPC_METHOD_APPEND_ENTRIES,
    GRPC_METHOD_INSTALL_SNAPSHOT, GRPC_METHOD_REQUEST_VOTE, GRPC_METHOD_SUBSCRIBE_LOG_EVENTS,
    GRPC_RAFT_SERVICE_NAME, MAX_GRPC_FRAME_BYTES,
};
pub use hgb_storage::lancedb_vector_engine::{
    LanceDatasetSnapshotBundle, LanceSnapshotFragmentBlob,
};
pub use federated_privacy::{
    add_gaussian_noise, add_laplace_noise, calibrate_gaussian_sigma, calibrate_laplace_scale,
    convert_rdp_to_dp, csprng_fill_bytes, csprng_seed32, decode_fixed_point,
    decode_fixed_point_vec, encode_fixed_point, encode_fixed_point_vec,
    expand_seed_to_field_vector, gaussian_rdp_order, gf_add, gf_inv, gf_mul, gf_neg, gf_pow,
    gf_reduce_u64, gf_sub, l1_clip_vector, l1_norm, l2_clip_vector, l2_norm,
    lagrange_interpolate_at_zero, laplace_rdp_order, privatize_telemetry_and_weights_for_mesh,
    privatize_telemetry_summary_with_identity, sample_gaussian_noise_vec, sample_laplace_noise_vec,
    shamir_reconstruct, shamir_reconstruct_seed32, shamir_split, shamir_split_for_peers,
    shamir_split_seed32, try_l2_clip_vector, FederatedPrivacyError, GaussianMechanism,
    LaplaceMechanism, MaskedSubmission, MeshTelemetrySummary, PairwiseSeedOffer,
    PrivacyBudgetExhausted, PrivacyResult, PrivatizedAstVectorRecord, PrivatizedMeshBundle,
    RdpPrivacyAccountant, RoundKeyDistribution, Seed32Share, SeedShareEnvelope, SeedShareKind,
    ShamirShare, SmpcAggregateResult, SmpcParticipantState, SmpcRoundConfig,
    SmpcRoundCoordinator, UnmaskShareRelease, FIXED_POINT_SCALE, GF_HALF_P,
    HGB_PRIVACY_BINARY_MAGIC, HGB_PRIVACY_BINARY_VERSION, MAX_RDP_ORDER, MERSENNE_P, MIN_RDP_ORDER,
};

pub mod holographic_spiffe_mesh;
pub use holographic_spiffe_mesh::{
    ConsensusProposalOutcome, HolographicMeshCluster, HolographicSyncIngestReceipt,
    HolographicVectorSyncPacket, IdleNodeOffloadPlan, MeshAgentMember, MtlsHandshakeReceipt,
    OffloadComputeRequest, PeerLivenessState, PeerRuntimeKind, SpiffeTrustAuthority, WorkloadSvid,
    DEFAULT_SPIFFE_TRUST_DOMAIN,
};

pub mod external_skill_router;
pub use external_skill_router::{
    ExternalMcpToolSpec, ExternalSkillDescriptor, ExternalSkillMeshRouter,
    ExternalSkillRegistryDocument, ExternalSkillRuntimeKind, HagibisLlmToolSchema,
    MeshSkillRouteDecision, SkillConcurrencyDecision, SkillInvocationTelemetry,
    SkillSandboxPolicy, DEFAULT_EXT4_STAGING_ROOT, EXTERNAL_SKILL_SCHEMA_VERSION,
};

// General Autonomous Cognitive OS (Step 6c)
pub mod cognitive_offload;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_end_to_end_mesh_and_raft_migration_lifecycle() {
        // 1. Initialize cryptographic identities for a 3-node cluster
        let node_a = NodeIdentity::generate();
        let node_b = NodeIdentity::generate();
        let node_c = NodeIdentity::generate();

        let node_b_id = node_b.peer_id_string();
        let node_c_id = node_c.peer_id_string();

        // 2. Initialize Raft engines
        let mut engine_a = MicroVmRaftEngine::new(node_a.clone(), vec![node_b_id.clone(), node_c_id.clone()]);
        let mut engine_b = MicroVmRaftEngine::new(node_b.clone(), vec![engine_a.node_id.clone(), node_c_id.clone()]);

        // 3. Leader Election: Node A starts election, gathers vote from Node B
        let (vote_req, _) = engine_a.start_election();
        let vote_reply_b = engine_b.handle_request_vote(vote_req);
        assert!(vote_reply_b.vote_granted);

        let leader_elected = engine_a.handle_vote_reply(&node_b_id, vote_reply_b);
        assert!(leader_elected, "Node A must achieve majority quorum and become leader");
        assert_eq!(engine_a.role, RaftRole::Leader);

        // 4. Secure Transport Envelope: Node B sends work-stealing message to Node A
        let shared_cluster_secret = b"hagibis-production-shared-secret-key-32b";
        let mut nonce_validator_a = NonceValidator::new();

        let envelope = SecureEnvelope::seal(
            &node_b,
            shared_cluster_secret,
            &engine_a.node_id,
            SwarmChannelType::MicroVmWorkStealing,
            1,
            b"{\"request\":\"steal_vm\",\"target_load\":0.15}",
        )
        .expect("Seal work stealing envelope");

        let unwrapped = envelope
            .verify_and_open(shared_cluster_secret, &node_b.public_key(), &mut nonce_validator_a)
            .expect("Unwrap and verify work stealing envelope");
        assert!(!unwrapped.is_empty());

        // 5. Leader proposes MicroVM live state migration
        let ram_data = vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let migration = MicroVmStateMigration::new(&node_a, &node_b_id, "vm-agent-ai-01", &ram_data)
            .expect("Create microvm state migration");
        let migration_id = migration.migration_id.clone();

        // Propose to Raft log
        let log_idx = engine_a.propose_migration(migration).expect("Propose migration");
        assert_eq!(log_idx, 1);

        // RAM handoff MUST fail prior to quorum commit
        assert!(
            engine_a.initiate_ram_handoff(&migration_id).is_err(),
            "Cannot handoff RAM before quorum commit"
        );

        // 6. Replicate log entry to Follower Node B
        let append_args = engine_a.build_append_entries_for_peer(&node_b_id).unwrap();
        let append_reply_b = engine_b.handle_append_entries(append_args);
        assert!(append_reply_b.success);

        // 7. Leader processes replication ACK from Node B -> Quorum Commit Reached (2/3)!
        let committed_ids = engine_a
            .handle_append_entries_reply(&node_b_id, append_reply_b)
            .expect("Commit evaluation");
        assert_eq!(committed_ids, vec![migration_id.clone()]);
        assert_eq!(engine_a.commit_index, 1);

        // 8. Now Leader authorizes RAM state handoff
        let authorized_migration = engine_a
            .initiate_ram_handoff(&migration_id)
            .expect("Initiate RAM handoff must succeed after quorum commit");
        assert_eq!(authorized_migration.status, MigrationStatus::HandoffInitiated);

        // 9. Target Node B verifies cryptographic integrity of RAM checkpoint & signature
        authorized_migration
            .verify_integrity(&node_a.public_key())
            .expect("Cryptographic verification of state checkpoint must succeed");
    }

    #[tokio::test]
    async fn test_edge_worker_crdt_sync_integration() {
        let client = EdgeWorkerCrdtSyncClient::new("local-daemon-alpha", b"edge-secret-32b");
        let active_nodes = client.active_nodes().await;
        assert!(active_nodes.contains(&"local-daemon-alpha".to_string()));

        let envelope = client.export_sync_envelope("cloudflare_edge").await;
        assert!(envelope.verify(b"edge-secret-32b"));
    }
}
