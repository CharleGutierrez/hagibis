//! Zero-mock Integration Test: Hardware-Aware Distributed Consensus Mesh
//!
//! Validates:
//! 1. Multi-node hardware telemetry gossip and replication across a 3-node cluster.
//! 2. Distributed offload proposals and receipt commits mediated by strict Raft consensus.
//! 3. Partition tolerance: minority partition blocked from offload commits, majority continues.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hgb_mesh::{
    ConsensusCoordinatorConfig, ConsensusMediatedMeshCoordinator, DistributedOffloadProposal,
    DistributedOffloadReceipt, DistributedOffloadWorkload, HeterogeneousHardwareProfile,
    InMemoryConsensusTransport, NodeHardwareTelemetry, PartitionableConsensusTransport, RaftRole,
};

async fn setup_three_node_cluster() -> (
    ConsensusMediatedMeshCoordinator,
    ConsensusMediatedMeshCoordinator,
    ConsensusMediatedMeshCoordinator,
) {
    let config_a = ConsensusCoordinatorConfig {
        node_id: "node-alpha".to_string(),
        cluster_peers: vec!["node-beta".to_string(), "node-gamma".to_string()],
        election_timeout_ms: 150,
        heartbeat_interval_ms: 50,
        quorum_timeout_ms: 2000,
    };
    let config_b = ConsensusCoordinatorConfig {
        node_id: "node-beta".to_string(),
        cluster_peers: vec!["node-alpha".to_string(), "node-gamma".to_string()],
        election_timeout_ms: 150,
        heartbeat_interval_ms: 50,
        quorum_timeout_ms: 2000,
    };
    let config_c = ConsensusCoordinatorConfig {
        node_id: "node-gamma".to_string(),
        cluster_peers: vec!["node-alpha".to_string(), "node-beta".to_string()],
        election_timeout_ms: 150,
        heartbeat_interval_ms: 50,
        quorum_timeout_ms: 2000,
    };

    let node_a = ConsensusMediatedMeshCoordinator::new(config_a);
    let node_b = ConsensusMediatedMeshCoordinator::new(config_b);
    let node_c = ConsensusMediatedMeshCoordinator::new(config_c);

    let t_a_to_b = Arc::new(InMemoryConsensusTransport::new(node_b.engine().clone()));
    let t_a_to_c = Arc::new(InMemoryConsensusTransport::new(node_c.engine().clone()));

    let t_b_to_a = Arc::new(InMemoryConsensusTransport::new(node_a.engine().clone()));
    let t_b_to_c = Arc::new(InMemoryConsensusTransport::new(node_c.engine().clone()));

    let t_c_to_a = Arc::new(InMemoryConsensusTransport::new(node_a.engine().clone()));
    let t_c_to_b = Arc::new(InMemoryConsensusTransport::new(node_b.engine().clone()));

    node_a.register_peer_transport("node-beta", t_a_to_b).await;
    node_a.register_peer_transport("node-gamma", t_a_to_c).await;

    node_b.register_peer_transport("node-alpha", t_b_to_a).await;
    node_b.register_peer_transport("node-gamma", t_b_to_c).await;

    node_c.register_peer_transport("node-alpha", t_c_to_a).await;
    node_c.register_peer_transport("node-beta", t_c_to_b).await;

    (node_a, node_b, node_c)
}

#[tokio::test]
async fn test_multi_node_hardware_telemetry_replication() {
    let (node_a, node_b, node_c) = setup_three_node_cluster().await;

    // 1. Elect Node A as initial cluster leader
    assert!(node_a.trigger_election().await.unwrap());
    assert_eq!(node_a.role().await, RaftRole::Leader);

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    // 2. Node A proposes local hardware telemetry (LocalNpu)
    let telem_a = NodeHardwareTelemetry {
        node_id: "node-alpha".to_string(),
        profile: HeterogeneousHardwareProfile::LocalNpu,
        current_temp_c: 44.5,
        thermal_headroom_c: 55.5,
        is_throttling: false,
        current_wattage: 15.2,
        available_compute_units: 8,
        updated_at: now_ms,
    };
    node_a.propose_node_hardware_telemetry(telem_a.clone()).await.unwrap();

    // 3. Propose Node B hardware telemetry (AppleNeuralEngine)
    let telem_b = NodeHardwareTelemetry {
        node_id: "node-beta".to_string(),
        profile: HeterogeneousHardwareProfile::AppleNeuralEngine,
        current_temp_c: 38.0,
        thermal_headroom_c: 62.0,
        is_throttling: false,
        current_wattage: 8.5,
        available_compute_units: 16,
        updated_at: now_ms + 10,
    };
    node_a.propose_node_hardware_telemetry(telem_b.clone()).await.unwrap();

    // 4. Propose Node C hardware telemetry (GpuComputeShader, Throttling)
    let telem_c = NodeHardwareTelemetry {
        node_id: "node-gamma".to_string(),
        profile: HeterogeneousHardwareProfile::GpuComputeShader,
        current_temp_c: 82.0,
        thermal_headroom_c: 18.0,
        is_throttling: true,
        current_wattage: 65.0,
        available_compute_units: 32,
        updated_at: now_ms + 20,
    };
    node_a.propose_node_hardware_telemetry(telem_c.clone()).await.unwrap();

    // 5. Verify all nodes replicated all three hardware telemetry records
    for node in [&node_a, &node_b, &node_c] {
        let node_hw_a = node.get_node_hardware("node-alpha").await.unwrap();
        assert_eq!(node_hw_a.profile, HeterogeneousHardwareProfile::LocalNpu);
        assert!(!node_hw_a.is_throttling);

        let node_hw_b = node.get_node_hardware("node-beta").await.unwrap();
        assert_eq!(node_hw_b.profile, HeterogeneousHardwareProfile::AppleNeuralEngine);
        assert!(!node_hw_b.is_throttling);

        let node_hw_c = node.get_node_hardware("node-gamma").await.unwrap();
        assert_eq!(node_hw_c.profile, HeterogeneousHardwareProfile::GpuComputeShader);
        assert!(node_hw_c.is_throttling);
    }

    // 6. Test optimal remote worker selection from Node A
    // Node C is throttling, so only Node B (AppleNeuralEngine) should be chosen!
    let best_worker = node_a.find_optimal_remote_worker("node-alpha", None).await.unwrap();
    assert_eq!(best_worker.node_id, "node-beta");
    assert_eq!(best_worker.profile, HeterogeneousHardwareProfile::AppleNeuralEngine);
    assert!(!best_worker.is_throttling);
}

#[tokio::test]
async fn test_distributed_offload_lifecycle_through_consensus() {
    let (node_a, node_b, node_c) = setup_three_node_cluster().await;

    // Elect Node A as leader
    assert!(node_a.trigger_election().await.unwrap());

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    // 1. Propose distributed offload task
    let task_id = "offload-task-wasm-compilation-001".to_string();
    let proposal = DistributedOffloadProposal {
        task_id: task_id.clone(),
        originating_node_id: "node-alpha".to_string(),
        target_node_id: "node-beta".to_string(),
        workload: DistributedOffloadWorkload::WasmAstCompilation {
            ast_node_count: 1500,
            source_module_hash: "sha256-test-wasm-ast".to_string(),
            target_isa: "x86_64_avx512".to_string(),
        },
        target_profile: HeterogeneousHardwareProfile::Avx512SimdCpu,
        origin_temp_c: 79.5,
        origin_wattage: 45.0,
        reason: "Thermal throttling detected on node-alpha".to_string(),
        timestamp: now_ms,
    };

    let log_idx = node_a.propose_distributed_offload(proposal.clone()).await.unwrap();
    assert!(log_idx > 0);

    // Verify active offload task is visible across all nodes
    for node in [&node_a, &node_b, &node_c] {
        let active = node.get_active_offload_tasks().await;
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].task_id, task_id);
        assert_eq!(active[0].target_node_id, "node-beta");
    }

    // 2. Node B completes execution and commits completion receipt
    let receipt = DistributedOffloadReceipt {
        task_id: task_id.clone(),
        executing_node_id: "node-beta".to_string(),
        target_profile: HeterogeneousHardwareProfile::Avx512SimdCpu,
        execution_duration_us: 1450,
        energy_efficiency_score: 12.0,
        result_checksum: "sha256-compiled-ast-ok".to_string(),
        completed_at: now_ms + 2,
    };

    node_a.propose_commit_offload_receipt(receipt).await.unwrap();

    // Verify task moved from active to completed across all nodes
    for node in [&node_a, &node_b, &node_c] {
        let active = node.get_active_offload_tasks().await;
        assert_eq!(active.len(), 0);

        let completed = node.get_completed_offload_receipts().await;
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].task_id, task_id);
        assert_eq!(completed[0].executing_node_id, "node-beta");
        assert_eq!(completed[0].result_checksum, "sha256-compiled-ast-ok");
    }
}

#[tokio::test]
async fn test_partition_resilience_on_hardware_offload_proposals() {
    let config_a = ConsensusCoordinatorConfig {
        node_id: "node-alpha".to_string(),
        cluster_peers: vec!["node-beta".to_string(), "node-gamma".to_string()],
        election_timeout_ms: 150,
        heartbeat_interval_ms: 50,
        quorum_timeout_ms: 200,
    };
    let config_b = ConsensusCoordinatorConfig {
        node_id: "node-beta".to_string(),
        cluster_peers: vec!["node-alpha".to_string(), "node-gamma".to_string()],
        election_timeout_ms: 150,
        heartbeat_interval_ms: 50,
        quorum_timeout_ms: 200,
    };
    let config_c = ConsensusCoordinatorConfig {
        node_id: "node-gamma".to_string(),
        cluster_peers: vec!["node-alpha".to_string(), "node-beta".to_string()],
        election_timeout_ms: 150,
        heartbeat_interval_ms: 50,
        quorum_timeout_ms: 200,
    };

    let node_a = ConsensusMediatedMeshCoordinator::new(config_a);
    let node_b = ConsensusMediatedMeshCoordinator::new(config_b);
    let node_c = ConsensusMediatedMeshCoordinator::new(config_c);

    let t_a_to_b = Arc::new(PartitionableConsensusTransport::new(Arc::new(
        InMemoryConsensusTransport::new(node_b.engine().clone()),
    )));
    let t_a_to_c = Arc::new(PartitionableConsensusTransport::new(Arc::new(
        InMemoryConsensusTransport::new(node_c.engine().clone()),
    )));

    let t_b_to_a = Arc::new(PartitionableConsensusTransport::new(Arc::new(
        InMemoryConsensusTransport::new(node_a.engine().clone()),
    )));
    let t_b_to_c = Arc::new(PartitionableConsensusTransport::new(Arc::new(
        InMemoryConsensusTransport::new(node_c.engine().clone()),
    )));

    let t_c_to_a = Arc::new(PartitionableConsensusTransport::new(Arc::new(
        InMemoryConsensusTransport::new(node_a.engine().clone()),
    )));
    let t_c_to_b = Arc::new(PartitionableConsensusTransport::new(Arc::new(
        InMemoryConsensusTransport::new(node_b.engine().clone()),
    )));

    node_a.register_peer_transport("node-beta", t_a_to_b.clone()).await;
    node_a.register_peer_transport("node-gamma", t_a_to_c.clone()).await;

    node_b.register_peer_transport("node-alpha", t_b_to_a.clone()).await;
    node_b.register_peer_transport("node-gamma", t_b_to_c.clone()).await;

    node_c.register_peer_transport("node-alpha", t_c_to_a.clone()).await;
    node_c.register_peer_transport("node-beta", t_c_to_b.clone()).await;

    // Elect Node A as leader
    assert!(node_a.trigger_election().await.unwrap());

    // Partition Node A away from Node B and Node C
    t_a_to_b.set_partitioned(true).await;
    t_a_to_c.set_partitioned(true).await;
    t_b_to_a.set_partitioned(true).await;
    t_c_to_a.set_partitioned(true).await;

    // Node A (minority: 1) attempts to commit hardware offload proposal
    let rogue_proposal = DistributedOffloadProposal {
        task_id: "rogue-task-partitioned".to_string(),
        originating_node_id: "node-alpha".to_string(),
        target_node_id: "node-beta".to_string(),
        workload: DistributedOffloadWorkload::TensorBatchTransform {
            batch_size: 64,
            shape: vec![1024],
        },
        target_profile: HeterogeneousHardwareProfile::LocalNpu,
        origin_temp_c: 88.0,
        origin_wattage: 50.0,
        reason: "Minority partition offload attempt".to_string(),
        timestamp: 1000,
    };

    let result = node_a.propose_distributed_offload(rogue_proposal).await;
    assert!(result.is_err(), "Minority partition must not commit offload proposals without quorum");

    // Majority partition {B, C} elects Node B
    assert!(node_b.trigger_election().await.unwrap());
    assert_eq!(node_b.role().await, RaftRole::Leader);

    // Majority successfully commits offload proposal
    let valid_proposal = DistributedOffloadProposal {
        task_id: "valid-task-majority".to_string(),
        originating_node_id: "node-beta".to_string(),
        target_node_id: "node-gamma".to_string(),
        workload: DistributedOffloadWorkload::TensorBatchTransform {
            batch_size: 32,
            shape: vec![512],
        },
        target_profile: HeterogeneousHardwareProfile::GpuComputeShader,
        origin_temp_c: 70.0,
        origin_wattage: 30.0,
        reason: "Majority consensus proposal".to_string(),
        timestamp: 2000,
    };

    assert!(node_b.propose_distributed_offload(valid_proposal).await.is_ok());
    assert_eq!(node_b.get_active_offload_tasks().await.len(), 1);
    assert_eq!(node_c.get_active_offload_tasks().await.len(), 1);
    assert_eq!(node_a.get_active_offload_tasks().await.len(), 0);
}
