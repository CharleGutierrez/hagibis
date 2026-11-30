//! # Zero-mock Integration Tests: Distributed NPU-Aware Agent Mesh
//!
//! Tests multi-node heterogeneous dispatch, thermal failover, consensus offloading,
//! and Wasm compilation AST transformations across `hgb-npu-router` and `hgb-mesh`.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::sleep;
use std::time::Duration;

use tempfile::TempDir;

use hgb_mesh::{
    ConsensusCoordinatorConfig, ConsensusMediatedMeshCoordinator, HeterogeneousHardwareProfile,
    InMemoryConsensusTransport,
};

use hgb_npu_router::{
    DistributedMeshRouterConfig, DistributedNpuMeshRouter, LiveThermalPowerTelemetry, PowerProfile,
    SpeculativeBackendTarget, SpeculativeExecutionRouter, SpeculativeTask, SpeculativeTaskKind,
    SpeculativeTaskPriority, TelemetryReceipt, ThermalPowerTelemetryProvider, ThermalZoneStatus,
};

fn build_mock_sysfs(root: &PathBuf, temp_c: f32, ac_online: bool, governor: &str, wattage_uw: u64) {
    let thermal_dir = root.join("class/thermal/thermal_zone0");
    fs::create_dir_all(&thermal_dir).unwrap();
    fs::write(thermal_dir.join("type"), "x86_pkg_temp\n").unwrap();
    let temp_raw = (temp_c * 1000.0) as u64;
    fs::write(thermal_dir.join("temp"), format!("{}\n", temp_raw)).unwrap();

    let power_dir = root.join("class/power_supply/AC");
    fs::create_dir_all(&power_dir).unwrap();
    fs::write(power_dir.join("type"), "Mains\n").unwrap();
    fs::write(power_dir.join("online"), if ac_online { "1\n" } else { "0\n" }).unwrap();

    let cpufreq_dir = root.join("devices/system/cpu/cpu0/cpufreq");
    fs::create_dir_all(&cpufreq_dir).unwrap();
    fs::write(cpufreq_dir.join("scaling_cur_freq"), "2800000\n").unwrap();
    fs::write(cpufreq_dir.join("scaling_governor"), format!("{}\n", governor)).unwrap();

    let rapl_dir = root.join("class/powercap/intel-rapl:0");
    fs::create_dir_all(&rapl_dir).unwrap();
    fs::write(
        rapl_dir.join("constraint_0_power_limit_uw"),
        format!("{}\n", wattage_uw),
    )
    .unwrap();
}

async fn setup_two_node_mesh(
    sysfs_a: PathBuf,
    sysfs_b: PathBuf,
) -> (DistributedNpuMeshRouter, DistributedNpuMeshRouter) {
    let coord_cfg_a = ConsensusCoordinatorConfig {
        node_id: "node-alpha".to_string(),
        cluster_peers: vec!["node-beta".to_string()],
        election_timeout_ms: 150,
        heartbeat_interval_ms: 50,
        quorum_timeout_ms: 2000,
    };
    let coord_cfg_b = ConsensusCoordinatorConfig {
        node_id: "node-beta".to_string(),
        cluster_peers: vec!["node-alpha".to_string()],
        election_timeout_ms: 150,
        heartbeat_interval_ms: 50,
        quorum_timeout_ms: 2000,
    };

    let coordinator_a = Arc::new(ConsensusMediatedMeshCoordinator::new(coord_cfg_a));
    let coordinator_b = Arc::new(ConsensusMediatedMeshCoordinator::new(coord_cfg_b));

    let t_a_to_b = Arc::new(InMemoryConsensusTransport::new(coordinator_b.engine().clone()));
    let t_b_to_a = Arc::new(InMemoryConsensusTransport::new(coordinator_a.engine().clone()));

    coordinator_a.register_peer_transport("node-beta", t_a_to_b).await;
    coordinator_b.register_peer_transport("node-alpha", t_b_to_a).await;

    // Elect Node A as leader
    assert!(coordinator_a.trigger_election().await.unwrap());

    let router_cfg_a = DistributedMeshRouterConfig {
        node_id: "node-alpha".to_string(),
        local_profile: HeterogeneousHardwareProfile::LocalNpu,
        throttling_temp_c: 75.0,
        elevated_temp_c: 65.0,
        cooldown_threshold_c: 60.0,
        cooldown_sustain_ms: 100,
        max_wattage_budget: 35.0,
    };
    let router_cfg_b = DistributedMeshRouterConfig {
        node_id: "node-beta".to_string(),
        local_profile: HeterogeneousHardwareProfile::AppleNeuralEngine,
        throttling_temp_c: 75.0,
        elevated_temp_c: 65.0,
        cooldown_threshold_c: 60.0,
        cooldown_sustain_ms: 100,
        max_wattage_budget: 20.0,
    };

    let telem_prov_a = ThermalPowerTelemetryProvider::new().with_sysfs_root(sysfs_a);
    let telem_prov_b = ThermalPowerTelemetryProvider::new().with_sysfs_root(sysfs_b);

    let router_a = DistributedNpuMeshRouter::new(router_cfg_a, coordinator_a, telem_prov_a);
    let router_b = DistributedNpuMeshRouter::new(router_cfg_b, coordinator_b, telem_prov_b);

    (router_a, router_b)
}

#[tokio::test]
async fn test_heterogeneous_local_dispatch_under_normal_thermals() {
    let tmp_a = TempDir::new().unwrap();
    let tmp_b = TempDir::new().unwrap();

    // Node A: 48.0°C (Normal), 18W
    build_mock_sysfs(&tmp_a.path().to_path_buf(), 48.0, true, "performance", 18_000_000);
    // Node B: 40.0°C (Normal), 8W
    build_mock_sysfs(&tmp_b.path().to_path_buf(), 40.0, true, "performance", 8_000_000);

    let (router_a, router_b) = setup_two_node_mesh(tmp_a.path().to_path_buf(), tmp_b.path().to_path_buf()).await;

    // Both nodes broadcast their live hardware profiles to Raft consensus
    assert!(router_a.broadcast_hardware_telemetry().await.unwrap() > 0);
    let telem_b = router_b.speculative_router().generate_node_hardware_telemetry();
    assert!(router_a.register_peer_hardware_telemetry(telem_b).await.unwrap() > 0);

    let query = vec![0.5f32; 64];
    let mut candidates = vec![0.0f32; 10 * 64];
    for i in 0..candidates.len() {
        candidates[i] = (i % 7) as f32 * 0.1;
    }

    // Normal thermals on Node A -> runs locally on LocalNpu without offloading
    let res = router_a
        .dispatch_vector_search(&query, &candidates, 64, 3)
        .await
        .unwrap();

    assert_eq!(res.top_hits.len(), 3);
    assert!(!res.was_offloaded);
    assert_eq!(res.executing_node_id, "node-alpha");
    assert_eq!(res.dispatched_backend, SpeculativeBackendTarget::LocalNpu);
    assert!(res.consensus_log_index.is_none());
}

#[tokio::test]
async fn test_real_time_thermal_failover_to_remote_accelerator() {
    let tmp_a = TempDir::new().unwrap();
    let tmp_b = TempDir::new().unwrap();

    // Node A: Initially 45°C
    build_mock_sysfs(&tmp_a.path().to_path_buf(), 45.0, true, "performance", 18_000_000);
    // Node B: 38.0°C (headroom: 62.0°C), 8.5W, AppleNeuralEngine
    build_mock_sysfs(&tmp_b.path().to_path_buf(), 38.0, true, "powersave", 8_500_000);

    let (router_a, router_b) = setup_two_node_mesh(tmp_a.path().to_path_buf(), tmp_b.path().to_path_buf()).await;

    // Register Node B's telemetry with healthy thermal headroom via the cluster leader
    let telem_b = router_b.speculative_router().generate_node_hardware_telemetry();
    assert!(router_a.register_peer_hardware_telemetry(telem_b).await.unwrap() > 0);

    // Heat Node A up to 82.5°C (Throttling state > 75°C) and spike wattage to 55W
    fs::write(tmp_a.path().join("class/thermal/thermal_zone0/temp"), "82500\n").unwrap();
    fs::write(
        tmp_a.path().join("class/powercap/intel-rapl:0/constraint_0_power_limit_uw"),
        "55000000\n",
    )
    .unwrap();

    // Heavy vector search workload (dim=128, count=64)
    let query = vec![1.0f32; 128];
    let candidates = vec![0.5f32; 64 * 128];

    // Node A is throttling -> router detects saturation, finds Node B with AppleNeuralEngine
    // and automatically offloads across Raft consensus mesh!
    let res = router_a
        .dispatch_vector_search(&query, &candidates, 128, 5)
        .await
        .unwrap();

    assert!(res.was_offloaded, "Throttling node MUST offload heavy vector workloads");
    assert_eq!(res.executing_node_id, "node-beta");
    assert_eq!(res.dispatched_backend, SpeculativeBackendTarget::RemoteEdgeNode);
    assert!(res.consensus_log_index.is_some());
    assert!(res.offload_receipt.is_some());

    let offload_rec = res.offload_receipt.unwrap();
    assert_eq!(offload_rec.executing_node_id, "node-beta");
    assert!(!offload_rec.result_checksum.is_empty());

    // Verify consensus state machine reflects completed offload task
    let state = router_a.consensus_coordinator().get_replicated_state().await;
    assert_eq!(state.completed_offload_receipts.len(), 1);
    assert_eq!(state.active_offload_tasks.len(), 0);
}

#[tokio::test]
async fn test_wasm_ast_transformation_distributed_offload() {
    let tmp_a = TempDir::new().unwrap();
    let tmp_b = TempDir::new().unwrap();

    // Node A: 78.0°C (Throttling)
    build_mock_sysfs(&tmp_a.path().to_path_buf(), 78.0, true, "powersave", 45_000_000);
    // Node B: 36.0°C (Normal), Avx512SimdCpu profile
    build_mock_sysfs(&tmp_b.path().to_path_buf(), 36.0, true, "performance", 15_000_000);

    let (router_a, router_b) = setup_two_node_mesh(tmp_a.path().to_path_buf(), tmp_b.path().to_path_buf()).await;

    // Register Node B
    let telem_b = router_b.speculative_router().generate_node_hardware_telemetry();
    assert!(router_a.register_peer_hardware_telemetry(telem_b).await.unwrap() > 0);

    let wat_ast = r#"
        (module
            ;; Hagibis Wasm AST Kernel
            nop
            (func $add (param $lhs i32) (param $rhs i32) (result i32)
                nop
                local.get $lhs
                local.get $rhs
                i32.add
            )
            nop
            (export "add" (func $add))
        )
    "#;

    let res = router_a
        .dispatch_wasm_ast_transformation("math_kernel", wat_ast, "x86_64_avx512")
        .await
        .unwrap();

    assert!(res.was_offloaded);
    assert_eq!(res.executing_node_id, "node-beta");
    assert_eq!(res.dispatched_backend, SpeculativeBackendTarget::RemoteEdgeNode);
    assert!(res.dead_code_eliminated > 0, "AST compaction must eliminate nops and comments");
    assert_eq!(res.transformed_nodes + res.dead_code_eliminated, res.initial_nodes);
    assert!(!res.output_checksum.is_empty());
    assert!(res.consensus_log_index.is_some());
}

#[tokio::test]
async fn test_thermal_cooldown_and_hysteresis_release() {
    let tmp_a = TempDir::new().unwrap();
    let sysfs_path = tmp_a.path().to_path_buf();

    // 1. Initial throttling state: 80.0°C
    build_mock_sysfs(&sysfs_path, 80.0, true, "powersave", 40_000_000);

    let coord_cfg = ConsensusCoordinatorConfig {
        node_id: "standalone-node".to_string(),
        cluster_peers: vec![],
        ..Default::default()
    };
    let coordinator = Arc::new(ConsensusMediatedMeshCoordinator::new(coord_cfg));
    let provider = ThermalPowerTelemetryProvider::new().with_sysfs_root(sysfs_path.clone());

    let router = SpeculativeExecutionRouter::new(provider)
        .with_cooldown_config(60.0, 100)
        .with_consensus_coordinator(Arc::clone(&coordinator));

    // Defer heavy task when alone in cluster and throttled
    let heavy_task = SpeculativeTask::new(
        "heavy_ast_compaction_unit",
        SpeculativeTaskKind::HeavyAstCompaction { node_count: 5000, file_count: 10 },
        SpeculativeTaskPriority::BackgroundBatch,
    );

    let (target, receipt) = router.route_task(heavy_task);
    assert_eq!(target, SpeculativeBackendTarget::DeferredBatchQueue);
    assert_eq!(router.deferred_queue_len(), 1);

    // 2. Cooldown to 55°C (< 60°C) and sleep past 100ms sustain window
    fs::write(sysfs_path.join("class/thermal/thermal_zone0/temp"), "55000\n").unwrap();
    let immediate = router.flush_deferred_queue();
    assert_eq!(immediate.len(), 0);
    assert_eq!(router.deferred_queue_len(), 1);

    sleep(Duration::from_millis(115));

    let flushed = router.flush_deferred_queue();
    assert_eq!(flushed.len(), 1);
    assert_eq!(router.deferred_queue_len(), 0);
    assert_ne!(flushed[0].1.backend_target, SpeculativeBackendTarget::DeferredBatchQueue);
    assert!(flushed[0].1.decision_reason.contains("Cooldown hysteresis window satisfied"));
}
