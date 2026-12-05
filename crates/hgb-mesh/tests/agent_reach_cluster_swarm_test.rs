//! # Integration 4 Test Suite: Agent Reach Distributed Swarm & Mesh Expansion
//!
//! Zero-mock end-to-end tests spinning up real async Tokio TCP & UDP `AgentReachNode`
//! instances, verifying:
//! 1. Live TCP probe & UDP beacon peer discovery with Ed25519 + BLAKE3 key pinning.
//! 2. Contract-Net negotiation gracefully skipping overheated / under-RAM / hot-updated nodes.
//! 3. Concurrent multi-node parallel fan-out for ReverseEngineer + CompilerHeal + ParallelTest.
//! 4. Cryptographic signature verification, tamper detection, and lease replay rejection.
//! 5. Integration with `DistributedAgentOrchestrator` preserving all existing APIs.

use std::sync::Arc;

use hgb_mesh::{
    AgentReachNode, AgentReachNodeConfig, AgentReachRole, AgentReachServerHandle,
    AgentReachWireEnvelope, AgentReachWireMessage, DistributedAgentOrchestrator,
    FederatedSubtaskSpec, NodeCapabilityAdvert, SwarmDiscoverySource, SwarmTask, SwarmTaskPayload,
    SwarmTaskResult, TaskAwardLease, TaskExecutionDetail, TaskKind, TaskPriority, TaskRfp,
    TaskStatus, SwarmAgentRole, AGENT_REACH_WIRE_MAGIC,
};
use hgb_mesh::secure_transport::NodeIdentity;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

fn make_worker_config(
    node_id: &str,
    roles: Vec<AgentReachRole>,
    cpu_cores: u32,
    free_ram_mb: u64,
    thermal_c: f64,
    supported_crates: Vec<&str>,
) -> AgentReachNodeConfig {
    AgentReachNodeConfig {
        node_id: node_id.to_string(),
        bind_addr: "127.0.0.1:0".to_string(),
        udp_beacon_bind_addr: Some("127.0.0.1:0".to_string()),
        roles,
        cpu_cores,
        free_ram_mb,
        thermal_c,
        current_load: 0.1,
        max_concurrent_tasks: 8,
        supported_crates: supported_crates.into_iter().map(String::from).collect(),
        rpc_timeout_ms: 5_000,
    }
}

async fn start_node(
    config: AgentReachNodeConfig,
) -> (Arc<AgentReachNode>, AgentReachServerHandle) {
    let node = AgentReachNode::new(config);
    let handle = node.start().await.expect("AgentReachNode failed to bind");
    (node, handle)
}

#[tokio::test]
async fn test_agent_reach_tcp_and_udp_discovery_signature_verification() {
    let (coord, coord_h) = start_node(make_worker_config(
        "coordinator-alpha",
        vec![AgentReachRole::CompilerHealer],
        8,
        16_384,
        45.0,
        vec!["*"],
    ))
    .await;

    let (w_heal, w_heal_h) = start_node(make_worker_config(
        "worker-heal",
        vec![AgentReachRole::CompilerHealer, AgentReachRole::PatchSynthesizer],
        8,
        8_192,
        54.0,
        vec!["hgb-mesh", "hgb-core"],
    ))
    .await;

    let (w_re, w_re_h) = start_node(make_worker_config(
        "worker-re",
        vec![AgentReachRole::ReverseEngineer],
        12,
        16_384,
        51.0,
        vec!["*"],
    ))
    .await;

    let (w_test, w_test_h) = start_node(make_worker_config(
        "worker-test",
        vec![AgentReachRole::ChaosTester],
        6,
        4_096,
        57.5,
        vec!["hgb-mesh"],
    ))
    .await;

    // 1. Real parallel TCP discovery for worker-heal and worker-re
    let heal_ep = w_heal_h.endpoint_string();
    let re_ep = w_re_h.endpoint_string();
    let tcp_results = coord.discover_peers_tcp(&[&heal_ep, &re_ep]).await;
    assert_eq!(tcp_results.len(), 2);
    for res in &tcp_results {
        let advert = res.as_ref().expect("TCP discovery must succeed");
        advert.verify().expect("Advert Ed25519 signature must verify");
    }

    // 2. Real UDP beacon discovery for worker-test
    let test_beacon = w_test_h
        .beacon_endpoint_string()
        .expect("UDP beacon endpoint must be bound");
    let udp_found = coord
        .discover_peers_udp_beacon(&[test_beacon], 1_500)
        .await
        .expect("UDP beacon discovery must succeed");
    assert_eq!(udp_found.len(), 1);
    assert_eq!(udp_found[0].node_id, "worker-test");
    udp_found[0]
        .verify()
        .expect("UDP discovered advert signature must verify");

    // 3. Verify all 3 peers are registered in coordinator
    let peers = coord.list_peers().await;
    assert_eq!(peers.len(), 3);

    // 4. Tampered capability advertisement must fail signature verification & registration
    let mut tampered: NodeCapabilityAdvert = w_heal.capability_advert().await.unwrap();
    tampered.thermal_c = 12.0; // tamper telemetry after signing
    assert!(tampered.verify().is_err(), "Tampered advert must fail verification");
    assert!(
        coord
            .register_peer(tampered, SwarmDiscoverySource::StaticSeed)
            .await
            .is_err(),
        "Tampered advert must be rejected by register_peer"
    );

    // 5. Key pinning rejects an imposter claiming an existing node_id with a different key
    let imposter_ident = NodeIdentity::generate();
    let mut forged_advert = w_re.capability_advert().await.unwrap();
    forged_advert.sign(&imposter_ident).unwrap();
    assert!(
        coord
            .register_peer(forged_advert, SwarmDiscoverySource::StaticSeed)
            .await
            .is_err(),
        "Key pinning must reject imposter public key for known node_id"
    );

    // Verify wire datagram tamper detection
    let good_frame = AgentReachWireEnvelope::seal(
        w_test.identity(),
        w_test.node_id(),
        coord.node_id(),
        99,
        AgentReachWireMessage::ProbeCapability,
    )
    .unwrap()
    .encode_frame()
    .unwrap();
    assert_eq!(&good_frame[0..4], &AGENT_REACH_WIRE_MAGIC);
    let mut bad_frame = good_frame.clone();
    let last = bad_frame.len() - 1;
    bad_frame[last] ^= 0xFF;
    assert!(
        AgentReachWireEnvelope::decode_and_verify_datagram(&bad_frame).is_err(),
        "Corrupted HGAR BLAKE3 frame must be rejected"
    );

    coord_h.shutdown().await;
    w_heal_h.shutdown().await;
    w_re_h.shutdown().await;
    w_test_h.shutdown().await;
}

#[tokio::test]
async fn test_agent_reach_contract_net_skips_overheated_and_low_ram_nodes() {
    let (coord, coord_h) = start_node(make_worker_config(
        "coordinator-cnet",
        vec![AgentReachRole::CompilerHealer],
        8,
        16_384,
        44.0,
        vec!["*"],
    ))
    .await;

    // Overheated node (91.5C > 78.0C max_thermal_c)
    let (_w_hot, w_hot_h) = start_node(make_worker_config(
        "worker-overheated",
        vec![AgentReachRole::CompilerHealer, AgentReachRole::PatchSynthesizer],
        16,
        16_384,
        91.5,
        vec!["*"],
    ))
    .await;

    // Under-RAM node (512 MB < 2048 MB min_free_ram_mb)
    let (_w_low_ram, w_low_ram_h) = start_node(make_worker_config(
        "worker-under-ram",
        vec![AgentReachRole::CompilerHealer, AgentReachRole::PatchSynthesizer],
        16,
        512,
        46.0,
        vec!["*"],
    ))
    .await;

    // Healthy primary healer
    let (w_primary, w_primary_h) = start_node(make_worker_config(
        "worker-heal-primary",
        vec![AgentReachRole::CompilerHealer, AgentReachRole::PatchSynthesizer],
        8,
        8_192,
        55.0,
        vec!["hgb-mesh"],
    ))
    .await;

    // Healthy backup healer (warmer + fewer cores so primary initially outscores it)
    let (_w_backup, w_backup_h) = start_node(make_worker_config(
        "worker-heal-backup",
        vec![AgentReachRole::CompilerHealer],
        4,
        4_096,
        68.0,
        vec!["hgb-mesh"],
    ))
    .await;

    let endpoints = [
        w_hot_h.endpoint_string(),
        w_low_ram_h.endpoint_string(),
        w_primary_h.endpoint_string(),
        w_backup_h.endpoint_string(),
    ];
    let ep_refs: Vec<&str> = endpoints.iter().map(String::as_str).collect();
    let discovered = coord.discover_peers_tcp(&ep_refs).await;
    assert_eq!(discovered.iter().filter(|r| r.is_ok()).count(), 4);

    // Broken Rust snippet with missing semicolon and unclosed brace
    let broken_rust = r#"
pub fn compute_quorum(votes: usize) -> bool {
    let min_votes = 3
    votes >= min_votes
"#;
    let rfp = TaskRfp::new(
        coord.node_id(),
        TaskKind::CompilerHeal,
        "hgb-mesh",
        broken_rust,
        78.0,
        2_048,
        5_000,
    );

    let outcome = coord
        .negotiate_and_dispatch(rfp)
        .await
        .expect("Contract-Net must award lease to healthy primary node");
    outcome.verify().expect("Outcome Ed25519 signature must verify");
    assert_eq!(outcome.worker_node_id, "worker-heal-primary");

    match &outcome.payload {
        TaskExecutionDetail::CompilerHeal(report) => {
            assert!(!report.parsed_ast_ok);
            assert!(!report.syntax_errors.is_empty());
            assert!(report.synthesized_patch_diff.contains("let min_votes = 3;"));
            let healed = report.healed_source.as_ref().expect("Healed source expected");
            assert!(healed.contains('}'), "Repaired source must close brace");
        }
        other => panic!("Expected CompilerHeal detail, got {other:?}"),
    }

    // Dynamically heat up worker-heal-primary above 78C -> must fail over to worker-heal-backup
    w_primary.update_telemetry(Some(86.0), None, None).await;
    let rfp_failover = TaskRfp::new(
        coord.node_id(),
        TaskKind::CompilerHeal,
        "hgb-mesh",
        "pub fn dangerous(x: Option<u32>) -> u32 { x.unwrap() }",
        78.0,
        2_048,
        5_000,
    );
    let failover_outcome = coord
        .negotiate_and_dispatch(rfp_failover)
        .await
        .expect("Contract-Net must fail over to backup healer");
    failover_outcome.verify().unwrap();
    assert_eq!(failover_outcome.worker_node_id, "worker-heal-backup");

    // Impossible RAM requirement must fail gracefully
    let impossible_rfp = TaskRfp::new(
        coord.node_id(),
        TaskKind::CompilerHeal,
        "hgb-mesh",
        "pub fn ok() {}",
        78.0,
        999_999,
        5_000,
    );
    assert!(
        coord.negotiate_and_dispatch(impossible_rfp).await.is_err(),
        "Impossible min_free_ram_mb must return negotiation error"
    );

    coord_h.shutdown().await;
    w_hot_h.shutdown().await;
    w_low_ram_h.shutdown().await;
    w_primary_h.shutdown().await;
    w_backup_h.shutdown().await;
}

#[tokio::test]
async fn test_agent_reach_parallel_multi_node_workflow_and_signatures() {
    let (coord, coord_h) = start_node(make_worker_config(
        "coordinator-parallel",
        vec![AgentReachRole::CompilerHealer],
        8,
        16_384,
        45.0,
        vec!["*"],
    ))
    .await;

    let (_w_heal, w_heal_h) = start_node(make_worker_config(
        "worker-heal",
        vec![AgentReachRole::CompilerHealer, AgentReachRole::PatchSynthesizer],
        8,
        8_192,
        55.0,
        vec!["hgb-core", "hgb-mesh"],
    ))
    .await;

    let (_w_re, w_re_h) = start_node(make_worker_config(
        "worker-re",
        vec![AgentReachRole::ReverseEngineer],
        12,
        16_384,
        52.0,
        vec!["hgb-mesh", "hgb-storage"],
    ))
    .await;

    let (_w_test, w_test_h) = start_node(make_worker_config(
        "worker-test",
        vec![AgentReachRole::ChaosTester],
        6,
        6_144,
        58.0,
        vec!["hgb-storage", "hgb-mesh"],
    ))
    .await;

    // Overheated node claiming all roles must be skipped in every RFP
    let (_w_hot, w_hot_h) = start_node(make_worker_config(
        "worker-hot",
        vec![
            AgentReachRole::CompilerHealer,
            AgentReachRole::ReverseEngineer,
            AgentReachRole::ChaosTester,
        ],
        16,
        16_384,
        92.0,
        vec!["*"],
    ))
    .await;

    let endpoints = [
        w_heal_h.endpoint_string(),
        w_re_h.endpoint_string(),
        w_test_h.endpoint_string(),
        w_hot_h.endpoint_string(),
    ];
    let ep_refs: Vec<&str> = endpoints.iter().map(String::as_str).collect();
    let discovered = coord.discover_peers_tcp(&ep_refs).await;
    assert_eq!(discovered.iter().filter(|r| r.is_ok()).count(), 4);

    let re_source = r#"
use std::collections::HashMap;
use blake3::Hasher;

pub struct SwarmRouter {
    pub active: bool,
}

pub trait ConsensusBridge {
    fn verify_term(&self, term: u64) -> bool;
}

pub fn route_shard(shard_id: u64, flag: bool) -> String {
    if flag {
        compute_digest(shard_id)
    } else {
        String::from("fallback")
    }
}

fn compute_digest(val: u64) -> String {
    val.to_string()
}
"#;

    let heal_source = r#"
pub fn dangerous_exec(cmd: &str, count: Option<u32>) -> u32 {
    unsafe {
        let _x = count.unwrap();
    }
    let _ = std::process::Command::new(cmd);
    1
}
"#;

    let test_source = r#"
pub fn validate_frame(payload: &[u8], max_len: usize) -> bool {
    !payload.is_empty() && payload.len() <= max_len
}

#[test]
fn existing_smoke_test() {
    assert!(validate_frame(b"ok", 16));
}
"#;

    let rfps = vec![
        TaskRfp::new(
            coord.node_id(),
            TaskKind::ReverseEngineer,
            "hgb-mesh",
            re_source,
            78.0,
            2_048,
            10_000,
        )
        .with_module("swarm_router"),
        TaskRfp::new(
            coord.node_id(),
            TaskKind::CompilerHeal,
            "hgb-core",
            heal_source,
            78.0,
            2_048,
            10_000,
        )
        .with_module("dangerous_exec"),
        TaskRfp::new(
            coord.node_id(),
            TaskKind::ParallelTest,
            "hgb-storage",
            test_source,
            78.0,
            2_048,
            10_000,
        )
        .with_module("frame_validator"),
    ];

    let report = coord
        .distribute_parallel_workflow(rfps)
        .await
        .expect("Parallel workflow execution must succeed");

    assert_eq!(report.total_tasks, 3);
    assert!(report.all_verified);
    assert!(report.skipped_nodes.contains(&"worker-hot".to_string()));
    assert!(!report.dispatched_nodes.contains(&"worker-hot".to_string()));
    assert_eq!(
        report.dispatched_nodes,
        vec![
            "worker-re".to_string(),
            "worker-heal".to_string(),
            "worker-test".to_string()
        ]
    );

    // Inspect real AST analysis outputs from each specialized node
    match &report.outcomes[0].payload {
        TaskExecutionDetail::ReverseEngineer(re) => {
            assert!(re.functions.iter().any(|f| f.name == "route_shard"));
            assert!(re.functions.iter().any(|f| f.name == "compute_digest"));
            assert!(re.structs.contains(&"SwarmRouter".to_string()));
            assert!(re.traits.contains(&"ConsensusBridge".to_string()));
            assert!(re.dependencies.iter().any(|d| d.contains("HashMap")));
            assert!(re
                .call_graph_edges
                .iter()
                .any(|(caller, callee)| caller == "route_shard" && callee == "compute_digest"));
            assert!(re.total_cyclomatic_complexity >= 3);
            assert!(!re.wit_signatures.is_empty());
        }
        other => panic!("Expected ReverseEngineer detail, got {other:?}"),
    }

    match &report.outcomes[1].payload {
        TaskExecutionDetail::CompilerHeal(heal) => {
            assert!(heal.parsed_ast_ok);
            let codes: Vec<&str> = heal.safety_findings.iter().map(|f| f.code.as_str()).collect();
            assert!(codes.contains(&"CWE-242"), "Expected CWE-242 in {codes:?}");
            assert!(codes.contains(&"HGB-PANIC-UNWRAP"), "Expected HGB-PANIC-UNWRAP in {codes:?}");
            assert!(codes.contains(&"CWE-78"), "Expected CWE-78 in {codes:?}");
            assert!(heal.synthesized_patch_diff.contains("ok_or"));
        }
        other => panic!("Expected CompilerHeal detail, got {other:?}"),
    }

    match &report.outcomes[2].payload {
        TaskExecutionDetail::ParallelTest(pt) => {
            assert!(pt.passed);
            assert!(pt.target_functions.contains(&"validate_frame".to_string()));
            assert!(pt.discovered_existing_tests.contains(&"existing_smoke_test".to_string()));
            assert!(pt.generated_test_cases.len() >= 2);
            assert!(pt.generated_test_module_rs.contains("#[test]"));
        }
        other => panic!("Expected ParallelTest detail, got {other:?}"),
    }

    // Tamper check on recovered RemoteTaskOutcome
    let mut tampered_outcome = report.outcomes[0].clone();
    tampered_outcome.summary.push_str(" tampered");
    assert!(
        tampered_outcome.verify().is_err(),
        "Tampered RemoteTaskOutcome must fail Ed25519 verification"
    );

    coord_h.shutdown().await;
    w_heal_h.shutdown().await;
    w_re_h.shutdown().await;
    w_test_h.shutdown().await;
    w_hot_h.shutdown().await;
}

#[tokio::test]
async fn test_agent_reach_lease_replay_and_forged_rfp_rejection() {
    let (worker, worker_h) = start_node(make_worker_config(
        "worker-sec",
        vec![AgentReachRole::CompilerHealer],
        8,
        8_192,
        50.0,
        vec!["*"],
    ))
    .await;

    let rogue_ident = NodeIdentity::generate();
    let coord_ident = NodeIdentity::generate();

    // 1. Forged RFP with invalid signature must be rejected by worker
    let mut forged_rfp = TaskRfp::new(
        "rogue-coord",
        TaskKind::CompilerHeal,
        "hgb-mesh",
        "pub fn f() {}",
        80.0,
        1024,
        5_000,
    );
    forged_rfp.sign(&coord_ident).unwrap();
    forged_rfp.target_crate = "tampered-crate".to_string();

    let env_forged = AgentReachWireEnvelope::seal(
        &rogue_ident,
        "rogue-coord",
        worker.node_id(),
        1,
        AgentReachWireMessage::RequestBid(forged_rfp),
    )
    .unwrap();

    let mut stream = TcpStream::connect(worker_h.endpoint_string()).await.unwrap();
    stream.write_all(&env_forged.encode_frame().unwrap()).await.unwrap();
    stream.flush().await.unwrap();
    let reply = AgentReachWireEnvelope::read_and_verify_frame(&mut stream)
        .await
        .unwrap();
    assert!(
        matches!(reply.message, AgentReachWireMessage::ErrorResponse(_)),
        "Forged RFP must yield ErrorResponse, got {:?}",
        reply.message
    );

    // 2. Valid RFP -> Bid -> ExecuteLease -> Replay of same lease must be rejected!
    let mut valid_rfp = TaskRfp::new(
        "real-coord",
        TaskKind::CompilerHeal,
        "hgb-mesh",
        "pub fn valid() -> u32 { 7 }",
        80.0,
        1024,
        10_000,
    );
    valid_rfp.sign(&coord_ident).unwrap();

    let bid_req = AgentReachWireEnvelope::seal(
        &coord_ident,
        "real-coord",
        worker.node_id(),
        10,
        AgentReachWireMessage::RequestBid(valid_rfp.clone()),
    )
    .unwrap();
    let mut stream2 = TcpStream::connect(worker_h.endpoint_string()).await.unwrap();
    stream2.write_all(&bid_req.encode_frame().unwrap()).await.unwrap();
    stream2.flush().await.unwrap();
    let bid_reply = AgentReachWireEnvelope::read_and_verify_frame(&mut stream2)
        .await
        .unwrap();
    let bid = match bid_reply.message {
        AgentReachWireMessage::BidResponse(b) => b,
        other => panic!("Expected BidResponse, got {other:?}"),
    };
    assert!(bid.accepted);

    let lease = TaskAwardLease::issue(&coord_ident, "real-coord", &valid_rfp, &bid).unwrap();
    let exec_1 = AgentReachWireEnvelope::seal(
        &coord_ident,
        "real-coord",
        worker.node_id(),
        11,
        AgentReachWireMessage::ExecuteLease(lease.clone()),
    )
    .unwrap();
    stream2.write_all(&exec_1.encode_frame().unwrap()).await.unwrap();
    stream2.flush().await.unwrap();
    let exec_1_reply = AgentReachWireEnvelope::read_and_verify_frame(&mut stream2)
        .await
        .unwrap();
    assert!(matches!(
        exec_1_reply.message,
        AgentReachWireMessage::TaskOutcome(_)
    ));

    // Replay exact same lease with a fresh envelope nonce -> must be blocked by consumed_leases!
    let exec_replay = AgentReachWireEnvelope::seal(
        &coord_ident,
        "real-coord",
        worker.node_id(),
        12,
        AgentReachWireMessage::ExecuteLease(lease),
    )
    .unwrap();
    stream2.write_all(&exec_replay.encode_frame().unwrap()).await.unwrap();
    stream2.flush().await.unwrap();
    let replay_reply = AgentReachWireEnvelope::read_and_verify_frame(&mut stream2)
        .await
        .unwrap();
    assert!(
        matches!(replay_reply.message, AgentReachWireMessage::ErrorResponse(_)),
        "Replayed TaskAwardLease must be rejected"
    );

    worker_h.shutdown().await;
}

#[tokio::test]
async fn test_distributed_agent_orchestrator_remote_agent_reach_integration() {
    let leader = NodeIdentity::generate();
    let orchestrator = DistributedAgentOrchestrator::new(leader.clone(), vec![]);

    let (coord, coord_h) = start_node(make_worker_config(
        "orch-coord",
        vec![AgentReachRole::CompilerHealer],
        8,
        16_384,
        45.0,
        vec!["*"],
    ))
    .await;

    let (_w_heal, w_heal_h) = start_node(make_worker_config(
        "worker-heal",
        vec![AgentReachRole::CompilerHealer, AgentReachRole::PatchSynthesizer],
        8,
        8_192,
        52.0,
        vec!["*"],
    ))
    .await;

    let (_w_re, w_re_h) = start_node(make_worker_config(
        "worker-re",
        vec![AgentReachRole::ReverseEngineer],
        8,
        8_192,
        50.0,
        vec!["*"],
    ))
    .await;

    let (_w_test, w_test_h) = start_node(make_worker_config(
        "worker-test",
        vec![AgentReachRole::ChaosTester],
        8,
        8_192,
        53.0,
        vec!["*"],
    ))
    .await;

    let eps = [
        w_heal_h.endpoint_string(),
        w_re_h.endpoint_string(),
        w_test_h.endpoint_string(),
    ];
    let ep_refs: Vec<&str> = eps.iter().map(String::as_str).collect();
    coord.discover_peers_tcp(&ep_refs).await;

    orchestrator
        .attach_agent_reach_node(Arc::clone(&coord))
        .expect("Attach AgentReachNode");
    let synced = orchestrator
        .sync_agent_reach_peers_to_swarm()
        .await
        .expect("Sync AgentReach peers into DistributedAgentOrchestrator");
    assert_eq!(synced, 3);

    // 1. Submit signed SwarmTask and dispatch remotely via AgentReach Contract-Net
    let task = SwarmTask::new(
        &leader,
        SwarmAgentRole::CodeAuditor,
        SwarmTaskPayload::AuditCode {
            file_path: "crates/hgb-mesh/src/sample.rs".to_string(),
            code_content: "pub fn risky(v: Option<i32>) -> i32 { v.unwrap() }".to_string(),
            security_rules: vec!["no-unwrap".to_string()],
        },
        15_000,
        TaskPriority::High,
    )
    .unwrap();
    let task_id = orchestrator.submit_task(task).unwrap();

    let remote_outcome = orchestrator
        .dispatch_swarm_task_via_agent_reach(&task_id, 78.0, 2_048)
        .await
        .expect("Remote dispatch via AgentReach must succeed");
    assert_eq!(remote_outcome.worker_node_id, "worker-heal");
    remote_outcome.verify().unwrap();

    let stored = orchestrator.tasks.read().unwrap().get(&task_id).cloned().unwrap();
    assert_eq!(stored.status, TaskStatus::Completed);
    assert_eq!(stored.assigned_node.as_deref(), Some("worker-heal"));
    assert!(matches!(stored.result, Some(SwarmTaskResult::Audit(_))));

    // 2. Dispatch FederatedSubtaskSpec batch in parallel across the remote TCP swarm
    let specs = vec![
        FederatedSubtaskSpec::audit_code(
            "sub-audit",
            "src/audit.rs",
            "pub fn check() -> bool { true }",
        ),
        FederatedSubtaskSpec::tune_performance(
            "sub-tune",
            "simd_ring_scan",
            vec![400, 620, 780],
            25.0,
        ),
        FederatedSubtaskSpec::generate_tests(
            "sub-test",
            "verify_header",
            "fn verify_header(data: &[u8]) -> bool",
            vec!["data.len() >= 40".to_string()],
        ),
    ];
    let wf_report = orchestrator
        .dispatch_parallel_federated_workflow(&specs, 78.0, 2_048)
        .await
        .expect("Parallel federated workflow must succeed");
    assert_eq!(wf_report.total_tasks, 3);
    assert!(wf_report.all_verified);
    assert_eq!(
        wf_report.dispatched_nodes,
        vec![
            "worker-heal".to_string(),
            "worker-re".to_string(),
            "worker-test".to_string()
        ]
    );

    coord_h.shutdown().await;
    w_heal_h.shutdown().await;
    w_re_h.shutdown().await;
    w_test_h.shutdown().await;
}
