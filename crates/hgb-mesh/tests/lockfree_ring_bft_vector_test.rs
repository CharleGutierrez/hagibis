use std::sync::Arc;
use std::thread;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use tempfile::TempDir;

use hgb_mesh::cognition_mesh::{
    CognitionMeshConfig, CognitionMeshRouter, FailureSnapshotPayload, PbftValidatorDescriptor,
    TcpCognitionPeerServer, DEFAULT_COGNITION_VECTOR_DIM,
};
use hgb_mesh::lockfree_telemetry_ring::{
    fnv1a_hash64, LockFreeMpmcRingBuffer, LockFreeSpscTelemetryRing, TelemetryMetricKind,
    TelemetrySpscRecord, TELEMETRY_RECORD_MAGIC,
};
use hgb_mesh::multi_agent_mesh_orchestrator::{
    execute_federated_subtask_payload, FederatedSubtaskSpec,
};
use hgb_mesh::p2p_mesh::{HgbMeshNode, HgbSwarmConfig};
use hgb_mesh::pbft_consensus::{MutationProposal, PbftMessage};
use hgb_mesh::secure_transport::{compute_sha256, NodeIdentity};

fn make_unit_embedding(axis: usize) -> Vec<f32> {
    let mut v = vec![0.02f32; DEFAULT_COGNITION_VECTOR_DIM];
    v[axis % DEFAULT_COGNITION_VECTOR_DIM] = 1.0;
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    for x in &mut v {
        *x /= norm;
    }
    v
}

#[test]
fn test_lockfree_spsc_mpmc_concurrent_and_node_wiring() {
    assert_eq!(std::mem::size_of::<TelemetrySpscRecord>(), 256);
    assert_eq!(std::mem::align_of::<TelemetrySpscRecord>(), 64);

    // 1. Checksum & tamper validation
    let mut rec = TelemetrySpscRecord::new(42, fnv1a_hash64("node-a"), TelemetryMetricKind::CpuAndBranch as u32)
        .with_metrics(64.5, 1.85, 3.2, 1.1, 0.19, 4200.0, 88)
        .with_payload(b"pmu-sample");
    assert_eq!(rec.magic, TELEMETRY_RECORD_MAGIC);
    assert!(rec.verify_checksum());
    rec.cpu_busy_pct = 99.9;
    assert!(!rec.verify_checksum(), "Tampered record must fail CRC32 check");

    // 2. Concurrent Lock-Free SPSC ring transfer across OS threads (10,000 records)
    let (producer, consumer) = LockFreeSpscTelemetryRing::split(1024).expect("SPSC split");
    let total_spsc: u64 = 10_000;
    let prod_handle = thread::spawn(move || {
        for seq in 0..total_spsc {
            let item = TelemetrySpscRecord::new(
                seq + 1,
                fnv1a_hash64("spsc-prod"),
                TelemetryMetricKind::AstTokenVelocity as u32,
            )
            .with_metrics(40.0, 2.0, 1.0, 0.5, 0.1, 1500.0 + seq as f32, seq);
            loop {
                match producer.try_push(item) {
                    Ok(()) => break,
                    Err(_) => std::hint::spin_loop(),
                }
            }
        }
    });

    let mut received = 0u64;
    while received < total_spsc {
        if let Some(popped) = consumer.try_pop() {
            assert!(popped.verify_checksum());
            assert_eq!(popped.span_id, received + 1);
            received += 1;
        } else {
            std::hint::spin_loop();
        }
    }
    prod_handle.join().unwrap();
    assert_eq!(received, total_spsc);

    // 3. Multi-producer / multi-consumer LockFreeMpmcRingBuffer (4 producers x 1000 each)
    let mpmc = Arc::new(LockFreeMpmcRingBuffer::<TelemetrySpscRecord>::new(1024).unwrap());
    let per_prod = 1000u64;
    let mut p_handles = Vec::new();
    for tid in 0..4u64 {
        let q = Arc::clone(&mpmc);
        p_handles.push(thread::spawn(move || {
            for idx in 0..per_prod {
                let item = TelemetrySpscRecord::new(
                    tid * 10_000 + idx,
                    tid + 1,
                    TelemetryMetricKind::DaemonIpc as u32,
                );
                while q.try_push(item).is_err() {
                    std::hint::spin_loop();
                }
            }
        }));
    }

    let total_mpmc = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut c_handles = Vec::new();
    for _ in 0..4 {
        let q = Arc::clone(&mpmc);
        let cnt = Arc::clone(&total_mpmc);
        c_handles.push(thread::spawn(move || {
            while cnt.load(std::sync::atomic::Ordering::Acquire) < 4000 {
                if let Some(item) = q.try_pop() {
                    assert!(item.verify_checksum());
                    cnt.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                } else {
                    std::thread::yield_now();
                }
            }
        }));
    }
    for h in p_handles {
        h.join().unwrap();
    }
    for h in c_handles {
        h.join().unwrap();
    }
    let stats = mpmc.metrics();
    assert_eq!(stats.pushed, 4000);
    assert_eq!(stats.popped, 4000);
    assert_eq!(stats.depth, 0);

    // 4. HgbMeshNode lock-free telemetry wiring
    let node = HgbMeshNode::new(NodeIdentity::generate(), HgbSwarmConfig::default());
    let rec_node = TelemetrySpscRecord::new(777, fnv1a_hash64("mesh-node"), TelemetryMetricKind::MeshLatency as u32);
    node.push_telemetry_lockfree(rec_node).expect("node lock-free push");
    let popped_node = node.pop_telemetry_lockfree().expect("node lock-free pop");
    assert_eq!(popped_node.span_id, 777);
    assert!(popped_node.verify_checksum());
    let (np, nc) = node.spawn_spsc_telemetry_channel(64).expect("spawn node spsc");
    np.try_push(rec_node).expect("spsc push");
    assert_eq!(nc.try_pop().unwrap().span_id, 777);
}

#[tokio::test]
async fn test_distributed_vector_fabric_shard_replication_lww_snapshot_and_merkle() {
    let dir = TempDir::new().unwrap();
    let mut routers = Vec::new();
    let mut servers = Vec::new();
    let mut endpoints = Vec::new();

    for i in 0..3 {
        let cfg = CognitionMeshConfig {
            node_id: format!("vec-node-{}", i),
            bind_addr: "127.0.0.1:0".to_string(),
            storage_dir: dir.path().join(format!("n{}", i)),
            ..Default::default()
        };
        let router = Arc::new(CognitionMeshRouter::new(cfg).unwrap());
        let srv = TcpCognitionPeerServer::bind_and_serve(Arc::clone(&router))
            .await
            .unwrap();
        endpoints.push(srv.endpoint_string());
        routers.push(router);
        servers.push(srv);
    }

    for i in 0..3 {
        for j in 0..3 {
            if i != j {
                routers[i]
                    .register_peer_endpoint(&format!("vec-node-{}", j), &endpoints[j])
                    .await;
            }
        }
    }

    let snap = FailureSnapshotPayload {
        version: "1.0".to_string(),
        fingerprint: "fp-e0599-borrow-check".to_string(),
        consecutive_occurrences: 3,
        timestamp_iso: "2026-12-04T00:00:00Z".to_string(),
        timestamp_unix: 1796342400.0,
        skill_id: "hgb-compiler".to_string(),
        target_file: "crates/hgb-core/src/lib.rs".to_string(),
        diagnostic_code: "E0599".to_string(),
        diagnostic_line: 120,
        diagnostic_span: "120:5".to_string(),
        diagnostic_message: "no method named `foo` found".to_string(),
        compiler_stderr: "error[E0599]: missing method".to_string(),
        source_context: "fn demo() {}".to_string(),
        pre_patch_hash: "abc123".to_string(),
        circuit_state: "HalfOpen".to_string(),
        auto_mutation_halted: false,
        escalated_to_mcp: false,
        mcp_target_tool: String::new(),
    };

    let emb1 = make_unit_embedding(7);
    let rep = routers[0]
        .shard_and_replicate_vector(
            "rec-ast-001",
            "hgb-core",
            "src/lib.rs",
            "initial failure snapshot v1",
            &emb1,
            Some(snap.clone()),
            3,
            Some(10),
        )
        .await
        .expect("shard and replicate must succeed");

    assert_eq!(rep.lamport_ts, 10);
    assert!(rep.stored_locally || !rep.replicated_peers.is_empty());

    // Distributed vector search from a different peer must find rec-ast-001
    let hits = routers[2]
        .distributed_vector_search(&emb1, 3)
        .await
        .expect("distributed search");
    assert!(
        hits.iter().any(|h| h.record_id == "rec-ast-001" && h.failure_snapshot.is_some()),
        "Distributed search must return replicated record with failure snapshot, got {:?}",
        hits
    );

    // Lamport LWW conflict resolution: stale write (lamport=5) vs newer write (lamport=50)
    let _ = routers[1]
        .shard_and_replicate_vector(
            "rec-ast-001",
            "hgb-core",
            "src/lib.rs",
            "newer healed version v50",
            &emb1,
            Some(snap),
            3,
            Some(50),
        )
        .await
        .unwrap();
    let _ = routers[0]
        .shard_and_replicate_vector(
            "rec-ast-001",
            "hgb-core",
            "src/lib.rs",
            "stale version v5 should lose",
            &emb1,
            None,
            3,
            Some(5),
        )
        .await
        .unwrap();

    let hits_lww = routers[2].distributed_vector_search(&emb1, 3).await.unwrap();
    let winning = hits_lww.iter().find(|h| h.record_id == "rec-ast-001").unwrap();
    assert_eq!(winning.lamport_ts, 50);
    assert_eq!(winning.text, "newer healed version v50");

    // 4th partitioned/new node joins and reconciles via 32-bucket Merkle anti-entropy
    let late_cfg = CognitionMeshConfig {
        node_id: "vec-node-late".to_string(),
        bind_addr: "127.0.0.1:0".to_string(),
        storage_dir: dir.path().join("n_late"),
        ..Default::default()
    };
    let late_router = Arc::new(CognitionMeshRouter::new(late_cfg).unwrap());
    let late_srv = TcpCognitionPeerServer::bind_and_serve(Arc::clone(&late_router))
        .await
        .unwrap();
    let ae = late_router
        .reconcile_vector_anti_entropy(&endpoints[0])
        .await
        .expect("Merkle anti-entropy sync must succeed");
    assert!(ae.records_pulled >= 1);
    assert_eq!(ae.local_root_hash_after, ae.remote_root_hash);
    assert!(late_router
        .list_failure_snapshots()
        .await
        .iter()
        .any(|s| s.fingerprint == "fp-e0599-borrow-check"));

    late_srv.shutdown().await;
    for srv in servers {
        srv.shutdown().await;
    }
}

#[tokio::test]
async fn test_pbft_networked_bft_workflow_equivocation_and_view_change() {
    let dir = TempDir::new().unwrap();
    let mut routers = Vec::new();
    let mut servers = Vec::new();
    let mut endpoints = Vec::new();

    for i in 0..4 {
        let cfg = CognitionMeshConfig {
            node_id: format!("pbft-node-{}", i),
            bind_addr: "127.0.0.1:0".to_string(),
            storage_dir: dir.path().join(format!("pbft_{}", i)),
            ..Default::default()
        };
        let router = Arc::new(CognitionMeshRouter::new(cfg).unwrap());
        let srv = TcpCognitionPeerServer::bind_and_serve(Arc::clone(&router))
            .await
            .unwrap();
        endpoints.push(srv.endpoint_string());
        routers.push(router);
        servers.push(srv);
    }

    let validators: Vec<PbftValidatorDescriptor> = (0..4)
        .map(|i| PbftValidatorDescriptor {
            node_id: format!("pbft-node-{}", i),
            peer_id: routers[i].identity().peer_id_string(),
            endpoint: endpoints[i].clone(),
            public_key_protobuf: routers[i].identity().public_key().encode_protobuf(),
        })
        .collect();

    for i in 0..4 {
        routers[i]
            .init_pbft_validator_set(validators.clone(), i)
            .await
            .expect("init PBFT validator set");

        let nid = format!("pbft-node-{}", i);
        let handler = Arc::new(move |dispatch: &hgb_mesh::cognition_mesh::SwarmSubtaskDispatchPayload| {
            let _ = &nid;
            let (res, _) = execute_federated_subtask_payload(&dispatch.subtask)?;
            Ok(res)
        });
        routers[i].register_subtask_handler(handler).await;
    }

    // 1. Propose & co-execute a multi-step coding/optimization workflow from a backup node (index 2 -> forwards to leader 0)
    let subtasks = vec![
        FederatedSubtaskSpec::audit_code(
            "sub-audit-1",
            "crates/hgb-core/src/lib.rs",
            "pub fn safe_check(x: i32) -> i32 { x + 1 }",
        ),
        FederatedSubtaskSpec::tune_performance(
            "sub-tune-2",
            "hgb-npu-router",
            vec![12, 14, 15, 13],
            40.0,
        ),
        FederatedSubtaskSpec::generate_tests(
            "sub-test-3",
            "clamp_thermal",
            "fn clamp_thermal(temp: f64) -> f64",
            vec!["output bounded in [0.0, 1.0]".to_string()],
        ),
        FederatedSubtaskSpec::audit_code(
            "sub-audit-4",
            "crates/hgb-mesh/src/lib.rs",
            "pub fn ok() -> bool { true }",
        ),
    ];

    let wf_receipt = routers[2]
        .propose_and_commit_bft_workflow("wf-bft-001", "Co-audit and optimize kernel modules", subtasks.clone())
        .await
        .expect("PBFT 3f+1 workflow consensus must succeed");

    assert_eq!(wf_receipt.view, 0);
    assert_eq!(wf_receipt.sequence_number, 1);
    assert_eq!(wf_receipt.quorum_required, 3);
    assert!(wf_receipt.prepare_count >= 3);
    assert!(wf_receipt.commit_count >= 3);
    assert!(wf_receipt.verified_all_signatures);
    assert_eq!(wf_receipt.subtask_results.len(), 4);
    assert!(wf_receipt.participating_peers.len() >= 3);

    // 2. Byzantine equivocation rejection over TCP: view-0 leader sends conflicting PrePrepare for (view=0, seq=1)
    let conflicting_prop = MutationProposal::new(
        routers[0].identity(),
        "crates/evil/src/lib.rs",
        "pub fn conflicting_patch() -> i32 { 42 }\n",
        "Equivocating double-proposal on already used sequence number",
    )
    .unwrap();
    let conflicting_digest = conflicting_prop.canonical_digest();
    let leader_pid = routers[0].identity().peer_id_string();
    let sign_payload = format!("PRE-PREPARE:0:1:{}:{}", conflicting_digest, leader_pid);
    let sig_bytes = routers[0]
        .identity()
        .sign(&compute_sha256(sign_payload.as_bytes()))
        .unwrap();
    let equivocating_msg = PbftMessage::PrePrepare {
        view: 0,
        sequence_number: 1,
        proposal_digest: conflicting_digest,
        proposal: conflicting_prop,
        leader_id: leader_pid,
        signature: BASE64.encode(&sig_bytes),
    };
    let eq_ack = routers[0]
        .send_pbft_envelope_to_peer(&endpoints[1], equivocating_msg)
        .await
        .expect("TCP roundtrip returns PbftAck rejection");
    assert!(!eq_ack.accepted, "Backup peer must reject equivocating PrePrepare");
    assert!(
        eq_ack.detail.to_lowercase().contains("equivocation"),
        "Expected equivocation rejection detail, got '{}'",
        eq_ack.detail
    );

    // 3. View Change failover over TCP from view 0 -> view 1 (new primary is routers[1])
    let vc_receipt = routers[2]
        .trigger_pbft_view_change(1)
        .await
        .expect("PBFT TCP view change to view 1 must succeed");
    assert_eq!(vc_receipt.new_view, 1);
    assert_eq!(
        vc_receipt.new_leader_peer_id,
        routers[1].identity().peer_id_string()
    );
    assert!(vc_receipt.view_change_votes_collected >= 3);
    assert!(vc_receipt.prepared_certificates_count >= 1);

    // 4. Subsequent BFT workflow proposal routes through new View 1 primary (routers[1])
    let wf2 = routers[3]
        .propose_and_commit_bft_workflow(
            "wf-bft-002",
            "Post-view-change validation workflow",
            subtasks[..2].to_vec(),
        )
        .await
        .expect("Post-ViewChange PBFT workflow must succeed under view 1");
    assert_eq!(wf2.view, 1);
    assert_eq!(wf2.leader_peer_id, routers[1].identity().peer_id_string());
    assert!(wf2.verified_all_signatures);
    assert_eq!(wf2.subtask_results.len(), 2);

    for srv in servers {
        srv.shutdown().await;
    }
}
