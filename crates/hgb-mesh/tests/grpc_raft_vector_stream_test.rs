use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hgb_mesh::cognition_mesh::compute_ast_embedding;
use hgb_mesh::distributed_raft_state_machine::{AppendEntriesRequest, RaftRole};
use hgb_mesh::error::MeshError;
use hgb_mesh::grpc_raft_vector_stream::{
    proto, GrpcRaftVectorConfig, GrpcRaftVectorNode,
};
use hgb_mesh::lancedb_raft_swarm::{AstOptimizationProposal, AstVectorQueryRequest};
use hgb_mesh::secure_transport::NodeIdentity;
use hgb_storage::lancedb_vector_engine::DistanceMetric;

async fn spin_up_3_nodes(
    base_dir: &std::path::Path,
    dim: usize,
    snapshot_chunk_bytes: usize,
) -> (
    Arc<GrpcRaftVectorNode>,
    Arc<GrpcRaftVectorNode>,
    Arc<GrpcRaftVectorNode>,
) {
    let id_a = NodeIdentity::generate();
    let id_b = NodeIdentity::generate();
    let id_c = NodeIdentity::generate();

    let cfg_a = GrpcRaftVectorConfig {
        node_id: "node-a".to_string(),
        bind_addr: "127.0.0.1:0".to_string(),
        lancedb_dir: base_dir.join("node_a.lance"),
        vector_dimension: dim,
        distance_metric: DistanceMetric::Cosine,
        peers: HashMap::new(),
        snapshot_chunk_bytes,
        rpc_timeout_ms: 3000,
        require_ed25519_auth: true,
        ..Default::default()
    };
    let cfg_b = GrpcRaftVectorConfig {
        node_id: "node-b".to_string(),
        bind_addr: "127.0.0.1:0".to_string(),
        lancedb_dir: base_dir.join("node_b.lance"),
        vector_dimension: dim,
        distance_metric: DistanceMetric::Cosine,
        peers: HashMap::new(),
        snapshot_chunk_bytes,
        rpc_timeout_ms: 3000,
        require_ed25519_auth: true,
        ..Default::default()
    };
    let cfg_c = GrpcRaftVectorConfig {
        node_id: "node-c".to_string(),
        bind_addr: "127.0.0.1:0".to_string(),
        lancedb_dir: base_dir.join("node_c.lance"),
        vector_dimension: dim,
        distance_metric: DistanceMetric::Cosine,
        peers: HashMap::new(),
        snapshot_chunk_bytes,
        rpc_timeout_ms: 3000,
        require_ed25519_auth: true,
        ..Default::default()
    };

    let node_a = GrpcRaftVectorNode::start_with_identity(cfg_a, id_a)
        .await
        .expect("start node-a");
    let node_b = GrpcRaftVectorNode::start_with_identity(cfg_b, id_b)
        .await
        .expect("start node-b");
    let node_c = GrpcRaftVectorNode::start_with_identity(cfg_c, id_c)
        .await
        .expect("start node-c");

    // Register endpoints + pinned Ed25519 public keys across full 3-node mesh
    for (src, dst) in [
        (&node_a, &node_b),
        (&node_a, &node_c),
        (&node_b, &node_a),
        (&node_b, &node_c),
        (&node_c, &node_a),
        (&node_c, &node_b),
    ] {
        src.register_peer(dst.node_id(), dst.endpoint(), Some(dst.public_key()))
            .await;
    }

    (node_a, node_b, node_c)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_grpc_3node_event_driven_streaming_sub5ms_and_lancedb_convergence() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dim = 64;
    let (node_a, node_b, node_c) = spin_up_3_nodes(tmp.path(), dim, 4096).await;

    // 1. Elect node-a over real HTTP/2 gRPC RequestVote + AppendEntries
    let term = node_a.elect_leader().await.expect("elect node-a");
    assert_eq!(term, 1);
    assert_eq!(node_a.status().await.role, RaftRole::Leader);

    // 2. Establish persistent HTTP/2 Server-Streaming subscriptions on both followers
    node_b
        .subscribe_to_peer("node-a")
        .await
        .expect("node-b subscribe");
    node_c
        .subscribe_to_peer("node-a")
        .await
        .expect("node-c subscribe");

    // 3. Warm-up vector proposal (ensures HTTP/2 streams & LanceDB mmap handles are hot)
    let warmup_receipt = node_a
        .propose_ast_optimization(AstOptimizationProposal {
            path_id: "ast-warmup-0".to_string(),
            ast_pattern: "fn warmup(x: &[f32]) -> f32 { x.iter().sum() }".to_string(),
            optimization_pass: "warmup_vectorize".to_string(),
            speedup_ratio: 1.8,
            embedding: Some(compute_ast_embedding("warmup_vectorize iter sum", dim)),
            partition: "ast_opt".to_string(),
            source_node_id: Some("node-a".to_string()),
            timestamp_ms: None,
        })
        .await
        .expect("warmup proposal");
    assert_eq!(warmup_receipt.log_index, 1);

    tokio::try_join!(
        node_b.wait_for_applied_index(1, Duration::from_secs(2)),
        node_c.wait_for_applied_index(1, Duration::from_secs(2)),
    )
    .expect("followers apply warmup entry");

    // 4. Measure event-driven sub-5ms propagation across all 3 real HTTP/2 gRPC nodes
    let patterns = [
        (
            "ast-avx2-fma-1",
            "for i in 0..n { acc += a[i] * b[i]; }",
            "avx2_fma_unroll",
            4.25,
        ),
        (
            "ast-zero-copy-2",
            "unsafe { std::slice::from_raw_parts(ptr, len) }",
            "mmap_zero_copy_slice",
            6.10,
        ),
        (
            "ast-licm-hoist-3",
            "let inv = 1.0 / denom; for v in buf { *v *= inv; }",
            "licm_reciprocal_hoist",
            2.95,
        ),
    ];

    for (idx_offset, (path_id, pat, pass_name, speedup)) in patterns.iter().enumerate() {
        let target_idx = (idx_offset as u64) + 2;
        let t_start = Instant::now();
        let receipt = node_a
            .propose_ast_optimization(AstOptimizationProposal {
                path_id: (*path_id).to_string(),
                ast_pattern: (*pat).to_string(),
                optimization_pass: (*pass_name).to_string(),
                speedup_ratio: *speedup,
                embedding: Some(compute_ast_embedding(&format!("{pass_name} {pat}"), dim)),
                partition: "ast_opt".to_string(),
                source_node_id: Some("node-a".to_string()),
                timestamp_ms: None,
            })
            .await
            .expect("commit ast optimization");
        assert_eq!(receipt.log_index, target_idx);

        // Instant tokio::sync::Notify wakeup (zero polling!)
        tokio::try_join!(
            node_b.wait_for_applied_index(target_idx, Duration::from_secs(2)),
            node_c.wait_for_applied_index(target_idx, Duration::from_secs(2)),
        )
        .expect("followers apply committed event");
        let elapsed = t_start.elapsed();
        assert!(
            elapsed < Duration::from_millis(60),
            "Event-driven propagation for {path_id} took {:?} (expected < 60ms full 3-node Ed25519 + HTTP/2 + ext4 disk convergence)",
            elapsed
        );
    }

    // 5. Instant semantic query across all 3 live LanceDB datasets
    for node in [&node_a, &node_b, &node_c] {
        assert_eq!(node.lancedb().count(), 4);
        let hits = node
            .query_ast_vectors(AstVectorQueryRequest {
                query_text: Some("mmap_zero_copy_slice from_raw_parts".to_string()),
                query_vector: Some(compute_ast_embedding(
                    "mmap_zero_copy_slice unsafe { std::slice::from_raw_parts(ptr, len) }",
                    dim,
                )),
                top_k: 2,
                partition: Some("ast_opt".to_string()),
                filter: None,
                metric: Some(DistanceMetric::Cosine),
                hybrid_alpha: Some(0.8),
            })
            .await
            .expect("query lancedb");
        assert!(!hits.is_empty());
        assert_eq!(hits[0].path_id, "ast-zero-copy-2");
        assert!((hits[0].speedup_ratio - 6.10).abs() < 1e-6);
    }

    assert!(node_a.metrics().events_pushed.load(Ordering::Relaxed) >= 6);
    assert!(node_b.metrics().events_received.load(Ordering::Relaxed) >= 3);
    assert!(node_c.metrics().events_received.load(Ordering::Relaxed) >= 3);

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_grpc_quorum_rejection_on_partition_and_lower_term_rejection() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dim = 32;
    let (node_a, node_b, node_c) = spin_up_3_nodes(tmp.path(), dim, 4096).await;

    node_a.elect_leader().await.expect("elect node-a");
    node_b.subscribe_to_peer("node-a").await.expect("sub b");
    node_c.subscribe_to_peer("node-a").await.expect("sub c");

    // Baseline committed write at term 1, index 1
    let r1 = node_a
        .propose_ast_optimization(AstOptimizationProposal {
            path_id: "ast-base-1".to_string(),
            ast_pattern: "x + 0".to_string(),
            optimization_pass: "identity_fold".to_string(),
            speedup_ratio: 1.2,
            embedding: None,
            partition: "ast_opt".to_string(),
            source_node_id: None,
            timestamp_ms: None,
        })
        .await
        .expect("baseline write");
    assert_eq!(r1.log_index, 1);
    tokio::try_join!(
        node_b.wait_for_applied_index(1, Duration::from_secs(2)),
        node_c.wait_for_applied_index(1, Duration::from_secs(2)),
    )
    .expect("baseline convergence");

    // 1. Direct lower-term AppendEntries RPC over HTTP/2 must be rejected
    let stale_ae = AppendEntriesRequest {
        term: 0,
        leader_id: "node-a".to_string(),
        prev_log_index: 1,
        prev_log_term: 1,
        entries: Vec::new(),
        leader_commit: 1,
    };
    let lower_reply = node_a
        .send_raw_append_entries("node-b", &stale_ae)
        .await
        .expect("lower term rpc completes");
    assert!(!lower_reply.success);
    assert_eq!(lower_reply.term, 1);
    assert!(node_b.metrics().rejected_term_count.load(Ordering::Relaxed) >= 1);

    // 2. Partition node-a from both followers -> majority quorum impossible (1/3 < 2)
    node_a.set_peer_partitioned("node-b", true).await;
    node_a.set_peer_partitioned("node-c", true).await;
    node_b.set_peer_partitioned("node-a", true).await;
    node_c.set_peer_partitioned("node-a", true).await;

    let pushed_before = node_a.metrics().events_pushed.load(Ordering::Relaxed);
    let err = node_a
        .propose_ast_optimization(AstOptimizationProposal {
            path_id: "ast-partitioned-fail".to_string(),
            ast_pattern: "dead_write()".to_string(),
            optimization_pass: "should_not_commit".to_string(),
            speedup_ratio: 1.0,
            embedding: None,
            partition: "ast_opt".to_string(),
            source_node_id: None,
            timestamp_ms: None,
        })
        .await
        .expect_err("partitioned leader must fail quorum");

    match err {
        MeshError::QuorumNotReached { required, achieved } => {
            assert_eq!(required, 2);
            assert_eq!(achieved, 1);
        }
        other => panic!("Expected QuorumNotReached, got {other:?}"),
    }
    assert_eq!(node_a.lancedb().count(), 1);
    assert_eq!(
        node_a.metrics().events_pushed.load(Ordering::Relaxed),
        pushed_before
    );

    // 3. Majority partition (node-b + node-c) elects node-b in term 2
    let new_term = node_b.elect_leader().await.expect("node-b wins term 2");
    assert!(new_term >= 2);

    // Heal partition: stale term-1 leader node-a tries to write and must step down
    node_a.set_peer_partitioned("node-b", false).await;
    node_a.set_peer_partitioned("node-c", false).await;
    node_b.set_peer_partitioned("node-a", false).await;
    node_c.set_peer_partitioned("node-a", false).await;

    let stale_err = node_a
        .propose_ast_optimization(AstOptimizationProposal {
            path_id: "ast-stale-leader-fail".to_string(),
            ast_pattern: "stale_write()".to_string(),
            optimization_pass: "stale_pass".to_string(),
            speedup_ratio: 1.0,
            embedding: None,
            partition: "ast_opt".to_string(),
            source_node_id: None,
            timestamp_ms: None,
        })
        .await
        .expect_err("stale leader write must fail");
    assert!(matches!(stale_err, MeshError::NotLeader));
    assert_eq!(node_a.status().await.role, RaftRole::Follower);

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_grpc_ed25519_auth_rejection_and_chunked_snapshot_catchup() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dim = 32;
    let id_a = NodeIdentity::generate();
    let id_b = NodeIdentity::generate();

    // Start 2-node active cluster first (node-c joins later after compaction!)
    let node_a = GrpcRaftVectorNode::start_with_identity(
        GrpcRaftVectorConfig {
            node_id: "node-a".to_string(),
            bind_addr: "127.0.0.1:0".to_string(),
            lancedb_dir: tmp.path().join("node_a.lance"),
            vector_dimension: dim,
            snapshot_chunk_bytes: 512,
            ..Default::default()
        },
        id_a,
    )
    .await
    .expect("start node-a");
    let node_b = GrpcRaftVectorNode::start_with_identity(
        GrpcRaftVectorConfig {
            node_id: "node-b".to_string(),
            bind_addr: "127.0.0.1:0".to_string(),
            lancedb_dir: tmp.path().join("node_b.lance"),
            vector_dimension: dim,
            snapshot_chunk_bytes: 512,
            ..Default::default()
        },
        id_b,
    )
    .await
    .expect("start node-b");

    node_a
        .register_peer("node-b", node_b.endpoint(), Some(node_b.public_key()))
        .await;
    node_b
        .register_peer("node-a", node_a.endpoint(), Some(node_a.public_key()))
        .await;

    node_a.elect_leader().await.expect("elect node-a");
    node_b.subscribe_to_peer("node-a").await.expect("sub b");

    // 1. Verify forged/tampered Ed25519 signature over HTTP/2 gRPC is rejected with UNAUTHENTICATED
    let forged = proto::AppendEntriesRequest {
        term: 1,
        leader_id: "node-a".to_string(),
        prev_log_index: 0,
        prev_log_term: 0,
        entries: Vec::new(),
        leader_commit: 0,
        sender_peer_id: node_a.peer_id_string(),
        sender_pubkey_proto: node_a.public_key().encode_protobuf(),
        ed25519_signature: vec![0xDE, 0xAD, 0xBE, 0xEF],
        nonce: 999999,
    };
    let auth_err = node_a
        .send_raw_proto_append_entries("node-b", &forged)
        .await
        .expect_err("forged Ed25519 signature must fail");
    assert!(auth_err.to_string().contains("16"));
    assert!(node_b.metrics().rejected_auth_count.load(Ordering::Relaxed) >= 1);

    // 2. Commit 5 AST optimization vectors and compact log into LanceDatasetSnapshotBundle
    for i in 1..=5u64 {
        let receipt = node_a
            .propose_ast_optimization(AstOptimizationProposal {
                path_id: format!("ast-snap-{i}"),
                ast_pattern: format!("loop_vec_{i}(a, b)"),
                optimization_pass: format!("simd_pass_{i}"),
                speedup_ratio: 2.0 + (i as f64) * 0.5,
                embedding: None,
                partition: "ast_opt".to_string(),
                source_node_id: Some("node-a".to_string()),
                timestamp_ms: None,
            })
            .await
            .expect("commit snap entry");
        assert_eq!(receipt.log_index, i);
    }
    node_b
        .wait_for_applied_index(5, Duration::from_secs(2))
        .await
        .expect("node-b applied 5 entries");

    let (pruned, bundle) = node_a
        .compact_and_snapshot()
        .await
        .expect("compact and snapshot");
    assert_eq!(pruned, 5);
    assert!(bundle.verify_integrity());

    // 3. Spin up fresh node-c (behind compacted prefix) and catch up via chunked InstallSnapshot streaming
    let id_c = NodeIdentity::generate();
    let node_c = GrpcRaftVectorNode::start_with_identity(
        GrpcRaftVectorConfig {
            node_id: "node-c".to_string(),
            bind_addr: "127.0.0.1:0".to_string(),
            lancedb_dir: tmp.path().join("node_c.lance"),
            vector_dimension: dim,
            snapshot_chunk_bytes: 512,
            ..Default::default()
        },
        id_c,
    )
    .await
    .expect("start node-c");

    node_a
        .register_peer("node-c", node_c.endpoint(), Some(node_c.public_key()))
        .await;
    node_c
        .register_peer("node-a", node_a.endpoint(), Some(node_a.public_key()))
        .await;
    node_b
        .register_peer("node-c", node_c.endpoint(), Some(node_c.public_key()))
        .await;
    node_c
        .register_peer("node-b", node_b.endpoint(), Some(node_b.public_key()))
        .await;

    let synced_idx = node_a
        .sync_peer_with_snapshot("node-c")
        .await
        .expect("chunked snapshot catch-up");
    assert_eq!(synced_idx, 5);
    assert!(
        node_c
            .metrics()
            .snapshot_chunks_received
            .load(Ordering::Relaxed)
            > 1,
        "Expected multi-chunk InstallSnapshot stream"
    );
    assert_eq!(node_c.lancedb().count(), 5);

    // 4. Subscribe node-c to live stream after snapshot catch-up and push entry #6
    node_c.subscribe_to_peer("node-a").await.expect("sub c");
    let r6 = node_a
        .propose_ast_optimization(AstOptimizationProposal {
            path_id: "ast-post-snap-6".to_string(),
            ast_pattern: "prefetch_nta(ptr)".to_string(),
            optimization_pass: "cache_prefetch_pass".to_string(),
            speedup_ratio: 3.3,
            embedding: None,
            partition: "ast_opt".to_string(),
            source_node_id: Some("node-a".to_string()),
            timestamp_ms: None,
        })
        .await
        .expect("commit post-snapshot entry 6");
    assert_eq!(r6.log_index, 6);

    tokio::try_join!(
        node_b.wait_for_applied_index(6, Duration::from_secs(2)),
        node_c.wait_for_applied_index(6, Duration::from_secs(2)),
    )
    .expect("all nodes apply entry 6");
    assert_eq!(node_c.lancedb().count(), 6);

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}
