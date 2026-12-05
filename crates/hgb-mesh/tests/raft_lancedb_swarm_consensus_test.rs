//! Zero-Mock Distributed Swarm Vector Consensus Integration Tests (`hgb-mesh` + `hgb-storage` LanceDB)
//!
//! Verifies over real async Tokio TCP sockets (`127.0.0.1:0`) and real on-disk LanceDB datasets:
//! 1. 3-node (`node-1`, `node-2`, `node-3`) TCP `RequestVote` leader election and majority quorum.
//! 2. Leader & follower-forwarded `UpsertAstOptimizationVector` replication via TCP `AppendEntries`,
//!    immediately persisting vectors & AST optimization metadata into each node's disk `LanceDbVectorEngine`.
//! 3. Exact k-NN semantic search convergence & state checksum equality across all 3 nodes and fresh
//!    `LanceDbVectorEngine::open(...)` disk reloads.
//! 4. Leader log compaction + `export_snapshot_bundle()` -> multi-chunk TCP `InstallSnapshot` transfer
//!    to a lagging/freshly joined 4th hardware node (`node-4`) -> atomic `install_snapshot_bundle()` ->
//!    immediate identical semantic vector query results + incremental post-snapshot `AppendEntries` sync.
//! 5. `CognitionMeshRouter` bridge (`sync_ast_optimization_with_lancedb_swarm`, snapshot bundle export/import,
//!    and BLAKE3 tamper rejection).

use std::collections::HashMap;
use std::sync::Arc;

use hgb_mesh::{
    compute_ast_embedding, AstOptimizationProposal, AstVectorQueryRequest, CognitionMeshConfig,
    CognitionMeshRouter, LanceDbRaftSwarmConfig, LanceDbRaftSwarmNode, RaftRole,
};
use hgb_storage::lancedb_vector_engine::{DistanceMetric, LanceDbVectorEngine, SearchQuery};
use tempfile::TempDir;

async fn spawn_swarm_node(
    node_id: &str,
    dir: &TempDir,
    chunk_bytes: usize,
) -> Arc<LanceDbRaftSwarmNode> {
    LanceDbRaftSwarmNode::start(LanceDbRaftSwarmConfig {
        node_id: node_id.to_string(),
        bind_addr: "127.0.0.1:0".to_string(),
        lancedb_dir: dir.path().join(format!("{node_id}.lance")),
        vector_dimension: 128,
        distance_metric: DistanceMetric::Cosine,
        peers: HashMap::new(),
        snapshot_chunk_bytes: chunk_bytes,
        auto_compact_threshold: 0,
        rpc_timeout_ms: 5000,
        election_timeout_ticks: 5,
    })
    .await
    .expect("start LanceDbRaftSwarmNode")
}

async fn wire_cluster_peers(nodes: &[Arc<LanceDbRaftSwarmNode>]) {
    for i in 0..nodes.len() {
        for j in 0..nodes.len() {
            if i == j {
                continue;
            }
            nodes[i]
                .register_peer(nodes[j].node_id(), nodes[j].endpoint())
                .await;
        }
    }
}

#[tokio::test]
async fn test_three_node_tcp_raft_election_and_lancedb_ast_vector_convergence() {
    let dir1 = TempDir::new().expect("tempdir 1");
    let dir2 = TempDir::new().expect("tempdir 2");
    let dir3 = TempDir::new().expect("tempdir 3");

    let n1 = spawn_swarm_node("node-1", &dir1, 64 * 1024).await;
    let n2 = spawn_swarm_node("node-2", &dir2, 64 * 1024).await;
    let n3 = spawn_swarm_node("node-3", &dir3, 64 * 1024).await;
    let cluster = vec![Arc::clone(&n1), Arc::clone(&n2), Arc::clone(&n3)];
    wire_cluster_peers(&cluster).await;

    // 1. Real TCP RequestVote election from node-1
    let term = n1.elect_leader().await.expect("TCP RequestVote election");
    assert_eq!(term, 1);

    let s1 = n1.status().await;
    let s2 = n2.status().await;
    let s3 = n3.status().await;
    assert_eq!(s1.role, RaftRole::Leader);
    assert_eq!(s2.role, RaftRole::Follower);
    assert_eq!(s3.role, RaftRole::Follower);
    assert_eq!(s2.current_leader.as_deref(), Some("node-1"));
    assert_eq!(s3.current_leader.as_deref(), Some("node-1"));

    // 2. Propose multiple learned AST optimization paths (including follower-forwarded proposal)
    let proposals = vec![
        AstOptimizationProposal {
            path_id: "ast-opt-simd-loop-unroll".to_string(),
            ast_pattern: "for i in 0..len { acc += a[i] * b[i]; }".to_string(),
            optimization_pass: "avx2_fma_8x_loop_unroll".to_string(),
            speedup_ratio: 4.15,
            embedding: None,
            partition: "ast_opt".to_string(),
            source_node_id: Some("node-1".to_string()),
            timestamp_ms: Some(1_733_000_001),
        },
        AstOptimizationProposal {
            path_id: "ast-opt-branchless-select".to_string(),
            ast_pattern: "if x > threshold { y = a } else { y = b }".to_string(),
            optimization_pass: "cmov_branch_elimination".to_string(),
            speedup_ratio: 2.05,
            embedding: None,
            partition: "ast_opt".to_string(),
            source_node_id: Some("node-2".to_string()),
            timestamp_ms: Some(1_733_000_002),
        },
        AstOptimizationProposal {
            path_id: "ast-opt-zero-copy-mmap".to_string(),
            ast_pattern: "unsafe { std::slice::from_raw_parts(ptr, dim) }".to_string(),
            optimization_pass: "mmap_64b_aligned_zero_copy".to_string(),
            speedup_ratio: 6.80,
            embedding: None,
            partition: "ast_opt".to_string(),
            source_node_id: Some("node-3".to_string()),
            timestamp_ms: Some(1_733_000_003),
        },
        AstOptimizationProposal {
            path_id: "ast-opt-tailcall-flatten".to_string(),
            ast_pattern: "fn eval_ast(node: &Expr) -> Val { match node { ... } }".to_string(),
            optimization_pass: "iterative_worklist_tail_flatten".to_string(),
            speedup_ratio: 2.90,
            embedding: None,
            partition: "ast_opt".to_string(),
            source_node_id: Some("node-1".to_string()),
            timestamp_ms: Some(1_733_000_004),
        },
    ];

    // First 3 proposed directly on Leader node-1, 4th proposed through Follower node-2 (forwards to leader via TCP)
    for (idx, p) in proposals.into_iter().enumerate() {
        let receipt = if idx == 3 {
            n2.propose_ast_optimization(p)
                .await
                .expect("follower-forwarded proposal")
        } else {
            n1.propose_ast_optimization(p)
                .await
                .expect("leader proposal")
        };
        assert_eq!(receipt.log_index, (idx + 1) as u64);
        assert_eq!(receipt.leader_id, "node-1");
        assert!(receipt.committed_peers.len() >= 2);
        assert_eq!(receipt.lancedb_record_count, idx + 1);
    }

    // 3. Assert Raft commit/apply convergence and identical state checksums across all 3 nodes
    let checksum_1 = n1.replicated_state().await.compute_checksum();
    let checksum_2 = n2.replicated_state().await.compute_checksum();
    let checksum_3 = n3.replicated_state().await.compute_checksum();
    assert_eq!(checksum_1, checksum_2);
    assert_eq!(checksum_1, checksum_3);

    for node in &cluster {
        let st = node.status().await;
        assert_eq!(st.commit_index, 4);
        assert_eq!(st.last_applied, 4);
        assert_eq!(st.lancedb_record_count, 4);
    }

    // 4. Verify semantic k-NN query convergence across all 3 nodes (local + remote TCP RPC)
    let query_text = "avx2_fma_8x_loop_unroll for i in 0..len acc += a[i] * b[i]";
    let q_req = AstVectorQueryRequest {
        query_text: Some(query_text.to_string()),
        query_vector: Some(compute_ast_embedding(query_text, 128)),
        top_k: 4,
        partition: Some("ast_opt".to_string()),
        filter: None,
        metric: Some(DistanceMetric::Cosine),
        hybrid_alpha: Some(0.8),
    };

    let hits_n1 = n1.query_ast_vectors(q_req.clone()).await.expect("query n1");
    let hits_n2 = n2.query_ast_vectors(q_req.clone()).await.expect("query n2");
    let hits_n3 = n3.query_ast_vectors(q_req.clone()).await.expect("query n3");
    let remote_hits_n3 = n1
        .query_peer_ast_vectors("node-3", q_req)
        .await
        .expect("remote TCP query on node-3");

    assert_eq!(hits_n1.len(), 4);
    assert_eq!(hits_n1[0].path_id, "ast-opt-simd-loop-unroll");
    assert_eq!(hits_n1[0].optimization_pass, "avx2_fma_8x_loop_unroll");
    assert!((hits_n1[0].speedup_ratio - 4.15).abs() < 1e-6);

    let ids_1: Vec<_> = hits_n1.iter().map(|h| h.path_id.as_str()).collect();
    let ids_2: Vec<_> = hits_n2.iter().map(|h| h.path_id.as_str()).collect();
    let ids_3: Vec<_> = hits_n3.iter().map(|h| h.path_id.as_str()).collect();
    let ids_r3: Vec<_> = remote_hits_n3.iter().map(|h| h.path_id.as_str()).collect();
    assert_eq!(ids_1, ids_2);
    assert_eq!(ids_1, ids_3);
    assert_eq!(ids_1, ids_r3);

    // 5. Reopen each node's on-disk LanceDB directory independently to prove real disk durability
    for (node_id, dir) in [("node-1", &dir1), ("node-2", &dir2), ("node-3", &dir3)] {
        let disk_engine = LanceDbVectorEngine::open(dir.path().join(format!("{node_id}.lance")))
            .expect("open disk LanceDbVectorEngine");
        assert_eq!(disk_engine.count(), 4);
        let disk_hits = disk_engine
            .query(&SearchQuery::new(compute_ast_embedding(query_text, 128), 1))
            .expect("disk query");
        assert_eq!(disk_hits[0].id, "ast-opt-simd-loop-unroll");
    }

    for node in cluster {
        node.shutdown().await;
    }
}

#[tokio::test]
async fn test_log_compaction_and_chunked_tcp_install_snapshot_to_fresh_fourth_node() {
    let dir1 = TempDir::new().expect("tempdir 1");
    let dir2 = TempDir::new().expect("tempdir 2");
    let dir3 = TempDir::new().expect("tempdir 3");
    let dir4 = TempDir::new().expect("tempdir 4");

    // Force small 1024-byte chunks so InstallSnapshot executes genuine multi-chunk TCP streaming
    let n1 = spawn_swarm_node("node-1", &dir1, 1024).await;
    let n2 = spawn_swarm_node("node-2", &dir2, 1024).await;
    let n3 = spawn_swarm_node("node-3", &dir3, 1024).await;
    wire_cluster_peers(&[Arc::clone(&n1), Arc::clone(&n2), Arc::clone(&n3)]).await;

    let term = n1.elect_leader().await.expect("elect node-1");
    assert_eq!(term, 1);

    // Commit 6 learned AST optimization paths across the 3-node cluster
    for i in 1..=6u64 {
        let receipt = n1
            .propose_ast_optimization(AstOptimizationProposal {
                path_id: format!("opt-kernel-{i}"),
                ast_pattern: format!("fn kernel_stage_{i}(x: &[f32]) -> f32 {{ simd_sum_{i}(x) }}"),
                optimization_pass: format!("vector_tile_pass_{i}"),
                speedup_ratio: 1.8 + (i as f64) * 0.4,
                embedding: None,
                partition: if i % 2 == 0 {
                    "gpu_shader".to_string()
                } else {
                    "avx512_cpu".to_string()
                },
                source_node_id: Some("node-1".to_string()),
                timestamp_ms: Some(1_733_100_000 + i),
            })
            .await
            .expect("commit optimization path");
        assert_eq!(receipt.log_index, i);
    }

    // Leader compacts Raft logs and exports a BLAKE3-verified LanceDB snapshot bundle
    let (pruned, bundle) = n1
        .compact_and_snapshot()
        .await
        .expect("compact_and_snapshot");
    assert_eq!(pruned, 6);
    assert!(bundle.verify_integrity());
    assert_eq!(bundle.fragments.len(), 1);
    assert_eq!(bundle.fragments[0].record_count, 6);

    let st1_compacted = n1.status().await;
    assert_eq!(st1_compacted.log_len, 0);
    assert_eq!(st1_compacted.last_included_index, 6);

    // Verify chunk count > 1 with 1024-byte chunking
    {
        let bundle_bytes = serde_json::to_vec(&bundle).unwrap();
        let mut raft1 = n1.raft().lock().await;
        let chunks = raft1
            .build_install_snapshot_chunks_with_bundle(1024, Some(bundle_bytes))
            .unwrap();
        assert!(
            chunks.len() > 2,
            "expected multi-chunk InstallSnapshot transfer, got {} chunks",
            chunks.len()
        );
    }

    // Fresh 4th hardware node (node-4) joins late with empty LanceDB directory
    let n4 = spawn_swarm_node("node-4", &dir4, 1024).await;
    assert_eq!(n4.lancedb().count(), 0);

    // Register node-4 dynamically (simulates partitioned/fresh hardware node rejoining)
    n1.register_peer("node-4", n4.endpoint()).await;
    n4.register_peer("node-1", n1.endpoint()).await;
    n4.register_peer("node-2", n2.endpoint()).await;
    n4.register_peer("node-3", n3.endpoint()).await;
    n2.register_peer("node-4", n4.endpoint()).await;
    n3.register_peer("node-4", n4.endpoint()).await;

    // Verify leader recognizes node-4 requires snapshot installation
    assert!(n1.raft().lock().await.peer_needs_snapshot("node-4"));

    // Leader streams chunked InstallSnapshot over real TCP -> node-4 restores LanceDB atomically
    let matched_idx = n1
        .sync_peer_with_snapshot("node-4")
        .await
        .expect("chunked TCP InstallSnapshot to node-4");
    assert_eq!(matched_idx, 6);
    assert!(!n1.raft().lock().await.peer_needs_snapshot("node-4"));

    let st4 = n4.status().await;
    assert_eq!(st4.commit_index, 6);
    assert_eq!(st4.last_applied, 6);
    assert_eq!(st4.last_included_index, 6);
    assert_eq!(st4.lancedb_record_count, 6);
    assert_eq!(st4.current_leader.as_deref(), Some("node-1"));

    // Verify node-4's replicated Raft state checksum and on-disk LanceDB query match node-1 immediately
    assert_eq!(
        n4.replicated_state().await.compute_checksum(),
        n1.replicated_state().await.compute_checksum()
    );

    let search_q = AstVectorQueryRequest {
        query_text: Some("vector_tile_pass_4 kernel_stage_4 simd_sum_4".to_string()),
        query_vector: None,
        top_k: 3,
        partition: None,
        filter: None,
        metric: Some(DistanceMetric::Cosine),
        hybrid_alpha: Some(0.75),
    };
    let hits_1 = n1.query_ast_vectors(search_q.clone()).await.unwrap();
    let hits_4 = n4.query_ast_vectors(search_q).await.unwrap();
    assert_eq!(hits_1.len(), 3);
    assert_eq!(hits_4.len(), 3);
    assert_eq!(hits_1[0].path_id, "opt-kernel-4");
    assert_eq!(hits_4[0].path_id, "opt-kernel-4");
    assert_eq!(
        hits_1.iter().map(|h| &h.path_id).collect::<Vec<_>>(),
        hits_4.iter().map(|h| &h.path_id).collect::<Vec<_>>()
    );

    // Also reopen node-4's disk directory directly to confirm disk persistence
    let disk_n4 =
        LanceDbVectorEngine::open(dir4.path().join("node-4.lance")).expect("open node-4 disk db");
    assert_eq!(disk_n4.count(), 6);
    assert_eq!(disk_n4.all_records().len(), 6);

    // Propose a 7th AST optimization path AFTER node-4 joined via snapshot -> incremental AppendEntries!
    let receipt7 = n1
        .propose_ast_optimization(AstOptimizationProposal {
            path_id: "opt-kernel-7-post-snapshot".to_string(),
            ast_pattern: "fn post_snapshot_fusion(buf: &mut [f32]) {}".to_string(),
            optimization_pass: "post_snapshot_operator_fusion".to_string(),
            speedup_ratio: 3.75,
            embedding: None,
            partition: "avx512_cpu".to_string(),
            source_node_id: Some("node-1".to_string()),
            timestamp_ms: Some(1_733_100_099),
        })
        .await
        .expect("propose entry 7 after snapshot");
    assert_eq!(receipt7.log_index, 7);

    assert_eq!(n4.status().await.commit_index, 7);
    assert_eq!(n4.status().await.lancedb_record_count, 7);
    assert_eq!(
        n4.replicated_state().await.compute_checksum(),
        n1.replicated_state().await.compute_checksum()
    );

    for node in [n1, n2, n3, n4] {
        node.shutdown().await;
    }
}

#[tokio::test]
async fn test_cognition_mesh_router_lancedb_swarm_bridge_and_tamper_rejection() {
    let dir_a = TempDir::new().expect("tempdir a");
    let dir_b = TempDir::new().expect("tempdir b");

    let swarm_a = spawn_swarm_node("node-a", &dir_a, 4096).await;
    let swarm_b = spawn_swarm_node("node-b", &dir_b, 4096).await;
    wire_cluster_peers(&[Arc::clone(&swarm_a), Arc::clone(&swarm_b)]).await;
    swarm_a.elect_leader().await.expect("elect node-a");

    let router_a = CognitionMeshRouter::new(CognitionMeshConfig {
        node_id: "node-a".to_string(),
        storage_dir: dir_a.path().join("router_a"),
        ..Default::default()
    })
    .expect("create router_a");
    let router_b = CognitionMeshRouter::new(CognitionMeshConfig {
        node_id: "node-b".to_string(),
        storage_dir: dir_b.path().join("router_b"),
        ..Default::default()
    })
    .expect("create router_b");

    router_a.attach_lancedb_swarm(Arc::clone(&swarm_a)).await;
    router_b.attach_lancedb_swarm(Arc::clone(&swarm_b)).await;

    let receipt = router_a
        .sync_ast_optimization_with_lancedb_swarm(
            "router-opt-1",
            "fn matmul_tile(a: &[f32], b: &[f32])",
            "cache_blocked_register_tiling",
            5.25,
            "ast_opt",
        )
        .await
        .expect("sync via CognitionMeshRouter");
    assert_eq!(receipt.log_index, 1);

    let hits_b = router_b
        .query_lancedb_swarm_ast_vectors("cache_blocked_register_tiling matmul_tile", 3, None)
        .await
        .expect("query on router_b");
    assert_eq!(hits_b.len(), 1);
    assert_eq!(hits_b[0].path_id, "router-opt-1");

    // Export snapshot bundle and verify tamper rejection via router_b
    let mut bundle = router_a
        .export_lancedb_swarm_snapshot_bundle()
        .await
        .expect("export snapshot bundle");
    assert!(bundle.verify_integrity());

    bundle.bundle_blake3 = "f".repeat(64);
    assert!(router_b
        .import_lancedb_swarm_snapshot_bundle(&bundle)
        .await
        .is_err());

    swarm_a.shutdown().await;
    swarm_b.shutdown().await;
}
