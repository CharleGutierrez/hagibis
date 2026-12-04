//! Zero-Mock Multi-Node Real TCP Integration Test:
//! Distributed Vector-Cognitive Mesh & Autonomous Self-Healing Circuit Breaker Mesh
//!
//! Verifies over real Tokio TCP sockets (`127.0.0.1:0`) with BLAKE3 + HMAC-SHA256 + Ed25519:
//! 1. Three real TCP mesh nodes (`node-alpha`, `node-beta`, `node-gamma`) electing a Raft Leader
//!    over `TcpConsensusTransport`.
//! 2. Gossip of compressed `Q8` AST vector embeddings (`QuantizedAstEmbedding` + sparse top-k
//!    sketches), empirical `historical_success_rate`, and `build_weight_vector`.
//! 3. `route_error_or_query(...)` routing directly to the expert build node combining highest
//!    cosine similarity + build weight vector and executing a real remote TCP query RPC.
//! 4. Fallback-chain routing resilience when the primary peer disconnects.
//! 5. 3-strike identical AST error trip + sustained RSS memory leak trip -> Quorum endorsement ->
//!    Raft `AutopoieticPatchCommit` + immunity commit -> instantaneous P2P TCP broadcast of signed
//!    `ImmunitySignature` -> downstream peer verification & atomic update of
//!    `preemptive_builder_patches.json` + rejection of tampered signatures.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hgb_mesh::{
    BuilderConfigPatch, CircuitBreakerState, CognitionMeshConfig, CognitionMeshRouter,
    ConsensusCoordinatorConfig, ConsensusMediatedMeshCoordinator, FailureModeKind,
    PeerEndorsement, PreemptiveBuilderPatchStore, QuorumCircuitBreaker,
    RaftRole, TcpCognitionPeerServer, TcpConsensusTransport, TcpMeshServerHandle,
};

struct MeshNodeFixture {
    router: Arc<CognitionMeshRouter>,
    coordinator: Arc<ConsensusMediatedMeshCoordinator>,
    server: TcpMeshServerHandle,
    _tempdir: tempfile::TempDir,
}

async fn spawn_real_tcp_cluster(secret: &[u8]) -> [MeshNodeFixture; 3] {
    let ids = ["node-alpha", "node-beta", "node-gamma"];
    let mut routers = Vec::with_capacity(3);
    let mut servers = Vec::with_capacity(3);
    let mut tempdirs = Vec::with_capacity(3);

    for id in ids {
        let dir = tempfile::tempdir().expect("create tempdir");
        let router = Arc::new(
            CognitionMeshRouter::new(CognitionMeshConfig {
                node_id: id.to_string(),
                bind_addr: "127.0.0.1:0".to_string(),
                vector_dimension: 128,
                sparse_sketch_k: 24,
                shared_hmac_secret: secret.to_vec(),
                storage_dir: dir.path().to_path_buf(),
                request_timeout_ms: 5000,
            })
            .expect("create router"),
        );
        let server = TcpCognitionPeerServer::bind_and_serve(Arc::clone(&router))
            .await
            .expect("bind real TCP server");

        routers.push(router);
        servers.push(server);
        tempdirs.push(dir);
    }

    let mut coords = Vec::with_capacity(3);
    for (idx, id) in ids.iter().enumerate() {
        let peers: Vec<String> = ids
            .iter()
            .filter(|&&p| p != *id)
            .map(|p| p.to_string())
            .collect();
        let coord = Arc::new(ConsensusMediatedMeshCoordinator::new(
            ConsensusCoordinatorConfig {
                node_id: id.to_string(),
                cluster_peers: peers,
                election_timeout_ms: 150,
                heartbeat_interval_ms: 50,
                quorum_timeout_ms: 3000,
            },
        ));
        routers[idx]
            .attach_consensus_coordinator(Arc::clone(&coord))
            .await;
        coords.push(coord);
    }

    // Wire real TCP endpoints and real TcpConsensusTransport across all 3 nodes
    for i in 0..3 {
        for j in 0..3 {
            if i == j {
                continue;
            }
            let peer_id = ids[j];
            let peer_ep = servers[j].endpoint_string();
            routers[i].register_peer_endpoint(peer_id, &peer_ep).await;
            coords[i]
                .register_peer_transport(
                    peer_id,
                    Arc::new(TcpConsensusTransport::new(
                        peer_ep,
                        Arc::clone(&routers[i]),
                    )),
                )
                .await;
        }
    }

    let [d0, d1, d2]: [tempfile::TempDir; 3] = tempdirs.try_into().ok().expect("3 tempdirs");
    let [r0, r1, r2]: [Arc<CognitionMeshRouter>; 3] = routers.try_into().ok().expect("3 routers");
    let [c0, c1, c2]: [Arc<ConsensusMediatedMeshCoordinator>; 3] =
        coords.try_into().ok().expect("3 coords");
    let [s0, s1, s2]: [TcpMeshServerHandle; 3] = servers.try_into().ok().expect("3 servers");

    [
        MeshNodeFixture {
            router: r0,
            coordinator: c0,
            server: s0,
            _tempdir: d0,
        },
        MeshNodeFixture {
            router: r1,
            coordinator: c1,
            server: s1,
            _tempdir: d1,
        },
        MeshNodeFixture {
            router: r2,
            coordinator: c2,
            server: s2,
            _tempdir: d2,
        },
    ]
}

#[tokio::test]
async fn test_three_node_tcp_cognition_routing_and_immunity_propagation() {
    let secret = b"hagibis-real-tcp-cognition-immunity-key-32b";
    let [alpha, beta, gamma] = spawn_real_tcp_cluster(secret).await;

    // 1. Elect node-alpha as Raft Leader over real Tokio TCP sockets
    let won = alpha
        .coordinator
        .trigger_election()
        .await
        .expect("TCP Raft election");
    assert!(won, "node-alpha must win Raft leadership over TCP");
    assert_eq!(alpha.coordinator.role().await, RaftRole::Leader);
    assert_eq!(
        beta.coordinator.current_leader().await.as_deref(),
        Some("node-alpha")
    );
    assert_eq!(
        gamma.coordinator.current_leader().await.as_deref(),
        Some("node-alpha")
    );

    // 2. Populate node-beta as expert build node for Rust AST / borrow-checker compilation fixes
    beta.router
        .register_codebase_module(
            "crates/hgb-compiler/src/ast_neural_rewriter.rs",
            "hgb-compiler",
            "pub struct AstNeuralRewriter { pub fn rewrite_borrow_lifetime<'a>(ast_ctx: &'a mut BorrowGraph, span: Span) -> Result<PatchedAst> {} }",
        )
        .await
        .expect("register expert module on beta");
    beta.router
        .record_historical_fix(
            "fix-e0502-ast-borrow-01",
            "b3_fp_e0502_ast_rewriter",
            "E0502",
            "crates/hgb-compiler/src/ast_neural_rewriter.rs",
            "Split immutable BorrowGraph query scope before mutable AST rewrite pass in rewrite_borrow_lifetime",
            "b3_diff_e0502_split_scope",
            true,
            240_000,
        )
        .await
        .expect("record fix 1 on beta");
    beta.router
        .record_historical_fix(
            "fix-e0502-ast-borrow-02",
            "b3_fp_e0502_span_scope",
            "E0502",
            "crates/hgb-compiler/src/ast_neural_rewriter.rs",
            "Clone Span descriptor before mutable BorrowGraph mutation",
            "b3_diff_e0502_clone_span",
            true,
            180_000,
        )
        .await
        .expect("record fix 2 on beta");

    // Populate node-gamma with unrelated WASM runtime code and lower historical success rate
    gamma
        .router
        .register_codebase_module(
            "crates/hgb-wasm-kernel/src/spsc_ring_buffer.rs",
            "hgb-wasm-kernel",
            "pub struct SpscRingBuffer { pub fn push_ring_slot(ring_fd: i32, payload: &[u8]) -> usize {} }",
        )
        .await
        .expect("register unrelated module on gamma");
    gamma
        .router
        .record_historical_fix(
            "fix-wasm-01",
            "b3_fp_wasm_ring",
            "E0425",
            "crates/hgb-wasm-kernel/src/spsc_ring_buffer.rs",
            "Bind ring_fd descriptor constant",
            "b3_diff_wasm_01",
            true,
            25_000,
        )
        .await
        .unwrap();
    for i in 0..3 {
        gamma
            .router
            .record_historical_fix(
                format!("fix-wasm-fail-{i}"),
                format!("fp_wasm_fail_{i}"),
                "E0308",
                "crates/hgb-wasm-kernel/src/spsc_ring_buffer.rs",
                "Failed type coercion attempt",
                format!("diff_fail_{i}"),
                false,
                0,
            )
            .await
            .unwrap();
    }

    // Verify LanceDB .vec/.col files were persisted on beta
    let beta_shard_dir = beta
        ._tempdir
        .path()
        .join("shards")
        .join("cognition_node-beta");
    assert!(beta_shard_dir.join("fragment_0001.vec").exists());
    assert!(beta_shard_dir.join("fragment_0001.col").exists());

    // 3. Exchange compressed Q8 AST vector advertisements via real TCP gossip
    let ad_beta = alpha
        .router
        .gossip_with_peer_endpoint(&beta.server.endpoint_string())
        .await
        .expect("gossip alpha<->beta");
    let ad_gamma = alpha
        .router
        .gossip_with_peer_endpoint(&gamma.server.endpoint_string())
        .await
        .expect("gossip alpha<->gamma");
    let _ = beta
        .router
        .gossip_with_peer_endpoint(&gamma.server.endpoint_string())
        .await
        .expect("gossip beta<->gamma");

    assert_eq!(ad_beta.node_id, "node-beta");
    assert!((ad_beta.historical_success_rate - 1.0).abs() < 1e-4);
    assert!(ad_beta.module_sketches[0].sparse_embedding.is_sketch_only());
    assert_eq!(ad_gamma.node_id, "node-gamma");
    assert!((ad_gamma.historical_success_rate - 0.25).abs() < 1e-4);

    // 4. Semantic routing query arrives on node-alpha -> must route to node-beta over real TCP!
    let decision = alpha
        .router
        .route_error_or_query(
            "error[E0502]: cannot borrow `*ast_ctx` as mutable because `BorrowGraph` is also borrowed as immutable in rewrite_borrow_lifetime",
            Some("pub fn rewrite_borrow_lifetime<'a>(ast_ctx: &'a mut BorrowGraph, span: Span) -> Result<PatchedAst> {}"),
            Some("hgb-compiler"),
            3,
        )
        .await
        .expect("route_error_or_query must succeed");

    assert!(decision.remote_executed, "Must execute remote TCP RPC");
    assert_eq!(decision.selected_peer, "node-beta");
    assert_eq!(
        decision.selected_endpoint.as_deref(),
        Some(beta.server.endpoint_string().as_str())
    );
    assert!(decision.similarity_score > 0.25);
    assert_eq!(decision.estimated_cycle_savings, 240_000);
    assert!(decision.fallback_chain.contains(&"node-gamma".to_string()));
    assert!(!decision.remote_matches.is_empty());
    assert_eq!(decision.remote_matches[0].error_code, "E0502");

    // 5. Trip QuorumCircuitBreaker on Follower node-gamma (3 consecutive identical AST errors)
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut gamma_breaker = QuorumCircuitBreaker::new(
        "node-gamma",
        "hgb-experimental-jit",
        vec!["node-alpha".to_string(), "node-beta".to_string()],
    );
    let endorsements = vec![
        PeerEndorsement::new("node-alpha", true, "Confirmed 3x identical AST E0308 loop"),
        PeerEndorsement::new("node-beta", true, "Confirmed 3x identical AST E0308 loop"),
    ];

    for strike in 1..=3 {
        let (state, _, tripped) = gamma_breaker.record_ast_error_with_endorsements(
            "b3_ast_fp_jit_e0308",
            &endorsements,
            now_ms + strike,
        );
        if strike < 3 {
            assert!(!tripped);
        } else {
            assert!(tripped);
            assert_eq!(state, CircuitBreakerState::PermTripped);
        }
    }

    // Construct signed ImmunitySignature with BuilderConfigPatch on node-gamma
    let mut env_overrides = BTreeMap::new();
    env_overrides.insert("CARGO_INCREMENTAL".to_string(), "0".to_string());
    let patch = BuilderConfigPatch {
        rustflags_add: vec!["-C codegen-units=1".to_string()],
        feature_flags_disable: vec!["experimental-avx512-jit".to_string()],
        codegen_units_override: Some(1),
        env_overrides,
        quarantine_targets: vec!["hgb-experimental-jit".to_string()],
    };

    let immunity = gamma
        .router
        .sign_immunity_signature(
            FailureModeKind::CompilationError,
            "b3_ast_fp_jit_e0308",
            "b3_remediation_diff_jit_01",
            "hgb-experimental-jit",
            patch,
        )
        .expect("sign ImmunitySignature");
    let immunity_id = immunity.immunity_id.clone();

    // Propagate from Follower node-gamma -> TCP forward to Raft Leader node-alpha -> Raft quorum commit -> P2P TCP broadcast to all peers!
    let report = gamma
        .router
        .trip_and_propagate_immunity(
            immunity.clone(),
            &endorsements,
            CircuitBreakerState::PermTripped,
        )
        .await
        .expect("trip_and_propagate_immunity must succeed");

    assert!(report.quorum_accepted);
    assert!(report.raft_commit_index.is_some());
    assert!(report.local_patch_store_updated);
    assert!(report.acknowledged_peers.contains(&"node-alpha".to_string()));
    assert!(report.acknowledged_peers.contains(&"node-beta".to_string()));
    assert!(report.failed_peers.is_empty());

    // 6. Verify downstream peer (node-beta) verified signature, persisted preemptive_builder_patches.json,
    //    and preemptively avoids the failing build configuration!
    let beta_patches_file = beta.router.immunity_store().patches_file_path();
    let beta_ledger_file = beta.router.immunity_store().ledger_file_path();
    assert!(beta_patches_file.exists(), "preemptive_builder_patches.json must exist on peer");
    assert!(beta_ledger_file.exists(), "immunity_ledger.json must exist on peer");

    // Re-open PreemptiveBuilderPatchStore from disk to verify atomic disk persistence
    let reopened_store = PreemptiveBuilderPatchStore::open_or_create(
        beta_patches_file.parent().unwrap(),
    )
    .expect("reopen patch store from disk");

    let avoided = reopened_store.should_avoid_build_config(
        "hgb-experimental-jit",
        "-C opt-level=3",
        &["experimental-avx512-jit".to_string()],
    );
    let avoided_sig = avoided.expect("downstream peer must preemptively block failing config");
    assert_eq!(avoided_sig.immunity_id, immunity_id);
    avoided_sig
        .verify(secret, Some(&gamma.router.identity().public_key()))
        .expect("persisted ImmunitySignature must verify against issuer pubkey");

    let merged_patch = reopened_store.merged_patch_for_target("hgb-experimental-jit");
    assert_eq!(merged_patch.codegen_units_override, Some(1));
    assert_eq!(
        merged_patch.env_overrides.get("CARGO_INCREMENTAL").map(String::as_str),
        Some("0")
    );
    assert!(merged_patch
        .feature_flags_disable
        .contains(&"experimental-avx512-jit".to_string()));

    // Verify Raft consensus replicated AutopoieticPatchInfo & ImmunitySignature across ALL 3 nodes!
    for node in [&alpha, &beta, &gamma] {
        let committed_patch = node
            .coordinator
            .get_autopoietic_patch(&immunity_id)
            .await
            .expect("Raft AutopoieticPatchInfo must replicate");
        assert_eq!(committed_patch.target_component, "hgb-experimental-jit");

        let committed_imm = node
            .coordinator
            .get_committed_immunity(&immunity_id)
            .await
            .expect("Raft ImmunitySignature must replicate");
        assert_eq!(committed_imm.blake3_digest, immunity.blake3_digest);
    }

    // 7. Verify tampered ImmunitySignature is rejected by downstream peers and Raft coordinator
    let mut tampered = immunity.clone();
    tampered.builder_patch.codegen_units_override = Some(64);
    assert!(tampered.verify(secret, None).is_err());
    assert!(beta
        .router
        .immunity_store()
        .record_verified_immunity(&tampered, secret, None)
        .is_err());

    // 8. Verify fallback-chain routing over real TCP when primary node-beta shuts down!
    let beta_ep = beta.server.endpoint_string();
    beta.server.shutdown().await;
    let fallback_decision = alpha
        .router
        .route_error_or_query(
            "error[E0502]: cannot borrow BorrowGraph in rewrite_borrow_lifetime",
            Some("ast_neural_rewriter"),
            Some("hgb-compiler"),
            2,
        )
        .await
        .expect("fallback route_error_or_query must still succeed via node-gamma");
    assert!(fallback_decision.remote_executed);
    assert_eq!(fallback_decision.selected_peer, "node-gamma");
    assert_ne!(fallback_decision.selected_endpoint.as_deref(), Some(beta_ep.as_str()));

    alpha.server.shutdown().await;
    gamma.server.shutdown().await;
}

#[tokio::test]
async fn test_sustained_rss_leak_immunity_propagation_over_tcp() {
    let secret = b"hagibis-rss-leak-immunity-secret-32b";
    let [alpha, beta, gamma] = spawn_real_tcp_cluster(secret).await;
    assert!(alpha.coordinator.trigger_election().await.unwrap());

    let mut rss_breaker = QuorumCircuitBreaker::new(
        "node-beta",
        "hgb-vector-cache",
        vec!["node-alpha".to_string(), "node-gamma".to_string()],
    )
    .with_rss_leak_threshold_bytes(32 * 1024 * 1024);

    let base = 256 * 1024 * 1024;
    let endorsements = vec![
        PeerEndorsement::new("node-alpha", true, "RSS growth confirmed"),
        PeerEndorsement::new("node-gamma", true, "RSS growth confirmed"),
    ];

    let (_, _, t1) = rss_breaker.record_rss_sample_with_endorsements(base + 40 * 1024 * 1024, base, &endorsements, 1000);
    let (_, _, t2) = rss_breaker.record_rss_sample_with_endorsements(base + 56 * 1024 * 1024, base, &endorsements, 2000);
    let (st3, _, t3) = rss_breaker.record_rss_sample_with_endorsements(base + 72 * 1024 * 1024, base, &endorsements, 3000);
    assert!(!t1 && !t2 && t3);
    assert_eq!(st3, CircuitBreakerState::GlobalOpen);

    let mut env = BTreeMap::new();
    env.insert("HGB_MMAP_ARENA_CAP_MB".to_string(), "512".to_string());
    let immunity = beta
        .router
        .sign_immunity_signature(
            FailureModeKind::MemoryLeak,
            "b3_rss_callsite_arena_alloc_0x4f20",
            "b3_diff_cap_arena_512mb",
            "hgb-vector-cache",
            BuilderConfigPatch {
                env_overrides: env,
                quarantine_targets: vec!["hgb-vector-cache".to_string()],
                ..Default::default()
            },
        )
        .unwrap();

    let report = beta
        .router
        .trip_and_propagate_immunity(
            immunity.clone(),
            &endorsements,
            CircuitBreakerState::GlobalOpen,
        )
        .await
        .unwrap();
    assert!(report.quorum_accepted);
    assert!(report.acknowledged_peers.contains(&"node-alpha".to_string()));
    assert!(report.acknowledged_peers.contains(&"node-gamma".to_string()));

    let gamma_patch = gamma
        .router
        .immunity_store()
        .merged_patch_for_target("hgb-vector-cache");
    assert_eq!(
        gamma_patch.env_overrides.get("HGB_MMAP_ARENA_CAP_MB").map(String::as_str),
        Some("512")
    );

    alpha.server.shutdown().await;
    beta.server.shutdown().await;
    gamma.server.shutdown().await;
}
