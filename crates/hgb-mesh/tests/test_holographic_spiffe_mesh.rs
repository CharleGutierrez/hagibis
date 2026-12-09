use std::collections::HashMap;
use std::sync::Arc;

use hgb_mesh::holographic_spiffe_mesh::{
    HolographicMeshCluster, MeshAgentMember, OffloadComputeRequest, PeerLivenessState,
    PeerRuntimeKind, SpiffeTrustAuthority, DEFAULT_SPIFFE_TRUST_DOMAIN,
};
use hgb_storage::hdv_memory::{HyperVector, DEFAULT_HDV_WORDS};

#[test]
fn test_spiffe_mtls_gossip_quorum_offload_and_arrow_flatbuf_hdv_sync() {
    let now_ms = 1_770_000_000_000_u64;
    let authority = Arc::new(SpiffeTrustAuthority::new(
        DEFAULT_SPIFFE_TRUST_DOMAIN,
        "test-root-ca",
    ));

    let (svid_a, key_a) = authority
        .issue_svid("prod", "node-alpha", now_ms, 60_000)
        .expect("issue alpha SVID");
    let (svid_b, key_b) = authority
        .issue_svid("prod", "node-beta", now_ms, 60_000)
        .expect("issue beta SVID");
    let (svid_c, key_c) = authority
        .issue_svid("prod", "node-gamma", now_ms, 60_000)
        .expect("issue gamma SVID");

    // 1. Mutual TLS handshake succeeds for valid SVIDs
    let receipt = authority
        .perform_mutual_tls_handshake(&svid_a, &svid_b, &key_a, &key_b, b"nonce-42", now_ms + 100)
        .expect("mTLS handshake should succeed");
    assert!(receipt.verified);
    assert_eq!(receipt.session_key_blake3.len(), 64);

    // 2. Populating cluster peers, failure detector & quorum consensus
    let cluster_b =
        HolographicMeshCluster::new("node-beta", authority.clone(), DEFAULT_HDV_WORDS);

    cluster_b
        .upsert_peer_heartbeat(
            MeshAgentMember {
                node_id: "node-alpha".to_string(),
                spiffe_id: svid_a.spiffe_id.clone(),
                endpoint: "10.0.1.10:8085".to_string(),
                runtime_kind: PeerRuntimeKind::WasmComponent,
                idle_cpu_pct: 40.0,
                idle_npu_pct: 25.0,
                available_ram_mb: 2048,
                heartbeat_seq: 1,
                last_heartbeat_ms: now_ms,
                liveness: PeerLivenessState::Alive,
            },
            svid_a.clone(),
            now_ms,
        )
        .unwrap();

    cluster_b
        .upsert_peer_heartbeat(
            MeshAgentMember {
                node_id: "node-gamma".to_string(),
                spiffe_id: svid_c.spiffe_id.clone(),
                endpoint: "10.0.1.12:8085".to_string(),
                runtime_kind: PeerRuntimeKind::FirecrackerMicroVm,
                idle_cpu_pct: 92.0,
                idle_npu_pct: 88.0,
                available_ram_mb: 8192,
                heartbeat_seq: 1,
                last_heartbeat_ms: now_ms,
                liveness: PeerLivenessState::Alive,
            },
            svid_c.clone(),
            now_ms,
        )
        .unwrap();

    // Commit cluster state with quorum
    let consensus = cluster_b
        .commit_quorum_state(
            "prop-epoch-7",
            "model/active",
            "qwen3-npu-q4",
            &["node-beta".to_string(), "node-gamma".to_string()],
        )
        .unwrap();
    assert!(consensus.committed);
    assert_eq!(
        cluster_b.get_committed_state("model/active").as_deref(),
        Some("qwen3-npu-q4")
    );

    // 3. Automated idle-node offload selects high-headroom Firecracker node-gamma
    let mut keys = HashMap::new();
    keys.insert("node-alpha".to_string(), key_a.clone());
    keys.insert("node-gamma".to_string(), key_c.clone());

    let offload = cluster_b
        .plan_idle_node_offload(
            &OffloadComputeRequest {
                job_id: "ast-compile-99".to_string(),
                requester_spiffe_id: svid_a.spiffe_id.clone(),
                task_kind: "ast_compile".to_string(),
                preferred_runtime: Some(PeerRuntimeKind::FirecrackerMicroVm),
                min_ram_mb: 4096,
            },
            &svid_a,
            &key_a,
            &keys,
            now_ms + 200,
        )
        .expect("offload plan should pick node-gamma");
    assert_eq!(offload.target_node_id, "node-gamma");
    assert_eq!(offload.offload_driver, "scripts/microvm-orchestrator.sh");

    // 4. Arrow + FlatBuffers P2P tensor sync from node-alpha into node-beta's HDV memory
    let cluster_a =
        HolographicMeshCluster::new("node-alpha", authority.clone(), DEFAULT_HDV_WORDS);
    let embedding = vec![0.25_f32, -0.5, 1.0, 0.75, -0.125, 0.5, 0.375, -0.25];
    let packet = cluster_a
        .encode_holographic_sync_packet(
            "node-alpha",
            &svid_a,
            &key_a,
            "hot_loop_unroll_v1",
            "crates/hgb-core/src/hot.rs",
            &embedding,
            7,
            1_770_000_000_500_000_000,
        )
        .expect("encode sync packet");

    let ingest_rcpt = cluster_b
        .ingest_holographic_sync_packet(&packet, now_ms + 250)
        .expect("ingest synced tensor into local HDV");
    assert!(ingest_rcpt.hdv_stored);
    assert_eq!(ingest_rcpt.vector_dim, 8);
    assert!((ingest_rcpt.flatbuf_sum - 2.0).abs() < 1e-4);

    let query_hv = HyperVector::from_f32_embedding(&embedding, DEFAULT_HDV_WORDS).unwrap();
    let hits = cluster_b.hdv_memory().query(&query_hv, 1).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].key, "hot_loop_unroll_v1");

    // 5. Revocation immediately blocks SVID verification & mTLS handshake
    authority.revoke_spiffe_id(&svid_c.spiffe_id).unwrap();
    assert!(authority.verify_svid(&svid_c, now_ms + 300).is_err());

    // 6. Failure detector transitions idle node-alpha -> Suspect -> Dead
    let transitions = cluster_b
        .tick_failure_detector(now_ms + 15_000, 5_000, 12_000)
        .unwrap();
    assert!(transitions
        .iter()
        .any(|(id, st)| id == "node-alpha" && *st == PeerLivenessState::Dead));
}
