//! Zero-mock integration tests for Federated Learning Differential Privacy (DP) &
//! Bonawitz Pairwise+Shamir SMPC over `GF(2^61 - 1)` in `hgb-mesh`.

use tempfile::tempdir;

use hgb_mesh::agent_reach::NodeTelemetryState;
use hgb_mesh::federated_privacy::{
    calibrate_gaussian_sigma, calibrate_laplace_scale, convert_rdp_to_dp,
    decode_fixed_point_vec, encode_fixed_point_vec, gaussian_rdp_order, gf_add, gf_inv, gf_mul,
    gf_sub, l2_clip_vector, l2_norm, privatize_telemetry_and_weights_for_mesh,
    shamir_reconstruct, shamir_split, sample_gaussian_noise_vec, FederatedPrivacyError,
    GaussianMechanism, LaplaceMechanism, MaskedSubmission, PrivacyBudgetExhausted,
    RdpPrivacyAccountant, SmpcParticipantState, SmpcRoundConfig, SmpcRoundCoordinator,
    FIXED_POINT_SCALE, MERSENNE_P,
};
use hgb_mesh::grpc_raft_vector_stream::{proto, GrpcRaftVectorConfig, GrpcRaftVectorNode};
use hgb_mesh::secure_transport::NodeIdentity;

#[test]
fn test_dp_clipping_calibrated_mechanisms_and_rdp_budget_exhaustion() {
    // 1. Strict L2 sensitivity norm clipping
    let raw = vec![3.0, 4.0, 12.0]; // L2 norm = 13.0
    let clipped = l2_clip_vector(&raw, 1.3);
    assert!((l2_norm(&clipped) - 1.3).abs() < 1e-12);
    assert!((clipped[0] - 0.3).abs() < 1e-12);
    assert!((clipped[1] - 0.4).abs() < 1e-12);
    assert!((clipped[2] - 1.2).abs() < 1e-12);

    // 2. Analytic Gaussian noise calibration check over CSPRNG draws
    let sensitivity = 1.0;
    let eps = 1.0;
    let delta = 1e-5;
    let expected_sigma = calibrate_gaussian_sigma(sensitivity, eps, delta).unwrap();
    let samples = sample_gaussian_noise_vec(4096, expected_sigma).unwrap();
    let mean = samples.iter().sum::<f64>() / samples.len() as f64;
    let var = samples.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / samples.len() as f64;
    let emp_sigma = var.sqrt();
    assert!(
        mean.abs() < 0.35,
        "Gaussian noise mean should center near 0, got {}",
        mean
    );
    assert!(
        (emp_sigma - expected_sigma).abs() / expected_sigma < 0.12,
        "Empirical sigma {} should match analytical sigma {}",
        emp_sigma,
        expected_sigma
    );

    // Laplace calibration check
    let b = calibrate_laplace_scale(1.0, 0.5).unwrap();
    assert!((b - 2.0).abs() < 1e-12);
    let lap = LaplaceMechanism::new(1.0, 0.5).unwrap();
    let lap_out = lap.perturb_vector(&[0.5, -0.5, 0.0, 0.1]).unwrap();
    assert_eq!(lap_out.len(), 4);

    // 3. RDP Moments Accountant composition & hard budget ceiling rejection
    let mech = GaussianMechanism::from_sigma(1.0, 6.0, 1e-5).unwrap();
    let mut acct = RdpPrivacyAccountant::new(2.5, 1e-5).unwrap();
    let mut prev_eps = 0.0;
    let mut completed = 0usize;
    let mut exhausted = false;
    for _ in 0..32 {
        match mech.perturb_and_account(&[0.5, 0.5, 0.5, 0.5], &mut acct, 1.0) {
            Ok((_v, eps_now)) => {
                assert!(eps_now >= prev_eps);
                prev_eps = eps_now;
                completed += 1;
            }
            Err(FederatedPrivacyError::PrivacyBudgetExhausted { .. }) => {
                exhausted = true;
                break;
            }
            Err(other) => panic!("Unexpected error: {:?}", other),
        }
    }
    assert!(completed >= 1, "Expected at least 1 DP step within budget");
    assert!(exhausted, "Expected RdpPrivacyAccountant to enforce hard budget limit");
    assert!(acct.current_epsilon() <= 2.5);
    assert!(matches!(
        acct.record_gaussian_step(1.0, 6.0, 1.0),
        Err(FederatedPrivacyError::PrivacyBudgetExhausted { .. })
    ));

    // Verify RDP conversion sanity directly
    let step_rdp = gaussian_rdp_order(8, 1.0, 6.0, 1.0).unwrap();
    assert!(step_rdp > 0.0);
    let (_, conv_eps) = convert_rdp_to_dp(&[8], &[step_rdp], 1e-5).unwrap();
    assert!(conv_eps > 0.0 && conv_eps < 5.0);
}

#[test]
fn test_gf_mersenne_arithmetic_and_shamir_t_of_n_threshold() {
    let a = MERSENNE_P - 12345;
    let b = 67890;
    let sum = gf_add(a, b);
    assert_eq!(gf_sub(sum, b), a);

    let inv_b = gf_inv(b).unwrap();
    assert_eq!(gf_mul(b, inv_b), 1);

    // Fixed-point precision check for signed floats
    let orig = vec![-12.345678, 0.0, 98.765432, -0.0005];
    let enc = encode_fixed_point_vec(&orig, FIXED_POINT_SCALE).unwrap();
    let dec = decode_fixed_point_vec(&enc, FIXED_POINT_SCALE);
    for (o, d) in orig.iter().zip(dec.iter()) {
        assert!((o - d).abs() < 1e-5, "o={} d={}", o, d);
    }

    // 3-of-5 Shamir secret sharing over GF(2^61-1)
    let secret = 1_234_567_890_123_456_789u64;
    let shares = shamir_split(secret, 3, 5).unwrap();
    assert_eq!(shares.len(), 5);
    // Exact reconstruction from any 3 shares
    assert_eq!(shamir_reconstruct(&shares[1..4]).unwrap(), secret);
    assert_eq!(
        shamir_reconstruct(&[shares[0].clone(), shares[2].clone(), shares[4].clone()]).unwrap(),
        secret
    );
    // Strict failure with fewer than threshold (2 < 3)
    assert!(matches!(
        shamir_reconstruct(&shares[..2]),
        Err(FederatedPrivacyError::InsufficientShares { .. })
    ));
}

#[test]
fn test_bonawitz_smpc_4node_round_dropout_recovery_and_security_gates() {
    let nodes = vec![
        "node-a".to_string(),
        "node-b".to_string(),
        "node-c".to_string(),
        "node-d".to_string(),
    ];
    let dim = 6usize;
    let cfg = SmpcRoundConfig::new("round-2026-01", dim, 3, nodes.clone()).unwrap();

    let ids: Vec<NodeIdentity> = (0..4).map(|_| NodeIdentity::generate()).collect();
    let mut parts: Vec<SmpcParticipantState> = nodes
        .iter()
        .enumerate()
        .map(|(i, name)| SmpcParticipantState::new(name, ids[i].clone(), cfg.clone()).unwrap())
        .collect();

    // Pin all peer public keys
    for i in 0..4 {
        for j in 0..4 {
            parts[i].register_peer_pubkey(&nodes[j], ids[j].public_key());
        }
    }

    // Phase 1: key & Shamir share distribution
    let dists: Vec<_> = parts.iter_mut().map(|p| p.generate_round_keys().unwrap()).collect();
    for dist in &dists {
        for offer in &dist.pairwise_offers {
            let dst_idx = cfg.participant_index(&offer.to_node).unwrap();
            parts[dst_idx].receive_pairwise_offer(offer).unwrap();
        }
        for env in dist
            .self_share_envelopes
            .iter()
            .chain(dist.pairwise_share_envelopes.iter())
        {
            let dst_idx = cfg.participant_index(&env.recipient_node).unwrap();
            parts[dst_idx].receive_seed_share(env).unwrap();
        }
    }

    // Phase 2: DP + SMPC masking (nodes 0, 1, 2 submit; node 3 ("node-d") DROPS OUT!)
    let raw_inputs = vec![
        vec![0.4, -0.2, 0.3, 0.1, -0.5, 0.2],
        vec![-0.1, 0.6, 0.2, -0.3, 0.4, 0.1],
        vec![0.3, 0.1, -0.4, 0.5, 0.2, -0.3],
        vec![9.9, 9.9, 9.9, 9.9, 9.9, 9.9], // dropped node should NEVER enter aggregate!
    ];
    let mech = GaussianMechanism::new(2.0, 4.0, 1e-5).unwrap();
    let mut dp_vectors = Vec::new();
    let mut submissions = Vec::new();

    for i in 0..3 {
        let mut acct = RdpPrivacyAccountant::new(10.0, 1e-5).unwrap();
        let (dp_vec, eps) = mech.perturb_and_account(&raw_inputs[i], &mut acct, 1.0).unwrap();
        let sub = parts[i]
            .submit_dp_perturbed_vector(&dp_vec, eps, acct.target_delta(), (i + 1) as u64)
            .unwrap();
        // Verify binary HGBP wire roundtrip preserves signature cleanly!
        let bin = sub.to_binary();
        let decoded = MaskedSubmission::from_binary(&bin).unwrap();
        assert_eq!(decoded, sub);

        // Verify masked values do NOT trivially reveal plaintext DP values!
        let plain_fp = encode_fixed_point_vec(&dp_vec, FIXED_POINT_SCALE).unwrap();
        assert_ne!(decoded.masked_values, plain_fp);

        dp_vectors.push(dp_vec);
        submissions.push(decoded);
    }

    let mut coord = SmpcRoundCoordinator::new(cfg.clone());
    for (i, n) in nodes.iter().enumerate() {
        coord.register_peer_pubkey(n, ids[i].public_key());
    }
    for sub in submissions {
        coord.submit_masked_vector(sub).unwrap();
    }

    // Tampered submission signature must fail strictly
    let mut bad_sub = parts[0]
        .submit_dp_perturbed_vector(&dp_vectors[0], 1.0, 1e-5, 99)
        .unwrap();
    bad_sub.masked_values[0] = gf_add(bad_sub.masked_values[0], 1);
    assert!(bad_sub.verify_signature(Some(&ids[0].public_key())).is_err());

    // Phase 3: Surviving 3 nodes (>= threshold 3) release unmasking shares
    let active = coord.active_submitters();
    assert_eq!(active, vec!["node-a", "node-b", "node-c"]);
    for p in parts.iter_mut().take(3) {
        let rel = p.generate_unmask_shares(&active).unwrap();
        coord.submit_unmask_shares(&rel).unwrap();
    }

    // Phase 3b: Non-equivocation gate blocks requesting conflicting shares for node-d!
    assert!(matches!(
        parts[0].generate_unmask_shares(&nodes),
        Err(FederatedPrivacyError::EquivocationDetected { .. })
    ));

    let agg = coord.finalize_aggregate().unwrap();
    assert_eq!(agg.dropped_participants, vec!["node-d"]);
    assert_eq!(agg.reconstructed_pairwise_pairs.len(), 3);

    // Aggregate MUST equal exact sum of the 3 surviving nodes' DP-perturbed clipped vectors!
    for k in 0..dim {
        let expected = dp_vectors[0][k] + dp_vectors[1][k] + dp_vectors[2][k];
        assert!(
            (agg.aggregate_sum[k] - expected).abs() < 1e-4,
            "dim {} mismatch: got {} vs expected {}",
            k,
            agg.aggregate_sum[k],
            expected
        );
    }
}

#[tokio::test]
async fn test_mesh_grpc_raft_node_privatize_telemetry_bundle() {
    let dir = tempdir().unwrap();
    let mut cfg = GrpcRaftVectorConfig::default();
    cfg.node_id = "privacy-grpc-node".to_string();
    cfg.bind_addr = "127.0.0.1:0".to_string();
    cfg.lancedb_dir = dir.path().join("lance");
    let node = GrpcRaftVectorNode::start(cfg).await.unwrap();
    let _ = node.elect_leader().await;

    let mech = GaussianMechanism::new(8.0, 2.0, 1e-5).unwrap();
    let mut acct = RdpPrivacyAccountant::new(5.0, 1e-5).unwrap();
    let telem = NodeTelemetryState {
        cpu_cores: 4,
        free_ram_mb: 2048,
        thermal_c: 58.5,
        current_load: 1.15,
        active_tasks: 2,
        max_concurrent_tasks: 8,
    };
    let payload = proto::AstVectorPayload {
        path_id: "ast-hotpath-1".to_string(),
        ast_pattern: "fn f()".to_string(),
        optimization_pass: "pgo-inline".to_string(),
        speedup_ratio: 1.35,
        embedding: vec![0.1, 0.2, 0.3, 0.4],
        partition: "default".to_string(),
        source_node_id: "privacy-grpc-node".to_string(),
        timestamp_ms: 1_700_000_000,
    };

    let bundle = privatize_telemetry_and_weights_for_mesh(
        &node,
        Some(&telem),
        Some(&payload),
        &[0.5, -0.5],
        &mech,
        &mut acct,
        1.0,
    )
    .await
    .unwrap();
    bundle.verify_signature(Some(&node.public_key())).unwrap();
    assert!(bundle.into_ast_proposal().is_some());
    assert!(acct.current_epsilon() > 0.0);
}
