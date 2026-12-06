use std::fs;
use std::path::Path;

use ed25519_dalek::SigningKey;
use tempfile::tempdir;

use hgb_autopoietic::{
    blake3_hex, load_compaction_script_transitions, verify_compaction_script_chain,
    verify_merkle_proof, AstPatcher, AutopoieticMutationKind, AutopoieticProvenanceEngine,
    CompactionScriptTransitionEntry, HysteresisCircuitState, LoopDecision,
    PidAdaptiveHysteresisLoop, PidHysteresisConfig, StateProvenanceError,
    TelemetryHealthObservation, TelemetryTripCriteria, GENESIS_TRANSITION_HASH,
};

const INITIAL_ROUTER_SOURCE: &str = r#"
pub fn route_tokens(scores: &[i32]) -> i32 {
    let mut acc = 0;
    for s in scores {
        acc += *s;
    }
    acc
}
"#;

const OPTIMIZED_ROUTER_FN: &str = r#"
pub fn route_tokens(scores: &[i32]) -> i32 {
    scores.iter().copied().sum()
}
"#;

const ROGUE_ROUTER_FN: &str = r#"
pub fn route_tokens(scores: &[i32]) -> i32 {
    let mut waste = Vec::new();
    for s in scores {
        waste.push(*s * 3);
    }
    waste.into_iter().sum()
}
"#;

#[test]
fn test_chained_compiler_compaction_and_neural_weight_provenance() {
    let temp = tempdir().unwrap();
    let code_path = temp.path().join("src/router.rs");
    let shard_path = temp.path().join(".hgb/semantic_memory.lance/data/shard_0001.vec");
    let weights_path = temp.path().join("models/npu_router_q4.bin");

    fs::create_dir_all(code_path.parent().unwrap()).unwrap();
    fs::create_dir_all(shard_path.parent().unwrap()).unwrap();
    fs::create_dir_all(weights_path.parent().unwrap()).unwrap();
    fs::write(&code_path, INITIAL_ROUTER_SOURCE).unwrap();

    let pre_shard_bytes = vec![0xAAu8; 512];
    let post_shard_bytes = vec![0x55u8; 192];
    fs::write(&shard_path, &pre_shard_bytes).unwrap();

    // Non-UTF-8 quantized binary weight tensor payload
    let pre_weights: Vec<u8> = (0..256u16).map(|i| ((i * 13 + 7) & 0xFF) as u8).collect();
    let post_weights: Vec<u8> = (0..256u16).map(|i| ((i * 29 + 193) & 0xFF) as u8).collect();
    fs::write(&weights_path, &pre_weights).unwrap();

    let engine = AutopoieticProvenanceEngine::new(temp.path()).unwrap();

    // 1. CompilerSelfHeal via AstPatcher provenance hook
    let patched = AstPatcher::apply_patch_with_provenance(
        &engine,
        &code_path,
        "route_tokens",
        OPTIMIZED_ROUTER_FN,
        "hgb-npu-router",
        "EliminateClone",
        true,
    )
    .unwrap();
    let p1 = patched.proof;
    assert_eq!(p1.sequence_id, 1);
    assert_eq!(p1.prev_transition_hash, GENESIS_TRANSITION_HASH);
    assert_eq!(p1.merkle_leaf_index, 0);
    assert!(p1.circuit_safe_checkpoint);
    assert!(!p1.rogue_reverted);
    assert!(matches!(
        p1.mutation_kind,
        AutopoieticMutationKind::CompilerSelfHeal { .. }
    ));

    let isolated =
        AstPatcher::isolate_function(&fs::read_to_string(&code_path).unwrap(), "route_tokens", &code_path)
            .unwrap();
    assert!(isolated.full_fn_code.contains("copied"));

    // 2. VectorAstCompaction with token reduction metadata
    let p2 = engine
        .apply_vector_ast_compaction(
            "semantic_memory.lance",
            "lance:shard_0001",
            &shard_path,
            &pre_shard_bytes,
            &post_shard_bytes,
            8,
            1,
            4096,
            1024,
            true,
        )
        .unwrap();
    assert_eq!(p2.sequence_id, 2);
    assert_eq!(p2.prev_transition_hash, p1.transition_hash);
    assert_eq!(p2.merkle_leaf_index, 1);
    match &p2.mutation_kind {
        AutopoieticMutationKind::VectorAstCompaction {
            fragments_before,
            fragments_after,
            tokens_reduced,
            bytes_reclaimed,
            ..
        } => {
            assert_eq!(*fragments_before, 8);
            assert_eq!(*fragments_after, 1);
            assert_eq!(*tokens_reduced, 3072);
            assert_eq!(*bytes_reclaimed, 320);
        }
        other => panic!("Expected VectorAstCompaction, got {:?}", other),
    }

    // 3. NeuralWeightUpdate on binary quantized governor tensor
    let p3 = engine
        .apply_neural_weight_update(
            "hagibis-npu-governor-v2",
            "Q4_K_M",
            "router.gate.weight",
            "weights:router.gate",
            &weights_path,
            &pre_weights,
            &post_weights,
            0.842,
            0.311,
            16384,
            true,
        )
        .unwrap();
    assert_eq!(p3.sequence_id, 3);
    assert_eq!(p3.prev_transition_hash, p2.transition_hash);
    assert_eq!(p3.merkle_leaf_index, 2);
    assert_eq!(fs::read(&weights_path).unwrap(), post_weights);

    // Audit all signatures, chain links, and Merkle inclusion proofs
    assert_eq!(engine.verify_all_transitions().unwrap(), 3);
    assert_eq!(engine.merkle_ledger().audit_all_signatures().unwrap(), 3);

    for proof in [&p1, &p2, &p3] {
        assert!(verify_merkle_proof(
            &proof.merkle_proof.leaf_hash,
            &proof.merkle_proof,
            &proof.merkle_root
        ));
    }

    let current_tree = engine.merkle_ledger().merkle_tree();
    let current_root = engine.merkle_root();
    assert_eq!(current_tree.merkle_root(), current_root);
    for idx in 0..3 {
        let leaf_proof = current_tree.generate_merkle_proof(idx).unwrap();
        assert!(verify_merkle_proof(
            &leaf_proof.leaf_hash,
            &leaf_proof,
            &current_root
        ));
    }

    // Reload from disk WAL and verify persistence & signature continuity
    let reopened = AutopoieticProvenanceEngine::open(temp.path()).unwrap();
    assert_eq!(reopened.transitions().len(), 3);
    assert_eq!(reopened.verify_all_transitions().unwrap(), 3);
    assert_eq!(reopened.merkle_root(), current_root);
}

#[test]
fn test_rogue_regression_telemetry_trip_triggers_verified_instant_rollback_and_quarantine() {
    let temp = tempdir().unwrap();
    let code_path = temp.path().join("src/router.rs");
    let shard_path = temp.path().join(".hgb/semantic_memory.lance/data/shard_0001.vec");
    let weights_path = temp.path().join("models/npu_router_q4.bin");
    let quarantine_dir = temp.path().join(".hgb/quarantine");

    fs::create_dir_all(code_path.parent().unwrap()).unwrap();
    fs::create_dir_all(shard_path.parent().unwrap()).unwrap();
    fs::create_dir_all(weights_path.parent().unwrap()).unwrap();
    fs::write(&code_path, INITIAL_ROUTER_SOURCE).unwrap();

    let v0 = vec![0x11u8; 384];
    let v1 = vec![0x22u8; 160];
    fs::write(&shard_path, &v0).unwrap();

    let w0: Vec<u8> = (0..128u8).collect();
    let w1: Vec<u8> = (0..128u8).map(|x| x.wrapping_mul(3).wrapping_add(5)).collect();
    let w_rogue: Vec<u8> = (0..128u8).map(|x| x ^ 0xFF).collect();
    fs::write(&weights_path, &w0).unwrap();

    let engine = AutopoieticProvenanceEngine::new(temp.path()).unwrap();

    // Establish safe checkpoints across code, compacted vectors, and neural weights
    let p1 = AstPatcher::apply_patch_with_provenance(
        &engine,
        &code_path,
        "route_tokens",
        OPTIMIZED_ROUTER_FN,
        "hgb-npu-router",
        "EliminateClone",
        true,
    )
    .unwrap();
    let c1_bytes = fs::read(&code_path).unwrap();

    let _p2 = engine
        .apply_vector_ast_compaction(
            "semantic_memory.lance",
            "lance:shard_0001",
            &shard_path,
            &v0,
            &v1,
            6,
            1,
            2048,
            768,
            true,
        )
        .unwrap();

    let p3 = engine
        .apply_neural_weight_update(
            "hagibis-npu-governor-v2",
            "Q4_K_M",
            "router.gate.weight",
            "weights:router.gate",
            &weights_path,
            &w0,
            &w1,
            0.91,
            0.29,
            8192,
            true,
        )
        .unwrap();

    // Apply rogue candidate mutations (speculative / uncheckpointed: circuit_safe_checkpoint = false)
    let p4 = AstPatcher::apply_patch_with_provenance(
        &engine,
        &code_path,
        "route_tokens",
        ROGUE_ROUTER_FN,
        "hgb-npu-router",
        "SpeculativeVectorAlloc",
        false,
    )
    .unwrap();
    let p5 = engine
        .apply_neural_weight_update(
            "hagibis-npu-governor-v2",
            "Q4_K_M",
            "router.gate.weight",
            "weights:router.gate",
            &weights_path,
            &w1,
            &w_rogue,
            0.29,
            3.87,
            8192,
            false,
        )
        .unwrap();

    assert_ne!(fs::read(&code_path).unwrap(), c1_bytes);
    assert_eq!(fs::read(&weights_path).unwrap(), w_rogue);

    // Telemetry circuit breaker observes latency spike + thermal runaway + neural loss regression
    let mut pid_loop = PidAdaptiveHysteresisLoop::new(PidHysteresisConfig {
        quarantine_dir: quarantine_dir.clone(),
        ..Default::default()
    });
    let obs = TelemetryHealthObservation {
        observed_p99_latency_ms: 685.0,
        observed_cpu_temp_celsius: Some(88.2),
        observed_panic_rate: 0.04,
        baseline_loss: Some(0.29),
        observed_loss: Some(3.87),
        error_count: 0,
        ast_state_hash: p4.proof.post_state_blake3.clone(),
        target_crate: "hgb-npu-router".to_string(),
        symbol_name: "route_tokens".to_string(),
        error_code: "TELEMETRY_REGRESSION".to_string(),
        error_message: "Latency & loss spiked after speculative rollout".to_string(),
    };

    let eval = engine
        .evaluate_telemetry_and_rollback_if_tripped(
            &mut pid_loop,
            &obs,
            &TelemetryTripCriteria::default(),
        )
        .unwrap();

    assert!(eval.tripped);
    assert!(eval.trip_reasons.len() >= 4);
    assert_eq!(eval.circuit_state, HysteresisCircuitState::Quarantined);
    assert_eq!(pid_loop.state(), HysteresisCircuitState::Quarantined);

    let report = eval.rollback_report.expect("Rollback report must be returned");
    assert_eq!(report.target_sequence_id, Some(p3.sequence_id));
    assert_eq!(report.verified_signatures_count, 5);
    assert_eq!(report.verified_merkle_proofs_count, 5);
    assert!(report.reverted_sequences.contains(&p4.proof.sequence_id));
    assert!(report.reverted_sequences.contains(&p5.sequence_id));

    // Verify BOTH code file AND binary neural weights were atomically restored to last good!
    assert_eq!(fs::read(&code_path).unwrap(), c1_bytes);
    assert_eq!(fs::read(&weights_path).unwrap(), w1);
    assert_eq!(fs::read(&shard_path).unwrap(), v1);
    assert_eq!(
        blake3_hex(&fs::read(&code_path).unwrap()),
        p1.post_source_blake3
    );
    assert_eq!(
        blake3_hex(&fs::read(&weights_path).unwrap()),
        p3.post_state_blake3
    );

    // Verify rogue transitions are marked rogue_reverted = true on disk and in memory
    let reopened = AutopoieticProvenanceEngine::open(temp.path()).unwrap();
    assert!(reopened.get_transition(p4.proof.sequence_id).unwrap().rogue_reverted);
    assert!(reopened.get_transition(p5.sequence_id).unwrap().rogue_reverted);
    assert!(!reopened.get_transition(p3.sequence_id).unwrap().rogue_reverted);
    assert_eq!(reopened.verify_all_transitions().unwrap(), 5);

    // Verify QuarantineManifests exist for BOTH failed targets (code + binary weights)
    assert!(PidAdaptiveHysteresisLoop::is_quarantined(&quarantine_dir, &code_path));
    assert!(PidAdaptiveHysteresisLoop::is_quarantined(&quarantine_dir, &weights_path));
    assert_eq!(eval.quarantine_manifests.len(), 2);
    for manifest in &eval.quarantine_manifests {
        assert!(manifest.permissions_locked);
        assert!(Path::new(&manifest.quarantined_path).exists());
    }

    assert!(engine.rollback_audit_path().exists());
}

#[test]
fn test_rollback_refuses_tampered_snapshot_before_writing_any_byte() {
    let temp = tempdir().unwrap();
    let code_path = temp.path().join("src/router.rs");
    let weights_path = temp.path().join("models/weights.bin");
    fs::create_dir_all(code_path.parent().unwrap()).unwrap();
    fs::create_dir_all(weights_path.parent().unwrap()).unwrap();
    fs::write(&code_path, INITIAL_ROUTER_SOURCE).unwrap();
    fs::write(&weights_path, b"W0_BYTES").unwrap();

    let engine = AutopoieticProvenanceEngine::new(temp.path()).unwrap();
    let safe_code = AstPatcher::apply_patch_with_provenance(
        &engine,
        &code_path,
        "route_tokens",
        OPTIMIZED_ROUTER_FN,
        "hgb-npu-router",
        "EliminateClone",
        true,
    )
    .unwrap();

    let rogue_code = AstPatcher::apply_patch_with_provenance(
        &engine,
        &code_path,
        "route_tokens",
        ROGUE_ROUTER_FN,
        "hgb-npu-router",
        "RogueAlloc",
        false,
    )
    .unwrap();
    let rogue_bytes_on_disk = fs::read(&code_path).unwrap();

    let rogue_weights = engine
        .apply_neural_weight_update(
            "gov-model",
            "Q4_0",
            "layer0",
            "weights:layer0",
            &weights_path,
            b"W0_BYTES",
            b"W_ROGUE_BYTES",
            0.5,
            2.5,
            1024,
            false,
        )
        .unwrap();

    // Tamper with a single byte inside the stored pre_snapshot for rogue_code
    let mut tampered = fs::read(&rogue_code.proof.pre_snapshot_path).unwrap();
    tampered[0] ^= 0x5A;
    fs::write(&rogue_code.proof.pre_snapshot_path, &tampered).unwrap();

    let err = engine.verify_and_rollback_to_last_good().unwrap_err();
    assert!(
        matches!(err, StateProvenanceError::TamperedSnapshot { .. }),
        "Expected TamperedSnapshot error, got {:?}",
        err
    );

    // Neither target artifact may have been modified when snapshot verification failed!
    assert_eq!(fs::read(&code_path).unwrap(), rogue_bytes_on_disk);
    assert_eq!(fs::read(&weights_path).unwrap(), b"W_ROGUE_BYTES");
    assert!(!engine.get_transition(rogue_code.proof.sequence_id).unwrap().rogue_reverted);
    assert!(!engine.get_transition(rogue_weights.sequence_id).unwrap().rogue_reverted);

    // Also verify tampering with target checkpoint's post_snapshot_path is rejected
    // Restore rogue_code pre_snapshot first, then corrupt safe_code post_snapshot
    fs::write(
        &rogue_code.proof.pre_snapshot_path,
        safe_code.post_source.as_bytes(),
    )
    .unwrap();
    fs::write(&safe_code.proof.post_snapshot_path, b"FORGED_CODE_SNAPSHOT").unwrap();

    let err2 = engine
        .verify_and_rollback_to_sequence(safe_code.proof.sequence_id)
        .unwrap_err();
    assert!(
        matches!(err2, StateProvenanceError::TamperedSnapshot { .. }),
        "Expected TamperedSnapshot on checkpoint post_snapshot, got {:?}",
        err2
    );
    assert_eq!(fs::read(&code_path).unwrap(), rogue_bytes_on_disk);
}

#[test]
fn test_rollback_refuses_forged_signature_and_tampered_merkle_proof() {
    let temp = tempdir().unwrap();
    let code_path = temp.path().join("src/router.rs");
    fs::create_dir_all(code_path.parent().unwrap()).unwrap();
    fs::write(&code_path, INITIAL_ROUTER_SOURCE).unwrap();

    let engine = AutopoieticProvenanceEngine::new(temp.path()).unwrap();
    let safe_patch = AstPatcher::apply_patch_with_provenance(
        &engine,
        &code_path,
        "route_tokens",
        OPTIMIZED_ROUTER_FN,
        "hgb-npu-router",
        "EliminateClone",
        true,
    )
    .unwrap();

    let rogue_patch = AstPatcher::apply_patch_with_provenance(
        &engine,
        &code_path,
        "route_tokens",
        ROGUE_ROUTER_FN,
        "hgb-npu-router",
        "RogueAlloc",
        false,
    )
    .unwrap();
    let rogue_bytes = fs::read(&code_path).unwrap();

    // 1. Corrupt signature hex directly
    let mut bad_sig_proof = safe_patch.proof.clone();
    let mut sig_bytes = hex::decode(&bad_sig_proof.ed25519_signature_hex).unwrap();
    sig_bytes[0] ^= 0xFF;
    bad_sig_proof.ed25519_signature_hex = hex::encode(sig_bytes);
    assert!(matches!(
        engine.verify_transition_proof(&bad_sig_proof),
        Err(StateProvenanceError::InvalidSignature { .. })
    ));

    // 2. Forge signature using an attacker's Ed25519 keypair
    let attacker_sk = SigningKey::from_bytes(&[7u8; 32]);
    let mut attacker_proof = safe_patch.proof.clone();
    attacker_proof.post_state_blake3 = blake3_hex(b"attacker_injected_payload");
    attacker_proof.finalize_and_sign(&attacker_sk);
    assert!(matches!(
        engine.verify_transition_proof(&attacker_proof),
        Err(StateProvenanceError::InvalidSignature { .. })
    ));

    // 3. Tamper with Merkle proof sibling path
    let mut bad_merkle_proof = rogue_patch.proof.clone();
    assert!(!bad_merkle_proof.merkle_proof.siblings.is_empty());
    bad_merkle_proof.merkle_proof.siblings[0] =
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string();
    assert!(matches!(
        engine.verify_transition_proof(&bad_merkle_proof),
        Err(StateProvenanceError::MerkleProofMismatch { .. })
    ));

    // 4. Tamper with signature inside persisted WAL on disk, reload, and confirm rollback refuses
    let wal_text = fs::read_to_string(engine.wal_path()).unwrap();
    let forged_wal = wal_text.replacen(
        &rogue_patch.proof.ed25519_signature_hex,
        &"aa".repeat(64),
        1,
    );
    fs::write(engine.wal_path(), forged_wal).unwrap();

    engine.reload_from_disk().unwrap();
    let rollback_err = engine.verify_and_rollback_to_last_good().unwrap_err();
    assert!(
        matches!(rollback_err, StateProvenanceError::InvalidSignature { .. }),
        "Expected InvalidSignature on forged WAL rollback, got {:?}",
        rollback_err
    );
    assert_eq!(fs::read(&code_path).unwrap(), rogue_bytes);
}

#[test]
fn test_pid_step_with_provenance_rollback_and_compaction_script_jsonl_import() {
    let temp = tempdir().unwrap();
    let code_path = temp.path().join("src/router.rs");
    let quarantine_dir = temp.path().join(".hgb/quarantine");
    fs::create_dir_all(code_path.parent().unwrap()).unwrap();
    fs::write(&code_path, INITIAL_ROUTER_SOURCE).unwrap();

    let engine = AutopoieticProvenanceEngine::new(temp.path()).unwrap();
    let safe_patch = AstPatcher::apply_patch_with_provenance(
        &engine,
        &code_path,
        "route_tokens",
        OPTIMIZED_ROUTER_FN,
        "hgb-npu-router",
        "EliminateClone",
        true,
    )
    .unwrap();
    let safe_bytes = fs::read(&code_path).unwrap();

    let _rogue_patch = AstPatcher::apply_patch_with_provenance(
        &engine,
        &code_path,
        "route_tokens",
        ROGUE_ROUTER_FN,
        "hgb-npu-router",
        "RogueAlloc",
        false,
    )
    .unwrap();

    let mut pid = PidAdaptiveHysteresisLoop::new(PidHysteresisConfig {
        max_repair_iterations: 2,
        quarantine_dir: quarantine_dir.clone(),
        ..Default::default()
    });

    let (d1, rb1) = pid
        .step_with_provenance_rollback(
            &engine,
            2,
            "state_a",
            &code_path,
            "route_tokens",
            "hgb-npu-router",
            "E0308",
            "mismatched types",
        )
        .unwrap();
    assert!(matches!(d1, LoopDecision::Continue { .. }));
    assert!(rb1.is_none());

    let (d2, rb2) = pid
        .step_with_provenance_rollback(
            &engine,
            1,
            "state_b",
            &code_path,
            "route_tokens",
            "hgb-npu-router",
            "E0308",
            "mismatched types",
        )
        .unwrap();
    assert!(matches!(d2, LoopDecision::Quarantine { .. }));
    let report = rb2.expect("Expected automatic verified rollback when PID hits Quarantine");
    assert_eq!(report.target_sequence_id, Some(safe_patch.proof.sequence_id));
    assert_eq!(fs::read(&code_path).unwrap(), safe_bytes);
    assert!(PidAdaptiveHysteresisLoop::is_quarantined(&quarantine_dir, &code_path));

    // Validate CompactionScriptTransitionEntry JSONL deserialization, chain verification, & import
    let pre_shard = b"lance_fragment_0_1_2";
    let post_shard = b"lance_compacted_0";
    let dataset_path = temp.path().join(".hgb/semantic_memory.lance");
    let mut entry = CompactionScriptTransitionEntry {
        sequence_id: 1,
        prev_transition_hash: GENESIS_TRANSITION_HASH.to_string(),
        transition_hash: String::new(),
        mutation_kind: "VectorAstCompaction".to_string(),
        dataset_path: dataset_path.to_string_lossy().to_string(),
        sqlite_path: temp.path().join(".hgb/semantic_memory.db").to_string_lossy().to_string(),
        pre_state_blake3: blake3_hex(pre_shard),
        post_state_blake3: blake3_hex(post_shard),
        fragments_before: 6,
        fragments_after: 1,
        records_before: 120,
        records_after: 95,
        bytes_before: pre_shard.len() as u64,
        bytes_after: post_shard.len() as u64,
        bytes_reclaimed: (pre_shard.len() - post_shard.len()) as u64,
        timestamp_ms: 1733456789000,
        verified_blake3_mode: "blake3".to_string(),
    };
    entry.transition_hash = entry.compute_canonical_transition_hash();

    let jsonl_path = engine.store_dir().join("compaction_transitions.jsonl");
    fs::write(&jsonl_path, format!("{}\n", serde_json::to_string(&entry).unwrap())).unwrap();

    let loaded = load_compaction_script_transitions(&jsonl_path).unwrap();
    assert_eq!(loaded.len(), 1);
    assert!(verify_compaction_script_chain(&loaded).unwrap());

    let imported = engine
        .record_compaction_script_entry(&loaded[0], pre_shard, post_shard, true)
        .unwrap();
    assert!(engine.verify_transition_proof(&imported).is_ok());

    // Direct AstPatcher rollback helper still verifies and succeeds
    let direct_rb =
        AstPatcher::rollback_verified_patch(&engine, Some(safe_patch.proof.sequence_id)).unwrap();
    assert_eq!(direct_rb.target_sequence_id, Some(safe_patch.proof.sequence_id));
}
