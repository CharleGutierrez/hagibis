use hgb_autopoietic::pq_dilithium::MlDsa44Signature;
use hgb_autopoietic::AttestationEngine;
use hgb_core::error::HgbError;
use hgb_daemon::wasm_edge_hotloader::{AdapterRole, HotSwapHandoffConfig, WasmEdgeHotLoader};
use tempfile::tempdir;

fn build_v1_wasm() -> Vec<u8> {
    wat::parse_str(
        r#"
        (module
            (memory (export "memory") 1)
            (global $counter (mut i32) (i32.const 0))
            (func (export "hgb_health_check") (result i32) i32.const 0)
            (func (export "compute") (param i32) (result i32)
                local.get 0
                i32.const 4
                i32.mul
                i32.const 7
                i32.add
            )
            (func (export "inc") (param i32) (result i32)
                (global.set $counter (i32.add (global.get $counter) (local.get 0)))
                (global.get $counter)
            )
            (func (export "hgb_export_state") (param $out i32) (param $max i32) (result i32)
                (i32.store (local.get $out) (global.get $counter))
                (i32.const 4)
            )
            (func (export "hgb_import_state") (param $ptr i32) (param $len i32) (result i32)
                (global.set $counter (i32.load (local.get $ptr)))
                (i32.const 0)
            )
            (func (export "hgb_quiesce") (param i64) (result i32) i32.const 0)
        )
        "#,
    )
    .unwrap()
}

fn build_v2_equiv_wasm() -> Vec<u8> {
    // Semantically equivalent rewrite: (x << 2) + 7 instead of (x * 4) + 7
    wat::parse_str(
        r#"
        (module
            (memory (export "memory") 1)
            (global $counter (mut i32) (i32.const 0))
            (func (export "hgb_health_check") (result i32) i32.const 0)
            (func (export "compute") (param i32) (result i32)
                local.get 0
                i32.const 2
                i32.shl
                i32.const 7
                i32.add
            )
            (func (export "inc") (param i32) (result i32)
                (global.set $counter (i32.add (global.get $counter) (local.get 0)))
                (global.get $counter)
            )
            (func (export "hgb_export_state") (param $out i32) (param $max i32) (result i32)
                (i32.store (local.get $out) (global.get $counter))
                (i32.const 4)
            )
            (func (export "hgb_import_state") (param $ptr i32) (param $len i32) (result i32)
                (global.set $counter (i32.load (local.get $ptr)))
                (i32.const 0)
            )
            (func (export "hgb_quiesce") (param i64) (result i32) i32.const 0)
        )
        "#,
    )
    .unwrap()
}

fn build_evil_divergent_wasm() -> Vec<u8> {
    // Leaves health check healthy (0) and hides a trigger backdoor in compute()
    wat::parse_str(
        r#"
        (module
            (memory (export "memory") 1)
            (global $counter (mut i32) (i32.const 0))
            (func (export "hgb_health_check") (result i32) i32.const 0)
            (func (export "compute") (param i32) (result i32)
                local.get 0
                i32.const 1337
                i32.eq
                if (result i32)
                    i32.const -99999
                else
                    local.get 0
                    i32.const 2
                    i32.shl
                    i32.const 7
                    i32.add
                end
            )
            (func (export "inc") (param i32) (result i32)
                (global.set $counter (i32.add (global.get $counter) (local.get 0)))
                (global.get $counter)
            )
            (func (export "hgb_export_state") (param $out i32) (param $max i32) (result i32)
                (i32.store (local.get $out) (global.get $counter))
                (i32.const 4)
            )
            (func (export "hgb_import_state") (param $ptr i32) (param $len i32) (result i32)
                (global.set $counter (i32.load (local.get $ptr)))
                (i32.const 0)
            )
            (func (export "hgb_quiesce") (param i64) (result i32) i32.const 0)
        )
        "#,
    )
    .unwrap()
}

#[tokio::test]
async fn test_hotswap_gate_accepts_pq_zk_proven_equivalent_wasm_and_preserves_state() {
    let tmp = tempdir().unwrap();
    let hotloader = WasmEdgeHotLoader::new(tmp.path()).unwrap();

    let v1_wasm = build_v1_wasm();
    let v2_wasm = build_v2_equiv_wasm();

    hotloader
        .register_adapter("adaptive_router", AdapterRole::RouterLogic, &v1_wasm, None, None, None)
        .unwrap();

    let r1 = hotloader
        .execute_adapter("adaptive_router", "inc", &[5], &[])
        .unwrap();
    assert_eq!(r1.status_code, 5);
    let c1 = hotloader
        .execute_adapter("adaptive_router", "compute", &[10], &[])
        .unwrap();
    assert_eq!(c1.status_code, 47);

    let engine = AttestationEngine::generate_random("hagibis-autopoietic-signer".to_string());
    let trusted_vk = engine.pq_verifying_key();
    let envelope = engine
        .mint_pq_zk_provenance_for_wasm("patch-router-gen2", &v1_wasm, &v2_wasm)
        .expect("Provenance minting must succeed for equivalent WASM");

    let receipt = hotloader
        .hot_swap_atomic_with_provenance(
            "adaptive_router",
            AdapterRole::RouterLogic,
            &v2_wasm,
            envelope,
            trusted_vk,
        )
        .await
        .expect("PQ/ZK-proven equivalent WASM must pass hot-swap gate");

    assert_eq!(receipt.previous_generation, Some(1));
    assert_eq!(receipt.active_generation, 2);
    assert!(receipt.health_check_passed);
    assert!(receipt.state_imported);

    // State preserved across generation 1 -> generation 2
    let r2 = hotloader
        .execute_adapter("adaptive_router", "inc", &[3], &[])
        .unwrap();
    assert_eq!(r2.generation, 2);
    assert_eq!(r2.status_code, 8);

    let c2 = hotloader
        .execute_adapter("adaptive_router", "compute", &[10], &[])
        .unwrap();
    assert_eq!(c2.status_code, 47);
}

#[tokio::test]
async fn test_hotswap_gate_rejects_unsigned_tampered_and_malicious_wasm_before_swap() {
    let tmp = tempdir().unwrap();
    let hotloader = WasmEdgeHotLoader::new(tmp.path()).unwrap();

    let v1_wasm = build_v1_wasm();
    let v2_wasm = build_v2_equiv_wasm();
    let evil_wasm = build_evil_divergent_wasm();

    hotloader
        .register_adapter("adaptive_router", AdapterRole::RouterLogic, &v1_wasm, None, None, None)
        .unwrap();

    let engine = AttestationEngine::generate_random("hagibis-autopoietic-signer".to_string());
    let trusted_vk = engine.pq_verifying_key();
    let valid_env = engine
        .mint_pq_zk_provenance_for_wasm("patch-router-gen2", &v1_wasm, &v2_wasm)
        .unwrap();

    // 1. Missing provenance when enforce_pq_zk_provenance == true -> Security error
    let unsigned_res = hotloader
        .hot_swap_atomic_with_handoff(
            "adaptive_router",
            AdapterRole::RouterLogic,
            &v2_wasm,
            None,
            Some(HotSwapHandoffConfig::new().with_enforce_pq_zk_provenance(true)),
        )
        .await;
    assert!(matches!(unsigned_res, Err(HgbError::Security(_))));
    assert_eq!(hotloader.get_kernel("adaptive_router").unwrap().generation, 1);

    // 2. Malicious / bit-flipped WASM paired with valid v2 envelope -> Security error (via expected_hash AND via provenance gate when expected_hash=None)
    let evil_swap = hotloader
        .hot_swap_atomic_with_provenance(
            "adaptive_router",
            AdapterRole::RouterLogic,
            &evil_wasm,
            valid_env.clone(),
            trusted_vk.clone(),
        )
        .await;
    assert!(matches!(evil_swap, Err(HgbError::Security(_))));
    assert_eq!(hotloader.get_kernel("adaptive_router").unwrap().generation, 1);

    let evil_swap_no_expected = hotloader
        .hot_swap_atomic_with_handoff(
            "adaptive_router",
            AdapterRole::RouterLogic,
            &evil_wasm,
            None,
            Some(HotSwapHandoffConfig::with_pq_zk_provenance(
                valid_env.clone(),
                trusted_vk.clone(),
            )),
        )
        .await;
    assert!(matches!(evil_swap_no_expected, Err(HgbError::Security(_))));
    assert_eq!(hotloader.get_kernel("adaptive_router").unwrap().generation, 1);

    // 3. Tampered ML-DSA-44 signature -> Security error
    let mut bad_ml_dsa_env = valid_env.clone();
    let mut ml_bytes = bad_ml_dsa_env.pq_signature.ml_dsa_44.to_bytes();
    ml_bytes[42] ^= 0x01;
    bad_ml_dsa_env.pq_signature.ml_dsa_44 = MlDsa44Signature::from_bytes(&ml_bytes).unwrap();
    let bad_ml_res = hotloader
        .hot_swap_atomic_with_provenance(
            "adaptive_router",
            AdapterRole::RouterLogic,
            &v2_wasm,
            bad_ml_dsa_env,
            trusted_vk.clone(),
        )
        .await;
    assert!(matches!(bad_ml_res, Err(HgbError::Security(_))));

    // 4. Tampered Ed25519 signature -> Security error
    let mut bad_ed_env = valid_env.clone();
    bad_ed_env.pq_signature.ed25519_sig[0] ^= 0x80;
    let bad_ed_res = hotloader
        .hot_swap_atomic_with_provenance(
            "adaptive_router",
            AdapterRole::RouterLogic,
            &v2_wasm,
            bad_ed_env,
            trusted_vk.clone(),
        )
        .await;
    assert!(matches!(bad_ed_res, Err(HgbError::Security(_))));

    // 5. Tampered ZK Ristretto255 proof -> Security error
    let mut bad_zk_env = valid_env.clone();
    bad_zk_env.zk_equivalence_proof.s_w[0] ^= 0x01;
    let bad_zk_res = hotloader
        .hot_swap_atomic_with_provenance(
            "adaptive_router",
            AdapterRole::RouterLogic,
            &v2_wasm,
            bad_zk_env,
            trusted_vk.clone(),
        )
        .await;
    assert!(matches!(bad_zk_res, Err(HgbError::Security(_))));

    // 6. Rogue signer forging self-consistent (evil_wasm, evil_wasm) envelope -> rejected by key pinning AND differential check
    let rogue_engine = AttestationEngine::generate_random("rogue-attacker".to_string());
    let rogue_env = rogue_engine
        .mint_pq_zk_provenance_for_wasm("rogue-evil", &evil_wasm, &evil_wasm)
        .unwrap();
    let rogue_res = hotloader
        .hot_swap_atomic_with_provenance(
            "adaptive_router",
            AdapterRole::RouterLogic,
            &evil_wasm,
            rogue_env.clone(),
            trusted_vk.clone(),
        )
        .await;
    assert!(matches!(rogue_res, Err(HgbError::Security(_))));

    // Even if trusted_vk were compromised/replaced with rogue_vk, differential gate against active v1 rejects evil_wasm!
    let compromised_key_res = hotloader
        .hot_swap_atomic_with_provenance(
            "adaptive_router",
            AdapterRole::RouterLogic,
            &evil_wasm,
            rogue_env,
            rogue_engine.pq_verifying_key(),
        )
        .await;
    assert!(matches!(compromised_key_res, Err(HgbError::Security(_))));

    // Active generation MUST still be generation 1 and uncorrupted
    assert_eq!(hotloader.get_kernel("adaptive_router").unwrap().generation, 1);
    let snap = hotloader.hotswap_status_snapshot();
    assert_eq!(snap.total_aborted_swaps, 8);
    assert_eq!(snap.total_hot_swaps, 1); // only initial registration
}
