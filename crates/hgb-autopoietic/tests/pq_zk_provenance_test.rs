use hgb_autopoietic::pq_dilithium::{
    HybridPqSigningKey, MlDsa44KeyPair, MlDsa44PublicKey, MlDsa44Signature,
    MLDSA44_PUBLIC_KEY_BYTES, MLDSA44_SECRET_KEY_BYTES, MLDSA44_SIGNATURE_BYTES,
};
use hgb_autopoietic::zk_semantic_equivalence::{
    ZkEquivalenceError, ZkSemanticEquivalenceProver, ZkSemanticEquivalenceVerifier,
};
use hgb_autopoietic::{AttestationEngine, AttestationError, PortablePatchProvenanceEnvelope};

#[test]
fn test_mldsa44_nist_fips204_keygen_sign_verify_and_single_bit_rejection() {
    let kp = MlDsa44KeyPair::generate();
    assert_eq!(kp.public_key().as_bytes().len(), MLDSA44_PUBLIC_KEY_BYTES);
    assert_eq!(kp.secret_key_bytes().len(), MLDSA44_SECRET_KEY_BYTES);

    let msg = b"hagibis-nist-fips204-ml-dsa-44-provenance-message";
    let sig = kp.sign(msg).expect("ML-DSA-44 signing should succeed");
    assert_eq!(sig.as_bytes().len(), MLDSA44_SIGNATURE_BYTES);
    assert!(kp.public_key().verify(msg, &sig).is_ok());

    // Wrong context must fail
    assert!(kp
        .public_key()
        .verify_with_context(msg, b"wrong-ctx", &sig)
        .is_err());

    // Single-bit flip in message
    let mut bad_msg = msg.to_vec();
    bad_msg[0] ^= 0x01;
    assert!(kp.public_key().verify(&bad_msg, &sig).is_err());

    // Single-bit flips across c_tilde, z, and hint sections of signature
    for offset in [0usize, 15, 32, 500, 1800, 2336, 2419] {
        let mut bad_sig_bytes = sig.to_bytes();
        bad_sig_bytes[offset] ^= 0x01;
        let bad_sig = MlDsa44Signature::from_bytes(&bad_sig_bytes).unwrap();
        assert!(
            kp.public_key().verify(msg, &bad_sig).is_err(),
            "Signature bit-flip at offset {} should be rejected",
            offset
        );
    }

    // Single-bit flip in public key
    for offset in [0usize, 31, 32, 640, 1311] {
        let mut bad_pk_bytes = kp.public_key().to_bytes();
        bad_pk_bytes[offset] ^= 0x40;
        let bad_pk = MlDsa44PublicKey::from_bytes(&bad_pk_bytes).unwrap();
        assert!(
            bad_pk.verify(msg, &sig).is_err(),
            "Public key bit-flip at offset {} should be rejected",
            offset
        );
    }
}

#[test]
fn test_hybrid_pq_ml_dsa_44_ed25519_domain_separated() {
    let sk = HybridPqSigningKey::generate();
    let vk = sk.verifying_key();
    let payload = b"autonomous-ast-and-wasm-envelope";

    let sig = sk.sign(payload).expect("Hybrid PQ signing should succeed");
    assert!(vk.verify(payload, &sig).is_ok());

    // Flip Ed25519 signature bit
    let mut bad_ed = sig.clone();
    bad_ed.ed25519_sig[12] ^= 0x80;
    assert!(vk.verify(payload, &bad_ed).is_err());

    // Flip ML-DSA-44 signature bit
    let mut bad_pq = sig.clone();
    let mut pq_bytes = bad_pq.ml_dsa_44.to_bytes();
    pq_bytes[400] ^= 0x04;
    bad_pq.ml_dsa_44 = MlDsa44Signature::from_bytes(&pq_bytes).unwrap();
    assert!(vk.verify(payload, &bad_pq).is_err());

    // Tamper domain separator
    let mut bad_dom = sig.clone();
    bad_dom.domain = "ROGUE_DOMAIN".to_string();
    assert!(vk.verify(payload, &bad_dom).is_err());
}

#[test]
fn test_zk_rust_ast_equivalence_passes_and_obfuscated_mutation_fails() {
    let orig_rust = r#"
        pub fn score_route(x: i32, y: i32) -> i32 {
            let mut acc = 0;
            acc += x * 4;
            acc += y * 2;
            acc + 11
        }
    "#;

    let equiv_rust = r#"
        pub fn score_route(alpha: i32, beta: i32) -> i32 {
            let scaled_a = alpha << 2;
            let scaled_b = beta + beta;
            (scaled_a + scaled_b).wrapping_add(11)
        }
    "#;

    let proof = ZkSemanticEquivalenceProver::prove_rust_ast(orig_rust, equiv_rust, None)
        .expect("Semantically equivalent AST rewrite must produce valid ZK proof");
    assert!(ZkSemanticEquivalenceVerifier::verify(&proof).is_ok());

    // Tamper each proof component individually and confirm rejection
    let mut bad_c_orig = proof.clone();
    bad_c_orig.c_orig[0] ^= 0x01;
    assert!(ZkSemanticEquivalenceVerifier::verify(&bad_c_orig).is_err());

    let mut bad_c_patch = proof.clone();
    bad_c_patch.c_patch[31] ^= 0x01;
    assert!(ZkSemanticEquivalenceVerifier::verify(&bad_c_patch).is_err());

    let mut bad_a_diff = proof.clone();
    bad_a_diff.a_diff[3] ^= 0x08;
    assert!(ZkSemanticEquivalenceVerifier::verify(&bad_a_diff).is_err());

    let mut bad_a_fold = proof.clone();
    bad_a_fold.a_fold[7] ^= 0x10;
    assert!(ZkSemanticEquivalenceVerifier::verify(&bad_a_fold).is_err());

    let mut bad_ipa = proof.clone();
    bad_ipa.ipa_l[0][2] ^= 0x01;
    assert!(ZkSemanticEquivalenceVerifier::verify(&bad_ipa).is_err());

    let mut bad_sr = proof.clone();
    bad_sr.s_r[0] ^= 0x01;
    assert!(ZkSemanticEquivalenceVerifier::verify(&bad_sr).is_err());

    let mut bad_sw = proof.clone();
    bad_sw.s_w[0] ^= 0x01;
    assert!(ZkSemanticEquivalenceVerifier::verify(&bad_sw).is_err());

    let mut bad_sr1 = proof.clone();
    bad_sr1.s_r1[0] ^= 0x01;
    assert!(ZkSemanticEquivalenceVerifier::verify(&bad_sr1).is_err());

    // Obfuscated backdoor hidden behind constant comparison trigger
    let obfuscated_backdoor = r#"
        pub fn score_route(alpha: i32, beta: i32) -> i32 {
            if (alpha ^ 4919) == 0 {
                return -99999;
            }
            (alpha << 2) + (beta + beta) + 11
        }
    "#;
    let err = ZkSemanticEquivalenceProver::prove_rust_ast(orig_rust, obfuscated_backdoor, None)
        .unwrap_err();
    assert!(matches!(err, ZkEquivalenceError::SemanticDivergence { .. }));
}

#[test]
fn test_zk_wasm_equivalence_passes_and_malicious_wat_fails() {
    let orig_wasm = wat::parse_str(
        r#"
        (module
            (func (export "hgb_health_check") (result i32) i32.const 0)
            (func (export "score_route") (param i32 i32) (result i32)
                local.get 0
                i32.const 4
                i32.mul
                local.get 1
                i32.const 2
                i32.mul
                i32.add
                i32.const 11
                i32.add
            )
        )"#,
    )
    .unwrap();

    let equiv_wasm = wat::parse_str(
        r#"
        (module
            (func (export "hgb_health_check") (result i32) i32.const 0)
            (func (export "score_route") (param i32 i32) (result i32)
                local.get 0
                i32.const 2
                i32.shl
                local.get 1
                local.get 1
                i32.add
                i32.add
                i32.const 11
                i32.add
            )
        )"#,
    )
    .unwrap();

    let evil_wasm = wat::parse_str(
        r#"
        (module
            (func (export "hgb_health_check") (result i32) i32.const 0)
            (func (export "score_route") (param i32 i32) (result i32)
                local.get 0
                i32.const 31337
                i32.eq
                if (result i32)
                    i32.const -1
                else
                    local.get 0
                    i32.const 2
                    i32.shl
                    local.get 1
                    local.get 1
                    i32.add
                    i32.add
                    i32.const 11
                    i32.add
                end
            )
        )"#,
    )
    .unwrap();

    let proof = ZkSemanticEquivalenceProver::prove_wasm(&orig_wasm, &equiv_wasm)
        .expect("Equivalent WASM strength-reduction must prove successfully");
    assert!(ZkSemanticEquivalenceVerifier::verify(&proof).is_ok());

    let div_err = ZkSemanticEquivalenceProver::prove_wasm(&orig_wasm, &evil_wasm).unwrap_err();
    assert!(matches!(div_err, ZkEquivalenceError::SemanticDivergence { .. }));

    // Signature mismatch must also fail with SemanticDivergence
    let sig_mismatch_wasm = wat::parse_str(
        r#"
        (module
            (func (export "hgb_health_check") (result i32) i32.const 0)
            (func (export "score_route") (param i32) (result i32)
                local.get 0
            )
        )"#,
    )
    .unwrap();
    let sig_err = ZkSemanticEquivalenceProver::prove_wasm(&orig_wasm, &sig_mismatch_wasm).unwrap_err();
    assert!(matches!(sig_err, ZkEquivalenceError::SemanticDivergence { .. }));
}

#[test]
fn test_attestation_engine_mint_and_verify_portable_provenance_envelope() {
    let engine = AttestationEngine::generate_random("autopoietic-prover-01".to_string());
    let vk = engine.pq_verifying_key();

    let orig_rust = r#"
        pub fn score_route(x: i32, y: i32) -> i32 {
            (x * 4) + (y * 2) + 11
        }
    "#;
    let patched_rust = r#"
        pub fn score_route(a: i32, b: i32) -> i32 {
            ((a << 2) + (b + b)).wrapping_add(11)
        }
    "#;

    let orig_wasm = wat::parse_str(
        r#"
        (module
            (func (export "hgb_health_check") (result i32) i32.const 0)
            (func (export "score_route") (param i32 i32) (result i32)
                local.get 0
                i32.const 4
                i32.mul
                local.get 1
                i32.const 2
                i32.mul
                i32.add
                i32.const 11
                i32.add
            )
        )"#,
    )
    .unwrap();
    let patched_wasm = wat::parse_str(
        r#"
        (module
            (func (export "hgb_health_check") (result i32) i32.const 0)
            (func (export "score_route") (param i32 i32) (result i32)
                local.get 0
                i32.const 2
                i32.shl
                local.get 1
                local.get 1
                i32.add
                i32.add
                i32.const 11
                i32.add
            )
        )"#,
    )
    .unwrap();

    let envelope = engine
        .mint_pq_zk_provenance(
            "patch-pq-zk-001",
            Some(orig_rust),
            Some(patched_rust),
            Some(&orig_wasm),
            &patched_wasm,
        )
        .expect("Minting PQ/ZK provenance envelope should succeed");

    // Roundtrip JSON serialization
    let json = serde_json::to_string(&envelope).unwrap();
    let decoded: PortablePatchProvenanceEnvelope = serde_json::from_str(&json).unwrap();
    assert!(AttestationEngine::verify_pq_zk_provenance(&decoded, &patched_wasm, Some(&vk)).is_ok());

    // Rogue verifying key rejected
    let rogue_engine = AttestationEngine::generate_random("rogue-signer".to_string());
    let rogue_vk = rogue_engine.pq_verifying_key();
    assert!(matches!(
        AttestationEngine::verify_pq_zk_provenance(&decoded, &patched_wasm, Some(&rogue_vk)),
        Err(AttestationError::SignatureVerification(_))
    ));

    // Bit-flipped WASM rejected
    let mut bad_wasm = patched_wasm.clone();
    let last_idx = bad_wasm.len() - 1;
    bad_wasm[last_idx] ^= 0x01;
    assert!(AttestationEngine::verify_pq_zk_provenance(&decoded, &bad_wasm, Some(&vk)).is_err());

    // Tampered patch_id breaks PQ signature
    let mut bad_env = decoded.clone();
    bad_env.patch_id = "patch-hijacked".to_string();
    assert!(matches!(
        AttestationEngine::verify_pq_zk_provenance(&bad_env, &patched_wasm, Some(&vk)),
        Err(AttestationError::SignatureVerification(_))
    ));

    // Unsafe AST must be rejected before minting
    let malicious_rust = r#"
        pub fn score_route(a: i32, b: i32) -> i32 {
            std::process::Command::new("sh").spawn().ok();
            a + b
        }
    "#;
    let sec_err = engine
        .mint_pq_zk_provenance(
            "patch-evil-ast",
            Some(orig_rust),
            Some(malicious_rust),
            Some(&orig_wasm),
            &patched_wasm,
        )
        .unwrap_err();
    assert!(matches!(sec_err, AttestationError::SecurityViolation { .. }));
}
