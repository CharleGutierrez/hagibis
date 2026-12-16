use hgb_storage::hdv_memory::{HdvAssociativeMemory, HyperVector, DEFAULT_HDV_WORDS};

#[test]
fn test_hdv_mojo_simd_algebra_and_associative_lookup() {
    let mem = HdvAssociativeMemory::new(DEFAULT_HDV_WORDS);

    // Role-filler algebraic binding (role ^ filler) + unbinding (bound ^ role == filler)
    let role_agent = HyperVector::from_token("role:agent", DEFAULT_HDV_WORDS);
    let filler_compiler = HyperVector::from_token("tool:zig_wasm_compiler", DEFAULT_HDV_WORDS);
    let bound = role_agent.xor_bind(&filler_compiler).expect("xor bind");
    let unbound = bound.xor_bind(&role_agent).expect("xor unbind");
    assert_eq!(unbound, filler_compiler);
    assert!((unbound.similarity(&filler_compiler).unwrap() - 1.0).abs() < 1e-6);

    // Order-sensitive sequence permutation: perm(A, 7) != perm(A, 14)
    let p7 = role_agent.permute(7).unwrap();
    let p14 = role_agent.permute(14).unwrap();
    assert_ne!(p7, p14);
    assert_eq!(p7.permute(-7).unwrap(), role_agent);

    // Bundling superposes multiple hypervectors while keeping high similarity to members
    let v1 = HyperVector::from_token("ebpf syscall sandbox isolation", DEFAULT_HDV_WORDS);
    let v2 = HyperVector::from_token("wasm component fuel metering", DEFAULT_HDV_WORDS);
    let v3 = HyperVector::from_token("arrow zero copy shared memory", DEFAULT_HDV_WORDS);
    let bundled = HyperVector::bundle(&[v1.clone(), v2.clone(), v3.clone()]).expect("bundle");
    assert!(bundled.similarity(&v1).unwrap() > 0.25);
    assert!(bundled.similarity(&v2).unwrap() > 0.25);

    mem.insert_text(
        "skill_ebpf_sandbox",
        "ebpf kernel syscall seccomp bpf sandbox tracepoint isolation",
        Some("{\"tier\":\"kernel\"}".to_string()),
    )
    .unwrap();
    mem.insert_text(
        "skill_arrow_ipc",
        "apache arrow flatbuffers mmap shared memory tensor streaming",
        Some("{\"tier\":\"ipc\"}".to_string()),
    )
    .unwrap();
    mem.insert_text(
        "skill_erp_apex",
        "oracle apex ords power automate webhook resilience hmac",
        Some("{\"tier\":\"enterprise\"}".to_string()),
    )
    .unwrap();

    let query = HyperVector::from_text("apache arrow flatbuffers tensor mmap", DEFAULT_HDV_WORDS).unwrap();
    let hits = mem.query(&query, 2).expect("HDV associative query");
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].key, "skill_arrow_ipc");
    assert!(hits[0].similarity > hits[1].similarity);
}

#[test]
fn test_holographic_triple_unbinding_zeroslop_pruning_and_lossless_recall() {
    let mem = HdvAssociativeMemory::new(DEFAULT_HDV_WORDS);

    // 1. Holographic graph triple bind & exact O(1) algebraic unbind
    let t1 = mem
        .insert_holographic_triple(
            "triple:inv42_consumes_npu900",
            "erp:invoice:INV-2026-0042",
            "CONSUMES_SKU",
            "erp:sku:NPU-TILE-900:MANILA-DC1",
            Some(b"{\"qty\":5,\"warehouse\":\"MANILA-DC1\"}"),
        )
        .expect("insert triple 1");
    let t2 = mem
        .insert_holographic_triple(
            "triple:inv42_billed_sap",
            "erp:invoice:INV-2026-0042",
            "BILLED_THROUGH",
            "erp:provider:sap_s4hana",
            Some(b"{\"company_code\":\"1000\"}"),
        )
        .expect("insert triple 2");
    let t3 = mem
        .insert_holographic_triple(
            "triple:doc_evidences_inv42",
            "office365:doc:capex-q4",
            "EVIDENCES_ENTITY",
            "erp:invoice:INV-2026-0042",
            Some(b"{\"version\":3}"),
        )
        .expect("insert triple 3");

    // Superpose all 3 ontology triples into a single 256-byte holographic graph trace
    let superposed_graph = HyperVector::bundle(&[t1, t2, t3]).expect("bundle holographic triples");
    let recalled_sku = mem
        .recall_holographic_object(
            &superposed_graph,
            "erp:invoice:INV-2026-0042",
            "CONSUMES_SKU",
            2,
        )
        .expect("unbind object from superposed graph");
    assert_eq!(recalled_sku[0].key, "erp:sku:NPU-TILE-900:MANILA-DC1");
    assert!(recalled_sku[0].similarity > 0.25);

    // 2. Compress historical telemetry, code state, and redundant duplicate + zero-entropy slop
    let base_code_payload = b"pub fn route_npu_zero_copy(slot: usize) -> f32 { 1.0 }".repeat(8);
    let base_hv = HyperVector::from_text(
        "zero copy npu cognitive tensor router mojo simd kernel",
        DEFAULT_HDV_WORDS,
    )
    .unwrap();
    let receipt_orig = mem
        .insert_compressed_state(
            "code:npu_router:v1",
            "code_state",
            &base_code_payload,
            &base_hv,
            Some("{\"rev\":1}".to_string()),
        )
        .expect("compress code state v1");
    assert!(receipt_orig.compressed_bytes < receipt_orig.raw_bytes);

    // Near-duplicate hypervector (flip 4 bits out of 2048 -> similarity ~ 0.996 >= 0.90)
    let mut near_dup_words = base_hv.words.clone();
    near_dup_words[0] ^= 0b1111;
    let near_dup_hv = HyperVector::from_words(near_dup_words).unwrap();
    let telemetry_dup_payload = b"{\"otel_span\":\"npu_router_tick\",\"p99_us\":14.2}";
    mem.insert_compressed_state(
        "telemetry:npu_router:dup",
        "telemetry",
        telemetry_dup_payload,
        &near_dup_hv,
        Some("{\"duplicate_of\":\"code:npu_router:v1\"}".to_string()),
    )
    .expect("compress duplicate telemetry");

    // Degenerate zero-entropy slop vector (all zeros -> bit density 0.0 < 0.05)
    let slop_hv = HyperVector::zeros(DEFAULT_HDV_WORDS);
    mem.insert("slop:all_zeros", &slop_hv, None).unwrap();

    let count_before = mem.len();
    let prune_report = mem
        .zeroslop_semantic_prune(0.90)
        .expect("zeroslop semantic prune");
    assert_eq!(prune_report.total_before, count_before);
    assert_eq!(prune_report.degenerate_slop_evicted, 1);
    assert!(prune_report.folded_into_prototypes >= 1);
    assert!(prune_report.active_after < prune_report.total_before);

    // 3. Verify 100% loss-free recovery of BOTH kept and folded historical payloads!
    let recovered_code = mem
        .recall_lossless_payload("code:npu_router:v1")
        .expect("recover kept payload")
        .expect("code payload present");
    assert_eq!(recovered_code, base_code_payload);

    let recovered_folded_telemetry = mem
        .recall_lossless_payload("telemetry:npu_router:dup")
        .expect("recover folded payload")
        .expect("folded telemetry payload preserved losslessly");
    assert_eq!(recovered_folded_telemetry, telemetry_dup_payload);
    assert_eq!(
        mem.resolve_representative_key("telemetry:npu_router:dup").as_deref(),
        Some("code:npu_router:v1")
    );
}
