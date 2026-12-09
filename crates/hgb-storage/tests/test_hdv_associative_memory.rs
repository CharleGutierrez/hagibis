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
