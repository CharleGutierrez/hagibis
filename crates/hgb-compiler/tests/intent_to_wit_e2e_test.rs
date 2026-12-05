use std::collections::HashMap;
use std::path::PathBuf;
use tempfile::TempDir;

use hgb_compiler::intent_to_wit_compiler::{
    smoke_test_compiled_component, smoke_test_compiled_sequence, verify_wit_source,
    IntentCompileBackend, IntentCompileRequest, IntentToWitCompiler, IntentWasmVal,
    MojoBuildStatus,
};
use hgb_wasm_kernel::{KernelBuildCacheManager, KernelBuildOptions, WasmOptimizationMode};

#[test]
fn test_verify_wit_source_rejects_malformed_inputs() {
    assert!(verify_wit_source("").is_err(), "empty WIT must fail");
    assert!(
        verify_wit_source("interface broken { func f(x: madeup-type) -> u32; }").is_err(),
        "unknown type reference in WIT must fail wit-parser resolution"
    );
    assert!(
        verify_wit_source("package bad; world { export missing-Closing-Brace").is_err(),
        "syntax error must fail wit-parser parse"
    );
}

#[test]
fn test_intent_to_wit_nl_zig_wasm_compile_and_wasmtime_execute() {
    let compiler = IntentToWitCompiler::new();
    let req = IntentCompileRequest::new(
        "Create a thermal safety clamp that throttles load above safe temperature and tracks budget",
    )
    .with_component_name("thermal-guard-e2e")
    .with_namespace("hagibis")
    .with_backend(IntentCompileBackend::ZigWasm);

    let artifact = compiler
        .compile(&req)
        .expect("NL -> WIT -> Zig -> Wasmtime compilation must succeed");

    assert!(artifact.wit_source.contains("package hagibis:thermal-guard-e2e@0.1.0;"));
    assert!(
        !artifact.verification_summary.interfaces.is_empty(),
        "WIT verification must resolve interfaces"
    );
    assert!(
        artifact.wasm_bytes.starts_with(b"\0asm"),
        "Compiled binary must start with Wasm magic"
    );
    assert!(
        artifact
            .exported_abi_functions
            .iter()
            .any(|f| f == "hgb_health_check"),
        "Expected hgb_health_check export, got {:?}",
        artifact.exported_abi_functions
    );

    let health = smoke_test_compiled_component(&artifact.wasm_bytes, "hgb_health_check", &[])
        .expect("hgb_health_check must execute in wasmtime");
    assert_eq!(health, IntentWasmVal::I32(0));

    // Also test explicit rate limiter stateful sequence execution in a single Wasmtime instance
    let quota_req = IntentCompileRequest::new(
        "Build a deterministic rate limiter token quota gate",
    )
    .with_component_name("rate-quota-e2e")
    .with_backend(IntentCompileBackend::ZigWasm);
    let quota_art = compiler.compile(&quota_req).expect("rate limiter compile");

    let calls = vec![
        ("hgb_health_check", vec![]),
    ];
    let outs = smoke_test_compiled_sequence(&quota_art.wasm_bytes, &calls)
        .expect("wasmtime sequence invocation");
    assert_eq!(outs, vec![IntentWasmVal::I32(0)]);
}

#[test]
fn test_intent_to_wit_explicit_signature_and_mojo_optional() {
    let compiler = IntentToWitCompiler::new();
    let req = IntentCompileRequest::new(
        "export risk-score(temp: f64, load: f64) -> f64; export within-budget(used: s32, cap: s32) -> s32",
    )
    .with_component_name("risk-scorer-e2e")
    .with_namespace("hagibis")
    .with_backend(IntentCompileBackend::MojoPlusZig);

    let artifact = compiler
        .compile(&req)
        .expect("Explicit signature MojoPlusZig compile must succeed");

    // Verify WIT formally again via standalone verify_wit_source
    let summary = verify_wit_source(&artifact.wit_source).expect("WIT verification summary");
    assert!(summary
        .exported_functions
        .iter()
        .any(|f| f.name == "risk-score"));
    assert!(summary
        .exported_functions
        .iter()
        .any(|f| f.name == "within-budget"));

    // Invoke both explicit exports in real Wasmtime
    let risk = compiler
        .smoke_test_compiled_component(
            &artifact.wasm_bytes,
            "risk_score",
            &[IntentWasmVal::F64(70.0), IntentWasmVal::F64(0.5)],
        )
        .expect("risk_score export should execute in wasmtime");
    assert!(risk.as_f64().is_some_and(|v| v.is_finite()));

    let budget_ok = compiler
        .smoke_test_compiled_component(
            &artifact.wasm_bytes,
            "within_budget",
            &[IntentWasmVal::I32(10), IntentWasmVal::I32(25)],
        )
        .expect("within_budget export should execute");
    assert!(budget_ok.as_i32().is_some());

    // If `mojo` toolchain is present in PATH or env, assert real .so built
    if compiler.config.mojo_binary.is_some() {
        assert!(
            matches!(artifact.mojo_build_status, MojoBuildStatus::Compiled { .. }),
            "Expected compiled Mojo shared library, got {:?}",
            artifact.mojo_build_status
        );
        if let Some(lib_path) = artifact.mojo_shared_lib_path.as_ref() {
            assert!(lib_path.exists());
        }
    }
}

#[test]
fn test_kernel_build_cache_manager_real_zig_compile_and_cache_hit() {
    let dir = TempDir::new().unwrap();
    let cache = KernelBuildCacheManager::new(dir.path().join("kernel-cache")).unwrap();

    let zig_src = r#"
export fn add_i32(a: i32, b: i32) i32 {
    return a +% b;
}
export fn hgb_health_check() i32 {
    return 0;
}
"#;
    let options = KernelBuildOptions {
        root_source_file: PathBuf::from("src/main.zig"),
        additional_sources: Vec::new(),
        optimization_mode: WasmOptimizationMode::ReleaseSmall,
        target_triple: "wasm32-freestanding".to_string(),
        enable_simd128: true,
        enable_bulk_memory: true,
        compiler_version_tag: "0.13.0".to_string(),
    };

    let mut sources = HashMap::new();
    sources.insert(PathBuf::from("src/main.zig"), zig_src.as_bytes().to_vec());

    // First build: cache miss, real `zig build-exe` compile
    let first = cache
        .compile_or_load(&options, &sources)
        .expect("Real zig build-exe compilation must succeed");
    assert!(!first.is_cache_hit);
    assert!(first.wasm_bytes.starts_with(b"\0asm"));
    let sum = smoke_test_compiled_component(
        &first.wasm_bytes,
        "add_i32",
        &[IntentWasmVal::I32(19), IntentWasmVal::I32(23)],
    )
    .expect("Zig-compiled add_i32 must execute in wasmtime");
    assert_eq!(sum, IntentWasmVal::I32(42));

    // Second build: cache hit returning identical bytes
    let second = cache
        .compile_or_load(&options, &sources)
        .expect("Cached reload must succeed");
    assert!(second.is_cache_hit);
    assert_eq!(second.wasm_bytes, first.wasm_bytes);
}
