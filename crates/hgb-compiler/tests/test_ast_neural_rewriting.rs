//! Zero-mock integration tests for Autonomous Neural Rewriting & AST Vector Indexing

use std::fs;
use tempfile::tempdir;

use hgb_compiler::ast_neural_rewriter::{
    AnomalyKind, AstFeatureExtractor, AutonomousNeuralAstRewriter, AutonomousNeuralRewriter,
    CodebaseAstCrawler, PrecompiledHealingTensorCache, TelemetryIncident,
};
use hgb_storage::codebase_function_ast_index::{
    CodebaseFunctionAstStore, FunctionAstMetadata, FUNCTION_AST_VECTOR_DIM,
};

#[test]
fn test_ast_syn_extraction_features_and_embedding() {
    let rust_source = r#"
        /// Critical dot product kernel for SIMD tensor arithmetic
        #[inline]
        pub unsafe fn fast_simd_dot(a: &[f32], b: &[f32]) -> f32 {
            let mut sum = 0.0f32;
            if a.len() == b.len() && !a.is_empty() {
                for i in 0..a.len() {
                    sum += a.get_unchecked(i) * b.get_unchecked(i);
                }
            }
            sum
        }
    "#;

    let parsed: syn::ItemFn = syn::parse_str(rust_source).expect("parse fn");
    let (meta, embedding) = AstFeatureExtractor::extract_from_item_fn(
        &parsed,
        "hgb-compiler",
        "crates/hgb-compiler/src/simd.rs",
    );

    assert_eq!(meta.function_name, "fast_simd_dot");
    assert!(meta.is_unsafe);
    assert!(!meta.is_async);
    assert!(meta.has_simd);
    assert_eq!(meta.cyclomatic_complexity, 4); // 1 base + 1 if + 1 && + 1 for
    assert!(meta.ast_depth >= 3);
    assert!(meta.token_entropy > 2.0);
    assert!(meta.docstring.as_ref().unwrap().contains("SIMD tensor arithmetic"));
    assert_eq!(embedding.len(), FUNCTION_AST_VECTOR_DIM);

    // Verify Euclidean L2 unit norm
    let l2_norm: f32 = embedding.iter().map(|x| x * x).sum::<f32>().sqrt();
    assert!((l2_norm - 1.0).abs() < 1e-4, "L2 norm must be 1.0");
}

#[test]
fn test_codebase_crawler_and_neural_rewriting_pipeline() {
    let temp = tempdir().expect("tempdir");
    let db_path = temp.path().join("codebase_asts.lance");
    let store = CodebaseFunctionAstStore::open_or_create(&db_path).expect("store");

    // 1. Index a pre-optimized pattern into LanceDB
    let pre_optimized_source = r#"
        pub fn pre_optimized_dot(a: &[f32], b: &[f32]) -> f32 {
            let len = a.len();
            let chunks = len / 8;
            let mut sum0 = 0.0f32;
            for i in 0..chunks {
                let base = i * 8;
                sum0 += a[base] * b[base];
            }
            sum0
        }
    "#;

    let parsed_opt: syn::ItemFn = syn::parse_str(pre_optimized_source).unwrap();
    let (mut opt_meta, opt_vec) = AstFeatureExtractor::extract_from_item_fn(
        &parsed_opt,
        "hgb-compiler",
        "crates/hgb-compiler/src/simd_vectorizer.rs",
    );
    opt_meta.has_simd = true;
    opt_meta.optimization_tags = vec!["pre_optimized".to_string(), "simd_vectorized".to_string()];

    store.index_function(&opt_meta, &opt_vec).expect("index opt");

    // 2. Simulate telemetry detecting performance regression on an unoptimized loop
    let slow_source = r#"
        pub fn compute_dot(a: &[f32], b: &[f32]) -> f32 {
            let mut sum = 0.0f32;
            for i in 0..a.len() {
                sum += a[i] * b[i];
            }
            sum
        }
    "#;

    let incident = TelemetryIncident {
        incident_id: "perf-reg-404".to_string(),
        kind: AnomalyKind::PerformanceRegression,
        affected_crate: "hgb-mesh".to_string(),
        affected_file: "crates/hgb-mesh/src/vector_fabric.rs".to_string(),
        function_name: "compute_dot".to_string(),
        metric_name: "cpu_latency_ns".to_string(),
        observed_value: 3200.0,
        baseline_value: 400.0,
        description: "Severe 8x latency regression detected in element-wise scalar loop".to_string(),
    };

    let rewriter = AutonomousNeuralRewriter::new(store.clone());
    let refactor_res = rewriter.handle_telemetry_incident(&incident, slow_source).expect("rewrite");

    assert_eq!(refactor_res.function_name, "compute_dot");
    assert!(refactor_res.syntax_verified);
    assert!(refactor_res.refactored_source.contains("chunks = len / 8"));
    assert!(refactor_res.refactored_source.contains("sum0 + sum1"));
    assert!(refactor_res.applied_rule.contains("SIMD_UNROLLING_VECTORIZATION"));

    // Verify syntax invariance formally with syn
    let syntax_tree = syn::parse_file(&refactor_res.refactored_source);
    assert!(syntax_tree.is_ok(), "Refactored code must be 100% valid compilable Rust syntax");
}

#[test]
fn test_crawl_crate_source_tree() {
    let temp = tempdir().expect("tempdir");
    let src_dir = temp.path().join("src");
    fs::create_dir_all(&src_dir).expect("create src");

    let sample_code = r#"
        pub fn alpha(x: i32) -> i32 { x + 1 }
        pub fn beta(y: i32) -> i32 { y * 2 }
        impl MyStruct {
            pub fn gamma(&self) -> bool { true }
        }
    "#;
    fs::write(src_dir.join("lib.rs"), sample_code).expect("write lib.rs");

    let extracted = CodebaseAstCrawler::crawl_crate(temp.path(), "hgb-test-crawl").expect("crawl");
    assert_eq!(extracted.len(), 3, "Expected alpha, beta, and MyStruct::gamma extracted");

    let names: Vec<String> = extracted.iter().map(|(m, _)| m.function_name.clone()).collect();
    assert!(names.contains(&"alpha".to_string()));
    assert!(names.contains(&"beta".to_string()));
    assert!(names.contains(&"MyStruct::gamma".to_string()));
}

#[test]
fn test_sub_ms_precompiled_healing_tensor_pipeline() {
    let temp = tempdir().expect("tempdir");
    let db_path = temp.path().join("precompiled_healing.lance");
    let store = CodebaseFunctionAstStore::open_or_create(&db_path).expect("store");

    let simd_src = r#"
        pub fn simd_dot_fast(a: &[f32], b: &[f32]) -> f32 {
            let chunks = a.len() / 8;
            let mut sum0 = 0.0f32;
            for i in 0..chunks {
                let base = i * 8;
                sum0 += a[base] * b[base];
            }
            sum0
        }
    "#;
    let parsed_simd: syn::ItemFn = syn::parse_str(simd_src).unwrap();
    let (mut simd_meta, simd_vec) = AstFeatureExtractor::extract_from_item_fn(
        &parsed_simd,
        "hgb-compiler",
        "crates/hgb-compiler/src/simd_vectorizer.rs",
    );
    simd_meta.has_simd = true;
    simd_meta.optimization_tags = vec!["pre_optimized".to_string(), "simd_vectorized".to_string()];

    // Build 256 precompiled AST patterns so lookup tests real multi-row INT8 compaction
    let mut patterns: Vec<(FunctionAstMetadata, Vec<f32>)> = Vec::with_capacity(256);
    patterns.push((simd_meta.clone(), simd_vec.clone()));
    for idx in 1..256 {
        let mut meta = FunctionAstMetadata::new(
            "hgb-synthetic",
            format!("src/mod_{}.rs", idx),
            format!("routine_{}", idx),
            format!("pub fn routine_{}()", idx),
            format!("pub fn routine_{}() {{ let x = {}; }}", idx, idx),
        );
        meta.optimization_tags = vec!["general_routine".to_string()];
        let vec = AstFeatureExtractor::generate_ast_vector(&meta, &meta.source_code);
        patterns.push((meta, vec));
    }

    // Verify deterministic compilation checksum parity (Mojo vs Rust fallback)
    let cache_a = PrecompiledHealingTensorCache::compile_from_patterns(&patterns).unwrap();
    let cache_b = PrecompiledHealingTensorCache::compile_from_patterns(&patterns).unwrap();
    let cache_fb = PrecompiledHealingTensorCache::compile_from_patterns_fallback(&patterns).unwrap();
    assert!(cache_a.verify_checksum());
    assert_eq!(cache_a.canonical_checksum, cache_b.canonical_checksum);
    assert_eq!(cache_a.canonical_checksum, cache_fb.canonical_checksum);
    assert_eq!(cache_a.weights_i8, cache_fb.weights_i8);

    // Precompile via AutonomousNeuralAstRewriter
    store.index_function(&simd_meta, &simd_vec).unwrap();
    let mut rewriter = AutonomousNeuralAstRewriter::new(store);
    let compiled_from_store = rewriter.precompile_healing_tensors().unwrap();
    assert_eq!(compiled_from_store, 1);

    let compiled_256 = rewriter.precompile_healing_patterns(&patterns).unwrap();
    assert_eq!(compiled_256, 256);

    let slow_scalar_snippet = r#"
        pub fn compute_dot_slow(a: &[f32], b: &[f32]) -> f32 {
            let mut sum = 0.0f32;
            for i in 0..a.len() {
                sum += a[i] * b[i];
            }
            sum
        }
    "#;

    // Warmup once for instruction cache / allocator
    let _ = rewriter
        .heal_from_precompiled_tensor_sub_ms(
            "performance latency regression in scalar f32 simd dot loop",
            slow_scalar_snippet,
        )
        .unwrap();

    let (healing_match, latency_us) = rewriter
        .heal_from_precompiled_tensor_sub_ms(
            "performance latency regression in scalar f32 simd dot loop",
            slow_scalar_snippet,
        )
        .expect("sub-ms healing");

    assert!(healing_match.syntax_verified);
    assert_eq!(healing_match.matched_function_name, "simd_dot_fast");
    assert!(healing_match.applied_rule.contains("SIMD_UNROLLING_VECTORIZATION"));
    assert!(healing_match.refactored_source.contains("chunks = len / 8"));
    assert!(syn::parse_file(&healing_match.refactored_source).is_ok());
    assert_eq!(healing_match.canonical_checksum, cache_a.canonical_checksum);
    assert!(
        latency_us < 1000,
        "Sub-ms AST healing must execute in < 1,000 µs, measured {} µs",
        latency_us
    );

    println!(
        "✔ [SUB-MS-HEAL] Matched '{}' (score={:.4}, mojo={}, checksum=0x{:016x}) in {} µs",
        healing_match.matched_function_name,
        healing_match.similarity_score,
        healing_match.compiled_with_mojo,
        healing_match.canonical_checksum,
        latency_us
    );
}
