//! Zero-mock integration tests for Enhancement #4:
//! - Persistent `ZeroSlopMutationCache` backed by `LanceDbVectorEngine` + manifest/JSONL on disk
//! - Exact content-addressable BLAKE3 cache hits bypassing full Stage 2 re-sanitization
//! - 128-D AST vector match + token-level structural auto-refactoring across renamed variables & wrappers
//! - Direct hooks in `CodebaseAstCrawler::crawl_source_string_with_cache` and `AutonomousNeuralAstRewriter`
//! - Real `PythonUnslopBridge` invocation of `scripts/unslop_sanitize.py --cache-db ... --record-healed ...`

use std::sync::Arc;
use tempfile::tempdir;

use hgb_compiler::ast_neural_rewriter::{
    AnomalyKind, AstFeatureExtractor, AutonomousNeuralAstRewriter, CodebaseAstCrawler,
    TelemetryIncident,
};
use hgb_compiler::unslop_sanitizer::UnslopMode;
use hgb_compiler::zeroslop_mutation_cache::{
    PythonUnslopBridge, ZeroSlopCacheHitKind, ZeroSlopCompilerIngestPipeline,
    ZeroSlopMutationCache,
};
use hgb_storage::codebase_function_ast_index::{
    CodebaseFunctionAstStore, FunctionAstMetadata, FUNCTION_AST_VECTOR_DIM,
};

#[test]
fn test_zeroslop_exact_and_vector_cache_reopen_persistence() {
    let dir = tempdir().expect("tempdir");
    let cache_dir = dir.path().join("zeroslop_store");

    let slop_mutex_pattern = r#"Sure! Here is the Rust implementation you requested:

```rust
pub fn read_shared_state(lock_ref: &Arc<Mutex<String>>) -> String {
    // Step 1: Acquire mutex guard and clone
    let _ = ();
    let guard = lock_ref.lock().unwrap();
    guard.clone().into()
}
```

Let me know if you need anything else!
"#;

    let healed_mutex_code = r#"pub fn read_shared_state(lock_ref: &Arc<Mutex<String>>) -> String {
    lock_ref.lock().map(|g| g.clone()).unwrap_or_default()
}"#;

    let recorded_hash: String;
    {
        let cache = ZeroSlopMutationCache::open_or_create(&cache_dir).expect("open_or_create");
        let rec = cache
            .record_healed_mutation(
                slop_mutex_pattern,
                healed_mutex_code,
                None,
                UnslopMode::RustSource,
            )
            .expect("record healed mutation");
        recorded_hash = rec.blake3_hash.clone();
        assert_eq!(recorded_hash.len(), 64);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.lance_count(), 1);
        cache.flush().expect("flush cache");
    }

    // Re-open cache from disk and verify exact content-addressable hit
    {
        let reopened = ZeroSlopMutationCache::open_or_create(&cache_dir).expect("reopen 1");
        assert_eq!(reopened.len(), 1);
        assert_eq!(reopened.lance_count(), 1);

        let pipeline = ZeroSlopCompilerIngestPipeline::new(reopened);
        let res_exact = pipeline
            .ingest(slop_mutex_pattern, UnslopMode::RustSource)
            .expect("ingest exact");

        assert!(res_exact.cache_hit);
        assert_eq!(res_exact.hit_kind, ZeroSlopCacheHitKind::ExactContentAddressable);
        assert_eq!(res_exact.similarity_score, 1.0);
        assert_eq!(res_exact.matched_blake3_hash, recorded_hash);
        assert_eq!(res_exact.applied_hit_count, 1);
        assert!(res_exact.ast_syntax_valid);
        assert_eq!(res_exact.healed_code, healed_mutex_code);
        assert!(syn::parse_file(&res_exact.healed_code).is_ok());
        assert!(res_exact.tokens_saved > 10);
        assert!(res_exact.estimated_compile_ms_saved > 0.0);
    }

    // Re-open again without prior flush and verify journal replay + 128-D AST vector match
    // on structurally mutated & renamed-variable recurring LLM slop BEFORE compiler ingest.
    let mutated_slop_variant = r#"Certainly! Below is the corrected function:

```rust
pub fn fetch_cached_label(state_mtx: &Arc<Mutex<String>>) -> String {
    // Step 1: Lock mutex and copy string
    let _ = ();
    let active_guard = state_mtx.lock().unwrap();
    { active_guard.clone().into() }
}
```

Hope this helps!
"#;

    {
        let reopened2 = ZeroSlopMutationCache::open_or_create(&cache_dir).expect("reopen 2");
        let rec_before = reopened2.get_record(&recorded_hash).expect("persisted record");
        assert_eq!(rec_before.hit_count, 1);
        assert_eq!(reopened2.telemetry().exact_cache_hits, 1);

        let pipeline = ZeroSlopCompilerIngestPipeline::new(reopened2);
        let res_vec = pipeline
            .ingest(mutated_slop_variant, UnslopMode::RustSource)
            .expect("ingest vector match");

        assert!(res_vec.cache_hit);
        assert_eq!(
            res_vec.hit_kind,
            ZeroSlopCacheHitKind::VectorSimilarityRefactor
        );
        assert!(
            res_vec.similarity_score >= 0.90,
            "Expected >= 0.90 cosine similarity, got {}",
            res_vec.similarity_score
        );
        assert_eq!(res_vec.matched_blake3_hash, recorded_hash);
        assert_eq!(res_vec.applied_hit_count, 2);
        assert!(res_vec.ast_syntax_valid);
        assert!(
            res_vec
                .healed_code
                .contains("pub fn fetch_cached_label(state_mtx: &Arc<Mutex<String>>) -> String"),
            "Unexpected refactored signature: {}",
            res_vec.healed_code
        );
        assert!(
            res_vec
                .healed_code
                .contains("state_mtx.lock().map(|g| g.clone()).unwrap_or_default()"),
            "Expected token-level refactored body: {}",
            res_vec.healed_code
        );
        assert!(!res_vec.healed_code.contains("clone().into()"));
        assert!(syn::parse_file(&res_vec.healed_code).is_ok());

        // Type-incompatible fresh pattern must NOT falsely match mutex/String rule -> Stage 2 learns it
        let unrelated_slop = r#"Sure! Here's a numeric accumulator:
```rust
pub fn sum_samples(values: &[f32]) -> f32 {
    // Step 1: Initialize accumulator
    let mut acc = 0.0f32;
    let _ = ();
    for v in values {
        acc += *v;
    }
    { acc }
}
```
"#;
        let res_fresh = pipeline
            .ingest(unrelated_slop, UnslopMode::RustSource)
            .expect("ingest fresh");
        assert!(!res_fresh.cache_hit);
        assert_eq!(res_fresh.hit_kind, ZeroSlopCacheHitKind::FreshSanitization);
        assert!(res_fresh.ast_syntax_valid);
        assert!(syn::parse_file(&res_fresh.healed_code).is_ok());
        assert!(!res_fresh.healed_code.contains("let _ = ();"));
        assert!(!res_fresh.healed_code.contains("Step 1:"));

        let tel = pipeline.telemetry();
        assert_eq!(tel.exact_cache_hits, 1);
        assert_eq!(tel.vector_cache_hits, 1);
        assert_eq!(tel.fresh_sanitizations, 1);
        assert!(tel.tokens_saved_total > 20);
        assert!(tel.estimated_compile_ms_saved > 10.0);
        assert_eq!(pipeline.cache().len(), 2);
    }
}

#[test]
fn test_crawler_and_neural_rewriter_zeroslop_hooks() {
    let dir = tempdir().expect("tempdir");
    let cache = ZeroSlopMutationCache::open_or_create(dir.path().join("zeroslop_hooks"))
        .expect("open cache");

    let slop_vec_push = r#"Here is the buffer copy helper:
```rust
pub fn copy_bytes_slop(src: &[u8]) -> Vec<u8> {
    // Step 1: Initialize output vector
    let _ = ();
    let mut dst = Vec::new();
    for item in src {
        dst.push(item.clone().into());
    }
    { dst }
}
```
Let me know if you need anything else!
"#;
    let healed_vec_copy = r#"pub fn copy_bytes_slop(src: &[u8]) -> Vec<u8> {
    let mut dst = Vec::with_capacity(src.len());
    dst.extend_from_slice(src);
    dst
}"#;

    cache
        .record_healed_mutation(slop_vec_push, healed_vec_copy, None, UnslopMode::RustSource)
        .expect("record vec mutation");

    let pipeline = Arc::new(ZeroSlopCompilerIngestPipeline::new(cache));

    // Hook 1: CodebaseAstCrawler::crawl_source_string_with_cache intercepts renamed LLM slop BEFORE syn
    let mutated_crawler_input = r#"Certainly! Here is your byte helper:
```rust
pub fn duplicate_payload(payload: &[u8]) -> Vec<u8> {
    // Step 1: Allocate vec
    let _ = ();
    let mut cloned_buf = Vec::new();
    for b in payload {
        cloned_buf.push(b.clone().into());
    }
    cloned_buf
}
```
"#;
    let (crawled, ingest_res) = CodebaseAstCrawler::crawl_source_string_with_cache(
        mutated_crawler_input,
        "hgb-mesh",
        "src/codec.rs",
        &pipeline,
    )
    .expect("crawl_source_string_with_cache");

    assert!(ingest_res.cache_hit);
    assert_eq!(
        ingest_res.hit_kind,
        ZeroSlopCacheHitKind::VectorSimilarityRefactor
    );
    assert_eq!(crawled.len(), 1);
    assert_eq!(crawled[0].0.function_name, "duplicate_payload");
    assert!(crawled[0].0.source_code.contains("with_capacity"));
    assert!(crawled[0].0.source_code.contains("extend_from_slice"));
    assert!(!crawled[0].0.source_code.contains("into"));
    assert!(!crawled[0].0.source_code.contains(". clone"));

    // Hook 2: AutonomousNeuralAstRewriter ingests via pipeline, caches learned rewrite, and hits on repeat
    let lance_dir = dir.path().join("ast_store.lance");
    let store = CodebaseFunctionAstStore::open_or_create(&lance_dir).expect("open ast store");

    let mut opt_meta = FunctionAstMetadata::new(
        "hgb-compiler",
        "crates/hgb-compiler/src/simd_vectorizer.rs",
        "simd_dot_fast",
        "pub fn simd_dot_fast(a: &[f32], b: &[f32]) -> f32",
        "pub fn simd_dot_fast(a: &[f32], b: &[f32]) -> f32 { let chunks = a.len() / 8; 0.0 }",
    );
    opt_meta.has_simd = true;
    opt_meta.optimization_tags = vec!["pre_optimized".to_string(), "simd_vectorized".to_string()];
    let opt_vec = AstFeatureExtractor::generate_unslopped_ast_vector(&opt_meta, &opt_meta.source_code);
    assert_eq!(opt_vec.len(), FUNCTION_AST_VECTOR_DIM);
    store.index_function(&opt_meta, &opt_vec).expect("index pattern");

    let rewriter = AutonomousNeuralAstRewriter::new(store).with_zeroslop_pipeline(pipeline.clone());

    let slow_bloated = r#"Sure! Here's your dot product function:
```rust
pub fn scalar_dot_slop(a: &[f32], b: &[f32]) -> f32 {
    // Step 1: Initialize sum
    let mut sum = 0.0f32;
    let _ = ();
    for i in 0..a.len() {
        sum += a[i] * b[i];
    }
    { sum }
}
```
"#;
    let incident = TelemetryIncident {
        incident_id: "zeroslop-hook-101".to_string(),
        kind: AnomalyKind::PerformanceRegression,
        affected_crate: "hgb-mesh".to_string(),
        affected_file: "crates/hgb-mesh/src/dot.rs".to_string(),
        function_name: "scalar_dot_slop".to_string(),
        metric_name: "latency_ns".to_string(),
        observed_value: 2500.0,
        baseline_value: 300.0,
        description: "Scalar loop latency regression".to_string(),
    };

    let (first_res, first_ingest) = rewriter
        .ingest_and_handle_telemetry_incident(&incident, slow_bloated)
        .expect("first rewriter ingest");
    assert!(first_res.syntax_verified);
    assert!(first_res.refactored_source.contains("chunks = len / 8"));
    assert!(!first_ingest.expect("ingest").cache_hit);

    // Second invocation with identical slop hits cached semantic AST mutation immediately
    let (second_res, second_ingest) = rewriter
        .ingest_and_handle_telemetry_incident(&incident, slow_bloated)
        .expect("second rewriter ingest");
    let second_ingest = second_ingest.expect("ingest 2");
    assert!(second_ingest.cache_hit);
    assert_eq!(
        second_ingest.hit_kind,
        ZeroSlopCacheHitKind::ExactContentAddressable
    );
    assert!(second_res.syntax_verified);
    assert!(second_res.applied_rule.contains("ZEROSLOP_CACHED_AST_MUTATION"));
    assert!(second_res.refactored_source.contains("chunks = len / 8"));
}

#[test]
fn test_real_python_unslop_bridge_with_cache_db() {
    let dir = tempdir().expect("tempdir");
    let cache_dir = dir.path().join("rust_cache");
    let py_db_path = dir.path().join("python_zeroslop.sqlite");

    let bridge = PythonUnslopBridge::auto_discover(Some(py_db_path.clone()));
    assert!(
        bridge.enabled && bridge.script_path.exists(),
        "Expected scripts/unslop_sanitize.py to exist at {}",
        bridge.script_path.display()
    );

    // 1. Real subprocess call recording a healed Python pattern via `--cache-db ... --record-healed`
    let py_slop = r#"Here is the Python helper:
```python
def compute_sum(items):
    # Step 1: Sum elements
    acc = 0
    for it in items:
        acc += it
    return acc
```
"#;
    let py_healed = "def compute_sum(items):\n    return sum(items)";
    let rec_res = bridge
        .invoke_record_healed(py_slop, py_healed, "python")
        .expect("invoke_record_healed");
    assert!(rec_res.recorded);
    assert_eq!(rec_res.detected_mode, "python");
    assert!(py_db_path.exists());

    // 2. Wire PythonUnslopBridge into ZeroSlopCompilerIngestPipeline
    let cache = ZeroSlopMutationCache::open_or_create(&cache_dir).expect("open rust cache");
    let pipeline = ZeroSlopCompilerIngestPipeline::new(cache).with_python_bridge(bridge);

    let fresh_py_slop = r#"Sure! Here is a Python parser helper:
```python
import json
import json

def parse_payload(raw_text: str) -> dict:
    # Step 1: Parse json payload
    return json.loads(raw_text)
```
Let me know if you need anything else!
"#;
    let res1 = pipeline
        .ingest(fresh_py_slop, UnslopMode::AutoDetect)
        .expect("python bridge fresh ingest");
    assert!(res1.python_bridge_used);
    assert!(res1.ast_syntax_valid);
    assert_eq!(res1.detected_dialect, "python");
    assert_eq!(res1.healed_code.matches("import json").count(), 1);
    assert!(!res1.healed_code.contains("Step 1:"));
    assert!(!res1.cache_hit);

    // Repeating same Python slop now hits Rust ZeroSlopMutationCache Stage 1 without spawning Python
    let res2 = pipeline
        .ingest(fresh_py_slop, UnslopMode::AutoDetect)
        .expect("python cached ingest");
    assert!(res2.cache_hit);
    assert_eq!(res2.hit_kind, ZeroSlopCacheHitKind::ExactContentAddressable);
    assert!(!res2.python_bridge_used);
    assert_eq!(res2.healed_code, res1.healed_code);
}
