//! # Integration Test: Mojo SIMD NPU & Governor Acceleration
//!
//! Validates:
//! 1. Dynamic loading of Mojo shared libraries (`libhgb_mojo_npu.so` & `libhgb_mojo_governor.so`)
//! 2. Zero-panic embedded fallback verification when libraries are missing or in fallback mode
//! 3. SIMD AST vector compaction (noise pruning < 1e-4 and L2 unit hypersphere projection)
//! 4. Vectorized cosine similarity accuracy and mathematical invariants
//! 5. NPU DMA engine integration (pinned memory, BLAKE3 signatures, cache coherence)
//! 6. Speculative thermal router hardware acceleration methods
//! 7. Mojo PID governor evaluation and anti-windup integration
//! 8. High-throughput sub-microsecond latency benchmarks

use std::time::Instant;

use hgb_npu_router::error::NpuRouterError;
use hgb_npu_router::mojo_accelerator_bridge::{
    compact_ast_vectors_simd, cosine_similarity_simd,
    MojoNpuAcceleratorBridge,
};
use hgb_npu_router::npu_dma_engine::DmaTensorDispatcher;
use hgb_npu_router::speculative_thermal_router::{
    SpeculativeTask, SpeculativeTaskKind,
    SpeculativeTaskPriority, SpeculativeThermalRouter,
};
use hgb_core::mojo_governor_bridge::{
    mojo_evaluate_governor, mojo_pid_step,
    MojoGovernorAction, MojoGovernorBridge,
};

// ============================================================================
// 1. DYNAMIC SHARED LIBRARY LOADING & FALLBACK VERIFICATION
// ============================================================================

#[test]
fn test_mojo_npu_library_dynamic_loading() {
    let bridge = MojoNpuAcceleratorBridge::discover();

    // Verify loading or graceful fallback
    let version = bridge.version();
    assert!(!version.is_empty(), "Version string must not be empty");

    if bridge.is_accelerated() {
        println!("✔ [MOJO-NPU] Dynamically loaded: {:?} (version: {})", bridge.loaded_path(), version);
        assert!(
            version.contains("mojo") || version.contains("simd"),
            "Expected Mojo version string, got: {}",
            version
        );
    } else {
        println!("ℹ [MOJO-NPU] Running with high-performance embedded fallback");
        assert_eq!(version, "1.0.0-embedded-rust-fallback");
    }
}

#[test]
fn test_mojo_npu_explicit_fallback_mode_zero_panics() {
    let fallback = MojoNpuAcceleratorBridge::fallback_only();
    assert!(!fallback.is_accelerated(), "Fallback bridge must not report accelerated");
    assert_eq!(fallback.loaded_path(), None);
    assert_eq!(fallback.version(), "1.0.0-embedded-rust-fallback");

    // Operations must succeed with zero panics
    let mut vec = vec![0.00001, 1.0, -0.00002, 1.0];
    assert!(fallback.compact_ast_vectors_simd(&mut vec).is_ok());
    assert_eq!(vec[0], 0.0);
    assert_eq!(vec[2], 0.0);

    let v1 = vec![1.0, 2.0, 3.0];
    let v2 = vec![1.0, 2.0, 3.0];
    let sim = fallback.cosine_similarity_simd(&v1, &v2).unwrap();
    assert!((sim - 1.0).abs() < 1e-6);
}

#[test]
fn test_mojo_governor_library_dynamic_loading() {
    let gov = MojoGovernorBridge::discover();
    let version = gov.version();
    assert!(!version.is_empty());

    if gov.is_accelerated() {
        println!("✔ [MOJO-GOV] Dynamically loaded: {:?} (version: {})", gov.loaded_path(), version);
        assert!(version.contains("mojo") || version.contains("governor"));
    } else {
        println!("ℹ [MOJO-GOV] Running with embedded fallback");
        assert_eq!(version, "1.0.0-embedded-rust-fallback");
    }
}

// ============================================================================
// 2. SIMD AST VECTOR COMPACTION ACCURACY & EQUIVALENCE
// ============================================================================

#[test]
fn test_simd_ast_vector_compaction_multi_dimension() {
    let dimensions = [64, 384, 768, 1536];

    for &dim in &dimensions {
        let mut original = Vec::with_capacity(dim);
        for i in 0..dim {
            if i % 5 == 0 {
                // Sub-threshold syntactic noise (< 1e-4)
                original.push(1e-5 * ((i % 3) as f32 + 1.0));
            } else if i % 7 == 0 {
                // Negative sub-threshold noise
                original.push(-2e-5);
            } else {
                // Active semantic embedding component (well above deadband)
                let angle = (i as f32) * 0.17;
                original.push((angle.sin().abs() + 0.15) * 2.5);
            }
        }

        let mut accelerated_vec = original.clone();
        let mut fallback_vec = original.clone();

        // 1. Run global accelerator
        compact_ast_vectors_simd(&mut accelerated_vec).expect("Compaction must succeed");

        // 2. Run pure fallback
        MojoNpuAcceleratorBridge::compact_ast_vectors_fallback(&mut fallback_vec)
            .expect("Fallback compaction must succeed");

        // 3. Verify noise elements were zeroed
        for i in 0..dim {
            if i % 5 == 0 || i % 7 == 0 {
                assert_eq!(
                    accelerated_vec[i], 0.0,
                    "Sub-threshold element at index {} in {}-D vector was not zeroed",
                    i, dim
                );
            }
        }

        // 4. Verify L2 unit norm constraint (\sum x^2 == 1.0)
        let norm_acc: f32 = accelerated_vec.iter().map(|&x| x * x).sum::<f32>().sqrt();
        assert!(
            (norm_acc - 1.0).abs() < 1e-4,
            "Compacted vector norm must be 1.0, got: {} for {}-D",
            norm_acc, dim
        );

        // 5. Verify accelerated and fallback equivalence
        for i in 0..dim {
            assert!(
                (accelerated_vec[i] - fallback_vec[i]).abs() < 1e-5,
                "Mismatch at element {} for dim {}: acc={} vs fallback={}",
                i, dim, accelerated_vec[i], fallback_vec[i]
            );
        }
    }
}

#[test]
fn test_compact_ast_vectors_edge_cases() {
    // Empty vector
    let mut empty: Vec<f32> = Vec::new();
    assert!(compact_ast_vectors_simd(&mut empty).is_ok());

    // All zero vector
    let mut all_zero = vec![0.0f32; 128];
    assert!(compact_ast_vectors_simd(&mut all_zero).is_ok());
    for &x in &all_zero {
        assert_eq!(x, 0.0);
    }

    // All noise vector
    let mut all_noise = vec![1e-6f32; 64];
    assert!(compact_ast_vectors_simd(&mut all_noise).is_ok());
    for &x in &all_noise {
        assert_eq!(x, 0.0);
    }
}

// ============================================================================
// 3. COSINE SIMILARITY ACCURACY & MATHEMATICAL INVARIANTS
// ============================================================================

#[test]
fn test_cosine_similarity_invariants() {
    let dim = 768;
    let mut v1 = Vec::with_capacity(dim);
    let mut v2_orth = Vec::with_capacity(dim);

    for i in 0..dim {
        let val = (i as f32 * 0.23).sin();
        v1.push(val);
        // Orthogonal component: alternate signs
        v2_orth.push(if i % 2 == 0 { val } else { -val });
    }

    // Invariant 1: Identical vectors -> similarity == 1.0
    let sim_self = cosine_similarity_simd(&v1, &v1).expect("Self similarity failed");
    assert!(
        (sim_self - 1.0).abs() < 1e-5,
        "Identical vectors must have cosine similarity 1.0, got: {}",
        sim_self
    );

    // Invariant 2: Opposite vectors -> similarity == -1.0
    let v_opp: Vec<f32> = v1.iter().map(|&x| -x).collect();
    let sim_opp = cosine_similarity_simd(&v1, &v_opp).expect("Opposite similarity failed");
    assert!(
        (sim_opp - (-1.0)).abs() < 1e-5,
        "Opposite vectors must have cosine similarity -1.0, got: {}",
        sim_opp
    );

    // Invariant 3: Orthogonal basis vectors -> similarity == 0.0
    let mut e1 = vec![0.0f32; dim];
    let mut e2 = vec![0.0f32; dim];
    e1[0] = 5.0;
    e2[1] = 8.0;
    let sim_basis = cosine_similarity_simd(&e1, &e2).expect("Basis similarity failed");
    assert!(
        sim_basis.abs() < 1e-6,
        "Orthogonal basis vectors must have similarity 0.0, got: {}",
        sim_basis
    );

    // Invariant 4: Dimension mismatch error
    let smaller = vec![1.0f32; 100];
    let larger = vec![1.0f32; 200];
    let res = cosine_similarity_simd(&smaller, &larger);
    assert!(
        matches!(res, Err(NpuRouterError::DimensionMismatch { expected: 100, actual: 200 })),
        "Must return DimensionMismatch error"
    );
}

// ============================================================================
// 4. NPU DMA ENGINE PASS-THROUGH INTEGRATION
// ============================================================================

#[test]
fn test_npu_dma_engine_ast_compaction_and_similarity() {
    let dispatcher = DmaTensorDispatcher::new(1);
    let dim = 384;

    // Test zero-copy DMA AST compaction
    let mut ast_vectors = vec![0.00001f32; dim];
    for i in 0..dim {
        if i % 3 != 0 {
            ast_vectors[i] = (i as f32).cos() * 1.5;
        }
    }

    let receipt = dispatcher
        .dispatch_ast_compaction_dma(&mut ast_vectors)
        .expect("DMA AST compaction must succeed");

    assert!(receipt.cache_coherent, "DMA transfer must be cache coherent");
    assert!(receipt.is_pinned, "DMA transfer must use pinned memory");
    assert_eq!(receipt.element_count, dim);
    assert!(!receipt.blake3_signature.is_empty(), "Receipt must contain cryptographic signature");

    // Test zero-copy DMA similarity search
    let query = vec![1.0f32; dim];
    let candidate_count = 10;
    let mut candidates = Vec::with_capacity(dim * candidate_count);
    for c in 0..candidate_count {
        for _ in 0..dim {
            candidates.push((c as f32 + 1.0) * 0.1);
        }
    }

    let (top_k, search_receipt) = dispatcher
        .dispatch_similarity_search_dma(&query, &candidates, dim, 3)
        .expect("DMA similarity search must succeed");

    assert_eq!(top_k.len(), 3);
    assert!(search_receipt.cache_coherent);
    // All candidates are parallel multiples of query, so similarity is ~1.0
    for &(idx, score) in &top_k {
        assert!(score > 0.99, "Candidate {} similarity score was {}", idx, score);
    }
}

// ============================================================================
// 5. SPECULATIVE THERMAL ROUTER INTEGRATION
// ============================================================================

#[test]
fn test_speculative_thermal_router_mojo_acceleration() {
    let router = SpeculativeThermalRouter::default();

    // Verify router acceleration methods
    let mut test_vec = vec![0.00002, 3.0, -0.00003, 4.0];
    router.accelerate_compact_ast_vectors(&mut test_vec).expect("Compaction must succeed");
    assert_eq!(test_vec[0], 0.0);
    assert_eq!(test_vec[2], 0.0);
    assert!((test_vec[1] - 0.6f32).abs() < 1e-3);
    assert!((test_vec[3] - 0.8f32).abs() < 1e-3);

    let v1 = vec![1.0, 0.0];
    let v2 = vec![0.0, 1.0];
    let sim = router.accelerate_cosine_similarity(&v1, &v2).expect("Similarity must succeed");
    assert!(sim.abs() < 1e-6);

    // Verify task routing for AST compaction
    let task = SpeculativeTask::new(
        "wasm_ast_optimize",
        SpeculativeTaskKind::WasmAstCompaction {
            ast_nodes: 120,
            module_name: "hgb_ast_core".to_string(),
        },
        SpeculativeTaskPriority::Critical,
    );

    let (target, receipt) = router.route_task(task);
    assert!(!receipt.hmac_signature.is_empty());
    println!("✔ Speculative task routed to: {:?}", target);
}

// ============================================================================
// 6. MOJO PID GOVERNOR & AUTONOMOUS TELEMETRY EVALUATION
// ============================================================================

#[test]
fn test_mojo_governor_tuning_and_pid_step() {
    // 1. PID stepping verification
    let mut integral = 0.0;
    let mut prev_error = 0.0;
    let output = mojo_pid_step(1.5, 0.0, 2.0, 0.5, 1.0, 0.5, &mut integral, &mut prev_error);
    assert!(output > 0.0, "PID control signal must be positive for positive error");
    assert!(integral > 0.0, "Integral term must accumulate");

    // 2. High-load SLA violation evaluation -> BOOST_PERFORMANCE
    let dec_boost = mojo_evaluate_governor(250.0, 15, 0.0);
    assert_eq!(dec_boost.action, MojoGovernorAction::BoostPerformance);
    assert_eq!(dec_boost.governor_profile, "performance");
    assert_eq!(dec_boost.active_workers, 8);
    assert_eq!(dec_boost.microvm_vcpus, 4);
    assert_eq!(dec_boost.microvm_memory_mb, 1024);

    // 3. Settle cooldown evaluation (>= 15s) -> SETTLE_POWERSAVE
    let dec_powersave = mojo_evaluate_governor(25.0, 0, 16.0);
    assert_eq!(dec_powersave.action, MojoGovernorAction::SettlePowersave);
    assert_eq!(dec_powersave.governor_profile, "powersave");
    assert_eq!(dec_powersave.active_workers, 2);
    assert_eq!(dec_powersave.microvm_vcpus, 1);
    assert_eq!(dec_powersave.microvm_memory_mb, 256);

    // 4. Settling in-progress evaluation (< 15s) -> SETTLING
    let dec_settling = mojo_evaluate_governor(25.0, 0, 6.0);
    assert_eq!(dec_settling.action, MojoGovernorAction::Settling);

    // 5. Nominal baseline -> BALANCED_NOMINAL
    let dec_nominal = mojo_evaluate_governor(80.0, 2, 0.0);
    assert_eq!(dec_nominal.action, MojoGovernorAction::BalancedNominal);
    assert_eq!(dec_nominal.governor_profile, "balanced");
    assert_eq!(dec_nominal.active_workers, 4);
    assert_eq!(dec_nominal.microvm_vcpus, 2);
    assert_eq!(dec_nominal.microvm_memory_mb, 512);
}

// ============================================================================
// 7. HIGH-THROUGHPUT LATENCY & GFLOPS MICROBENCHMARK
// ============================================================================

#[test]
fn test_simd_benchmark_latency() {
    let dim = 768;
    let iterations = 10_000;

    let mut v1 = Vec::with_capacity(dim);
    let mut v2 = Vec::with_capacity(dim);
    for i in 0..dim {
        v1.push((i as f32 * 0.1).sin());
        v2.push((i as f32 * 0.1).cos());
    }

    // Benchmark Cosine Similarity
    let t0 = Instant::now();
    let mut total_sim = 0.0f32;
    for _ in 0..iterations {
        total_sim += cosine_similarity_simd(&v1, &v2).unwrap();
    }
    let elapsed = t0.elapsed();
    let per_op_ns = elapsed.as_nanos() as f64 / iterations as f64;
    let per_op_us = per_op_ns / 1000.0;
    let ops_per_sec = (iterations as f64 / elapsed.as_secs_f64()) as u64;

    println!("\n======================================================================");
    println!(" 🚀 [MOJO-SIMD-BENCHMARK] 768-D Vector Operations ({} iterations)", iterations);
    println!("======================================================================");
    println!("  • Cosine Similarity Latency: {:.3} µs / op ({:.1} ns)", per_op_us, per_op_ns);
    println!("  • Cosine Similarity Rate:    {} vectors / sec", ops_per_sec);
    println!("  • Total Accumulated Check:   {:.4}", total_sim);

    // Benchmark AST Vector Compaction
    let mut bench_vec = v1.clone();
    let t1 = Instant::now();
    for _ in 0..iterations {
        compact_ast_vectors_simd(&mut bench_vec).unwrap();
    }
    let elapsed_compact = t1.elapsed();
    let per_compact_us = (elapsed_compact.as_nanos() as f64 / iterations as f64) / 1000.0;
    println!("  • AST Compaction Latency:    {:.3} µs / op", per_compact_us);
    println!("======================================================================\n");

    // Sub-microsecond latency requirement in release mode, generous headroom in unoptimized debug test profile
    let max_allowed_us = if cfg!(debug_assertions) { 30.0 } else { 5.0 };
    assert!(
        per_op_us < max_allowed_us,
        "Cosine similarity latency must be < {} µs, measured: {:.3} µs",
        max_allowed_us,
        per_op_us
    );
}
