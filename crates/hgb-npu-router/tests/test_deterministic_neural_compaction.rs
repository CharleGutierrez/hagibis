//! # Integration Test: Deterministic Neural Compaction & Pre-Compiled AST Weight Tensors
//!
//! Zero-mock validation of:
//! 1. Bitwise deterministic INT8 AST weight tensor compilation (`checksum_a == checksum_b`,
//!    byte-for-byte identical slabs across Mojo and pure-Rust deterministic fallback).
//! 2. Sub-threshold syntactic noise pruning (`|x| < 1e-4` -> 0) and unit hypersphere scaling.
//! 3. Quantized INT8 vs exact float32 cosine similarity accuracy preservation
//!    (delta < 0.02 on correlated vectors, Pearson r > 0.99, identical top-1 ranking).
//! 4. Deterministic canonical lowest-index tie-breaking across top-K matches.
//! 5. Sub-millisecond (< 1,000 µs) evaluation cycle across 512 AST function weight tensors.
//! 6. Speculative thermal router pre-compiled healing cache and sub-ms lookup dispatch.

use std::fs;
use std::time::Instant;
use tempfile::TempDir;

use hgb_npu_router::{
    compile_ast_weight_tensors, cosine_similarity_simd, eval_precompiled_healing_weights,
    MojoNpuAcceleratorBridge, PrecompiledAstWeightTensor, SpeculativeBackendTarget,
    SpeculativeExecutionRouter, ThermalPowerTelemetryProvider, PRECOMPILED_WEIGHT_TENSOR_MAGIC,
};

fn build_synthetic_sysfs(temp_dir: &std::path::Path, temp_c: f32) {
    let thermal_dir = temp_dir.join("class/thermal/thermal_zone0");
    fs::create_dir_all(&thermal_dir).unwrap();
    fs::write(thermal_dir.join("type"), "x86_pkg_temp\n").unwrap();
    fs::write(
        thermal_dir.join("temp"),
        format!("{}\n", (temp_c * 1000.0) as u64),
    )
    .unwrap();

    let power_ac_dir = temp_dir.join("class/power_supply/ADP1");
    fs::create_dir_all(&power_ac_dir).unwrap();
    fs::write(power_ac_dir.join("type"), "Mains\n").unwrap();
    fs::write(power_ac_dir.join("online"), "1\n").unwrap();

    let cpufreq_dir = temp_dir.join("devices/system/cpu/cpu0/cpufreq");
    fs::create_dir_all(&cpufreq_dir).unwrap();
    fs::write(cpufreq_dir.join("scaling_cur_freq"), "2400000\n").unwrap();
    fs::write(cpufreq_dir.join("scaling_governor"), "performance\n").unwrap();
}

fn generate_ast_patterns(num_patterns: usize, dim: usize) -> (Vec<String>, Vec<f32>) {
    let mut pattern_ids = Vec::with_capacity(num_patterns);
    let mut flat = Vec::with_capacity(num_patterns * dim);

    for r in 0..num_patterns {
        pattern_ids.push(format!("hgb_ast_fn::{:04}", r));
        for j in 0..dim {
            if (r + j) % 13 == 0 {
                // Sub-threshold noise (< 1e-4)
                flat.push(if j % 2 == 0 { 4e-5 } else { -6e-5 });
            } else {
                let phase = (r as f32 + 1.0) * 0.173 + (j as f32) * 0.097;
                let harmonic = ((r as f32 * 0.041) * (j as f32 * 0.25)).cos();
                flat.push(phase.sin() + 0.45 * harmonic);
            }
        }
    }

    (pattern_ids, flat)
}

#[test]
fn test_bitwise_deterministic_weight_tensor_compilation() {
    let bridge = MojoNpuAcceleratorBridge::discover();
    let dim = 128;
    let num_patterns = 256;
    let (pattern_ids, flat) = generate_ast_patterns(num_patterns, dim);

    let tensor_a = bridge
        .compile_ast_weight_tensors(&pattern_ids, &flat, dim)
        .expect("First compilation must succeed");
    let tensor_b = bridge
        .compile_ast_weight_tensors(&pattern_ids, &flat, dim)
        .expect("Second compilation must succeed");
    let tensor_fallback =
        MojoNpuAcceleratorBridge::compile_ast_weight_tensors_fallback(&pattern_ids, &flat, dim)
            .expect("Fallback compilation must succeed");

    assert_eq!(tensor_a.magic, PRECOMPILED_WEIGHT_TENSOR_MAGIC);
    assert_eq!(tensor_a.num_patterns, num_patterns);
    assert_eq!(tensor_a.dim, dim);
    assert!(tensor_a.verify_checksum());

    // Repeated compilations yield exact bit-for-bit equality
    assert_eq!(tensor_a.canonical_checksum, tensor_b.canonical_checksum);
    assert_eq!(tensor_a.weights_i8, tensor_b.weights_i8);
    assert_eq!(
        tensor_a.scales.iter().map(|s| s.to_bits()).collect::<Vec<_>>(),
        tensor_b.scales.iter().map(|s| s.to_bits()).collect::<Vec<_>>()
    );

    // Mojo kernel and deterministic pure-Rust fallback agree bit-for-bit
    assert_eq!(tensor_a.canonical_checksum, tensor_fallback.canonical_checksum);
    assert_eq!(tensor_a.weights_i8, tensor_fallback.weights_i8);
    assert_eq!(
        tensor_a.scales.iter().map(|s| s.to_bits()).collect::<Vec<_>>(),
        tensor_fallback.scales.iter().map(|s| s.to_bits()).collect::<Vec<_>>()
    );

    // Sub-threshold noise (< 1e-4) must be pruned to INT8 0
    for r in 0..num_patterns {
        for j in 0..dim {
            if (r + j) % 13 == 0 {
                assert_eq!(
                    tensor_a.weights_i8[r * dim + j],
                    0,
                    "Sub-threshold component at ({}, {}) was not zeroed",
                    r,
                    j
                );
            }
        }
    }

    // Tampering a single weight byte invalidates checksum verification
    let mut tampered = tensor_a.clone();
    tampered.weights_i8[1] = tampered.weights_i8[1].wrapping_add(1);
    assert!(!tampered.verify_checksum());
    assert!(tampered.validate().is_err());

    println!(
        "✔ [DETERMINISM] Compiled {}x{} INT8 tensor (mojo={}, checksum=0x{:016x}, footprint={} bytes)",
        num_patterns,
        dim,
        tensor_a.compiled_with_mojo,
        tensor_a.canonical_checksum,
        tensor_a.memory_footprint_bytes()
    );
}

#[test]
fn test_quantized_accuracy_preservation_and_top1_ranking() {
    let dim = 128;
    let num_patterns = 512;
    let (pattern_ids, flat) = generate_ast_patterns(num_patterns, dim);
    let tensor: PrecompiledAstWeightTensor =
        compile_ast_weight_tensors(&pattern_ids, &flat, dim).expect("compile");

    // Construct correlated query near pattern #211
    let target_idx = 211usize;
    let mut query = Vec::with_capacity(dim);
    for j in 0..dim {
        let base = if (target_idx + j) % 13 == 0 {
            0.0
        } else {
            flat[target_idx * dim + j]
        };
        let perturbation = ((j as f32) * 0.71).sin() * 0.03;
        query.push(base + perturbation);
    }

    // Exact float32 cosine similarity ranking across all 512 patterns (post noise-pruning)
    let mut exact_scores = Vec::with_capacity(num_patterns);
    for r in 0..num_patterns {
        let row: Vec<f32> = (0..dim)
            .map(|j| {
                let v = flat[r * dim + j];
                if v.abs() < 1e-4 { 0.0 } else { v }
            })
            .collect();
        let sim = cosine_similarity_simd(&query, &row).expect("cosine");
        exact_scores.push((r, sim));
    }

    let mut exact_ranked = exact_scores.clone();
    exact_ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    // Quantized INT8 evaluation across all 512 patterns
    let quant_top =
        eval_precompiled_healing_weights(&tensor, &query, num_patterns).expect("eval");
    assert_eq!(quant_top.len(), num_patterns);

    // Top-1 ranking must be identical and point to target_idx
    assert_eq!(quant_top[0].0, pattern_ids[exact_ranked[0].0]);
    assert_eq!(exact_ranked[0].0, target_idx);

    // Verify per-pattern cosine delta < 0.02 on correlated vectors and high overall correlation
    let mut exact_map = std::collections::HashMap::new();
    for (idx, score) in &exact_scores {
        exact_map.insert(&pattern_ids[*idx], *score);
    }

    let mut max_delta = 0.0f32;
    let mut sum_e = 0.0f64;
    let mut sum_q = 0.0f64;
    for (id, q_score) in &quant_top {
        let e_score = *exact_map.get(id).unwrap();
        let delta = (e_score - *q_score).abs();
        if delta > max_delta {
            max_delta = delta;
        }
        sum_e += e_score as f64;
        sum_q += *q_score as f64;
    }

    let mean_e = sum_e / num_patterns as f64;
    let mean_q = sum_q / num_patterns as f64;
    let mut cov = 0.0f64;
    let mut var_e = 0.0f64;
    let mut var_q = 0.0f64;
    for (id, q_score) in &quant_top {
        let e_score = *exact_map.get(id).unwrap() as f64;
        let de = e_score - mean_e;
        let dq = (*q_score as f64) - mean_q;
        cov += de * dq;
        var_e += de * de;
        var_q += dq * dq;
    }
    let pearson_r = cov / (var_e.sqrt() * var_q.sqrt());

    assert!(
        max_delta < 0.02,
        "Quantized vs Float32 max delta must be < 0.02, got {:.6}",
        max_delta
    );
    assert!(
        pearson_r > 0.99,
        "Quantized vs Float32 Pearson r must be > 0.99, got {:.6}",
        pearson_r
    );

    println!(
        "✔ [ACCURACY] Top-1={} (score={:.5}), max_delta={:.6} (<0.02), Pearson r={:.6} (>0.99)",
        quant_top[0].0, quant_top[0].1, max_delta, pearson_r
    );
}

#[test]
fn test_canonical_tie_breaking_lowest_index_priority() {
    let pattern_ids = vec![
        "tie-0".to_string(),
        "tie-1".to_string(),
        "orth-2".to_string(),
        "tie-3".to_string(),
    ];
    let mut flat = vec![0.0f32; 4 * 16];
    // Identical unit direction at indices 0, 1, 3; orthogonal at index 2
    flat[0] = 1.0;
    flat[16] = 1.0;
    flat[32 + 1] = 1.0;
    flat[48] = 1.0;

    let tensor = compile_ast_weight_tensors(&pattern_ids, &flat, 16).unwrap();
    let mut query = vec![0.0f32; 16];
    query[0] = 1.0;

    let top1 = eval_precompiled_healing_weights(&tensor, &query, 1).unwrap();
    assert_eq!(top1[0].0, "tie-0");

    let top3 = eval_precompiled_healing_weights(&tensor, &query, 3).unwrap();
    let top_names: Vec<&str> = top3.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(top_names, vec!["tie-0", "tie-1", "tie-3"]);
}

#[test]
fn test_sub_millisecond_eval_512_ast_weight_tensors() {
    let dim = 128;
    let num_patterns = 512;
    let (pattern_ids, flat) = generate_ast_patterns(num_patterns, dim);
    let tensor = compile_ast_weight_tensors(&pattern_ids, &flat, dim).expect("compile 512");

    let query: Vec<f32> = (0..dim).map(|j| flat[300 * dim + j]).collect();

    // Warmup
    for _ in 0..32 {
        let _ = eval_precompiled_healing_weights(&tensor, &query, 1).unwrap();
    }

    let iters = 500;
    let t0 = Instant::now();
    let mut last_id = String::new();
    for _ in 0..iters {
        let hits = eval_precompiled_healing_weights(&tensor, &query, 1).unwrap();
        last_id = hits[0].0.clone();
    }
    let elapsed = t0.elapsed();
    let per_eval_us = (elapsed.as_nanos() as f64 / iters as f64) / 1000.0;

    assert_eq!(last_id, pattern_ids[300]);
    println!(
        "⚡ [BENCHMARK] 512 x 128-D AST Weight Tensor Eval: {:.2} µs / cycle (mojo={})",
        per_eval_us, tensor.compiled_with_mojo
    );
    assert!(
        per_eval_us < 1000.0,
        "512-pattern weight tensor eval must be sub-millisecond (< 1,000 µs), measured {:.2} µs",
        per_eval_us
    );
}

#[test]
fn test_speculative_thermal_router_precompiled_healing() {
    let tmp = TempDir::new().unwrap();
    let sysfs_path = tmp.path().to_path_buf();
    // Simulate throttling thermal state (80.0°C): quantized healing must STILL execute immediately
    build_synthetic_sysfs(&sysfs_path, 80.0);

    let provider = ThermalPowerTelemetryProvider::new().with_sysfs_root(sysfs_path);
    let router = SpeculativeExecutionRouter::new(provider);

    let dim = 128;
    let num_patterns = 512;
    let (pattern_ids, flat) = generate_ast_patterns(num_patterns, dim);

    let cached = router
        .compile_and_cache_ast_weights("ast_healing_v1", &pattern_ids, &flat, dim)
        .expect("compile & cache");
    assert_eq!(router.precompiled_healing_cache_len(), 1);
    assert!(cached.verify_checksum());

    let query: Vec<f32> = (0..dim).map(|j| flat[88 * dim + j]).collect();

    // Warmup
    let _ = router
        .speculative_route_precompiled_healing("ast_healing_v1", &query, 3)
        .expect("warmup");

    let res = router
        .speculative_route_precompiled_healing("ast_healing_v1", &query, 3)
        .expect("speculative healing lookup");

    assert_eq!(res.backend_target, SpeculativeBackendTarget::LocalNpu);
    assert_eq!(res.matches.len(), 3);
    assert_eq!(res.matches[0].0, pattern_ids[88]);
    assert!(res.matches[0].1 > 0.99);
    assert_eq!(res.canonical_checksum, cached.canonical_checksum);
    assert!(res
        .receipt
        .verify_signature(b"hgb_speculative_thermal_router_secret_key_v1"));
    assert_eq!(res.receipt.queue_duration_ms, 0.0);
    assert!(
        res.lookup_latency_us < 1000,
        "Speculative router precompiled healing lookup must be < 1,000 µs, measured {} µs",
        res.lookup_latency_us
    );

    println!(
        "✔ [SPECULATIVE-HEAL] Routed to {:?} in {} µs, top1={} (score={:.5})",
        res.backend_target, res.lookup_latency_us, res.matches[0].0, res.matches[0].1
    );
}
