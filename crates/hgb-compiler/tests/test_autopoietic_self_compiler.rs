//! End-to-end integration tests for Phase 3 Autopoietic Recursive Self-Compilation.

use std::path::Path;
use tempfile::tempdir;

use hgb_compiler::{
    AutopoieticExecutionProfile, AutopoieticMutationStrategy, AutopoieticSelfCompiler,
    ExecutionTier,
};

#[test]
fn test_autopoietic_profile_ast_mutation_chaos_gate_and_zero_downtime_hotswap() {
    let tmp = tempdir().unwrap();
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();

    let compiler = AutopoieticSelfCompiler::new(tmp.path(), Some(repo_root))
        .expect("init autopoietic compiler");

    let sample_rust = r#"
pub const BATCH_SIZE: usize = 32;
pub const UNROLL_FACTOR: usize = 1;
pub const SIMD_LANES: usize = 4;

pub fn cognitive_reduce_step(n: i32, scale: i32) -> i32 {
    let mut acc = 0;
    let mut i = 0;
    while i < n {
        acc += i * scale + 7;
        i += 1;
    }
    acc
}
"#;

    // Cycle 1: High loop-trip hot vector kernel -> SIMD_VECTORIZE_TILE (unroll=8, lanes=8, Tier2)
    let hot_profile = AutopoieticExecutionProfile {
        call_freq_khz: 18.5,
        fuel_per_call: 620.0,
        icache_miss_pct: 1.8,
        branch_mispredict_pct: 1.1,
        avg_loop_trips: 256.0,
        thermal_c: 59.0,
        chaos_resilience_pct: 100.0,
        mem_pressure_pct: 40.0,
    };

    let receipt1 = compiler
        .execute_autopoietic_cycle(sample_rust, "cognitive_reduce_step", &hot_profile)
        .expect("autopoietic cycle 1");

    assert_eq!(receipt1.plan.strategy, AutopoieticMutationStrategy::SimdVectorizeTile);
    assert_eq!(receipt1.plan.unroll_factor, 8);
    assert_eq!(receipt1.plan.simd_lanes, 8);
    assert_eq!(receipt1.plan.target_tier, ExecutionTier::Tier2SimdOptimized);
    assert!(receipt1.ast_inline_injected);
    assert!(receipt1.mutated_rust_source.contains("inline"));
    assert!(receipt1.tuned_constants.contains(&("BATCH_SIZE".to_string(), 256)));
    assert!(receipt1.tuned_constants.contains(&("UNROLL_FACTOR".to_string(), 8)));
    assert!(receipt1.equivalence_verified);
    assert!(receipt1.chaos_gate_passed);
    assert_eq!(receipt1.chaos_resilience_pct, 100.0);
    assert_eq!(receipt1.active_generation, 1);
    assert!(receipt1.artifact_path.is_file());

    let (gen1, out1) = compiler.invoke_active(10, 4).expect("invoke gen 1");
    // sum_{i=0..9} (i*4 + 7) = 4*45 + 70 = 250
    assert_eq!(gen1, 1);
    assert_eq!(out1, 250);

    // Cycle 2: Thermal surge (84.5C) -> autonomously clamps batch down & hot-swaps to generation 2 with 0 downtime
    let thermal_profile = AutopoieticExecutionProfile {
        thermal_c: 84.5,
        mem_pressure_pct: 89.0,
        ..hot_profile
    };
    let receipt2 = compiler
        .execute_autopoietic_cycle(&receipt1.mutated_rust_source, "cognitive_reduce_step", &thermal_profile)
        .expect("autopoietic cycle 2");
    assert_eq!(receipt2.plan.strategy, AutopoieticMutationStrategy::ThermalBatchClamp);
    assert_eq!(receipt2.active_generation, 2);
    assert!(receipt2.tuned_constants.contains(&("BATCH_SIZE".to_string(), 16)));

    let (gen2, out2) = compiler.invoke_active(10, 4).expect("invoke gen 2");
    assert_eq!(gen2, 2);
    assert_eq!(out2, 250);
}
