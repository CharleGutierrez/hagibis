use std::fs;
use std::path::Path;
use tempfile::TempDir;

use hgb_npu_router::governor_bridge::{GovernorBridge, GovernorProfile};
use hgb_npu_router::mojo_accelerator_bridge::{
    MojoNpuAcceleratorBridge, OnlinePredictiveNpuModel, OnlinePredictiveSample,
};

#[test]
fn test_mojo_npu_online_predictive_model_convergence_and_deadbands() {
    let bridge = MojoNpuAcceleratorBridge::discover();

    let mut model = OnlinePredictiveNpuModel::new_prior_seeded();

    let calm_sample = OnlinePredictiveSample {
        ast_token_velocity: 1_200.0,
        mem_alloc_trend_mb_s: 4.0,
        compile_error_rate: 0.01,
        queue_depth: 2.0,
        cpu_load: 0.25,
        p99_latency_ms: 12.0,
        thermal_c: 48.0,
    };

    let stress_sample = OnlinePredictiveSample {
        ast_token_velocity: 18_500.0,
        mem_alloc_trend_mb_s: 210.0,
        compile_error_rate: 1.65,
        queue_depth: 64.0,
        cpu_load: 1.15,
        p99_latency_ms: 340.0,
        thermal_c: 86.0,
    };

    // Baseline calm decision
    let baseline_calm = bridge.online_predict_and_learn(&mut model, &calm_sample, None, None, 0.18, 0.001);
    assert!(baseline_calm.pred_fail_prob.is_finite());
    assert!(baseline_calm.pred_spike_prob.is_finite());
    assert!(baseline_calm.hyst_upper_deadband > baseline_calm.hyst_lower_deadband);
    assert!(baseline_calm.lead_time_ms >= 50.0 && baseline_calm.lead_time_ms <= 2000.0);

    // Online NLMS training on alternating labeled idle=0 and stress=1 observations
    let mut last_stress_decision = baseline_calm.clone();
    let mut last_calm_decision = baseline_calm.clone();
    for _ in 0..24 {
        last_calm_decision =
            bridge.online_predict_and_learn(&mut model, &calm_sample, Some(0.0), Some(0.05), 0.22, 0.001);
        last_stress_decision =
            bridge.online_predict_and_learn(&mut model, &stress_sample, Some(1.0), Some(0.95), 0.22, 0.001);
    }

    assert!(
        last_stress_decision.updates_count >= 48,
        "Expected updates_count >= 48 after online learning loop, got {}",
        last_stress_decision.updates_count
    );
    assert!(
        last_stress_decision.weight_l2_norm > 0.1,
        "Expected learned weights L2 norm > 0.1, got {}",
        last_stress_decision.weight_l2_norm
    );
    assert!(
        last_stress_decision.pred_fail_prob > last_calm_decision.pred_fail_prob + 0.30,
        "Online model must separate stress ({:.3}) from calm ({:.3}) failure risk",
        last_stress_decision.pred_fail_prob,
        last_calm_decision.pred_fail_prob
    );
    assert!(
        last_stress_decision.pred_spike_prob > last_calm_decision.pred_spike_prob + 0.30,
        "Online model must separate stress ({:.3}) from calm ({:.3}) spike risk",
        last_stress_decision.pred_spike_prob,
        last_calm_decision.pred_spike_prob
    );
    assert!(
        last_stress_decision.hyst_upper_deadband > last_stress_decision.hyst_lower_deadband,
        "Upper deadband ({:.3}) must exceed lower deadband ({:.3})",
        last_stress_decision.hyst_upper_deadband,
        last_stress_decision.hyst_lower_deadband
    );
    assert!(
        last_stress_decision.damping_gain >= 1.0,
        "Damping gain should be >= 1.0, got {}",
        last_stress_decision.damping_gain
    );

    if Path::new("/home/toshiba/hagibis/target/release/libhgb_mojo_npu.so").exists()
        || Path::new("/home/toshiba/lib/libhgb_mojo_npu.so").exists()
    {
        assert!(
            last_stress_decision.is_mojo_accelerated,
            "Expected real compiled libhgb_mojo_npu.so acceleration"
        );
    }
}

#[test]
fn test_sysfs_governor_bridge_predictive_hysteresis_profiles() {
    let dir = TempDir::new().unwrap();
    let tz_dir = dir.path().join("class/thermal/thermal_zone0");
    let cpufreq_dir = dir.path().join("devices/system/cpu/cpu0/cpufreq");
    fs::create_dir_all(&tz_dir).unwrap();
    fs::create_dir_all(&cpufreq_dir).unwrap();
    fs::write(cpufreq_dir.join("scaling_governor"), "performance\n").unwrap();

    // 1. Calm thermal (46C) + active queue -> Performance recommended after low-risk learning
    fs::write(tz_dir.join("temp"), "46000\n").unwrap();
    let bridge = MojoNpuAcceleratorBridge::discover();
    let mut model = OnlinePredictiveNpuModel::new_prior_seeded();
    let gov_bridge = GovernorBridge::new(
        dir.path().join("governor.py"),
        dir.path().join("state.json"),
        dir.path().to_path_buf(),
    );

    for _ in 0..8 {
        let _ = gov_bridge.evaluate_sysfs_with_predictive_hysteresis(
            &bridge,
            &mut model,
            900.0,
            2.0,
            0.0,
            8.0,
            0.25,
            10.0,
            Some(0.0),
            Some(0.0),
        );
    }
    let calm_report = gov_bridge.evaluate_sysfs_with_predictive_hysteresis(
        &bridge,
        &mut model,
        850.0,
        2.0,
        0.0,
        8.0,
        0.22,
        9.0,
        None,
        None,
    );
    assert_eq!(calm_report.recommended_profile, GovernorProfile::Performance);

    // 2. Thermal spike (92C) + heavy AST stress -> Powersave throttle recommended
    fs::write(tz_dir.join("temp"), "92000\n").unwrap();
    for _ in 0..8 {
        let _ = gov_bridge.evaluate_sysfs_with_predictive_hysteresis(
            &bridge,
            &mut model,
            19_000.0,
            220.0,
            1.5,
            56.0,
            1.1,
            320.0,
            Some(1.0),
            Some(0.95),
        );
    }
    let hot_report = gov_bridge.evaluate_sysfs_with_predictive_hysteresis(
        &bridge,
        &mut model,
        20_000.0,
        240.0,
        1.8,
        64.0,
        1.2,
        350.0,
        None,
        None,
    );
    assert_eq!(hot_report.recommended_profile, GovernorProfile::Powersave);
}
