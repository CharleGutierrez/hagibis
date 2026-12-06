use std::fs;
use tempfile::TempDir;

use hgb_npu_router::{
    PgoBoltSchedulingAction, PredictivePgoAdvisorAdvice, PredictivePgoRouter,
    PredictivePgoWorkloadModel, PredictiveTelemetrySample,
};

fn build_ramp_samples(steps: usize) -> Vec<PredictiveTelemetrySample> {
    let n = steps.max(6);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let frac = (i as f64) / ((n - 1) as f64);
        let thermal_c = 46.0 + 38.0 * frac.powf(1.25);
        let thermal_slope = 0.2 + 3.4 * frac;
        let cpu_util = 0.18 + 0.80 * frac;
        let mem_ratio = 0.35 + 0.56 * frac;
        let mem_trend = 4.0 + 190.0 * frac.powf(1.4);
        let npu_queue_depth = 1.0 + 6.0 * frac.powf(1.5);
        let p99_ms = 12.0 + 215.0 * frac.powf(1.6);
        out.push(PredictiveTelemetrySample {
            cpu_util,
            mem_ratio,
            mem_trend,
            thermal_c,
            thermal_slope,
            npu_queue_depth,
            p99_ms,
            load_1m: cpu_util * 4.0,
            cpu_count: 4,
            npu_available: true,
            igpu_available: true,
            timestamp: 1_700_000_000.0 + (i as f64) * 0.5,
            source: "rust_synthetic_ramp".to_string(),
            ..Default::default()
        });
    }
    out
}

#[test]
fn test_rust_online_ridge_and_quantized_neural_mse_reduction() {
    let ramp = build_ramp_samples(20);
    let mut cold_model = PredictivePgoWorkloadModel::new_uninformative(0.25);
    let cold_summary = cold_model.train_series(&ramp, 1, 4, 5, 0.03);

    assert!(cold_summary.windows_trained > 40);
    assert!(
        cold_summary.final_ridge_mse < cold_summary.initial_ridge_mse * 0.20,
        "Expected Ridge MSE reduction: initial={} final={}",
        cold_summary.initial_ridge_mse,
        cold_summary.final_ridge_mse
    );
    assert!(
        cold_summary.final_neural_mse < cold_summary.initial_neural_mse * 0.75,
        "Expected Quantized INT8 Neural MSE reduction: initial={} final={}",
        cold_summary.initial_neural_mse,
        cold_summary.final_neural_mse
    );
    assert!(cold_model.quant_error_rms > 0.0 && cold_model.quant_error_rms < 0.05);

    let mut prior_model = PredictivePgoWorkloadModel::default();
    let prior_summary = prior_model.train_series(&ramp, 1, 4, 4, 0.03);
    assert!(prior_summary.final_ridge_mse < prior_summary.initial_ridge_mse * 0.30);
}

#[test]
fn test_rust_preemptive_npu_weight_reallocation_and_hysteresis() {
    let ramp = build_ramp_samples(18);
    let mut model = PredictivePgoWorkloadModel::default();
    model.train_series(&ramp, 1, 4, 4, 0.03);

    let calm = &ramp[0];
    let calm_fc = model.predict(calm);
    let calm_weights = model.compute_preemptive_npu_weights(calm, &calm_fc);
    assert!(calm_weights.is_normalized());

    // Pre-breach rising sample strictly below 75C/80C/85C thermal trip threshold
    let pre_breach = PredictiveTelemetrySample {
        cpu_util: 0.80,
        mem_ratio: 0.76,
        mem_trend: 130.0,
        thermal_c: 73.0,
        thermal_slope: 3.0,
        npu_queue_depth: 3.0,
        p99_ms: 145.0,
        cpu_count: 4,
        npu_available: true,
        igpu_available: true,
        ..Default::default()
    };
    let pre_fc = model.predict(&pre_breach);
    assert!(
        pre_fc.pred_thermal_c > 78.0,
        "Expected lookahead pred_thermal_c > 78C before breach, got {}",
        pre_fc.pred_thermal_c
    );
    assert!(
        pre_fc.pred_throttle_prob > calm_fc.pred_throttle_prob + 0.30,
        "Expected throttle prob rise: calm={} pre_breach={}",
        calm_fc.pred_throttle_prob,
        pre_fc.pred_throttle_prob
    );

    // Reset prev_weights so we measure direct pre-breach equilibrium shift vs calm
    model.prev_weights = None;
    let pre_weights = model.compute_preemptive_npu_weights(&pre_breach, &pre_fc);
    assert!(pre_weights.is_normalized());
    assert!(
        pre_weights.npu_weight > calm_weights.npu_weight + 0.05,
        "Expected NPU weight to shift up before thermal breach: calm={} pre={}",
        calm_weights.npu_weight,
        pre_weights.npu_weight
    );
    assert!(
        pre_weights.cpu_weight < calm_weights.cpu_weight - 0.05,
        "Expected CPU weight to shift down before thermal breach: calm={} pre={}",
        calm_weights.cpu_weight,
        pre_weights.cpu_weight
    );

    // Micro-jitter inside hysteresis deadband must hold previous weights
    let micro_jitter = PredictiveTelemetrySample {
        cpu_util: 0.804,
        mem_ratio: 0.761,
        thermal_c: 73.1,
        ..pre_breach.clone()
    };
    let jitter_fc = model.predict(&micro_jitter);
    let held_weights = model.compute_preemptive_npu_weights(&micro_jitter, &jitter_fc);
    assert!(held_weights.hysteresis_held);
    assert_eq!(held_weights.npu_weight, pre_weights.npu_weight);
    assert_eq!(held_weights.cpu_weight, pre_weights.cpu_weight);

    // Saturated NPU queue redirects overflow weight to iGPU
    model.prev_weights = None;
    let sat_npu = PredictiveTelemetrySample {
        npu_queue_depth: 48.0,
        ..pre_breach
    };
    let sat_fc = model.predict(&sat_npu);
    let sat_weights = model.compute_preemptive_npu_weights(&sat_npu, &sat_fc);
    assert!(sat_weights.is_normalized());
    assert!(sat_weights.igpu_weight > pre_weights.igpu_weight);
}

#[test]
fn test_rust_pgo_policy_adaptation_and_signed_advice_io() {
    let dir = TempDir::new().unwrap();
    let proc_root = dir.path().join("proc");
    let sys_root = dir.path().join("sys");
    let dev_root = dir.path().join("dev");
    fs::create_dir_all(proc_root.join("pressure")).unwrap();
    fs::create_dir_all(sys_root.join("class/thermal/thermal_zone0")).unwrap();
    fs::create_dir_all(sys_root.join("devices/system/cpu/cpu0/cpufreq")).unwrap();
    fs::create_dir_all(dev_root.join("dri")).unwrap();

    fs::write(proc_root.join("stat"), "cpu  1000 0 200 2800 0 0 0 0 0 0\ncpu0 1000 0 200 2800 0 0 0 0 0 0\n").unwrap();
    fs::write(proc_root.join("loadavg"), "0.30 0.25 0.20 1/128 100\n").unwrap();
    fs::write(
        proc_root.join("meminfo"),
        "MemTotal:        8000000 kB\nMemAvailable:    5600000 kB\n",
    )
    .unwrap();
    fs::write(
        proc_root.join("pressure/cpu"),
        "some avg10=2.50 avg60=1.00 avg300=0.50 total=10\n",
    )
    .unwrap();
    fs::write(sys_root.join("class/thermal/thermal_zone0/temp"), "47000\n").unwrap();
    fs::write(
        sys_root.join("devices/system/cpu/cpu0/cpufreq/scaling_cur_freq"),
        "2600000\n",
    )
    .unwrap();
    fs::write(dev_root.join("dri/renderD128"), "").unwrap();

    let mut router = PredictivePgoRouter::with_roots(proc_root, sys_root, dev_root);
    let polled = router.poll_sample(None);
    assert!((polled.thermal_c - 47.0).abs() < 0.01);
    assert!(polled.psi_available);
    assert!(polled.igpu_available);

    // 1. Calm -> FullPgoBolt
    let calm_advice = router.evaluate_in_process(&polled, "all", Some(8)).unwrap();
    assert_eq!(calm_advice.policy.build_intensity, PgoBoltSchedulingAction::FullPgoBolt);
    assert_eq!(calm_advice.policy.recommended_jobs, 8);
    assert!(!calm_advice.policy.skip_bolt);
    assert!(calm_advice.verify_sha256_signature().unwrap());

    // 2. Elevated pressure -> PgoProfileOnly
    router.model.prev_weights = None;
    let warm = PredictiveTelemetrySample {
        cpu_util: 0.78,
        mem_ratio: 0.76,
        thermal_c: 74.0,
        thermal_slope: 2.0,
        p99_ms: 130.0,
        cpu_count: 8,
        ..Default::default()
    };
    let (_, warm_pol) = router.model.decide_pgo_policy(&warm, "all", Some(8));
    assert_eq!(warm_pol.build_intensity, PgoBoltSchedulingAction::PgoProfileOnly);
    assert!(warm_pol.skip_bolt);
    assert!(!warm_pol.defer_build);
    assert!(warm_pol.recommended_jobs < 8);

    // 3. Critical thermal spike -> DeferCooldown + atomic write + signature check
    router.model.prev_weights = None;
    let hot = PredictiveTelemetrySample {
        cpu_util: 0.95,
        mem_ratio: 0.91,
        thermal_c: 84.5,
        thermal_slope: 4.2,
        p99_ms: 260.0,
        cpu_count: 8,
        ..Default::default()
    };
    let hot_advice = router.evaluate_in_process(&hot, "all", Some(8)).unwrap();
    assert_eq!(hot_advice.policy.build_intensity, PgoBoltSchedulingAction::DeferCooldown);
    assert!(hot_advice.policy.defer_build);
    assert!(hot_advice.policy.skip_bolt);
    assert_eq!(hot_advice.policy.recommended_jobs, 1);

    let advice_path = dir.path().join("npu_routing_advice.json");
    router
        .write_signed_advice_atomic(&hot_advice, &advice_path)
        .unwrap();
    let raw = fs::read_to_string(&advice_path).unwrap();
    let parsed: PredictivePgoAdvisorAdvice = serde_json::from_str(&raw).unwrap();
    assert!(parsed.verify_sha256_signature().unwrap());
    assert_eq!(parsed.policy.build_intensity, PgoBoltSchedulingAction::DeferCooldown);
}

#[test]
fn test_rust_bridge_invokes_predictive_pgo_advisor_py() {
    let script = PredictivePgoRouter::discover_advisor_script()
        .expect("predictive_pgo_advisor.py must be discoverable from workspace");
    let router = PredictivePgoRouter::new().with_advisor_script(script);
    let dir = TempDir::new().unwrap();
    let state_path = dir.path().join("py_state.json");
    let advice_path = dir.path().join("py_advice.json");

    // 1. --simulate-ramp invocation
    let ramp_advice = router
        .invoke_python_advisor("all", None, true, Some(&state_path), Some(&advice_path))
        .expect("invoke_python_advisor --simulate-ramp should succeed");
    assert!(ramp_advice.preemptive_npu_weights.is_normalized());
    assert!(advice_path.is_file());
    assert!(!ramp_advice.sha256_signature.is_empty());

    // 2. Explicit hot sample invocation
    let hot = PredictiveTelemetrySample {
        cpu_util: 0.94,
        mem_ratio: 0.90,
        thermal_c: 85.0,
        thermal_slope: 3.5,
        npu_queue_depth: 5.0,
        p99_ms: 230.0,
        cpu_count: 4,
        ..Default::default()
    };
    let hot_advice = router
        .invoke_python_advisor("hgbd", Some(&hot), false, Some(&state_path), Some(&advice_path))
        .expect("invoke_python_advisor with hot sample should succeed");
    assert_eq!(hot_advice.policy.build_intensity, PgoBoltSchedulingAction::DeferCooldown);
    assert_eq!(hot_advice.policy.recommended_jobs, 1);
    assert!(hot_advice.preemptive_npu_weights.is_normalized());
}
