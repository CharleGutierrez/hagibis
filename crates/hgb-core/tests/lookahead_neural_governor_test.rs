use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use hgb_core::lookahead_neural_governor::{
    LookaheadActionCode, LookaheadNeuralGovernor, RegisteredAgentTask, SheddableTaskTier,
    TelemetryFeatureSample, TelemetryRingWindow, LOOKAHEAD_NUM_SCALES, LOOKAHEAD_NUM_WEIGHTS,
};
use hgb_core::spsc_ring_buffer::ZeroCopySpscRingBuffer;

struct ShmGuard(PathBuf);
impl Drop for ShmGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn unique_shm_path(tag: &str) -> ShmGuard {
    let base = if Path::new("/dev/shm").exists() {
        "/dev/shm"
    } else {
        "/tmp"
    };
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    ShmGuard(PathBuf::from(format!(
        "{}/hgb_test_lookahead_{}_{}_{}.ring",
        base,
        tag,
        std::process::id(),
        nanos
    )))
}

fn build_telemetry_cycle(mem_limit_mb: f64) -> Vec<TelemetryFeatureSample> {
    let mut frames = Vec::with_capacity(64);
    let base_ns = 1_700_000_000_000_000_000u64;
    for i in 0..64 {
        let phase = i % 32;
        let (cpu, mem, trend, p99, queue, temp, tok, err) = if phase < 10 {
            // Calm nominal phase
            (
                18.0 + (phase as f64) * 0.4,
                500.0 + (phase as f64) * 3.0,
                1.5,
                18.0 + (phase as f64) * 0.5,
                0.0,
                46.0 + (phase as f64) * 0.2,
                750.0,
                0.002,
            )
        } else if phase < 19 {
            // Rising pre-breach ramp: still strictly below 80% mem (1638MB), 180ms p99, 80C, 10 queue
            let k = (phase - 10) as f64; // 0..8
            (
                38.0 + k * 4.5,
                760.0 + k * 92.0, // reaches 1496 MB (73% < 80%)
                140.0 + k * 18.0,
                45.0 + k * 12.5,  // reaches 145 ms (< 180 ms)
                2.0 + k * 0.85,   // reaches 8.8 (< 10)
                53.0 + k * 2.3,   // reaches 71.4 C (< 80 C)
                2200.0 + k * 650.0,
                0.005 + k * 0.002,
            )
        } else if phase < 26 {
            // Actual threshold breach / spike plateau
            let k = (phase - 19) as f64;
            (
                92.0,
                1720.0 + k * 28.0,
                195.0,
                215.0 + k * 12.0,
                16.0 + k,
                82.0 + k * 0.4,
                9200.0,
                0.07,
            )
        } else {
            // Recovery cooldown
            let k = (phase - 26) as f64;
            (
                52.0 - k * 5.0,
                1100.0 - k * 90.0,
                -150.0,
                85.0 - k * 10.0,
                3.0 - (k * 0.5).min(3.0),
                62.0 - k * 2.0,
                1800.0,
                0.008,
            )
        };
        frames.push(TelemetryFeatureSample {
            cpu_load_pct: cpu,
            current_mem_mb: mem,
            mem_limit_mb,
            mem_alloc_trend_mb_s: trend,
            p99_latency_ms: p99,
            queue_depth: queue,
            thermal_c: temp,
            ast_token_velocity: tok,
            error_rate: err,
            active_workers: if phase >= 19 && phase < 26 { 8 } else { 4 },
            npu_util_pct: if phase >= 10 && phase < 26 { 85.0 } else { 25.0 },
            timestamp_ns: base_ns + (i as u64) * 100_000_000, // 100ms cadence -> 5 steps = 500ms
        });
    }
    frames
}

#[test]
fn test_mojo_lookahead_ffi_loads_and_initializes_int8_weights() {
    let gov = LookaheadNeuralGovernor::discover(42).expect("discover lookahead governor");
    assert!(
        gov.is_mojo_accelerated(),
        "Expected libhgb_mojo_governor.so with hgb_mojo_lookahead_* exports"
    );
    assert!(gov.loaded_path().is_some());

    let state = gov.model_state();
    assert!(state.is_initialized());
    let qw = state.active_q_weights();
    assert_eq!(qw.len(), LOOKAHEAD_NUM_WEIGHTS);
    assert!(qw.iter().any(|&v| v > 10));
    assert!(qw.iter().any(|&v| v < -10));
    assert!(qw.iter().all(|&v| (-127..=127).contains(&v)));

    let scales = state.channel_scales();
    assert_eq!(scales.len(), LOOKAHEAD_NUM_SCALES);
    assert!(scales.iter().all(|&s| s.is_finite() && s > 0.0));
    assert!(state.quant_error_rms().is_finite() && state.quant_error_rms() < 0.05);
}

#[test]
fn test_mojo_lookahead_shm_training_reduces_mse_and_sheds_before_breach() {
    let shm_guard = unique_shm_path("train_infer");
    let mem_limit_mb = 2048.0;
    let frames = build_telemetry_cycle(mem_limit_mb);

    let ring = ZeroCopySpscRingBuffer::open_or_create_shm(&shm_guard.0, 128)
        .expect("open POSIX SHM SPSC ring");
    let pushed = TelemetryRingWindow::push_to_spsc_ring(&ring, &frames, "lookahead-test")
        .expect("push telemetry frames to SHM");
    assert_eq!(pushed, 64);

    let mut gov = LookaheadNeuralGovernor::discover(42).expect("discover Mojo governor");
    assert!(gov.is_mojo_accelerated());

    let report = gov
        .train_from_shm(&shm_guard.0, 8, 5, mem_limit_mb, 0.015, 28, false)
        .expect("train_from_shm");
    assert!(report.is_mojo_accelerated);
    assert_eq!(report.records_read, 64);
    assert!(report.windows_trained >= 500);
    assert!(report.initial_epoch_mse.is_finite());
    assert!(report.final_epoch_mse.is_finite());
    assert!(
        report.final_epoch_mse < report.initial_epoch_mse * 0.50,
        "Expected quantized INT8 QAT training to reduce MSE sharply: initial={} final={}",
        report.initial_epoch_mse,
        report.final_epoch_mse
    );

    // 1. Calm nominal window -> no task shedding, 0% NPU clock gate
    let calm_win = TelemetryRingWindow::new(frames[0..8].to_vec(), mem_limit_mb);
    let calm_fc = gov.infer_500ms(&calm_win).expect("calm infer");
    assert!(calm_fc.is_mojo_accelerated);
    assert_eq!(calm_fc.action, LookaheadActionCode::Nominal);
    assert_eq!(calm_fc.shed_task_mask, 0);
    assert_eq!(calm_fc.npu_clock_gate_pct, 0.0);
    assert!(!calm_fc.preemptive_shed_active);

    // 2. Pre-breach ramp window [11..19]: last sample is ~1496MB (73% < 80%), p99=145ms (<180ms), q=8.8 (<10), thermal=71.4C (<80C)
    let pre_breach_slice = &frames[11..19];
    let last_pre = pre_breach_slice.last().unwrap();
    assert!(last_pre.current_mem_mb < mem_limit_mb * 0.78);
    assert!(last_pre.p99_latency_ms < 170.0);
    assert!(last_pre.thermal_c < 76.0);
    assert!(last_pre.queue_depth < 10.0);

    let pre_win = TelemetryRingWindow::new(pre_breach_slice.to_vec(), mem_limit_mb);
    let pre_fc = gov.infer_500ms(&pre_win).expect("pre-breach infer");
    assert!(pre_fc.is_mojo_accelerated);
    assert!(
        pre_fc.spike_prob_500ms >= 0.55,
        "Expected 500ms lookahead spike_prob >= 0.55 on pre-breach ramp, got {}",
        pre_fc.spike_prob_500ms
    );
    assert!(pre_fc.preemptive_shed_active);
    assert!(pre_fc.action_code >= 2);
    assert!(
        pre_fc.npu_clock_gate_pct >= 40.0,
        "Expected NPU clock gating >= 40% before breach, got {}",
        pre_fc.npu_clock_gate_pct
    );
    assert!(pre_fc.npu_clock_gate.active_clock_scale < 0.70);
    assert!(SheddableTaskTier::SpeculativeIndexing.is_shed_in(pre_fc.shed_task_mask));
    assert!(SheddableTaskTier::DocHarvest.is_shed_in(pre_fc.shed_task_mask));
    assert!(SheddableTaskTier::BackgroundDream.is_shed_in(pre_fc.shed_task_mask));

    // Execute Task Shedding Plan + NPU Clock Gate Decision
    let tasks = vec![
        RegisteredAgentTask::critical("inference_router"),
        RegisteredAgentTask::critical("pid_control_loop"),
        RegisteredAgentTask::sheddable("ast_speculative_indexer", SheddableTaskTier::SpeculativeIndexing),
        RegisteredAgentTask::sheddable("prompt_docs_harvester", SheddableTaskTier::DocHarvest),
        RegisteredAgentTask::sheddable("nightshift_dream_worker", SheddableTaskTier::BackgroundDream),
    ];
    let receipt = gov.execute_shedding_and_gate_plan(&pre_fc, &tasks);
    assert!(receipt.shed_task_ids.contains(&"ast_speculative_indexer".to_string()));
    assert!(receipt.shed_task_ids.contains(&"prompt_docs_harvester".to_string()));
    assert!(receipt.shed_task_ids.contains(&"nightshift_dream_worker".to_string()));
    assert!(receipt.retained_task_ids.contains(&"inference_router".to_string()));
    assert!(receipt.retained_task_ids.contains(&"pid_control_loop".to_string()));
    assert_eq!(gov.active_shed_mask(), pre_fc.shed_task_mask);

    // 3. Direct SHM ring tail inference on a pre-breach SHM ring
    let shm_tail_guard = unique_shm_path("infer_tail");
    let tail_ring = ZeroCopySpscRingBuffer::open_or_create_shm(&shm_tail_guard.0, 32)
        .expect("open tail SHM ring");
    TelemetryRingWindow::push_to_spsc_ring(&tail_ring, pre_breach_slice, "tail-test")
        .expect("push pre-breach frames");
    let shm_fc = gov
        .infer_from_shm(&shm_tail_guard.0, 8, mem_limit_mb)
        .expect("infer_from_shm");
    assert!(shm_fc.is_mojo_accelerated);
    assert!(shm_fc.spike_prob_500ms >= 0.55);
    assert!(shm_fc.shed_task_mask != 0);
    assert!(shm_fc.npu_clock_gate_pct >= 40.0);
}

#[test]
fn test_mojo_vs_rust_lookahead_quantized_parity() {
    let mut mojo_gov = LookaheadNeuralGovernor::discover(1337).expect("mojo gov");
    assert!(mojo_gov.is_mojo_accelerated());
    let mut rust_gov = LookaheadNeuralGovernor::fallback_only_with_seed(1337);
    assert!(!rust_gov.is_mojo_accelerated());

    assert_eq!(
        mojo_gov.model_state().active_q_weights(),
        rust_gov.model_state().active_q_weights()
    );
    for (&ms, &rs) in mojo_gov
        .model_state()
        .channel_scales()
        .iter()
        .zip(rust_gov.model_state().channel_scales().iter())
    {
        assert!((ms - rs).abs() < 1e-12);
    }

    let mem_limit_mb = 2048.0;
    let frames = build_telemetry_cycle(mem_limit_mb);
    let win = &frames[11..19];
    let tm_mojo = mojo_gov
        .train_step(win, 1.0, 1780.0, 220.0, mem_limit_mb, 0.015)
        .expect("mojo train_step");
    let tm_rust = rust_gov
        .train_step(win, 1.0, 1780.0, 220.0, mem_limit_mb, 0.015)
        .expect("rust train_step");
    assert!(tm_mojo.is_mojo_accelerated);
    assert!(!tm_rust.is_mojo_accelerated);
    assert!((tm_mojo.mse_before - tm_rust.mse_before).abs() < 1e-9);
    assert!((tm_mojo.mse_after - tm_rust.mse_after).abs() < 1e-9);

    let eval_win = TelemetryRingWindow::new(win.to_vec(), mem_limit_mb);
    let fc_mojo = mojo_gov.infer_500ms(&eval_win).expect("mojo infer");
    let fc_rust = rust_gov.infer_500ms(&eval_win).expect("rust infer");
    assert!((fc_mojo.spike_prob_500ms - fc_rust.spike_prob_500ms).abs() < 1e-9);
    assert!((fc_mojo.pred_mem_mb_500ms - fc_rust.pred_mem_mb_500ms).abs() < 1e-6);
    assert!((fc_mojo.pred_p99_ms_500ms - fc_rust.pred_p99_ms_500ms).abs() < 1e-6);
    assert!((fc_mojo.npu_clock_gate_pct - fc_rust.npu_clock_gate_pct).abs() < 1e-9);
    assert_eq!(fc_mojo.shed_task_mask, fc_rust.shed_task_mask);
    assert_eq!(fc_mojo.action_code, fc_rust.action_code);
}
