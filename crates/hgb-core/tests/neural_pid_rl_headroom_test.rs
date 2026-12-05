//! Integration Tests for Enhancement 3: Actor-Critic Neural-PID RL & Preemptive Headroom Control
//!
//! Covers:
//! 1. Offline Actor-Critic RL training from random weights improving reward, reducing breaches,
//!    and triggering preemptive control earlier than static PID baselines.
//! 2. Calm vs pre-breach thermal/memory state evaluation and online TD(0) weight updates.
//! 3. Preemptive `HeadroomContextGovernor` context pruning BEFORE static 78C/82C & 80% thresholds
//!    breach, while preserving pinned constraints and compiler errors and surfacing NPU scale.
//! 4. `MojoGovernorBridge` discovery vs fallback numerical parity.

use hgb_core::{
    eval_neural_pid_rl_step, train_neural_pid_rl_episode, ContextChunkKind,
    HeadroomContextChunk, HeadroomContextGovernor, HeadroomPolicy, MojoGovernorBridge,
    NeuralPidRlTelemetrySample, NeuralPidRlWeightState, RL_WEIGHTS_LEN, RL_WEIGHTS_MAGIC,
};

fn calm_telemetry_sample() -> NeuralPidRlTelemetrySample {
    NeuralPidRlTelemetrySample {
        thermal_c: 50.0,
        dthermal_dt: 0.0,
        mem_psi_pct: 40.0,
        dmem_dt: 0.0,
        cpu_load_pct: 22.0,
        npu_freq_scale: 0.95,
        token_pressure_ratio: 0.25,
        error_rate: 0.005,
    }
}

fn pre_breach_telemetry_sample() -> NeuralPidRlTelemetrySample {
    NeuralPidRlTelemetrySample {
        thermal_c: 73.0,
        dthermal_dt: 4.8,
        mem_psi_pct: 72.0,
        dmem_dt: 7.5,
        cpu_load_pct: 84.0,
        npu_freq_scale: 0.92,
        token_pressure_ratio: 0.78,
        error_rate: 0.02,
    }
}

#[test]
fn test_offline_rl_training_improves_reward_and_beats_static_pid() {
    let mut weight_state = NeuralPidRlWeightState::random(42);
    assert_eq!(weight_state.weights.len(), RL_WEIGHTS_LEN);
    assert!((weight_state.weights[238] - RL_WEIGHTS_MAGIC).abs() < 1e-6);

    let report = train_neural_pid_rl_episode(180, &mut weight_state, 42)
        .expect("offline RL training episode should succeed");

    assert!(report.episodes_trained >= 180);
    assert!(
        report.final_avg_reward > report.initial_avg_reward,
        "RL reward did not improve: initial={} final={}",
        report.initial_avg_reward,
        report.final_avg_reward
    );
    assert!(
        report.final_avg_reward > report.static_pid_avg_reward,
        "RL final reward ({}) should beat static PID ({})",
        report.final_avg_reward,
        report.static_pid_avg_reward
    );
    assert!(
        report.final_breaches <= report.initial_breaches,
        "breaches should not increase after RL training"
    );
    assert!(
        report.final_breaches < report.static_pid_breaches,
        "RL breaches ({}) should be lower than static PID breaches ({})",
        report.final_breaches,
        report.static_pid_breaches
    );
    let rl_step = report
        .rl_preempt_step
        .expect("RL controller should preempt before static breach");
    if let Some(pid_step) = report.static_pid_react_step {
        assert!(
            rl_step < pid_step,
            "RL should preempt earlier (step {rl_step}) than static PID (step {pid_step})"
        );
    }
    assert!(weight_state.updates_count() > 0.0);
}

#[test]
fn test_eval_step_calm_vs_prebreach_and_online_td_update() {
    let mut weight_state = NeuralPidRlWeightState::converged();
    assert_eq!(weight_state.weights.len(), RL_WEIGHTS_LEN);

    let calm = calm_telemetry_sample();
    let calm_decision = eval_neural_pid_rl_step(&calm, &mut weight_state, 0.35, 0.08, 0.12, 0.72, 1.0)
        .expect("calm RL evaluation should succeed");

    assert_eq!(calm_decision.action_regime, 0);
    assert_eq!(calm_decision.action_regime_label, "NOMINAL");
    assert!(!calm_decision.preemptive_triggered);
    assert!(
        calm_decision.target_npu_freq_scale > 0.80 && calm_decision.target_npu_freq_scale <= 1.0,
        "expected high calm NPU frequency, got {}",
        calm_decision.target_npu_freq_scale
    );
    assert!(
        calm_decision.target_context_prune_ratio < 0.15,
        "expected minimal calm prune ratio, got {}",
        calm_decision.target_context_prune_ratio
    );
    assert!(calm_decision.throttle_risk_prob < 0.45);
    assert!(calm_decision.state_value.is_finite());

    weight_state.reset_episode_state();
    let pre_breach = pre_breach_telemetry_sample();
    let pre_decision =
        eval_neural_pid_rl_step(&pre_breach, &mut weight_state, 0.35, 0.08, 0.12, 0.72, 1.0)
            .expect("pre-breach RL evaluation should succeed");

    assert!(pre_decision.preemptive_triggered);
    assert!(
        pre_decision.action_regime >= 1,
        "expected preemptive or guard regime, got {}",
        pre_decision.action_regime
    );
    assert!(
        pre_decision.target_npu_freq_scale >= 0.25 && pre_decision.target_npu_freq_scale <= 0.75,
        "expected preemptive NPU throttling, got {}",
        pre_decision.target_npu_freq_scale
    );
    assert!(
        pre_decision.target_context_prune_ratio >= 0.18
            && pre_decision.target_context_prune_ratio <= 0.70,
        "expected preemptive prune ratio in [0.18, 0.70], got {}",
        pre_decision.target_context_prune_ratio
    );
    assert!(pre_decision.pred_thermal_next_c > pre_breach.thermal_c);
    assert!(pre_decision.pred_mem_next_pct > pre_breach.mem_psi_pct);
    assert!(pre_decision.throttle_risk_prob >= 0.45);
    assert!(
        pre_decision.throttle_lead_ms > 0.0 && pre_decision.throttle_lead_ms < 5000.0,
        "expected positive preemptive lead ms, got {}",
        pre_decision.throttle_lead_ms
    );

    // Verify online TD(0) Actor-Critic update mutates parameters with bounded finite gradients.
    let bridge = MojoGovernorBridge::discover();
    let weights_before = weight_state.weights.clone();
    let hotter_next = NeuralPidRlTelemetrySample {
        thermal_c: 79.5,
        dthermal_dt: 5.2,
        mem_psi_pct: 81.0,
        dmem_dt: 7.0,
        cpu_load_pct: 89.0,
        npu_freq_scale: pre_decision.target_npu_freq_scale,
        token_pressure_ratio: 0.62,
        error_rate: 0.03,
    };
    let action = [
        pre_decision.eff_kp,
        pre_decision.eff_ki,
        pre_decision.eff_kd,
        pre_decision.target_npu_freq_scale,
        pre_decision.target_context_prune_ratio,
    ];
    let train_metrics = bridge
        .train_neural_pid_rl_step(
            &pre_breach,
            &action,
            -8.5,
            &hotter_next,
            false,
            0.96,
            0.008,
            0.02,
            1e-4,
            2.5,
            &mut weight_state,
        )
        .expect("online RL TD(0) training step should succeed");

    assert!(train_metrics.td_error.is_finite());
    assert!(train_metrics.actor_grad_norm > 0.0);
    assert!(train_metrics.critic_loss >= 0.0);
    assert!(train_metrics.pred_mse >= 0.0);
    assert!((weight_state.weights[238] - RL_WEIGHTS_MAGIC).abs() < 1e-6);
    assert_ne!(weight_state.weights, weights_before);
}

#[test]
fn test_headroom_governor_preemptive_pruning_before_static_breach() {
    let pre_breach = pre_breach_telemetry_sample();
    assert!(pre_breach.thermal_c < 78.0);
    assert!(pre_breach.mem_psi_pct < 80.0);

    let mut chunks = vec![
        HeadroomContextChunk::new(
            "pin-safety",
            "CLAUDE.md",
            ContextChunkKind::PinnedConstraint,
            "Never bypass HMAC signatures, C-ABI invariants, or real Actor-Critic RL updates.",
            0.98,
            1,
            None,
        ),
        HeadroomContextChunk::new(
            "compiler-err-latest",
            "crates/hgb-core/src/lib.rs",
            ContextChunkKind::CompilerError,
            "error[E0425]: cannot find symbol `eval_neural_pid_rl_step` in crate root.",
            0.94,
            12,
            None,
        ),
    ];

    for idx in 0..8 {
        let log_payload = format!(
            "telemetry trace span #{idx}: compiling kernel dispatch pipeline mem_psi=72% thermal=73C step={idx}\n"
        )
        .repeat(12);
        chunks.push(HeadroomContextChunk::new(
            format!("tool-log-{idx}"),
            format!("logs/build_{idx}.log"),
            ContextChunkKind::ToolOutput,
            log_payload,
            0.35 + (idx as f32) * 0.03,
            (idx + 2) as u64,
            None,
        ));
    }

    // Static baseline at 73C / 72% stays strictly below 78C / 80% static thresholds.
    let static_policy = HeadroomPolicy {
        max_context_tokens: 2048,
        target_headroom_ratio: 0.15,
        semantic_dedup_threshold: 0.92,
        thermal_c: pre_breach.thermal_c as f32,
        memory_psi_pct: pre_breach.mem_psi_pct as f32,
        pressure_shrink_factor: 0.65,
    };
    let static_governor = HeadroomContextGovernor::new();
    let static_result = static_governor.govern_context(&chunks, &static_policy);

    let mut weight_state = NeuralPidRlWeightState::converged();
    let (rl_policy, decision) = HeadroomContextGovernor::build_policy_from_neural_pid(
        &pre_breach,
        2048,
        &mut weight_state,
        None,
    )
    .expect("building RL headroom policy should succeed");

    assert!(decision.preemptive_triggered);
    assert!(
        rl_policy.target_headroom_ratio > static_policy.target_headroom_ratio,
        "RL headroom ratio ({}) should exceed static ({})",
        rl_policy.target_headroom_ratio,
        static_policy.target_headroom_ratio
    );
    assert!(rl_policy.max_context_tokens <= static_policy.max_context_tokens);

    let derived_policy = HeadroomPolicy::from_neural_pid_rl(
        2048,
        &decision,
        pre_breach.thermal_c as f32,
        pre_breach.mem_psi_pct as f32,
    );
    assert_eq!(derived_policy.max_context_tokens, rl_policy.max_context_tokens);

    let rl_governor = HeadroomContextGovernor::with_neural_pid_rl(decision.clone());
    let rl_result = rl_governor.govern_context(&chunks, &rl_policy);

    assert!(rl_result.preemptive_pruned);
    assert!(rl_result.recommended_npu_freq_scale <= 0.75);
    assert!(rl_result.rl_state_value.is_finite());
    assert!(
        rl_result.final_tokens < static_result.final_tokens,
        "RL preemptive compaction ({}) should prune strictly more tokens than static ({})",
        rl_result.final_tokens,
        static_result.final_tokens
    );
    assert!(!rl_result.evicted_chunk_ids.is_empty());

    let retained_ids: Vec<&str> = rl_result
        .retained_chunks
        .iter()
        .map(|c| c.id.as_str())
        .collect();
    assert!(retained_ids.contains(&"pin-safety"));
    assert!(retained_ids.contains(&"compiler-err-latest"));

    // Also test telemetry-backed constructor and direct `govern_context_with_neural_pid`.
    let mut second_state = NeuralPidRlWeightState::converged();
    let telemetry_gov =
        HeadroomContextGovernor::with_neural_pid_telemetry(&pre_breach, &mut second_state, None)
            .expect("telemetry-backed RL governor construction should succeed");
    let direct_result =
        telemetry_gov.govern_context_with_neural_pid(&chunks, &rl_policy, &decision);
    assert!(direct_result.preemptive_pruned);
    assert_eq!(direct_result.final_tokens, rl_result.final_tokens);
}

#[test]
fn test_mojo_bridge_discovery_and_fallback_parity() {
    let discovered = MojoGovernorBridge::discover();
    let fallback = MojoGovernorBridge::fallback_only();
    assert!(!fallback.has_neural_pid_rl());

    let sample = pre_breach_telemetry_sample();
    let mut disc_state = NeuralPidRlWeightState::converged();
    let mut fb_state = NeuralPidRlWeightState::converged();

    let disc_decision = discovered
        .eval_neural_pid_rl_step(&sample, &mut disc_state, 0.35, 0.08, 0.12, 0.72, 1.0)
        .expect("discovered bridge evaluation should succeed");
    let fb_decision = fallback
        .eval_neural_pid_rl_step(&sample, &mut fb_state, 0.35, 0.08, 0.12, 0.72, 1.0)
        .expect("fallback bridge evaluation should succeed");

    assert!(!fb_decision.is_mojo_accelerated);
    assert_eq!(disc_decision.action_regime, fb_decision.action_regime);
    assert_eq!(
        disc_decision.preemptive_triggered,
        fb_decision.preemptive_triggered
    );

    // Both Mojo C-ABI and Rust fallback implement the identical Actor-Critic math.
    let tol = if discovered.has_neural_pid_rl() {
        assert!(disc_decision.is_mojo_accelerated);
        1e-9
    } else {
        assert!(!disc_decision.is_mojo_accelerated);
        1e-12
    };

    assert!((disc_decision.eff_kp - fb_decision.eff_kp).abs() < tol);
    assert!((disc_decision.eff_ki - fb_decision.eff_ki).abs() < tol);
    assert!((disc_decision.eff_kd - fb_decision.eff_kd).abs() < tol);
    assert!((disc_decision.fused_u - fb_decision.fused_u).abs() < tol);
    assert!(
        (disc_decision.target_npu_freq_scale - fb_decision.target_npu_freq_scale).abs() < tol
    );
    assert!(
        (disc_decision.target_context_prune_ratio - fb_decision.target_context_prune_ratio).abs()
            < tol
    );
    assert!((disc_decision.pred_thermal_next_c - fb_decision.pred_thermal_next_c).abs() < tol);
    assert!((disc_decision.pred_mem_next_pct - fb_decision.pred_mem_next_pct).abs() < tol);
    assert!((disc_decision.throttle_risk_prob - fb_decision.throttle_risk_prob).abs() < tol);
    assert!((disc_decision.state_value - fb_decision.state_value).abs() < tol);
}
