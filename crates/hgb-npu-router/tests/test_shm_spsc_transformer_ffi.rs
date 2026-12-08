//! # Integration Tests: Zero-Copy POSIX SHM SPSC Ring & Transformer OTel Circuit Predictor
//!
//! End-to-end verification (zero mocks/fakes):
//! 1. `ShmMojoSpscChannel`: Real POSIX `/dev/shm` (or temp fallback) SPSC ring buffer
//!    with 64-byte cache-padded `AtomicU64` indices and direct `memmap2::MmapMut` pointer
//!    consumption by `hgb_mojo_npu_shm_spsc_consume_and_route` (including ring wraparound).
//! 2. Sub-millisecond zero-copy SHM SPSC push + Mojo consume/route latency check.
//! 3. `score_omniroute_candidates_mojo`: Hardware-aware Pareto scoring with hard privacy
//!    enforced when `has_secrets = true` and thermal throttle bias above `78.0 °C`.
//! 4. `MojoGovernorBridge::evaluate_transformer_otel_step`: 2-head causal self-attention
//!    Transformer + LayerNorm + GELU FFN + PID state machine (`CLOSED -> HALF_OPEN -> OPEN ->
//!    RECOVERY -> CLOSED`), attention entropy & spike-step tracking, and Mojo-vs-Rust parity.

use std::time::Instant;

use hgb_core::mojo_governor_bridge::{
    MojoGovernorBridge, OtelSequenceFrame,
};
use hgb_npu_router::shm_spsc_mojo_ffi::{
    OmnirouteCandidateInput, ShmMojoFfiBridge, ShmMojoSpscChannel,
    HGB_BACKEND_AVX2, METRIC_KIND_COSINE, METRIC_KIND_DOT, SHM_SPSC_SLOTS_OFFSET,
};

fn test_channel_pair(tag: &str, capacity: usize, dim: usize) -> (ShmMojoSpscChannel, ShmMojoSpscChannel) {
    let fname = format!("hgb_it_{}_{}.shm", std::process::id(), tag);
    let path = ShmMojoSpscChannel::resolve_shm_path(&fname);
    let mojo_ch = ShmMojoSpscChannel::open_at_path(
        &path,
        capacity,
        dim,
        true,
        true,
        ShmMojoFfiBridge::discover(),
    )
    .expect("create primary SHM SPSC channel");

    let fb_fname = format!("hgb_it_fb_{}_{}.shm", std::process::id(), tag);
    let fb_path = ShmMojoSpscChannel::resolve_shm_path(&fb_fname);
    let fb_ch = ShmMojoSpscChannel::open_at_path(
        &fb_path,
        capacity,
        dim,
        true,
        true,
        ShmMojoFfiBridge::fallback_only(),
    )
    .expect("create fallback SHM SPSC channel");

    (mojo_ch, fb_ch)
}

#[test]
fn test_shm_spsc_channel_zero_copy_mojo_consume_wraparound_and_parity() {
    let dim = 64usize;
    let capacity = 8usize;
    let (mut ch, mut fb_ch) = test_channel_pair("wrap_parity", capacity, dim);

    assert_eq!(ch.slot_stride() % 64, 0);
    assert!(ch.slot_stride() >= 24 + dim * 4);
    assert_eq!(SHM_SPSC_SLOTS_OFFSET, 128);
    assert_ne!(ch.mmap_ptr_addr(), 0);

    // 4 prototype vectors (orthogonal basis-like clusters)
    let mut protos = vec![0.0f32; 4 * dim];
    for p in 0..4 {
        for j in 0..dim {
            if j % 4 == p {
                protos[p * dim + j] = 1.0;
            }
        }
    }

    // Empty ring returns 0 processed
    let empty_rcpt = ch.consume_and_route_mojo(&protos, 4, dim).unwrap();
    assert_eq!(empty_rcpt.processed_frames, 0);
    assert_eq!(empty_rcpt.best_proto_index, -1);

    // Push 6 frames matching prototype 2, verify Mojo & Rust parity
    let mut query2 = vec![0.0f32; dim];
    for j in 0..dim {
        if j % 4 == 2 {
            query2[j] = 1.0;
        } else if j % 4 == 0 {
            query2[j] = 0.05;
        }
    }
    for step in 0..6u64 {
        let seq = ch.push_vector_frame(METRIC_KIND_COSINE, &query2, step + 10).unwrap();
        let fb_seq = fb_ch.push_vector_frame(METRIC_KIND_COSINE, &query2, step + 10).unwrap();
        assert_eq!(seq, step);
        assert_eq!(fb_seq, step);
    }
    assert_eq!(ch.unread_count(), 6);

    let receipt = ch.consume_and_route_mojo(&protos, 4, dim).unwrap();
    let fb_receipt = fb_ch.consume_and_route_mojo(&protos, 4, dim).unwrap();

    if ch.bridge().has_shm_spsc_mojo() {
        assert!(receipt.executed_with_mojo);
    }
    assert!(!fb_receipt.executed_with_mojo);
    assert_eq!(receipt.processed_frames, 6);
    assert_eq!(receipt.best_proto_index, 2);
    assert!(receipt.best_score > 0.99);
    assert_eq!(receipt.checksum, fb_receipt.checksum);
    assert!((receipt.best_score - fb_receipt.best_score).abs() < 1e-5);
    assert_eq!(ch.read_index(), 6);
    assert_eq!(ch.write_index(), 6);
    assert_eq!(ch.unread_count(), 0);

    // Push 6 more frames forcing ring wraparound across capacity=8 (indices 6..12 -> slots 6,7,0,1,2,3)
    let mut query3 = vec![0.0f32; dim];
    for j in 0..dim {
        if j % 4 == 3 {
            query3[j] = 2.0;
        }
    }
    for step in 0..6u64 {
        ch.push_vector_frame(METRIC_KIND_DOT, &query3, 100 + step).unwrap();
        fb_ch.push_vector_frame(METRIC_KIND_DOT, &query3, 100 + step).unwrap();
    }
    let wrap_rcpt = ch.consume_and_route_mojo(&protos, 4, dim).unwrap();
    let wrap_fb = fb_ch.consume_and_route_mojo(&protos, 4, dim).unwrap();

    assert_eq!(wrap_rcpt.processed_frames, 6);
    assert_eq!(wrap_rcpt.best_proto_index, 3);
    assert!((wrap_rcpt.best_score - 32.0).abs() < 1e-4);
    assert_eq!(wrap_rcpt.checksum, wrap_fb.checksum);
    assert_eq!(ch.read_index(), 12);
}

#[test]
fn test_shm_spsc_mojo_latency_benchmark() {
    let dim = 128usize;
    let capacity = 64usize;
    let (mut ch, _) = test_channel_pair("bench", capacity, dim);

    let mut protos = vec![0.0f32; 4 * dim];
    for p in 0..4 {
        protos[p * dim + p] = 1.0;
    }
    let mut query = vec![0.05f32; dim];
    query[1] = 1.0;

    let iterations = 500u64;
    let t0 = Instant::now();
    for i in 0..iterations {
        ch.push_vector_frame(METRIC_KIND_COSINE, &query, i).unwrap();
        let rcpt = ch.consume_and_route_mojo(&protos, 4, dim).unwrap();
        assert_eq!(rcpt.processed_frames, 1);
        assert_eq!(rcpt.best_proto_index, 1);
    }
    let total_us = t0.elapsed().as_secs_f64() * 1e6;
    let avg_us = total_us / (iterations as f64);
    println!(
        "⚡ [SHM-SPSC-MOJO] 500 push+consume cycles avg={:.2} µs (mojo_active={})",
        avg_us,
        ch.bridge().has_shm_spsc_mojo()
    );
    assert!(
        avg_us < 500.0,
        "Expected sub-millisecond SHM SPSC roundtrip, got {:.2} µs",
        avg_us
    );
}

#[test]
fn test_omniroute_pareto_scoring_privacy_and_thermal_bias() {
    let mojo_bridge = ShmMojoFfiBridge::discover();
    let rust_bridge = ShmMojoFfiBridge::fallback_only();

    let candidates = [
        // 0: Fast zero-cost local NPU model
        OmnirouteCandidateInput {
            cost_per_1m: 0.0,
            p95_ms: 42.0,
            is_local: true,
            privacy_tier: 1.0,
            ctx_fit: 0.85,
            reliability: 0.88,
        },
        // 1: High-capability cloud model (higher cost, higher latency)
        OmnirouteCandidateInput {
            cost_per_1m: 3.0,
            p95_ms: 190.0,
            is_local: false,
            privacy_tier: 0.35,
            ctx_fit: 0.98,
            reliability: 0.96,
        },
        // 2: Expensive slow cloud model (dominated or expensive)
        OmnirouteCandidateInput {
            cost_per_1m: 15.0,
            p95_ms: 420.0,
            is_local: false,
            privacy_tier: 0.30,
            ctx_fit: 0.95,
            reliability: 0.94,
        },
    ];
    let weights = [0.35, 0.30, 0.20, 0.15];

    // 1. Nominal temperature, no secrets -> local model wins & matches parity
    let res_nom = mojo_bridge
        .score_omniroute_candidates(&candidates, weights, false, 58.0)
        .unwrap();
    let fb_nom = rust_bridge
        .score_omniroute_candidates(&candidates, weights, false, 58.0)
        .unwrap();
    assert_eq!(res_nom.best_index, Some(0));
    assert_eq!(res_nom.best_index, fb_nom.best_index);
    for (a, b) in res_nom.scores.iter().zip(fb_nom.scores.iter()) {
        assert!((a - b).abs() < 1e-9);
    }
    if mojo_bridge.has_omniroute_pareto_mojo() {
        assert!(res_nom.executed_with_mojo);
    }

    // 2. Secrets present -> cloud models get hard -10.0 privacy penalty even when hot (88 °C)
    let res_sec = mojo_bridge
        .score_omniroute_candidates(&candidates, weights, true, 88.0)
        .unwrap();
    let fb_sec = rust_bridge
        .score_omniroute_candidates(&candidates, weights, true, 88.0)
        .unwrap();
    assert_eq!(res_sec.best_index, Some(0));
    assert!(res_sec.scores[1] < -5.0);
    assert!(res_sec.scores[2] < -5.0);
    assert!(res_sec.scores[0] > 0.0);
    for (a, b) in res_sec.scores.iter().zip(fb_sec.scores.iter()) {
        assert!((a - b).abs() < 1e-9);
    }

    // 3. No secrets + high thermal throttling (> 78 °C) -> thermal bias lifts cloud vs hot local
    let quality_weights = [0.05, 0.10, 0.05, 0.80];
    let res_cool = mojo_bridge
        .score_omniroute_candidates(&candidates, quality_weights, false, 60.0)
        .unwrap();
    let res_hot = mojo_bridge
        .score_omniroute_candidates(&candidates, quality_weights, false, 92.0)
        .unwrap();
    assert!(
        res_hot.scores[0] < res_cool.scores[0],
        "Expected local model penalized under thermal throttle"
    );
    assert!(
        res_hot.scores[1] > res_cool.scores[1],
        "Expected cloud offload boosted under thermal throttle"
    );
    assert_eq!(res_hot.best_index, Some(1));
}

#[test]
fn test_transformer_otel_circuit_breaker_and_shm_pipeline() {
    let gov_mojo = MojoGovernorBridge::discover();
    let gov_rust = MojoGovernorBridge::fallback_only();

    let calm = [
        OtelSequenceFrame {
            p99_ms_norm: 0.08,
            queue_norm: 0.0,
            cpu_load: 0.12,
            mem_trend_norm: 0.01,
            err_rate: 0.0,
            thermal_norm: 0.10,
            icache_miss_norm: 0.05,
            branch_mispredict_norm: 0.05,
        };
        4
    ];
    let ramp = [
        OtelSequenceFrame {
            p99_ms_norm: 0.12,
            queue_norm: 0.05,
            cpu_load: 0.20,
            mem_trend_norm: 0.05,
            err_rate: 0.01,
            thermal_norm: 0.15,
            icache_miss_norm: 0.08,
            branch_mispredict_norm: 0.06,
        },
        OtelSequenceFrame {
            p99_ms_norm: 0.25,
            queue_norm: 0.20,
            cpu_load: 0.35,
            mem_trend_norm: 0.15,
            err_rate: 0.04,
            thermal_norm: 0.25,
            icache_miss_norm: 0.15,
            branch_mispredict_norm: 0.10,
        },
        OtelSequenceFrame {
            p99_ms_norm: 0.45,
            queue_norm: 0.45,
            cpu_load: 0.58,
            mem_trend_norm: 0.35,
            err_rate: 0.10,
            thermal_norm: 0.40,
            icache_miss_norm: 0.30,
            branch_mispredict_norm: 0.22,
        },
        OtelSequenceFrame {
            p99_ms_norm: 0.72,
            queue_norm: 0.75,
            cpu_load: 0.78,
            mem_trend_norm: 0.55,
            err_rate: 0.22,
            thermal_norm: 0.55,
            icache_miss_norm: 0.48,
            branch_mispredict_norm: 0.38,
        },
    ];
    let spike_at_step_1 = [
        calm[0],
        OtelSequenceFrame {
            p99_ms_norm: 1.60,
            queue_norm: 1.80,
            cpu_load: 0.98,
            mem_trend_norm: 0.90,
            err_rate: 0.65,
            thermal_norm: 0.95,
            icache_miss_norm: 0.90,
            branch_mispredict_norm: 0.85,
        },
        OtelSequenceFrame {
            p99_ms_norm: 0.20,
            queue_norm: 0.15,
            cpu_load: 0.25,
            mem_trend_norm: 0.10,
            err_rate: 0.02,
            thermal_norm: 0.25,
            icache_miss_norm: 0.15,
            branch_mispredict_norm: 0.12,
        },
        OtelSequenceFrame {
            p99_ms_norm: 0.18,
            queue_norm: 0.12,
            cpu_load: 0.22,
            mem_trend_norm: 0.08,
            err_rate: 0.01,
            thermal_norm: 0.22,
            icache_miss_norm: 0.12,
            branch_mispredict_norm: 0.10,
        },
    ];
    let crisis = [
        OtelSequenceFrame {
            p99_ms_norm: 0.85,
            queue_norm: 0.85,
            cpu_load: 0.84,
            mem_trend_norm: 0.55,
            err_rate: 0.24,
            thermal_norm: 0.68,
            icache_miss_norm: 0.52,
            branch_mispredict_norm: 0.42,
        },
        OtelSequenceFrame {
            p99_ms_norm: 1.20,
            queue_norm: 1.30,
            cpu_load: 0.94,
            mem_trend_norm: 0.78,
            err_rate: 0.42,
            thermal_norm: 0.85,
            icache_miss_norm: 0.78,
            branch_mispredict_norm: 0.68,
        },
        OtelSequenceFrame {
            p99_ms_norm: 1.50,
            queue_norm: 1.65,
            cpu_load: 0.98,
            mem_trend_norm: 0.95,
            err_rate: 0.60,
            thermal_norm: 0.92,
            icache_miss_norm: 0.88,
            branch_mispredict_norm: 0.80,
        },
    ];

    // Calm -> CLOSED
    let mut s_m = [0.0f64; 4];
    let mut s_r = [0.0f64; 4];
    let f_calm_m = gov_mojo
        .evaluate_transformer_otel_step(&calm, 0.25, 0.25, 2.0, 0.5, 1.0, 0, 1.0, 0.5, &mut s_m)
        .unwrap();
    let f_calm_r = gov_rust
        .evaluate_transformer_otel_step(&calm, 0.25, 0.25, 2.0, 0.5, 1.0, 0, 1.0, 0.5, &mut s_r)
        .unwrap();
    assert_eq!(f_calm_m.next_state_code, 0);
    assert_eq!(f_calm_m.state_label, "CLOSED");
    assert!(f_calm_m.degradation_prob < 0.22);
    assert!(f_calm_m.predicted_lead_ms > 1000.0);
    assert!((f_calm_m.degradation_prob - f_calm_r.degradation_prob).abs() < 1e-9);
    assert!((f_calm_m.attention_entropy - f_calm_r.attention_entropy).abs() < 1e-9);
    assert!((f_calm_m.predicted_lead_ms - f_calm_r.predicted_lead_ms).abs() < 1e-9);
    assert!((f_calm_m.transformer_pid_u - f_calm_r.transformer_pid_u).abs() < 1e-9);
    assert_eq!(f_calm_m.attn_peak_step, f_calm_r.attn_peak_step);

    // Early spike at step 1 -> attention peak locks onto step 1 and lowers entropy vs calm
    let mut s_sp = [0.0f64; 4];
    let f_spike = gov_mojo
        .evaluate_transformer_otel_step(
            &spike_at_step_1,
            0.25,
            0.25,
            2.0,
            0.5,
            1.0,
            0,
            1.0,
            0.5,
            &mut s_sp,
        )
        .unwrap();
    assert_eq!(f_spike.attn_peak_step, 1);
    assert!(f_spike.attention_entropy < f_calm_m.attention_entropy);

    // Ramp -> HALF_OPEN -> Crisis -> OPEN -> Calm -> RECOVERY -> Calm -> CLOSED
    let f_ramp = gov_mojo
        .evaluate_transformer_otel_step(&ramp, 0.25, 0.25, 2.0, 0.5, 1.0, 0, 1.0, 0.5, &mut s_m)
        .unwrap();
    assert_eq!(f_ramp.next_state_code, 1);
    assert_eq!(f_ramp.state_label, "HALF_OPEN");

    let f_open = gov_mojo
        .evaluate_transformer_otel_step(
            &crisis,
            0.25,
            0.25,
            2.0,
            0.5,
            1.0,
            f_ramp.next_state_code,
            1.0,
            0.5,
            &mut s_m,
        )
        .unwrap();
    assert_eq!(f_open.next_state_code, 2);
    assert_eq!(f_open.state_label, "OPEN");
    assert!(f_open.degradation_prob >= 0.80);
    assert!(f_open.predicted_lead_ms < f_calm_m.predicted_lead_ms);

    let f_rec = gov_mojo
        .evaluate_transformer_otel_step(
            &calm,
            0.25,
            0.25,
            2.0,
            0.5,
            1.0,
            f_open.next_state_code,
            1.0,
            0.5,
            &mut s_m,
        )
        .unwrap();
    assert_eq!(f_rec.next_state_code, 3);
    assert_eq!(f_rec.state_label, "RECOVERY");

    // Cool down residual_attn_ema across calm recovery steps until CLOSED
    let mut cur = f_rec.next_state_code;
    for _ in 0..8 {
        let step = gov_mojo
            .evaluate_transformer_otel_step(&calm, 0.25, 0.25, 2.0, 0.5, 1.0, cur, 1.0, 0.5, &mut s_m)
            .unwrap();
        cur = step.next_state_code;
        if cur == 0 {
            break;
        }
    }
    assert_eq!(cur, 0);

    // End-to-end SHM SPSC telemetry stream -> Mojo routing -> Transformer OTel step
    let (mut ch, _) = test_channel_pair("e2e_otel", 16, 8);
    let protos: [f32; 16] = [
        // proto 0: calm telemetry
        0.08, 0.0, 0.12, 0.01, 0.0, 0.10, 0.05, 0.05,
        // proto 1: critical overload telemetry
        1.40, 1.50, 0.95, 0.85, 0.55, 0.90, 0.85, 0.75,
    ];
    for frame in &crisis {
        let arr_f32: Vec<f32> = frame.to_array().iter().map(|&x| x as f32).collect();
        ch.push_vector_frame(METRIC_KIND_COSINE, &arr_f32, 0).unwrap();
    }
    let route_rcpt = ch.consume_and_route_mojo(&protos, 2, 8).unwrap();
    assert_eq!(route_rcpt.processed_frames, 3);
    assert_eq!(route_rcpt.best_proto_index, 1);

    let mut s_e2e = [0.0f64; 4];
    let e2e_fc = gov_mojo
        .evaluate_transformer_otel_step(&crisis, 0.25, 0.25, 2.0, 0.5, 1.0, 0, 1.0, 0.5, &mut s_e2e)
        .unwrap();
    assert_eq!(e2e_fc.next_state_code, 2);
    if gov_mojo.has_transformer_otel() {
        assert!(e2e_fc.is_mojo_accelerated);
    }
}

#[test]
fn test_c_abi_cuda_rocm_npu_backend_probe_and_arrow_shm_dispatch() {
    let bridge = ShmMojoFfiBridge::discover();
    let inv = bridge.probe_c_accelerator_backends();
    assert!(inv.online_cpus >= 1);
    assert!(!inv.backend_name.is_empty());

    let a: Vec<f32> = (0..128).map(|i| ((i as f32) * 0.13).sin()).collect();
    let b: Vec<f32> = (0..128).map(|i| ((i as f32) * 0.13 + 0.25).cos()).collect();
    let rcpt = bridge
        .dispatch_arrow_shm_tensor(&a, &b, HGB_BACKEND_AVX2)
        .expect("dispatch_arrow_shm_tensor");
    if bridge.has_c_hw_dispatch() {
        assert!(inv.executed_with_c_abi);
        assert!(rcpt.executed_with_c_abi);
    }
    assert!(rcpt.similarity >= -1.0 && rcpt.similarity <= 1.0);
}
