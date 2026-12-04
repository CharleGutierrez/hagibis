//! Integration test suite covering:
//! 1. Upgrade 1: Zero-Copy Columnar Canonical ABI Pipelines (WIT-aligned Arrow/FlatBuffers over SHM/MPSC/io_uring)
//! 2. Upgrade 2: Predictive Neural Governors (Compiled Mojo GRU + Anti-Windup PID FFI & Rust parity)
//! 3. Feature 2: Hardware-Accelerated PGO/BOLT Autonomous Feedback Loop (Real Linux PMU -> Mojo NPU policy -> Trigger/Swap/Rollback)

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use hgb_core::mojo_governor_bridge::{
    mojo_evaluate_predictive_neural_pid, MojoGovernorAction, MojoGovernorBridge,
    NeuralProactiveMode, NeuralTelemetrySample,
};
use hgb_core::pgo_bolt_feedback_loop::{
    ContinuousPgoBoltFeedbackPipeline, ContinuousTelemetrySnapshot, MojoNpuPgoPolicyBridge,
    MojoPgoPolicyAction, PgoBoltConfig, PipelineLifecycleState, RealHostPmuSampler,
    ToolchainCapabilities, TriggerEvaluationEngine, TriggerThresholds,
};
use hgb_core::shm_uring_wasm_bridge::ShmUringWasmBridge;
use hgb_wasm_kernel::canonical_abi_shm_views::{
    benchmark_columnar_vs_json, AbiError, ColumnarAstTokenBatchView, ColumnarBatchView,
    ColumnarBatchWriter, ColumnarFieldType, ColumnarTensorFrameView, NpuDeviceTarget,
    COLUMNAR_BATCH_MAGIC,
};
use hgb_wasm_kernel::mpsc_ring_buffer::MpscRingBuffer;

#[repr(align(64))]
struct AlignedBuf<const N: usize>([u8; N]);

#[test]
fn test_e2e_zero_copy_columnar_canonical_abi_and_uring_bridge() {
    // 1. Direct 64-byte aligned Arrow/FlatBuffers columnar batch write + zero-alloc borrow
    let mut shm = AlignedBuf([0u8; 16384]);
    let base_addr = shm.0.as_ptr() as usize;
    let end_addr = base_addr + shm.0.len();

    let row_ids = [10u32, 20, 30, 40];
    let scores = [0.25f32, 0.50, 0.75, 1.00];
    let symbols = ["ast_fn", "null_slot", "ast_match", "ast_ret"];
    let validity = [0b0000_1101u8]; // row 1 is null

    let mut writer =
        ColumnarBatchWriter::new(&mut shm.0, 5001, 12, 1_700_000_000, 4, 3).expect("writer");
    writer
        .push_fixed_column("id", ColumnarFieldType::U32, &row_ids, None)
        .unwrap();
    writer
        .push_fixed_column("score", ColumnarFieldType::F32, &scores, None)
        .unwrap();
    writer
        .push_utf8_column("sym", &symbols, Some(&validity))
        .unwrap();
    let frame_bytes = writer.finish().unwrap();
    assert_eq!(frame_bytes % 64, 0);

    let view = ColumnarBatchView::borrow(&shm.0[..frame_bytes]).expect("zero-copy borrow");
    assert_eq!(view.header().magic, COLUMNAR_BATCH_MAGIC);
    let ids_borrowed = view.column_typed::<u32>(0).unwrap();
    let scores_borrowed = view.column_typed::<f32>(1).unwrap();
    assert_eq!(ids_borrowed, &row_ids);
    assert_eq!(scores_borrowed, &scores);
    assert_eq!((ids_borrowed.as_ptr() as usize) % 64, 0);
    assert_eq!((scores_borrowed.as_ptr() as usize) % 64, 0);
    assert!((ids_borrowed.as_ptr() as usize) >= base_addr && (ids_borrowed.as_ptr() as usize) < end_addr);
    assert_eq!(view.column_utf8(2, 0).unwrap(), Some("ast_fn"));
    assert_eq!(view.column_utf8(2, 1).unwrap(), None);
    assert_eq!(view.column_utf8(2, 2).unwrap(), Some("ast_match"));

    // Corrupt a byte -> CRC32C/BLAKE3 check must reject
    let mut tampered = AlignedBuf([0u8; 16384]);
    tampered.0[..frame_bytes].copy_from_slice(&shm.0[..frame_bytes]);
    tampered.0[frame_bytes - 70] ^= 0x01;
    assert!(matches!(
        ColumnarBatchView::borrow(&tampered.0[..frame_bytes]),
        Err(AbiError::CryptographicValidationFailed { .. })
    ));

    // 2. Columnar Tensor Frame zero-copy roundtrip
    let mut tbuf = AlignedBuf([0u8; 4096]);
    let tvals = [1.0f32, 2.0, 3.0, 4.0, 5.0, 6.0];
    let tlen = ColumnarTensorFrameView::write_f32_to_buffer(
        &mut tbuf.0,
        901,
        1,
        1234,
        77,
        2,
        3,
        NpuDeviceTarget::NpuDirect,
        &tvals,
    )
    .unwrap();
    let tview = ColumnarTensorFrameView::borrow(&tbuf.0[..tlen]).unwrap();
    assert_eq!(tview.values_f32().unwrap(), &tvals);
    assert_eq!((tview.values_f32().unwrap().as_ptr() as usize) % 64, 0);

    // 3. Zero-copy columnar frame through MPSC lock-free ring buffer
    let ring = MpscRingBuffer::new(8, 2048, 44).unwrap();
    ring.try_push_columnar_batch(7, |slot| {
        ColumnarAstTokenBatchView::write_to_buffer(
            slot,
            44,
            1,
            1000,
            &[1, 2],
            &[3, 4],
            &[0, 5],
            &[4, 9],
            &["pub", "fn"],
        )
    })
    .unwrap();
    let pop_view = ring.try_pop_columnar_view().unwrap();
    let batch = pop_view.as_columnar_batch().unwrap();
    assert_eq!(batch.column_typed::<u32>(0).unwrap(), &[1, 2]);
    assert_eq!(batch.column_utf8(4, 1).unwrap(), Some("fn"));
    pop_view.commit();

    // 4. ShmUringWasmBridge zero-copy columnar dispatch, borrow, WASM projection & JSON win
    let ring_name = format!("integ_uring_{}", uuid::Uuid::new_v4());
    let bridge = ShmUringWasmBridge::create_or_open(&ring_name, Some(64)).unwrap();
    let ticket = bridge
        .dispatch_columnar_batch(|buf| {
            ColumnarAstTokenBatchView::write_to_buffer(
                buf,
                1,
                1,
                42,
                &[10, 11, 12],
                &[1, 2, 3],
                &[0, 3, 7],
                &[2, 6, 10],
                &["let", "val", "99"],
            )
        })
        .unwrap();
    bridge
        .borrow_columnar_batch(&ticket, |v| {
            assert_eq!(v.column_typed::<u32>(0).unwrap(), &[10, 11, 12]);
            assert_eq!(v.column_utf8(4, 1).unwrap(), Some("val"));
            Ok(())
        })
        .unwrap();

    let mut wasm_mem = vec![0u8; 4096];
    let bridged = bridge
        .bridge_columnar_to_wasm_linear_memory(&mut wasm_mem)
        .unwrap();
    assert_eq!(bridged, ticket.byte_len);

    let bench_top = benchmark_columnar_vs_json(64, 150);
    assert_eq!(bench_top.columnar_read_heap_alloc_bytes, 0);
    assert!(bench_top.speedup_ratio > 1.0);

    let bench_uring = bridge.benchmark_columnar_vs_json(64, 150).unwrap();
    assert!(bench_uring.zero_copy_verified);
    assert_eq!(bench_uring.columnar_read_heap_alloc_bytes, 0);
    assert!(bench_uring.speedup_ratio > 1.0);
}

#[test]
fn test_e2e_predictive_neural_governor_mojo_ffi_and_parity() {
    let bridge = MojoGovernorBridge::discover();
    assert!(
        bridge.is_accelerated(),
        "libhgb_mojo_governor.so must be compiled and discoverable"
    );
    assert!(
        bridge.is_neural_accelerated(),
        "GRU neural PID C-ABI symbols must be loaded from libhgb_mojo_governor.so"
    );
    assert!(bridge.version().starts_with("1.2.0-mojo"));

    // Moderate boost regime (rising queue + latency, safe thermal/mem headroom)
    let boost_window = [
        NeuralTelemetrySample {
            ast_token_velocity: 4000.0,
            mem_alloc_trend_mb_s: 20.0,
            queue_depth: 6.0,
            cpu_load: 0.55,
            p99_latency_ms: 95.0,
            thermal_c: 58.0,
        },
        NeuralTelemetrySample {
            ast_token_velocity: 7800.0,
            mem_alloc_trend_mb_s: 35.0,
            queue_depth: 13.0,
            cpu_load: 0.78,
            p99_latency_ms: 175.0,
            thermal_c: 64.0,
        },
    ];
    let mut integral = 0.0;
    let mut prev_err = 0.0;
    let boost_fc = bridge
        .evaluate_predictive_neural_pid(
            &boost_window,
            600.0,
            4096.0,
            175.0,
            80.0,
            2.0,
            0.5,
            1.0,
            0.1,
            &mut integral,
            &mut prev_err,
        )
        .unwrap();
    assert!(boost_fc.is_mojo_accelerated);
    assert_eq!(boost_fc.proactive_mode, NeuralProactiveMode::BoostScaleUp);
    assert_eq!(boost_fc.action, MojoGovernorAction::BoostPerformance);
    assert!(boost_fc.proactive_gain > 1.0);

    // Exhaustion + thermal saturation -> ProactiveThrottle (gain < 1.0)
    let throttle_window = [
        NeuralTelemetrySample {
            ast_token_velocity: 11000.0,
            mem_alloc_trend_mb_s: 160.0,
            queue_depth: 18.0,
            cpu_load: 0.88,
            p99_latency_ms: 195.0,
            thermal_c: 76.0,
        },
        NeuralTelemetrySample {
            ast_token_velocity: 19500.0,
            mem_alloc_trend_mb_s: 360.0,
            queue_depth: 30.0,
            cpu_load: 0.98,
            p99_latency_ms: 260.0,
            thermal_c: 84.0,
        },
    ];
    let throttle_fc = mojo_evaluate_predictive_neural_pid(
        &throttle_window,
        1800.0,
        2048.0,
        260.0,
        80.0,
        2.0,
        0.5,
        1.0,
        0.1,
        &mut integral,
        &mut prev_err,
    )
    .unwrap();
    assert!(throttle_fc.is_mojo_accelerated);
    assert!(throttle_fc.exhaustion_prob_500ms > 0.78);
    assert!(throttle_fc.proactive_throttle_active);
    assert!(throttle_fc.proactive_gain < 1.0);
    assert_eq!(throttle_fc.proactive_mode, NeuralProactiveMode::ProactiveThrottle);

    // Verify Mojo vs Rust GRU fallback parity
    let rust_bridge = MojoGovernorBridge::fallback_only();
    let rust_pred = rust_bridge.predict_500ms(&throttle_window, 1800.0, 2048.0).unwrap();
    let mojo_pred = bridge.predict_500ms(&throttle_window, 1800.0, 2048.0).unwrap();
    assert!(mojo_pred.is_mojo_accelerated);
    assert!(!rust_pred.is_mojo_accelerated);
    assert!((mojo_pred.exhaustion_prob_500ms - rust_pred.exhaustion_prob_500ms).abs() < 1e-9);
    assert!((mojo_pred.proactive_gain - rust_pred.proactive_gain).abs() < 1e-9);
}

#[test]
fn test_e2e_host_pmu_to_mojo_npu_policy_and_pgo_bolt_pipeline() {
    // 1. Sample real host PMU & Linux kernel telemetry
    let sample = RealHostPmuSampler::sample_host_pmu();
    assert!(!sample.pmu_source.is_empty());
    assert!(sample.proc_rss_mb > 0.0);
    if sample.has_hardware_pmu_counters {
        assert_eq!(sample.pmu_source, "linux_perf_stat_pmu");
        assert!(sample.instructions_retired > 0);
        assert!(sample.cpu_cycles > 0);
    }

    // 2. Route through compiled Mojo NPU policy kernel (hgb_mojo_eval_pmu_pgo_policy)
    let npu_bridge = MojoNpuPgoPolicyBridge::discover();
    assert!(
        npu_bridge.is_mojo_accelerated(),
        "libhgb_mojo_npu.so must export hgb_mojo_eval_pmu_pgo_policy"
    );

    let live_eval = npu_bridge.evaluate_pmu_policy(&sample, 45.0, 2, true, false);
    assert!(live_eval.is_mojo_accelerated);
    assert_eq!(live_eval.pmu_source, sample.pmu_source);

    let bolt_eval = npu_bridge.evaluate_raw([15.2, 9.1, 0.85, 205.0, 12.0, 68.0], true, true, &sample.pmu_source);
    assert_eq!(bolt_eval.action, MojoPgoPolicyAction::ApplyBoltLayout);
    assert_eq!(bolt_eval.recommended_tile_size, 32);

    let pgo_eval = npu_bridge.evaluate_raw([5.0, 3.0, 0.9, 195.0, 12.0, 66.0], true, false, &sample.pmu_source);
    assert_eq!(pgo_eval.action, MojoPgoPolicyAction::ApplyPgoProfile);

    let inst_eval = npu_bridge.evaluate_raw([14.0, 5.0, 1.1, 120.0, 5.0, 62.0], false, false, &sample.pmu_source);
    assert_eq!(inst_eval.action, MojoPgoPolicyAction::InstrumentPgo);

    // 3. Connect TriggerEvaluationEngine + ContinuousPgoBoltFeedbackPipeline + rollback
    let base_tmp = std::env::temp_dir().join(format!(
        "hgb_neural_pmu_integ_{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    fs::create_dir_all(&base_tmp).unwrap();

    let config = PgoBoltConfig {
        target_binary_name: "hgbd".to_string(),
        active_symlink_path: base_tmp.join("hgbd"),
        shadow_build_dir: base_tmp.join("shadow"),
        profile_storage_dir: base_tmp.join("profiles"),
        backup_storage_dir: base_tmp.join("backups"),
        merged_profdata_path: base_tmp.join("merged.profdata"),
        thresholds: TriggerThresholds::default(),
    };
    fs::write(&config.active_symlink_path, b"\x7fELF\x02\x01\x01\x00orig_hgbd").unwrap();

    let engine = TriggerEvaluationEngine::new(TriggerThresholds::default());
    let mut stressed_pmu = sample.clone();
    stressed_pmu.icache_miss_rate_pct = 15.0;
    stressed_pmu.branch_mispredict_pct = 9.0;
    let (dec, pol) = engine.evaluate_with_mojo_policy(&stressed_pmu, 200.0, 12, 4, 5000, false, true, false);
    assert!(dec.should_optimize);
    assert_eq!(pol.action, MojoPgoPolicyAction::ApplyPgoProfile);

    let pipeline = ContinuousPgoBoltFeedbackPipeline::new(config.clone());
    let (live_s, live_p, live_d) = pipeline
        .sample_host_pmu_and_evaluate(210.0, 15, 4, 5000, true)
        .unwrap();
    assert!(live_d.should_optimize);
    let tc = ToolchainCapabilities::detect();
    let manifest_path = pipeline
        .write_trigger_manifest(&live_s, &live_p, &live_d, &tc)
        .unwrap();
    assert!(manifest_path.exists());

    // Execute optimization cycle + simulate regression rollback
    let mut cycle_snap = ContinuousTelemetrySnapshot::default();
    cycle_snap.p99_latency_ms = 200.0;
    cycle_snap.icache_miss_rate_pct = 15.0;
    let swap = pipeline
        .execute_optimization_cycle(&cycle_snap, 5000, true)
        .unwrap()
        .expect("swap receipt");
    assert_eq!(swap.status, "HOT_SWAP_COMPLETED");
    assert_eq!(pipeline.current_state(), PipelineLifecycleState::ObservingHealth);

    let mut regressed = cycle_snap.clone();
    regressed.p99_latency_ms = 280.0; // +40% regression > 15%
    let rollback = pipeline
        .verify_post_swap_health(&regressed)
        .unwrap()
        .expect("rollback receipt");
    assert_eq!(rollback.status, "ROLLBACK_RESTORED_SUCCESS");
    assert_eq!(pipeline.current_state(), PipelineLifecycleState::Idle);

    // Dry-run runtime trigger test + script --once --json integration check
    let dry = pipeline.trigger_runtime_pgo_bolt(true, true).unwrap();
    assert_eq!(dry.status, "DRY_RUN_READY");

    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/pgo-bolt-continuous-cron.sh");
    let out = Command::new("bash")
        .arg(&script)
        .args(["--once", "--json", "--dry-run"])
        .env("HGB_STATE_DIR", base_tmp.join("cron_state"))
        .env("SHADOW_BUILD_DIR", base_tmp.join("cron_shadow"))
        .env("LAST_PGO_STATE_FILE", base_tmp.join("cron_state/last.json"))
        .env("AUDIT_LOG", base_tmp.join("cron_state/audit.log"))
        .env("HGB_CRON_LOCK", base_tmp.join("cron.lock"))
        .output()
        .expect("run pgo-bolt-continuous-cron.sh --once --json --dry-run");
    assert!(out.status.success(), "cron --once --json failed: {}", String::from_utf8_lossy(&out.stderr));
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from --once --json");
    assert_eq!(parsed["mode"], "once");
    assert!(parsed["telemetry"]["pmu_source"].as_str().is_some());
    assert!(parsed["toolchain"]["has_llvm_profdata"].is_boolean());

    let _ = fs::remove_dir_all(&base_tmp);
}
