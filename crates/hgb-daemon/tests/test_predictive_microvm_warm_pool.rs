//! # Integration Tests for Predictive MicroVM Warm-Pooling Daemon
//!
//! Validates 100% real, zero-mock behavior across:
//! 1. Execution-graph Markov + EWMA predictor persisted to SQLite WAL (`reopen` restores
//!    transition counts, EWMA weights, and arrival rates accurately).
//! 2. Cold baseline vs warm pool checkout latency benchmark proving sub-millisecond
//!    (`< 1000 µs`) checkout latency and real isolated payload execution (Python, WAT/WASM, Bash)
//!    via `FirecrackerMicroVmRunner`, plus proactive downstream neighbor pre-warming.
//! 3. Background `spawn_warm_pool_daemon` proactive replenishment on slot drain based on
//!    execution-graph demand, plus clean graceful shutdown.

use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use tempfile::TempDir;

use hgb_daemon::predictive_microvm_warm_pool::{
    ExecutionGraphPredictor, PredictiveMicroVmWarmPool, WarmPoolConfig, WorkloadProfile,
    DEFAULT_EWMA_ALPHA, DEFAULT_WARM_POOL_DB_FILENAME, SUB_MILLISECOND_TARGET_US,
};

#[test]
fn test_predictive_microvm_warm_pool_execution_graph_markov_ewma_sqlite_wal_reopen() {
    let tmp = TempDir::new().expect("create temp workspace");
    let db_path = tmp.path().join(".hgb").join(DEFAULT_WARM_POOL_DB_FILENAME);

    let (orig_top, orig_second, orig_rust_arrival) = {
        let predictor =
            ExecutionGraphPredictor::new_in_workspace(tmp.path()).expect("open predictor");
        assert_eq!(predictor.db_path(), db_path.as_path());
        assert!((predictor.alpha() - DEFAULT_EWMA_ALPHA).abs() < 1e-12);

        // Verify SQLite journal mode is WAL
        let conn = Connection::open(&db_path).expect("inspect sqlite db");
        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))
            .expect("query journal_mode");
        assert_eq!(journal_mode.to_lowercase(), "wal");

        // Record workload sequences where RustCompilerHealer strongly follows WasmAstComponent
        // and PythonTelemetryScript occasionally follows WasmAstComponent.
        let mut ts = 1_700_000_000_000u64;
        for step in 0..8 {
            ts += 120;
            let next = if step % 4 == 1 {
                WorkloadProfile::PythonTelemetryScript
            } else {
                WorkloadProfile::RustCompilerHealer
            };
            predictor
                .record_transition(
                    &WorkloadProfile::WasmAstComponent,
                    &next,
                    1_500 + (step * 50),
                    ts,
                )
                .expect("record transition");
        }

        // Also record downstream edge from RustCompilerHealer -> BashSeccompProbe
        predictor
            .record_transition(
                &WorkloadProfile::RustCompilerHealer,
                &WorkloadProfile::BashSeccompProbe,
                950,
                ts + 100,
            )
            .expect("record secondary transition");

        // Custom profile support
        predictor
            .record_transition(
                &WorkloadProfile::BashSeccompProbe,
                &WorkloadProfile::Custom("onnx-npu-probe".to_string()),
                620,
                ts + 250,
            )
            .expect("record custom transition");

        let predictions =
            predictor.predict_next_workloads(&WorkloadProfile::WasmAstComponent, 3);
        assert_eq!(predictions.len(), 2);
        assert_eq!(predictions[0].profile, WorkloadProfile::RustCompilerHealer);
        assert_eq!(predictions[0].transition_count, 6);
        assert_eq!(predictions[1].profile, WorkloadProfile::PythonTelemetryScript);
        assert_eq!(predictions[1].transition_count, 2);
        assert!(
            predictions[0].transition_probability > predictions[1].transition_probability,
            "RustCompilerHealer must dominate downstream prediction after WasmAstComponent"
        );
        assert!(
            predictions[0].recommended_warm_slots >= predictions[1].recommended_warm_slots
        );

        let prob_sum: f64 = predictions.iter().map(|p| p.transition_probability).sum();
        assert!(
            (prob_sum - 1.0).abs() < 1e-9,
            "Outgoing transition probabilities must form a normalized distribution, got {}",
            prob_sum
        );
        assert_eq!(predictor.sqlite_edge_count().expect("edge count"), 4);

        predictor.checkpoint_wal().expect("checkpoint WAL");

        let rust_arrival = predictor
            .get_arrival_stats(&WorkloadProfile::RustCompilerHealer)
            .expect("rust arrival stats");

        (
            predictions[0].clone(),
            predictions[1].clone(),
            rust_arrival,
        )
    };

    // Reopen fresh instance from disk and assert exact state restoration
    let reopened = ExecutionGraphPredictor::open(&db_path).expect("reopen predictor");
    assert_eq!(reopened.sqlite_edge_count().expect("reopened count"), 4);

    let reopened_preds =
        reopened.predict_next_workloads(&WorkloadProfile::WasmAstComponent, 3);
    assert_eq!(reopened_preds.len(), 2);
    assert_eq!(reopened_preds[0].profile, orig_top.profile);
    assert_eq!(reopened_preds[0].transition_count, orig_top.transition_count);
    assert!(
        (reopened_preds[0].transition_probability - orig_top.transition_probability).abs()
            < 1e-12
    );
    assert!(
        (reopened_preds[0].ewma_transition_weight - orig_top.ewma_transition_weight).abs()
            < 1e-12
    );
    assert!(
        (reopened_preds[0].ewma_arrival_rate_per_sec - orig_top.ewma_arrival_rate_per_sec)
            .abs()
            < 1e-12
    );
    assert_eq!(
        reopened_preds[0].recommended_warm_slots,
        orig_top.recommended_warm_slots
    );

    assert_eq!(reopened_preds[1].profile, orig_second.profile);
    assert_eq!(
        reopened_preds[1].transition_count,
        orig_second.transition_count
    );
    assert!(
        (reopened_preds[1].ewma_transition_weight - orig_second.ewma_transition_weight).abs()
            < 1e-12
    );

    let reopened_rust_arrival = reopened
        .get_arrival_stats(&WorkloadProfile::RustCompilerHealer)
        .expect("reopened rust arrival");
    assert_eq!(
        reopened_rust_arrival.total_arrivals,
        orig_rust_arrival.total_arrivals
    );
    assert!(
        (reopened_rust_arrival.ewma_arrival_rate_per_sec
            - orig_rust_arrival.ewma_arrival_rate_per_sec)
            .abs()
            < 1e-12
    );
}

#[tokio::test]
async fn test_predictive_microvm_warm_pool_cold_vs_warm_checkout_sub_ms_and_execution() {
    let tmp = TempDir::new().expect("create temp workspace");
    let pool_dir = tmp.path().join("warm_pool_shm");

    let config = WarmPoolConfig::new(tmp.path())
        .with_pool_base_dir(&pool_dir)
        .with_min_warm_slots_per_profile(2)
        .with_max_warm_slots_per_profile(8)
        .with_max_total_warm_slots(32)
        .with_initial_profiles(vec![
            WorkloadProfile::WasmAstComponent,
            WorkloadProfile::PythonTelemetryScript,
            WorkloadProfile::BashSeccompProbe,
        ]);

    let pool = PredictiveMicroVmWarmPool::new(config).expect("init warm pool");

    // Seed graph so checking out WasmAstComponent predicts RustCompilerHealer
    for i in 0..4u64 {
        pool.predictor()
            .record_transition(
                &WorkloadProfile::WasmAstComponent,
                &WorkloadProfile::RustCompilerHealer,
                1_200,
                1_700_000_000_000 + i * 100,
            )
            .expect("seed transition");
    }

    // 1. Measure Cold Baseline (cold miss checkout with zero pre-warmed slots in pool)
    let mut cold_latencies_us = Vec::new();
    for _ in 0..3 {
        let cold_receipt = pool
            .checkout_warm_slot(&WorkloadProfile::Custom("cold-baseline".to_string()))
            .await
            .expect("cold checkout");
        assert!(
            !cold_receipt.warm_hit,
            "Empty profile queue must register as cold miss"
        );
        assert!(cold_receipt.slot.ram_cow_rootfs_ready);
        assert!(cold_receipt.slot.seccomp_profile_ready);
        cold_latencies_us.push(cold_receipt.checkout_latency_us);
        assert!(pool.reclaim_slot(&cold_receipt.slot).await);
    }

    // 2. Pre-warm slots for benchmarked profiles
    let warm_count = 6;
    assert_eq!(
        pool.prewarm_profile_pool(&WorkloadProfile::PythonTelemetryScript, warm_count)
            .await
            .expect("prewarm python"),
        warm_count
    );
    assert_eq!(
        pool.prewarm_profile_pool(&WorkloadProfile::WasmAstComponent, 3)
            .await
            .expect("prewarm wasm"),
        3
    );
    assert_eq!(
        pool.prewarm_profile_pool(&WorkloadProfile::BashSeccompProbe, 3)
            .await
            .expect("prewarm bash"),
        3
    );

    // 3. Benchmark Warm Pool Checkout Latency (< 1000 µs SLA)
    let mut warm_latencies_us = Vec::new();
    for _ in 0..5 {
        let receipt = pool
            .checkout_warm_slot(&WorkloadProfile::PythonTelemetryScript)
            .await
            .expect("warm checkout");
        assert!(receipt.warm_hit, "Must be a warm pool hit");
        assert!(
            receipt.checkout_latency_us < SUB_MILLISECOND_TARGET_US,
            "Warm checkout latency {} µs exceeded sub-millisecond (< 1000 µs) threshold",
            receipt.checkout_latency_us
        );
        assert!(receipt.slot.ram_cow_rootfs_ready);
        assert!(receipt.slot.seccomp_profile_ready);
        assert!(receipt.slot.jail_dir.join("seccomp_profile.json").exists());
        assert!(Path::new(&receipt.slot.snapshot_prewarm_report.snapshot_path).exists());
        warm_latencies_us.push(receipt.checkout_latency_us);
        assert!(pool.reclaim_slot(&receipt.slot).await);
    }

    let cold_avg_us =
        cold_latencies_us.iter().sum::<u64>() as f64 / cold_latencies_us.len() as f64;
    let warm_avg_us =
        warm_latencies_us.iter().sum::<u64>() as f64 / warm_latencies_us.len() as f64;
    let warm_max_us = *warm_latencies_us.iter().max().unwrap_or(&0);

    println!("\n================================================================");
    println!("  Predictive MicroVM Warm Pool Benchmark (Cold vs Warm Checkout)");
    println!("================================================================");
    println!("  * Cold Baseline Avg : {:.1} us", cold_avg_us);
    println!("  * Warm Checkout Avg : {:.1} us", warm_avg_us);
    println!("  * Warm Checkout Max : {} us (SLA < 1000 us)", warm_max_us);
    println!(
        "  * Speedup Factor    : {:.1}x",
        cold_avg_us / warm_avg_us.max(1.0)
    );
    println!("================================================================\n");

    assert!(warm_max_us < SUB_MILLISECOND_TARGET_US);
    assert!(
        warm_avg_us < cold_avg_us,
        "Warm checkout ({:.1} µs) must be faster than cold baseline ({:.1} µs)",
        warm_avg_us,
        cold_avg_us
    );

    // 4. Verify checking out WasmAstComponent triggers proactive pre-warm of RustCompilerHealer
    let _ = pool.drain_profile_slots(&WorkloadProfile::RustCompilerHealer);
    let wasm_outcome = pool
        .execute_on_predicted_warm_slot(
            &WorkloadProfile::WasmAstComponent,
            r#"(module (func (export "run") (result i32) (i32.const 42)))"#,
            "wat",
            None,
        )
        .await
        .expect("execute wasm on warm slot");

    assert!(wasm_outcome.checkout_receipt.warm_hit);
    assert!(wasm_outcome.checkout_receipt.checkout_latency_us < SUB_MILLISECOND_TARGET_US);
    assert!(wasm_outcome.execution_report.success);
    assert!(wasm_outcome.execution_report.stdout.contains("42"));
    assert!(wasm_outcome.workspace_reclaimed);
    assert!(!wasm_outcome.checkout_receipt.slot.jail_dir.exists());
    assert!(
        wasm_outcome
            .checkout_receipt
            .predictive_prewarm_triggered
            .contains(&WorkloadProfile::RustCompilerHealer),
        "Checking out WasmAstComponent must trigger predictive pre-warming of RustCompilerHealer"
    );

    // Give the async predictive pre-warmer up to 2s to warm RustCompilerHealer
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline
        && pool.slots_count_for(&WorkloadProfile::RustCompilerHealer) == 0
    {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        pool.slots_count_for(&WorkloadProfile::RustCompilerHealer) >= 1,
        "Predictive neighbor RustCompilerHealer must be proactively warmed"
    );

    // 5. Execute real isolated Python & Bash workloads inside pre-warmed slots
    let py_outcome = pool
        .execute_on_predicted_warm_slot(
            &WorkloadProfile::PythonTelemetryScript,
            "import os\nprint(f\"PY_OK:{os.environ.get('HGB_WARM_SLOT_ID')}:{sum(range(1, 11))}\")",
            "python",
            Some(&WorkloadProfile::WasmAstComponent),
        )
        .await
        .expect("execute python on warm slot");

    assert!(py_outcome.checkout_receipt.warm_hit);
    assert!(py_outcome.checkout_receipt.checkout_latency_us < SUB_MILLISECOND_TARGET_US);
    assert!(py_outcome.execution_report.success);
    assert!(py_outcome
        .execution_report
        .stdout
        .contains(&format!("PY_OK:{}:55", py_outcome.checkout_receipt.slot.slot_id)));
    assert!(py_outcome.workspace_reclaimed);
    assert!(!py_outcome.checkout_receipt.slot.jail_dir.exists());

    let bash_outcome = pool
        .execute_on_predicted_warm_slot(
            &WorkloadProfile::BashSeccompProbe,
            "echo \"BASH_OK:${HGB_WARM_PROFILE}:${HGB_WARM_HIT}\"",
            "bash",
            Some(&WorkloadProfile::PythonTelemetryScript),
        )
        .await
        .expect("execute bash on warm slot");

    assert!(bash_outcome.checkout_receipt.warm_hit);
    assert!(bash_outcome.checkout_receipt.checkout_latency_us < SUB_MILLISECOND_TARGET_US);
    assert!(bash_outcome.execution_report.success);
    assert!(bash_outcome
        .execution_report
        .stdout
        .contains("BASH_OK:bash_seccomp_probe:1"));
    assert!(bash_outcome.workspace_reclaimed);

    let status = pool.status();
    assert!(status.warm_hits >= 8);
    assert!(status.cold_misses >= 3);
    assert!(status.avg_warm_checkout_us < SUB_MILLISECOND_TARGET_US as f64);
    assert!(status.avg_cold_prewarm_us > status.avg_warm_checkout_us);
    assert!(status.sqlite_graph_edges >= 2);
}

#[tokio::test]
async fn test_predictive_microvm_warm_pool_daemon_replenishment_and_graceful_shutdown() {
    let tmp = TempDir::new().expect("create temp workspace");
    let pool_dir = tmp.path().join("daemon_warm_pool_shm");

    let config = WarmPoolConfig::new(tmp.path())
        .with_pool_base_dir(&pool_dir)
        .with_min_warm_slots_per_profile(2)
        .with_max_warm_slots_per_profile(5)
        .with_max_total_warm_slots(20)
        .with_daemon_tick_ms(20)
        .with_initial_profiles(vec![
            WorkloadProfile::WasmAstComponent,
            WorkloadProfile::RustCompilerHealer,
            WorkloadProfile::PythonTelemetryScript,
        ]);

    let pool = PredictiveMicroVmWarmPool::new(config).expect("init warm pool");

    // Seed execution-graph demand: RustCompilerHealer strongly follows WasmAstComponent
    let base_ts = 1_700_000_500_000u64;
    for i in 0..6u64 {
        pool.predictor()
            .record_transition(
                &WorkloadProfile::WasmAstComponent,
                &WorkloadProfile::RustCompilerHealer,
                1_100,
                base_ts + i * 50,
            )
            .expect("seed transition");
    }

    // Spawn continuous background daemon
    let daemon = pool.spawn_warm_pool_daemon();

    // Wait for daemon initial replenishment sweep to populate all profiles
    let initial_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < initial_deadline {
        let wasm_len = pool.slots_count_for(&WorkloadProfile::WasmAstComponent);
        let rust_len = pool.slots_count_for(&WorkloadProfile::RustCompilerHealer);
        let py_len = pool.slots_count_for(&WorkloadProfile::PythonTelemetryScript);
        if wasm_len >= 2 && rust_len >= 2 && py_len >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let initial_status = pool.status();
    assert!(initial_status.daemon_running);
    assert!(
        pool.slots_count_for(&WorkloadProfile::WasmAstComponent) >= 2,
        "Daemon must warm initial WasmAstComponent slots"
    );
    assert!(
        pool.slots_count_for(&WorkloadProfile::RustCompilerHealer) >= 2,
        "Daemon must warm initial RustCompilerHealer slots"
    );

    // Drain WasmAstComponent and RustCompilerHealer completely via fast checkout
    for profile in [
        WorkloadProfile::WasmAstComponent,
        WorkloadProfile::RustCompilerHealer,
    ] {
        while let Some(receipt) = pool.try_checkout_warm_slot_fast(&profile) {
            assert!(receipt.warm_hit);
            assert!(receipt.checkout_latency_us < SUB_MILLISECOND_TARGET_US);
            assert!(pool.reclaim_slot(&receipt.slot).await);
        }
        assert_eq!(pool.slots_count_for(&profile), 0);
    }

    // Wait for background daemon to automatically detect drain/notifications & replenish
    let replenish_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < replenish_deadline {
        let wasm_len = pool.slots_count_for(&WorkloadProfile::WasmAstComponent);
        let rust_len = pool.slots_count_for(&WorkloadProfile::RustCompilerHealer);
        if wasm_len >= 2 && rust_len >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    assert!(
        pool.slots_count_for(&WorkloadProfile::WasmAstComponent) >= 2,
        "Daemon must automatically replenish drained WasmAstComponent slots"
    );
    assert!(
        pool.slots_count_for(&WorkloadProfile::RustCompilerHealer) >= 3,
        "Daemon must automatically replenish RustCompilerHealer above baseline based on execution-graph demand"
    );

    // Graceful shutdown
    let stats = daemon.shutdown().await.expect("shutdown warm pool daemon");
    assert!(stats.clean_shutdown);
    assert!(stats.cycles_executed >= 1);
    assert!(stats.slots_replenished >= 6);
    assert!(
        !pool.status().daemon_running,
        "Daemon running flag must be false after graceful shutdown"
    );
}
