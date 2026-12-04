//! # Integration Tests: Unified MicroVM + Wasmtime Warm Pool & Zero-Downtime Hot-WASM (`hgb-hot-wasm`)
//!
//! End-to-end zero-mock verification of:
//! 1. Sub-millisecond Wasmtime warm slot checkout + linear memory & global zero-state snapshot reset.
//! 2. Unified Markov/EWMA predictive pre-warming across BOTH FirecrackerMicroVm and WasmComponent runtimes.
//! 3. Concurrent 18-task execution across Plugin, StorageAdapter, and RouterLogic during live atomic
//!    hot-swapping with state export/import handoff, bounded quiesce drain, and ZERO dropped requests.
//! 4. Failed-module pre-swap rejection (bad WAT, BLAKE3 mismatch, health_check trap/fail, import trap)
//!    and explicit generation rollback protection.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tempfile::TempDir;

use hgb_daemon::predictive_microvm_warm_pool::{
    PredictiveMicroVmWarmPool, UnifiedSandboxRuntime, WarmPoolConfig, WorkloadProfile,
    SUB_MILLISECOND_TARGET_US,
};
use hgb_daemon::wasm_edge_hotloader::{
    AdapterRole, HotSwapHandoffConfig, WasmEdgeHotLoader,
};

const STATEFUL_SANDBOX_WAT: &str = r#"
(module
    (memory (export "memory") 1)
    (global $counter (export "counter") (mut i32) (i32.const 100))
    (func (export "write_dirty") (param $v i32) (result i32)
        (i32.store (i32.const 0) (local.get $v))
        (global.set $counter (i32.add (global.get $counter) (i32.const 1)))
        (i32.add (i32.load (i32.const 0)) (global.get $counter))
    )
    (func (export "read_dirty") (result i32)
        (i32.add (i32.load (i32.const 0)) (global.get $counter))
    )
)
"#;

const INFINITE_LOOP_WAT: &str = r#"
(module
    (memory (export "memory") 1)
    (func (export "run") (result i32)
        (loop $inf
            br $inf
        )
        i32.const 0
    )
)
"#;

fn make_stateful_adapter_wat(multiplier: i32, version_tag: i32) -> String {
    format!(
        r#"
(module
    (import "env" "hgb_state_inc" (func $host_inc (param i32 i32 i64) (result i64)))
    (memory (export "memory") 1)
    (data (i32.const 64) "calls")
    (global $seq (mut i32) (i32.const 0))
    (func (export "hgb_health_check") (result i32)
        i32.const 0
    )
    (func (export "process") (param $delta i32) (result i32)
        (drop (call $host_inc (i32.const 64) (i32.const 5) (i64.const 1)))
        (global.set $seq (i32.add (global.get $seq) (local.get $delta)))
        (i32.add
            (i32.mul (i32.const {multiplier}) (i32.const 1))
            (i32.add (global.get $seq) (i32.mul (i32.const {version_tag}) (i32.const 1000)))
        )
    )
    (func (export "get_seq") (result i32)
        (global.get $seq)
    )
    (func (export "get_version_tag") (result i32)
        (i32.const {version_tag})
    )
    (func (export "hgb_export_state") (param $out i32) (param $max i32) (result i32)
        (i32.store (local.get $out) (global.get $seq))
        (i32.const 4)
    )
    (func (export "hgb_import_state") (param $ptr i32) (param $len i32) (result i32)
        (if (i32.ge_s (local.get $len) (i32.const 4))
            (then (global.set $seq (i32.load (local.get $ptr))))
        )
        (i32.const 0)
    )
    (func (export "hgb_quiesce") (param i64) (result i32)
        i32.const 0
    )
)
"#,
        multiplier = multiplier,
        version_tag = version_tag
    )
}

fn make_stateless_kv_router_wat(route_tag: i32) -> String {
    format!(
        r#"
(module
    (import "env" "hgb_state_inc" (func $host_inc (param i32 i32 i64) (result i64)))
    (memory (export "memory") 1)
    (data (i32.const 64) "routes_served")
    (func (export "hgb_health_check") (result i32)
        i32.const 0
    )
    (func (export "route") (param $req i32) (result i32)
        (drop (call $host_inc (i32.const 64) (i32.const 13) (i64.const 1)))
        (i32.add (i32.mul (i32.const {route_tag}) (i32.const 1000)) (local.get $req))
    )
    (func (export "hgb_quiesce") (param i64) (result i32)
        i32.const 0
    )
)
"#,
        route_tag = route_tag
    )
}

#[tokio::test]
async fn test_unified_wasmtime_warm_slot_sub_ms_checkout_and_clean_snapshot_reset() {
    let tmp = TempDir::new().expect("tempdir");
    let pool_dir = tmp.path().join("unified_wasm_shm");

    let cfg = WarmPoolConfig::new(tmp.path())
        .with_pool_base_dir(&pool_dir)
        .with_wasm_pooling(true)
        .with_wasm_fuel_limit(500_000)
        .with_min_wasm_slots_per_profile(3)
        .with_max_wasm_slots_per_profile(6)
        .with_max_total_wasm_slots(24);

    let pool = PredictiveMicroVmWarmPool::new(cfg).expect("init unified pool");

    let profile = WorkloadProfile::Custom("wasm_state_sandbox".to_string());
    let reg_meta = pool
        .register_wasm_module(&profile, "stateful_sandbox", STATEFUL_SANDBOX_WAT.as_bytes())
        .expect("register stateful WAT");
    assert_eq!(reg_meta.memory_pages, 1);
    assert_eq!(reg_meta.clean_snapshot_bytes, 65_536);

    let warmed = pool
        .prewarm_wasm_profile_pool(&profile, 3)
        .await
        .expect("prewarm 3 wasm slots");
    assert_eq!(warmed, 3);
    assert_eq!(pool.wasm_slots_count_for(&profile), 3);

    // 1. Checkout slot explicitly, verify <1ms, mutate both linear memory and global, verify dirty
    let receipt = pool
        .checkout_unified_slot(&profile, UnifiedSandboxRuntime::WasmComponent)
        .await
        .expect("checkout unified wasm slot");
    assert!(receipt.warm_hit);
    assert_eq!(receipt.runtime, UnifiedSandboxRuntime::WasmComponent);
    assert!(
        receipt.checkout_latency_us < SUB_MILLISECOND_TARGET_US,
        "Wasm warm checkout {} us exceeded <1000 us SLA",
        receipt.checkout_latency_us
    );
    let slot_handle = receipt.slot.clone();

    let dirty_out = pool
        .execute_on_checked_out_wasm_slot(
            receipt,
            "write_dirty",
            &[999],
            None,
            None,
            true, // recycle back into warm pool (triggers clean zero-state snapshot reset!)
        )
        .await
        .expect("execute write_dirty");
    assert!(!dirty_out.trap_intercepted);
    // 999 + (100 + 1) = 1100
    assert_eq!(dirty_out.exit_code, 1100);
    assert!(dirty_out.recycled);
    assert!(dirty_out.clean_zero_state_verified);

    // Inspect recycled slot memory snapshot directly to confirm zeroed memory & pristine BLAKE3
    let (mem_after_reset, digest_after_reset, reset_count) = pool
        .inspect_wasm_slot_snapshot(&slot_handle.slot_id)
        .expect("inspect recycled slot");
    assert_eq!(reset_count, 1);
    assert_eq!(&mem_after_reset[0..4], &[0, 0, 0, 0]);
    assert_ne!(digest_after_reset, "");

    // 2. Drain all 3 slots through `execute_warm_wasm_slot("read_dirty")` (including the recycled one!)
    // Every single slot must read pristine clean initial state (0 + 100 == 100) and checkout <1ms
    for _ in 0..6 {
        let out = pool
            .execute_warm_wasm_slot(&profile, "read_dirty", &[], None, None, true)
            .await
            .expect("execute read_dirty");
        assert!(out.checkout_receipt.warm_hit);
        assert!(out.checkout_receipt.checkout_latency_us < SUB_MILLISECOND_TARGET_US);
        assert_eq!(
            out.exit_code, 100,
            "Recycled Wasm slot leaked dirty linear memory or global state!"
        );
        assert!(out.clean_zero_state_verified);
    }

    // 3. Verify fuel metering safely traps an infinite loop without crashing host
    let trap_out = pool
        .execute_wasm_bytes_on_unified_slot(
            &WorkloadProfile::WasmAstComponent,
            INFINITE_LOOP_WAT.as_bytes(),
            "run",
            &[],
            None,
            None,
        )
        .await
        .expect("execute infinite loop safely");
    assert!(trap_out.trap_intercepted);
    assert!(trap_out.error_diagnostic.is_some());
    assert!(trap_out.fuel_consumed > 0);

    let metrics = pool.unified_metrics();
    assert!(metrics.wasm_warm_hits >= 7);
    assert!(metrics.wasm_snapshot_resets_total >= 7);
    assert!(metrics.avg_wasm_checkout_us < SUB_MILLISECOND_TARGET_US as f64);
}

#[tokio::test]
async fn test_unified_markov_ewma_predictive_prewarming_across_both_runtimes() {
    let tmp = TempDir::new().expect("tempdir");
    let pool_dir = tmp.path().join("unified_daemon_shm");
    let wasm_router_profile = WorkloadProfile::Custom("wasm_router".to_string());

    let cfg = WarmPoolConfig::new(tmp.path())
        .with_pool_base_dir(&pool_dir)
        .with_min_warm_slots_per_profile(1)
        .with_max_warm_slots_per_profile(5)
        .with_max_total_warm_slots(24)
        .with_initial_profiles(vec![WorkloadProfile::PythonTelemetryScript])
        .with_min_wasm_slots_per_profile(1)
        .with_max_wasm_slots_per_profile(5)
        .with_max_total_wasm_slots(24)
        .with_wasm_initial_profiles(vec![WorkloadProfile::WasmAstComponent])
        .with_daemon_tick_ms(20)
        .with_predictive_top_k(2);

    let pool = PredictiveMicroVmWarmPool::new(cfg).expect("init unified pool");
    pool.register_wasm_module(
        &wasm_router_profile,
        "wasm_router_mod",
        make_stateless_kv_router_wat(7).as_bytes(),
    )
    .expect("register wasm router");

    // Seed bidirectional cross-runtime Markov transitions:
    //   WasmAstComponent (Wasm) -> PythonTelemetryScript (FirecrackerMicroVm)
    //   PythonTelemetryScript (FirecrackerMicroVm) -> Custom("wasm_router") (WasmComponent)
    let base_ts = 1_700_100_000_000u64;
    for i in 0..5u64 {
        pool.predictor()
            .record_transition(
                &WorkloadProfile::WasmAstComponent,
                &WorkloadProfile::PythonTelemetryScript,
                900,
                base_ts + i * 50,
            )
            .expect("seed wasm -> microvm");
        pool.predictor()
            .record_transition(
                &WorkloadProfile::PythonTelemetryScript,
                &wasm_router_profile,
                400,
                base_ts + 1_000 + i * 50,
            )
            .expect("seed microvm -> wasm");
    }

    let daemon = pool.spawn_warm_pool_daemon();

    // Wait for initial unified warm pools to populate
    let init_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < init_deadline {
        if pool.slots_count_for(&WorkloadProfile::PythonTelemetryScript) >= 1
            && pool.wasm_slots_count_for(&WorkloadProfile::WasmAstComponent) >= 1
            && pool.wasm_slots_count_for(&wasm_router_profile) >= 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    assert!(pool.slots_count_for(&WorkloadProfile::PythonTelemetryScript) >= 1);
    assert!(pool.wasm_slots_count_for(&WorkloadProfile::WasmAstComponent) >= 1);
    assert!(pool.wasm_slots_count_for(&wasm_router_profile) >= 1);

    // Drain target downstream queues completely
    let _ = pool.drain_profile_slots(&WorkloadProfile::PythonTelemetryScript);
    let _ = pool.drain_wasm_profile_slots(&wasm_router_profile);
    assert_eq!(pool.slots_count_for(&WorkloadProfile::PythonTelemetryScript), 0);
    assert_eq!(pool.wasm_slots_count_for(&wasm_router_profile), 0);

    // Checkout WasmAstComponent (WasmComponent) -> triggers predictive prewarm of PythonTelemetryScript (MicroVM)
    let wasm_chk = pool
        .checkout_unified_slot(
            &WorkloadProfile::WasmAstComponent,
            UnifiedSandboxRuntime::WasmComponent,
        )
        .await
        .expect("checkout WasmAstComponent");
    assert!(wasm_chk.warm_hit);
    assert!(wasm_chk
        .predictive_prewarm_triggered
        .contains(&WorkloadProfile::PythonTelemetryScript));
    assert!(pool.reclaim_unified_slot(&wasm_chk.slot).await);

    // Wait for daemon to proactively warm PythonTelemetryScript (FirecrackerMicroVm)
    let vm_deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < vm_deadline {
        if pool.slots_count_for(&WorkloadProfile::PythonTelemetryScript) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        pool.slots_count_for(&WorkloadProfile::PythonTelemetryScript) >= 1,
        "Daemon must proactively warm FirecrackerMicroVm neighbor predicted from WasmComponent"
    );

    // Now checkout PythonTelemetryScript (FirecrackerMicroVm) -> triggers predictive prewarm of wasm_router (WasmComponent)
    let vm_chk = pool
        .checkout_unified_slot(
            &WorkloadProfile::PythonTelemetryScript,
            UnifiedSandboxRuntime::FirecrackerMicroVm,
        )
        .await
        .expect("checkout PythonTelemetryScript");
    assert!(vm_chk.warm_hit);
    assert!(vm_chk
        .predictive_prewarm_triggered
        .contains(&wasm_router_profile));
    assert!(pool.reclaim_unified_slot(&vm_chk.slot).await);

    // Wait for daemon to proactively warm wasm_router (WasmComponent)
    let wasm_deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < wasm_deadline {
        if pool.wasm_slots_count_for(&wasm_router_profile) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        pool.wasm_slots_count_for(&wasm_router_profile) >= 1,
        "Daemon must proactively warm WasmComponent neighbor predicted from FirecrackerMicroVm"
    );

    let metrics = pool.unified_metrics();
    assert!(metrics.microvm_warm_slots >= 1);
    assert!(metrics.wasm_warm_slots >= 1);
    assert_eq!(
        metrics.total_warm_slots,
        metrics.microvm_warm_slots + metrics.wasm_warm_slots
    );
    assert!(metrics.microvm_warm_hits >= 1);
    assert!(metrics.wasm_warm_hits >= 1);
    assert!(metrics.predictive_prewarms_microvm >= 1);
    assert!(metrics.predictive_prewarms_wasm >= 1);
    assert!(metrics.combined_hit_ratio > 0.0);
    assert!(metrics.avg_wasm_checkout_us < SUB_MILLISECOND_TARGET_US as f64);
    assert!(metrics.sqlite_graph_edges >= 2);
    assert!(metrics.daemon_running);

    let stats = daemon.shutdown().await.expect("daemon shutdown");
    assert!(stats.clean_shutdown);
    assert!(!pool.unified_metrics().daemon_running);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_hot_wasm_concurrent_zero_drop_swaps_across_all_adapter_roles() {
    let tmp = TempDir::new().expect("tempdir");
    let hotloader = Arc::new(WasmEdgeHotLoader::new(tmp.path()).expect("init hotloader"));

    // Register all 3 typed adapter roles
    let plugin_v1 = make_stateful_adapter_wat(1, 1);
    let plugin_v2 = make_stateful_adapter_wat(1, 2);
    let plugin_v3 = make_stateful_adapter_wat(1, 3);

    let storage_v1 = make_stateful_adapter_wat(2, 1);
    let storage_v2 = make_stateful_adapter_wat(2, 2);
    let storage_v3 = make_stateful_adapter_wat(2, 3);

    let router_v1 = make_stateless_kv_router_wat(1);
    let router_v2 = make_stateless_kv_router_wat(2);
    let router_v3 = make_stateless_kv_router_wat(3);

    hotloader
        .register_adapter("auth_plugin", AdapterRole::Plugin, plugin_v1.as_bytes(), None, None, None)
        .expect("register plugin");
    hotloader
        .register_adapter("kv_storage", AdapterRole::StorageAdapter, storage_v1.as_bytes(), None, None, None)
        .expect("register storage");
    hotloader
        .register_adapter("edge_router", AdapterRole::RouterLogic, router_v1.as_bytes(), None, None, None)
        .expect("register router");

    // 1. Explicitly verify bounded quiesce drain waits for active in-flight guard without dropping it
    {
        let held_guard = hotloader
            .acquire_generation_guard("edge_router")
            .expect("acquire gen1 guard");
        assert_eq!(held_guard.generation(), 1);
        assert_eq!(held_guard.role(), AdapterRole::RouterLogic);

        let hl_swap = Arc::clone(&hotloader);
        let swap_handle = tokio::spawn(async move {
            hl_swap
                .hot_swap_atomic_with_handoff(
                    "edge_router",
                    AdapterRole::RouterLogic,
                    router_v2.as_bytes(),
                    None,
                    Some(
                        HotSwapHandoffConfig::new()
                            .with_quiesce_grace_timeout_ms(1_500)
                            .with_poll_interval_micros(100),
                    ),
                )
                .await
        });

        // Wait until the atomic RCU pointer has swapped to gen 2 while held_guard (gen 1) is STILL pinned
        let swap_visible_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < swap_visible_deadline {
            if hotloader
                .get_kernel("edge_router")
                .map(|k| k.generation == 2)
                .unwrap_or(false)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(
            hotloader.get_kernel("edge_router").unwrap().generation,
            2,
            "Active pointer must swap to generation 2 immediately while gen 1 guard drains"
        );
        assert!(
            !swap_handle.is_finished(),
            "Hot-swap quiesce must block completion while gen 1 guard is still in-flight"
        );

        tokio::time::sleep(Duration::from_millis(30)).await;
        // Execute inside the pinned gen 1 guard right before completing
        let pinned_res = hotloader
            .execute_with_guard(&held_guard, "route", &[7], &[])
            .expect("execute pinned gen1");
        assert_eq!(pinned_res.generation, 1);
        assert_eq!(pinned_res.status_code, 1007);
        drop(held_guard);

        let r = swap_handle.await.expect("join").expect("swap succeeded");
        assert_eq!(r.previous_generation, Some(1));
        assert_eq!(r.active_generation, 2);
        assert!(r.previous_gen_drained_cleanly);
        assert_eq!(r.previous_gen_remaining_inflight, 0);
        assert!(r.quiesce_drain_duration_us >= 15_000);
        assert!(r.zero_dropped_requests);
    }

    // 2. Now launch 18 concurrent worker tasks (6 per adapter role) hammering execute_adapter
    //    while hot-swapping ALL 3 adapters live through multiple generations!
    let total_successes = Arc::new(AtomicUsize::new(0));
    let total_failures = Arc::new(AtomicUsize::new(0));
    let plugin_calls = Arc::new(AtomicUsize::new(0));
    let storage_calls = Arc::new(AtomicUsize::new(0));
    let router_calls = Arc::new(AtomicUsize::new(0));
    let plugin_gens_seen = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    let storage_gens_seen = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    let router_gens_seen = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    let swaps_done = Arc::new(AtomicBool::new(false));

    let mut handles = Vec::new();
    let per_task_iters = 60usize;

    for worker_idx in 0..18usize {
        let hl = Arc::clone(&hotloader);
        let ok_cnt = Arc::clone(&total_successes);
        let err_cnt = Arc::clone(&total_failures);
        let p_calls = Arc::clone(&plugin_calls);
        let s_calls = Arc::clone(&storage_calls);
        let r_calls = Arc::clone(&router_calls);
        let p_gens = Arc::clone(&plugin_gens_seen);
        let s_gens = Arc::clone(&storage_gens_seen);
        let r_gens = Arc::clone(&router_gens_seen);
        let done_flag = Arc::clone(&swaps_done);

        handles.push(tokio::spawn(async move {
            let (adapter_id, entrypoint) = match worker_idx % 3 {
                0 => ("auth_plugin", "process"),
                1 => ("kv_storage", "process"),
                _ => ("edge_router", "route"),
            };

            let mut step = 0usize;
            while step < per_task_iters || !done_flag.load(Ordering::Acquire) {
                let res = hl.execute_adapter(adapter_id, entrypoint, &[1], &[]);
                match res {
                    Ok(receipt) if receipt.is_success() => {
                        ok_cnt.fetch_add(1, Ordering::Relaxed);
                        match worker_idx % 3 {
                            0 => {
                                p_calls.fetch_add(1, Ordering::Relaxed);
                                p_gens.lock().unwrap().insert(receipt.generation);
                            }
                            1 => {
                                s_calls.fetch_add(1, Ordering::Relaxed);
                                s_gens.lock().unwrap().insert(receipt.generation);
                            }
                            _ => {
                                r_calls.fetch_add(1, Ordering::Relaxed);
                                r_gens.lock().unwrap().insert(receipt.generation);
                            }
                        }
                    }
                    _ => {
                        err_cnt.fetch_add(1, Ordering::Relaxed);
                    }
                }
                step += 1;
                if step % 4 == 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                } else {
                    tokio::task::yield_now().await;
                }
            }
        }));
    }

    // Concurrently execute live hot-swaps with state handoff across all 3 roles
    let hl_coord = Arc::clone(&hotloader);
    let p_gens_coord = Arc::clone(&plugin_gens_seen);
    let s_gens_coord = Arc::clone(&storage_gens_seen);
    let r_gens_coord = Arc::clone(&router_gens_seen);
    let swaps_done_coord = Arc::clone(&swaps_done);
    let swap_coord = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(4)).await;
        let s1 = hl_coord
            .hot_swap_atomic_with_handoff(
                "auth_plugin",
                AdapterRole::Plugin,
                plugin_v2.as_bytes(),
                None,
                None,
            )
            .await
            .expect("swap auth_plugin v1->v2");
        assert!(s1.state_imported);
        assert!(s1.zero_dropped_requests);

        let s2 = hl_coord
            .hot_swap_atomic_with_handoff(
                "kv_storage",
                AdapterRole::StorageAdapter,
                storage_v2.as_bytes(),
                None,
                None,
            )
            .await
            .expect("swap kv_storage v1->v2");
        assert!(s2.state_imported);

        tokio::time::sleep(Duration::from_millis(6)).await;

        let s3 = hl_coord
            .hot_swap_atomic_with_handoff(
                "auth_plugin",
                AdapterRole::Plugin,
                plugin_v3.as_bytes(),
                None,
                None,
            )
            .await
            .expect("swap auth_plugin v2->v3");
        assert!(s3.state_imported);

        let s4 = hl_coord
            .hot_swap_atomic_with_handoff(
                "kv_storage",
                AdapterRole::StorageAdapter,
                storage_v3.as_bytes(),
                None,
                None,
            )
            .await
            .expect("swap kv_storage v2->v3");
        assert!(s4.state_imported);

        let s5 = hl_coord
            .hot_swap_atomic_with_handoff(
                "edge_router",
                AdapterRole::RouterLogic,
                router_v3.as_bytes(),
                None,
                None,
            )
            .await
            .expect("swap edge_router v2->v3");
        assert!(s5.previous_gen_drained_cleanly);

        // Allow workers to execute on generation 3 across all 3 adapters before winding down
        let wait_start = Instant::now();
        while wait_start.elapsed() < Duration::from_secs(2) {
            let all_hit_gen3 = p_gens_coord.lock().unwrap().contains(&3)
                && s_gens_coord.lock().unwrap().contains(&3)
                && r_gens_coord.lock().unwrap().contains(&3);
            if all_hit_gen3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        swaps_done_coord.store(true, Ordering::Release);
    });

    for h in handles {
        h.await.expect("worker task");
    }
    swap_coord.await.expect("swap coordinator");

    // 3. Assert ZERO dropped requests across all concurrent calls (at least 18 * 60 = 1080)
    assert_eq!(total_failures.load(Ordering::Relaxed), 0, "Zero requests may fail or drop");
    let p_total = plugin_calls.load(Ordering::Relaxed);
    let s_total = storage_calls.load(Ordering::Relaxed);
    let r_total = router_calls.load(Ordering::Relaxed);
    assert!(p_total >= 6 * per_task_iters);
    assert!(s_total >= 6 * per_task_iters);
    assert!(r_total >= 6 * per_task_iters);
    assert_eq!(total_successes.load(Ordering::Relaxed), p_total + s_total + r_total);

    // 4. Verify state preservation:
    // auth_plugin received p_total calls of delta=1 across v1->v2->v3 -> guest $seq == p_total AND host KV "calls" == p_total!
    let plugin_seq = hotloader
        .execute_adapter("auth_plugin", "get_seq", &[], &[])
        .expect("get_seq plugin");
    assert_eq!(plugin_seq.generation, 3);
    assert_eq!(plugin_seq.status_code, p_total as i32);

    let plugin_calls_bytes = hotloader
        .get_adapter_kv("auth_plugin", "calls")
        .expect("kv lookup")
        .expect("calls kv exists");
    let plugin_calls_i64 = i64::from_le_bytes(plugin_calls_bytes[..8].try_into().unwrap());
    assert_eq!(plugin_calls_i64, p_total as i64);

    // kv_storage received s_total calls across v1->v2->v3 -> guest $seq == s_total!
    let storage_seq = hotloader
        .execute_adapter("kv_storage", "get_seq", &[], &[])
        .expect("get_seq storage");
    assert_eq!(storage_seq.generation, 3);
    assert_eq!(storage_seq.status_code, s_total as i32);

    // edge_router served r_total concurrent calls (+1 from pinned gen1 guard earlier)
    let router_calls_bytes = hotloader
        .get_adapter_kv("edge_router", "routes_served")
        .expect("kv lookup router")
        .expect("routes_served exists");
    let router_calls_i64 = i64::from_le_bytes(router_calls_bytes[..8].try_into().unwrap());
    assert_eq!(router_calls_i64, (r_total + 1) as i64);

    // Verify multiple generations were observed live during concurrent load
    assert!(plugin_gens_seen.lock().unwrap().contains(&3));
    assert!(storage_gens_seen.lock().unwrap().contains(&3));
    assert!(router_gens_seen.lock().unwrap().contains(&3));

    let snap = hotloader.hotswap_status_snapshot();
    assert_eq!(snap.total_adapters, 3);
    assert_eq!(snap.total_in_flight_across_all, 0);
    assert!(snap.total_zero_drop_swaps >= 6);
    assert_eq!(snap.total_traps_intercepted, 0);
}

#[tokio::test]
async fn test_hot_wasm_failed_module_protection_and_explicit_rollback() {
    let tmp = TempDir::new().expect("tempdir");
    let hotloader = WasmEdgeHotLoader::new(tmp.path()).expect("init hotloader");

    let v1_wat = make_stateful_adapter_wat(1, 1);
    let v2_wat = make_stateful_adapter_wat(1, 2);

    hotloader
        .register_adapter("canary_router", AdapterRole::RouterLogic, v1_wat.as_bytes(), None, None, None)
        .expect("register v1");
    let c1 = hotloader
        .execute_adapter("canary_router", "process", &[10], &[])
        .expect("run v1");
    assert_eq!(c1.generation, 1);
    assert_eq!(c1.status_code, 1011);

    let swap_v2 = hotloader
        .hot_swap_atomic_with_handoff(
            "canary_router",
            AdapterRole::RouterLogic,
            v2_wat.as_bytes(),
            None,
            None,
        )
        .await
        .expect("swap v1->v2");
    assert_eq!(swap_v2.active_generation, 2);

    // 1. Malformed WAT
    assert!(hotloader
        .hot_swap_atomic_with_handoff(
            "canary_router",
            AdapterRole::RouterLogic,
            b"(module (broken_op))",
            None,
            None,
        )
        .await
        .is_err());

    // 2. Wrong BLAKE3 expected digest
    assert!(hotloader
        .hot_swap_atomic_with_handoff(
            "canary_router",
            AdapterRole::RouterLogic,
            v1_wat.as_bytes(),
            Some("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            None,
        )
        .await
        .is_err());

    // 3. Trapping hgb_health_check
    let trapping_health_wat = r#"
    (module
        (func (export "hgb_health_check") (result i32)
            unreachable
        )
    )
    "#;
    assert!(hotloader
        .hot_swap_atomic_with_handoff(
            "canary_router",
            AdapterRole::RouterLogic,
            trapping_health_wat.as_bytes(),
            None,
            None,
        )
        .await
        .is_err());

    // 4. Non-zero unhealthy hgb_health_check
    let unhealthy_wat = r#"
    (module
        (func (export "hgb_health_check") (result i32)
            i32.const -42
        )
    )
    "#;
    assert!(hotloader
        .hot_swap_atomic_with_handoff(
            "canary_router",
            AdapterRole::RouterLogic,
            unhealthy_wat.as_bytes(),
            None,
            None,
        )
        .await
        .is_err());

    // 5. Healthy probe, but trapping hgb_import_state during staged state handoff
    let trapping_import_wat = r#"
    (module
        (memory (export "memory") 1)
        (func (export "hgb_health_check") (result i32) i32.const 0)
        (func (export "hgb_import_state") (param i32 i32) (result i32)
            unreachable
        )
    )
    "#;
    assert!(hotloader
        .hot_swap_atomic_with_handoff(
            "canary_router",
            AdapterRole::RouterLogic,
            trapping_import_wat.as_bytes(),
            None,
            None,
        )
        .await
        .is_err());

    // Live generation 2 must remain 100% undisturbed
    let still_v2 = hotloader
        .execute_adapter("canary_router", "process", &[5], &[])
        .expect("still on v2");
    assert_eq!(still_v2.generation, 2);
    assert_eq!(still_v2.status_code, 2016); // 2000 + (10 + 5) + 1

    let snap_before_rb = hotloader.hotswap_status_snapshot();
    assert_eq!(snap_before_rb.total_aborted_swaps, 5);

    // Explicit rollback to generation 1 preserving state (seq == 15)
    let rb = hotloader
        .rollback_generation("canary_router", None)
        .await
        .expect("rollback to v1");
    assert_eq!(rb.previous_generation, Some(2));
    assert_eq!(rb.active_generation, 1);
    assert!(rb.state_imported);
    assert!(rb.previous_gen_drained_cleanly);

    let after_rb = hotloader
        .execute_adapter("canary_router", "process", &[3], &[])
        .expect("run rolled-back v1");
    assert_eq!(after_rb.generation, 1);
    assert_eq!(after_rb.status_code, 1019); // 1000 + (15 + 3) + 1

    let snap_after_rb = hotloader.hotswap_status_snapshot();
    assert_eq!(snap_after_rb.total_rollbacks, 1);
    assert_eq!(snap_after_rb.total_in_flight_across_all, 0);
}
