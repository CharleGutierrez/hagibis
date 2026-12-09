use std::path::PathBuf;
use std::sync::Arc;
use tempfile::tempdir;

use hgb_core::agent_lifecycle_manager::{
    AgentLifecycleManager, AgentLifecycleState, AgentSpawnSpec,
};
use hgb_core::agentic_wasm_runner::{
    AgenticWasmRunnerConfig, ArrowZeroCopyBindings, PluginCapabilityManifest, WasmScalarVal,
};
use hgb_core::deadlock_replay_guard::{
    AutonomousDeadlockReplayController, DeadlockStatus, DeadlockTelemetrySample,
};
use hgb_core::ebpf_syscall_sandbox::EbpfSyscallPolicy;

fn plugins_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../plugins/wasm")
}

#[test]
fn test_dynamic_wit_hotswap_deadlock_freeze_replay_and_zero_leakage_deletion() {
    let tmp = tempdir().unwrap();
    let lifecycle = Arc::new(AgentLifecycleManager::new(tmp.path().join("agent_rt")).unwrap());

    let agent_id = lifecycle
        .spawn_agent(AgentSpawnSpec {
            agent_id: "agent-nexus-01".to_string(),
            tenant_id: "prod".to_string(),
            spiffe_id: "spiffe://hagibis.mesh/ns/prod/sa/agent-nexus-01".to_string(),
            shm_size_bytes: 8192,
            ebpf_policy: EbpfSyscallPolicy::strict(),
            runner_config: AgenticWasmRunnerConfig {
                require_verified_ebpf_object: true,
                apply_worker_seccomp: false,
                deny_all_network_hosts: true,
                hard_memory_cap_bytes: 16 * 1024 * 1024,
            },
            initial_secret_material: b"super-secret-svid-private-session-seed".to_vec(),
        })
        .expect("spawn sandboxed agent");

    assert_eq!(
        lifecycle.get_agent_state(&agent_id),
        Some(AgentLifecycleState::Active)
    );

    // Hot-swap plugin v1 with WIT contract into running agent without restart
    let calc_wat = std::fs::read(plugins_dir().join("calculator.wat")).unwrap();
    let calc_wit = std::fs::read_to_string(plugins_dir().join("calculator.wit")).unwrap();
    let hs1 = lifecycle
        .hot_swap_plugin(
            &agent_id,
            "calculator",
            &calc_wat,
            PluginCapabilityManifest::default(),
            Some(calc_wit),
        )
        .expect("hot-swap v1 plugin");
    assert_eq!(hs1.plugin_generation, 1);
    assert!(hs1.wit_validated);

    // Hot-swap plugin v2 cleanly onto the same live agent
    let custom_wat = b"(module (func (export \"triple\") (param i32) (result i32) local.get 0 i32.const 3 i32.mul))";
    let custom_wit = "package hagibis:math@0.1.0;\ninterface ops { triple: func(x: s32) -> s32; }\nworld math { export ops; }".to_string();
    let hs2 = lifecycle
        .hot_swap_plugin(
            &agent_id,
            "triple_mod",
            custom_wat,
            PluginCapabilityManifest::default(),
            Some(custom_wit),
        )
        .expect("hot-swap v2 plugin without restart");
    assert_eq!(hs2.plugin_generation, 2);

    let r_exec = lifecycle
        .invoke_agent_plugin(
            &agent_id,
            "calculator",
            "add",
            &[WasmScalarVal::I32(15), WasmScalarVal::I32(27)],
            ArrowZeroCopyBindings::new(),
        )
        .expect("invoke hot-swapped plugin");
    assert_eq!(r_exec.results, vec![WasmScalarVal::I32(42)]);

    // Deterministic Wasm instruction recording & replay verification
    let replay_ctrl = AutonomousDeadlockReplayController::new(
        "sess-forensic-1",
        Some(Arc::clone(&lifecycle)),
        None,
    );
    let standalone_runner = hgb_core::agentic_wasm_runner::AgenticWasmPluginRunner::new(
        EbpfSyscallPolicy::strict(),
        AgenticWasmRunnerConfig::default(),
    )
    .unwrap();
    standalone_runner.scan_plugins_dir(plugins_dir()).unwrap();

    for _ in 0..3 {
        let f = replay_ctrl
            .record_and_execute_wasm(
                &standalone_runner,
                &agent_id,
                "calculator",
                "multiply",
                &[WasmScalarVal::I32(6), WasmScalarVal::I32(7)],
                ArrowZeroCopyBindings::new(),
            )
            .expect("record Wasm execution frame");
        assert_eq!(f.expected_results, vec![WasmScalarVal::I32(42)]);
    }
    assert_eq!(replay_ctrl.repeated_state_count(), 3);

    let replay_rep = replay_ctrl
        .replay_and_verify(&standalone_runner)
        .expect("replay and verify determinism");
    assert_eq!(replay_rep.total_frames_replayed, 3);
    assert_eq!(replay_rep.mismatched_frames, 0);
    assert!(replay_rep.determinism_verified);

    // Deadlock monitor triggers automatic freeze via Mojo watchdog
    let deadlocked = DeadlockTelemetrySample {
        progress_delta: 0,
        repeated_state_runs: replay_ctrl.repeated_state_count(),
        fuel_burned: 950_000,
        fuel_budget: 1_000_000,
        stall_duration_ms: 850.0,
        max_stall_ms: 500.0,
        thermal_c: 76.0,
    };
    let verdict = replay_ctrl
        .evaluate_and_guard(&agent_id, &deadlocked)
        .expect("evaluate deadlock");
    assert_eq!(verdict.status, DeadlockStatus::DeadlockFreezeAndRollback);
    assert!(verdict.freeze_triggered);
    assert!(verdict.mojo_accelerated);
    assert_eq!(
        lifecycle.get_agent_state(&agent_id),
        Some(AgentLifecycleState::Frozen)
    );

    // Strict zero-leakage teardown: scrubs secrets & SHM, closes eBPF hook, archives read-only OTel log
    let teardown = lifecycle
        .delete_agent_zero_leakage(&agent_id)
        .expect("zero leakage deletion");
    assert_eq!(teardown.final_state, AgentLifecycleState::Purged);
    assert!(teardown.secret_bytes_zeroized >= 16);
    assert_eq!(teardown.shm_bytes_scrubbed, 8192);
    assert!(teardown.shm_unlinked);
    assert!(teardown.ebpf_hook_closed);
    assert_eq!(teardown.plugins_dropped, 2);
    assert!(teardown.otel_events_archived >= 4);
    assert!(teardown.otel_archive_path.is_file());
    assert!(!tmp.path().join("agent_rt/shm/agent-nexus-01.shm").exists());
    assert!(lifecycle.get_agent_state(&agent_id).is_none());
}
