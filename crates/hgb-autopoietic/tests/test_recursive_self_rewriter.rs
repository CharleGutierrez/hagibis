use hgb_autopoietic::mcp_tool_synthesizer::{
    McpToolSynthesizer, SynthesizedParam, ToolGap,
};
use hgb_autopoietic::recursive_self_rewriter::{
    ingest_otel_telemetry_jsonl, BottleneckOptimizationKind, RecursiveAstSelfRewriter,
};
use hgb_core::agent_lifecycle_manager::{AgentLifecycleManager, AgentSpawnSpec};
use hgb_core::agentic_wasm_runner::{
    AgenticWasmPluginRunner, AgenticWasmRunnerConfig, ArrowZeroCopyBindings,
    PluginCapabilityManifest, WasmScalarVal,
};
use hgb_core::ebpf_syscall_sandbox::EbpfSyscallPolicy;

#[test]
fn test_zero_shot_tool_synthesis_generates_caps_and_hot_loads_sandbox() {
    let temp = tempfile::tempdir().unwrap();
    let plugins_dir = temp.path().join("plugins_wasm");
    let synth = McpToolSynthesizer::new(&plugins_dir, None, None);

    let mut gap = ToolGap::new(
        "edge_matrix_scaler",
        "Scale tensor elements rapidly inside sandbox",
        "asi-planner",
    );
    gap.add_param(SynthesizedParam::new("payload", "string", "input payload", true));

    let runner = AgenticWasmPluginRunner::new(
        EbpfSyscallPolicy::default(),
        AgenticWasmRunnerConfig {
            require_verified_ebpf_object: false,
            apply_worker_seccomp: false,
            deny_all_network_hosts: true,
            hard_memory_cap_bytes: 32 * 1024 * 1024,
        },
    )
    .expect("create sandbox runner");

    let mut manifest = PluginCapabilityManifest::default();
    manifest.allow_arrow_zero_copy = true;
    manifest.fuel_limit = 500_000;

    let (receipt, cap_path, _) = synth
        .synthesize_and_load_into_sandbox(&gap, manifest, Some(&runner), None)
        .expect("zero-shot tool synthesis + sandbox hot-load should succeed");

    assert!(cap_path.exists());
    assert!(receipt.artifacts.wasm_path.exists());
    assert!(receipt.artifacts.wit_path.exists());

    // Invoke synthesized exported ABI function (ptr, len) -> i32 inside sandboxed runner
    let report = runner
        .execute_plugin(
            &receipt.tool_name,
            &receipt.function_name,
            &[WasmScalarVal::I32(0), WasmScalarVal::I32(0)],
            ArrowZeroCopyBindings::default(),
        )
        .expect("synthesized wasm plugin should execute cleanly");
    assert_eq!(report.results, vec![WasmScalarVal::I32(0)]);
}

#[test]
fn test_otel_ingestion_mojo_ast_eval_rust_ast_rewrite_sandbox_compile_and_wasm_hotswap() {
    let temp = tempfile::tempdir().unwrap();
    let runtime_root = temp.path().join("agent_rt");
    let mgr = AgentLifecycleManager::new(&runtime_root).expect("lifecycle mgr");

    mgr.spawn_agent(AgentSpawnSpec {
        agent_id: "autopoietic-worker-0".to_string(),
        tenant_id: "prod".to_string(),
        spiffe_id: "spiffe://hagibis.mesh/ns/prod/sa/autopoietic-worker-0".to_string(),
        shm_size_bytes: 4096,
        ebpf_policy: EbpfSyscallPolicy::default(),
        runner_config: AgenticWasmRunnerConfig {
            require_verified_ebpf_object: false,
            apply_worker_seccomp: false,
            deny_all_network_hosts: true,
            hard_memory_cap_bytes: 32 * 1024 * 1024,
        },
        initial_secret_material: vec![0xAA; 32],
    })
    .expect("spawn target agent");

    // Simulate telemetry emitted by integrations/telemetry/otel_hardware_collector.py
    let telemetry_jsonl = r#"{"timestamp_iso":"2026-12-09T06:50:00Z","hot_function_name":"scale_sum_kernel","ttft_ms":22.0,"tokens_per_sec":140.0,"ipc":0.95,"icache_miss_pct":6.8,"branch_mispredict_pct":2.1,"npu_power_w":11.5,"gpu_power_w":8.0,"cpu_power_w":18.0,"cpu_temp_c":61.0}"#;
    let samples = ingest_otel_telemetry_jsonl(telemetry_jsonl).expect("parse OTel telemetry");
    assert_eq!(samples.len(), 1);

    let original_rust = r#"
pub const CHUNK_BATCH: usize = 4;

pub fn scale_sum_kernel(x: i32) -> i32 {
    x * (CHUNK_BATCH as i32)
}
"#;

    let unit_test_tail = r#"
#[test]
fn verify_rewritten_kernel() {
    assert_eq!(CHUNK_BATCH, 16);
    assert_eq!(scale_sum_kernel(3), 48);
}
"#;

    let optimized_wat = br#"
(module
  (func (export "tuned_dot") (param i32) (result i32)
    local.get 0
    i32.const 16
    i32.mul)
)"#;

    let rewriter = RecursiveAstSelfRewriter::new(temp.path().join("sandbox"));
    let receipt = rewriter
        .analyze_rewrite_verify_and_hotswap(
            original_rust,
            "scale_sum_kernel",
            Some("CHUNK_BATCH"),
            unit_test_tail,
            &samples,
            Some((&mgr, "autopoietic-worker-0", "tuned_dot_kernel", optimized_wat)),
        )
        .expect("recursive AST rewrite + rustc sandbox test + Wasm hotswap should pass");

    assert_eq!(
        receipt.bottleneck_kind,
        BottleneckOptimizationKind::IcacheHotInlineAndBatchTune
    );
    assert!(receipt.mojo_eval.mojo_ffi_accelerated);
    assert!(receipt.mojo_eval.compacted_ok);
    assert!(receipt.mojo_eval.compiled_slab_bytes > 0);
    assert!(receipt.ast_inline_applied);
    assert_eq!(receipt.tuned_constant_new_value, Some(16));
    assert!(receipt.sandbox_rustc_passed);
    assert!(receipt.sandbox_tests_passed);
    assert!(receipt.rewritten_rust_source.contains("inline"));
    assert_ne!(receipt.pre_rewrite_sha256, receipt.post_rewrite_sha256);

    let swap = receipt.wasm_plugin_hotswap.expect("wasm hotswap receipt");
    assert_eq!(swap.plugin_name, "tuned_dot_kernel");
    assert!(swap.wit_validated);

    // Execute the newly hot-swapped optimized Wasm module inside the live agent
    let exec_res = mgr
        .invoke_agent_plugin(
            "autopoietic-worker-0",
            "tuned_dot_kernel",
            "tuned_dot",
            &[WasmScalarVal::I32(5)],
            ArrowZeroCopyBindings::default(),
        )
        .expect("execute hot-swapped kernel");
    assert_eq!(exec_res.results, vec![WasmScalarVal::I32(80)]);
}
