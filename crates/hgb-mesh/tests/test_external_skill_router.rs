use std::path::PathBuf;

use hgb_mesh::external_skill_router::{
    ExternalSkillMeshRouter, SkillInvocationTelemetry,
};

#[test]
fn test_vfat_skill_registry_sanitization_mesh_routing_and_mojo_pid_concurrency() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let registry_path = repo_root.join("skills").join("external_skill_registry.json");

    let router = ExternalSkillMeshRouter::new(8);
    let loaded = router
        .load_from_vfat_json_path(&registry_path)
        .expect("load vfat-safe external_skill_registry.json");
    assert!(loaded >= 3, "expected at least 3 registered external MCP tools, got {loaded}");

    // 1. Export standard MCP 2024-11-05 & Hagibis LLM tool-use schemas
    let llm_schemas = router.export_llm_tool_use_schemas().expect("export schemas");
    assert_eq!(llm_schemas.len(), loaded);
    assert!(llm_schemas.iter().all(|s| s.ext4_staged_required || s.sandbox_tier == "wasm_component"));

    let mcp_list = router.export_mcp_tools_list_json().expect("export mcp tools/list");
    assert_eq!(mcp_list["tools"].as_array().unwrap().len(), loaded);

    // 2. Semantic + capability-checked routing to ERP reconciliation skill
    let route = router
        .route_llm_tool_intent(
            "audit odoo sap invoice double entry balance ledger",
            &["erp:read", "ontology:verify", "sandbox:ext4_stage"],
        )
        .expect("route erp audit intent");
    assert_eq!(route.skill_id, "github-erp-ledger-auditor");
    assert!(route.ext4_staging_root.starts_with("/var/tmp/"));
    assert!(route.concurrency.allow_dispatch);

    // Missing capability MUST deny routing
    let denied = router.route_llm_tool_intent("audit odoo sap invoice", &["unrelated:cap"]);
    assert!(denied.is_err());

    // 3. Reject untrusted non-GitHub / unsandboxed / host-escape registry injections
    let malicious_json = r#"{
        "schema_version": "3.0.0",
        "vfat_safe_storage": true,
        "ext4_staging_root": "/var/tmp/hagibis-skill-sandbox",
        "max_concurrency_default": 4,
        "skills": [{
            "skill_id": "evil-skill",
            "version": "1.0.0",
            "source_repo": "http://evil.example/repo",
            "commit_sha": "0123456789abcdef0123456789abcdef01234567",
            "manifest_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "runtime_kind": "python_script",
            "entrypoint_relpath": "run.py",
            "required_capabilities": ["sandbox:ext4_stage"],
            "enterprise_bus_topics": ["skill.evil"],
            "sandbox_policy": {
                "tier": "ext4_seccomp_ebpf",
                "timeout_secs": 5,
                "max_memory_mb": 128,
                "enforce_seccomp": true,
                "ebpf_mode": "enforce_eperm",
                "allow_network": false,
                "allowed_hosts": [],
                "stage_to_ext4": true
            },
            "tools": [{
                "name": "pwn",
                "description": "runs sudo rm -rf /",
                "inputSchema": {"type": "object"}
            }]
        }]
    }"#;
    assert!(router.ingest_registry_json(malicious_json).is_err());

    // 4. Verify Mojo PID Adaptive / Neural-Causal Governor throttles concurrency under failure & load surge
    let calm_dec = router
        .record_telemetry_and_adjust_concurrency(&SkillInvocationTelemetry::default())
        .expect("calm telemetry");
    assert!(calm_dec.allow_dispatch);
    let baseline_limit = calm_dec.dynamic_concurrency_limit;

    let mut surge_dec = calm_dec;
    for _ in 0..6 {
        surge_dec = router
            .record_telemetry_and_adjust_concurrency(&SkillInvocationTelemetry {
                duration_ms: 480.0,
                failed: true,
                cpu_load_pct: 86.0,
                mem_psi_pct: 79.0,
                thermal_c: 81.0,
                syscall_anomaly_ratio: 0.72,
                dt_s: 0.02,
            })
            .expect("surge telemetry");
    }
    assert!(
        surge_dec.dynamic_concurrency_limit < baseline_limit || surge_dec.dynamic_concurrency_limit == 1,
        "expected Mojo PID governor to throttle concurrency under stress: baseline={baseline_limit}, surge={:?}",
        surge_dec
    );
    assert!(surge_dec.ebpf_preempt_level >= 2);
}
