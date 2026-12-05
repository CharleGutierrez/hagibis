//! Integration tests for Oracle Autonomous Database 23ai PL/SQL NL-MCP Query Bridge.

use chrono::Utc;
use serde_json::json;
use tempfile::tempdir;

use hgb_storage::oracle_autonomous_bridge::{
    MicroVmLifecycleMirrorRecord, NlPlsqlQueryRequest, OracleAstVectorRecord,
    OracleAuditLedgerMirrorRecord, OracleAutonomousBridge, OracleTelemetryEvent,
    PidGovernorMirrorRecord,
};

#[test]
fn test_nl_plsql_bridge_all_intents_parameterized_mirror_execution() {
    let dir = tempdir().unwrap();
    let bridge = OracleAutonomousBridge::new(dir.path()).unwrap();
    let tenant = "tenant-oracle-nl";
    let other_tenant = "tenant-other";

    // 1. Seed HGB_TELEMETRY_EVENTS (above & below 100ms, plus other tenant)
    bridge
        .record_telemetry_event(&OracleTelemetryEvent::new(
            tenant,
            "node-fast",
            "DB_TX_METRIC",
            42.5,
            54.0,
            850.0,
            json!({"op": "ok"}),
        ))
        .unwrap();
    bridge
        .record_telemetry_event(&OracleTelemetryEvent::new(
            tenant,
            "node-spike-1",
            "DB_TX_METRIC",
            148.2,
            73.5,
            4200.0,
            json!({"op": "slow_join"}),
        ))
        .unwrap();
    bridge
        .record_telemetry_event(&OracleTelemetryEvent::new(
            tenant,
            "node-spike-2",
            "DB_TX_METRIC",
            265.0,
            79.1,
            8100.0,
            json!({"op": "lock_wait"}),
        ))
        .unwrap();
    bridge
        .record_telemetry_event(&OracleTelemetryEvent::new(
            other_tenant,
            "node-isolated",
            "DB_TX_METRIC",
            999.0,
            80.0,
            9900.0,
            json!({"op": "other_tenant"}),
        ))
        .unwrap();

    // 2. Seed HGB_MICROVM_LIFECYCLES (failed/quarantined vs running)
    let now_iso = Utc::now().to_rfc3339();
    bridge
        .upsert_microvm_lifecycle(&MicroVmLifecycleMirrorRecord {
            vm_id: "fc-vm-quarantined".to_string(),
            tenant_id: tenant.to_string(),
            node_id: "hgb-node-01".to_string(),
            isolation_backend: "FIRECRACKER_KVM".to_string(),
            lifecycle_state: "QUARANTINED".to_string(),
            previous_state: Some("RUNNING".to_string()),
            status: "QUARANTINED".to_string(),
            vcpu_count: 2,
            mem_size_mib: 512,
            boot_latency_ms: 91.5,
            seccomp_profile: "seccomp-firecracker-strict-v2".to_string(),
            jail_socket_path: None,
            metadata: json!({"reason": "OOM"}),
            created_at: now_iso.clone(),
            updated_at: now_iso.clone(),
        })
        .unwrap();
    bridge
        .upsert_microvm_lifecycle(&MicroVmLifecycleMirrorRecord {
            vm_id: "fc-vm-healthy".to_string(),
            tenant_id: tenant.to_string(),
            node_id: "hgb-node-01".to_string(),
            isolation_backend: "FIRECRACKER_KVM".to_string(),
            lifecycle_state: "RUNNING".to_string(),
            previous_state: Some("SPAWNING".to_string()),
            status: "RUNNING".to_string(),
            vcpu_count: 4,
            mem_size_mib: 1024,
            boot_latency_ms: 68.0,
            seccomp_profile: "seccomp-firecracker-strict-v2".to_string(),
            jail_socket_path: None,
            metadata: json!({}),
            created_at: now_iso.clone(),
            updated_at: now_iso.clone(),
        })
        .unwrap();

    // 3. Seed HGB_PATCH_AUDIT_LEDGER (BLOCKED vs APPROVED)
    bridge
        .record_audit_ledger_entry(&OracleAuditLedgerMirrorRecord {
            patch_id: "patch-blocked-01".to_string(),
            tenant_id: tenant.to_string(),
            target_crate: "hgb-core".to_string(),
            target_file: "crates/hgb-core/src/security.rs".to_string(),
            agent_id: "healer-01".to_string(),
            model_name: Some("hagibis-slm".to_string()),
            pre_hash: "a".repeat(64),
            post_hash: "b".repeat(64),
            patch_diff: Some("+ unsafe { std::mem::transmute(x) }".to_string()),
            ed25519_sig: "c".repeat(128),
            public_key_hex: Some("d".repeat(64)),
            merkle_root: "e".repeat(64),
            merkle_leaf_hash: Some("f".repeat(64)),
            compliance_score: 25.0,
            policy_verdict: "BLOCKED".to_string(),
            policy_violations_json: json!(["POL-SEC-001", "POL-SEC-004"]),
            llm_rationale: Some("Rejected unsafe transmute".to_string()),
            approved_by: None,
            approved_at: None,
            created_at: now_iso.clone(),
        })
        .unwrap();
    bridge
        .record_audit_ledger_entry(&OracleAuditLedgerMirrorRecord {
            patch_id: "patch-approved-02".to_string(),
            tenant_id: tenant.to_string(),
            target_crate: "hgb-core".to_string(),
            target_file: "crates/hgb-core/src/lib.rs".to_string(),
            agent_id: "healer-01".to_string(),
            model_name: Some("hagibis-slm".to_string()),
            pre_hash: "1".repeat(64),
            post_hash: "2".repeat(64),
            patch_diff: Some("+ let safe = x.to_string();".to_string()),
            ed25519_sig: "3".repeat(128),
            public_key_hex: Some("4".repeat(64)),
            merkle_root: "5".repeat(64),
            merkle_leaf_hash: Some("6".repeat(64)),
            compliance_score: 98.0,
            policy_verdict: "APPROVED".to_string(),
            policy_violations_json: json!([]),
            llm_rationale: Some("Safe conversion".to_string()),
            approved_by: Some("sre-lead".to_string()),
            approved_at: Some(now_iso.clone()),
            created_at: now_iso,
        })
        .unwrap();

    // 4. Seed HGB_PID_GOVERNOR_LOG (OPEN trip vs calm CLOSED)
    bridge
        .record_pid_governor_adjustment(&PidGovernorMirrorRecord::new(
            tenant,
            "npu-thermal-governor",
            0.84,
            0.79,
            0.09,
            0.88,
            2.45,
            "OPEN",
            true,
            Some(2),
            0.35,
            0.15,
            0.80,
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string()),
        ))
        .unwrap();
    bridge
        .record_pid_governor_adjustment(&PidGovernorMirrorRecord::new(
            tenant,
            "calm-worker-governor",
            0.05,
            0.05,
            0.0,
            0.05,
            -0.2,
            "CLOSED",
            false,
            None,
            0.35,
            0.15,
            0.80,
            None,
        ))
        .unwrap();

    // 5. Seed HGB_AST_VECTORS (verified vs unverified)
    bridge
        .upsert_ast_vector(&OracleAstVectorRecord::new(
            tenant,
            "hgb-storage",
            "crates/hgb-storage/src/oracle_autonomous_bridge.rs",
            Some("resolve_item".to_string()),
            Some("error[E0308]: mismatched types".to_string()),
            Some("E0308".to_string()),
            Some("fn resolve_item(s: &str) -> String { s }".to_string()),
            "+ s.to_string()",
            1.4,
            true,
            None,
        ))
        .unwrap();
    bridge
        .upsert_ast_vector(&OracleAstVectorRecord::new(
            tenant,
            "hgb-storage",
            "crates/hgb-storage/src/draft.rs",
            Some("unverified_fn".to_string()),
            Some("error[E0599]: no method".to_string()),
            Some("E0599".to_string()),
            Some("fn unverified_fn() {}".to_string()),
            "+ // draft",
            2.0,
            false,
            None,
        ))
        .unwrap();

    // Query 1: high latency spikes above 100ms
    let lat_resp = bridge
        .translate_and_execute_nl_mcp_query(NlPlsqlQueryRequest {
            nl_prompt: "Show me high latency spikes above 100ms".to_string(),
            tenant_id: Some(tenant.to_string()),
            max_rows: Some(10),
        })
        .unwrap();
    assert_eq!(lat_resp.plan.intent_name, "HIGH_LATENCY_SPIKES");
    assert_eq!(lat_resp.plan.target_table, "HGB_TELEMETRY_EVENTS");
    assert!(lat_resp.plan.parameterized);
    assert!(lat_resp.plan.oracle_23ai_sql.contains(":tenant_id"));
    assert!(lat_resp.plan.oracle_23ai_sql.contains(":min_latency_ms"));
    assert!(lat_resp.plan.oracle_23ai_sql.contains(":limit_rows"));
    assert!(lat_resp
        .plan
        .oracle_plsql_block
        .contains("HAGIBIS_BRIDGE.EXECUTE_NL_MCP_QUERY"));
    assert_eq!(lat_resp.plan.bind_parameters["min_latency_ms"], 100.0);
    assert_eq!(lat_resp.row_count, 2);
    assert_eq!(lat_resp.rows[0]["node_id"], "node-spike-2");
    assert_eq!(lat_resp.rows[1]["node_id"], "node-spike-1");
    assert_eq!(lat_resp.query_audit_blake3.len(), 64);

    // Query 2: failed microvms
    let vm_resp = bridge
        .translate_and_execute_nl_mcp_query(NlPlsqlQueryRequest {
            nl_prompt: "List all failed microvms".to_string(),
            tenant_id: Some(tenant.to_string()),
            max_rows: Some(10),
        })
        .unwrap();
    assert_eq!(vm_resp.plan.intent_name, "FAILED_MICROVMS");
    assert_eq!(vm_resp.row_count, 1);
    assert_eq!(vm_resp.rows[0]["vm_id"], "fc-vm-quarantined");

    // Query 3: recent compliance audit blocks
    let audit_resp = bridge
        .translate_and_execute_nl_mcp_query(NlPlsqlQueryRequest {
            nl_prompt: "Show recent compliance audit blocks".to_string(),
            tenant_id: Some(tenant.to_string()),
            max_rows: Some(10),
        })
        .unwrap();
    assert_eq!(audit_resp.plan.intent_name, "COMPLIANCE_AUDIT_BLOCKS");
    assert_eq!(audit_resp.row_count, 1);
    assert_eq!(audit_resp.rows[0]["patch_id"], "patch-blocked-01");
    assert_eq!(audit_resp.rows[0]["policy_verdict"], "BLOCKED");

    // Query 4: pid governor trips
    let pid_resp = bridge
        .translate_and_execute_nl_mcp_query(NlPlsqlQueryRequest {
            nl_prompt: "Find recent pid governor trips".to_string(),
            tenant_id: Some(tenant.to_string()),
            max_rows: Some(10),
        })
        .unwrap();
    assert_eq!(pid_resp.plan.intent_name, "PID_GOVERNOR_TRIPS");
    assert_eq!(pid_resp.row_count, 1);
    assert_eq!(pid_resp.rows[0]["target_id"], "npu-thermal-governor");
    assert_eq!(pid_resp.rows[0]["circuit_state"], "OPEN");

    // Query 5: verified AST healing vectors
    let ast_resp = bridge
        .translate_and_execute_nl_mcp_query(NlPlsqlQueryRequest {
            nl_prompt: "Retrieve verified AST healing vectors".to_string(),
            tenant_id: Some(tenant.to_string()),
            max_rows: Some(10),
        })
        .unwrap();
    assert_eq!(ast_resp.plan.intent_name, "VERIFIED_AST_HEALING_VECTORS");
    assert_eq!(ast_resp.row_count, 1);
    assert_eq!(ast_resp.rows[0]["compiler_code"], "E0308");
    assert_eq!(ast_resp.rows[0]["verified_first_green"], true);
}

#[test]
fn test_nl_plsql_bridge_rejects_sql_injection_and_invalid_inputs() {
    let dir = tempdir().unwrap();
    let bridge = OracleAutonomousBridge::new(dir.path()).unwrap();

    let malicious_prompts = [
        "",
        "   ",
        "high latency spikes; DROP TABLE HGB_TELEMETRY_EVENTS;--",
        "failed microvms UNION SELECT * FROM HGB_PATCH_AUDIT_LEDGER",
        "pid governor trips' OR '1'='1",
        "audit blocks /* inline comment */ DELETE FROM HGB_AST_VECTORS",
        "verified AST healing vectors; EXEC DBMS_SQL.PARSE",
        "telemetry spikes ALTER TABLE HGB_TELEMETRY_EVENTS ADD x INT",
    ];

    for bad in malicious_prompts {
        let res = bridge.translate_and_execute_nl_mcp_query(NlPlsqlQueryRequest {
            nl_prompt: bad.to_string(),
            tenant_id: Some("default".to_string()),
            max_rows: Some(10),
        });
        assert!(
            res.is_err(),
            "Expected NL-MCP bridge to reject unsafe prompt: '{}'",
            bad
        );
    }

    // Unsafe tenant_id must also be rejected
    let bad_tenant = bridge.translate_and_execute_nl_mcp_query(NlPlsqlQueryRequest {
        nl_prompt: "Show high latency spikes above 100ms".to_string(),
        tenant_id: Some("default'; DROP TABLE HGB_TELEMETRY_EVENTS;--".to_string()),
        max_rows: Some(5),
    });
    assert!(bad_tenant.is_err());
}
