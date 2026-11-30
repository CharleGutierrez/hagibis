//! # Live HTTP End-to-End Integration Tests: Enterprise Control Plane
//!
//! Spins up a real Axum HTTP/1.1 listener on `127.0.0.1:0` wired with live:
//! - MS Power Platform bridge (`PowerPlatformControlPlane`)
//! - Oracle Autonomous DB 23ai & APEX bridge (`OracleAutonomousBridge`)
//! - Enterprise Compliance Governor + Ed25519/BLAKE3 Merkle Ledger (`EnterpriseComplianceGovernor`)
//! - Kernel-Bypass eBPF / AF_XDP Mesh (`MicroVmXdpMeshRouter`)
//! - Modular Mojo Neural Accelerator (`MojoNpuAcceleratorBridge`)
//!
//! Verifies real HTTP roundtrips with zero mocks or stubs.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use chrono::Utc;
use serde_json::{json, Value};
use tempfile::TempDir;

use hgb_autopoietic::enterprise_compliance_governor::{
    ComplianceGovernorConfig, EnterpriseComplianceGovernor, PatchGovernanceSubmission,
};
use hgb_core::adaptive_pid_circuit_breaker::GovernorKeypair as CoreGovernorKeypair;
use hgb_core::power_platform_bridge::{
    ApprovalCallbackRequest, CircuitBreakerRecordInput, PowerPlatformConfig,
    PowerPlatformControlPlane,
};
use hgb_daemon::enterprise_control_plane::{
    create_enterprise_control_plane_router, EnterpriseControlPlane,
};
use hgb_mesh::ebpf_af_xdp_transport::{MicroVmXdpMeshRouter, UmemConfig};
use hgb_npu_router::mojo_accelerator_bridge::global_mojo_accelerator;
use hgb_storage::oracle_autonomous_bridge::{
    OracleAstVectorRecord, OracleAutonomousBridge, ORACLE_MIRROR_DB_FILENAME,
};

fn build_test_workspace(root: &Path) {
    let real_ws = Path::new("/home/toshiba/hagibis");
    if real_ws.join("BLUEPRINT.md").exists() {
        let _ = fs::copy(real_ws.join("BLUEPRINT.md"), root.join("BLUEPRINT.md"));
    } else {
        fs::write(
            root.join("BLUEPRINT.md"),
            "# Hagibis Blueprint\n## Telemetry\nOTel bridge and MicroVM worker health metrics.\n",
        )
        .unwrap();
    }

    if real_ws.join("hagibis.mcp.json").exists() {
        let _ = fs::copy(
            real_ws.join("hagibis.mcp.json"),
            root.join("hagibis.mcp.json"),
        );
    } else {
        fs::write(
            root.join("hagibis.mcp.json"),
            r#"{"tools":{"hgb_compiler_self_heal_ast":{"description":"Heal self-healing microVM AST circuit breakers","scope":"compiler","parameters":{"target_id":{"type":"string"}}}}}"#,
        )
        .unwrap();
    }

    fs::create_dir_all(root.join("docs")).unwrap();
    let mc = real_ws.join("docs/HAGIBIS_VIBE_CODING_MASTERCLASS.md");
    if mc.exists() {
        let _ = fs::copy(mc, root.join("docs/HAGIBIS_VIBE_CODING_MASTERCLASS.md"));
    } else {
        fs::write(
            root.join("docs/HAGIBIS_VIBE_CODING_MASTERCLASS.md"),
            "# Chapter 8 Circuit Breaker\nCircuit breaker governor and chaos injector.\n",
        )
        .unwrap();
    }
}

async fn spawn_live_control_plane(temp: &TempDir) -> (String, Arc<EnterpriseControlPlane>) {
    let ws = temp.path().join("ws");
    let rt = temp.path().join("rt");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&rt).unwrap();
    build_test_workspace(&ws);

    let reg_path = rt.join("cb_registry.json");
    let queue_dir = rt.join("pp_patches");
    let mut pp_cfg = PowerPlatformConfig::from_workspace(&ws);
    pp_cfg.registry_path = reg_path;
    pp_cfg.patch_queue_dir = queue_dir;
    pp_cfg.hmac_secret = "test-enterprise-secret-2026".to_string();
    pp_cfg.require_ed25519_for_cryptolocked = true;

    let power_platform = Arc::new(PowerPlatformControlPlane::with_config(&ws, pp_cfg));
    let oracle_bridge = Arc::new(
        OracleAutonomousBridge::new(rt.join(ORACLE_MIRROR_DB_FILENAME))
            .expect("init oracle bridge"),
    );

    // Seed verified historical AST fix in Oracle 23ai mirror
    oracle_bridge
        .upsert_ast_vector(&OracleAstVectorRecord::new(
            "tenant-prod",
            "hgb-core",
            "crates/hgb-core/src/type_check.rs",
            Some("fix_e0308_borrow".to_string()),
            Some("E0308 mismatched types expected &str found String".to_string()),
            Some("E0308".to_string()),
            Some("let s: &str = val.as_str();".to_string()),
            "- let s: &str = val;\n+ let s: &str = val.as_str();",
            2.5,
            true,
            None,
        ))
        .unwrap();

    let compliance_governor = Arc::new(EnterpriseComplianceGovernor::new(
        &rt,
        ComplianceGovernorConfig::default(),
    ));
    let xdp_mesh_router =
        Arc::new(MicroVmXdpMeshRouter::new(UmemConfig::default(), 9443, 0x88B5).unwrap());
    let mojo_npu = Arc::new(global_mojo_accelerator().clone());

    let state = Arc::new(EnterpriseControlPlane::with_components(
        &ws,
        &rt,
        power_platform,
        oracle_bridge,
        compliance_governor,
        xdp_mesh_router,
        mojo_npu,
        None,
    ));

    let router = create_enterprise_control_plane_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral HTTP port");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    (format!("http://{}", addr), state)
}

#[tokio::test]
async fn test_enterprise_control_plane_live_http_end_to_end() {
    let temp = TempDir::new().unwrap();
    let (base_url, state) = spawn_live_control_plane(&temp).await;
    let client = reqwest::Client::new();

    // -------------------------------------------------------------------------
    // 1. Power Platform: Inject tripped MicroVM + run NL War Room query
    // -------------------------------------------------------------------------
    let now_secs = Utc::now().timestamp() as f64;
    state
        .power_platform
        .inject_circuit_breaker_record(CircuitBreakerRecordInput {
            target_id: "fc-microvm-worker-07".to_string(),
            vm_id: "fc-microvm-worker-07".to_string(),
            entity_kind: "self_healing_microvm".to_string(),
            state: "PERM_TRIPPED_CRYPTOLOCKED".to_string(),
            is_quarantined: true,
            consecutive_failures: 4,
            failure_rate: 0.88,
            anomaly_score: 0.94,
            blake3_fingerprint: "abc123fingerprint".to_string(),
            lockout_id: "lock-vm-07".to_string(),
            quarantine_reason: "flapping E0308 compilation oscillation".to_string(),
            last_mutation_timestamp: now_secs - 180.0,
            error_trace: "error[E0308]: mismatched types in microvm worker".to_string(),
            proposed_patch_diff: "--- a/worker.rs\n+++ b/worker.rs\n@@ -1 +1,2 @@\n+pub fn recover_worker() -> bool { true }".to_string(),
        });

    let nl_res: Value = client
        .post(format!("{}/api/v1/power-platform/nl-query", base_url))
        .json(&json!({
            "prompt": "Show me all self-healing microVMs that tripped circuit breakers in the last hour and deploy a patch",
            "auto_deploy_patch": true,
            "reference_unix_secs": now_secs
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(nl_res["matched_targets"].as_array().unwrap().len(), 1);
    assert_eq!(
        nl_res["matched_targets"][0]["vm_id"],
        "fc-microvm-worker-07"
    );
    assert!(!nl_res["selected_mcp_tools"].as_array().unwrap().is_empty());
    assert_eq!(nl_res["adaptive_cards"][0]["version"], "1.5");
    assert_eq!(nl_res["dispatched_patches"][0]["requires_human_approval"], true);

    // -------------------------------------------------------------------------
    // 2. Power Platform: D3 War Room Telemetry & Copilot Studio RAG
    // -------------------------------------------------------------------------
    let tel_res: Value = client
        .get(format!(
            "{}/api/v1/power-platform/war-room/telemetry?window_minutes=60",
            base_url
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!tel_res["series"].as_array().unwrap().is_empty());
    assert!(tel_res["summary"]["tripped_breakers_count"].as_u64().unwrap() >= 1);

    let copilot_res: Value = client
        .post(format!("{}/api/v1/power-platform/copilot-query", base_url))
        .json(&json!({
            "query": "Explain Hagibis chapter 8 circuit breaker governor and OTel telemetry",
            "top_k": 4
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!copilot_res["citations"].as_array().unwrap().is_empty());

    // -------------------------------------------------------------------------
    // 3. Power Platform: HMAC + Ed25519 Adaptive Card Approval + Replay Defense
    // -------------------------------------------------------------------------
    let op_keypair = CoreGovernorKeypair::generate_deterministic(b"sre-lead-test-seed");
    let nonce = "nonce-live-http-001".to_string();
    let ed_msg = format!("UNLOCK:sre-lead:fc-microvm-worker-07:lock-vm-07:{}", nonce);
    let ed_sig = op_keypair.sign_payload(ed_msg.as_bytes());

    let mut approval_req = ApprovalCallbackRequest {
        request_id: "req-http-001".to_string(),
        target_id: "fc-microvm-worker-07".to_string(),
        vm_id: Some("fc-microvm-worker-07".to_string()),
        lockout_id: Some("lock-vm-07".to_string()),
        decision: "Approved".to_string(),
        approver_email: Some("sre-lead@contoso.com".to_string()),
        operator_id: Some("sre-lead".to_string()),
        nonce: nonce.clone(),
        timestamp_unix: Some(now_secs as u64),
        hmac_signature: None,
        ed25519_public_key: Some(op_keypair.public_key_hex()),
        ed25519_signature: Some(ed_sig),
        target_file: Some("crates/hgb-daemon/src/worker.rs".to_string()),
        diagnostic_code: Some("E0308".to_string()),
        proposed_patch: Some("--- a/worker.rs\n+++ b/worker.rs\n@@ -1 +1,2 @@\n+pub fn safe_heal_ok() -> bool { true }".to_string()),
        operator_notes: Some("Approved via Teams War Room card".to_string()),
    };

    // Unauthenticated call must fail with 401
    let bad_resp = client
        .post(format!("{}/api/v1/power-platform/approve-patch", base_url))
        .header("X-PowerAutomate-Signature", "sha256=0000bad")
        .json(&approval_req)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status().as_u16(), 401);

    // Valid HMAC via Power Automate header succeeds & feeds Oracle Audit mirror
    let canonical = PowerPlatformControlPlane::canonical_approval_message(&approval_req);
    let hmac_sig = state
        .power_platform
        .compute_approval_hmac(canonical.as_bytes())
        .unwrap();
    approval_req.hmac_signature = None;

    let ok_resp: Value = client
        .post(format!("{}/api/v1/power-platform/approve-patch", base_url))
        .header("X-PowerAutomate-Signature", &hmac_sig)
        .json(&approval_req)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok_resp["approval_receipt"]["hmac_verified"], true);
    assert_eq!(ok_resp["approval_receipt"]["ed25519_verified"], true);
    assert_eq!(ok_resp["approval_receipt"]["patch_dispatched"], true);
    assert_eq!(
        ok_resp["oracle_governance_audit"]["policy_verdict"],
        "APPROVED"
    );

    // Replay with identical nonce must fail with 401
    let replay_resp = client
        .post(format!("{}/api/v1/power-platform/approve-patch", base_url))
        .header("X-PowerAutomate-Signature", &hmac_sig)
        .json(&approval_req)
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status().as_u16(), 401);

    // -------------------------------------------------------------------------
    // 4. Oracle APEX: DB Latency Spike -> Firecracker MicroVM Scale-Up
    // -------------------------------------------------------------------------
    let scale_res: Value = client
        .post(format!("{}/api/v1/apex/scale-microvms", base_url))
        .json(&json!({
            "tenant_id": "tenant-prod",
            "node_id": "oracle-adb-01",
            "vm_id": "fc-apex-worker-01",
            "p95_db_latency_ms": 185.0,
            "p99_db_latency_ms": 290.0,
            "threshold_ms": 120.0,
            "reason": "PKG_HGB_AUTONOMOUS_CTRL.MONITOR_LATENCY_AND_SCALE_VMS"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scale_res["latency_evaluation"]["threshold_breached"], true);
    assert_eq!(scale_res["latency_evaluation"]["scale_action"], "ScaleUp");
    assert!(
        scale_res["latency_evaluation"]["directives"][0]["target_vcpu"]
            .as_u64()
            .unwrap()
            > 2
    );

    // -------------------------------------------------------------------------
    // 5. Oracle 23ai AI Vector Similarity Search & SQL Synthesis
    // -------------------------------------------------------------------------
    let vec_res: Value = client
        .post(format!("{}/api/v1/apex/ast-vectors/search", base_url))
        .json(&json!({
            "query_text": "E0308 mismatched types expected &str found String fix_e0308_borrow",
            "top_k": 3
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(vec_res["synthesized_oracle_sql"]
        .as_str()
        .unwrap()
        .contains("VECTOR_DISTANCE"));
    assert!(!vec_res["matches"].as_array().unwrap().is_empty());

    // -------------------------------------------------------------------------
    // 6. Oracle APEX Governance Compliance Evaluation (Compliant vs Blocked)
    // -------------------------------------------------------------------------
    let safe_sub = PatchGovernanceSubmission::new(
        "hgb-core",
        "crates/hgb-core/src/math_safe.rs",
        "--- a/math_safe.rs\n+++ b/math_safe.rs\n@@ -1 +1,3 @@\n+pub fn safe_double(x: u64) -> Option<u64> { x.checked_mul(2) }",
    );
    let gov_ok: Value = client
        .post(format!("{}/api/v1/apex/compliance/evaluate", base_url))
        .json(&json!({
            "submission": safe_sub,
            "approved_by": "APEX_GOVERNANCE_ADMIN",
            "queue_ords_sync": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gov_ok["governed_outcome"]["verdict"]["approved"], true);
    assert_eq!(gov_ok["oracle_mirror_recorded"], true);

    let unsafe_sub = PatchGovernanceSubmission::new(
        "hgb-core",
        "crates/hgb-core/src/bad.rs",
        "--- a/bad.rs\n+++ b/bad.rs\n@@ -1 +1,3 @@\n+pub fn pwn() { unsafe { let _ = std::process::Command::new(\"/bin/sh\"); } }",
    );
    let gov_block: Value = client
        .post(format!("{}/api/v1/apex/compliance/evaluate", base_url))
        .json(&json!({
            "submission": unsafe_sub,
            "queue_ords_sync": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gov_block["governed_outcome"]["verdict"]["approved"], false);
    assert_eq!(
        gov_block["governed_outcome"]["oracle_audit_record"]["policy_verdict"],
        "BLOCKED"
    );

    // -------------------------------------------------------------------------
    // 7. eBPF / AF_XDP Mesh & Mojo Neural Weight Tensor Endpoints
    // -------------------------------------------------------------------------
    let xdp_res: Value = client
        .get(format!("{}/api/v1/mesh/xdp-stats", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        xdp_res["ebpf_xdp_program"]["instruction_count"]
            .as_u64()
            .unwrap()
            >= 20
    );

    let mojo_res: Value = client
        .get(format!("{}/api/v1/mojo/weight-tensors/status", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mojo_res["mojo_accelerated"], true);
    assert_eq!(mojo_res["weight_tensor_kernels_bound"], true);

    let apex_health: Value = client
        .get(format!("{}/api/v1/apex/health", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(apex_health["status"], "HEALTHY");
    assert!(
        apex_health["oracle_23ai_mirror"]["audit_ledger_count"]
            .as_u64()
            .unwrap()
            >= 3
    );
    assert!(
        apex_health["provenance_ledger_entries"]
            .as_u64()
            .unwrap()
            >= 2
    );

    let _ = CoreGovernorKeypair::verify_signature;
}
