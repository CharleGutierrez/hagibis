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
    sign_entra_jwt_hs256, ApprovalCallbackRequest, CircuitBreakerRecordInput, EntraTokenClaims,
    PowerPlatformConfig, PowerPlatformControlPlane,
};
use hgb_daemon::enterprise_control_plane::{
    create_enterprise_control_plane_router, EnterpriseControlPlane,
};
use hgb_mesh::ebpf_af_xdp_transport::{MicroVmXdpMeshRouter, UmemConfig};
use hgb_npu_router::mojo_accelerator_bridge::global_mojo_accelerator;
use hgb_storage::oracle_autonomous_bridge::{
    OracleAstVectorRecord, OracleAutonomousBridge, ORACLE_MIRROR_DB_FILENAME,
};
use hgb_storage::tiered_storage_eviction::{TieredEvictionConfig, TieredStorageEvictionDaemon};

fn repo_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn build_test_workspace(root: &Path) {
    let real_ws = repo_root();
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

#[tokio::test]
async fn test_enterprise_control_plane_all_upgrades_live_http_roundtrip() {
    let temp = TempDir::new().unwrap();
    let ws = temp.path().join("ws");
    let rt = temp.path().join("rt");
    let scan_dir = temp.path().join("eviction_scans");
    let cold_dir = temp.path().join("cold_tier");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&rt).unwrap();
    fs::create_dir_all(&scan_dir).unwrap();
    fs::create_dir_all(&cold_dir).unwrap();
    build_test_workspace(&ws);

    // Prepare stale PGO profile & stale vector snapshot (mtime = 2 hours ago)
    let pgo_file = scan_dir.join("hagibis_pgo_train.profdata");
    let snap_file = scan_dir.join("ast_regression.snapshot.json");
    let pgo_bytes = vec![0x5Au8; 8192];
    fs::write(&pgo_file, &pgo_bytes).unwrap();
    fs::write(&snap_file, r#"{"crate":"hgb-compiler","error":"E0308","vec":[0.1,0.2,0.3]}"#).unwrap();
    for p in [&pgo_file, &snap_file] {
        let status = std::process::Command::new("touch")
            .args(["-d", "2 hours ago"])
            .arg(p)
            .status()
            .expect("touch mtime");
        assert!(status.success());
    }

    let mut pp_cfg = PowerPlatformConfig::from_workspace(&ws);
    pp_cfg.registry_path = rt.join("cb_registry.json");
    pp_cfg.patch_queue_dir = rt.join("pp_patches");
    pp_cfg.hmac_secret = "test-upgrades-secret-2026".to_string();

    let power_platform = Arc::new(PowerPlatformControlPlane::with_config(&ws, pp_cfg));
    let oracle_bridge = Arc::new(
        OracleAutonomousBridge::new(rt.join(ORACLE_MIRROR_DB_FILENAME)).unwrap(),
    );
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
            2.1,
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

    let eviction_cfg = TieredEvictionConfig {
        primary_mount: std::path::PathBuf::from("/"),
        threshold_pct: 80.0,
        force_threshold_pct: Some(0.0), // deterministic trigger across all hosts
        scan_roots: vec![scan_dir.clone()],
        cold_tier_root: cold_dir.clone(),
        runtime_dir: rt.clone(),
        stale_after_secs: 60,
        ..TieredEvictionConfig::default()
    };
    let eviction_daemon = Arc::new(TieredStorageEvictionDaemon::new(eviction_cfg).unwrap());

    let state = Arc::new(
        EnterpriseControlPlane::with_components(
            &ws,
            &rt,
            power_platform,
            oracle_bridge,
            compliance_governor,
            xdp_mesh_router,
            mojo_npu,
            None,
        )
        .with_eviction_daemon(eviction_daemon),
    );

    let router = create_enterprise_control_plane_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::new();

    // -------------------------------------------------------------------------
    // Upgrade 1: Tiered Storage Eviction & Hydration via Live HTTP
    // -------------------------------------------------------------------------
    let evict_status: Value = client
        .get(format!("{}/api/v1/storage/eviction/status", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(evict_status["partition_usage"]["total_bytes"].as_u64().unwrap() > 0);

    let evict_run: Value = client
        .post(format!("{}/api/v1/storage/eviction/run", base_url))
        .json(&json!({ "force_evict": false }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(evict_run["threshold_triggered"], true);
    assert_eq!(evict_run["offloaded_files"], 2);
    assert!(!pgo_file.exists());
    assert!(!snap_file.exists());

    let hydrate_res: Value = client
        .post(format!("{}/api/v1/storage/eviction/hydrate", base_url))
        .json(&json!({ "original_path": pgo_file.to_string_lossy() }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hydrate_res["verified"], true);
    assert_eq!(fs::read(&pgo_file).unwrap(), pgo_bytes);

    // -------------------------------------------------------------------------
    // Upgrade 2: Persistent Raft Consensus (SQLite WAL + LanceDB) & Lease Fencing
    // -------------------------------------------------------------------------
    let raft_status: Value = client
        .get(format!("{}/api/v1/mesh/raft/status", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(raft_status["leader_id"], "node-1");
    assert_eq!(raft_status["sqlite_wal_verified"], true);

    let lease_res: Value = client
        .post(format!("{}/api/v1/mesh/raft/propose-heal", base_url))
        .json(&json!({
            "requesting_node_id": "node-1",
            "target_crate_or_file": "hgb-compiler",
            "error_signature": "E0308 borrow mismatch in ast_neural_rewriter",
            "lease_ttl_ms": 60000,
            "auto_commit_patch": false
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lease_res["committed"], true);
    assert_eq!(lease_res["sqlite_wal_verified"], true);

    // Racing node-2 must hit 409 CONFLICT lease fence!
    let race_resp = client
        .post(format!("{}/api/v1/mesh/raft/propose-heal", base_url))
        .json(&json!({
            "requesting_node_id": "node-2",
            "target_crate_or_file": "hgb-compiler",
            "error_signature": "concurrent duplicate heal attempt",
            "lease_ttl_ms": 60000,
            "auto_commit_patch": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(race_resp.status().as_u16(), 409);

    let commit_core: Value = client
        .post(format!("{}/api/v1/mesh/raft/propose-heal", base_url))
        .json(&json!({
            "requesting_node_id": "node-1",
            "target_crate_or_file": "hgb-core",
            "error_signature": "E0308 expected &str found String fix",
            "summary": "Convert owned String arg to borrowed &str slice",
            "lease_ttl_ms": 60000,
            "auto_commit_patch": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(commit_core["committed"], true);

    let raft_vec: Value = client
        .post(format!("{}/api/v1/mesh/raft/vector-search", base_url))
        .json(&json!({
            "query_text": "E0308 expected &str found String",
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
    assert!(raft_vec["hits_count"].as_u64().unwrap() >= 1);

    let snap_res: Value = client
        .post(format!("{}/api/v1/mesh/raft/snapshot-lancedb", base_url))
        .json(&json!({ "node_id": "node-1" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(snap_res.get("compacted").is_some());

    // -------------------------------------------------------------------------
    // Upgrade 3: Polyglot MCP <-> OpenAPI 3.1.0 & GraphQL Bi-Directional Bridge
    // -------------------------------------------------------------------------
    let openapi_spec: Value = client
        .get(format!("{}/openapi-3.1.json", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(openapi_spec["openapi"], "3.1.0");
    assert!(openapi_spec["paths"].as_object().unwrap().len() >= 150);

    // PEP must reject destructive tool over REST without HITL token (403)
    let denied_resp = client
        .post(format!("{}/api/v1/polyglot/tools/hgb_microvm_firecracker_orchestrate", base_url))
        .json(&json!({ "action": "teardown", "vm_id": "vm-01" }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_resp.status().as_u16(), 403);

    // Safe workspace MCP tool translates REST -> MCP JSON-RPC & executes cleanly
    let mcp_rest_res: Value = client
        .post(format!("{}/api/v1/polyglot/tools/semantic_memory_search", base_url))
        .json(&json!({ "query": "circuit breaker", "top_k": 3 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_rest_res["mcp_jsonrpc_request"]["method"], "tools/call");

    // External OpenAPI import registers synthetic callable tool
    let import_res: Value = client
        .post(format!("{}/api/v1/polyglot/import-openapi", base_url))
        .json(&json!({
            "openapi": "3.1.0",
            "info": { "title": "Partner SRE API", "version": "1.0.0" },
            "servers": [{ "url": "https://partner.internal" }],
            "paths": {
                "/v1/cluster/drain": {
                    "post": {
                        "operationId": "partner_drain_node",
                        "summary": "Drain edge worker node",
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": { "node_id": { "type": "string" } },
                                        "required": ["node_id"]
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(import_res["tools_imported"].as_u64().unwrap() >= 1);

    // GraphQL SDL + Query w/ Variables + Introspection + Mutation
    let sdl_text = client
        .get(format!("{}/graphql/sdl", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(sdl_text.contains("type Query"));
    assert!(sdl_text.contains("invokeMcpTool"));

    let gql_query_res: Value = client
        .post(format!("{}/graphql", base_url))
        .json(&json!({
            "query": "query ($sc: String) { mcpTools(scope: $sc, limit: 3) { name scope } }",
            "variables": { "sc": "compiler" }
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!gql_query_res["data"]["mcpTools"].as_array().unwrap().is_empty());

    let gql_mut_res: Value = client
        .post(format!("{}/graphql", base_url))
        .json(&json!({
            "query": "mutation { invokeMcpTool(name: \"semantic_memory_search\", input: { query: \"raft\", top_k: 2 }) { toolName isError pepDecision traceId } }"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        gql_mut_res["data"]["invokeMcpTool"]["toolName"],
        "semantic_memory_search"
    );

    let nl_synth: Value = client
        .post(format!("{}/api/v1/polyglot/nl-synthesize", base_url))
        .json(&json!({ "intent": "semantic code search AST vector", "top_k": 3 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!nl_synth["candidates"].as_array().unwrap().is_empty());

    // -------------------------------------------------------------------------
    // Section A & B: Healing Trigger, NPU Route, Incident Card HMAC, Oracle Bridge
    // -------------------------------------------------------------------------
    let heal_trigger: Value = client
        .post(format!("{}/api/v1/healing/trigger", base_url))
        .json(&json!({
            "repositoryUri": format!("file://{}", repo_root().display()),
            "targetCrate": "hgb-storage",
            "severityLevel": "CRITICAL",
            "autoCommit": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(heal_trigger["jobId"].as_str().unwrap().starts_with("heal-"));
    assert_eq!(heal_trigger["sqliteWalVerified"], true);
    assert!(heal_trigger["raftLogIndex"].as_u64().unwrap() >= 1);

    let npu_route: Value = client
        .post(format!("{}/api/v1/ai/npu-route", base_url))
        .json(&json!({
            "prompt": "optimize E0308 borrow checker AST tensor routing",
            "tensorContext": "crate=hgb-core"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(npu_route["mojoAccelerated"], true);
    assert_eq!(npu_route["compiledWithMojo"], true);
    assert_eq!(npu_route["embeddingDimensions"], 128);

    // Incident Card HMAC failure -> 401; valid HMAC -> 200; replay -> 401
    let card_bad = client
        .post(format!("{}/api/v1/incident-card/action", base_url))
        .header("X-Hagibis-Signature-256", "sha256=deadbeef")
        .json(&json!({
            "action": "heal",
            "crateName": "hgb-mesh",
            "nonce": "card-nonce-001",
            "timestamp": 1796039000u64
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(card_bad.status().as_u16(), 401);

    let canonical_card = "heal:hgb-mesh:card-nonce-001:1796039000";
    let card_hmac = state
        .power_platform
        .compute_approval_hmac(canonical_card.as_bytes())
        .unwrap();
    let card_ok: Value = client
        .post(format!("{}/api/v1/incident-card/action", base_url))
        .header("X-Hagibis-Signature-256", &card_hmac)
        .json(&json!({
            "action": "heal",
            "crateName": "hgb-mesh",
            "errorSig": "XDP ring buffer stall",
            "governorState": "OPEN",
            "operatorDirective": "Restart ring consumer cleanly",
            "nonce": "card-nonce-001",
            "timestamp": 1796039000u64
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(card_ok["hmacVerified"], true);
    assert_eq!(card_ok["adaptiveCardVersion"], "1.5");

    let card_replay = client
        .post(format!("{}/api/v1/incident-card/action", base_url))
        .header("X-Hagibis-Signature-256", &card_hmac)
        .json(&json!({
            "action": "heal",
            "crateName": "hgb-mesh",
            "nonce": "card-nonce-001",
            "timestamp": 1796039000u64
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(card_replay.status().as_u16(), 401);

    // Oracle Bridge VECTOR_SYNC & list GET
    let sync1: Value = client
        .post(format!("{}/api/v1/oracle-bridge", base_url))
        .json(&json!({
            "job_type": "VECTOR_SYNC",
            "payload": {
                "chunk_id": "9001",
                "crate_name": "hgb-storage",
                "file_path": "crates/hgb-storage/src/tiered_storage_eviction.rs",
                "embedding": vec![0.25f32; 16]
            }
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sync1["receipt"]["vector_sync_status"], "SYNCED_NEW");

    let jobs_list: Value = client
        .get(format!("{}/api/v1/oracle-bridge?limit=10", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(jobs_list["count"].as_u64().unwrap() >= 2);
}

#[tokio::test]
async fn test_part_abc_hardening_entra_ewma_zerocopy_live_http() {
    let temp = TempDir::new().unwrap();
    let ws = temp.path().join("ws");
    let rt = temp.path().join("rt");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&rt).unwrap();
    build_test_workspace(&ws);

    // Copy real Part A swagger connector & script refs into temp workspace
    let real_ws = repo_root();
    let dst_conn = ws.join("integrations/power_platform/connectors");
    fs::create_dir_all(&dst_conn).unwrap();
    fs::copy(
        real_ws.join("integrations/power_platform/connectors/hagibis_connector.swagger.json"),
        dst_conn.join("hagibis_connector.swagger.json"),
    )
    .unwrap();
    fs::create_dir_all(ws.join("scripts")).unwrap();
    fs::write(
        ws.join("scripts/autonomous-compiler-healer.sh"),
        "#!/usr/bin/env bash\necho ok\n",
    )
    .unwrap();
    fs::create_dir_all(ws.join("crates/hgb-core/src")).unwrap();
    fs::copy(
        real_ws.join("crates/hgb-core/Cargo.toml"),
        ws.join("crates/hgb-core/Cargo.toml"),
    )
    .unwrap();
    fs::write(
        ws.join("crates/hgb-core/src/lib.rs"),
        "pub fn demo_fn(x: i32) -> i32 { x + 1 }\n",
    )
    .unwrap();

    let mut pp_cfg = PowerPlatformConfig::from_workspace(&ws);
    pp_cfg.registry_path = rt.join("cb_registry.json");
    pp_cfg.patch_queue_dir = rt.join("pp_patches");
    pp_cfg.hmac_secret = "test-part-abc-entra-secret-2026".to_string();

    let power_platform = Arc::new(PowerPlatformControlPlane::with_config(&ws, pp_cfg));
    let oracle_bridge = Arc::new(
        OracleAutonomousBridge::new(rt.join(ORACLE_MIRROR_DB_FILENAME)).unwrap(),
    );
    oracle_bridge
        .upsert_ast_vector(&OracleAstVectorRecord::new(
            "tenant-prod",
            "hgb-core",
            "crates/hgb-core/src/lib.rs",
            Some("ewma_damping_heal".to_string()),
            Some("NPU tensor routing latency compaction AST pruning".to_string()),
            Some("E0308".to_string()),
            Some("let smoothed = ewma.update(raw);".to_string()),
            "- raw\n+ ewma.update(raw)",
            1.8,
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::new();

    // 1. Part A Swagger Connector specification
    let swagger: Value = client
        .get(format!("{}/api/v1/power-platform/connector.swagger.json", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(swagger["swagger"], "2.0");
    assert_eq!(swagger["securityDefinitions"]["oauth2_entra"]["type"], "oauth2");
    assert!(swagger["paths"].get("/api/v1/compile").is_some());

    // 2. Entra ID Bearer JWT validation (forged rejected 401; real HS256 JWT accepted 200)
    let bad_compile = client
        .post(format!("{}/api/v1/compile", base_url))
        .header("Authorization", "Bearer forged.jwt.token")
        .json(&json!({ "crateName": "hgb-core" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_compile.status().as_u16(), 401);

    let exp = (Utc::now().timestamp() as usize) + 3600;
    let jwt = sign_entra_jwt_hs256(
        &EntraTokenClaims {
            sub: "svc-power-automate".to_string(),
            tid: Some("tenant-entra-prod".to_string()),
            aud: Some("api://hagibis-control-plane".to_string()),
            iss: Some("https://login.microsoftonline.com/tenant-entra-prod/v2.0".to_string()),
            oid: None,
            upn: None,
            scp: Some("Hagibis.Compile.Execute Hagibis.Vector.Read".to_string()),
            roles: vec!["SRE.Operator".to_string()],
            exp,
            iat: Some(exp - 60),
        },
        "test-part-abc-entra-secret-2026",
    )
    .unwrap();

    let ok_compile: Value = client
        .post(format!("{}/api/v1/compile", base_url))
        .header("Authorization", format!("Bearer {}", jwt))
        .json(&json!({
            "crateName": "hgb-core",
            "branchRef": "refs/heads/main",
            "prNumber": 108,
            "isolatedMicrovm": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok_compile["auth"]["auth_method"], "entra_bearer_hs256");
    assert_eq!(ok_compile["workspace_crate_found"], true);

    // 3. Part A: /api/v1/vector/search + /api/v1/chaos/inject
    let vec_res: Value = client
        .post(format!("{}/api/v1/vector/search", base_url))
        .json(&json!({ "query": "ewma damping AST pruning", "top_k": 3 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!vec_res["oracle_23ai_matches"].as_array().unwrap().is_empty());

    let chaos_res: Value = client
        .post(format!("{}/api/v1/chaos/inject", base_url))
        .json(&json!({
            "targetComponent": "hgb-mesh",
            "faultMode": "latency_spike",
            "intensity": 0.40,
            "isolatedMicrovm": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chaos_res["invariant_preserved"], true);
    assert!(chaos_res.get("predictive_pid_decision").is_some());

    // 4. Part A Status Card Interactive Actions + Nonce Replay Defense
    for (idx, act) in ["trigger_self_healing", "purge_vector_cache", "run_chaos_simulation"]
        .iter()
        .enumerate()
    {
        let nonce = format!("sc-nonce-{}", idx);
        let resp: Value = client
            .post(format!("{}/api/v1/status-card/action", base_url))
            .header("Authorization", format!("Bearer {}", jwt))
            .json(&json!({
                "action": act,
                "targetCrate": "hgb-core",
                "vectorNamespace": "failing_ast_snapshots",
                "faultMode": "latency_spike",
                "nonce": nonce
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp["action"], *act);
        assert_eq!(resp["updated_status_card"]["version"], "1.5");
    }
    let replay_card = client
        .post(format!("{}/api/v1/status-card/action", base_url))
        .header("Authorization", format!("Bearer {}", jwt))
        .json(&json!({
            "action": "purge_vector_cache",
            "nonce": "sc-nonce-0"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_card.status().as_u16(), 401);

    // 5. Hardening Pillar 2: Predictive EWMA Hysteresis Damping (/api/v1/pid/predictive-evaluate)
    let jitter_eval: Value = client
        .post(format!("{}/api/v1/pid/predictive-evaluate", base_url))
        .json(&json!({
            "skillId": "chaos-jitter-test",
            "samples": [0.10, 0.72, 0.12, 0.68, 0.15],
            "timestampSecs": 100.0
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(jitter_eval["circuit_state"], "CLOSED");

    let ramp_eval: Value = client
        .post(format!("{}/api/v1/pid/predictive-evaluate", base_url))
        .json(&json!({
            "skillId": "chaos-ramp-test",
            "samples": [0.35, 0.48, 0.62, 0.76, 0.89, 0.96, 0.99],
            "timestampSecs": 200.0
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ramp_eval["latest_decision"]["exhaustion_predicted"], true);

    // 6. Hardening Pillar 3: Zero-Copy Canonical ABI <-> Mojo Tensor FFI (/api/v1/mojo/zero-copy-canonical)
    let zc_res: Value = client
        .post(format!("{}/api/v1/mojo/zero-copy-canonical", base_url))
        .json(&json!({
            "queryText": "zero-copy WASM Canonical ABI Mojo SIMD tensor routing E0308",
            "dim": 128
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(zc_res["has_zero_copy_canonical_ffi"], true);
    assert_eq!(zc_res["query_aligned_64"], true);
    assert_eq!(zc_res["cosine_receipt"]["executed_with_mojo"], true);
    assert_eq!(zc_res["cosine_receipt"]["intermediate_heap_copies"], 0);
    assert_eq!(zc_res["int8_eval_receipt"]["executed_with_mojo"], true);

    // 7. Part C: Predictive Enterprise Analytics & Cross-Platform Copilot Swarm
    let pred_res: Value = client
        .post(format!("{}/api/v1/enterprise/predictive-analytics", base_url))
        .header("Authorization", format!("Bearer {}", jwt))
        .json(&json!({
            "tenantId": "tenant-prod",
            "resourceSamples": [
                { "timestampUnixMs": 1000, "cpuUtilizationPct": 58.0, "memoryUsagePct": 68.0, "npuLatencyUs": 420.0, "queueDepth": 3 },
                { "timestampUnixMs": 2000, "cpuUtilizationPct": 72.0, "memoryUsagePct": 78.0, "npuLatencyUs": 680.0, "queueDepth": 7 },
                { "timestampUnixMs": 3000, "cpuUtilizationPct": 85.0, "memoryUsagePct": 86.5, "npuLatencyUs": 910.0, "queueDepth": 12 }
            ],
            "alpha": 0.35,
            "beta": 0.15,
            "exhaustionThreshold": 80.0
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pred_res["power_platform_ewma"]["recommend_ast_compaction"], true);
    assert_eq!(pred_res["oracle_23ai_prediction"]["exhaustion_predicted"], true);

    let swarm_res: Value = client
        .post(format!("{}/api/v1/enterprise/copilot-swarm", base_url))
        .header("Authorization", format!("Bearer {}", jwt))
        .json(&json!({
            "tenantId": "tenant-prod",
            "prompt": "Copilot, check the Hagibis NPU tensor routing latency and optimize AST compaction if memory exceeds 80%",
            "memoryUsagePct": 86.4,
            "cpuUtilizationPct": 78.0,
            "npuLatencyUs": 510.1,
            "targetFile": "crates/hgb-core/src/lib.rs",
            "oracleCorrelationId": "ords-corr-108"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(swarm_res["copilot_action_response"]["ast_compaction_triggered"], true);
    assert_eq!(swarm_res["teams_adaptive_card"]["version"], "1.5");
    assert!(!swarm_res["oracle_enterprise_report"]["similar_vectors"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_enterprise_control_plane_hardening_4pillars_live_http() {
    let temp = TempDir::new().expect("create temp dir");
    let (base_url, state) = spawn_live_control_plane(&temp).await;
    let client = reqwest::Client::new();

    // --------------------------------------------------------------------------
    // Pillar A: Lock-Free Mojo SIMD MPSC Telemetry Ring & Benchmark (0 drops)
    // --------------------------------------------------------------------------
    let metrics: Vec<f64> = (0..64).map(|i| 40.0 + (i as f64) * 0.5).collect();
    let ingest_res: Value = client
        .post(format!("{}/api/v1/telemetry/mpsc/ingest", base_url))
        .json(&json!({
            "producerId": 7,
            "metrics": metrics,
            "drain": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ingest_res["ingested_count"], 64);
    assert_eq!(ingest_res["drained_count"], 64);
    assert_eq!(ingest_res["executed_with_mojo"], true);
    assert_eq!(ingest_res["open_loop_health"]["total_dropped"], 0);

    let bench_res: Value = client
        .get(format!(
            "{}/api/v1/telemetry/mpsc/benchmark?producers=4&events=20000",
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
    assert_eq!(bench_res["total_events"], 20_000);
    assert_eq!(bench_res["total_dropped"], 0);
    assert_eq!(bench_res["executed_with_mojo"], true);
    assert!(bench_res["throughput_events_per_sec"].as_f64().unwrap() > 100_000.0);

    // --------------------------------------------------------------------------
    // Pillar B: Shared Memory Boundary Integrity & WIT Contract Enforcement
    // --------------------------------------------------------------------------
    let wit_ok_res: Value = client
        .post(format!("{}/api/v1/wasm/wit/validate-boundary", base_url))
        .json(&json!({
            "componentId": "comp-wit-verified",
            "interfaceName": "hagibis:shm/zero-copy-bridge",
            "methodName": "submit-tensor",
            "allowedInterfaces": ["hagibis:shm/zero-copy-bridge"],
            "allowedMethods": ["submit-tensor"],
            "accessMode": "read_write",
            "allocateBytes": 128,
            "payloadUtf8": "zero-copy-wit-canary-payload"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wit_ok_res["allowed"], true);
    assert_eq!(wit_ok_res["quarantined"], false);
    assert_eq!(wit_ok_res["live_canaries_verified"], 1);

    // Unauthorized method invocation -> 403 Forbidden
    let wit_method_resp = client
        .post(format!("{}/api/v1/wasm/wit/validate-boundary", base_url))
        .json(&json!({
            "componentId": "comp-wit-verified",
            "interfaceName": "hagibis:shm/zero-copy-bridge",
            "methodName": "escalate-privilege",
            "offset": wit_ok_res["payload_offset"],
            "len": 16
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(wit_method_resp.status(), reqwest::StatusCode::FORBIDDEN);
    let wit_method_json: Value = wit_method_resp.json().await.unwrap();
    assert_eq!(wit_method_json["allowed"], false);

    // Integer-overflow offset attack -> immediate 403 + component quarantine
    let wit_overflow_resp = client
        .post(format!("{}/api/v1/wasm/wit/validate-boundary", base_url))
        .json(&json!({
            "componentId": "comp-wit-overflow-attacker",
            "interfaceName": "hagibis:shm/zero-copy-bridge",
            "methodName": "submit-tensor",
            "allowedInterfaces": ["hagibis:shm/zero-copy-bridge"],
            "allowedMethods": ["submit-tensor"],
            "simulateAttack": "integer_overflow"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(wit_overflow_resp.status(), reqwest::StatusCode::FORBIDDEN);
    let wit_overflow_json: Value = wit_overflow_resp.json().await.unwrap();
    assert_eq!(wit_overflow_json["allowed"], false);
    assert_eq!(wit_overflow_json["quarantined"], true);
    assert!(!wit_overflow_json["audit_incidents"]
        .as_array()
        .unwrap()
        .is_empty());

    // --------------------------------------------------------------------------
    // Pillar C: Predictive MicroVM Warm Pool Status & Sub-ms Slot Execution
    // --------------------------------------------------------------------------
    let prewarm_status: Value = client
        .get(format!(
            "{}/api/v1/microvm/warm-pool/status?prewarm=true&profile=bash_seccomp_probe&count=2",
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
    assert!(prewarm_status["total_warm_slots"].as_u64().unwrap() >= 2);
    assert_eq!(
        prewarm_status["slots_by_profile"]["bash_seccomp_probe"],
        2
    );

    let warm_exec: Value = client
        .post(format!("{}/api/v1/microvm/warm-pool/execute", base_url))
        .json(&json!({
            "profile": "bash_seccomp_probe",
            "code": "echo \"WARM_HTTP_OK:${HGB_WARM_HIT}:${HGB_WARM_PROFILE}\"",
            "lang": "bash"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(warm_exec["checkout_receipt"]["warm_hit"], true);
    let checkout_us = warm_exec["checkout_receipt"]["checkout_latency_us"]
        .as_u64()
        .unwrap();
    assert!(
        checkout_us < 1_000,
        "Expected warm checkout < 1000 us, got {} us",
        checkout_us
    );
    assert_eq!(warm_exec["execution_report"]["exit_code"], 0);
    assert!(warm_exec["execution_report"]["stdout"]
        .as_str()
        .unwrap()
        .contains("WARM_HTTP_OK:1:bash_seccomp_probe"));
    assert_eq!(warm_exec["workspace_reclaimed"], true);

    // Record a real Markov graph transition (bash_seccomp_probe -> wasm_ast_component)
    let transition_exec: Value = client
        .post(format!("{}/api/v1/microvm/warm-pool/execute", base_url))
        .json(&json!({
            "profile": "wasm_ast_component",
            "prevProfile": "bash_seccomp_probe",
            "prewarmSlots": 1
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(transition_exec["checkout_receipt"]["warm_hit"], true);
    assert_eq!(transition_exec["workspace_reclaimed"], true);
    assert!(state.warm_pool.predictor().sqlite_edge_count().unwrap() >= 1);

    let post_status: Value = client
        .get(format!("{}/api/v1/microvm/warm-pool/status", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(post_status["warm_hits"].as_u64().unwrap() >= 2);
    assert!(post_status["sqlite_graph_edges"].as_u64().unwrap() >= 1);

    // --------------------------------------------------------------------------
    // Pillar D: Autonomous 85% Disk Hygiene Auto-Prune Telemetry (Dry-Run)
    // --------------------------------------------------------------------------
    let hygiene_res: Value = client
        .post(format!("{}/api/v1/storage/hygiene/auto-prune", base_url))
        .json(&json!({
            "dryRun": true,
            "thresholdPct": 85,
            "usageOverridePct": 91
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hygiene_res["dry_run"], true);
    assert_eq!(hygiene_res["report"]["auto_prune_threshold"], 85);
    assert_eq!(hygiene_res["report"]["auto_prune_85_triggered"], true);
    assert_eq!(hygiene_res["report"]["offload_script_invoked"], true);
}

#[tokio::test]
async fn test_level_up_industrial_engine_endpoints_and_cockpit_ws() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    let temp = TempDir::new().unwrap();
    let (base_url, state) = spawn_live_control_plane(&temp).await;
    let client = reqwest::Client::new();

    // 1. Upgrade 1 — Zero-Copy Columnar Canonical ABI SHM Pipeline & Benchmark
    let abi_res: Value = client
        .post(format!("{}/api/v1/abi/columnar-bench", base_url))
        .json(&json!({ "num_rows": 32, "iterations": 12 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(abi_res["borrowed_rows"], 4);
    assert!(abi_res["total_columnar_batches"].as_u64().unwrap() >= 1);
    assert_eq!(abi_res["benchmark"]["columnar_read_heap_alloc_bytes"], 0);
    assert!(abi_res["benchmark"]["speedup_ratio"].as_f64().unwrap() > 0.0);

    // 2. Upgrade 2 — Predictive Neural PID Governor (500ms GRU exhaustion forecast)
    let gov_res: Value = client
        .post(format!("{}/api/v1/governor/neural-predict", base_url))
        .json(&json!({
            "ast_token_velocity": 3600.0,
            "mem_alloc_trend_mb_s": 140.0,
            "queue_depth": 42.0,
            "cpu_load": 0.92,
            "p99_latency_ms": 220.0,
            "thermal_c": 78.0,
            "current_mem_mb": 7200.0,
            "mem_limit_mb": 8192.0,
            "setpoint_p99_ms": 100.0
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let exhaust_prob = gov_res["exhaustion_prob_500ms"].as_f64().unwrap();
    assert!((0.0..=1.0).contains(&exhaust_prob));
    assert!(gov_res["predicted_mem_mb_500ms"].as_f64().unwrap() > 0.0);
    let expected_mojo_gru = hgb_core::mojo_governor_bridge::MojoGovernorBridge::discover()
        .is_neural_accelerated();
    assert_eq!(gov_res["is_mojo_accelerated"], expected_mojo_gru);

    // 3. Upgrade 3 — Unified Ephemeral MicroVM & Wasmtime Pooling-Allocator Warm Pool
    let wp_before: Value = client
        .get(format!("{}/api/v1/microvm/warm-pool/unified", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wp_before["wasm_pooling_allocator_active"], true);

    let wasm_exec_res: Value = client
        .post(format!("{}/api/v1/microvm/warm-pool/wasm-exec", base_url))
        .json(&json!({
            "profile": "wasm_ast_component",
            "entrypoint": "bump_state",
            "args": [6],
            "recycle": true,
            "prewarm": 1
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wasm_exec_res["exit_code"], 6);
    assert_eq!(wasm_exec_res["recycled"], true);
    assert_eq!(wasm_exec_res["clean_zero_state_verified"], true);

    let wasm_reset_verify: Value = client
        .post(format!("{}/api/v1/microvm/warm-pool/wasm-exec", base_url))
        .json(&json!({
            "profile": "wasm_ast_component",
            "entrypoint": "read_state",
            "args": [],
            "recycle": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wasm_reset_verify["exit_code"], 0);
    assert_eq!(wasm_reset_verify["clean_zero_state_verified"], true);

    // 4. Feature 3 — Zero-Drop hgb-hot-wasm Component Hot-Swap + State Handoff + Rollback
    let hw_status: Value = client
        .get(format!("{}/api/v1/hot-wasm/status", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let adapters = hw_status["adapters"].as_array().unwrap();
    assert!(adapters.iter().any(|a| a["adapter_id"] == "auth_plugin" && a["active_generation"] == 1));

    let swap_res: Value = client
        .post(format!("{}/api/v1/hot-wasm/swap", base_url))
        .json(&json!({
            "adapter_id": "auth_plugin",
            "role": "plugin"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(swap_res["adapter_id"], "auth_plugin");
    assert_eq!(swap_res["previous_generation"], 1);
    assert_eq!(swap_res["active_generation"], 2);
    assert_eq!(swap_res["zero_dropped_requests"], true);
    assert_eq!(swap_res["health_check_passed"], true);

    let rb_res: Value = client
        .post(format!("{}/api/v1/hot-wasm/rollback", base_url))
        .json(&json!({ "adapter_id": "auth_plugin" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rb_res["adapter_id"], "auth_plugin");
    assert_eq!(rb_res["previous_generation"], 2);
    assert_eq!(rb_res["active_generation"], 1);
    assert_eq!(rb_res["zero_dropped_requests"], true);

    // 5. Upgrade 4 & Feature 1 — Distributed Vector-Cognitive Mesh & Signed Immunity Propagation
    let route_res: Value = client
        .post(format!("{}/api/v1/mesh/cognition/route", base_url))
        .json(&json!({
            "query": "E0308 mismatched types expected &str found String",
            "ast_context": "fn parse(val: String) -> &str { val.as_str() }",
            "target_component": "hgb-core",
            "top_k": 3,
            "seed_fix_summary": "Borrow String slice via .as_str() at callsite"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(route_res["selected_peer"], "hgbd-local-cognition");
    assert!(route_res["similarity_score"].as_f64().unwrap() > 0.0);

    let imm_res: Value = client
        .post(format!("{}/api/v1/mesh/immunity/propagate", base_url))
        .json(&json!({
            "target_component": "hgb-core",
            "fingerprint": "b3_e0308_borrow_mismatch",
            "failure_mode": "CompilationError",
            "rustflags_add": ["-Ccodegen-units=1"]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(imm_res["quorum_accepted"], true);
    assert_eq!(imm_res["local_patch_store_updated"], true);
    assert!(
        !state
            .cognition_mesh
            .lock()
            .await
            .immunity_store()
            .list_entries()
            .is_empty()
    );

    // 6. Feature 2 — Live Hardware PMU Sampling & Mojo NPU PGO/BOLT Feedback Loop
    let pmu_res: Value = client
        .get(format!("{}/api/v1/pgo-bolt/pmu-status", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!pmu_res["pmu_sample"]["pmu_source"].as_str().unwrap().is_empty());
    let has_hw_pmu = pmu_res["pmu_sample"]["has_hardware_pmu_counters"]
        .as_bool()
        .unwrap_or(false);
    let ipc_val = pmu_res["pmu_sample"]["ipc"].as_f64().unwrap();
    if has_hw_pmu {
        assert!(ipc_val > 0.0, "expected positive IPC when hardware PMU counters are active");
    } else {
        assert!(ipc_val >= 0.0, "expected non-negative IPC in fallback mode");
    }

    let pgo_trigger_res: Value = client
        .post(format!("{}/api/v1/pgo-bolt/trigger", base_url))
        .json(&json!({ "dry_run": true, "force": true }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let manifest_path = pgo_trigger_res["manifest_path"].as_str().unwrap();
    assert!(std::path::Path::new(manifest_path).exists());
    assert_eq!(pgo_trigger_res["invocation"]["dry_run"], true);
    assert_eq!(pgo_trigger_res["invocation"]["status"], "DRY_RUN_READY");

    // 7. Feature 4 — Unified 3D Cockpit Snapshot HTTP + Control + Live /ws/telemetry WebSocket
    let snap_res: Value = client
        .get(format!("{}/api/v1/cockpit/snapshot", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        snap_res["cognition_mesh"]["latest_route_target"],
        "hgbd-local-cognition"
    );
    assert!(
        snap_res["unified_warm_pool"]["active_wasm_adapters"]
            .as_array()
            .unwrap()
            .len()
            >= 3
    );

    let ctrl_res: Value = client
        .post(format!("{}/api/v1/cockpit/control", base_url))
        .json(&json!({
            "action": "trigger_pgo_bolt",
            "mode": "dry_run"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ctrl_res["ok"], true);
    assert_eq!(ctrl_res["executed_by"], "hgb_daemon_control_plane");

    let ws_router = Arc::clone(&state.telemetry_hub).router();
    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ws_listener, ws_router).await;
    });

    let ws_url = format!("ws://{}/ws/telemetry", ws_addr);
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

    // First message is initial TelemetryBroadcastPacket
    let first_msg = tokio::time::timeout(std::time::Duration::from_secs(5), ws_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let first_json: Value = match first_msg {
        WsMessage::Text(txt) => serde_json::from_str(&txt).unwrap(),
        other => panic!("Unexpected initial WS frame: {:?}", other),
    };
    assert!(first_json.get("neural_governor").is_some());
    assert!(first_json.get("pgo_bolt_pmu").is_some());

    // Send live inject_chaos command over WebSocket and verify daemon execution ack
    ws_stream
        .send(WsMessage::Text(
            json!({
                "action": "inject_chaos",
                "kind": "latency_spike",
                "intensity": 0.85
            })
            .to_string(),
        ))
        .await
        .unwrap();

    let mut ack_received: Option<Value> = None;
    for _ in 0..5 {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), ws_stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let WsMessage::Text(txt) = frame {
            let parsed: Value = serde_json::from_str(&txt).unwrap();
            if parsed.get("executed_by").is_some() {
                ack_received = Some(parsed);
                break;
            }
        }
    }
    let ack = ack_received.expect("Expected CockpitControlAck over /ws/telemetry");
    assert_eq!(ack["ok"], true);
    assert_eq!(ack["executed_by"], "hgb_daemon_control_plane");

    // Clean up ephemeral SHM segment created for this test
    let _ = std::fs::remove_file(&state.zero_copy_shm_server.descriptor().ring_path);
}

#[tokio::test]
async fn test_unified_cognitive_substrate_all_pillars_and_plugins_live_e2e() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    let temp = TempDir::new().unwrap();
    let (base_url, state) = spawn_live_control_plane(&temp).await;
    let ipc = Arc::new(
        hgb_daemon::zero_copy_ipc::ZeroCopyIpcTransport::new_or_default()
            .expect("zero copy transport"),
    );
    state.attach_zero_copy_transport(ipc);
    let client = reqwest::Client::new();

    // 1. PWA Cockpit UI routes mounted cleanly on EnterpriseControlPlane router
    let pwa_html = client
        .get(format!("{}/cockpit", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(pwa_html.contains("Hagibis"));
    assert!(pwa_html.contains("/ws/telemetry"));

    // 2. Lock-free SPSC/MPMC + SHM Mojo SPSC ring metrics
    let ring_res: Value = client
        .get(format!("{}/api/v1/telemetry/ring/metrics", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ring_res["mpmc_stats"].is_object());
    assert_eq!(ring_res["shm_mojo_spsc"]["processed_frames"], 1);

    // 3. Predictive PID Hysteresis + Online AR(4) Thermal/Memory ML Governor
    let hyst_res: Value = client
        .post(format!("{}/api/v1/governor/predictive-hysteresis", base_url))
        .json(&json!({
            "skill_id": "substrate-test-skill",
            "ast_token_velocity": 820.0,
            "mem_alloc_trend_mb_s": 14.0,
            "compile_error_rate": 0.12,
            "queue_depth": 18.0,
            "cpu_load": 0.72,
            "p99_latency_ms": 92.0,
            "thermal_c": 77.5,
            "memory_pressure_pct": 79.0
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(hyst_res["nlms_npu_decision"]["pred_fail_prob"].as_f64().is_some());
    assert!(hyst_res["pid_hysteresis"]["damping_gain"].as_f64().is_some());
    assert!(hyst_res["ar_thermal_memory_hysteresis"].is_object());

    // 4. Tiered Execution Scheduler (Wasmtime/Zig Kernel) & Canary Status
    let tier_res: Value = client
        .post(format!("{}/api/v1/execution/tiered", base_url))
        .json(&json!({
            "runtime": "wat",
            "source_code": "(module (func (export \"_start\") (result i32) (i32.const 42)))",
            "timeout_ms": 2000
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tier_res["tier_used"], "WasmtimeZigKernel");

    // Seed orchestrator script in temp workspace so canary status executes for real
    let real_ws = repo_root();
    if real_ws.join("scripts/microvm-orchestrator.sh").exists() {
        fs::create_dir_all(state.workspace_root.join("scripts")).unwrap();
        fs::copy(
            real_ws.join("scripts/microvm-orchestrator.sh"),
            state.workspace_root.join("scripts/microvm-orchestrator.sh"),
        )
        .unwrap();
        let canary_status: Value = client
            .get(format!("{}/api/v1/microvm/canary/status", base_url))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(canary_status.get("active_sha256").is_some());
    }

    // 5. Autonomous Intent-to-WIT Compiler + Hot-WASM Auto-Deploy + PGO feedback
    let wit_res: Value = client
        .post(format!("{}/api/v1/compiler/intent-to-wit", base_url))
        .json(&json!({
            "intent_text": "Create a deterministic thermal safety clamp gate",
            "component_name": "substrate-thermal-clamp",
            "namespace": "hagibis",
            "deploy_hot_wasm": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wit_res["component_name"], "substrate-thermal-clamp");
    assert!(wit_res["wasm_size_bytes"].as_u64().unwrap() > 8);
    assert_eq!(wit_res["smoke_test_result"]["i32"], 0);
    assert_eq!(wit_res["pgo_profile_recorded"], true);

    // 6. Distributed Vector Memory Fabric + PBFT + CRDT Sync
    let embed_128 = vec![1.0f32 / (128.0f32).sqrt(); 128];
    let vec_res: Value = client
        .post(format!("{}/api/v1/mesh/vectors/shard-sync", base_url))
        .json(&json!({
            "record_id": "vec-e2e-1",
            "text": "borrow checker E0382 fix via clone",
            "embedding": embed_128,
            "failure_trace": "error[E0382]: use of moved value"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(vec_res["local_vectors_count"], 1);

    let bft_http = client
        .post(format!("{}/api/v1/mesh/pbft/propose", base_url))
        .json(&json!({
            "goal": "Commit distributed patch workflow",
            "target_file": "crates/hgb-core/src/lib.rs"
        }))
        .send()
        .await
        .unwrap();
    let bft_status = bft_http.status();
    let bft_text = bft_http.text().await.unwrap();
    assert!(
        bft_status.is_success(),
        "PBFT propose failed ({}): {}",
        bft_status,
        bft_text
    );
    let bft_res: Value = serde_json::from_str(&bft_text).unwrap();
    assert_eq!(bft_res["verified_all_signatures"], true);

    let crdt_res: Value = client
        .post(format!("{}/api/v1/mesh/crdt/sync", base_url))
        .json(&json!({
            "vector_id": "crdt-vec-1",
            "embedding": [0.5, 0.5, 0.5, 0.5],
            "memory_key": "mem:e2e",
            "memory_content": "Consolidated context snapshot"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(crdt_res["live_vectors"].as_u64().unwrap() >= 1);
    assert!(crdt_res["live_memories"].as_u64().unwrap() >= 1);

    // 7. Plugins 1-4: Omniroute, Headroom, Playwright HTML+Browser Audit, Humanizer
    let omni_res: Value = client
        .post(format!("{}/api/v1/router/omniroute", base_url))
        .json(&json!({
            "prompt": "Secret AKIAIOSFODNN7EXAMPLE deploy config",
            "complexity": "code_patch"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(omni_res["decision"]["privacy_report"]["airgap_enforced"], true);

    let headroom_res: Value = client
        .post(format!("{}/api/v1/memory/headroom", base_url))
        .json(&json!({
            "max_context_tokens": 512,
            "thermal_c": 82.0,
            "memory_psi_pct": 85.0,
            "chunks": [
                { "id": "pin-1", "kind": "pinned", "content": "Never unwrap user input", "importance_score": 0.99, "turn_index": 1 },
                { "id": "chat-1", "kind": "conversation", "content": "Lots of filler output Lots of filler output Lots of filler output", "importance_score": 0.3, "turn_index": 2 }
            ]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(headroom_res["pressure_report"]["pressure_triggered"], true);

    let pw_res: Value = client
        .post(format!("{}/api/v1/browser/playwright-verify", base_url))
        .json(&json!({
            "url": format!("{}/cockpit", base_url),
            "html": "<html><body><button></button></body></html>",
            "auto_heal": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pw_res["html_audit_and_heal"]["was_healed"], true);

    let hum_res: Value = client
        .post(format!("{}/api/v1/humanizer/format", base_url))
        .json(&json!({
            "mode": "strip_cliches",
            "text": "Certainly! As an AI language model, utilize `cargo test` in conclusion."
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!hum_res["text"].as_str().unwrap().contains("As an AI language model"));

    // 8. Enterprise NL-MCP Bridges: Oracle PL/SQL (SQLi rejected + valid executed) & Power Automate
    state
        .oracle_bridge
        .record_telemetry_event(&hgb_storage::oracle_autonomous_bridge::OracleTelemetryEvent::new(
            "default",
            "node-e2e",
            "ORACLE_LATENCY_SPIKE",
            185.0,
            64.0,
            420.0,
            json!({ "source": "substrate_e2e" }),
        ))
        .unwrap();

    let sqli_status = client
        .post(format!("{}/api/v1/apex/nl-mcp-query", base_url))
        .json(&json!({ "nl_prompt": "high latency; DROP TABLE HGB_TELEMETRY_EVENTS" }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(sqli_status, reqwest::StatusCode::FORBIDDEN);

    let oracle_ok: Value = client
        .post(format!("{}/api/v1/apex/nl-mcp-query", base_url))
        .json(&json!({ "nl_prompt": "Show high latency spikes above 100ms" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(oracle_ok["status"], "ok");
    assert_eq!(oracle_ok["plan"]["parameterized"], true);
    assert!(oracle_ok["row_count"].as_u64().unwrap() >= 1);

    let pa_res: Value = client
        .post(format!("{}/api/v1/power-platform/mcp/trigger-workflow", base_url))
        .json(&json!({ "nl_prompt": "Rollback panicking MicroVM canary and notify Teams SRE" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!pa_res["hmac_signature"].as_str().unwrap().is_empty());

    // 9. WebSocket Override Persistence across collect_cockpit_packet() ticks
    let ws_url = format!("{}/ws/telemetry", base_url.replacen("http://", "ws://", 1));
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    let _ = ws.next().await.unwrap().unwrap();
    ws.send(WsMessage::Text(
        json!({
            "action": "governor_override",
            "circuit_state": "HALF_OPEN",
            "cpu_governor": "powersave"
        })
        .to_string(),
    ))
    .await
    .unwrap();
    let mut ack_received: Option<Value> = None;
    for _ in 0..8 {
        if let Ok(Some(Ok(WsMessage::Text(txt)))) =
            tokio::time::timeout(std::time::Duration::from_secs(3), ws.next()).await
        {
            if let Ok(parsed) = serde_json::from_str::<Value>(&txt) {
                if parsed.get("executed_by").is_some() {
                    ack_received = Some(parsed);
                    break;
                }
            }
        }
    }
    let ws_ack = ack_received.expect("Expected CockpitControlAck over /ws/telemetry");
    assert_eq!(ws_ack["ok"], true);

    let next_pkt = state.collect_cockpit_packet().await;
    assert_eq!(next_pkt.cpu_governor, "powersave");
    assert_eq!(next_pkt.cpu_governor_override.as_deref(), Some("powersave"));
    assert!(next_pkt.circuit_override_active);
    assert_eq!(next_pkt.intent_to_wit.last_component_name, "substrate-thermal-clamp");
    assert!(next_pkt.tiered_exec.wasm_executions >= 1);
    assert!(next_pkt.vector_fabric.local_vectors >= 1);
    assert!(next_pkt.bft_consensus.workflows_coexecuted >= 1);

    // 10. WASI 0.2 Component Model Canonical ABI Zero-Copy Dispatch
    let cabi_status: Value = client
        .get(format!("{}/api/v1/component-abi/status", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cabi_status["wit_package"], "hagibis:component-model@0.2.0");

    let cabi_res: Value = client
        .post(format!("{}/api/v1/component-abi/dispatch", base_url))
        .json(&json!({
            "query": [1.0, 0.0, 0.0, 0.0],
            "candidates": [
                0.0, 1.0, 0.0, 0.0,
                0.98, 0.02, 0.0, 0.0,
                0.0, 0.0, 1.0, 0.0
            ],
            "num_candidates": 3,
            "dim": 4,
            "metric": "cosine"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cabi_res["best_index"], 1);
    assert!(cabi_res["best_score"].as_f64().unwrap() > 0.99);

    // 11. Quantum-Resistant (ML-DSA-44 + Ed25519) & Ristretto255 ZK Equivalence Hot-Swap Gate
    let equiv_swap: Value = client
        .post(format!("{}/api/v1/autopoietic/pq-zk-attest-swap", base_url))
        .json(&json!({
            "adapter_id": "e2e-pq-zk-adapter",
            "original_source": "pub fn kernel_eval(x: i32) -> i32 { x * 2 + 1 }",
            "patched_source": "pub fn kernel_eval(v: i32) -> i32 { let doubled = v + v; doubled + 1 }",
            "original_wat": "(module (func (export \"hgb_health_check\") (result i32) (i32.const 0)))",
            "patched_wat": "(module (func (export \"hgb_health_check\") (result i32) (i32.sub (i32.const 5) (i32.const 5))))"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(equiv_swap["hot_swapped"], true);
    assert_eq!(equiv_swap["pq_algorithm"], "ML-DSA-44+Ed25519");

    let divergent_resp = client
        .post(format!("{}/api/v1/autopoietic/pq-zk-attest-swap", base_url))
        .json(&json!({
            "adapter_id": "e2e-pq-zk-adapter",
            "original_source": "pub fn kernel_eval(x: i32) -> i32 { x + 1 }",
            "patched_source": "pub fn kernel_eval(x: i32) -> i32 { x + 999 }",
            "original_wat": "(module (func (export \"hgb_health_check\") (result i32) (i32.const 0)))",
            "patched_wat": "(module (func (export \"hgb_health_check\") (result i32) (i32.const 1)))"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(divergent_resp.status(), reqwest::StatusCode::FORBIDDEN);

    // 12. RL-Trained Hybrid Neural-PID Governor + Preemptive Headroom Pruning
    let rl_res: Value = client
        .post(format!("{}/api/v1/governor/neural-pid-rl", base_url))
        .json(&json!({
            "thermal_c": 76.5,
            "dthermal_dt": 2.4,
            "mem_psi_pct": 74.0,
            "dmem_dt": 3.5,
            "cpu_load_pct": 82.0,
            "npu_freq_scale": 1.0,
            "token_pressure_ratio": 0.85,
            "error_rate": 0.08,
            "base_budget_tokens": 512,
            "chunks": [
                {
                    "id": "rl-c1",
                    "source_path": "src/main.rs",
                    "kind": "pinned",
                    "content": "fn critical_invariant() {}",
                    "importance_score": 0.99,
                    "turn_index": 1
                },
                {
                    "id": "rl-c2",
                    "source_path": "logs/old.txt",
                    "kind": "tool",
                    "content": "verbose stale diagnostic trace output repeating many redundant tokens over the context window",
                    "importance_score": 0.15,
                    "turn_index": 1
                }
            ]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let freq_scale = rl_res["rl_decision"]["target_npu_freq_scale"].as_f64().unwrap();
    assert!(freq_scale > 0.0 && freq_scale < 1.0);
    assert!(rl_res["rl_decision"]["preemptive_triggered"].as_bool().unwrap());

    // 13. Distributed Raft + Disk LanceDB Swarm Vector Consensus
    let raft_res: Value = client
        .post(format!("{}/api/v1/mesh/raft-lancedb/replicate", base_url))
        .json(&json!({
            "ast_pattern": "for_loop_invariant_hoist",
            "optimization_pass": "licm_simd_promote",
            "speedup_ratio": 2.15,
            "partition": "ast_opt",
            "compact_and_snapshot": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(raft_res["commit_receipt"]["log_index"].as_u64().unwrap() >= 1);
    assert!(raft_res["commit_receipt"]["lancedb_record_count"].as_u64().unwrap() >= 1);
    assert!(!raft_res["snapshot"]["bundle_blake3"].as_str().unwrap().is_empty());
    assert!(!raft_res["query_hits"].as_array().unwrap().is_empty());

    // 14. Ponytail Context Manestream: Align + Query Chronological AST Context
    let pony_align: Value = client
        .post(format!("{}/api/v1/memory/ponytail/align", base_url))
        .json(&json!({
            "session_id": "e2e-ponytail",
            "max_vectors": 4,
            "max_tokens": 512,
            "focus_query": "commit_slot E0596",
            "nodes": [
                {
                    "node_hash": "root-mod-1",
                    "strand_id": "architect",
                    "agent_role": "architect",
                    "lamport_ts": 1,
                    "ast_kind": "module",
                    "ast_summary": "hgb_storage engine module",
                    "token_estimate": 20
                },
                {
                    "node_hash": "patch-fn-2",
                    "parent_hash": "root-mod-1",
                    "strand_id": "patcher",
                    "agent_role": "coder",
                    "lamport_ts": 2,
                    "ast_kind": "fn",
                    "ast_summary": "Fix E0596 commit_slot write guard",
                    "token_estimate": 30
                }
            ]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pony_align["total_nodes"].as_u64().unwrap(), 2);
    assert!(pony_align["braid"]["alignment_receipt"]["structural_continuity_verified"]
        .as_bool()
        .unwrap());

    let pony_query: Value = client
        .post(format!("{}/api/v1/memory/ponytail/query", base_url))
        .json(&json!({ "query": "commit_slot write guard", "top_k": 3, "expand_ancestors": true }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!pony_query["result"]["hits"].as_array().unwrap().is_empty());

    // 15. Unslop AST & Code Sanitizer + Compact Vector Extraction
    let unslop_res: Value = client
        .post(format!("{}/api/v1/compiler/unslop", base_url))
        .json(&json!({
            "mode": "rust",
            "compact_ast_vector": true,
            "code": "Sure! Here's the Rust helper:\n```rust\n// Step 1: compute budget\n// TODO: implement\n// SAFETY: bounds checked by caller\npub fn check_ok(x: i32) -> i32 {\n    let _ = ();\n    x + 1\n}\n```\nLet me know if you need help!"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(unslop_res["report"]["ast_syntax_valid"].as_bool().unwrap());
    assert!(unslop_res["report"]["tokens_saved"].as_u64().unwrap() > 0);
    assert!(unslop_res["report"]["sanitized_code"]
        .as_str()
        .unwrap()
        .contains("SAFETY: bounds checked"));
    assert_eq!(unslop_res["ast_vector_dim"].as_u64().unwrap(), 128);

    // 16. Elephant Goldfish Tiered Episodic Memory: Record + Consolidate + Recall
    let gf_rec: Value = client
        .post(format!("{}/api/v1/memory/goldfish/record", base_url))
        .json(&json!({
            "kind": "compiler_error",
            "diagnostic_code": "E0382",
            "crate_name": "hgb-storage",
            "file_path": "src/ponytail.rs",
            "error_message": "borrow of moved value `strand_vec`",
            "patch_diff": "+ let cloned = strand_vec.clone();",
            "resolved": true,
            "consolidate": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gf_rec["stats"]["hot_len"].as_u64().unwrap(), 0);
    assert!(gf_rec["stats"]["elephant_distinct_fingerprints"].as_u64().unwrap() >= 1);

    let gf_recall: Value = client
        .post(format!("{}/api/v1/memory/goldfish/recall", base_url))
        .json(&json!({ "query": "E0382 borrow moved strand_vec", "top_k": 3 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!gf_recall["matches"].as_array().unwrap().is_empty());

    // 17. Agent Reach Distributed Contract-Net Peer Discovery & Dispatch
    let ar_peers: Value = client
        .get(format!("{}/api/v1/mesh/agent-reach/peers", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ar_peers["peer_count"].as_u64().unwrap() >= 1);

    let ar_disp: Value = client
        .post(format!("{}/api/v1/mesh/agent-reach/dispatch", base_url))
        .json(&json!({
            "tasks": [
                {
                    "task_kind": "CompilerHeal",
                    "target_crate": "hgb-compiler",
                    "source_payload": "pub fn ok(x: i32) -> i32 { x }",
                    "max_thermal_c": 85.0,
                    "min_free_ram_mb": 128
                },
                {
                    "task_kind": "ParallelTest",
                    "target_crate": "hgb-storage",
                    "source_payload": "unit_check=ponytail_goldfish",
                    "max_thermal_c": 85.0,
                    "min_free_ram_mb": 128
                }
            ]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ar_disp["outcomes"].as_array().unwrap().len(), 2);
    assert!(ar_disp["all_verified"].as_bool().unwrap());

    // ------------------------------------------------------------------------
    // Verify the 5 Industrial Edge-AI Enhancements via Live HTTP Routes
    // ------------------------------------------------------------------------

    // 1. Predictive Lookahead Neural Governor (500ms horizon)
    let lk_resp: Value = client
        .post(format!("{}/api/v1/governor/lookahead-500ms", base_url))
        .json(&json!({
            "mem_limit_mb": 2048.0,
            "train_steps": 4,
            "target_spike_500ms": 0.96,
            "samples": [
                { "cpu_load_pct": 52.0, "current_mem_mb": 1220.0, "mem_alloc_trend_mb_s": 140.0, "p99_latency_ms": 88.0, "queue_depth": 8.0, "thermal_c": 62.0, "error_rate": 0.01 },
                { "cpu_load_pct": 66.0, "current_mem_mb": 1460.0, "mem_alloc_trend_mb_s": 240.0, "p99_latency_ms": 128.0, "queue_depth": 14.0, "thermal_c": 68.0, "error_rate": 0.03 },
                { "cpu_load_pct": 81.0, "current_mem_mb": 1720.0, "mem_alloc_trend_mb_s": 340.0, "p99_latency_ms": 182.0, "queue_depth": 22.0, "thermal_c": 75.0, "error_rate": 0.07 },
                { "cpu_load_pct": 93.0, "current_mem_mb": 1920.0, "mem_alloc_trend_mb_s": 420.0, "p99_latency_ms": 238.0, "queue_depth": 29.0, "thermal_c": 81.0, "error_rate": 0.12 }
            ],
            "registered_tasks": [
                { "task_id": "core_wasm_runtime", "tier": null },
                { "task_id": "speculative_ast_indexer", "tier": "speculative_indexing" },
                { "task_id": "doc_harvest_worker", "tier": "doc_harvest" },
                { "task_id": "background_dream_compactor", "tier": "background_dream" }
            ]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(lk_resp["forecast"]["preemptive_shed_active"].as_bool().unwrap());
    assert!(lk_resp["forecast"]["spike_prob_500ms"].as_f64().unwrap() >= 0.35);
    assert!(lk_resp["execution_receipt"]["execution_seq"].as_u64().unwrap() >= 1);
    assert!(!lk_resp["execution_receipt"]["shed_task_ids"].as_array().unwrap().is_empty());
    let retained = lk_resp["execution_receipt"]["retained_task_ids"]
        .as_array()
        .unwrap();
    assert!(retained.iter().any(|v| v.as_str() == Some("core_wasm_runtime")));
    assert!(lk_resp["training_metrics"]["mse_after"].is_f64());

    // 2. Zero-Copy POSIX Shared Memory SPSC Ring for Wasm Component ABI
    let shm_status: Value = client
        .get(format!("{}/api/v1/wasm/cabi-shm-ring/status", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(shm_status["zero_copy_posix_shm"].as_bool().unwrap());
    assert_eq!(shm_status["ring_header"]["capacity_slots"].as_u64().unwrap(), 64);

    let shm_dispatch: Value = client
        .post(format!("{}/api/v1/wasm/cabi-shm-ring/dispatch", base_url))
        .json(&json!({
            "query": [1.0, 2.0, 3.0, 4.0],
            "vectors": [[0.5, 0.5, 0.5, 0.5]],
            "verify_adler32": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(shm_dispatch["zero_copy"].as_bool().unwrap());
    assert_eq!(shm_dispatch["enqueued_count"].as_u64().unwrap(), 2);
    assert_eq!(shm_dispatch["wasm_consumed_slots"].as_u64().unwrap(), 2);
    let wasm_energy = shm_dispatch["wasm_f32_dot_accumulator"].as_f64().unwrap();
    assert!(
        (wasm_energy - 31.0).abs() < 1e-3,
        "expected Wasm SHM energy 31.0, got {}",
        wasm_energy
    );

    // 3. Event-Driven HTTP/2 gRPC Raft Consensus Mesh Status
    let grpc_raft: Value = client
        .get(format!("{}/api/v1/mesh/grpc-raft/status", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(grpc_raft["protocol"].as_str().unwrap(), "http2_grpc_raft_p2p");
    let grpc_ep = grpc_raft["endpoint"].as_str().unwrap();
    assert!(grpc_ep.starts_with("127.0.0.1:") || grpc_ep.starts_with("http://"), "unexpected endpoint: {}", grpc_ep);
    assert_eq!(grpc_raft["role"].as_str().unwrap(), "Leader");
    assert!(grpc_raft["current_term"].as_u64().unwrap() >= 1);

    // 4. Automated Zero-Slop Self-Optimizing Compiler Cache Ingest
    let slop_rust = "Sure! Here is the Rust implementation you requested:\n\n```rust\npub fn add_nums(a: i32, b: i32) -> i32 {\n    let _ = ();\n    a + b\n}\n```\n\nLet me know if you need anything else!\n";
    let zs_first: Value = client
        .post(format!("{}/api/v1/compiler/zeroslop-ingest", base_url))
        .json(&json!({
            "dialect": "rust",
            "code": slop_rust,
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(zs_first["ingest_result"]["ast_syntax_valid"].as_bool().unwrap());
    let healed = zs_first["ingest_result"]["healed_code"].as_str().unwrap();
    assert!(healed.contains("pub fn add_nums"));
    assert!(!healed.contains("Sure! Here is"));
    assert!(!healed.contains("```"));
    assert!(!healed.contains("Let me know"));

    let zs_second: Value = client
        .post(format!("{}/api/v1/compiler/zeroslop-ingest", base_url))
        .json(&json!({
            "dialect": "rust",
            "code": slop_rust,
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(zs_second["ingest_result"]["cache_hit"].as_bool().unwrap());
    assert_eq!(
        zs_second["ingest_result"]["hit_kind"].as_str().unwrap(),
        "ExactContentAddressable"
    );
    assert!(zs_second["cache_telemetry"]["exact_cache_hits"].as_u64().unwrap() >= 1);

    // 5. Native Hardware-Aware Power Platform & Oracle APEX OTel Sinks
    let otel_status: Value = client
        .get(format!("{}/api/v1/integrations/otel-sinks/status", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(otel_status["latest_hardware"]["cpu_count"].as_u64().unwrap() >= 1);
    assert!(otel_status["latest_hardware"]["mem_total_mb"].as_f64().unwrap() > 0.0);

    // Start a real ephemeral Axum HTTP receiver to verify signed APEX ORDS + Power Automate delivery
    let sink_hits = Arc::new(tokio::sync::Mutex::new(Vec::<(String, bool, Value)>::new()));
    let receiver_secret = "control-plane-live-hmac-2026".to_string();
    let receiver_router = {
        use axum::body::Bytes;
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::post;
        use axum::{Json, Router};

        let hits_apex = Arc::clone(&sink_hits);
        let hits_pa = Arc::clone(&sink_hits);
        let sec_apex = receiver_secret.clone();
        let sec_pa = receiver_secret.clone();

        Router::new()
            .route(
                "/ords/hagibis/v1/otel/canary-events",
                post(move |headers: HeaderMap, body: Bytes| {
                    let hits = Arc::clone(&hits_apex);
                    let secret = sec_apex.clone();
                    async move {
                        let sig = headers
                            .get("x-hagibis-signature-256")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let ok = hgb_core::webhook_gateway::WebhookGateway::new(&secret)
                            .verify_signature(&body, sig);
                        let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        hits.lock().await.push(("apex_canary".to_string(), ok, parsed));
                        if ok {
                            (StatusCode::CREATED, Json(json!({ "status": "ingested" })))
                        } else {
                            (StatusCode::UNAUTHORIZED, Json(json!({ "error": "bad hmac" })))
                        }
                    }
                }),
            )
            .route(
                "/power-automate/webhook",
                post(move |headers: HeaderMap, body: Bytes| {
                    let hits = Arc::clone(&hits_pa);
                    let secret = sec_pa.clone();
                    async move {
                        let sig = headers
                            .get("x-hagibis-signature-256")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let ok = hgb_core::webhook_gateway::WebhookGateway::new(&secret)
                            .verify_signature(&body, sig);
                        let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        hits.lock().await.push(("power_automate".to_string(), ok, parsed));
                        if ok {
                            (StatusCode::ACCEPTED, Json(json!({ "accepted": true })))
                        } else {
                            (StatusCode::UNAUTHORIZED, Json(json!({ "error": "bad hmac" })))
                        }
                    }
                }),
            )
    };
    let sink_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_listener.local_addr().unwrap();
    let sink_handle = tokio::spawn(async move {
        let _ = axum::serve(sink_listener, receiver_router).await;
    });

    let emit_resp: Value = client
        .post(format!("{}/api/v1/integrations/otel-sinks/emit", base_url))
        .json(&json!({
            "kind": "canary_rollback",
            "vm_id": "microvm-canary-control-plane",
            "failed_sha256": "deadbeef12345678",
            "restored_sha256": "cafebabe87654321",
            "reason": "memory spike detected during canary smoke",
            "apex_ords_base_url": format!("http://{}/ords/hagibis/v1", sink_addr),
            "power_automate_webhook_url": format!("http://{}/power-automate/webhook", sink_addr),
            "hmac_secret": receiver_secret,
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(emit_resp["receipt"]["apex_report"]["delivered_events"].as_u64().unwrap(), 1);
    assert!(emit_resp["receipt"]["power_automate_report"]["delivered"].as_bool().unwrap());

    {
        let recorded = sink_hits.lock().await;
        assert_eq!(recorded.len(), 2);
        assert!(recorded.iter().all(|(_, ok, _)| *ok), "all HMAC signatures must verify");
    }

    let flush_resp: Value = client
        .post(format!("{}/api/v1/integrations/otel-sinks/flush", base_url))
        .json(&json!({ "max_items": 16 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(flush_resp["attempted"].as_u64().unwrap(), 0);
    assert_eq!(flush_resp["failed"].as_u64().unwrap(), 0);
    sink_handle.abort();

    let _ = std::fs::remove_file(&state.zero_copy_shm_server.descriptor().ring_path);
}

#[tokio::test]
async fn test_power_platform_oracle_apex_connector_and_federation_sync() {
    let temp = TempDir::new().unwrap();
    let (base_url, state) = spawn_live_control_plane(&temp).await;

    let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let conn_dir = state
        .workspace_root
        .join("integrations/power_platform/connectors");
    fs::create_dir_all(&conn_dir).unwrap();
    fs::copy(
        repo_root.join("integrations/power_platform/connectors/oracle_apex_ords_connector.swagger.json"),
        conn_dir.join("oracle_apex_ords_connector.swagger.json"),
    )
    .unwrap();
    fs::copy(
        repo_root.join("integrations/power_platform/connectors/oracle_apex_ords_openapi.yaml"),
        conn_dir.join("oracle_apex_ords_openapi.yaml"),
    )
    .unwrap();

    let client = reqwest::Client::new();

    // 1. Custom Connector Swagger 2.0 endpoint
    let swagger: Value = client
        .get(format!("{}/api/v1/power-platform/oracle-apex/swagger.json", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(swagger["swagger"], "2.0");
    assert!(swagger["paths"]["/v1/power-platform/events"]["post"]["operationId"]
        .as_str()
        .is_some());
    assert!(swagger["paths"]["/v1/power-platform/approvals"]["post"]["operationId"]
        .as_str()
        .is_some());

    // 2. Status readiness endpoint
    let status_doc: Value = client
        .get(format!("{}/api/v1/enterprise/power-apex/status", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status_doc["status"], "ready");
    assert_eq!(status_doc["oracle_apex_openapi_available"], true);
    assert_eq!(status_doc["oracle_apex_swagger_available"], true);

    // 3. Federated sync with HMAC + W3C traceparent continuity
    let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let parent_tp = format!("00-{}-00f067aa0ba902b7-01", trace_id);
    let body_bytes = serde_json::to_vec(&json!({
        "job_type": "TELEMETRY",
        "event_type": "power_apex_workflow_sync",
        "correlation_id": "corr-rust-fed-1",
        "payload": { "node": "hgb-edge-01", "latency_ms": 4.2 }
    }))
    .unwrap();

    let sig = state
        .power_platform
        .compute_approval_hmac(&body_bytes)
        .unwrap();

    let sync_resp: Value = client
        .post(format!("{}/api/v1/enterprise/power-apex/sync", base_url))
        .header("Content-Type", "application/json")
        .header("traceparent", &parent_tp)
        .header("X-Hagibis-Signature-256", &sig)
        .body(body_bytes)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(sync_resp["status"], "synced");
    assert_eq!(sync_resp["correlation_id"], "corr-rust-fed-1");
    let child_tp = sync_resp["traceparent"].as_str().unwrap();
    assert!(child_tp.starts_with(&format!("00-{}-", trace_id)));
    assert_ne!(child_tp, parent_tp);
    assert_eq!(sync_resp["adaptive_card"]["type"], "AdaptiveCard");

    let _ = std::fs::remove_file(&state.zero_copy_shm_server.descriptor().ring_path);
}
