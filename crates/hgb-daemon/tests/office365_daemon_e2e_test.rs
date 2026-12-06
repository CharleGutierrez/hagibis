//! End-to-End Integration Test for Hagibis Microsoft Office 365 Daemon Routes,
//! MCP 2024-11-05 Tools/Resources, OTel Instrumentation, and Rust/WASM Cockpit Panel 5.

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::TempDir;

use hgb_autopoietic::enterprise_compliance_governor::{
    ComplianceGovernorConfig, EnterpriseComplianceGovernor,
};
use hgb_core::power_platform_bridge::{PowerPlatformConfig, PowerPlatformControlPlane};
use hgb_daemon::enterprise_control_plane::{
    create_enterprise_control_plane_router, EnterpriseControlPlane,
};
use hgb_mesh::ebpf_af_xdp_transport::{MicroVmXdpMeshRouter, UmemConfig};
use hgb_npu_router::mojo_accelerator_bridge::global_mojo_accelerator;
use hgb_storage::oracle_autonomous_bridge::{OracleAutonomousBridge, ORACLE_MIRROR_DB_FILENAME};

async fn spawn_test_daemon(temp: &TempDir) -> String {
    let ws = temp.path().join("ws");
    let rt = temp.path().join("rt");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&rt).unwrap();

    let power_platform = Arc::new(PowerPlatformControlPlane::with_config(
        &ws,
        PowerPlatformConfig::from_workspace(&ws),
    ));
    let oracle_bridge = Arc::new(
        OracleAutonomousBridge::new(rt.join(ORACLE_MIRROR_DB_FILENAME))
            .expect("init oracle bridge"),
    );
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

    let router = create_enterprise_control_plane_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{}", addr)
}

#[tokio::test]
async fn test_daemon_office365_http_mcp_otel_and_wasm_cockpit() {
    let temp = TempDir::new().unwrap();
    let base_url = spawn_test_daemon(&temp).await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();

    // 1. Office 365 Desktop protocol handoff (`/api/v1/office365/desktop-launch`)
    let launch_res: Value = client
        .post(format!("{}/api/v1/office365/desktop-launch", base_url))
        .json(&json!({
            "document_id": "board-deck-1",
            "app": "powerpoint",
            "target_uri_or_path": "https://tenant.sharepoint.com/sites/exec/BoardDeck.pptx",
            "mode": "edit_ofe",
            "dry_run": true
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
        launch_res["receipt"]["protocol_uri"],
        "ms-powerpoint:ofe|u|https://tenant.sharepoint.com/sites/exec/BoardDeck.pptx"
    );
    assert_eq!(launch_res["otel_span"]["operation"], "desktop_handoff");

    // 2. Office 365 Save (`/api/v1/office365/save`) -> LanceDB + Raft proposal + OTel span
    let save_res: Value = client
        .post(format!("{}/api/v1/office365/save", base_url))
        .json(&json!({
            "document_id": "board-deck-1",
            "app": "powerpoint",
            "surface": "web_office_js",
            "content": "Slide 1: Hagibis Unified Edge Architecture\nSlide 2: OTel KPIs",
            "author": "daemon-test"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(save_res["receipt"]["queued_offline"], false);
    assert_eq!(save_res["lance_record_count"], 1);
    assert_eq!(save_res["raft_vector_proposal"]["partition"], "office365_docs");

    // 3. Conflict resolution (`/api/v1/office365/resolve-conflict`)
    let conf_res: Value = client
        .post(format!("{}/api/v1/office365/resolve-conflict", base_url))
        .json(&json!({
            "document_id": "board-deck-1",
            "app": "powerpoint",
            "local_content": "Local budget addendum line",
            "remote_content": "Slide 1: Hagibis Unified Edge Architecture",
            "policy": "auto_merge_sections"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(conf_res["receipt"]["conflict_detected"], true);
    assert_eq!(conf_res["receipt"]["conflict_resolution"], "auto_merged_sections");

    // 4. MCP 2024-11-05 tools (`hgb_office365_sync` & `hgb_office365_desktop_launch`) + resource
    let mcp_sync: Value = client
        .post(format!("{}/mcp", base_url))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "hgb_office365_sync",
                "arguments": {
                    "document_id": "excel-kpi-2",
                    "app": "excel",
                    "content": "Metric,Value\np99_ms,4.8"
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
    assert_eq!(mcp_sync["result"]["isError"], false, "mcp={}", mcp_sync);

    let mcp_res: Value = client
        .post(format!("{}/mcp", base_url))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "resources/read",
            "params": { "uri": "hagibis://office365/status" }
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let res_text = mcp_res["result"]["contents"][0]["text"].as_str().unwrap_or("");
    let res_json: Value = serde_json::from_str(res_text).unwrap();
    assert_eq!(res_json["wit_validated"], true);
    assert!(res_json["total_saves"].as_u64().unwrap_or(0) >= 3);

    // 5. Cockpit WASM SSR (`/cockpit/render.html`) & `/cockpit/snapshot.json` include Panel 5
    let snap: Value = client
        .get(format!("{}/cockpit/snapshot.json", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap["office365"]["wit_validated"], true);

    let html = client
        .get(format!("{}/cockpit/render.html", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(html.contains("panel-office365"), "rendered HTML missing Panel 5");
    assert!(html.contains("Microsoft Office 365 Bridge"));
    assert!(html.contains("ms-powerpoint:ofe|u|"));

    // 6. Top 10 Open Source Office HTTP routes & MCP tool (`hgb_oss_office_process`)
    let oss_catalog: Value = client
        .get(format!("{}/api/v1/oss-office/catalog", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(oss_catalog["count"], 10);
    assert_eq!(oss_catalog["wit"]["package_name"], "hagibis:oss-office@0.2.0");

    let oss_load: Value = client
        .post(format!("{}/api/v1/oss-office/load", base_url))
        .json(&json!({
            "document_id": "oss-ethercalc-1",
            "software": "ethercalc",
            "filename": "metrics.sc",
            "source_format": "social_calc",
            "content": "version:1.5\ncell:A1:t:Service\ncell:B1:t:Latency\ncell:A2:t:hgbd\ncell:B2:v:2.4",
            "run_wasm_parser": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(oss_load["otel_span"]["status_ok"].as_bool().unwrap_or(false));

    let oss_stream: Value = client
        .post(format!("{}/api/v1/oss-office/stream-arrow", base_url))
        .json(&json!({
            "document": oss_load["document"],
            "chunk_rows": 4
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(oss_stream["frame_count"].as_u64().unwrap_or(0) >= 1);

    let oss_export: Value = client
        .post(format!("{}/api/v1/oss-office/export", base_url))
        .json(&json!({
            "document": oss_load["document"],
            "target_format": "csv"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(oss_export["text_preview"].as_str().unwrap_or("").contains("Service,Latency"));

    let mcp_oss: Value = client
        .post(format!("{}/mcp", base_url))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "hgb_oss_office_process",
                "arguments": {
                    "software": "logseq",
                    "document_id": "oss-logseq-2",
                    "filename": "journal.md",
                    "content": "owner:: architect\n- Unified Arrow pipeline\n- OTel instrumented",
                    "target_format": "html"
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
    assert_eq!(mcp_oss["result"]["isError"], false, "mcp_oss={}", mcp_oss);
}
