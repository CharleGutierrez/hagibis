//! Live HTTP/WASM/SSE/Privacy/Provenance/IPC End-to-End Integration Test
//! for Hagibis Unified Control Plane Cockpit, Standardized MCP 2024-11-05 Server,
//! Arrow/FlatBuffers IPC, Provenance Rollback, Predictive PGO, WASI Sandbox, and SMPC Privacy.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::TempDir;

use hgb_autopoietic::enterprise_compliance_governor::{
    ComplianceGovernorConfig, EnterpriseComplianceGovernor,
};
use hgb_core::power_platform_bridge::{PowerPlatformConfig, PowerPlatformControlPlane};
use hgb_daemon::cockpit_wasm_host::execute_cockpit_wasm_render;
use hgb_daemon::enterprise_control_plane::{
    create_enterprise_control_plane_router, EnterpriseControlPlane,
};
use hgb_daemon::standardized_mcp_server::MCP_PROTOCOL_VERSION;
use hgb_mesh::ebpf_af_xdp_transport::{MicroVmXdpMeshRouter, UmemConfig};
use hgb_npu_router::mojo_accelerator_bridge::global_mojo_accelerator;
use hgb_storage::oracle_autonomous_bridge::{OracleAutonomousBridge, ORACLE_MIRROR_DB_FILENAME};

async fn spawn_test_daemon(temp: &TempDir) -> String {
    let ws = temp.path().join("ws");
    let rt = temp.path().join("rt");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&rt).unwrap();
    fs::write(ws.join("BLUEPRINT.md"), "# Hagibis\nUnified Control Plane\n").unwrap();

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
async fn test_live_wasm_cockpit_standardized_mcp_and_substrate_routes() {
    let temp = TempDir::new().unwrap();
    let base_url = spawn_test_daemon(&temp).await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(25))
        .build()
        .unwrap();

    // 1. Unified Rust/WASM Cockpit UI + Binary + Live Snapshot + Server-Side Wasmtime Render
    let cockpit_html = client
        .get(format!("{}/cockpit", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(cockpit_html.contains("Hagibis"));
    assert!(cockpit_html.contains("/ws/telemetry"));
    assert!(cockpit_html.contains("/cockpit/hgb_cockpit.wasm"));
    assert!(cockpit_html.contains("WebAssembly.instantiateStreaming"));

    let legacy_html = client
        .get(format!("{}/cockpit/legacy", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(legacy_html.contains("Hagibis") && legacy_html.contains("/ws/telemetry"));

    let wasm_bytes = client
        .get(format!("{}/cockpit/hgb_cockpit.wasm", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert!(wasm_bytes.starts_with(b"\0asm"), "Must serve valid WASM magic header");
    assert!(wasm_bytes.len() > 4096);

    let snapshot: Value = client
        .get(format!("{}/cockpit/snapshot.json", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(snapshot["npu_router"]["npu_weight_pct"].as_f64().is_some());
    assert!(snapshot["canary_ledger"]["status"].is_string());
    assert!(snapshot["privacy_budget"]["dp_epsilon_budget"].as_f64().is_some());
    assert!(snapshot["forecast"]["spike_prob_500ms"].as_f64().is_some());

    let (wasm_ver, rendered_svg) =
        execute_cockpit_wasm_render(&serde_json::to_string(&snapshot).unwrap()).unwrap();
    assert!(wasm_ver >= 1);
    assert!(rendered_svg.contains("<svg"), "WASM Cockpit must render inline SVGs");

    let ssr_html = client
        .get(format!("{}/cockpit/render.html", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(ssr_html.contains("<svg"));

    // 2. Standardized MCP 2024-11-05 Server: Info, Initialize, Tools, Resources, Prompts, Tools Call
    let mcp_info: Value = client
        .get(format!("{}/mcp", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_info["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert!(mcp_info["ide_configs"]["claude_desktop"]["mcpServers"]["hagibis"]["command"].is_string());

    let init_resp: Value = client
        .post(format!("{}/mcp", base_url))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {}, "clientInfo": { "name": "test-ide", "version": "1.0" } }
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert!(init_resp["result"]["capabilities"]["resources"].is_object());

    let tools_list: Value = client
        .post(format!("{}/mcp", base_url))
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let tool_names: Vec<&str> = tools_list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for req_tool in [
        "hgb_orchestrator_dispatch",
        "hgb_npu_route",
        "hgb_lancedb_search",
        "hgb_lancedb_upsert",
        "hgb_self_heal",
        "hgb_provenance_rollback",
        "hgb_wasm_sandbox_exec",
    ] {
        assert!(tool_names.contains(&req_tool), "Missing MCP tool {}", req_tool);
    }

    // Call hgb_orchestrator_dispatch
    let orch_res: Value = client
        .post(format!("{}/mcp", base_url))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "hgb_orchestrator_dispatch",
                "arguments": { "task_id": "mcp-tier-1" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(orch_res["result"]["isError"], false, "orch={}", orch_res);

    // Call hgb_npu_route
    let npu_res: Value = client
        .post(format!("{}/mcp", base_url))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "hgb_npu_route",
                "arguments": { "target": "hgbd", "thermal_c": 83.5, "cpu_util": 0.92 }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(npu_res["result"]["isError"], false, "npu={}", npu_res);
    let npu_text = npu_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(npu_text.contains("defer_cooldown") || npu_text.contains("sha256_signature"));

    // Call hgb_lancedb_upsert then hgb_lancedb_search
    let upsert_res: Value = client
        .post(format!("{}/mcp", base_url))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "hgb_lancedb_upsert",
                "arguments": {
                    "path_id": "ast-opt-simd-kernel",
                    "ast_pattern": "for i in 0..n { acc += a[i] * b[i]; }",
                    "optimization_pass": "avx2_fma_unroll",
                    "speedup_ratio": 3.8
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(upsert_res["result"]["isError"], false, "upsert={}", upsert_res);

    let search_res: Value = client
        .post(format!("{}/mcp", base_url))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "hgb_lancedb_search",
                "arguments": { "query_text": "avx2_fma_unroll", "top_k": 3 }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(search_res["result"]["isError"], false, "search={}", search_res);
    let search_txt = search_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(search_txt.contains("ast-opt-simd-kernel"), "search_txt={}", search_txt);

    // Call hgb_self_heal (records Ed25519 + Merkle proof) -> hgb_provenance_rollback
    let heal_res: Value = client
        .post(format!("{}/mcp", base_url))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "hgb_self_heal",
                "arguments": {
                    "code": "// Sure! Here is your code:\npub fn fast_dot() -> i32 { 7 }\n",
                    "dialect": "rust",
                    "crate_name": "hgb-core",
                    "symbol_name": "fast_dot"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(heal_res["result"]["isError"], false, "heal={}", heal_res);

    let rb_res: Value = client
        .post(format!("{}/mcp", base_url))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "hgb_provenance_rollback",
                "arguments": { "simulate_regression": true }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rb_res["result"]["isError"], false, "rb={}", rb_res);

    // Call hgb_wasm_sandbox_exec (live Zig WASI kernel!)
    let wsb_res: Value = client
        .post(format!("{}/mcp", base_url))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "hgb_wasm_sandbox_exec",
                "arguments": { "tenant_id": "mcp-tenant-alpha", "input_text": "mcp-ping" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wsb_res["result"]["isError"], false, "wsb={}", wsb_res);
    assert!(wsb_res["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("eval:mcp-ping"));

    // Resources + Prompts over MCP
    let res_read: Value = client
        .post(format!("{}/mcp", base_url))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "resources/read",
            "params": { "uri": "hagibis://autopoietic/ledger" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(res_read["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("merkle_root"));

    let prompt_get: Value = client
        .post(format!("{}/mcp", base_url))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "prompts/get",
            "params": { "name": "diagnose_thermal_spike", "arguments": { "target": "hgbd" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(prompt_get["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap()
        .contains("hgbd"));

    // 3. Direct SSE (/mcp/sse) + /mcp/message roundtrip
    let mut sse_resp = client
        .get(format!("{}/mcp/sse", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let first_chunk = tokio::time::timeout(Duration::from_secs(5), sse_resp.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let first_text = String::from_utf8_lossy(&first_chunk);
    assert!(first_text.contains("event: endpoint"));
    let session_line = first_text
        .lines()
        .find(|l| l.starts_with("data:"))
        .expect("SSE endpoint data line");
    let msg_path = session_line.trim_start_matches("data:").trim();
    assert!(msg_path.contains("/mcp/message?sessionId="));

    let msg_resp: Value = client
        .post(format!("{}{}", base_url, msg_path))
        .json(&json!({ "jsonrpc": "2.0", "id": 99, "method": "ping" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(msg_resp["id"], 99);

    let next_chunk = tokio::time::timeout(Duration::from_secs(5), sse_resp.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let next_text = String::from_utf8_lossy(&next_chunk);
    assert!(next_text.contains("\"id\":99"), "SSE event chunk={}", next_text);

    // 4. Direct Substrate HTTP Endpoints for Enhancements #1..#7
    let ipc_res: Value = client
        .post(format!("{}/api/v1/ipc/arrow-flatbuffers", base_url))
        .json(&json!({
            "symbol_name": "test_daemon_ipc",
            "query": [1.0, 0.0, 0.0, 0.0],
            "vectors": [[1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0]]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ipc_res["arrow_ipc_bytes"].as_u64().unwrap() > 0);
    assert_eq!(ipc_res["verified_symbol"], "test_daemon_ipc");
    if Path::new("/home/toshiba/.cargo/bin/libhgb_mojo_arrow_ipc.so").exists() {
        assert_eq!(ipc_res["mojo_ffi_active"], true);
    }

    let prov_status: Value = client
        .get(format!("{}/api/v1/autopoietic/provenance/status", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(prov_status["transitions_count"].as_u64().unwrap() >= 1);

    let pgo_res: Value = client
        .post(format!("{}/api/v1/npu/predictive-pgo", base_url))
        .json(&json!({ "target": "hgbd", "thermal_c": 86.0, "cpu_util": 0.96, "mem_ratio": 0.90 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pgo_res["policy"]["build_intensity"], "defer_cooldown");

    let sandbox_res: Value = client
        .post(format!("{}/api/v1/wasm/multitenant-sandbox/exec", base_url))
        .json(&json!({
            "tenant_id": "enterprise-tenant-1",
            "input_text": "zero-trust-ok",
            "revoke_token_after": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sandbox_res["ok"], true);
    assert_eq!(sandbox_res["output_text"], "eval:zero-trust-ok");
    assert_eq!(sandbox_res["token_revoked"], true);

    let priv_round: Value = client
        .post(format!("{}/api/v1/mesh/privacy/round", base_url))
        .json(&json!({
            "participant_vectors": [
                [1.0, 2.0, 3.0],
                [2.0, 3.0, 4.0],
                [3.0, 4.0, 5.0],
                [4.0, 5.0, 6.0]
            ],
            "drop_last_participant": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(priv_round["active_participants"].as_array().unwrap().len(), 3);
    assert_eq!(priv_round["dropped_participants"][0], "mesh-node-3");
    assert!(priv_round["dp_epsilon_spent"].as_f64().unwrap() > 0.0);

    let priv_status: Value = client
        .get(format!("{}/api/v1/mesh/privacy/status", base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(priv_status["smpc_rounds_completed"], 1);
}
