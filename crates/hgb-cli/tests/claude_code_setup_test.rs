//! Integration tests for Integration 5: Claude Code Setup & Conversational Diagnostic Bridge.

use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use hgb_cli::claude_code_setup::{
    format_diagnostic_reply_text, ClaudeCodeDiagnosticBridge, ClaudeCodeSetupConfig,
    ClaudeCodeSetupEngine, ConversationalDiagnosticSession, DiagnosticQueryIntent,
};
use hgb_cli::humanizer::HumanToneProfile;

#[test]
fn test_claude_code_setup_non_destructive_merge_and_discovery() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path();

    // Seed workspace structure discovered dynamically by ClaudeCodeSetupEngine
    std::fs::create_dir_all(ws.join("crates/hgb-demo/src")).unwrap();
    std::fs::write(
        ws.join("crates/hgb-demo/Cargo.toml"),
        "[package]\nname = \"hgb-demo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(ws.join("crates/hgb-demo/src/lib.rs"), "pub fn ping() {}\n").unwrap();
    std::fs::create_dir_all(ws.join("mojo/kernels")).unwrap();
    std::fs::write(ws.join("mojo/kernels/test_kernel.mojo"), "fn run() -> Int: return 1\n")
        .unwrap();
    std::fs::create_dir_all(ws.join("wit")).unwrap();
    std::fs::write(ws.join("wit/world.wit"), "package test:demo;\n").unwrap();

    // Pre-existing .mcp.json and CLAUDE.md user content must be preserved
    std::fs::write(
        ws.join(".mcp.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "customFlag": true,
            "mcpServers": {
                "external-tool": { "command": "node", "args": ["tool.js"] }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(ws.join("CLAUDE.md"), "# Team Preamble\nKeep custom invariants intact.\n")
        .unwrap();

    let cfg = ClaudeCodeSetupConfig {
        control_url: "http://127.0.0.1:18085".to_string(),
        mcp_url: "http://127.0.0.1:18083/mcp".to_string(),
        mcp_command: "hgb".to_string(),
    };
    let report = ClaudeCodeSetupEngine::setup_workspace(ws, &cfg).expect("setup_workspace");

    assert!(!report.mcp_json_created, "existing .mcp.json should be merged");
    assert!(report.settings_json_created, ".claude/settings.json should be created");
    assert!(!report.claude_md_created, "existing CLAUDE.md should preserve preamble and update managed section");
    assert!(report.discovered_crates.iter().any(|c| c.contains("hgb-demo")));
    assert!(report.discovered_mojo_files.iter().any(|f| f.ends_with("test_kernel.mojo")));
    assert!(report.discovered_wit_files.iter().any(|f| f.ends_with("world.wit")));

    let mcp_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report.mcp_json_path).unwrap()).unwrap();
    assert_eq!(mcp_json["customFlag"], serde_json::json!(true));
    assert_eq!(mcp_json["mcpServers"]["external-tool"]["command"], "node");
    assert_eq!(mcp_json["mcpServers"]["hagibis"]["command"], "hgb");
    assert_eq!(mcp_json["mcpServers"]["hagibis-sse"]["url"], "http://127.0.0.1:18083/mcp");

    let settings_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report.settings_json_path).unwrap()).unwrap();
    assert!(settings_json["permissions"]["allow"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str() == Some("mcp__hagibis__*")));

    let claude_md = std::fs::read_to_string(&report.claude_md_path).unwrap();
    assert!(claude_md.contains("# Team Preamble"));
    assert!(claude_md.contains("Keep custom invariants intact."));
    assert!(claude_md.contains("hgb-demo"));
    assert!(claude_md.contains("<!-- HAGIBIS:CLAUDE_MD:BEGIN -->"));

    // Idempotent second run must remain clean and preserve manual text
    let report2 = ClaudeCodeSetupEngine::setup_workspace(ws, &cfg).expect("second setup");
    assert!(!report2.mcp_json_created);
    assert!(!report2.settings_json_created);
    assert!(!report2.claude_md_created);
}

#[tokio::test]
async fn test_live_http_diagnostic_bridge_and_offline_compiler_translation() {
    let ws = tempfile::tempdir().expect("ws");
    std::fs::create_dir_all(ws.path().join("target/wasm32-wasip1/release")).unwrap();
    std::fs::write(
        ws.path().join("target/wasm32-wasip1/release/hgb_kernel.wasm"),
        b"\0asm\x01\x00\x00\x00",
    )
    .unwrap();

    // Real tokio TCP HTTP/1.1 telemetry server
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let keep_serving = Arc::new(tokio::sync::Notify::new());
    let server_task = tokio::spawn(async move {
        for _ in 0..32 {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");

                let body = match path {
                    "/api/v1/telemetry/ring/metrics" => serde_json::json!({
                        "shm_mojo_spsc": {
                            "processed_frames": 256,
                            "executed_with_mojo": true,
                            "latency_ns": 9400,
                            "write_index": 256,
                            "read_index": 256
                        },
                        "mpmc_stats": { "pushed": 500, "popped": 500, "depth": 0, "capacity": 1024, "full_drops": 0 }
                    }),
                    "/api/v1/governor/neural-pid-rl" => serde_json::json!({
                        "rl_decision": {
                            "thermal_c": 82.5,
                            "mem_psi_pct": 18.2,
                            "target_npu_freq_scale": 0.65,
                            "target_context_prune_ratio": 0.25,
                            "throttle_risk_prob": 0.74,
                            "preemptive_triggered": true,
                            "action_regime_label": "ThrottleNpuAndPrune"
                        }
                    }),
                    "/api/v1/component-abi/status" => serde_json::json!({
                        "wit_package": "hagibis:kernel@0.2.0",
                        "wit_interfaces": ["kernel-host", "memory-bus"],
                        "wit_world_exports": ["execute-plan"],
                        "mojo_component_abi_loaded": true
                    }),
                    "/api/v1/microvm/canary/status" => serde_json::json!({
                        "status": "healthy",
                        "active_sha256": "deadbeef1234",
                        "symlinks_intact": true,
                        "deploy_count": 3,
                        "rollback_count": 0
                    }),
                    _ => serde_json::json!({ "ok": true }),
                }
                .to_string();

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.flush().await;
            });
        }
    });
    drop(keep_serving);

    let bridge = ClaudeCodeDiagnosticBridge::new(format!("http://{}", addr));
    let mut session = ConversationalDiagnosticSession::new(bridge.clone(), ws.path())
        .with_profile(HumanToneProfile::Conversational);

    let reply_gov = session
        .ask("Why is Mojo governor throttling NPU right now?")
        .await;
    assert_eq!(reply_gov.intent, DiagnosticQueryIntent::NpuAndMojoGovernor);
    assert!(reply_gov.snapshot.control_plane_online);
    let formatted_gov = format_diagnostic_reply_text(&reply_gov);
    assert!(formatted_gov.contains("82.5") || reply_gov.telemetry_narrative.contains("82.5"));

    let raw_err = "error[E0382]: borrow of moved value: `router_cfg`\n  --> src/main.rs:42:9";
    let reply_err = session
        .ask_with_stderr(
            "Explain this rustc error and check WASM kernel",
            Some(raw_err),
        )
        .await;
    assert!(reply_err.compiler_guidance.is_some());
    assert!(reply_err.snapshot.local_workspace.wasm_kernel_artifact.is_some());
    assert_eq!(session.turns().len(), 2);

    // Offline bridge fallback when control plane is unreachable
    let offline_bridge = ClaudeCodeDiagnosticBridge::new("http://127.0.0.1:9");
    let offline_reply = offline_bridge
        .diagnose("check wasm kernel build", ws.path(), Some(raw_err), HumanToneProfile::Concise)
        .await;
    assert!(!offline_reply.snapshot.control_plane_online);
    assert!(offline_reply.compiler_guidance.is_some());

    server_task.abort();
}
