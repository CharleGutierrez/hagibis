//! Integration test for standardized MCP (`2024-11-05`) stdio JSON-RPC pipe
//! (`hgb_cli::mcp_stdio::serve_mcp_streams`).

use std::io::Cursor;

use serde_json::{json, Value};
use tempfile::TempDir;

use hgb_cli::mcp_stdio::serve_mcp_streams;
use hgb_daemon::standardized_mcp_server::MCP_PROTOCOL_VERSION;

#[tokio::test]
async fn test_stdio_mcp_streams_initialize_list_resources_and_tools() {
    let temp = TempDir::new().unwrap();
    let requests = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "claude-desktop", "version": "1.0" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/list",
            "params": {}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "hgb_npu_route",
                "arguments": { "target": "hgb", "thermal_c": 52.0 }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "hgb_self_heal",
                "arguments": {
                    "code": "// Certainly! Here's the code:\npub fn clean() -> i32 { 1 }\n",
                    "dialect": "rust"
                }
            }
        }),
    ];

    let input_blob = requests
        .iter()
        .map(|v| format!("{}\n", v))
        .collect::<String>();
    let reader = tokio::io::BufReader::new(Cursor::new(input_blob.into_bytes()));
    let mut output_buf: Vec<u8> = Vec::new();

    serve_mcp_streams(reader, &mut output_buf, temp.path().to_path_buf(), None)
        .await
        .expect("serve_mcp_streams should succeed");

    let out_text = String::from_utf8(output_buf).unwrap();
    let lines: Vec<Value> = out_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    // notifications/initialized produces no response line, so 5 responses total.
    assert_eq!(lines.len(), 5, "Expected 5 JSON-RPC lines, got: {}", out_text);
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[0]["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

    assert_eq!(lines[1]["id"], 2);
    let tools = lines[1]["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "hgb_orchestrator_dispatch"));
    assert!(tools.iter().any(|t| t["name"] == "hgb_lancedb_search"));

    assert_eq!(lines[2]["id"], 3);
    let resources = lines[2]["result"]["resources"].as_array().unwrap();
    assert!(resources.iter().any(|r| r["uri"] == "hagibis://mesh/nodes"));

    assert_eq!(lines[3]["id"], 4);
    assert_eq!(lines[3]["result"]["isError"], false);

    assert_eq!(lines[4]["id"], 5);
    assert_eq!(lines[4]["result"]["isError"], false);
    assert!(lines[4]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("sanitized_code"));
}
