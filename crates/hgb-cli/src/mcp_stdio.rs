//! Standardized MCP (`2024-11-05`) stdio transport for `hgb mcp serve`.
//!
//! Reads newline-delimited JSON-RPC 2.0 requests from stdin and dispatches them
//! to a live `hgbd` daemon HTTP `/mcp` endpoint when reachable (so external IDEs
//! such as Claude Desktop, VS Code, and Cursor inspect live daemon mesh, NPU,
//! LanceDB, and provenance state), falling back seamlessly in-process to
//! `StandardizedMcpServer::standalone` when no daemon is running.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use hgb_daemon::standardized_mcp_server::StandardizedMcpServer;

/// Parses a `host:port` target from `http://host:port/path` or `HGB_MCP_HTTP_URL`.
fn resolve_daemon_mcp_endpoint() -> Option<(String, String, String)> {
    if std::env::var("HGB_MCP_STANDALONE")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        return None;
    }
    let raw_url = std::env::var("HGB_MCP_HTTP_URL")
        .ok()
        .or_else(|| {
            std::env::var("HGB_CONTROL_PLANE_URL")
                .ok()
                .map(|b| format!("{}/mcp", b.trim_end_matches('/')))
        })
        .unwrap_or_else(|| "http://127.0.0.1:8083/mcp".to_string());

    let stripped = raw_url
        .strip_prefix("http://")
        .unwrap_or(raw_url.as_str());
    let (host_port, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/mcp"),
    };
    if host_port.is_empty() {
        return None;
    }
    Some((host_port.to_string(), path.to_string(), raw_url))
}

async fn try_forward_http_mcp(
    host_port: &str,
    path: &str,
    payload: &str,
) -> std::result::Result<Option<String>, String> {
    let connect_res =
        tokio::time::timeout(Duration::from_millis(250), TcpStream::connect(host_port))
            .await
            .map_err(|_| "connect timeout".to_string())?;
    let mut stream = connect_res.map_err(|e| e.to_string())?;

    let auth_header = hgb_daemon::mcp_sse_server::get_or_create_auth_token()
        .ok()
        .filter(|t| !t.trim().is_empty())
        .map(|t| format!("Authorization: Bearer {}\r\n", t.trim()))
        .unwrap_or_default();
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path,
        host_port,
        auth_header,
        payload.len(),
        payload
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut raw))
        .await
        .map_err(|_| "read timeout".to_string())?
        .map_err(|e| e.to_string())?;

    let raw_str = String::from_utf8(raw).map_err(|e| e.to_string())?;
    let Some((head, body)) = raw_str.split_once("\r\n\r\n") else {
        return Err("Malformed HTTP response from daemon MCP endpoint".to_string());
    };
    let status_line = head.lines().next().unwrap_or("");
    if status_line.contains("202") {
        let trimmed = body.trim();
        if trimmed == "{\"accepted\":true}" {
            return Ok(None);
        }
    }
    if !status_line.contains("200") && !status_line.contains("202") {
        return Err(format!("Daemon HTTP MCP returned '{}'", status_line));
    }

    let trimmed = body.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        // Re-serialize compactly on one line for strict stdio framing.
        let v: Value = serde_json::from_str(trimmed).map_err(|e| e.to_string())?;
        Ok(Some(v.to_string()))
    }
}

/// Runs the MCP JSON-RPC 2.0 loop over arbitrary async streams (stdin/stdout or test pipes).
pub async fn serve_mcp_streams<R, W>(
    reader: R,
    mut writer: W,
    workspace_root: PathBuf,
    daemon_http_endpoint: Option<(String, String)>,
) -> std::result::Result<(), Box<dyn std::error::Error>>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let local_server = StandardizedMcpServer::standalone(&workspace_root);
    let mut lines = reader.lines();

    while let Some(raw_line) = lines.next_line().await? {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let resp_opt = match &daemon_http_endpoint {
            Some((host_port, path)) => match try_forward_http_mcp(host_port, path, trimmed).await {
                Ok(resp) => resp,
                Err(_) => local_server.handle_jsonrpc_line(trimmed).await,
            },
            None => local_server.handle_jsonrpc_line(trimmed).await,
        };

        if let Some(resp_line) = resp_opt {
            writer.write_all(resp_line.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

/// Entrypoint invoked by `hgb mcp serve`.
pub async fn run_standardized_mcp_stdio(
    workspace_root: &Path,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let endpoint = resolve_daemon_mcp_endpoint().map(|(h, p, _)| (h, p));
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_mcp_streams(stdin, stdout, workspace_root.to_path_buf(), endpoint).await
}
