//! `hgb browser` — Control plane CLI for the Hagibis-Firefox BiDi/Marionette/MV3 bridge.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use colored::Colorize;
use hgb_core::blood_browser::{
    validate_output_artifact_path_in_jail, BloodBrowserDriver, BrowserBackendMode,
    SystemBloodBrowserDriver,
};
use hgb_core::path_jail::PathJail;
use hgb_core::WebBrowserEngine;

use crate::cli_types::BrowserSubcommand;

const EXTENSION_ID: &str = "hagibis-bridge@local.hagibis";
const SERVICE_NAME: &str = "hgb-firefox-bridge.service";
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

fn effective_uid_string() -> Option<String> {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut parts = rest.split_whitespace();
                let _real = parts.next();
                if let Some(eff) = parts.next().or(_real) {
                    return Some(eff.to_string());
                }
            }
        }
    }
    std::env::var("UID").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

pub fn resolve_bridge_socket_path() -> PathBuf {
    let uid = effective_uid_string().unwrap_or_else(|| "1000".to_string());
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed).join("hagibis/firefox_bridge.sock");
            if p.exists() {
                return p;
            }
        }
    }
    let shared = PathBuf::from(format!("/run/user/{uid}/hagibis/firefox_bridge.sock"));
    if shared.exists() {
        return shared;
    }
    let tmp = PathBuf::from(format!("/tmp/hagibis-firefox-bridge-{uid}/firefox_bridge.sock"));
    if tmp.exists() {
        return tmp;
    }
    shared
}

fn read_frame(stream: &mut UnixStream) -> Result<serde_json::Value, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("failed reading IPC frame header: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(format!("invalid IPC frame length: {len}"));
    }
    let mut body = vec![0u8; len];
    stream
        .read_exact(&mut body)
        .map_err(|e| format!("failed reading IPC frame body: {e}"))?;
    serde_json::from_slice(&body).map_err(|e| format!("invalid IPC JSON payload: {e}"))
}

fn write_frame(stream: &mut UnixStream, msg: &serde_json::Value) -> Result<(), String> {
    let raw = serde_json::to_vec(msg).map_err(|e| format!("failed encoding IPC JSON: {e}"))?;
    if raw.len() > MAX_FRAME_BYTES {
        return Err(format!("IPC message exceeds max size: {}", raw.len()));
    }
    let len = (raw.len() as u32).to_be_bytes();
    stream
        .write_all(&len)
        .map_err(|e| format!("failed writing IPC frame header: {e}"))?;
    stream
        .write_all(&raw)
        .map_err(|e| format!("failed writing IPC frame body: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("failed flushing IPC frame: {e}"))?;
    Ok(())
}

/// Publishes a command after subscribing to `firefox.ext.*`, returning `(ack, optional_correlated_reply)`.
pub fn unix_ipc_publish_and_wait(
    sock_path: &Path,
    request: &serde_json::Value,
    request_id: &str,
    timeout: Duration,
) -> Result<(serde_json::Value, Option<serde_json::Value>), String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("failed connecting to {}: {e}", sock_path.display()))?;
    stream.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;

    let hello = read_frame(&mut stream)?;
    if hello.get("type").and_then(|v| v.as_str()) != Some("hello") {
        return Err(format!("unexpected IPC handshake frame: {hello}"));
    }
    write_frame(
        &mut stream,
        &serde_json::json!({ "op": "subscribe", "topics": ["firefox.ext.*"] }),
    )?;
    let _sub_ack = read_frame(&mut stream)?;
    write_frame(&mut stream, request)?;
    let ack = read_frame(&mut stream)?;
    let delivered = ack.get("delivered").and_then(|v| v.as_u64()).unwrap_or(0);
    if delivered == 0 {
        return Ok((ack, None));
    }
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        match read_frame(&mut stream) {
            Ok(frame) => {
                if frame.get("type").and_then(|v| v.as_str()) == Some("event") {
                    let payload = frame.get("payload").unwrap_or(&serde_json::Value::Null);
                    if payload.get("request_id").and_then(|v| v.as_str()) == Some(request_id) {
                        return Ok((ack, Some(payload.clone())));
                    }
                }
            }
            Err(_) => break,
        }
    }
    Ok((ack, None))
}

/// Performs one synchronous framed roundtrip (`hello` -> request -> response) against `LocalIpcBus`.
pub fn unix_ipc_roundtrip(
    sock_path: &Path,
    request: &serde_json::Value,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("failed connecting to {}: {e}", sock_path.display()))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("failed setting read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("failed setting write timeout: {e}"))?;

    let hello = read_frame(&mut stream)?;
    if hello.get("type").and_then(|v| v.as_str()) != Some("hello") {
        return Err(format!("unexpected IPC handshake frame: {hello}"));
    }
    write_frame(&mut stream, request)?;
    read_frame(&mut stream)
}

fn service_is_active() -> bool {
    Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", SERVICE_NAME])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn native_host_manifest_paths() -> (Option<PathBuf>, Option<PathBuf>) {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let std_path = home
        .as_ref()
        .map(|h| h.join(".mozilla/native-messaging-hosts/hagibis_firefox_bridge.json"));
    let snap_path = home
        .as_ref()
        .map(|h| h.join("snap/firefox/common/.mozilla/native-messaging-hosts/hagibis_firefox_bridge.json"));
    (std_path, snap_path)
}

pub fn build_browser_status_report(sock_path: &Path) -> serde_json::Value {
    let ping_res = unix_ipc_roundtrip(
        sock_path,
        &serde_json::json!({ "op": "ping" }),
        Duration::from_secs(3),
    );
    let (connected, pong_ts_ms, ping_error) = match ping_res {
        Ok(val) if val.get("type").and_then(|v| v.as_str()) == Some("pong") => (
            true,
            val.get("ts_ms").and_then(|v| v.as_u64()),
            None,
        ),
        Ok(val) => (false, None, Some(format!("unexpected response: {val}"))),
        Err(e) => (false, None, Some(e)),
    };

    let (std_manifest, snap_manifest) = native_host_manifest_paths();
    let native_host_installed = std_manifest.as_ref().is_some_and(|p| p.is_file());
    let snap_host_installed = snap_manifest.as_ref().is_some_and(|p| p.is_file());

    let blood_status = SystemBloodBrowserDriver::new().detect();
    let backend_mode = BrowserBackendMode::from_env();

    serde_json::json!({
        "ok": true,
        "connected": connected,
        "socket_path": sock_path.display().to_string(),
        "service_name": SERVICE_NAME,
        "service_active": service_is_active(),
        "native_host_installed": native_host_installed,
        "snap_host_installed": snap_host_installed,
        "extension_id": EXTENSION_ID,
        "pong_ts_ms": pong_ts_ms,
        "error": ping_error,
        "browser_backend_mode": backend_mode.as_str(),
        "blood_browser": blood_status,
    })
}

pub fn build_blood_browser_status_report(driver: &dyn BloodBrowserDriver) -> serde_json::Value {
    let status = driver.detect();
    let mode = BrowserBackendMode::from_env();
    let mcp_config = SystemBloodBrowserDriver::mcp_config_json(status.binary_path.as_deref());
    let cdp_hint = SystemBloodBrowserDriver::cdp_serve_command_hint(status.binary_path.as_deref(), 9222);
    serde_json::json!({
        "ok": true,
        "backend_mode": mode.as_str(),
        "available": status.available,
        "binary_path": status.binary_path,
        "version": status.version,
        "cdp_supported": status.cdp_supported,
        "mcp_supported": status.mcp_supported,
        "tls_warning": status.tls_warning,
        "message": status.message,
        "cdp_serve_hint": cdp_hint,
        "mcp_config": mcp_config,
    })
}

fn resolve_hgb_root() -> PathBuf {
    if let Ok(r) = std::env::var("HGB_ROOT") {
        let p = PathBuf::from(r);
        if p.join("bridge/install_firefox_bridge.py").is_file() {
            return p;
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if cwd.join("bridge/install_firefox_bridge.py").is_file() {
            return cwd;
        }
    }
    PathBuf::from("/media/toshiba/Lexar/hagibis")
}

pub(crate) fn handle_browser_command(
    action: BrowserSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    let sock_path = resolve_bridge_socket_path();
    match action {
        BrowserSubcommand::Status { json } => {
            let report = build_browser_status_report(&sock_path);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let connected = report["connected"].as_bool().unwrap_or(false);
                let svc = report["service_active"].as_bool().unwrap_or(false);
                println!(
                    "Firefox Bridge: {} | service={} | native_host={} | snap_host={}",
                    if connected {
                        "CONNECTED".green().bold()
                    } else {
                        "OFFLINE".yellow().bold()
                    },
                    if svc { "active" } else { "inactive" },
                    report["native_host_installed"],
                    report["snap_host_installed"]
                );
                println!("Socket: {}", report["socket_path"].as_str().unwrap_or("--"));
                let bb_avail = report["blood_browser"]["available"].as_bool().unwrap_or(false);
                let bb_ver = report["blood_browser"]["version"].as_str().unwrap_or("not installed");
                println!(
                    "Blood Browser: {} (mode={} | {})",
                    if bb_avail {
                        "AVAILABLE".green().bold()
                    } else {
                        "ABSENT (HTTP fallback)".yellow().bold()
                    },
                    report["browser_backend_mode"].as_str().unwrap_or("auto"),
                    bb_ver
                );
            }
            Ok(())
        }
        BrowserSubcommand::Ping { json } => {
            let resp = unix_ipc_roundtrip(
                &sock_path,
                &serde_json::json!({ "op": "ping" }),
                Duration::from_secs(3),
            )
            .map_err(|e| format!("bridge ping failed: {e}"))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!(
                    "Bridge PONG: ts_ms={}",
                    resp.get("ts_ms").and_then(|v| v.as_u64()).unwrap_or(0)
                );
            }
            Ok(())
        }
        BrowserSubcommand::Install => {
            let script = resolve_hgb_root().join("bridge/install_firefox_bridge.py");
            let status = Command::new("python3")
                .env("PYTHONPYCACHEPREFIX", "/var/tmp/hagibis-builds/pycache")
                .arg(&script)
                .status()?;
            if !status.success() {
                return Err(format!("install_firefox_bridge.py exited with {status}").into());
            }
            Ok(())
        }
        BrowserSubcommand::Send {
            topic,
            payload,
            json,
        } => {
            let parsed_payload: serde_json::Value = serde_json::from_str(&payload)
                .map_err(|e| format!("invalid --payload JSON: {e}"))?;
            let req_id = format!(
                "cli-{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis()
            );
            let req = serde_json::json!({
                "op": "publish",
                "id": req_id,
                "topic": topic,
                "payload": parsed_payload,
            });
            let (ack, reply) = unix_ipc_publish_and_wait(&sock_path, &req, &req_id, Duration::from_secs(3))
                .map_err(|e| format!("bridge send failed: {e}"))?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ack": ack,
                        "reply": reply,
                    }))?
                );
            } else {
                println!(
                    "Published '{}' -> delivered={} (id={})",
                    topic,
                    ack.get("delivered").and_then(|v| v.as_u64()).unwrap_or(0),
                    req_id
                );
                if let Some(r) = reply {
                    println!("{}", serde_json::to_string_pretty(&r)?);
                }
            }
            Ok(())
        }
        BrowserSubcommand::Service { action } => {
            let status = Command::new("systemctl")
                .args(["--user", action.as_str(), SERVICE_NAME])
                .status()?;
            if !status.success() && action != "status" {
                return Err(format!("systemctl --user {action} {SERVICE_NAME} failed").into());
            }
            Ok(())
        }
        BrowserSubcommand::BloodStatus { json } => {
            let report = build_blood_browser_status_report(&SystemBloodBrowserDriver::new());
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let avail = report["available"].as_bool().unwrap_or(false);
                println!("{}", "🩸 Blood Browser Headless Backend".cyan().bold());
                println!(
                    "  • Status:    {}",
                    if avail {
                        "AVAILABLE".green().bold()
                    } else {
                        "NOT INSTALLED (fallback: reqwest HTTP)".yellow().bold()
                    }
                );
                println!("  • Mode:      {} (HGB_BROWSER_BACKEND)", report["backend_mode"].as_str().unwrap_or("auto"));
                println!("  • Binary:    {}", report["binary_path"].as_str().unwrap_or("--"));
                println!("  • Version:   {}", report["version"].as_str().unwrap_or("--"));
                println!("  • CDP hint:  {}", report["cdp_serve_hint"].as_str().unwrap_or("--"));
                println!("  • Notice:    {}", report["tls_warning"].as_str().unwrap_or("--").yellow());
                println!(
                    "  • MCP JSON:  {}",
                    serde_json::to_string(&report["mcp_config"]).unwrap_or_default()
                );
            }
            Ok(())
        }
        BrowserSubcommand::Fetch {
            url,
            backend,
            max_tokens,
            json,
        } => {
            let mode = BrowserBackendMode::parse(&backend)
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            let engine = WebBrowserEngine::new().with_backend_mode(mode);
            let page = engine
                .browse_url_sync(&url, max_tokens)
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&page)?);
            } else {
                println!("# {}", page.title);
                println!("URL: {} | status={} | tokens={}\n", page.url, page.status_code, page.token_count);
                println!("{}", page.markdown);
            }
            Ok(())
        }
        BrowserSubcommand::Screenshot {
            url,
            out,
            timeout_secs,
            json,
        } => {
            let cwd = std::env::current_dir()?;
            let jail = PathJail::new(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            let safe_out = validate_output_artifact_path_in_jail(&jail, &out, "png")
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            let driver = SystemBloodBrowserDriver::new();
            let saved = driver
                .screenshot_url(&url, &safe_out, Duration::from_secs(timeout_secs))
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "url": url,
                        "output_path": saved.display().to_string(),
                        "backend": "blood-browser",
                    }))?
                );
            } else {
                println!("{} Screenshot saved to {}", "✔".green().bold(), saved.display());
            }
            Ok(())
        }
        BrowserSubcommand::Pdf {
            url,
            out,
            timeout_secs,
            json,
        } => {
            let cwd = std::env::current_dir()?;
            let jail = PathJail::new(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            let safe_out = validate_output_artifact_path_in_jail(&jail, &out, "pdf")
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            let driver = SystemBloodBrowserDriver::new();
            let saved = driver
                .pdf_url(&url, &safe_out, Duration::from_secs(timeout_secs))
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "url": url,
                        "output_path": saved.display().to_string(),
                        "backend": "blood-browser",
                    }))?
                );
            } else {
                println!("{} PDF saved to {}", "✔".green().bold(), saved.display());
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;

    fn spawn_mock_ipc_bus(sock_path: PathBuf) -> thread::JoinHandle<()> {
        let listener = UnixListener::bind(&sock_path).expect("bind mock unix socket");
        thread::spawn(move || {
            for conn in listener.incoming().take(2) {
                let Ok(mut stream) = conn else { continue };
                let _ = write_frame(
                    &mut stream,
                    &serde_json::json!({ "type": "hello", "peer_id": "unix-mock", "transport": "unix" }),
                );
                let Ok(req) = read_frame(&mut stream) else { continue };
                let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
                if op == "ping" {
                    let _ = write_frame(
                        &mut stream,
                        &serde_json::json!({ "type": "pong", "ts_ms": 1700000000123u64 }),
                    );
                } else if op == "publish" {
                    let _ = write_frame(
                        &mut stream,
                        &serde_json::json!({
                            "type": "ack",
                            "id": req.get("id").cloned().unwrap_or(serde_json::Value::Null),
                            "delivered": 1
                        }),
                    );
                }
            }
        })
    }

    #[test]
    fn test_unix_ipc_ping_and_publish_roundtrip() {
        let td = std::env::temp_dir().join(format!("hgb-browser-cli-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&td);
        std::fs::create_dir_all(&td).expect("mkdir temp dir");
        let sock = td.join("firefox_bridge.sock");
        let handle = spawn_mock_ipc_bus(sock.clone());

        let report = build_browser_status_report(&sock);
        assert_eq!(report["ok"], true);
        assert_eq!(report["connected"], true);
        assert_eq!(report["extension_id"], EXTENSION_ID);
        assert_eq!(report["pong_ts_ms"], 1700000000123u64);

        let ack = unix_ipc_roundtrip(
            &sock,
            &serde_json::json!({
                "op": "publish",
                "id": "cli-42",
                "topic": "firefox.cmd.tab_list",
                "payload": {}
            }),
            Duration::from_secs(2),
        )
        .expect("publish ack");
        assert_eq!(ack["type"], "ack");
        assert_eq!(ack["id"], "cli-42");
        assert_eq!(ack["delivered"], 1);

        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&td);
    }

    #[test]
    fn test_cli_parse_blood_browser_subcommands_and_status_json() {
        use clap::Parser;
        use crate::cli_types::{Cli, Commands};

        let parse_on_big_stack = |args: Vec<&'static str>| {
            std::thread::Builder::new()
                .stack_size(32 * 1024 * 1024)
                .spawn(move || Cli::try_parse_from(args))
                .expect("spawn parser thread")
                .join()
                .expect("join parser thread")
        };

        let c_status = parse_on_big_stack(vec!["hgb", "browser", "blood-status", "--json"]).expect("blood-status");
        assert!(matches!(c_status.command, Some(Commands::Browser { action: BrowserSubcommand::BloodStatus { json: true } })));

        let c_fetch = parse_on_big_stack(vec!["hgb", "browser", "fetch", "https://example.com", "--backend", "auto", "--max-tokens", "800", "--json"]).expect("fetch");
        assert!(matches!(c_fetch.command, Some(Commands::Browser { action: BrowserSubcommand::Fetch { max_tokens: 800, json: true, .. } })));

        let c_shot = parse_on_big_stack(vec!["hgb", "browser", "screenshot", "https://example.com", "out.png", "--json"]).expect("screenshot");
        assert!(matches!(c_shot.command, Some(Commands::Browser { action: BrowserSubcommand::Screenshot { json: true, .. } })));

        let c_pdf = parse_on_big_stack(vec!["hgb", "browser", "pdf", "https://example.com", "out.pdf"]).expect("pdf");
        assert!(matches!(c_pdf.command, Some(Commands::Browser { action: BrowserSubcommand::Pdf { .. } })));

        // Existing subcommands remain backwards-compatible
        let c_legacy = parse_on_big_stack(vec!["hgb", "browser", "status", "--json"]).expect("legacy status");
        assert!(matches!(c_legacy.command, Some(Commands::Browser { action: BrowserSubcommand::Status { json: true } })));

        let mock = hgb_core::MockBloodBrowserDriver::unavailable();
        let rep = build_blood_browser_status_report(&mock);
        assert_eq!(rep["ok"], true);
        assert_eq!(rep["available"], false);
        assert!(rep["tls_warning"].as_str().unwrap_or("").contains("pre-alpha"));
        assert_eq!(rep["mcp_config"]["mcpServers"]["blood-browser"]["args"][0], "mcp");
    }
}
