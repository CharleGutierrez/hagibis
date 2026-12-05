//! # Plugin 1: Real Headless Chrome CDP / Playwright Visual Web Agent & PWA Auto-Healer
//!
//! Autonomous browser visual verification and self-healing engine driving real Chromium/Google Chrome
//! over the Chrome DevTools Protocol (CDP) WebSocket (`tokio-tungstenite`):
//! 1. Discovers real host Chromium/Chrome binaries (`/usr/bin/google-chrome`, `google-chrome-stable`,
//!    `chromium`, `chromium-browser`) or wraps launch inside a configured Firecracker/jail runner.
//! 2. Launches headless Chrome (`--headless=new --remote-debugging-port=0 --user-data-dir=<temp>`)
//!    with strict `Drop` + async shutdown cleanup of child processes and temporary profile dirs.
//! 3. Polls `/json/version` and `/json` via `reqwest` to acquire the page `webSocketDebuggerUrl`
//!    and drives `Page.enable`, `Runtime.enable`, `DOM.enable`, `Log.enable`,
//!    `Emulation.setDeviceMetricsOverride`, `Page.navigate`, `Runtime.evaluate`, and
//!    `Page.captureScreenshot` (decoding and verifying real `\x89PNG\r\n\x1a\n` PNG payloads).
//! 4. Performs deterministic non-destructive HTML/CSS self-healing via `audit_and_heal_pwa_html`
//!    for missing viewport meta, mobile breakpoints, button `aria-label`s, `?token=` URL leaks,
//!    PWA manifest links, and fixed-width horizontal overflow rules.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::{oneshot, Mutex};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

use hgb_core::error::{HgbError, Result};

/// Default CDP command/navigation timeout in milliseconds
pub const DEFAULT_CDP_TIMEOUT_MS: u64 = 20_000;

/// Standard 8-byte PNG file signature
pub const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Execution mode for spawning headless Chromium/Chrome
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum BrowserLaunchMode {
    /// Launch host Chromium/Chrome binary directly with `--headless=new`
    DirectHeadlessChrome,
    /// Wrap headless browser launch inside a Firecracker/jailer microVM runner
    FirecrackerMicroVmWrapper,
}

impl Default for BrowserLaunchMode {
    fn default() -> Self {
        Self::DirectHeadlessChrome
    }
}

/// Responsive device emulation presets passed to CDP `Emulation.setDeviceMetricsOverride`
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ViewportPreset {
    Desktop1280x800,
    Tablet768x1024,
    Mobile375x812,
}

impl ViewportPreset {
    pub fn width(self) -> u32 {
        match self {
            Self::Desktop1280x800 => 1280,
            Self::Tablet768x1024 => 768,
            Self::Mobile375x812 => 375,
        }
    }

    pub fn height(self) -> u32 {
        match self {
            Self::Desktop1280x800 => 800,
            Self::Tablet768x1024 => 1024,
            Self::Mobile375x812 => 812,
        }
    }

    pub fn device_scale_factor(self) -> f64 {
        match self {
            Self::Desktop1280x800 => 1.0,
            Self::Tablet768x1024 | Self::Mobile375x812 => 2.0,
        }
    }

    pub fn is_mobile(self) -> bool {
        matches!(self, Self::Tablet768x1024 | Self::Mobile375x812)
    }

    pub fn has_touch(self) -> bool {
        self.is_mobile()
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Desktop1280x800 => "desktop_1280x800",
            Self::Tablet768x1024 => "tablet_768x1024",
            Self::Mobile375x812 => "mobile_375x812",
        }
    }
}

/// Configuration for `PlaywrightVisualAgent`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaywrightAgentConfig {
    pub launch_mode: BrowserLaunchMode,
    pub browser_binary: Option<PathBuf>,
    pub firecracker_wrapper_bin: Option<PathBuf>,
    pub firecracker_config_path: Option<PathBuf>,
    pub screenshot_output_dir: Option<PathBuf>,
    pub timeout_ms: u64,
    pub settle_delay_ms: u64,
    pub ignore_certificate_errors: bool,
}

impl Default for PlaywrightAgentConfig {
    fn default() -> Self {
        Self {
            launch_mode: BrowserLaunchMode::DirectHeadlessChrome,
            browser_binary: None,
            firecracker_wrapper_bin: None,
            firecracker_config_path: None,
            screenshot_output_dir: None,
            timeout_ms: DEFAULT_CDP_TIMEOUT_MS,
            settle_delay_ms: 350,
            ignore_certificate_errors: false,
        }
    }
}

/// Resolved command-line plan for launching Chrome directly or inside Firecracker wrapper
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserLaunchCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub launch_mode: BrowserLaunchMode,
    pub inner_browser_binary: PathBuf,
    pub user_data_dir: PathBuf,
}

/// Accessibility violation found on a visible interactive DOM element
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessibilityViolation {
    pub selector: String,
    pub reason: String,
}

/// Comprehensive real-browser DOM, accessibility, telemetry, and screenshot audit report
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisualDomAuditReport {
    pub url: String,
    pub launch_mode: BrowserLaunchMode,
    pub browser_binary: String,
    pub viewport: ViewportPreset,
    pub inner_width: u32,
    pub inner_height: u32,
    pub scroll_width: u32,
    pub horizontal_overflow_px: i32,
    pub has_horizontal_overflow: bool,
    pub overflowing_selectors: Vec<String>,
    pub has_viewport_meta: bool,
    pub viewport_meta_content: Option<String>,
    pub has_manifest_link: bool,
    pub manifest_href: Option<String>,
    pub has_cockpit_3d_canvas: bool,
    pub cockpit_3d_canvas_rendered: bool,
    pub has_cockpit_ts_canvas: bool,
    pub cockpit_ts_canvas_rendered: bool,
    pub total_interactive_elements: usize,
    pub explicit_aria_label_count: usize,
    pub buttons_missing_aria_label: Vec<String>,
    pub accessibility_violations: Vec<AccessibilityViolation>,
    pub console_errors: Vec<String>,
    pub js_exceptions: Vec<String>,
    pub url_token_scrubbed: bool,
    pub document_title: String,
    pub ready_state: String,
    pub screenshot_png_len: usize,
    pub screenshot_png_magic_valid: bool,
    pub screenshot_path: Option<PathBuf>,
    #[serde(skip)]
    pub screenshot_png_bytes: Vec<u8>,
    pub passed: bool,
    pub duration_ms: u64,
}

impl VisualDomAuditReport {
    /// Verify Cockpit-specific 3D & time-series canvases rendered alongside zero UX/JS defects
    pub fn assert_cockpit_hud_healthy(&self) -> Result<()> {
        if !self.passed {
            return Err(HgbError::Verification(format!(
                "Visual audit failed for {} at {}: overflow={}px, a11y_violations={}, console_errors={}, js_exceptions={}, token_scrubbed={}, png_valid={}",
                self.url,
                self.viewport.label(),
                self.horizontal_overflow_px,
                self.accessibility_violations.len(),
                self.console_errors.len(),
                self.js_exceptions.len(),
                self.url_token_scrubbed,
                self.screenshot_png_magic_valid
            )));
        }
        if !self.has_cockpit_3d_canvas || !self.cockpit_3d_canvas_rendered {
            return Err(HgbError::Verification(
                "Missing or zero-sized #cockpit-3d-canvas in rendered DOM".to_string(),
            ));
        }
        if !self.has_cockpit_ts_canvas || !self.cockpit_ts_canvas_rendered {
            return Err(HgbError::Verification(
                "Missing or zero-sized #cockpit-ts-canvas in rendered DOM".to_string(),
            ));
        }
        Ok(())
    }
}

/// Patch applied by `audit_and_heal_pwa_html`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PwaHealPatch {
    pub kind: String,
    pub description: String,
    pub applied: bool,
}

/// Result of deterministic HTML/CSS PWA self-healing
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PwaSelfHealResult {
    pub url: String,
    pub regressions_detected: Vec<String>,
    pub patches_applied: Vec<PwaHealPatch>,
    pub healed_html: String,
    pub was_healed: bool,
    pub remaining_regressions: Vec<String>,
    pub passed_after_heal: bool,
}

/// RAII guard ensuring the headless Chrome process is killed and temp user-data-dir is deleted
struct BrowserProcessGuard {
    child: Option<Child>,
    profile_dir: Option<tempfile::TempDir>,
}

impl BrowserProcessGuard {
    fn new(child: Child, profile_dir: tempfile::TempDir) -> Self {
        Self {
            child: Some(child),
            profile_dir: Some(profile_dir),
        }
    }

    async fn shutdown(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        }
        // Drop temp profile dir only after browser process exits
        let _ = self.profile_dir.take();
    }
}

impl Drop for BrowserProcessGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            for _ in 0..10 {
                if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let _ = self.profile_dir.take();
    }
}

struct CdpClient {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
    console_errors: Vec<String>,
    js_exceptions: Vec<String>,
    timeout: Duration,
}

impl CdpClient {
    async fn connect(ws_url: &str, timeout: Duration) -> Result<Self> {
        let (ws, _) = tokio::time::timeout(timeout, connect_async(ws_url))
            .await
            .map_err(|_| HgbError::Network(format!("Timed out connecting to CDP {}", ws_url)))?
            .map_err(|e| HgbError::Network(format!("CDP WebSocket handshake failed: {}", e)))?;

        Ok(Self {
            ws,
            next_id: 1,
            console_errors: Vec::new(),
            js_exceptions: Vec::new(),
            timeout,
        })
    }

    async fn send_command(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;

        let payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });

        tokio::time::timeout(self.timeout, self.ws.send(WsMessage::Text(payload.to_string())))
            .await
            .map_err(|_| HgbError::Network(format!("Timed out sending CDP command {}", method)))?
            .map_err(|e| HgbError::Network(format!("Failed sending CDP command {}: {}", method, e)))?;

        let deadline = Instant::now() + self.timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(HgbError::Network(format!(
                    "Timed out waiting for CDP response to {} (id={})",
                    method, id
                )));
            }
            let remaining = deadline - now;
            let frame = tokio::time::timeout(remaining, self.ws.next())
                .await
                .map_err(|_| {
                    HgbError::Network(format!("Timed out awaiting CDP frame for {}", method))
                })?;

            match frame {
                Some(Ok(WsMessage::Text(txt))) => {
                    let v: Value = serde_json::from_str(&txt).map_err(|e| {
                        HgbError::Serialization(format!("Invalid CDP JSON frame: {}", e))
                    })?;

                    if v.get("id").and_then(|x| x.as_u64()) == Some(id) {
                        if let Some(err) = v.get("error") {
                            return Err(HgbError::Execution(format!(
                                "CDP command '{}' returned error: {}",
                                method, err
                            )));
                        }
                        return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                    }

                    if let Some(ev_method) = v.get("method").and_then(|m| m.as_str()) {
                        self.record_cdp_event(ev_method, v.get("params"));
                    }
                }
                Some(Ok(WsMessage::Ping(p))) => {
                    let _ = self.ws.send(WsMessage::Pong(p)).await;
                }
                Some(Ok(WsMessage::Close(_))) | None => {
                    return Err(HgbError::Network(format!(
                        "CDP WebSocket closed before response to {}",
                        method
                    )));
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => {
                    return Err(HgbError::Network(format!("CDP WebSocket error: {}", e)));
                }
            }
        }
    }

    async fn drain_events(&mut self, window_ms: u64) {
        let deadline = Instant::now() + Duration::from_millis(window_ms);
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let rem = deadline - now;
            match tokio::time::timeout(rem, self.ws.next()).await {
                Ok(Some(Ok(WsMessage::Text(txt)))) => {
                    if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                        if let Some(ev_method) = v.get("method").and_then(|m| m.as_str()) {
                            self.record_cdp_event(ev_method, v.get("params"));
                        }
                    }
                }
                Ok(Some(Ok(WsMessage::Ping(p)))) => {
                    let _ = self.ws.send(WsMessage::Pong(p)).await;
                }
                _ => break,
            }
        }
    }

    fn record_cdp_event(&mut self, method: &str, params: Option<&Value>) {
        let Some(p) = params else {
            return;
        };

        match method {
            "Runtime.exceptionThrown" => {
                let details = p.get("exceptionDetails").unwrap_or(&Value::Null);
                let text = details
                    .get("exception")
                    .and_then(|e| e.get("description"))
                    .and_then(|d| d.as_str())
                    .or_else(|| details.get("text").and_then(|t| t.as_str()))
                    .unwrap_or("Uncaught runtime exception");
                self.js_exceptions.push(text.to_string());
            }
            "Runtime.consoleAPICalled" => {
                if p.get("type").and_then(|t| t.as_str()) == Some("error") {
                    let args_text = p
                        .get("args")
                        .and_then(|a| a.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|item| {
                                    item.get("value")
                                        .and_then(|v| {
                                            v.as_str().map(str::to_string).or_else(|| Some(v.to_string()))
                                        })
                                        .or_else(|| {
                                            item.get("description")
                                                .and_then(|d| d.as_str())
                                                .map(str::to_string)
                                        })
                                })
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_default();
                    let msg = if args_text.is_empty() {
                        "console.error()".to_string()
                    } else {
                        args_text
                    };
                    self.console_errors.push(msg);
                }
            }
            "Log.entryAdded" => {
                if let Some(entry) = p.get("entry") {
                    if entry.get("level").and_then(|l| l.as_str()) == Some("error") {
                        let text = entry
                            .get("text")
                            .and_then(|t| t.as_str())
                            .unwrap_or("Browser log error");
                        let source = entry.get("url").and_then(|u| u.as_str()).unwrap_or("");
                        if source.is_empty() {
                            self.console_errors.push(text.to_string());
                        } else {
                            self.console_errors.push(format!("{} ({})", text, source));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    async fn evaluate_value(&mut self, expression: &str, await_promise: bool) -> Result<Value> {
        let res = self
            .send_command(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": await_promise,
                }),
            )
            .await?;

        if let Some(ex) = res.get("exceptionDetails") {
            let desc = ex
                .get("exception")
                .and_then(|e| e.get("description"))
                .and_then(|d| d.as_str())
                .or_else(|| ex.get("text").and_then(|t| t.as_str()))
                .unwrap_or("Runtime.evaluate exception");
            self.js_exceptions.push(desc.to_string());
            return Err(HgbError::Execution(format!(
                "CDP Runtime.evaluate threw exception: {}",
                desc
            )));
        }

        Ok(res
            .get("result")
            .and_then(|r| r.get("value"))
            .cloned()
            .unwrap_or(Value::Null))
    }

    async fn set_viewport(&mut self, preset: ViewportPreset) -> Result<()> {
        self.send_command(
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": preset.width(),
                "height": preset.height(),
                "deviceScaleFactor": preset.device_scale_factor(),
                "mobile": preset.is_mobile(),
                "screenWidth": preset.width(),
                "screenHeight": preset.height(),
            }),
        )
        .await?;

        let _ = self
            .send_command(
                "Emulation.setTouchEmulationEnabled",
                json!({ "enabled": preset.has_touch() }),
            )
            .await;
        Ok(())
    }

    async fn capture_png(&mut self) -> Result<Vec<u8>> {
        let res = self
            .send_command(
                "Page.captureScreenshot",
                json!({
                    "format": "png",
                    "fromSurface": true,
                }),
            )
            .await?;

        let b64 = res
            .get("data")
            .and_then(|d| d.as_str())
            .ok_or_else(|| HgbError::Execution("CDP Page.captureScreenshot missing base64 data".into()))?;

        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| HgbError::Serialization(format!("Invalid screenshot base64: {}", e)))?;

        if bytes.len() < PNG_MAGIC.len() || &bytes[..PNG_MAGIC.len()] != PNG_MAGIC {
            return Err(HgbError::Verification(
                "Captured screenshot did not begin with valid PNG signature".into(),
            ));
        }
        Ok(bytes)
    }

    async fn close(mut self) {
        let _ = self.ws.close(None).await;
    }
}

/// Autonomous Headless Chrome CDP / Playwright-compatible Visual Verification & Self-Healing Agent
#[derive(Debug, Clone)]
pub struct PlaywrightVisualAgent {
    config: PlaywrightAgentConfig,
}

impl Default for PlaywrightVisualAgent {
    fn default() -> Self {
        Self::new(PlaywrightAgentConfig::default())
    }
}

impl PlaywrightVisualAgent {
    pub fn new(config: PlaywrightAgentConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &PlaywrightAgentConfig {
        &self.config
    }

    /// Discover a real Chromium or Google Chrome executable whose target exists on disk
    pub fn discover_browser_binary() -> Option<PathBuf> {
        for env_key in ["HGB_CHROME_BIN", "CHROME_BIN"] {
            if let Some(val) = std::env::var_os(env_key) {
                let path = PathBuf::from(val);
                if path.exists() && path.is_file() {
                    return Some(path);
                }
            }
        }

        const KNOWN_PATHS: &[&str] = &[
            "/usr/bin/google-chrome",
            "/usr/bin/google-chrome-stable",
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/opt/google/chrome/google-chrome",
            "/snap/bin/chromium",
        ];
        for p in KNOWN_PATHS {
            let path = PathBuf::from(p);
            if path.exists() && path.is_file() {
                return Some(path);
            }
        }

        const CANDIDATE_NAMES: &[&str] = &[
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
        ];
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                for name in CANDIDATE_NAMES {
                    let candidate = dir.join(name);
                    if candidate.exists() && candidate.is_file() {
                        return Some(candidate);
                    }
                }
            }
        }

        None
    }

    /// Return whether a real Chromium/Chrome binary is resolvable for this agent
    pub fn is_browser_available(&self) -> bool {
        self.resolve_browser_binary().is_ok()
    }

    fn resolve_browser_binary(&self) -> Result<PathBuf> {
        if let Some(ref explicit) = self.config.browser_binary {
            if explicit.exists() && explicit.is_file() {
                return Ok(explicit.clone());
            }
            return Err(HgbError::NotFound(format!(
                "Configured browser_binary '{}' does not exist",
                explicit.display()
            )));
        }

        Self::discover_browser_binary().ok_or_else(|| {
            HgbError::NotFound(
                "No Chrome/Chromium binary found (checked /usr/bin/google-chrome, chromium, HGB_CHROME_BIN, PATH)"
                    .to_string(),
            )
        })
    }

    fn find_executable_in_path(names: &[&str]) -> Option<PathBuf> {
        let path_var = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path_var) {
            for name in names {
                let candidate = dir.join(name);
                if candidate.exists() && candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    }

    /// Build the exact command-line invocation for `DirectHeadlessChrome` or `FirecrackerMicroVmWrapper`
    pub fn build_browser_command_preview(
        &self,
        user_data_dir: &Path,
    ) -> Result<BrowserLaunchCommand> {
        let chrome_bin = self.resolve_browser_binary()?;
        let mut chrome_args = vec![
            "--headless=new".to_string(),
            "--disable-gpu".to_string(),
            "--no-sandbox".to_string(),
            "--disable-dev-shm-usage".to_string(),
            "--remote-debugging-port=0".to_string(),
            "--remote-allow-origins=*".to_string(),
            format!("--user-data-dir={}", user_data_dir.display()),
            "--no-first-run".to_string(),
            "--no-default-browser-check".to_string(),
            "--disable-background-networking".to_string(),
            "--disable-extensions".to_string(),
            "--mute-audio".to_string(),
        ];
        if self.config.ignore_certificate_errors {
            chrome_args.push("--ignore-certificate-errors".to_string());
        }
        chrome_args.push("about:blank".to_string());

        match self.config.launch_mode {
            BrowserLaunchMode::DirectHeadlessChrome => Ok(BrowserLaunchCommand {
                program: chrome_bin.clone(),
                args: chrome_args,
                launch_mode: BrowserLaunchMode::DirectHeadlessChrome,
                inner_browser_binary: chrome_bin,
                user_data_dir: user_data_dir.to_path_buf(),
            }),
            BrowserLaunchMode::FirecrackerMicroVmWrapper => {
                let wrapper_bin = if let Some(ref explicit) = self.config.firecracker_wrapper_bin {
                    if !explicit.exists() || !explicit.is_file() {
                        return Err(HgbError::NotFound(format!(
                            "Configured firecracker_wrapper_bin '{}' does not exist",
                            explicit.display()
                        )));
                    }
                    explicit.clone()
                } else if let Some(env_bin) = std::env::var_os("HGB_FIRECRACKER_WRAPPER") {
                    let p = PathBuf::from(env_bin);
                    if !p.exists() || !p.is_file() {
                        return Err(HgbError::NotFound(format!(
                            "HGB_FIRECRACKER_WRAPPER '{}' does not exist",
                            p.display()
                        )));
                    }
                    p
                } else if let Some(found) = Self::find_executable_in_path(&[
                    "hgb-firecracker-wrapper",
                    "firecracker-ctr",
                ]) {
                    found
                } else if Path::new("/dev/kvm").exists() {
                    Self::find_executable_in_path(&["jailer", "firecracker"]).ok_or_else(|| {
                        HgbError::NotFound(
                            "FirecrackerMicroVmWrapper requested with /dev/kvm present, but neither `jailer` nor `firecracker` was found in PATH"
                                .to_string(),
                        )
                    })?
                } else {
                    return Err(HgbError::NotFound(
                        "FirecrackerMicroVmWrapper requested, but no Firecracker wrapper binary (`firecracker_wrapper_bin` / `HGB_FIRECRACKER_WRAPPER` / `jailer` with `/dev/kvm`) is installed"
                            .to_string(),
                    ));
                };

                let mut wrapped_args = Vec::new();
                let wrapper_name = wrapper_bin
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");
                if wrapper_name == "jailer" {
                    let fc_bin = Self::find_executable_in_path(&["firecracker"]).ok_or_else(|| {
                        HgbError::NotFound("`jailer` requires `firecracker` binary in PATH".into())
                    })?;
                    wrapped_args.push("--id".to_string());
                    wrapped_args.push(format!("hgb-cdp-{}", std::process::id()));
                    wrapped_args.push("--exec-file".to_string());
                    wrapped_args.push(fc_bin.to_string_lossy().to_string());
                    wrapped_args.push("--uid".to_string());
                    wrapped_args.push("1000".to_string());
                    wrapped_args.push("--gid".to_string());
                    wrapped_args.push("1000".to_string());
                    wrapped_args.push("--chroot-base-dir".to_string());
                    wrapped_args.push(user_data_dir.to_string_lossy().to_string());
                    wrapped_args.push("--".to_string());
                    if let Some(ref fc_cfg) = self.config.firecracker_config_path {
                        wrapped_args.push("--config-file".to_string());
                        wrapped_args.push(fc_cfg.to_string_lossy().to_string());
                    }
                    wrapped_args.push(chrome_bin.to_string_lossy().to_string());
                    wrapped_args.extend(chrome_args);
                } else {
                    if let Some(ref fc_cfg) = self.config.firecracker_config_path {
                        wrapped_args.push("--config".to_string());
                        wrapped_args.push(fc_cfg.to_string_lossy().to_string());
                    }
                    wrapped_args.push("--".to_string());
                    wrapped_args.push(chrome_bin.to_string_lossy().to_string());
                    wrapped_args.extend(chrome_args);
                }

                Ok(BrowserLaunchCommand {
                    program: wrapper_bin,
                    args: wrapped_args,
                    launch_mode: BrowserLaunchMode::FirecrackerMicroVmWrapper,
                    inner_browser_binary: chrome_bin,
                    user_data_dir: user_data_dir.to_path_buf(),
                })
            }
        }
    }

    async fn spawn_browser_and_connect(
        &self,
    ) -> Result<(BrowserProcessGuard, CdpClient, String)> {
        let profile_dir = tempfile::Builder::new()
            .prefix("hgb_cdp_chrome_")
            .tempdir()
            .map_err(|e| HgbError::Io(e))?;

        let launch_cmd = self.build_browser_command_preview(profile_dir.path())?;
        let browser_bin_label = launch_cmd.inner_browser_binary.to_string_lossy().to_string();
        let timeout = Duration::from_millis(self.config.timeout_ms.max(2_000));

        let mut cmd = Command::new(&launch_cmd.program);
        cmd.args(&launch_cmd.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|e| {
            HgbError::Execution(format!(
                "Failed to spawn headless browser '{}': {}",
                launch_cmd.program.display(),
                e
            ))
        })?;

        let stderr_lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let (ws_tx, mut ws_rx) = oneshot::channel::<(u16, String)>();

        if let Some(stdout) = child.stdout.take() {
            tokio::spawn(async move {
                let mut reader = BufReader::new(stdout).lines();
                while let Ok(Some(_)) = reader.next_line().await {}
            });
        }

        if let Some(stderr) = child.stderr.take() {
            let lines_buf = stderr_lines.clone();
            tokio::spawn(async move {
                let mut tx_opt = Some(ws_tx);
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    if let Some((port, ws_url)) = parse_devtools_listening_line(&line) {
                        if let Some(tx) = tx_opt.take() {
                            let _ = tx.send((port, ws_url));
                        }
                    }
                    let mut guard = lines_buf.lock().await;
                    if guard.len() < 40 {
                        guard.push(line);
                    }
                }
            });
        }

        let mut guard = BrowserProcessGuard::new(child, profile_dir);

        // Wait for DevTools listening port from either stderr or DevToolsActivePort file
        let start = Instant::now();
        let mut discovered_port: Option<u16> = None;

        while start.elapsed() < timeout {
            if let Ok((port, _)) = ws_rx.try_recv() {
                discovered_port = Some(port);
                break;
            }
            if let Some(ref dir) = guard.profile_dir {
                if let Some((port, _)) = read_devtools_active_port(dir.path()) {
                    discovered_port = Some(port);
                    break;
                }
            }
            if let Some(ref mut ch) = guard.child {
                if let Ok(Some(status)) = ch.try_wait() {
                    let err_tail = stderr_lines.lock().await.join("\n");
                    return Err(HgbError::Execution(format!(
                        "Headless Chrome exited prematurely ({}): {}",
                        status, err_tail
                    )));
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let cdp_port = match discovered_port {
            Some(p) => p,
            None => {
                let err_tail = stderr_lines.lock().await.join("\n");
                guard.shutdown().await;
                return Err(HgbError::Network(format!(
                    "Timed out waiting for headless Chrome DevTools port after {}ms. Stderr: {}",
                    timeout.as_millis(),
                    err_tail
                )));
            }
        };

        let page_ws_url = self
            .resolve_page_websocket_url(cdp_port, timeout.saturating_sub(start.elapsed()))
            .await?;

        let cdp = CdpClient::connect(&page_ws_url, timeout).await?;
        Ok((guard, cdp, browser_bin_label))
    }

    async fn resolve_page_websocket_url(&self, cdp_port: u16, budget: Duration) -> Result<String> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|e| HgbError::Network(format!("Failed creating reqwest CDP client: {}", e)))?;

        let version_url = format!("http://127.0.0.1:{}/json/version", cdp_port);
        let list_url = format!("http://127.0.0.1:{}/json", cdp_port);
        let new_url = format!("http://127.0.0.1:{}/json/new?about:blank", cdp_port);

        let deadline = Instant::now() + budget.max(Duration::from_secs(3));
        let mut version_ready = false;

        while Instant::now() < deadline {
            if !version_ready {
                if let Ok(resp) = client.get(&version_url).send().await {
                    if resp.status().is_success() {
                        if let Ok(v) = resp.json::<Value>().await {
                            if v.get("webSocketDebuggerUrl").and_then(|s| s.as_str()).is_some() {
                                version_ready = true;
                            }
                        }
                    }
                }
            }

            if version_ready {
                if let Ok(resp) = client.get(&list_url).send().await {
                    if resp.status().is_success() {
                        if let Ok(targets) = resp.json::<Vec<Value>>().await {
                            if let Some(ws_url) = extract_page_ws_url(&targets) {
                                return Ok(ws_url);
                            }
                        }
                    }
                }

                // If no page target existed yet, request Chrome to open one
                for use_put in [true, false] {
                    let req = if use_put {
                        client.put(&new_url)
                    } else {
                        client.get(&new_url)
                    };
                    if let Ok(resp) = req.send().await {
                        if resp.status().is_success() {
                            if let Ok(target) = resp.json::<Value>().await {
                                if let Some(ws_url) =
                                    target.get("webSocketDebuggerUrl").and_then(|s| s.as_str())
                                {
                                    return Ok(ws_url.to_string());
                                }
                            }
                        }
                    }
                }
            }

            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        Err(HgbError::Network(format!(
            "Failed to acquire CDP page webSocketDebuggerUrl on port {}",
            cdp_port
        )))
    }

    /// Audit a single URL at the specified responsive `ViewportPreset` using a real headless Chrome session
    pub async fn audit_url(
        &self,
        url: &str,
        viewport: ViewportPreset,
    ) -> Result<VisualDomAuditReport> {
        let mut reports = self.audit_responsive_matrix(url, &[viewport]).await?;
        reports
            .pop()
            .ok_or_else(|| HgbError::Execution("No audit report produced".into()))
    }

    /// Audit a URL across multiple viewports (e.g. Desktop 1280x800 + Mobile 375x812) in one clean browser session
    pub async fn audit_responsive_matrix(
        &self,
        url: &str,
        viewports: &[ViewportPreset],
    ) -> Result<Vec<VisualDomAuditReport>> {
        if viewports.is_empty() {
            return Err(HgbError::InvalidInput(
                "audit_responsive_matrix requires at least one ViewportPreset".into(),
            ));
        }

        let (mut guard, mut cdp, browser_bin_label) = self.spawn_browser_and_connect().await?;

        let outcome = self
            .run_cdp_matrix_audit(&mut cdp, &browser_bin_label, url, viewports)
            .await;

        cdp.close().await;
        guard.shutdown().await;
        outcome
    }

    /// Navigate to a URL at the requested viewport and evaluate an arbitrary JS expression over CDP
    pub async fn evaluate_script(
        &self,
        url: &str,
        viewport: ViewportPreset,
        js_expr: &str,
    ) -> Result<Value> {
        let (mut guard, mut cdp, _) = self.spawn_browser_and_connect().await?;
        let res = async {
            cdp.send_command("Page.enable", json!({})).await?;
            cdp.send_command("Runtime.enable", json!({})).await?;
            cdp.set_viewport(viewport).await?;
            self.navigate_and_wait_complete(&mut cdp, url).await?;
            cdp.evaluate_value(js_expr, true).await
        }
        .await;

        cdp.close().await;
        guard.shutdown().await;
        res
    }

    async fn run_cdp_matrix_audit(
        &self,
        cdp: &mut CdpClient,
        browser_bin_label: &str,
        url: &str,
        viewports: &[ViewportPreset],
    ) -> Result<Vec<VisualDomAuditReport>> {
        cdp.send_command("Page.enable", json!({})).await?;
        cdp.send_command("Runtime.enable", json!({})).await?;
        cdp.send_command("DOM.enable", json!({})).await?;
        cdp.send_command("Log.enable", json!({})).await?;

        // Install pre-navigation error listener so early synchronous errors/rejections are captured
        let _ = cdp
            .send_command(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({
                    "source": r#"(function(){
                        window.__hgbAuditErrors = [];
                        window.addEventListener('error', function(e){
                            window.__hgbAuditErrors.push((e && (e.message || (e.error && e.error.message))) || 'Window error');
                        });
                        window.addEventListener('unhandledrejection', function(e){
                            var r = e && e.reason;
                            window.__hgbAuditErrors.push('UnhandledRejection: ' + (r && r.message ? r.message : String(r)));
                        });
                    })();"#
                }),
            )
            .await?;

        let mut reports = Vec::with_capacity(viewports.len());

        for (idx, &viewport) in viewports.iter().enumerate() {
            let t0 = Instant::now();
            cdp.console_errors.clear();
            cdp.js_exceptions.clear();

            cdp.set_viewport(viewport).await?;
            if idx == 0 {
                self.navigate_and_wait_complete(cdp, url).await?;
            } else {
                // Reload at the new device dimensions so both CSS media queries and boot-time JS adapt cleanly
                cdp.send_command("Page.reload", json!({ "ignoreCache": false }))
                    .await?;
                self.wait_for_ready_complete(cdp).await?;
            }

            if self.config.settle_delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.config.settle_delay_ms)).await;
            }
            let _ = cdp
                .evaluate_value(
                    "new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(true))))",
                    true,
                )
                .await;
            cdp.drain_events(120).await;

            let dom_val = cdp.evaluate_value(DOM_UX_AUDIT_SCRIPT, false).await?;
            let png_bytes = cdp.capture_png().await?;
            let screenshot_path = self.persist_screenshot_if_configured(viewport, &png_bytes)?;

            let report = build_visual_dom_audit_report(
                url,
                self.config.launch_mode,
                browser_bin_label,
                viewport,
                &dom_val,
                &cdp.console_errors,
                &cdp.js_exceptions,
                png_bytes,
                screenshot_path,
                t0.elapsed().as_millis() as u64,
            );
            reports.push(report);
        }

        Ok(reports)
    }

    async fn navigate_and_wait_complete(&self, cdp: &mut CdpClient, url: &str) -> Result<()> {
        let nav_res = cdp
            .send_command("Page.navigate", json!({ "url": url }))
            .await?;
        if let Some(err_text) = nav_res.get("errorText").and_then(|e| e.as_str()) {
            return Err(HgbError::Network(format!(
                "Chrome navigation to '{}' failed: {}",
                url, err_text
            )));
        }
        self.wait_for_ready_complete(cdp).await
    }

    async fn wait_for_ready_complete(&self, cdp: &mut CdpClient) -> Result<()> {
        let deadline = Instant::now() + Duration::from_millis(self.config.timeout_ms.max(2_000));
        while Instant::now() < deadline {
            if let Ok(val) = cdp.evaluate_value("document.readyState", false).await {
                if val.as_str() == Some("complete") {
                    return Ok(());
                }
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        Err(HgbError::Network(
            "Timed out waiting for document.readyState === 'complete'".to_string(),
        ))
    }

    fn persist_screenshot_if_configured(
        &self,
        viewport: ViewportPreset,
        png_bytes: &[u8],
    ) -> Result<Option<PathBuf>> {
        let Some(ref out_dir) = self.config.screenshot_output_dir else {
            return Ok(None);
        };
        std::fs::create_dir_all(out_dir)?;
        let file_path = out_dir.join(format!(
            "hgb_cdp_{}_{}.png",
            viewport.label(),
            now_epoch_ms()
        ));
        std::fs::write(&file_path, png_bytes)?;
        Ok(Some(file_path))
    }

    /// Evaluate HTML/CSS regressions and synthesize deterministic non-destructive healing patches
    pub fn audit_and_heal_html(&self, html: &str, url: &str) -> PwaSelfHealResult {
        audit_and_heal_pwa_html(html, url)
    }
}

const DOM_UX_AUDIT_SCRIPT: &str = r#"(() => {
  const innerWidth = Math.round(window.innerWidth || document.documentElement.clientWidth || 0);
  const innerHeight = Math.round(window.innerHeight || document.documentElement.clientHeight || 0);
  const scrollWidth = Math.round(document.documentElement ? document.documentElement.scrollWidth : 0);
  const horizontalOverflowPx = Math.max(0, scrollWidth - innerWidth);
  const overflowingSelectors = [];
  if (horizontalOverflowPx > 0) {
    const all = document.querySelectorAll('body, body *');
    for (let i = 0; i < all.length && overflowingSelectors.length < 10; i++) {
      const el = all[i];
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden') continue;
      const r = el.getBoundingClientRect();
      if (r.width > 0 && r.right > innerWidth + 1) {
        const tag = el.tagName.toLowerCase();
        const id = el.id ? ('#' + el.id) : '';
        const cls = (typeof el.className === 'string' && el.className.trim())
          ? ('.' + el.className.trim().split(/\s+/).slice(0, 2).join('.'))
          : '';
        overflowingSelectors.push(tag + id + cls + ' (right=' + Math.round(r.right) + 'px)');
      }
    }
  }

  const viewportMeta = document.querySelector('meta[name="viewport"]');
  const manifestLink = document.querySelector('link[rel="manifest"]');
  const c3d = document.getElementById('cockpit-3d-canvas');
  const cts = document.getElementById('cockpit-ts-canvas');
  const c3dRect = c3d ? c3d.getBoundingClientRect() : null;
  const ctsRect = cts ? cts.getBoundingClientRect() : null;

  const interactive = document.querySelectorAll('button, [role="button"], input:not([type="hidden"]), select, textarea');
  let totalInteractive = 0;
  let explicitAriaLabelCount = 0;
  const buttonsMissingAriaLabel = [];
  const accessibilityViolations = [];

  for (let i = 0; i < interactive.length; i++) {
    const el = interactive[i];
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden') continue;
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) continue;

    totalInteractive++;
    const ariaLabel = (el.getAttribute('aria-label') || '').trim();
    const ariaLabelledBy = (el.getAttribute('aria-labelledby') || '').trim();
    const title = (el.getAttribute('title') || '').trim();
    const placeholder = (el.getAttribute('placeholder') || '').trim();
    const text = (el.textContent || '').trim();
    const tag = el.tagName.toLowerCase();
    const desc = tag + (el.id ? '#' + el.id : '') + (text ? '[' + text.slice(0, 28) + ']' : '');

    if (ariaLabel.length > 0) {
      explicitAriaLabelCount++;
    } else if (tag === 'button' || el.getAttribute('role') === 'button') {
      if (buttonsMissingAriaLabel.length < 20) buttonsMissingAriaLabel.push(desc);
    }

    const hasAccessibleName = Boolean(ariaLabel || ariaLabelledBy || text || title || placeholder);
    if (!hasAccessibleName && accessibilityViolations.length < 20) {
      accessibilityViolations.push({
        selector: desc,
        reason: 'Visible interactive element lacks aria-label, text content, title, or placeholder'
      });
    }
  }

  const searchStr = window.location.search || '';
  const hasTokenInUrl = /[?&]token=/.test(searchStr);

  return {
    inner_width: innerWidth,
    inner_height: innerHeight,
    scroll_width: scrollWidth,
    horizontal_overflow_px: horizontalOverflowPx,
    overflowing_selectors: overflowingSelectors,
    has_viewport_meta: Boolean(viewportMeta),
    viewport_meta_content: viewportMeta ? viewportMeta.getAttribute('content') : null,
    has_manifest_link: Boolean(manifestLink),
    manifest_href: manifestLink ? manifestLink.getAttribute('href') : null,
    has_cockpit_3d_canvas: Boolean(c3d),
    cockpit_3d_canvas_rendered: Boolean(c3dRect && c3dRect.width > 0 && c3dRect.height > 0),
    has_cockpit_ts_canvas: Boolean(cts),
    cockpit_ts_canvas_rendered: Boolean(ctsRect && ctsRect.width > 0 && ctsRect.height > 0),
    total_interactive_elements: totalInteractive,
    explicit_aria_label_count: explicitAriaLabelCount,
    buttons_missing_aria_label: buttonsMissingAriaLabel,
    accessibility_violations: accessibilityViolations,
    dom_errors: Array.isArray(window.__hgbAuditErrors) ? window.__hgbAuditErrors : [],
    url_token_scrubbed: !hasTokenInUrl,
    document_title: document.title || '',
    ready_state: document.readyState || ''
  };
})()"#;

fn build_visual_dom_audit_report(
    url: &str,
    launch_mode: BrowserLaunchMode,
    browser_binary: &str,
    viewport: ViewportPreset,
    dom_val: &Value,
    cdp_console_errors: &[String],
    cdp_js_exceptions: &[String],
    png_bytes: Vec<u8>,
    screenshot_path: Option<PathBuf>,
    duration_ms: u64,
) -> VisualDomAuditReport {
    let inner_width = dom_val
        .get("inner_width")
        .and_then(|v| v.as_u64())
        .unwrap_or(viewport.width() as u64) as u32;
    let inner_height = dom_val
        .get("inner_height")
        .and_then(|v| v.as_u64())
        .unwrap_or(viewport.height() as u64) as u32;
    let scroll_width = dom_val
        .get("scroll_width")
        .and_then(|v| v.as_u64())
        .unwrap_or(inner_width as u64) as u32;
    let horizontal_overflow_px = scroll_width as i32 - inner_width as i32;
    let has_horizontal_overflow = scroll_width > inner_width;

    let overflowing_selectors = extract_string_array(dom_val.get("overflowing_selectors"));
    let has_viewport_meta = dom_val
        .get("has_viewport_meta")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let viewport_meta_content = dom_val
        .get("viewport_meta_content")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let has_manifest_link = dom_val
        .get("has_manifest_link")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let manifest_href = dom_val
        .get("manifest_href")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let has_cockpit_3d_canvas = dom_val
        .get("has_cockpit_3d_canvas")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let cockpit_3d_canvas_rendered = dom_val
        .get("cockpit_3d_canvas_rendered")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let has_cockpit_ts_canvas = dom_val
        .get("has_cockpit_ts_canvas")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let cockpit_ts_canvas_rendered = dom_val
        .get("cockpit_ts_canvas_rendered")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let total_interactive_elements = dom_val
        .get("total_interactive_elements")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let explicit_aria_label_count = dom_val
        .get("explicit_aria_label_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let buttons_missing_aria_label = extract_string_array(dom_val.get("buttons_missing_aria_label"));

    let accessibility_violations: Vec<AccessibilityViolation> = dom_val
        .get("accessibility_violations")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    let dom_errors = extract_string_array(dom_val.get("dom_errors"));
    let mut seen_err = HashSet::new();
    let mut console_errors = Vec::new();
    for err in cdp_console_errors {
        if seen_err.insert(err.clone()) {
            console_errors.push(err.clone());
        }
    }

    let mut seen_ex = HashSet::new();
    let mut js_exceptions = Vec::new();
    for ex in cdp_js_exceptions.iter().chain(dom_errors.iter()) {
        if seen_ex.insert(ex.clone()) {
            js_exceptions.push(ex.clone());
        }
    }

    let url_token_scrubbed = dom_val
        .get("url_token_scrubbed")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let document_title = dom_val
        .get("document_title")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let ready_state = dom_val
        .get("ready_state")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let screenshot_png_len = png_bytes.len();
    let screenshot_png_magic_valid =
        png_bytes.len() >= PNG_MAGIC.len() && &png_bytes[..PNG_MAGIC.len()] == PNG_MAGIC;

    let passed = !has_horizontal_overflow
        && has_viewport_meta
        && has_manifest_link
        && accessibility_violations.is_empty()
        && console_errors.is_empty()
        && js_exceptions.is_empty()
        && url_token_scrubbed
        && screenshot_png_magic_valid
        && screenshot_png_len >= 1024;

    VisualDomAuditReport {
        url: url.to_string(),
        launch_mode,
        browser_binary: browser_binary.to_string(),
        viewport,
        inner_width,
        inner_height,
        scroll_width,
        horizontal_overflow_px,
        has_horizontal_overflow,
        overflowing_selectors,
        has_viewport_meta,
        viewport_meta_content,
        has_manifest_link,
        manifest_href,
        has_cockpit_3d_canvas,
        cockpit_3d_canvas_rendered,
        has_cockpit_ts_canvas,
        cockpit_ts_canvas_rendered,
        total_interactive_elements,
        explicit_aria_label_count,
        buttons_missing_aria_label,
        accessibility_violations,
        console_errors,
        js_exceptions,
        url_token_scrubbed,
        document_title,
        ready_state,
        screenshot_png_len,
        screenshot_png_magic_valid,
        screenshot_path,
        screenshot_png_bytes: png_bytes,
        passed,
        duration_ms,
    }
}

fn extract_string_array(val: Option<&Value>) -> Vec<String> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Parse `DevTools listening on ws://127.0.0.1:<PORT>/devtools/browser/<UUID>` from Chrome stderr
pub fn parse_devtools_listening_line(line: &str) -> Option<(u16, String)> {
    let idx = line.find("ws://")?;
    let rest = &line[idx..];
    let ws_url = rest.split_whitespace().next()?.trim();
    let after_scheme = ws_url.strip_prefix("ws://")?;
    let host_port = after_scheme.split('/').next()?;
    let port_str = host_port.rsplit(':').next()?;
    let port = port_str.parse::<u16>().ok()?;
    Some((port, ws_url.to_string()))
}

/// Read `<user_data_dir>/DevToolsActivePort` written by headless Chrome
pub fn read_devtools_active_port(profile_dir: &Path) -> Option<(u16, String)> {
    let content = std::fs::read_to_string(profile_dir.join("DevToolsActivePort")).ok()?;
    let mut lines = content.lines();
    let port = lines.next()?.trim().parse::<u16>().ok()?;
    let ws_path = lines.next()?.trim();
    if ws_path.is_empty() {
        return None;
    }
    Some((port, format!("ws://127.0.0.1:{}{}", port, ws_path)))
}

fn extract_page_ws_url(targets: &[Value]) -> Option<String> {
    targets.iter().find_map(|t| {
        if t.get("type").and_then(|v| v.as_str()) == Some("page") {
            t.get("webSocketDebuggerUrl")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        } else {
            None
        }
    })
}

/// Detect PWA/UX regressions in raw HTML and synthesize deterministic non-destructive HTML/CSS healing patches
pub fn audit_and_heal_pwa_html(html: &str, url: &str) -> PwaSelfHealResult {
    let initial_regressions = detect_pwa_html_regressions(html);
    if initial_regressions.is_empty() {
        return PwaSelfHealResult {
            url: url.to_string(),
            regressions_detected: Vec::new(),
            patches_applied: Vec::new(),
            healed_html: html.to_string(),
            was_healed: false,
            remaining_regressions: Vec::new(),
            passed_after_heal: true,
        };
    }

    let mut healed = html.to_string();
    let mut patches = Vec::new();

    // 1. Viewport meta tag
    if initial_regressions
        .iter()
        .any(|r| r == "missing_viewport_meta")
    {
        let meta_tag = r#"  <meta name="viewport" content="width=device-width, initial-scale=1.0">"#;
        healed = insert_into_head_or_top(&healed, meta_tag);
        patches.push(PwaHealPatch {
            kind: "viewport_meta".to_string(),
            description: "Injected <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">".to_string(),
            applied: true,
        });
    }

    // 2. PWA Manifest link
    if initial_regressions
        .iter()
        .any(|r| r == "missing_manifest_link")
    {
        let manifest_tag = r#"  <link rel="manifest" href="/manifest.json">"#;
        healed = insert_into_head_or_top(&healed, manifest_tag);
        patches.push(PwaHealPatch {
            kind: "manifest_link".to_string(),
            description: "Injected <link rel=\"manifest\" href=\"/manifest.json\">".to_string(),
            applied: true,
        });
    }

    // 3. Horizontal overflow fixed-width rules (> 375px)
    if initial_regressions
        .iter()
        .any(|r| r == "horizontal_overflow_rules")
    {
        let fixed_width_re = Regex::new(r#"(?i)(^|[;{\s"'])(min-width|width)\s*:\s*(\d+)px"#).unwrap();
        healed = fixed_width_re
            .replace_all(&healed, |caps: &regex::Captures| {
                let prefix = &caps[1];
                let prop = &caps[2];
                let px: u32 = caps[3].parse().unwrap_or(0);
                if px > 375 {
                    format!("{}{}: min({}px, 100%)", prefix, prop, px)
                } else {
                    caps[0].to_string()
                }
            })
            .into_owned();

        let overflow_guard_css = "html, body { max-width: 100%; overflow-x: hidden; box-sizing: border-box; }";
        if !healed.contains("overflow-x: hidden") && !healed.contains("overflow-x:hidden") {
            healed = insert_css_rule(&healed, overflow_guard_css);
        }
        patches.push(PwaHealPatch {
            kind: "horizontal_overflow_guard".to_string(),
            description: "Clamped fixed pixel widths >375px to min(<px>, 100%) and enforced overflow-x: hidden".to_string(),
            applied: true,
        });
    }

    // 4. Mobile @media (max-width: 640px) responsive breakpoint
    if initial_regressions
        .iter()
        .any(|r| r == "missing_mobile_breakpoint_640px")
    {
        let mobile_css = "@media (max-width: 640px) { html, body { max-width: 100vw; overflow-x: hidden; } .kpi-grid, .workbench-grid, .cockpit-kpi-grid, .cockpit-main-grid { grid-template-columns: 1fr !important; } img, canvas, svg, pre, table { max-width: 100%; } }";
        healed = insert_css_rule(&healed, mobile_css);
        patches.push(PwaHealPatch {
            kind: "mobile_breakpoint_640px".to_string(),
            description: "Added @media (max-width: 640px) responsive single-column mobile layout rules".to_string(),
            applied: true,
        });
    }

    // 5. Missing aria-label on <button> elements
    if initial_regressions
        .iter()
        .any(|r| r == "missing_button_aria_label")
    {
        let (updated, healed_buttons) = heal_missing_button_aria_labels(&healed);
        healed = updated;
        patches.push(PwaHealPatch {
            kind: "button_aria_label".to_string(),
            description: format!("Added deterministic aria-label attributes to {} button(s)", healed_buttons),
            applied: healed_buttons > 0,
        });
    }

    // 6. Unguarded ?token= leak in window.location.search without history.replaceState
    if initial_regressions
        .iter()
        .any(|r| r == "unguarded_url_token_leak")
    {
        const SCRUBBER_JS: &str = r#"(function hgbScrubUrlToken(){try{var p=new URLSearchParams(window.location.search);var t=p.get('token');if(t){sessionStorage.setItem('hgb_token',t);p.delete('token');var q=p.toString();var clean=window.location.pathname+(q?'?'+q:'')+(window.location.hash||'');if(window.history&&typeof window.history.replaceState==='function'){window.history.replaceState({},document.title,clean);}}}catch(_){}})();"#;
        healed = insert_script_snippet(&healed, SCRUBBER_JS);
        patches.push(PwaHealPatch {
            kind: "url_token_scrubber".to_string(),
            description: "Injected window.history.replaceState URL ?token= scrubber after sessionStorage persistence".to_string(),
            applied: true,
        });
    }

    let remaining = detect_pwa_html_regressions(&healed);
    let was_healed = !patches.is_empty();
    let passed_after_heal = remaining.is_empty();

    PwaSelfHealResult {
        url: url.to_string(),
        regressions_detected: initial_regressions,
        patches_applied: patches,
        healed_html: healed,
        was_healed,
        remaining_regressions: remaining,
        passed_after_heal,
    }
}

fn detect_pwa_html_regressions(html: &str) -> Vec<String> {
    let mut regressions = Vec::new();

    let viewport_re =
        Regex::new(r#"(?is)<meta\b[^>]*\bname\s*=\s*["']viewport["'][^>]*>"#).unwrap();
    if !viewport_re.is_match(html) {
        regressions.push("missing_viewport_meta".to_string());
    }

    let manifest_re =
        Regex::new(r#"(?is)<link\b[^>]*\brel\s*=\s*["']manifest["'][^>]*>"#).unwrap();
    if !manifest_re.is_match(html) {
        regressions.push("missing_manifest_link".to_string());
    }

    let media640_re = Regex::new(r#"(?is)@media\s*\(\s*max-width\s*:\s*640px\s*\)"#).unwrap();
    if !media640_re.is_match(html) {
        regressions.push("missing_mobile_breakpoint_640px".to_string());
    }

    let fixed_width_re = Regex::new(r#"(?i)(^|[;{\s"'])(min-width|width)\s*:\s*(\d+)px"#).unwrap();
    let has_overflow_rule = fixed_width_re.captures_iter(html).any(|caps| {
        caps.get(3)
            .and_then(|m| m.as_str().parse::<u32>().ok())
            .map(|px| px > 375)
            .unwrap_or(false)
    });
    if has_overflow_rule {
        regressions.push("horizontal_overflow_rules".to_string());
    }

    let button_re = Regex::new(r#"(?is)<button\b([^>]*)>(.*?)</button>"#).unwrap();
    let has_aria_re = Regex::new(r#"(?is)\b(?:aria-label|aria-labelledby)\s*="#).unwrap();
    if button_re
        .captures_iter(html)
        .any(|caps| !has_aria_re.is_match(&caps[1]))
    {
        regressions.push("missing_button_aria_label".to_string());
    }

    let reads_search_token_re = Regex::new(
        r#"(?is)(?:window\.)?location\.search[\s\S]{0,200}token|URLSearchParams\s*\([^)]*location\.search[^)]*\)\s*\.\s*get\s*\(\s*["']token["']\s*\)"#,
    )
    .unwrap();
    if reads_search_token_re.is_match(html) && !html.contains("history.replaceState") {
        regressions.push("unguarded_url_token_leak".to_string());
    }

    regressions
}

fn insert_into_head_or_top(html: &str, tag_line: &str) -> String {
    let head_close_re = Regex::new(r#"(?i)</head>"#).unwrap();
    if let Some(m) = head_close_re.find(html) {
        let mut out = String::with_capacity(html.len() + tag_line.len() + 2);
        out.push_str(&html[..m.start()]);
        out.push_str(tag_line);
        out.push('\n');
        out.push_str(&html[m.start()..]);
        return out;
    }

    let head_open_re = Regex::new(r#"(?i)<head\b[^>]*>"#).unwrap();
    if let Some(m) = head_open_re.find(html) {
        let mut out = String::with_capacity(html.len() + tag_line.len() + 2);
        out.push_str(&html[..m.end()]);
        out.push('\n');
        out.push_str(tag_line);
        out.push_str(&html[m.end()..]);
        return out;
    }

    format!("{}\n{}", tag_line, html)
}

fn insert_css_rule(html: &str, css_rule: &str) -> String {
    let style_close_re = Regex::new(r#"(?i)</style>"#).unwrap();
    if let Some(m) = style_close_re.find(html) {
        let mut out = String::with_capacity(html.len() + css_rule.len() + 6);
        out.push_str(&html[..m.start()]);
        out.push('\n');
        out.push_str("    ");
        out.push_str(css_rule);
        out.push('\n');
        out.push_str(&html[m.start()..]);
        return out;
    }

    let style_block = format!("  <style>\n    {}\n  </style>", css_rule);
    insert_into_head_or_top(html, &style_block)
}

fn insert_script_snippet(html: &str, js_snippet: &str) -> String {
    let script_close_re = Regex::new(r#"(?i)</script>"#).unwrap();
    if let Some(last) = script_close_re.find_iter(html).last() {
        let mut out = String::with_capacity(html.len() + js_snippet.len() + 4);
        out.push_str(&html[..last.start()]);
        out.push('\n');
        out.push_str(js_snippet);
        out.push('\n');
        out.push_str(&html[last.start()..]);
        return out;
    }

    let body_close_re = Regex::new(r#"(?i)</body>"#).unwrap();
    if let Some(m) = body_close_re.find(html) {
        let wrapped = format!("<script>\n{}\n</script>\n", js_snippet);
        let mut out = String::with_capacity(html.len() + wrapped.len());
        out.push_str(&html[..m.start()]);
        out.push_str(&wrapped);
        out.push_str(&html[m.start()..]);
        return out;
    }

    format!("{}\n<script>\n{}\n</script>", html, js_snippet)
}

fn heal_missing_button_aria_labels(html: &str) -> (String, usize) {
    let button_re = Regex::new(r#"(?is)<button\b([^>]*)>(.*?)</button>"#).unwrap();
    let has_aria_re = Regex::new(r#"(?is)\b(?:aria-label|aria-labelledby)\s*="#).unwrap();
    let tag_strip_re = Regex::new(r#"(?is)<[^>]+>"#).unwrap();
    let title_re = Regex::new(r#"(?is)\btitle\s*=\s*["']([^"']+)["']"#).unwrap();
    let ws_re = Regex::new(r#"\s+"#).unwrap();

    let mut healed_count = 0usize;
    let updated = button_re
        .replace_all(html, |caps: &regex::Captures| {
            let attrs = &caps[1];
            let inner = &caps[2];
            if has_aria_re.is_match(attrs) {
                return caps[0].to_string();
            }
            healed_count += 1;

            let text_raw = tag_strip_re.replace_all(inner, " ");
            let text_clean = ws_re.replace_all(text_raw.trim(), " ").into_owned();
            let derived = if !text_clean.is_empty() {
                text_clean
            } else if let Some(t) = title_re.captures(attrs).and_then(|c| c.get(1)) {
                t.as_str().trim().to_string()
            } else {
                format!("Action Button {}", healed_count)
            };
            let escaped_label = derived.replace('"', "&quot;");
            format!(r#"<button aria-label="{}"{}>{}</button>"#, escaped_label, attrs, inner)
        })
        .into_owned();

    (updated, healed_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_viewport_presets_and_command_selection_direct_and_firecracker() {
        assert_eq!(ViewportPreset::Desktop1280x800.width(), 1280);
        assert_eq!(ViewportPreset::Desktop1280x800.height(), 800);
        assert!(!ViewportPreset::Desktop1280x800.is_mobile());
        assert_eq!(ViewportPreset::Tablet768x1024.width(), 768);
        assert!(ViewportPreset::Tablet768x1024.is_mobile());
        assert_eq!(ViewportPreset::Mobile375x812.width(), 375);
        assert_eq!(ViewportPreset::Mobile375x812.height(), 812);
        assert!(ViewportPreset::Mobile375x812.has_touch());

        let tmp = tempfile::tempdir().unwrap();
        let fake_chrome = tmp.path().join("chrome-bin");
        let fake_fc = tmp.path().join("fc-wrapper");
        let fake_cfg = tmp.path().join("firecracker.toml");
        std::fs::write(&fake_chrome, "#!/bin/sh\n").unwrap();
        std::fs::write(&fake_fc, "#!/bin/sh\n").unwrap();
        std::fs::write(&fake_cfg, "[machine]\nvcpu_count = 2\n").unwrap();

        let direct_agent = PlaywrightVisualAgent::new(PlaywrightAgentConfig {
            launch_mode: BrowserLaunchMode::DirectHeadlessChrome,
            browser_binary: Some(fake_chrome.clone()),
            ..Default::default()
        });
        let direct_cmd = direct_agent
            .build_browser_command_preview(tmp.path())
            .expect("direct cmd");
        assert_eq!(direct_cmd.program, fake_chrome);
        assert!(direct_cmd.args.contains(&"--headless=new".to_string()));
        assert!(direct_cmd.args.contains(&"--remote-debugging-port=0".to_string()));

        let fc_agent = PlaywrightVisualAgent::new(PlaywrightAgentConfig {
            launch_mode: BrowserLaunchMode::FirecrackerMicroVmWrapper,
            browser_binary: Some(fake_chrome.clone()),
            firecracker_wrapper_bin: Some(fake_fc.clone()),
            firecracker_config_path: Some(fake_cfg.clone()),
            ..Default::default()
        });
        let fc_cmd = fc_agent
            .build_browser_command_preview(tmp.path())
            .expect("firecracker wrapper cmd");
        assert_eq!(fc_cmd.program, fake_fc);
        assert_eq!(fc_cmd.inner_browser_binary, fake_chrome);
        assert!(fc_cmd.args.contains(&"--config".to_string()));
        assert!(fc_cmd.args.contains(&"--headless=new".to_string()));
    }

    #[test]
    fn test_parse_devtools_port_and_active_port_file() {
        let line = "[1205/001448.123:ERROR:devtools] DevTools listening on ws://127.0.0.1:41999/devtools/browser/abc-123";
        let (port, url) = parse_devtools_listening_line(line).expect("parse devtools line");
        assert_eq!(port, 41999);
        assert_eq!(url, "ws://127.0.0.1:41999/devtools/browser/abc-123");

        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("DevToolsActivePort"),
            "42777\n/devtools/browser/xyz-999\n",
        )
        .unwrap();
        let (fport, furl) = read_devtools_active_port(tmp.path()).expect("read active port");
        assert_eq!(fport, 42777);
        assert_eq!(furl, "ws://127.0.0.1:42777/devtools/browser/xyz-999");
    }

    #[test]
    fn test_audit_and_heal_pwa_html_fixes_all_regressions_and_is_idempotent() {
        let broken = r#"<!DOCTYPE html>
<html>
<head><title>Broken PWA</title></head>
<body>
  <div style="width: 1200px; min-width: 900px;">Wide Panel</div>
  <button onclick="runChaos()">Inject Chaos</button>
  <button title="Settings"><i class="fa fa-gear"></i></button>
  <script>
    const tok = new URLSearchParams(window.location.search).get('token');
    console.log(tok);
  </script>
</body>
</html>"#;

        let res = audit_and_heal_pwa_html(broken, "http://127.0.0.1:8998/cockpit?token=leak123");
        assert!(res.was_healed);
        assert!(res.passed_after_heal);
        assert!(res.remaining_regressions.is_empty());
        assert!(res.regressions_detected.contains(&"missing_viewport_meta".to_string()));
        assert!(res.regressions_detected.contains(&"missing_mobile_breakpoint_640px".to_string()));
        assert!(res.regressions_detected.contains(&"horizontal_overflow_rules".to_string()));
        assert!(res.regressions_detected.contains(&"missing_button_aria_label".to_string()));
        assert!(res.regressions_detected.contains(&"unguarded_url_token_leak".to_string()));
        assert!(res.healed_html.contains(r#"name="viewport""#));
        assert!(res.healed_html.contains("@media (max-width: 640px)"));
        assert!(res.healed_html.contains("min(1200px, 100%)"));
        assert!(res.healed_html.contains(r#"aria-label="Inject Chaos""#));
        assert!(res.healed_html.contains(r#"aria-label="Settings""#));
        assert!(res.healed_html.contains("history.replaceState"));

        // Second pass must be completely clean and idempotent
        let second = audit_and_heal_pwa_html(&res.healed_html, "http://127.0.0.1:8998/cockpit");
        assert!(!second.was_healed);
        assert!(second.passed_after_heal);
        assert!(second.regressions_detected.is_empty());
    }
}
