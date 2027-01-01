//! # Blood Browser Optional Headless Backend (`context-dot-dev/blood-browser`)
//!
//! Provides an optional, auto-detected, security-hardened driver for **Blood Browser**
//! (~26 MB single-binary headless browser written in Blood) with:
//! - Graceful degradation when `blood-browser` is absent (never breaks builds or tests)
//! - Strict SSRF + embedded-credential URL blocking (`AgentShieldLight::audit_url`)
//! - Minimal sanitized subprocess environment (`env_clear()` — zero API key leakage)
//! - Bounded stdout/stderr pipe reading (prevents deadlocks and host OOM)
//! - Strict subprocess timeouts with kill+reap cleanup
//! - Symlink-safe & `PathJail`-contained output paths for screenshots and PDFs
//! - Honest pre-alpha unaudited-TLS warnings (public / read-only pages only)

use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{HgbError, Result};
use crate::path_jail::PathJail;
use crate::security::AgentShieldLight;
use crate::web_browser::WebBrowserEngine;

pub const DEFAULT_BLOOD_BROWSER_TIMEOUT: Duration = Duration::from_secs(12);
pub const MAX_BLOOD_BROWSER_TIMEOUT: Duration = Duration::from_secs(30);
pub const DETECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const MAX_BLOOD_BROWSER_STDOUT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BLOOD_BROWSER_STDERR_BYTES: usize = 64 * 1024;
const DETECT_CACHE_TTL_SECS: u64 = 30;
const TLS_WARNING_MSG: &str = "Blood Browser is pre-alpha with an unaudited TLS stack: use for public/read-only pages only and never send credentials or session cookies.";

static DETECT_CACHE: RwLock<Option<(Instant, BloodBrowserStatus)>> = RwLock::new(None);

/// Backend selection mode controlled via `HGB_BROWSER_BACKEND`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserBackendMode {
    Auto,
    Blood,
    Http,
}

impl Default for BrowserBackendMode {
    fn default() -> Self {
        Self::Auto
    }
}

impl BrowserBackendMode {
    /// Read backend preference from `HGB_BROWSER_BACKEND` (defaults to `Auto`).
    pub fn from_env() -> Self {
        match std::env::var("HGB_BROWSER_BACKEND") {
            Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "blood" | "blood-browser" | "blood_browser" => Self::Blood,
                "http" | "reqwest" => Self::Http,
                _ => Self::Auto,
            },
            Err(_) => Self::Auto,
        }
    }

    /// Parse an explicit CLI/API backend string.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "blood" | "blood-browser" | "blood_browser" => Ok(Self::Blood),
            "http" | "reqwest" => Ok(Self::Http),
            other => Err(HgbError::InvalidInput(format!(
                "Unknown browser backend '{other}'. Expected 'auto', 'blood', or 'http'."
            ))),
        }
    }

    /// Canonical lowercase name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Blood => "blood",
            Self::Http => "http",
        }
    }
}

/// Detection and capability report for an installed Blood Browser binary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BloodBrowserStatus {
    pub available: bool,
    pub binary_path: Option<String>,
    pub version: Option<String>,
    pub cdp_supported: bool,
    pub mcp_supported: bool,
    pub tls_warning: String,
    pub message: String,
}

impl BloodBrowserStatus {
    fn unavailable(message: impl Into<String>) -> Self {
        Self {
            available: false,
            binary_path: None,
            version: None,
            cdp_supported: false,
            mcp_supported: false,
            tls_warning: TLS_WARNING_MSG.to_string(),
            message: message.into(),
        }
    }
}

/// Rendered page result returned by a [`BloodBrowserDriver`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BloodBrowserRenderOutput {
    pub url: String,
    pub title: String,
    pub markdown: String,
    pub html: Option<String>,
    pub duration_ms: u64,
    pub backend: String,
}

/// Abstraction over the optional `blood-browser` headless binary (mockable in tests).
pub trait BloodBrowserDriver: Send + Sync {
    fn detect(&self) -> BloodBrowserStatus;
    fn render_url(&self, url: &str, timeout: Duration) -> Result<BloodBrowserRenderOutput>;
    fn html_url(&self, url: &str, timeout: Duration) -> Result<String>;
    fn screenshot_url(&self, url: &str, out_path: &Path, timeout: Duration) -> Result<PathBuf>;
    fn pdf_url(&self, url: &str, out_path: &Path, timeout: Duration) -> Result<PathBuf>;
}

fn path_contains_nul(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().contains(&0)
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().contains('\0')
    }
}

/// Validate a target URL before passing it to Blood Browser.
///
/// Enforces:
/// - non-empty, no NUL bytes or control characters, never starts with `'-'` (CLI flag injection)
/// - `AgentShieldLight::audit_url` (HTTP/HTTPS only, SSRF / loopback / metadata / sensitive port block)
/// - no embedded URL credentials (`user:pass@host`) due to pre-alpha unaudited TLS
pub fn validate_blood_browser_url(url: &str) -> Result<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(HgbError::InvalidInput("URL must not be empty".to_string()));
    }
    if trimmed.starts_with('-') {
        return Err(HgbError::Security(format!(
            "Blood Browser rejected flag-like URL '{trimmed}'"
        )));
    }
    if trimmed.contains('\0') || trimmed.chars().any(|c| c.is_control()) {
        return Err(HgbError::Security(
            "Blood Browser rejected URL containing NUL or control characters".to_string(),
        ));
    }

    AgentShieldLight::audit_url(trimmed)?;

    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| HgbError::Security(format!("Invalid URL '{trimmed}': {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(HgbError::Security(
            "Blood Browser rejected URL with embedded credentials (pre-alpha unaudited TLS stack)"
                .to_string(),
        ));
    }

    Ok(trimmed.to_string())
}

fn ensure_no_symlink_ancestors(path: &Path) -> Result<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(p) => current.push(p.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => current.push(component.as_os_str()),
            Component::Normal(seg) => {
                current.push(seg);
                match fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(HgbError::Security(format!(
                                "Refusing to traverse symlink component '{}'",
                                current.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) => return Err(HgbError::Io(e)),
                }
            }
        }
    }
    Ok(())
}

/// Validate a screenshot/PDF artifact output path (NUL guard, expected extension, no symlinks).
pub fn validate_output_artifact_path(out_path: &Path, expected_ext: &str) -> Result<PathBuf> {
    if path_contains_nul(out_path) {
        return Err(HgbError::Security(
            "Output path must not contain NUL bytes".to_string(),
        ));
    }
    let as_str = out_path.to_string_lossy();
    if as_str.trim().is_empty() || as_str.starts_with('-') {
        return Err(HgbError::Security(
            "Output path must be non-empty and must not start with '-'".to_string(),
        ));
    }

    let ext = out_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if ext != expected_ext.to_ascii_lowercase() {
        return Err(HgbError::InvalidInput(format!(
            "Output path '{}' must have '.{}' extension",
            out_path.display(),
            expected_ext
        )));
    }

    if let Ok(meta) = fs::symlink_metadata(out_path) {
        if meta.file_type().is_symlink() {
            return Err(HgbError::Security(format!(
                "Refusing to overwrite symlink '{}'",
                out_path.display()
            )));
        }
        if meta.is_dir() {
            return Err(HgbError::InvalidInput(format!(
                "Output path '{}' is a directory",
                out_path.display()
            )));
        }
    }

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_no_symlink_ancestors(parent)?;
        }
    }

    Ok(out_path.to_path_buf())
}

/// Validate and confine an output artifact path inside `jail` (blocks `..`, symlink escapes, wrong extension).
pub fn validate_output_artifact_path_in_jail(
    jail: &PathJail,
    rel_or_abs: &Path,
    expected_ext: &str,
) -> Result<PathBuf> {
    if path_contains_nul(rel_or_abs) {
        return Err(HgbError::Security(
            "Output path must not contain NUL bytes".to_string(),
        ));
    }
    let rel_str = if rel_or_abs.is_absolute() {
        let stripped = rel_or_abs.strip_prefix(jail.root()).map_err(|_| {
            HgbError::Security(format!(
                "Output path '{}' escapes workspace root '{}'",
                rel_or_abs.display(),
                jail.root().display()
            ))
        })?;
        stripped.to_string_lossy().to_string()
    } else {
        rel_or_abs.to_string_lossy().to_string()
    };
    let jailed = jail.check_boundary(&rel_str)?;
    validate_output_artifact_path(&jailed, expected_ext)
}

/// Minimal sanitized environment passed to `blood-browser` (strips all API keys / tokens / secrets).
pub fn build_sanitized_env() -> Vec<(String, String)> {
    const ALLOWED_KEYS: &[&str] = &[
        "PATH",
        "HOME",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ];
    let mut env_pairs = Vec::new();
    for key in ALLOWED_KEYS {
        if let Ok(val) = std::env::var(key) {
            if !val.contains('\0') {
                env_pairs.push(((*key).to_string(), val));
            }
        }
    }
    env_pairs
}

fn read_bounded_stream<R: Read>(mut reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::with_capacity(max_bytes.min(8192));
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(buf.len());
                if n <= remaining {
                    buf.extend_from_slice(&chunk[..n]);
                } else {
                    buf.extend_from_slice(&chunk[..remaining]);
                    truncated = true;
                    // Drain remaining bytes so child does not block on SIGPIPE/full pipe.
                    let mut sink = [0u8; 8192];
                    while let Ok(read_n) = reader.read(&mut sink) {
                        if read_n == 0 {
                            break;
                        }
                    }
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (buf, truncated)
}

fn run_blood_browser_cmd(
    bin: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<(i32, Vec<u8>, Vec<u8>)> {
    if path_contains_nul(bin) {
        return Err(HgbError::Security(
            "Blood Browser binary path contains NUL byte".to_string(),
        ));
    }
    let eff_timeout = timeout.min(MAX_BLOOD_BROWSER_TIMEOUT);
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .envs(build_sanitized_env())
        .spawn()
        .map_err(|e| {
            HgbError::Execution(format!(
                "Failed to spawn blood-browser '{}': {e}",
                bin.display()
            ))
        })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_handle = thread::spawn(move || {
        stdout_pipe
            .map(|r| read_bounded_stream(r, MAX_BLOOD_BROWSER_STDOUT_BYTES))
            .unwrap_or_default()
    });
    let err_handle = thread::spawn(move || {
        stderr_pipe
            .map(|r| read_bounded_stream(r, MAX_BLOOD_BROWSER_STDERR_BYTES))
            .unwrap_or_default()
    });

    let deadline = Instant::now() + eff_timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(HgbError::Execution(format!(
                        "blood-browser timed out after {}ms",
                        eff_timeout.as_millis()
                    )));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(HgbError::Execution(format!(
                    "Failed waiting for blood-browser: {e}"
                )));
            }
        }
    };

    let (stdout_bytes, _) = out_handle.join().unwrap_or_default();
    let (stderr_bytes, _) = err_handle.join().unwrap_or_default();
    Ok((status.code().unwrap_or(-1), stdout_bytes, stderr_bytes))
}

fn locate_blood_browser_binary(explicit_bin: Option<&Path>) -> Option<PathBuf> {
    if let Some(explicit) = explicit_bin {
        return fs::metadata(explicit)
            .ok()
            .filter(|m| m.is_file())
            .map(|_| explicit.to_path_buf());
    }

    if let Ok(env_bin) = std::env::var("HGB_BLOOD_BROWSER_BIN") {
        let p = PathBuf::from(env_bin.trim());
        if !p.as_os_str().is_empty() && !path_contains_nul(&p) && fs::metadata(&p).is_ok_and(|m| m.is_file()) {
            return Some(p);
        }
    }

    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        for rel in [
            ".blood/bin/blood-browser",
            ".cargo/bin/blood-browser",
            ".local/bin/blood-browser",
        ] {
            let candidate = home.join(rel);
            if fs::metadata(&candidate).is_ok_and(|m| m.is_file()) {
                return Some(candidate);
            }
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("blood-browser");
            if fs::metadata(&candidate).is_ok_and(|m| m.is_file()) {
                return Some(candidate);
            }
        }
    }

    None
}

/// Parse stdout returned by `blood-browser render --outputs markdown,html <url>`.
/// Supports structured JSON (`{"markdown": ..., "html": ..., "title": ...}`),
/// plain HTML, or direct Markdown output.
pub fn parse_render_stdout(url: &str, raw_stdout: &str) -> (String, String, Option<String>) {
    let trimmed = raw_stdout.trim();
    if trimmed.is_empty() {
        return (url.to_string(), String::new(), None);
    }

    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            let html = val.get("html").and_then(|v| v.as_str()).map(ToString::to_string);
            let title_json = val
                .get("title")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(md) = val.get("markdown").and_then(|v| v.as_str()) {
                let title = title_json.unwrap_or_else(|| {
                    html.as_deref()
                        .map(|h| WebBrowserEngine::html_to_clean_markdown(h).0)
                        .filter(|t| !t.is_empty())
                        .unwrap_or_else(|| url.to_string())
                });
                return (title, md.trim().to_string(), html);
            }
            if let Some(ref h) = html {
                let (t, md) = WebBrowserEngine::html_to_clean_markdown(h);
                let title = title_json.or_else(|| if t.is_empty() { None } else { Some(t) }).unwrap_or_else(|| url.to_string());
                return (title, md, html);
            }
        }
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("<!doctype html") || lower.starts_with("<html") || lower.contains("<body") {
        let (t, md) = WebBrowserEngine::html_to_clean_markdown(trimmed);
        let title = if t.is_empty() { url.to_string() } else { t };
        return (title, md, Some(trimmed.to_string()));
    }

    let heading_title = trimmed
        .lines()
        .find_map(|l| l.trim().strip_prefix("# ").map(str::trim))
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| url.to_string());
    (heading_title, trimmed.to_string(), None)
}

/// Real CLI-backed driver for the optional `blood-browser` binary.
#[derive(Debug, Clone, Default)]
pub struct SystemBloodBrowserDriver {
    explicit_bin: Option<PathBuf>,
}

impl SystemBloodBrowserDriver {
    /// Create a driver that auto-detects `blood-browser` from env, common dirs, and `PATH`.
    pub fn new() -> Self {
        Self { explicit_bin: None }
    }

    /// Create a driver pinned to an explicit binary path (disables global detect cache).
    pub fn with_binary(path: PathBuf) -> Self {
        Self {
            explicit_bin: Some(path),
        }
    }

    /// Return the standard MCP server JSON snippet for registering `blood-browser mcp`.
    pub fn mcp_config_json(bin: Option<&str>) -> serde_json::Value {
        serde_json::json!({
            "mcpServers": {
                "blood-browser": {
                    "command": bin.unwrap_or("blood-browser"),
                    "args": ["mcp"]
                }
            }
        })
    }

    /// Return a loopback-safe command hint for starting Blood Browser's CDP server.
    pub fn cdp_serve_command_hint(bin: Option<&str>, port: u16) -> String {
        format!(
            "{} serve --cdp --port {}",
            bin.unwrap_or("blood-browser"),
            port
        )
    }

    fn require_binary(&self) -> Result<PathBuf> {
        locate_blood_browser_binary(self.explicit_bin.as_deref()).ok_or_else(|| {
            HgbError::NotFound(
                "blood-browser binary not found (set HGB_BLOOD_BROWSER_BIN or add blood-browser to PATH)"
                    .to_string(),
            )
        })
    }
}

impl BloodBrowserDriver for SystemBloodBrowserDriver {
    fn detect(&self) -> BloodBrowserStatus {
        let use_cache = self.explicit_bin.is_none();
        if use_cache {
            if let Ok(lock) = DETECT_CACHE.read() {
                if let Some((instant, ref cached)) = *lock {
                    if instant.elapsed() < Duration::from_secs(DETECT_CACHE_TTL_SECS) {
                        return cached.clone();
                    }
                }
            }
        }

        let status = match locate_blood_browser_binary(self.explicit_bin.as_deref()) {
            None => BloodBrowserStatus::unavailable(
                "blood-browser not installed (auto-fallback to reqwest HTTP engine active)",
            ),
            Some(bin) => {
                let bin_str = bin.display().to_string();
                match run_blood_browser_cmd(&bin, &["--version"], DETECT_TIMEOUT) {
                    Ok((0, out, _)) => {
                        let ver = String::from_utf8_lossy(&out)
                            .lines()
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        let version = if ver.is_empty() { None } else { Some(ver.clone()) };
                        BloodBrowserStatus {
                            available: true,
                            binary_path: Some(bin_str),
                            version,
                            cdp_supported: true,
                            mcp_supported: true,
                            tls_warning: TLS_WARNING_MSG.to_string(),
                            message: if ver.is_empty() {
                                "blood-browser detected".to_string()
                            } else {
                                ver
                            },
                        }
                    }
                    Ok((code, _, err)) => {
                        let err_msg = String::from_utf8_lossy(&err).trim().to_string();
                        BloodBrowserStatus::unavailable(format!(
                            "blood-browser probe exited with code {code}: {err_msg}"
                        ))
                    }
                    Err(e) => BloodBrowserStatus::unavailable(format!(
                        "blood-browser probe failed: {e}"
                    )),
                }
            }
        };

        if use_cache {
            if let Ok(mut lock) = DETECT_CACHE.write() {
                *lock = Some((Instant::now(), status.clone()));
            }
        }
        status
    }

    fn render_url(&self, url: &str, timeout: Duration) -> Result<BloodBrowserRenderOutput> {
        let valid_url = validate_blood_browser_url(url)?;
        let bin = self.require_binary()?;
        let start = Instant::now();

        let render_res = run_blood_browser_cmd(
            &bin,
            &["render", "--outputs", "markdown,html", &valid_url],
            timeout,
        );

        let (title, markdown, html) = match render_res {
            Ok((0, out, _)) => {
                let text = String::from_utf8_lossy(&out);
                let parsed = parse_render_stdout(&valid_url, &text);
                if parsed.1.trim().is_empty() {
                    let html_text = self.html_url(&valid_url, timeout)?;
                    let (t, md) = WebBrowserEngine::html_to_clean_markdown(&html_text);
                    let title = if t.is_empty() { valid_url.clone() } else { t };
                    (title, md, Some(html_text))
                } else {
                    parsed
                }
            }
            _ => {
                let html_text = self.html_url(&valid_url, timeout)?;
                let (t, md) = WebBrowserEngine::html_to_clean_markdown(&html_text);
                let title = if t.is_empty() { valid_url.clone() } else { t };
                (title, md, Some(html_text))
            }
        };

        AgentShieldLight::audit_payload(&markdown)?;

        Ok(BloodBrowserRenderOutput {
            url: valid_url,
            title,
            markdown,
            html,
            duration_ms: start.elapsed().as_millis() as u64,
            backend: "blood-browser".to_string(),
        })
    }

    fn html_url(&self, url: &str, timeout: Duration) -> Result<String> {
        let valid_url = validate_blood_browser_url(url)?;
        let bin = self.require_binary()?;
        let (code, out, err) = run_blood_browser_cmd(&bin, &["html", &valid_url], timeout)?;
        if code != 0 {
            let msg = String::from_utf8_lossy(&err).trim().to_string();
            return Err(HgbError::Execution(format!(
                "blood-browser html failed (exit {code}): {msg}"
            )));
        }
        Ok(String::from_utf8_lossy(&out).to_string())
    }

    fn screenshot_url(&self, url: &str, out_path: &Path, timeout: Duration) -> Result<PathBuf> {
        let valid_url = validate_blood_browser_url(url)?;
        let valid_out = validate_output_artifact_path(out_path, "png")?;
        let bin = self.require_binary()?;
        let out_str = valid_out.to_string_lossy();
        let (code, _, err) = run_blood_browser_cmd(
            &bin,
            &["screenshot", &valid_url, &out_str],
            timeout,
        )?;
        if code != 0 {
            let msg = String::from_utf8_lossy(&err).trim().to_string();
            return Err(HgbError::Execution(format!(
                "blood-browser screenshot failed (exit {code}): {msg}"
            )));
        }
        let meta = fs::symlink_metadata(&valid_out).map_err(HgbError::Io)?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
            return Err(HgbError::Execution(format!(
                "blood-browser screenshot did not produce a non-empty regular file at '{}'",
                valid_out.display()
            )));
        }
        Ok(valid_out)
    }

    fn pdf_url(&self, url: &str, out_path: &Path, timeout: Duration) -> Result<PathBuf> {
        let valid_url = validate_blood_browser_url(url)?;
        let valid_out = validate_output_artifact_path(out_path, "pdf")?;
        let bin = self.require_binary()?;
        let out_str = valid_out.to_string_lossy();
        let (code, _, err) = run_blood_browser_cmd(
            &bin,
            &["pdf", &valid_url, &out_str],
            timeout,
        )?;
        if code != 0 {
            let msg = String::from_utf8_lossy(&err).trim().to_string();
            return Err(HgbError::Execution(format!(
                "blood-browser pdf failed (exit {code}): {msg}"
            )));
        }
        let meta = fs::symlink_metadata(&valid_out).map_err(HgbError::Io)?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
            return Err(HgbError::Execution(format!(
                "blood-browser pdf did not produce a non-empty regular file at '{}'",
                valid_out.display()
            )));
        }
        Ok(valid_out)
    }
}

/// Mockable [`BloodBrowserDriver`] for deterministic unit and integration testing.
pub struct MockBloodBrowserDriver {
    available: bool,
    version: String,
    render_response: Mutex<Result<BloodBrowserRenderOutput>>,
    calls: AtomicUsize,
}

impl MockBloodBrowserDriver {
    pub fn unavailable() -> Self {
        Self {
            available: false,
            version: String::new(),
            render_response: Mutex::new(Err(HgbError::NotFound("mock unavailable".to_string()))),
            calls: AtomicUsize::new(0),
        }
    }

    pub fn with_render_output(version: impl Into<String>, output: BloodBrowserRenderOutput) -> Self {
        Self {
            available: true,
            version: version.into(),
            render_response: Mutex::new(Ok(output)),
            calls: AtomicUsize::new(0),
        }
    }

    pub fn with_render_error(version: impl Into<String>, err: HgbError) -> Self {
        Self {
            available: true,
            version: version.into(),
            render_response: Mutex::new(Err(err)),
            calls: AtomicUsize::new(0),
        }
    }

    pub fn call_count(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl BloodBrowserDriver for MockBloodBrowserDriver {
    fn detect(&self) -> BloodBrowserStatus {
        if !self.available {
            return BloodBrowserStatus::unavailable("mock blood-browser unavailable");
        }
        BloodBrowserStatus {
            available: true,
            binary_path: Some("/mock/blood-browser".to_string()),
            version: Some(self.version.clone()),
            cdp_supported: true,
            mcp_supported: true,
            tls_warning: TLS_WARNING_MSG.to_string(),
            message: self.version.clone(),
        }
    }

    fn render_url(&self, url: &str, _timeout: Duration) -> Result<BloodBrowserRenderOutput> {
        let _valid = validate_blood_browser_url(url)?;
        self.calls.fetch_add(1, Ordering::Relaxed);
        let guard = self
            .render_response
            .lock()
            .map_err(|_| HgbError::Execution("mock mutex poisoned".to_string()))?;
        match &*guard {
            Ok(out) => {
                AgentShieldLight::audit_payload(&out.markdown)?;
                Ok(out.clone())
            }
            Err(e) => Err(HgbError::Execution(e.to_string())),
        }
    }

    fn html_url(&self, url: &str, _timeout: Duration) -> Result<String> {
        let _valid = validate_blood_browser_url(url)?;
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok("<html><body><h1>Mock</h1></body></html>".to_string())
    }

    fn screenshot_url(&self, url: &str, out_path: &Path, _timeout: Duration) -> Result<PathBuf> {
        let _valid = validate_blood_browser_url(url)?;
        let out = validate_output_artifact_path(out_path, "png")?;
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(out)
    }

    fn pdf_url(&self, url: &str, out_path: &Path, _timeout: Duration) -> Result<PathBuf> {
        let _valid = validate_blood_browser_url(url)?;
        let out = validate_output_artifact_path(out_path, "pdf")?;
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_browser_backend_mode_parsing() {
        assert_eq!(BrowserBackendMode::parse("auto").expect("auto"), BrowserBackendMode::Auto);
        assert_eq!(BrowserBackendMode::parse("blood").expect("blood"), BrowserBackendMode::Blood);
        assert_eq!(
            BrowserBackendMode::parse("blood-browser").expect("blood-browser"),
            BrowserBackendMode::Blood
        );
        assert_eq!(BrowserBackendMode::parse("http").expect("http"), BrowserBackendMode::Http);
        assert_eq!(BrowserBackendMode::parse("reqwest").expect("reqwest"), BrowserBackendMode::Http);
        assert!(BrowserBackendMode::parse("chrome").is_err());
    }

    #[test]
    fn test_validate_blood_browser_url_blocks_ssrf_credentials_and_flags() {
        assert!(validate_blood_browser_url("https://example.com/docs").is_ok());
        assert!(validate_blood_browser_url("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_blood_browser_url("http://localhost:8080/").is_err());
        assert!(validate_blood_browser_url("http://127.0.0.1:11434/api/tags").is_err());
        assert!(validate_blood_browser_url("file:///etc/passwd").is_err());
        assert!(validate_blood_browser_url("https://user:secret@example.com/").is_err());
        assert!(validate_blood_browser_url("-flag").is_err());
        assert!(validate_blood_browser_url("https://example.com/\0bad").is_err());
    }

    #[test]
    fn test_sanitized_env_strips_api_keys() {
        std::env::set_var("OPENAI_API_KEY", "sk-should-never-leak");
        std::env::set_var("ANTHROPIC_API_KEY", "sk-ant-should-never-leak");
        std::env::set_var("GEMINI_API_KEY", "AIza-should-never-leak");
        let env_pairs = build_sanitized_env();
        let keys: Vec<&str> = env_pairs.iter().map(|(k, _)| k.as_str()).collect();
        assert!(!keys.contains(&"OPENAI_API_KEY"));
        assert!(!keys.contains(&"ANTHROPIC_API_KEY"));
        assert!(!keys.contains(&"GEMINI_API_KEY"));
    }

    #[test]
    fn test_validate_output_artifact_path_rejects_wrong_ext_nul_and_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ok_png = dir.path().join("shot.png");
        assert!(validate_output_artifact_path(&ok_png, "png").is_ok());
        assert!(validate_output_artifact_path(&dir.path().join("shot.jpg"), "png").is_err());
        assert!(validate_output_artifact_path(Path::new("bad\0.png"), "png").is_err());
        assert!(validate_output_artifact_path(Path::new("-out.png"), "png").is_err());

        #[cfg(unix)]
        {
            let target = dir.path().join("real.png");
            fs::write(&target, b"png").expect("write");
            let link = dir.path().join("link.png");
            std::os::unix::fs::symlink(&target, &link).expect("symlink");
            assert!(validate_output_artifact_path(&link, "png").is_err());
        }

        let jail = PathJail::new(dir.path()).expect("jail");
        assert!(validate_output_artifact_path_in_jail(&jail, Path::new("../escape.png"), "png").is_err());
        assert!(validate_output_artifact_path_in_jail(&jail, Path::new("ok.pdf"), "pdf").is_ok());
    }

    #[test]
    fn test_system_driver_detect_gracefully_degrades_when_missing() {
        let driver = SystemBloodBrowserDriver::with_binary(PathBuf::from(
            "/nonexistent/path/to/blood-browser-missing",
        ));
        let status = driver.detect();
        assert!(!status.available);
        assert!(status.tls_warning.contains("pre-alpha"));
        assert!(status.tls_warning.contains("TLS"));
        let mcp = SystemBloodBrowserDriver::mcp_config_json(None);
        assert_eq!(mcp["mcpServers"]["blood-browser"]["args"][0], "mcp");
        assert_eq!(
            SystemBloodBrowserDriver::cdp_serve_command_hint(None, 9222),
            "blood-browser serve --cdp --port 9222"
        );
    }

    #[test]
    fn test_parse_render_stdout_markdown_json_and_html() {
        let json_out = r##"{"title":"Docs","markdown":"# Hello\nworld","html":"<h1>Hello</h1>"}"##;
        let (t1, md1, html1) = parse_render_stdout("https://example.com", json_out);
        assert_eq!(t1, "Docs");
        assert_eq!(md1, "# Hello\nworld");
        assert!(html1.is_some());

        let html_out = "<html><head><title>HTML Page</title></head><body><h1>Hi</h1><p>Body</p></body></html>";
        let (t2, md2, html2) = parse_render_stdout("https://example.com", html_out);
        assert_eq!(t2, "HTML Page");
        assert!(md2.contains("# Hi"));
        assert!(html2.is_some());

        let md_out = "# Pure MD\n\nContent here.";
        let (t3, md3, html3) = parse_render_stdout("https://example.com", md_out);
        assert_eq!(t3, "Pure MD");
        assert!(md3.contains("Content here."));
        assert!(html3.is_none());
    }
}
