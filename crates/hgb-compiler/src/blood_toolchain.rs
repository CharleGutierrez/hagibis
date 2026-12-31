//! # Optional Blood Language Toolchain Driver (`blood_toolchain`)
//!
//! Provides a bounded, optional, mockable driver around the external `blood` CLI
//! toolchain (`--version`, `check`, `test`, `build --target wasm32-wasip1`) while
//! reusing Hagibis's canonical algebraic-effect extractor from
//! `hgb_wasm_kernel::blood_effects`.
//!
//! ## Safety & Resource Bounds
//! - External `blood` binary is strictly optional: missing binaries degrade cleanly
//!   to `available: false` without panicking or failing callers hard.
//! - Strict subprocess timeouts:
//!   - `detect`: 5 seconds
//!   - `check`: 15 seconds
//!   - `test`: 30 seconds
//!   - `build_wasm`: 30 seconds
//! - Timeout enforcement uses non-blocking `try_wait()` polling followed by
//!   `child.kill()` and `child.wait()`.
//! - Strict combined stdout + stderr capture cap of `256 KiB` (`BLOOD_MAX_OUTPUT_BYTES`),
//!   read on dedicated helper threads so pipes cannot deadlock.
//! - Rejects paths containing embedded NUL bytes before spawning any subprocess.

use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};

use hgb_wasm_kernel::blood_effects::{
    extract_blood_effects, extract_blood_effects_from_compiler_output, BloodEffect,
    BloodEffectReport,
};

/// Strict timeout for `blood --version` detection.
pub const BLOOD_DETECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Strict timeout for `blood check`.
pub const BLOOD_CHECK_TIMEOUT: Duration = Duration::from_secs(15);
/// Strict timeout for `blood test`.
pub const BLOOD_TEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Strict timeout for `blood build --target wasm32-wasip1`.
pub const BLOOD_BUILD_TIMEOUT: Duration = Duration::from_secs(30);
/// Strict combined stdout + stderr byte cap (256 KiB).
pub const BLOOD_MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// Maximum source file size read directly for static effect extraction (1 MiB).
const MAX_SOURCE_READ_BYTES: usize = 1024 * 1024;
/// Polling interval when waiting for bounded subprocess termination.
const SUBPROCESS_POLL_INTERVAL: Duration = Duration::from_millis(15);

/// Availability and version metadata for the optional `blood` CLI binary.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BloodToolchainStatus {
    pub available: bool,
    pub version: Option<String>,
    pub binary_path: Option<String>,
    pub message: String,
}

/// Normalized severity level for Blood compiler diagnostics.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BloodDiagnosticSeverity {
    Error,
    Warning,
    Note,
}

/// Structured compiler diagnostic emitted by `blood check` or `blood build`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BloodDiagnostic {
    pub file: Option<String>,
    pub line: Option<u32>,
    pub column: Option<u32>,
    pub severity: BloodDiagnosticSeverity,
    pub message: String,
    pub effect_error: Option<String>,
}

/// Shrunk counterexample produced by a failing Blood property test.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ShrunkCounterexample {
    pub test_name: String,
    pub property: String,
    pub minimal_input: String,
    pub failure_message: String,
    pub shrink_steps: u32,
}

/// Result of running `blood check` on a Blood source file or package path.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BloodCheckResult {
    pub ok: bool,
    pub available: bool,
    pub diagnostics: Vec<BloodDiagnostic>,
    pub effect_report: Option<BloodEffectReport>,
    pub duration_ms: u64,
    pub raw_output_truncated: bool,
}

/// Result of running `blood test` on a Blood source file or package path.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BloodTestResult {
    pub ok: bool,
    pub available: bool,
    pub passed: u32,
    pub failed: u32,
    pub counterexamples: Vec<ShrunkCounterexample>,
    pub duration_ms: u64,
    pub raw_output_truncated: bool,
}

/// Result of compiling a Blood source file to a WASM artifact.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BloodWasmBuildResult {
    pub ok: bool,
    pub available: bool,
    pub output_path: Option<String>,
    pub wasm_bytes_len: usize,
    pub diagnostics: Vec<BloodDiagnostic>,
    pub effect_report: Option<BloodEffectReport>,
    pub duration_ms: u64,
}

/// Abstraction over the optional Blood toolchain for mocking and testing.
pub trait BloodToolchain: Send + Sync {
    fn detect(&self) -> BloodToolchainStatus;
    fn check(&self, path: &Path) -> BloodCheckResult;
    fn test(&self, path: &Path) -> BloodTestResult;
    fn build_wasm(&self, src: &Path, out_wasm: &Path) -> BloodWasmBuildResult;
}

// ============================================================================
// Bounded Subprocess Execution Helpers
// ============================================================================

#[derive(Debug)]
pub(crate) struct BoundedCommandOutput {
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
    pub timed_out: bool,
    pub duration_ms: u64,
}

#[derive(Debug)]
pub(crate) enum BoundedCommandError {
    NotFound(#[allow(dead_code)] String),
    Spawn(String),
}

/// Reads at most `max_bytes` from `reader`, returning `(captured_bytes, truncated)`.
pub fn read_bounded_bytes<R: Read>(mut reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];

    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };

        let remaining = max_bytes.saturating_sub(out.len());
        if remaining == 0 {
            truncated = true;
            // Drain further bytes briefly? Caller bounds wall time or passes finite streams.
            // Stop storing immediately so memory never exceeds `max_bytes`.
            break;
        }
        let take = n.min(remaining);
        out.extend_from_slice(&buf[..take]);
        if take < n {
            truncated = true;
            break;
        }
    }

    (out, truncated)
}

fn read_stream_shared_budget<R: Read>(
    mut reader: R,
    max_total_bytes: usize,
    shared_total: Arc<AtomicUsize>,
    shared_truncated: Arc<AtomicBool>,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];

    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };

        let mut current = shared_total.load(Ordering::Relaxed);
        loop {
            if current >= max_total_bytes {
                shared_truncated.store(true, Ordering::Release);
                break;
            }
            let avail = max_total_bytes - current;
            let take = n.min(avail);
            match shared_total.compare_exchange_weak(
                current,
                current + take,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        shared_truncated.store(true, Ordering::Release);
                    }
                    break;
                }
                Err(actual) => current = actual,
            }
        }
    }

    out
}

/// Runs an external command with a hard wall-clock timeout and shared stdout+stderr byte cap.
pub(crate) fn run_bounded_command(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<BoundedCommandOutput, BoundedCommandError> {
    let start = Instant::now();
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                BoundedCommandError::NotFound(e.to_string())
            } else {
                BoundedCommandError::Spawn(e.to_string())
            }
        })?;

    let shared_total = Arc::new(AtomicUsize::new(0));
    let shared_truncated = Arc::new(AtomicBool::new(false));

    let (tx_out, rx_out) = mpsc::sync_channel(1);
    if let Some(stdout) = child.stdout.take() {
        let total = Arc::clone(&shared_total);
        let trunc = Arc::clone(&shared_truncated);
        thread::spawn(move || {
            let bytes = read_stream_shared_budget(stdout, max_output_bytes, total, trunc);
            let _ = tx_out.send(bytes);
        });
    } else {
        let _ = tx_out.send(Vec::new());
    }

    let (tx_err, rx_err) = mpsc::sync_channel(1);
    if let Some(stderr) = child.stderr.take() {
        let total = Arc::clone(&shared_total);
        let trunc = Arc::clone(&shared_truncated);
        thread::spawn(move || {
            let bytes = read_stream_shared_budget(stderr, max_output_bytes, total, trunc);
            let _ = tx_err.send(bytes);
        });
    } else {
        let _ = tx_err.send(Vec::new());
    }

    let mut timed_out = false;
    let mut success = false;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                success = status.success();
                break;
            }
            Ok(None) => {
                let elapsed = start.elapsed();
                if elapsed >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                let remaining = timeout.saturating_sub(elapsed);
                thread::sleep(remaining.min(SUBPROCESS_POLL_INTERVAL));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }

    let drain_wait = if timed_out {
        Duration::from_millis(200)
    } else {
        Duration::from_secs(2)
    };
    let stdout = rx_out.recv_timeout(drain_wait).unwrap_or_default();
    let stderr = rx_err.recv_timeout(drain_wait).unwrap_or_default();
    let truncated = shared_truncated.load(Ordering::Acquire);

    Ok(BoundedCommandOutput {
        success,
        stdout,
        stderr,
        truncated,
        timed_out,
        duration_ms: start.elapsed().as_millis() as u64,
    })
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

fn validate_cli_path(path: &Path) -> Result<String, String> {
    if path_contains_nul(path) {
        return Err("path rejected: embedded NUL byte detected".to_string());
    }
    let s = path
        .to_str()
        .ok_or_else(|| "path rejected: non-UTF-8 path".to_string())?;
    if s.trim().is_empty() {
        return Err("path rejected: empty path".to_string());
    }
    if s.starts_with('-') {
        return Err("path rejected: leading '-' could be interpreted as a CLI option".to_string());
    }
    Ok(s.to_string())
}

fn resolve_binary_path(binary: &str) -> Option<String> {
    let candidate = Path::new(binary);
    if candidate.components().count() > 1 || candidate.is_absolute() {
        return if candidate.is_file() {
            Some(candidate.to_string_lossy().into_owned())
        } else {
            None
        };
    }

    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let full: PathBuf = dir.join(binary);
        if full.is_file() {
            return Some(full.to_string_lossy().into_owned());
        }
    }
    None
}

fn extract_source_effects_bounded(path: &Path) -> Option<BloodEffectReport> {
    let file = fs::File::open(path).ok()?;
    let (bytes, truncated) = read_bounded_bytes(file, MAX_SOURCE_READ_BYTES);
    let src = String::from_utf8_lossy(&bytes);
    let mut report = extract_blood_effects(&src);
    if truncated {
        report.unparseable_effect_clauses.push(format!(
            "source '{}' exceeded {} byte static effect extraction cap; failing closed",
            path.display(),
            MAX_SOURCE_READ_BYTES
        ));
        report.extracted_effects.remove(&BloodEffect::Pure);
    }
    Some(report)
}

fn merge_effect_reports(
    source_report: Option<BloodEffectReport>,
    compiler_output: &str,
) -> Option<BloodEffectReport> {
    let trimmed = compiler_output.trim();
    let compiler_report = if trimmed.is_empty() {
        None
    } else {
        Some(extract_blood_effects_from_compiler_output(trimmed))
    };

    match (source_report, compiler_report) {
        (None, None) => None,
        (Some(s), None) => Some(s),
        (None, Some(c)) => Some(c),
        (Some(mut s), Some(c)) => {
            let compiler_has_non_pure = c
                .extracted_effects
                .iter()
                .any(|e| !matches!(e, BloodEffect::Pure));
            let source_has_non_pure = s
                .extracted_effects
                .iter()
                .any(|e| !matches!(e, BloodEffect::Pure));
            if compiler_has_non_pure {
                s.extracted_effects.extend(c.extracted_effects);
                if source_has_non_pure || s.extracted_effects.len() > 1 {
                    s.extracted_effects.remove(&BloodEffect::Pure);
                }
            } else if !source_has_non_pure {
                s.extracted_effects.extend(c.extracted_effects);
            }

            for sig in c.function_signatures {
                if !s
                    .function_signatures
                    .iter()
                    .any(|existing| existing.name == sig.name && existing.line == sig.line)
                {
                    s.function_signatures.push(sig);
                }
            }
            for clause in c.unparseable_effect_clauses {
                if !s.unparseable_effect_clauses.contains(&clause) {
                    s.unparseable_effect_clauses.push(clause);
                }
            }
            Some(s)
        }
    }
}

fn combine_outputs(stdout: &[u8], stderr: &[u8]) -> String {
    let out = String::from_utf8_lossy(stdout);
    let err = String::from_utf8_lossy(stderr);
    match (out.is_empty(), err.is_empty()) {
        (true, true) => String::new(),
        (false, true) => out.into_owned(),
        (true, false) => err.into_owned(),
        (false, false) => format!("{out}\n{err}"),
    }
}

// ============================================================================
// Diagnostic & Counterexample Parsers
// ============================================================================

fn parse_severity(raw: &str) -> Option<BloodDiagnosticSeverity> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "error" | "fatal" | "err" => Some(BloodDiagnosticSeverity::Error),
        "warning" | "warn" => Some(BloodDiagnosticSeverity::Warning),
        "note" | "info" | "help" => Some(BloodDiagnosticSeverity::Note),
        _ => None,
    }
}

fn detect_effect_error(message: &str) -> Option<String> {
    let lower = message.to_ascii_lowercase();
    let direct_match = [
        "unhandled effect",
        "effect mismatch",
        "effect error",
        "effect violation",
        "undeclared effect",
        "forbidden effect",
        "missing effect",
        "invalid effect",
        "unknown effect",
        "unparseable effect",
        "malformed effect",
    ]
    .iter()
    .any(|needle| lower.contains(needle));

    let paired_match = lower.contains("effect")
        && [
            "not allowed",
            "denied",
            "incompatible",
            "required",
            "cannot perform",
            "not permitted",
            "disallowed",
        ]
        .iter()
        .any(|needle| lower.contains(needle));

    if direct_match || paired_match {
        Some(message.trim().to_string())
    } else {
        None
    }
}

fn parse_json_diagnostic(line: &str) -> Option<BloodDiagnostic> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let obj = value.as_object()?;
    let message = obj
        .get("message")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();

    let severity = obj
        .get("severity")
        .or_else(|| obj.get("level"))
        .and_then(|v| v.as_str())
        .and_then(parse_severity)
        .unwrap_or(BloodDiagnosticSeverity::Error);

    let first_span = obj
        .get("spans")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|v| v.as_object());

    let file = obj
        .get("file")
        .or_else(|| obj.get("filename"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            first_span
                .and_then(|s| s.get("file_name"))
                .and_then(|v| v.as_str())
        })
        .map(|s| s.to_string());

    let line_num = obj
        .get("line")
        .or_else(|| obj.get("lineno"))
        .and_then(|v| v.as_u64())
        .or_else(|| {
            first_span
                .and_then(|s| s.get("line_start"))
                .and_then(|v| v.as_u64())
        })
        .and_then(|v| u32::try_from(v).ok());

    let column = obj
        .get("column")
        .or_else(|| obj.get("col"))
        .and_then(|v| v.as_u64())
        .or_else(|| {
            first_span
                .and_then(|s| s.get("column_start"))
                .and_then(|v| v.as_u64())
        })
        .and_then(|v| u32::try_from(v).ok());

    let explicit_effect_err = obj
        .get("effect_error")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let effect_error = explicit_effect_err.or_else(|| detect_effect_error(&message));

    Some(BloodDiagnostic {
        file,
        line: line_num,
        column,
        severity,
        message,
        effect_error,
    })
}

fn diag_re_file_line_col() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(.+?):(\d+):(\d+):\s*(?i)(error|warning|warn|note|help|fatal)(?:\[[^\]]+\])?:\s*(.+)$").ok()
    })
    .as_ref()
}

fn diag_re_file_line() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(.+?):(\d+):\s*(?i)(error|warning|warn|note|help|fatal)(?:\[[^\]]+\])?:\s*(.+)$").ok()
    })
    .as_ref()
}

fn diag_re_bare_severity() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?i)(error|warning|warn|note|help|fatal)(?:\[[^\]]+\])?:\s*(.+)$").ok()
    })
    .as_ref()
}

/// Parses Blood compiler text and JSON-line diagnostics, including effect errors.
pub fn parse_blood_diagnostics(output: &str) -> Vec<BloodDiagnostic> {
    let mut diagnostics = Vec::new();

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with('{') && line.ends_with('}') {
            if let Some(diag) = parse_json_diagnostic(line) {
                diagnostics.push(diag);
                continue;
            }
        }

        if let Some(caps) = diag_re_file_line_col().and_then(|re| re.captures(line)) {
            let file = caps.get(1).map(|m| m.as_str().trim().to_string());
            let line_num = caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok());
            let col = caps.get(3).and_then(|m| m.as_str().parse::<u32>().ok());
            let severity = caps
                .get(4)
                .and_then(|m| parse_severity(m.as_str()))
                .unwrap_or(BloodDiagnosticSeverity::Error);
            let message = caps
                .get(5)
                .map(|m| m.as_str().trim().to_string())
                .unwrap_or_default();
            let effect_error = detect_effect_error(&message);
            diagnostics.push(BloodDiagnostic {
                file,
                line: line_num,
                column: col,
                severity,
                message,
                effect_error,
            });
            continue;
        }

        if let Some(caps) = diag_re_file_line().and_then(|re| re.captures(line)) {
            let file = caps.get(1).map(|m| m.as_str().trim().to_string());
            let line_num = caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok());
            let severity = caps
                .get(3)
                .and_then(|m| parse_severity(m.as_str()))
                .unwrap_or(BloodDiagnosticSeverity::Error);
            let message = caps
                .get(4)
                .map(|m| m.as_str().trim().to_string())
                .unwrap_or_default();
            let effect_error = detect_effect_error(&message);
            diagnostics.push(BloodDiagnostic {
                file,
                line: line_num,
                column: None,
                severity,
                message,
                effect_error,
            });
            continue;
        }

        if let Some(caps) = diag_re_bare_severity().and_then(|re| re.captures(line)) {
            let severity = caps
                .get(1)
                .and_then(|m| parse_severity(m.as_str()))
                .unwrap_or(BloodDiagnosticSeverity::Error);
            let message = caps
                .get(2)
                .map(|m| m.as_str().trim().to_string())
                .unwrap_or_default();
            let effect_error = detect_effect_error(&message);
            diagnostics.push(BloodDiagnostic {
                file: None,
                line: None,
                column: None,
                severity,
                message,
                effect_error,
            });
            continue;
        }

        if let Some(eff_err) = detect_effect_error(line) {
            diagnostics.push(BloodDiagnostic {
                file: None,
                line: None,
                column: None,
                severity: BloodDiagnosticSeverity::Error,
                message: line.to_string(),
                effect_error: Some(eff_err),
            });
        }
    }

    diagnostics
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn test_re_summary() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(\d+)\s+passed\s*[;,]\s*(\d+)\s+failed").ok())
        .as_ref()
}

fn test_re_status_line() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^test\s+([^\s]+)\s+\.\.\.\s+(?i)(ok|pass|passed|failed|fail)\b").ok()
    })
    .as_ref()
}

fn test_re_stdout_header() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^----\s+([^\s]+)\s+(?:stdout|stderr)\s+----$").ok())
        .as_ref()
}

fn test_re_shrink_steps() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(?:shrink\s+steps?\s*[:=]\s*|shrunk\s+in\s+|steps?\s*[:=]\s*)(\d+)").ok())
        .as_ref()
}

#[derive(Default)]
struct CounterexampleBuilder {
    test_name: String,
    property: Option<String>,
    minimal_input: Option<String>,
    failure_message: Option<String>,
    shrink_steps: u32,
}

impl CounterexampleBuilder {
    fn has_evidence(&self) -> bool {
        self.property.is_some()
            || self.minimal_input.is_some()
            || self.failure_message.is_some()
    }

    fn finish(self) -> Option<ShrunkCounterexample> {
        if !self.has_evidence() {
            return None;
        }
        Some(ShrunkCounterexample {
            test_name: if self.test_name.is_empty() {
                "unknown_test".to_string()
            } else {
                self.test_name
            },
            property: self.property.unwrap_or_else(|| "unspecified".to_string()),
            minimal_input: self.minimal_input.unwrap_or_default(),
            failure_message: self
                .failure_message
                .unwrap_or_else(|| "property violated".to_string()),
            shrink_steps: self.shrink_steps,
        })
    }
}

fn parse_json_counterexample(line: &str) -> Option<ShrunkCounterexample> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let obj = value.as_object()?;
    let minimal_input = obj
        .get("minimal_input")
        .or_else(|| obj.get("counterexample"))
        .and_then(|v| v.as_str())?
        .to_string();
    let test_name = obj
        .get("test_name")
        .or_else(|| obj.get("test"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown_test")
        .to_string();
    let property = obj
        .get("property")
        .and_then(|v| v.as_str())
        .unwrap_or("unspecified")
        .to_string();
    let failure_message = obj
        .get("failure_message")
        .or_else(|| obj.get("message"))
        .or_else(|| obj.get("error"))
        .and_then(|v| v.as_str())
        .unwrap_or("property violated")
        .to_string();
    let shrink_steps = obj
        .get("shrink_steps")
        .or_else(|| obj.get("steps"))
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);

    Some(ShrunkCounterexample {
        test_name,
        property,
        minimal_input,
        failure_message,
        shrink_steps,
    })
}

/// Parses `blood test` output into `(passed, failed, counterexamples)`.
pub fn parse_blood_test_output(output: &str) -> (u32, u32, Vec<ShrunkCounterexample>) {
    let mut line_passed = 0u32;
    let mut line_failed = 0u32;
    let mut summary_counts: Option<(u32, u32)> = None;
    let mut counterexamples = Vec::new();
    let mut current: Option<CounterexampleBuilder> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with('{') && line.ends_with('}') {
            if let Some(ce) = parse_json_counterexample(line) {
                counterexamples.push(ce);
                continue;
            }
        }

        if let Some(caps) = test_re_summary().and_then(|re| re.captures(line)) {
            let p = caps
                .get(1)
                .and_then(|m| m.as_str().parse::<u32>().ok())
                .unwrap_or(0);
            let f = caps
                .get(2)
                .and_then(|m| m.as_str().parse::<u32>().ok())
                .unwrap_or(0);
            summary_counts = Some((p, f));
            continue;
        }

        if let Some(caps) = test_re_status_line().and_then(|re| re.captures(line)) {
            let name = caps
                .get(1)
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
            let status = caps
                .get(2)
                .map(|m| m.as_str().to_ascii_lowercase())
                .unwrap_or_default();
            if status == "ok" || status == "pass" || status == "passed" {
                line_passed = line_passed.saturating_add(1);
            } else {
                line_failed = line_failed.saturating_add(1);
                if let Some(prev) = current.take().and_then(CounterexampleBuilder::finish) {
                    counterexamples.push(prev);
                }
                current = Some(CounterexampleBuilder {
                    test_name: name,
                    ..Default::default()
                });
            }
            continue;
        }

        if let Some(caps) = test_re_stdout_header().and_then(|re| re.captures(line)) {
            if let Some(prev) = current.take().and_then(CounterexampleBuilder::finish) {
                counterexamples.push(prev);
            }
            let name = caps
                .get(1)
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
            current = Some(CounterexampleBuilder {
                test_name: name,
                ..Default::default()
            });
            continue;
        }

        if let Some(rest) = strip_prefix_ci(line, "test ") {
            if let Some((name, tail)) = rest.split_once(':') {
                let tail_lower = tail.to_ascii_lowercase();
                if tail_lower.contains("fail") {
                    line_failed = line_failed.saturating_add(1);
                    if let Some(prev) = current.take().and_then(CounterexampleBuilder::finish) {
                        counterexamples.push(prev);
                    }
                    let msg = tail.trim();
                    current = Some(CounterexampleBuilder {
                        test_name: name.trim().to_string(),
                        failure_message: if msg.is_empty() {
                            None
                        } else {
                            Some(msg.to_string())
                        },
                        ..Default::default()
                    });
                    continue;
                }
            }
        }

        if let Some(val) = strip_prefix_ci(line, "property:") {
            let b = current.get_or_insert_with(CounterexampleBuilder::default);
            b.property = Some(val.trim().to_string());
            continue;
        }

        if let Some(val) = strip_prefix_ci(line, "minimal input:")
            .or_else(|| strip_prefix_ci(line, "counterexample:"))
            .or_else(|| strip_prefix_ci(line, "shrunk input:"))
            .or_else(|| strip_prefix_ci(line, "input:"))
        {
            let b = current.get_or_insert_with(CounterexampleBuilder::default);
            b.minimal_input = Some(val.trim().to_string());
            continue;
        }

        if let Some(val) = strip_prefix_ci(line, "failure:")
            .or_else(|| strip_prefix_ci(line, "failure message:"))
            .or_else(|| strip_prefix_ci(line, "reason:"))
            .or_else(|| strip_prefix_ci(line, "assertion failed:"))
            .or_else(|| strip_prefix_ci(line, "error:"))
        {
            let b = current.get_or_insert_with(CounterexampleBuilder::default);
            b.failure_message = Some(val.trim().to_string());
            continue;
        }

        if let Some(caps) = test_re_shrink_steps().and_then(|re| re.captures(line)) {
            if let Some(steps) = caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok()) {
                let b = current.get_or_insert_with(CounterexampleBuilder::default);
                b.shrink_steps = steps;
            }
        }
    }

    if let Some(last) = current.take().and_then(CounterexampleBuilder::finish) {
        counterexamples.push(last);
    }

    let (passed, failed) = summary_counts.unwrap_or((line_passed, line_failed));
    (passed, failed, counterexamples)
}

// ============================================================================
// CLI Blood Toolchain Implementation
// ============================================================================

/// Subprocess-backed driver for the optional `blood` CLI binary.
#[derive(Debug, Clone)]
pub struct CliBloodToolchain {
    binary: String,
}

impl Default for CliBloodToolchain {
    fn default() -> Self {
        Self::new("blood")
    }
}

impl CliBloodToolchain {
    pub fn new(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    pub fn binary(&self) -> &str {
        &self.binary
    }
}

impl BloodToolchain for CliBloodToolchain {
    fn detect(&self) -> BloodToolchainStatus {
        let resolved = resolve_binary_path(&self.binary);
        match run_bounded_command(
            &self.binary,
            &["--version"],
            BLOOD_DETECT_TIMEOUT,
            BLOOD_MAX_OUTPUT_BYTES,
        ) {
            Ok(out) => {
                if out.timed_out {
                    return BloodToolchainStatus {
                        available: false,
                        version: None,
                        binary_path: resolved,
                        message: format!(
                            "blood binary '{}' timed out after {}s during --version",
                            self.binary,
                            BLOOD_DETECT_TIMEOUT.as_secs()
                        ),
                    };
                }
                let combined = combine_outputs(&out.stdout, &out.stderr);
                let first_line = combined
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .map(str::to_string);
                if out.success {
                    BloodToolchainStatus {
                        available: true,
                        version: first_line.clone(),
                        binary_path: resolved,
                        message: first_line
                            .unwrap_or_else(|| "blood toolchain available".to_string()),
                    }
                } else {
                    BloodToolchainStatus {
                        available: false,
                        version: None,
                        binary_path: resolved,
                        message: format!(
                            "blood binary '{}' exited non-zero during --version: {}",
                            self.binary,
                            first_line.unwrap_or_else(|| "no output".to_string())
                        ),
                    }
                }
            }
            Err(BoundedCommandError::NotFound(_)) => BloodToolchainStatus {
                available: false,
                version: None,
                binary_path: None,
                message: format!("blood binary '{}' not installed or not in PATH", self.binary),
            },
            Err(BoundedCommandError::Spawn(err)) => BloodToolchainStatus {
                available: false,
                version: None,
                binary_path: resolved,
                message: format!("failed to launch blood binary '{}': {}", self.binary, err),
            },
        }
    }

    fn check(&self, path: &Path) -> BloodCheckResult {
        let start = Instant::now();
        let path_str = match validate_cli_path(path) {
            Ok(s) => s,
            Err(msg) => {
                return BloodCheckResult {
                    ok: false,
                    available: false,
                    diagnostics: vec![BloodDiagnostic {
                        file: None,
                        line: None,
                        column: None,
                        severity: BloodDiagnosticSeverity::Error,
                        message: msg,
                        effect_error: None,
                    }],
                    effect_report: None,
                    duration_ms: start.elapsed().as_millis() as u64,
                    raw_output_truncated: false,
                };
            }
        };

        let source_report = extract_source_effects_bounded(path);

        match run_bounded_command(
            &self.binary,
            &["check", &path_str],
            BLOOD_CHECK_TIMEOUT,
            BLOOD_MAX_OUTPUT_BYTES,
        ) {
            Ok(out) => {
                let combined = combine_outputs(&out.stdout, &out.stderr);
                let mut diagnostics = parse_blood_diagnostics(&combined);
                let effect_report = merge_effect_reports(source_report, &combined);
                if out.timed_out {
                    diagnostics.push(BloodDiagnostic {
                        file: Some(path_str),
                        line: None,
                        column: None,
                        severity: BloodDiagnosticSeverity::Error,
                        message: format!(
                            "blood check timed out after {}s",
                            BLOOD_CHECK_TIMEOUT.as_secs()
                        ),
                        effect_error: None,
                    });
                }
                let has_error = diagnostics
                    .iter()
                    .any(|d| d.severity == BloodDiagnosticSeverity::Error);
                BloodCheckResult {
                    ok: out.success && !out.timed_out && !has_error,
                    available: true,
                    diagnostics,
                    effect_report,
                    duration_ms: out.duration_ms,
                    raw_output_truncated: out.truncated,
                }
            }
            Err(BoundedCommandError::NotFound(_)) => BloodCheckResult {
                ok: false,
                available: false,
                diagnostics: vec![BloodDiagnostic {
                    file: Some(path_str),
                    line: None,
                    column: None,
                    severity: BloodDiagnosticSeverity::Note,
                    message: format!("blood binary '{}' not installed or not in PATH", self.binary),
                    effect_error: None,
                }],
                effect_report: source_report,
                duration_ms: start.elapsed().as_millis() as u64,
                raw_output_truncated: false,
            },
            Err(BoundedCommandError::Spawn(err)) => BloodCheckResult {
                ok: false,
                available: false,
                diagnostics: vec![BloodDiagnostic {
                    file: Some(path_str),
                    line: None,
                    column: None,
                    severity: BloodDiagnosticSeverity::Error,
                    message: format!("failed to execute blood check: {err}"),
                    effect_error: None,
                }],
                effect_report: source_report,
                duration_ms: start.elapsed().as_millis() as u64,
                raw_output_truncated: false,
            },
        }
    }

    fn test(&self, path: &Path) -> BloodTestResult {
        let start = Instant::now();
        let path_str = match validate_cli_path(path) {
            Ok(s) => s,
            Err(msg) => {
                return BloodTestResult {
                    ok: false,
                    available: false,
                    passed: 0,
                    failed: 1,
                    counterexamples: vec![ShrunkCounterexample {
                        test_name: "path_validation".to_string(),
                        property: "no_nul_or_invalid_path".to_string(),
                        minimal_input: path.to_string_lossy().into_owned(),
                        failure_message: msg,
                        shrink_steps: 0,
                    }],
                    duration_ms: start.elapsed().as_millis() as u64,
                    raw_output_truncated: false,
                };
            }
        };

        match run_bounded_command(
            &self.binary,
            &["test", &path_str],
            BLOOD_TEST_TIMEOUT,
            BLOOD_MAX_OUTPUT_BYTES,
        ) {
            Ok(out) => {
                let combined = combine_outputs(&out.stdout, &out.stderr);
                let (passed, mut failed, mut counterexamples) = parse_blood_test_output(&combined);
                if out.timed_out {
                    failed = failed.max(1);
                    counterexamples.push(ShrunkCounterexample {
                        test_name: "blood_test_timeout".to_string(),
                        property: "bounded_termination".to_string(),
                        minimal_input: path_str,
                        failure_message: format!(
                            "blood test timed out after {}s",
                            BLOOD_TEST_TIMEOUT.as_secs()
                        ),
                        shrink_steps: 0,
                    });
                }
                BloodTestResult {
                    ok: out.success && !out.timed_out && failed == 0,
                    available: true,
                    passed,
                    failed,
                    counterexamples,
                    duration_ms: out.duration_ms,
                    raw_output_truncated: out.truncated,
                }
            }
            Err(BoundedCommandError::NotFound(_)) | Err(BoundedCommandError::Spawn(_)) => {
                BloodTestResult {
                    ok: false,
                    available: false,
                    passed: 0,
                    failed: 0,
                    counterexamples: Vec::new(),
                    duration_ms: start.elapsed().as_millis() as u64,
                    raw_output_truncated: false,
                }
            }
        }
    }

    fn build_wasm(&self, src: &Path, out_wasm: &Path) -> BloodWasmBuildResult {
        let start = Instant::now();
        let src_str = match validate_cli_path(src) {
            Ok(s) => s,
            Err(msg) => {
                return BloodWasmBuildResult {
                    ok: false,
                    available: false,
                    output_path: None,
                    wasm_bytes_len: 0,
                    diagnostics: vec![BloodDiagnostic {
                        file: None,
                        line: None,
                        column: None,
                        severity: BloodDiagnosticSeverity::Error,
                        message: msg,
                        effect_error: None,
                    }],
                    effect_report: None,
                    duration_ms: start.elapsed().as_millis() as u64,
                };
            }
        };
        let out_str = match validate_cli_path(out_wasm) {
            Ok(s) => s,
            Err(msg) => {
                return BloodWasmBuildResult {
                    ok: false,
                    available: false,
                    output_path: None,
                    wasm_bytes_len: 0,
                    diagnostics: vec![BloodDiagnostic {
                        file: None,
                        line: None,
                        column: None,
                        severity: BloodDiagnosticSeverity::Error,
                        message: msg,
                        effect_error: None,
                    }],
                    effect_report: None,
                    duration_ms: start.elapsed().as_millis() as u64,
                };
            }
        };

        let source_report = extract_source_effects_bounded(src);

        match run_bounded_command(
            &self.binary,
            &["build", "--target", "wasm32-wasip1", "-o", &out_str, &src_str],
            BLOOD_BUILD_TIMEOUT,
            BLOOD_MAX_OUTPUT_BYTES,
        ) {
            Ok(out) => {
                let combined = combine_outputs(&out.stdout, &out.stderr);
                let mut diagnostics = parse_blood_diagnostics(&combined);
                let effect_report = merge_effect_reports(source_report, &combined);
                if out.timed_out {
                    diagnostics.push(BloodDiagnostic {
                        file: Some(src_str),
                        line: None,
                        column: None,
                        severity: BloodDiagnosticSeverity::Error,
                        message: format!(
                            "blood build timed out after {}s",
                            BLOOD_BUILD_TIMEOUT.as_secs()
                        ),
                        effect_error: None,
                    });
                }
                let wasm_bytes_len = if out.success && !out.timed_out {
                    fs::metadata(out_wasm)
                        .map(|m| m.len() as usize)
                        .unwrap_or(0)
                } else {
                    0
                };
                let has_error = diagnostics
                    .iter()
                    .any(|d| d.severity == BloodDiagnosticSeverity::Error);
                let ok = out.success && !out.timed_out && !has_error && wasm_bytes_len > 0;
                BloodWasmBuildResult {
                    ok,
                    available: true,
                    output_path: if wasm_bytes_len > 0 {
                        Some(out_str)
                    } else {
                        None
                    },
                    wasm_bytes_len,
                    diagnostics,
                    effect_report,
                    duration_ms: out.duration_ms,
                }
            }
            Err(BoundedCommandError::NotFound(_)) => BloodWasmBuildResult {
                ok: false,
                available: false,
                output_path: None,
                wasm_bytes_len: 0,
                diagnostics: vec![BloodDiagnostic {
                    file: Some(src_str),
                    line: None,
                    column: None,
                    severity: BloodDiagnosticSeverity::Note,
                    message: format!("blood binary '{}' not installed or not in PATH", self.binary),
                    effect_error: None,
                }],
                effect_report: source_report,
                duration_ms: start.elapsed().as_millis() as u64,
            },
            Err(BoundedCommandError::Spawn(err)) => BloodWasmBuildResult {
                ok: false,
                available: false,
                output_path: None,
                wasm_bytes_len: 0,
                diagnostics: vec![BloodDiagnostic {
                    file: Some(src_str),
                    line: None,
                    column: None,
                    severity: BloodDiagnosticSeverity::Error,
                    message: format!("failed to execute blood build: {err}"),
                    effect_error: None,
                }],
                effect_report: source_report,
                duration_ms: start.elapsed().as_millis() as u64,
            },
        }
    }
}

// ============================================================================
// Deterministic Mock Blood Toolchain
// ============================================================================

type CheckCallback = Arc<dyn Fn(&Path) -> BloodCheckResult + Send + Sync>;
type TestCallback = Arc<dyn Fn(&Path) -> BloodTestResult + Send + Sync>;
type BuildCallback = Arc<dyn Fn(&Path, &Path) -> BloodWasmBuildResult + Send + Sync>;

/// Deterministic mock Blood toolchain for tests and downstream crates without `blood` installed.
#[derive(Clone)]
pub struct MockBloodToolchain {
    status: BloodToolchainStatus,
    check_result: BloodCheckResult,
    test_result: BloodTestResult,
    build_result: BloodWasmBuildResult,
    check_fn: Option<CheckCallback>,
    test_fn: Option<TestCallback>,
    build_fn: Option<BuildCallback>,
}

impl fmt::Debug for MockBloodToolchain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockBloodToolchain")
            .field("status", &self.status)
            .field("check_result", &self.check_result)
            .field("test_result", &self.test_result)
            .field("build_result", &self.build_result)
            .field("has_check_fn", &self.check_fn.is_some())
            .field("has_test_fn", &self.test_fn.is_some())
            .field("has_build_fn", &self.build_fn.is_some())
            .finish()
    }
}

impl MockBloodToolchain {
    /// Mock toolchain where detection, check, test, and WASM build all succeed.
    pub fn passing() -> Self {
        let pure_report = extract_blood_effects("fn pure_id(x: i32) -> i32 / pure { x }");
        Self {
            status: BloodToolchainStatus {
                available: true,
                version: Some("blood 0.1.0-mock".to_string()),
                binary_path: Some("/mock/bin/blood".to_string()),
                message: "blood 0.1.0-mock".to_string(),
            },
            check_result: BloodCheckResult {
                ok: true,
                available: true,
                diagnostics: Vec::new(),
                effect_report: Some(pure_report.clone()),
                duration_ms: 1,
                raw_output_truncated: false,
            },
            test_result: BloodTestResult {
                ok: true,
                available: true,
                passed: 3,
                failed: 0,
                counterexamples: Vec::new(),
                duration_ms: 2,
                raw_output_truncated: false,
            },
            build_result: BloodWasmBuildResult {
                ok: true,
                available: true,
                output_path: Some("out.wasm".to_string()),
                wasm_bytes_len: 128,
                diagnostics: Vec::new(),
                effect_report: Some(pure_report),
                duration_ms: 3,
            },
            check_fn: None,
            test_fn: None,
            build_fn: None,
        }
    }

    /// Mock toolchain representing a host where the `blood` binary is absent.
    pub fn missing_binary() -> Self {
        Self {
            status: BloodToolchainStatus {
                available: false,
                version: None,
                binary_path: None,
                message: "blood binary not found (mock)".to_string(),
            },
            check_result: BloodCheckResult {
                ok: false,
                available: false,
                diagnostics: Vec::new(),
                effect_report: None,
                duration_ms: 0,
                raw_output_truncated: false,
            },
            test_result: BloodTestResult {
                ok: false,
                available: false,
                passed: 0,
                failed: 0,
                counterexamples: Vec::new(),
                duration_ms: 0,
                raw_output_truncated: false,
            },
            build_result: BloodWasmBuildResult {
                ok: false,
                available: false,
                output_path: None,
                wasm_bytes_len: 0,
                diagnostics: Vec::new(),
                effect_report: None,
                duration_ms: 0,
            },
            check_fn: None,
            test_fn: None,
            build_fn: None,
        }
    }

    /// Mock toolchain whose `check` call reports diagnostics including effect errors.
    pub fn with_check_effect_error(
        diagnostics: Vec<BloodDiagnostic>,
        effect_report: Option<BloodEffectReport>,
    ) -> Self {
        Self::passing().check_result(BloodCheckResult {
            ok: false,
            available: true,
            diagnostics,
            effect_report,
            duration_ms: 1,
            raw_output_truncated: false,
        })
    }

    /// Mock toolchain whose `test` call fails with a shrunk counterexample.
    pub fn with_failing_test(counterexample: ShrunkCounterexample) -> Self {
        Self::passing().test_result(BloodTestResult {
            ok: false,
            available: true,
            passed: 0,
            failed: 1,
            counterexamples: vec![counterexample],
            duration_ms: 2,
            raw_output_truncated: false,
        })
    }

    /// Mock toolchain whose `build_wasm` call fails with compiler diagnostics.
    pub fn with_wasm_build_error(diagnostics: Vec<BloodDiagnostic>) -> Self {
        Self::passing().build_result(BloodWasmBuildResult {
            ok: false,
            available: true,
            output_path: None,
            wasm_bytes_len: 0,
            diagnostics,
            effect_report: None,
            duration_ms: 2,
        })
    }

    pub fn status(mut self, status: BloodToolchainStatus) -> Self {
        self.status = status;
        self
    }

    pub fn check_result(mut self, result: BloodCheckResult) -> Self {
        self.check_result = result;
        self
    }

    pub fn test_result(mut self, result: BloodTestResult) -> Self {
        self.test_result = result;
        self
    }

    pub fn build_result(mut self, result: BloodWasmBuildResult) -> Self {
        self.build_result = result;
        self
    }

    pub fn with_check_fn<F>(mut self, f: F) -> Self
    where
        F: Fn(&Path) -> BloodCheckResult + Send + Sync + 'static,
    {
        self.check_fn = Some(Arc::new(f));
        self
    }

    pub fn with_test_fn<F>(mut self, f: F) -> Self
    where
        F: Fn(&Path) -> BloodTestResult + Send + Sync + 'static,
    {
        self.test_fn = Some(Arc::new(f));
        self
    }

    pub fn with_build_fn<F>(mut self, f: F) -> Self
    where
        F: Fn(&Path, &Path) -> BloodWasmBuildResult + Send + Sync + 'static,
    {
        self.build_fn = Some(Arc::new(f));
        self
    }
}

impl BloodToolchain for MockBloodToolchain {
    fn detect(&self) -> BloodToolchainStatus {
        self.status.clone()
    }

    fn check(&self, path: &Path) -> BloodCheckResult {
        if let Err(msg) = validate_cli_path(path) {
            return BloodCheckResult {
                ok: false,
                available: self.status.available,
                diagnostics: vec![BloodDiagnostic {
                    file: None,
                    line: None,
                    column: None,
                    severity: BloodDiagnosticSeverity::Error,
                    message: msg,
                    effect_error: None,
                }],
                effect_report: None,
                duration_ms: 0,
                raw_output_truncated: false,
            };
        }
        if let Some(cb) = &self.check_fn {
            cb(path)
        } else {
            self.check_result.clone()
        }
    }

    fn test(&self, path: &Path) -> BloodTestResult {
        if let Err(msg) = validate_cli_path(path) {
            return BloodTestResult {
                ok: false,
                available: self.status.available,
                passed: 0,
                failed: 1,
                counterexamples: vec![ShrunkCounterexample {
                    test_name: "path_validation".to_string(),
                    property: "no_nul_or_invalid_path".to_string(),
                    minimal_input: path.to_string_lossy().into_owned(),
                    failure_message: msg,
                    shrink_steps: 0,
                }],
                duration_ms: 0,
                raw_output_truncated: false,
            };
        }
        if let Some(cb) = &self.test_fn {
            cb(path)
        } else {
            self.test_result.clone()
        }
    }

    fn build_wasm(&self, src: &Path, out_wasm: &Path) -> BloodWasmBuildResult {
        if let Err(msg) = validate_cli_path(src).and_then(|_| validate_cli_path(out_wasm)) {
            return BloodWasmBuildResult {
                ok: false,
                available: self.status.available,
                output_path: None,
                wasm_bytes_len: 0,
                diagnostics: vec![BloodDiagnostic {
                    file: None,
                    line: None,
                    column: None,
                    severity: BloodDiagnosticSeverity::Error,
                    message: msg,
                    effect_error: None,
                }],
                effect_report: None,
                duration_ms: 0,
            };
        }
        if let Some(cb) = &self.build_fn {
            cb(src, out_wasm)
        } else {
            let mut res = self.build_result.clone();
            if res.ok && res.output_path.is_none() {
                res.output_path = Some(out_wasm.to_string_lossy().into_owned());
            }
            res
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_mock_blood_toolchain_modes() {
        let pass = MockBloodToolchain::passing();
        assert!(pass.detect().available);
        assert!(pass.check(Path::new("mod.blood")).ok);
        assert!(pass.test(Path::new("mod.blood")).ok);
        let built = pass.build_wasm(Path::new("mod.blood"), Path::new("mod.wasm"));
        assert!(built.ok);
        assert_eq!(built.wasm_bytes_len, 128);

        let missing = MockBloodToolchain::missing_binary();
        assert!(!missing.detect().available);
        assert!(!missing.check(Path::new("mod.blood")).available);
        assert!(!missing.test(Path::new("mod.blood")).available);
        assert!(!missing
            .build_wasm(Path::new("mod.blood"), Path::new("mod.wasm"))
            .available);

        let eff_diag = BloodDiagnostic {
            file: Some("mod.blood".to_string()),
            line: Some(12),
            column: Some(5),
            severity: BloodDiagnosticSeverity::Error,
            message: "unhandled effect FS.write".to_string(),
            effect_error: Some("unhandled effect FS.write".to_string()),
        };
        let eff_report = extract_blood_effects("fn w() -> i32 with FS.write { 0 }");
        let check_err = MockBloodToolchain::with_check_effect_error(
            vec![eff_diag.clone()],
            Some(eff_report),
        );
        let cr = check_err.check(Path::new("mod.blood"));
        assert!(cr.available);
        assert!(!cr.ok);
        assert_eq!(cr.diagnostics, vec![eff_diag]);

        let ce = ShrunkCounterexample {
            test_name: "prop_port_bounds".to_string(),
            property: "1 <= port <= 65535".to_string(),
            minimal_input: "port=65536".to_string(),
            failure_message: "port exceeded u16::MAX".to_string(),
            shrink_steps: 7,
        };
        let fail_test = MockBloodToolchain::with_failing_test(ce.clone());
        let tr = fail_test.test(Path::new("mod.blood"));
        assert!(tr.available);
        assert!(!tr.ok);
        assert_eq!(tr.failed, 1);
        assert_eq!(tr.counterexamples, vec![ce]);

        let build_err = MockBloodToolchain::with_wasm_build_error(vec![BloodDiagnostic {
            file: Some("mod.blood".to_string()),
            line: Some(3),
            column: Some(1),
            severity: BloodDiagnosticSeverity::Error,
            message: "cannot emit wasm for effect Process".to_string(),
            effect_error: Some("cannot emit wasm for effect Process".to_string()),
        }]);
        let br = build_err.build_wasm(Path::new("mod.blood"), Path::new("mod.wasm"));
        assert!(br.available);
        assert!(!br.ok);
        assert_eq!(br.wasm_bytes_len, 0);
        assert_eq!(br.diagnostics.len(), 1);
    }

    #[test]
    fn test_mock_blood_toolchain_callbacks_and_nul_guard() {
        let custom = MockBloodToolchain::passing()
            .with_check_fn(|p| BloodCheckResult {
                ok: p.to_string_lossy().ends_with("ok.blood"),
                available: true,
                diagnostics: Vec::new(),
                effect_report: None,
                duration_ms: 4,
                raw_output_truncated: false,
            });
        assert!(custom.check(Path::new("ok.blood")).ok);
        assert!(!custom.check(Path::new("bad.blood")).ok);
        assert!(!custom.check(Path::new("ok.blood\0evil")).ok);
        assert!(!custom.test(Path::new("ok.blood\0evil")).ok);
        assert!(!custom
            .build_wasm(Path::new("ok.blood"), Path::new("out\0.wasm"))
            .ok);
    }

    #[test]
    fn test_cli_blood_toolchain_missing_binary_graceful_fallback() {
        let cli = CliBloodToolchain::new("definitely-nonexistent-blood-binary-xyz-12345");
        let status = cli.detect();
        assert!(!status.available);
        assert!(status.version.is_none());
        assert!(status.binary_path.is_none());

        let check = cli.check(Path::new("missing.blood"));
        assert!(!check.available);
        assert!(!check.ok);

        let test = cli.test(Path::new("missing.blood"));
        assert!(!test.available);
        assert!(!test.ok);
        assert_eq!(test.passed, 0);
        assert_eq!(test.failed, 0);

        let build = cli.build_wasm(Path::new("missing.blood"), Path::new("missing.wasm"));
        assert!(!build.available);
        assert!(!build.ok);
        assert_eq!(build.wasm_bytes_len, 0);
    }

    #[test]
    fn test_parse_blood_diagnostics_text_effect_and_json() {
        let output = r#"
src/policy.blood:14:9: error[E0401]: unhandled effect FS.write in pure function
src/util.blood:8: warning: unused binding `x`
note: declared pure at line 3
{"file":"src/net.blood","line":21,"column":4,"severity":"error","message":"effect violation: Net.external not allowed"}
{"spans":[{"file_name":"src/raw.blood","line_start":5,"column_start":2}],"level":"warning","message":"shadowed variable"}
"#;
        let diags = parse_blood_diagnostics(output);
        assert_eq!(diags.len(), 5);

        assert_eq!(diags[0].file.as_deref(), Some("src/policy.blood"));
        assert_eq!(diags[0].line, Some(14));
        assert_eq!(diags[0].column, Some(9));
        assert_eq!(diags[0].severity, BloodDiagnosticSeverity::Error);
        assert!(diags[0].effect_error.is_some());

        assert_eq!(diags[1].file.as_deref(), Some("src/util.blood"));
        assert_eq!(diags[1].line, Some(8));
        assert_eq!(diags[1].column, None);
        assert_eq!(diags[1].severity, BloodDiagnosticSeverity::Warning);
        assert!(diags[1].effect_error.is_none());

        assert_eq!(diags[2].severity, BloodDiagnosticSeverity::Note);
        assert!(diags[2].file.is_none());

        assert_eq!(diags[3].file.as_deref(), Some("src/net.blood"));
        assert_eq!(diags[3].line, Some(21));
        assert_eq!(diags[3].column, Some(4));
        assert!(diags[3].effect_error.is_some());

        assert_eq!(diags[4].file.as_deref(), Some("src/raw.blood"));
        assert_eq!(diags[4].line, Some(5));
        assert_eq!(diags[4].severity, BloodDiagnosticSeverity::Warning);
    }

    #[test]
    fn test_parse_blood_test_output_counterexamples() {
        let output = r#"
test prop_safe_index ... ok
test prop_path_jail ... FAILED
---- prop_path_jail stdout ----
property: path stays within workspace
minimal input: ../etc/passwd
failure: traversal escaped jail root
shrink steps: 11
test result: FAILED. 1 passed; 1 failed; 0 ignored
"#;
        let (passed, failed, ces) = parse_blood_test_output(output);
        assert_eq!(passed, 1);
        assert_eq!(failed, 1);
        assert_eq!(ces.len(), 1);
        assert_eq!(ces[0].test_name, "prop_path_jail");
        assert_eq!(ces[0].property, "path stays within workspace");
        assert_eq!(ces[0].minimal_input, "../etc/passwd");
        assert_eq!(ces[0].failure_message, "traversal escaped jail root");
        assert_eq!(ces[0].shrink_steps, 11);

        let json_out = r#"{"test_name":"prop_loopback","property":"loopback only","minimal_input":"http://169.254.169.254","failure_message":"IMDS allowed","shrink_steps":4}"#;
        let (_, _, json_ces) = parse_blood_test_output(json_out);
        assert_eq!(json_ces.len(), 1);
        assert_eq!(json_ces[0].test_name, "prop_loopback");
        assert_eq!(json_ces[0].shrink_steps, 4);
    }

    #[test]
    fn test_read_bounded_bytes_truncates_over_cap() {
        let oversized = vec![b'A'; BLOOD_MAX_OUTPUT_BYTES + 1024];
        let (captured, truncated) = read_bounded_bytes(Cursor::new(oversized), BLOOD_MAX_OUTPUT_BYTES);
        assert!(truncated);
        assert_eq!(captured.len(), BLOOD_MAX_OUTPUT_BYTES);

        let exact = vec![b'B'; BLOOD_MAX_OUTPUT_BYTES];
        let (captured_exact, truncated_exact) =
            read_bounded_bytes(Cursor::new(exact), BLOOD_MAX_OUTPUT_BYTES);
        assert!(!truncated_exact);
        assert_eq!(captured_exact.len(), BLOOD_MAX_OUTPUT_BYTES);
    }
}
