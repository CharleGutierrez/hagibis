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

use std::collections::BTreeSet;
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
    BloodEffectReport, BloodFunctionEffectSignature,
};

/// Minimum supported real `blood` CLI version probed for compatibility.
pub const MIN_SUPPORTED_BLOOD_VERSION: &str = "0.0.28";
/// Default worker count passed via `BLOOD_JOBS` to protect memory-constrained hosts.
pub const BLOOD_DEFAULT_JOBS: usize = 1;
/// Strict timeout for `blood --version` detection.
pub const BLOOD_DETECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Strict timeout for `blood check`.
pub const BLOOD_CHECK_TIMEOUT: Duration = Duration::from_secs(15);
/// Strict timeout for `blood lint`.
pub const BLOOD_LINT_TIMEOUT: Duration = Duration::from_secs(15);
/// Strict timeout for `blood map --sig --json`.
pub const BLOOD_MAP_TIMEOUT: Duration = Duration::from_secs(15);
/// Strict timeout for `blood test`.
pub const BLOOD_TEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Strict timeout for `blood build --target wasm32-wasip1`.
pub const BLOOD_BUILD_TIMEOUT: Duration = Duration::from_secs(30);
/// Strict timeout for `blood toolchain list` / upgrade checks.
pub const BLOOD_UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);
/// Minimum clamped fuzz duration in seconds.
pub const BLOOD_MIN_FUZZ_SECS: u32 = 1;
/// Maximum clamped fuzz duration in seconds.
pub const BLOOD_MAX_FUZZ_SECS: u32 = 5;
/// Minimum clamped shrink probes for fuzzing.
pub const BLOOD_MIN_SHRINK_PROBES: u32 = 1;
/// Maximum clamped shrink probes for fuzzing.
pub const BLOOD_MAX_SHRINK_PROBES: u32 = 200;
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

/// Version compatibility classification relative to `MIN_SUPPORTED_BLOOD_VERSION`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BloodVersionCompatibility {
    Compatible,
    OlderUnsupported { found: String, minimum: String },
    NewerUntested { found: String, tested: String },
    Unknown,
}

/// Diagnostic report returned by `CliBloodToolchain::upgrade_check`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BloodUpgradeCheckResult {
    pub status: BloodToolchainStatus,
    pub compatibility: BloodVersionCompatibility,
    pub toolchain_list_output: Option<String>,
    pub rewrite_available: bool,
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

/// Structured compiler diagnostic emitted by `blood check`, `blood lint`, or `blood build`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BloodDiagnostic {
    pub file: Option<String>,
    pub line: Option<u32>,
    pub column: Option<u32>,
    pub severity: BloodDiagnosticSeverity,
    pub message: String,
    pub effect_error: Option<String>,
}

/// Shrunk counterexample produced by a failing Blood property test or fuzz run.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ShrunkCounterexample {
    pub test_name: String,
    pub property: String,
    pub minimal_input: String,
    pub failure_message: String,
    pub shrink_steps: u32,
    #[serde(default)]
    pub replay_token: Option<String>,
}

/// Single compiler-reported function signature entry from `blood map --sig --json`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BloodSignatureEntry {
    pub name: String,
    pub file: Option<String>,
    pub kind: Option<String>,
    pub sig: String,
    pub extracted_effects: BTreeSet<BloodEffect>,
}

/// Result of running `blood map --sig --json` to extract compiler-authoritative effects.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BloodSignatureMapResult {
    pub ok: bool,
    pub available: bool,
    pub signatures: Vec<BloodSignatureEntry>,
    pub combined_effects: BTreeSet<BloodEffect>,
    pub error: Option<String>,
    pub duration_ms: u64,
}

/// Result of running `blood check` or `blood lint` on a Blood source file or package path.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BloodCheckResult {
    pub ok: bool,
    pub available: bool,
    pub diagnostics: Vec<BloodDiagnostic>,
    pub effect_report: Option<BloodEffectReport>,
    pub duration_ms: u64,
    pub raw_output_truncated: bool,
}

/// Result of running `blood test`, `blood test --fuzz`, or `blood test --replay`.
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

    fn lint(&self, _path: &Path) -> BloodCheckResult {
        BloodCheckResult {
            ok: false,
            available: false,
            diagnostics: Vec::new(),
            effect_report: None,
            duration_ms: 0,
            raw_output_truncated: false,
        }
    }

    fn fuzz(&self, _path: &Path, _max_secs: u32, _shrink_probes: u32) -> BloodTestResult {
        BloodTestResult {
            ok: false,
            available: false,
            passed: 0,
            failed: 0,
            counterexamples: Vec::new(),
            duration_ms: 0,
            raw_output_truncated: false,
        }
    }

    fn replay(&self, _path: &Path, _token: &str) -> BloodTestResult {
        BloodTestResult {
            ok: false,
            available: false,
            passed: 0,
            failed: 0,
            counterexamples: Vec::new(),
            duration_ms: 0,
            raw_output_truncated: false,
        }
    }

    fn inspect_signatures(&self, _path: &Path) -> BloodSignatureMapResult {
        BloodSignatureMapResult {
            ok: false,
            available: false,
            signatures: Vec::new(),
            combined_effects: BTreeSet::new(),
            error: Some("signature inspection not supported by this toolchain".to_string()),
            duration_ms: 0,
        }
    }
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

/// Runs an external command with optional working directory, env overrides, hard
/// wall-clock timeout, and shared stdout+stderr byte cap.
pub(crate) fn run_bounded_command_in_dir(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_output_bytes: usize,
    cwd: Option<&Path>,
    envs: &[(&str, &str)],
) -> Result<BoundedCommandOutput, BoundedCommandError> {
    let start = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().map_err(|e| {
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

/// Runs an external command with a hard wall-clock timeout and shared stdout+stderr byte cap.
pub(crate) fn run_bounded_command(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<BoundedCommandOutput, BoundedCommandError> {
    run_bounded_command_in_dir(program, args, timeout, max_output_bytes, None, &[])
}

// ============================================================================
// Package Discovery, Ephemeral Scratch Wrapper & Version / Token Validation
// ============================================================================

/// Walks ancestor directories from `path` (or its parent if `path` is a file) looking
/// for a Blood package or workspace manifest (`package.blood` or `workspace.blood`).
pub fn discover_blood_package_root(path: &Path) -> Option<PathBuf> {
    discover_blood_package_root_bounded(path, None)
}

/// Bounded variant of [`discover_blood_package_root`] that stops walking upward once
/// `stop_at` is reached so jailed callers never escape their active workspace root.
pub fn discover_blood_package_root_bounded(path: &Path, stop_at: Option<&Path>) -> Option<PathBuf> {
    if path.as_os_str().is_empty() || path_contains_nul(path) {
        return None;
    }
    let start = if path.is_dir() {
        path
    } else {
        let parent = path.parent()?;
        if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        }
    };
    let boundary = stop_at.and_then(|b| b.canonicalize().ok().or_else(|| Some(b.to_path_buf())));
    for ancestor in start.ancestors() {
        if let Some(ref b) = boundary {
            let canon_a = ancestor.canonicalize().ok().unwrap_or_else(|| ancestor.to_path_buf());
            if !canon_a.starts_with(b) {
                break;
            }
        }
        if ancestor.join("package.blood").is_file() || ancestor.join("workspace.blood").is_file() {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

pub(crate) struct PreparedBloodWorkspace {
    pub(crate) root: PathBuf,
    pub(crate) _temp_dir: Option<tempfile::TempDir>,
}

fn has_namespace_declaration(source: &str) -> bool {
    source.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with("namespace ")
            || trimmed.starts_with("namespace\t")
            || trimmed == "namespace"
    })
}

/// Resolves an existing Blood package root or materializes a temporary scratch package
/// wrapping a standalone `.blood` source file. The returned temp guard auto-cleans on drop.
pub(crate) fn prepare_blood_workspace(path: &Path) -> Result<PreparedBloodWorkspace, String> {
    if let Some(pkg_root) = discover_blood_package_root(path) {
        return Ok(PreparedBloodWorkspace {
            root: pkg_root,
            _temp_dir: None,
        });
    }

    if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("blood") {
        let file = fs::File::open(path)
            .map_err(|e| format!("failed to open standalone blood file '{}': {e}", path.display()))?;
        let (bytes, truncated) = read_bounded_bytes(file, MAX_SOURCE_READ_BYTES);
        if truncated {
            return Err(format!(
                "standalone blood file '{}' exceeded {} byte cap",
                path.display(),
                MAX_SOURCE_READ_BYTES
            ));
        }
        let raw_src = String::from_utf8_lossy(&bytes);
        let wrapped_src = if has_namespace_declaration(&raw_src) {
            raw_src.into_owned()
        } else {
            format!("namespace hgb_scratch\n{raw_src}")
        };

        let temp = tempfile::tempdir()
            .map_err(|e| format!("failed to create ephemeral blood workspace: {e}"))?;
        let package_manifest =
            "Package {\n    name: \"hgb_scratch\"\n    version: \"0.1.0\"\n    entry: \"hgb_scratch.main\"\n}\n";
        fs::write(temp.path().join("package.blood"), package_manifest)
            .map_err(|e| format!("failed to write ephemeral package.blood: {e}"))?;
        fs::write(temp.path().join("main.blood"), wrapped_src)
            .map_err(|e| format!("failed to write ephemeral main.blood: {e}"))?;

        return Ok(PreparedBloodWorkspace {
            root: temp.path().to_path_buf(),
            _temp_dir: Some(temp),
        });
    }

    Err(format!(
        "no package.blood/workspace.blood ancestor found and '{}' is not a standalone .blood file",
        path.display()
    ))
}

fn semver_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(\d+)\.(\d+)\.(\d+)").ok())
        .as_ref()
}

fn parse_semver_triplet(raw: &str) -> Option<(u64, u64, u64, String)> {
    let caps = semver_re()?.captures(raw)?;
    let major = caps.get(1)?.as_str().parse::<u64>().ok()?;
    let minor = caps.get(2)?.as_str().parse::<u64>().ok()?;
    let patch = caps.get(3)?.as_str().parse::<u64>().ok()?;
    Some((major, minor, patch, format!("{major}.{minor}.{patch}")))
}

/// Checks a `blood --version` string against `MIN_SUPPORTED_BLOOD_VERSION`.
pub fn check_blood_version_compatibility(version_str: &str) -> BloodVersionCompatibility {
    let Some((f_maj, f_min, f_pat, found)) = parse_semver_triplet(version_str) else {
        return BloodVersionCompatibility::Unknown;
    };
    let Some((m_maj, m_min, m_pat, minimum)) = parse_semver_triplet(MIN_SUPPORTED_BLOOD_VERSION)
    else {
        return BloodVersionCompatibility::Unknown;
    };

    let found_tuple = (f_maj, f_min, f_pat);
    let min_tuple = (m_maj, m_min, m_pat);

    if found_tuple == min_tuple {
        BloodVersionCompatibility::Compatible
    } else if found_tuple < min_tuple {
        BloodVersionCompatibility::OlderUnsupported { found, minimum }
    } else {
        BloodVersionCompatibility::NewerUntested {
            found,
            tested: minimum,
        }
    }
}

fn replay_token_search_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"bt1_[A-Za-z0-9_-]+").ok())
        .as_ref()
}

fn replay_token_exact_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^bt1_[A-Za-z0-9_-]+$").ok())
        .as_ref()
}

/// Extracts the first Blood `0.0.28` replay token (`bt1_<alnum_dash_underscore>`) from text.
pub fn extract_replay_token(text: &str) -> Option<String> {
    replay_token_search_re()?
        .find(text)
        .map(|m| m.as_str().to_string())
}

/// Strictly validates that a replay token matches `^bt1_[A-Za-z0-9_-]+$` before passing it to CLI.
pub fn is_valid_replay_token(token: &str) -> bool {
    replay_token_exact_re().is_some_and(|re| re.is_match(token))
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

fn parse_json_diagnostic_value(value: &serde_json::Value) -> Option<BloodDiagnostic> {
    let obj = value.as_object()?;
    let message = obj
        .get("message")
        .or_else(|| obj.get("msg"))
        .or_else(|| obj.get("title"))
        .or_else(|| obj.get("summary"))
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
        .and_then(|v| v.as_object())
        .or_else(|| obj.get("span").and_then(|v| v.as_object()));

    let file = obj
        .get("file")
        .or_else(|| obj.get("filename"))
        .or_else(|| obj.get("path"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            first_span
                .and_then(|s| s.get("file_name").or_else(|| s.get("file")).or_else(|| s.get("path")))
                .and_then(|v| v.as_str())
        })
        .map(|s| s.to_string());

    let line_num = obj
        .get("line")
        .or_else(|| obj.get("lineno"))
        .and_then(|v| v.as_u64())
        .or_else(|| {
            first_span
                .and_then(|s| s.get("line_start").or_else(|| s.get("line")))
                .and_then(|v| v.as_u64())
        })
        .and_then(|v| u32::try_from(v).ok());

    let column = obj
        .get("column")
        .or_else(|| obj.get("col"))
        .and_then(|v| v.as_u64())
        .or_else(|| {
            first_span
                .and_then(|s| s.get("column_start").or_else(|| s.get("column")).or_else(|| s.get("col")))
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

fn parse_json_diagnostic(line: &str) -> Option<BloodDiagnostic> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    parse_json_diagnostic_value(&value)
}

fn parse_severity(raw: &str) -> Option<BloodDiagnosticSeverity> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "error" | "fatal" | "err" => Some(BloodDiagnosticSeverity::Error),
        "warning" | "warn" => Some(BloodDiagnosticSeverity::Warning),
        "note" | "info" | "help" | "advice" => Some(BloodDiagnosticSeverity::Note),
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

fn extract_json_object_with_key(output: &str, required_key: &str) -> Option<serde_json::Value> {
    let trimmed = output.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if val.get(required_key).is_some() {
                return Some(val);
            }
        }
    }
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.starts_with('{') && line.ends_with('}') {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
                if val.get(required_key).is_some() {
                    return Some(val);
                }
            }
        }
    }
    None
}

/// Parses Blood `0.0.28` `check --format=json` output into `(ok, diagnostics)`.
pub fn parse_blood_check_json(output: &str) -> Option<(bool, Vec<BloodDiagnostic>)> {
    let val = extract_json_object_with_key(output, "diagnostics")?;
    let obj = val.as_object()?;
    let diag_arr = obj.get("diagnostics")?.as_array()?;
    let mut diagnostics = Vec::new();
    for item in diag_arr {
        if let Some(diag) = parse_json_diagnostic_value(item) {
            diagnostics.push(diag);
        } else if let Some(s) = item.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                diagnostics.push(BloodDiagnostic {
                    file: None,
                    line: None,
                    column: None,
                    severity: BloodDiagnosticSeverity::Error,
                    message: trimmed.to_string(),
                    effect_error: detect_effect_error(trimmed),
                });
            }
        }
    }
    let has_error = diagnostics
        .iter()
        .any(|d| d.severity == BloodDiagnosticSeverity::Error);
    let reported_ok = obj.get("ok").and_then(|v| v.as_bool()).unwrap_or(!has_error);
    Some((reported_ok && !has_error, diagnostics))
}

/// Parses Blood `0.0.28` `lint --format=json --no-color` output into `(ok, diagnostics)`.
pub fn parse_blood_lint_json(output: &str) -> Option<(bool, Vec<BloodDiagnostic>)> {
    let val = extract_json_object_with_key(output, "findings")?;
    let obj = val.as_object()?;
    let findings = obj.get("findings")?.as_array()?;
    let mut diagnostics = Vec::new();
    for item in findings {
        if let Some(diag) = parse_json_diagnostic_value(item) {
            diagnostics.push(diag);
        } else if let Some(fobj) = item.as_object() {
            let message = fobj
                .get("rule")
                .or_else(|| fobj.get("code"))
                .and_then(|v| v.as_str())
                .unwrap_or("lint finding")
                .to_string();
            let severity = fobj
                .get("severity")
                .or_else(|| fobj.get("level"))
                .and_then(|v| v.as_str())
                .and_then(parse_severity)
                .unwrap_or(BloodDiagnosticSeverity::Warning);
            diagnostics.push(BloodDiagnostic {
                file: fobj
                    .get("file")
                    .or_else(|| fobj.get("path"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                line: fobj
                    .get("line")
                    .and_then(|v| v.as_u64())
                    .and_then(|v| u32::try_from(v).ok()),
                column: fobj
                    .get("column")
                    .and_then(|v| v.as_u64())
                    .and_then(|v| u32::try_from(v).ok()),
                severity,
                effect_error: detect_effect_error(&message),
                message,
            });
        }
    }
    let error_count = obj.get("errors").and_then(|v| v.as_u64()).unwrap_or(0);
    let has_error = diagnostics
        .iter()
        .any(|d| d.severity == BloodDiagnosticSeverity::Error);
    Some((error_count == 0 && !has_error, diagnostics))
}

/// Parses Blood `0.0.28` `map --sig --json --no-color` output and extracts effects
/// from each compiler-reported signature string.
pub fn parse_blood_map_json(output: &str) -> BloodSignatureMapResult {
    let Some(val) = extract_json_object_with_key(output, "sigs") else {
        return BloodSignatureMapResult {
            ok: false,
            available: true,
            signatures: Vec::new(),
            combined_effects: BTreeSet::new(),
            error: Some("missing or malformed 'sigs' JSON from blood map --sig --json".to_string()),
            duration_ms: 0,
        };
    };

    let Some(sigs_arr) = val.get("sigs").and_then(|v| v.as_array()) else {
        return BloodSignatureMapResult {
            ok: false,
            available: true,
            signatures: Vec::new(),
            combined_effects: BTreeSet::new(),
            error: Some("'sigs' field in blood map JSON is not an array".to_string()),
            duration_ms: 0,
        };
    };

    let mut signatures = Vec::with_capacity(sigs_arr.len());
    let mut combined_effects = BTreeSet::new();
    let mut parse_errors = Vec::new();

    for item in sigs_arr {
        let Some(obj) = item.as_object() else {
            parse_errors.push(format!("non-object signature entry in blood map JSON: {item}"));
            continue;
        };
        let name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let file = obj.get("file").and_then(|v| v.as_str()).map(str::to_string);
        let kind = obj.get("kind").and_then(|v| v.as_str()).map(str::to_string);
        let sig = match obj.get("sig").and_then(|v| v.as_str()) {
            Some(s) => s.to_string(),
            None => {
                parse_errors.push(format!(
                    "missing or non-string 'sig' field for signature '{name}'"
                ));
                continue;
            }
        };

        let report = extract_blood_effects(&sig);
        if !report.unparseable_effect_clauses.is_empty() {
            parse_errors.push(format!(
                "unparseable signature for '{name}': {}",
                report.unparseable_effect_clauses.join("; ")
            ));
        }
        for eff in &report.extracted_effects {
            combined_effects.insert(eff.clone());
        }
        signatures.push(BloodSignatureEntry {
            name,
            file,
            kind,
            sig,
            extracted_effects: report.extracted_effects,
        });
    }

    let has_non_pure = combined_effects
        .iter()
        .any(|e| !matches!(e, BloodEffect::Pure));
    if has_non_pure {
        combined_effects.remove(&BloodEffect::Pure);
    } else if combined_effects.is_empty() && parse_errors.is_empty() {
        combined_effects.insert(BloodEffect::Pure);
    }

    let ok = parse_errors.is_empty();
    let error = if parse_errors.is_empty() {
        None
    } else {
        Some(parse_errors.join(" | "))
    };

    BloodSignatureMapResult {
        ok,
        available: true,
        signatures,
        combined_effects,
        error,
        duration_ms: 0,
    }
}

/// Conservatively merges a static source `BloodEffectReport` with a compiler-authoritative
/// `BloodSignatureMapResult` (unioning effects and dropping `Pure` whenever any non-pure
/// effect is present).
pub fn merge_authoritative_effects(
    mut static_report: BloodEffectReport,
    sig_map: &BloodSignatureMapResult,
) -> BloodEffectReport {
    if !sig_map.available {
        return static_report;
    }

    if !sig_map.ok {
        let msg = match &sig_map.error {
            Some(err) if !err.trim().is_empty() => format!("compiler signature map error: {err}"),
            _ => "compiler signature map failed without error detail; failing closed".to_string(),
        };
        if !static_report.unparseable_effect_clauses.contains(&msg) {
            static_report.unparseable_effect_clauses.push(msg);
        }
    }

    static_report
        .extracted_effects
        .extend(sig_map.combined_effects.iter().cloned());

    let has_non_pure = static_report
        .extracted_effects
        .iter()
        .any(|e| !matches!(e, BloodEffect::Pure));
    if has_non_pure {
        static_report.extracted_effects.remove(&BloodEffect::Pure);
    }

    for entry in &sig_map.signatures {
        let matched = static_report.function_signatures.iter_mut().find(|sig| {
            sig.name == entry.name || entry.name.ends_with(&format!(".{}", sig.name))
        });
        if let Some(sig) = matched {
            sig.effects.extend(entry.extracted_effects.iter().cloned());
            if sig.effects.iter().any(|e| !matches!(e, BloodEffect::Pure)) {
                sig.effects.remove(&BloodEffect::Pure);
            }
        } else {
            static_report
                .function_signatures
                .push(BloodFunctionEffectSignature {
                    name: entry.name.clone(),
                    effects: entry.extracted_effects.clone(),
                    line: 0,
                });
        }
    }

    static_report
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
    replay_token: Option<String>,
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
        let replay_token = self.replay_token.or_else(|| {
            self.failure_message
                .as_deref()
                .and_then(extract_replay_token)
        });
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
            replay_token,
        })
    }
}

fn parse_blood_test_native_json(output: &str) -> Option<(u32, u32, Vec<ShrunkCounterexample>)> {
    let val = extract_json_object_with_key(output, "choices")?;
    let obj = val.as_object()?;
    let passed = obj
        .get("passed")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let failed = obj
        .get("failed")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let top_replay = obj
        .get("replay")
        .and_then(|v| v.as_str())
        .and_then(extract_replay_token);

    let mut counterexamples = Vec::new();
    if let Some(choices) = obj.get("choices").and_then(|v| v.as_array()) {
        for choice in choices {
            let Some(cobj) = choice.as_object() else {
                continue;
            };
            let obs = cobj.get("observation").and_then(|v| v.as_object());
            let stop = obs
                .and_then(|o| o.get("stop"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let is_failed = matches!(
                stop.to_ascii_lowercase().as_str(),
                "failed" | "fail" | "error" | "timeout" | "panicked"
            );
            if !is_failed {
                continue;
            }
            let test_name = cobj
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown_test")
                .to_string();
            let path_prop = cobj
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let detail = obs
                .and_then(|o| o.get("detail"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let reduced = obs
                .and_then(|o| o.get("reduced"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let original = obs
                .and_then(|o| o.get("original"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let minimal_input = if !reduced.is_empty() {
                reduced.to_string()
            } else {
                original.to_string()
            };
            let shrink_steps = obs
                .and_then(|o| o.get("probes"))
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let replay_token = obs
                .and_then(|o| o.get("replay"))
                .and_then(|v| v.as_str())
                .and_then(extract_replay_token)
                .or_else(|| {
                    obs.and_then(|o| o.get("rerun"))
                        .and_then(|v| v.as_str())
                        .and_then(extract_replay_token)
                })
                .or_else(|| detail.and_then(extract_replay_token))
                .or_else(|| {
                    cobj.get("replay")
                        .and_then(|v| v.as_str())
                        .and_then(extract_replay_token)
                })
                .or_else(|| top_replay.clone());

            counterexamples.push(ShrunkCounterexample {
                test_name,
                property: path_prop
                    .or(detail)
                    .unwrap_or("unspecified")
                    .to_string(),
                minimal_input,
                failure_message: detail.unwrap_or(stop).to_string(),
                shrink_steps,
                replay_token,
            });
        }
    }

    Some((passed, failed, counterexamples))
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
    let replay_token = obj
        .get("replay_token")
        .or_else(|| obj.get("replay"))
        .or_else(|| obj.get("rerun"))
        .and_then(|v| v.as_str())
        .and_then(extract_replay_token)
        .or_else(|| extract_replay_token(&failure_message));

    Some(ShrunkCounterexample {
        test_name,
        property,
        minimal_input,
        failure_message,
        shrink_steps,
        replay_token,
    })
}

/// Parses `blood test` output (Blood `0.0.28` native JSON, JSONL, or text) into
/// `(passed, failed, counterexamples)`.
pub fn parse_blood_test_output(output: &str) -> (u32, u32, Vec<ShrunkCounterexample>) {
    if let Some(native) = parse_blood_test_native_json(output) {
        return native;
    }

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

        if let Some(tok) = extract_replay_token(line) {
            let b = current.get_or_insert_with(CounterexampleBuilder::default);
            if b.replay_token.is_none() {
                b.replay_token = Some(tok);
            }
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
    jobs: usize,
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
            jobs: BLOOD_DEFAULT_JOBS,
        }
    }

    pub fn with_jobs(mut self, jobs: usize) -> Self {
        self.jobs = jobs.max(1);
        self
    }

    pub fn binary(&self) -> &str {
        &self.binary
    }

    pub fn jobs(&self) -> usize {
        self.jobs
    }

    fn run_test_args(
        &self,
        path: &Path,
        args: &[&str],
        timeout: Duration,
        label: &str,
    ) -> BloodTestResult {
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
                        replay_token: None,
                    }],
                    duration_ms: start.elapsed().as_millis() as u64,
                    raw_output_truncated: false,
                };
            }
        };

        if resolve_binary_path(&self.binary).is_none() {
            return BloodTestResult {
                ok: false,
                available: false,
                passed: 0,
                failed: 0,
                counterexamples: Vec::new(),
                duration_ms: start.elapsed().as_millis() as u64,
                raw_output_truncated: false,
            };
        }

        let ws = match prepare_blood_workspace(path) {
            Ok(ws) => ws,
            Err(msg) => {
                return BloodTestResult {
                    ok: false,
                    available: true,
                    passed: 0,
                    failed: 1,
                    counterexamples: vec![ShrunkCounterexample {
                        test_name: "package_discovery".to_string(),
                        property: "valid_blood_package".to_string(),
                        minimal_input: path_str,
                        failure_message: msg,
                        shrink_steps: 0,
                        replay_token: None,
                    }],
                    duration_ms: start.elapsed().as_millis() as u64,
                    raw_output_truncated: false,
                };
            }
        };

        let jobs_str = self.jobs.to_string();
        let envs = [("BLOOD_JOBS", jobs_str.as_str())];

        match run_bounded_command_in_dir(
            &self.binary,
            args,
            timeout,
            BLOOD_MAX_OUTPUT_BYTES,
            Some(&ws.root),
            &envs,
        ) {
            Ok(out) => {
                let combined = combine_outputs(&out.stdout, &out.stderr);
                let (passed, mut failed, mut counterexamples) = parse_blood_test_output(&combined);
                if out.timed_out {
                    failed = failed.max(1);
                    counterexamples.push(ShrunkCounterexample {
                        test_name: format!("{label}_timeout"),
                        property: "bounded_termination".to_string(),
                        minimal_input: path_str,
                        failure_message: format!(
                            "{label} timed out after {}s",
                            timeout.as_secs()
                        ),
                        shrink_steps: 0,
                        replay_token: None,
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

    /// Merges static source effect extraction with compiler-authoritative `blood map --sig --json`.
    pub fn extract_effects_authoritative(&self, path: &Path) -> Option<BloodEffectReport> {
        if validate_cli_path(path).is_err() {
            return None;
        }
        let static_report = extract_source_effects_bounded(path);
        let sig_map = self.inspect_signatures(path);
        match (static_report, sig_map.available) {
            (Some(s), true) => Some(merge_authoritative_effects(s, &sig_map)),
            (Some(s), false) => Some(s),
            (None, true) if sig_map.ok => Some(BloodEffectReport {
                extracted_effects: sig_map.combined_effects,
                function_signatures: sig_map
                    .signatures
                    .into_iter()
                    .map(|e| BloodFunctionEffectSignature {
                        name: e.name,
                        effects: e.extracted_effects,
                        line: 0,
                    })
                    .collect(),
                unparseable_effect_clauses: Vec::new(),
                source_blake3: blake3::hash(path.to_string_lossy().as_bytes())
                    .to_hex()
                    .to_string(),
            }),
            (None, _) => None,
        }
    }

    /// Checks installed `blood` version compatibility, toolchain list, and `rewrite` availability.
    pub fn upgrade_check(&self) -> BloodUpgradeCheckResult {
        let status = self.detect();
        let compatibility = status
            .version
            .as_deref()
            .map(check_blood_version_compatibility)
            .unwrap_or(BloodVersionCompatibility::Unknown);

        if !status.available {
            let msg = format!(
                "blood toolchain unavailable (minimum supported {MIN_SUPPORTED_BLOOD_VERSION}): {}",
                status.message
            );
            return BloodUpgradeCheckResult {
                status,
                compatibility,
                toolchain_list_output: None,
                rewrite_available: false,
                message: msg,
            };
        }

        let toolchain_list_output = run_bounded_command_in_dir(
            &self.binary,
            &["toolchain", "list"],
            BLOOD_UPGRADE_TIMEOUT,
            BLOOD_MAX_OUTPUT_BYTES,
            None,
            &[],
        )
        .ok()
        .filter(|out| !out.timed_out)
        .map(|out| combine_outputs(&out.stdout, &out.stderr).trim().to_string())
        .filter(|s| !s.is_empty());

        let rewrite_available = run_bounded_command_in_dir(
            &self.binary,
            &["rewrite", "--help"],
            BLOOD_UPGRADE_TIMEOUT,
            BLOOD_MAX_OUTPUT_BYTES,
            None,
            &[],
        )
        .is_ok_and(|out| out.success && !out.timed_out);

        let message = match &compatibility {
            BloodVersionCompatibility::Compatible => {
                format!("blood version matches tested release {MIN_SUPPORTED_BLOOD_VERSION}")
            }
            BloodVersionCompatibility::OlderUnsupported { found, minimum } => {
                format!("blood {found} is older than minimum supported {minimum}; upgrade recommended")
            }
            BloodVersionCompatibility::NewerUntested { found, tested } => {
                format!("blood {found} is newer than tested version {tested}; verify compatibility")
            }
            BloodVersionCompatibility::Unknown => {
                "could not determine blood semantic version".to_string()
            }
        };

        BloodUpgradeCheckResult {
            status,
            compatibility,
            toolchain_list_output,
            rewrite_available,
            message,
        }
    }
}

impl BloodToolchain for CliBloodToolchain {
    fn detect(&self) -> BloodToolchainStatus {
        let resolved = resolve_binary_path(&self.binary);
        match run_bounded_command_in_dir(
            &self.binary,
            &["--version"],
            BLOOD_DETECT_TIMEOUT,
            BLOOD_MAX_OUTPUT_BYTES,
            None,
            &[],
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
        if resolve_binary_path(&self.binary).is_none() {
            return BloodCheckResult {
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
            };
        }

        let ws = match prepare_blood_workspace(path) {
            Ok(ws) => ws,
            Err(msg) => {
                return BloodCheckResult {
                    ok: false,
                    available: true,
                    diagnostics: vec![BloodDiagnostic {
                        file: Some(path_str),
                        line: None,
                        column: None,
                        severity: BloodDiagnosticSeverity::Error,
                        message: msg,
                        effect_error: None,
                    }],
                    effect_report: source_report,
                    duration_ms: start.elapsed().as_millis() as u64,
                    raw_output_truncated: false,
                };
            }
        };

        let jobs_str = self.jobs.to_string();
        let envs = [("BLOOD_JOBS", jobs_str.as_str())];

        match run_bounded_command_in_dir(
            &self.binary,
            &["check", "--format=json", "--no-color", "--offline"],
            BLOOD_CHECK_TIMEOUT,
            BLOOD_MAX_OUTPUT_BYTES,
            Some(&ws.root),
            &envs,
        ) {
            Ok(out) => {
                let combined = combine_outputs(&out.stdout, &out.stderr);
                let (json_ok, mut diagnostics) = parse_blood_check_json(&combined)
                    .unwrap_or_else(|| {
                        let diags = parse_blood_diagnostics(&combined);
                        let has_err = diags
                            .iter()
                            .any(|d| d.severity == BloodDiagnosticSeverity::Error);
                        (out.success && !has_err, diags)
                    });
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
                    ok: out.success && json_ok && !out.timed_out && !has_error,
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
        self.run_test_args(
            path,
            &["test", "--engine", "vm", "--format=json", "--no-color", "--offline"],
            BLOOD_TEST_TIMEOUT,
            "blood test",
        )
    }

    fn lint(&self, path: &Path) -> BloodCheckResult {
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
        if resolve_binary_path(&self.binary).is_none() {
            return BloodCheckResult {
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
            };
        }

        let ws = match prepare_blood_workspace(path) {
            Ok(ws) => ws,
            Err(msg) => {
                return BloodCheckResult {
                    ok: false,
                    available: true,
                    diagnostics: vec![BloodDiagnostic {
                        file: Some(path_str),
                        line: None,
                        column: None,
                        severity: BloodDiagnosticSeverity::Error,
                        message: msg,
                        effect_error: None,
                    }],
                    effect_report: source_report,
                    duration_ms: start.elapsed().as_millis() as u64,
                    raw_output_truncated: false,
                };
            }
        };

        let jobs_str = self.jobs.to_string();
        let envs = [("BLOOD_JOBS", jobs_str.as_str())];

        // Blood 0.0.28 rejects `--offline` on `lint`.
        match run_bounded_command_in_dir(
            &self.binary,
            &["lint", "--format=json", "--no-color"],
            BLOOD_LINT_TIMEOUT,
            BLOOD_MAX_OUTPUT_BYTES,
            Some(&ws.root),
            &envs,
        ) {
            Ok(out) => {
                let combined = combine_outputs(&out.stdout, &out.stderr);
                let (json_ok, mut diagnostics) = parse_blood_lint_json(&combined)
                    .unwrap_or_else(|| {
                        let diags = parse_blood_diagnostics(&combined);
                        let has_err = diags
                            .iter()
                            .any(|d| d.severity == BloodDiagnosticSeverity::Error);
                        (out.success && !has_err, diags)
                    });
                if out.timed_out {
                    diagnostics.push(BloodDiagnostic {
                        file: Some(path_str),
                        line: None,
                        column: None,
                        severity: BloodDiagnosticSeverity::Error,
                        message: format!(
                            "blood lint timed out after {}s",
                            BLOOD_LINT_TIMEOUT.as_secs()
                        ),
                        effect_error: None,
                    });
                }
                let has_error = diagnostics
                    .iter()
                    .any(|d| d.severity == BloodDiagnosticSeverity::Error);
                BloodCheckResult {
                    ok: out.success && json_ok && !out.timed_out && !has_error,
                    available: true,
                    diagnostics,
                    effect_report: source_report,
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
                    message: format!("failed to execute blood lint: {err}"),
                    effect_error: None,
                }],
                effect_report: source_report,
                duration_ms: start.elapsed().as_millis() as u64,
                raw_output_truncated: false,
            },
        }
    }

    fn fuzz(&self, path: &Path, max_secs: u32, shrink_probes: u32) -> BloodTestResult {
        let secs = max_secs.clamp(BLOOD_MIN_FUZZ_SECS, BLOOD_MAX_FUZZ_SECS);
        let probes = shrink_probes.clamp(BLOOD_MIN_SHRINK_PROBES, BLOOD_MAX_SHRINK_PROBES);
        let secs_arg = format!("{secs}s");
        let probes_arg = probes.to_string();
        let timeout = Duration::from_secs(u64::from(secs) + 15);
        self.run_test_args(
            path,
            &[
                "test",
                "--fuzz",
                &secs_arg,
                "--shrink-probes",
                &probes_arg,
                "--engine",
                "vm",
                "--format=json",
                "--no-color",
                "--offline",
            ],
            timeout,
            "blood test --fuzz",
        )
    }

    fn replay(&self, path: &Path, token: &str) -> BloodTestResult {
        if !is_valid_replay_token(token) {
            return BloodTestResult {
                ok: false,
                available: false,
                passed: 0,
                failed: 1,
                counterexamples: vec![ShrunkCounterexample {
                    test_name: "replay_token_validation".to_string(),
                    property: "valid_bt1_token".to_string(),
                    minimal_input: token.chars().take(128).collect(),
                    failure_message: "rejected invalid replay token (expected ^bt1_[A-Za-z0-9_-]+$)"
                        .to_string(),
                    shrink_steps: 0,
                    replay_token: None,
                }],
                duration_ms: 0,
                raw_output_truncated: false,
            };
        }
        self.run_test_args(
            path,
            &[
                "test",
                "--replay",
                token,
                "--engine",
                "vm",
                "--format=json",
                "--no-color",
                "--offline",
            ],
            BLOOD_TEST_TIMEOUT,
            "blood test --replay",
        )
    }

    fn inspect_signatures(&self, path: &Path) -> BloodSignatureMapResult {
        let start = Instant::now();
        if let Err(msg) = validate_cli_path(path) {
            return BloodSignatureMapResult {
                ok: false,
                available: false,
                signatures: Vec::new(),
                combined_effects: BTreeSet::new(),
                error: Some(msg),
                duration_ms: start.elapsed().as_millis() as u64,
            };
        }

        if resolve_binary_path(&self.binary).is_none() {
            return BloodSignatureMapResult {
                ok: false,
                available: false,
                signatures: Vec::new(),
                combined_effects: BTreeSet::new(),
                error: Some(format!(
                    "blood binary '{}' not installed or not in PATH",
                    self.binary
                )),
                duration_ms: start.elapsed().as_millis() as u64,
            };
        }

        let ws = match prepare_blood_workspace(path) {
            Ok(ws) => ws,
            Err(msg) => {
                return BloodSignatureMapResult {
                    ok: false,
                    available: true,
                    signatures: Vec::new(),
                    combined_effects: BTreeSet::new(),
                    error: Some(msg),
                    duration_ms: start.elapsed().as_millis() as u64,
                };
            }
        };

        let jobs_str = self.jobs.to_string();
        let envs = [("BLOOD_JOBS", jobs_str.as_str())];

        // Blood 0.0.28 rejects `--offline` on `map`.
        match run_bounded_command_in_dir(
            &self.binary,
            &["map", "--sig", "--json", "--no-color"],
            BLOOD_MAP_TIMEOUT,
            BLOOD_MAX_OUTPUT_BYTES,
            Some(&ws.root),
            &envs,
        ) {
            Ok(out) => {
                if out.timed_out {
                    return BloodSignatureMapResult {
                        ok: false,
                        available: true,
                        signatures: Vec::new(),
                        combined_effects: BTreeSet::new(),
                        error: Some(format!(
                            "blood map --sig --json timed out after {}s",
                            BLOOD_MAP_TIMEOUT.as_secs()
                        )),
                        duration_ms: out.duration_ms,
                    };
                }
                let combined = combine_outputs(&out.stdout, &out.stderr);
                let mut parsed = parse_blood_map_json(&combined);
                parsed.duration_ms = out.duration_ms;
                if !out.success {
                    parsed.ok = false;
                    if parsed.error.is_none() {
                        parsed.error = Some("blood map --sig --json exited non-zero".to_string());
                    }
                }
                parsed
            }
            Err(BoundedCommandError::NotFound(_)) => BloodSignatureMapResult {
                ok: false,
                available: false,
                signatures: Vec::new(),
                combined_effects: BTreeSet::new(),
                error: Some(format!(
                    "blood binary '{}' not installed or not in PATH",
                    self.binary
                )),
                duration_ms: start.elapsed().as_millis() as u64,
            },
            Err(BoundedCommandError::Spawn(err)) => BloodSignatureMapResult {
                ok: false,
                available: false,
                signatures: Vec::new(),
                combined_effects: BTreeSet::new(),
                error: Some(format!("failed to execute blood map: {err}")),
                duration_ms: start.elapsed().as_millis() as u64,
            },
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
        if resolve_binary_path(&self.binary).is_none() {
            return BloodWasmBuildResult {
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
            };
        }

        let ws = match prepare_blood_workspace(src) {
            Ok(ws) => ws,
            Err(msg) => {
                return BloodWasmBuildResult {
                    ok: false,
                    available: true,
                    output_path: None,
                    wasm_bytes_len: 0,
                    diagnostics: vec![BloodDiagnostic {
                        file: Some(src_str),
                        line: None,
                        column: None,
                        severity: BloodDiagnosticSeverity::Error,
                        message: msg,
                        effect_error: None,
                    }],
                    effect_report: source_report,
                    duration_ms: start.elapsed().as_millis() as u64,
                };
            }
        };

        let abs_out = if out_wasm.is_relative() {
            std::env::current_dir()
                .map(|cwd| cwd.join(out_wasm))
                .unwrap_or_else(|_| out_wasm.to_path_buf())
        } else {
            out_wasm.to_path_buf()
        };
        let abs_out_str = abs_out.to_string_lossy().into_owned();
        let jobs_str = self.jobs.to_string();
        let envs = [("BLOOD_JOBS", jobs_str.as_str())];

        match run_bounded_command_in_dir(
            &self.binary,
            &["build", "--target", "wasm32-wasip1", "-o", &abs_out_str],
            BLOOD_BUILD_TIMEOUT,
            BLOOD_MAX_OUTPUT_BYTES,
            Some(&ws.root),
            &envs,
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
                    fs::metadata(&abs_out)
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
    lint_result: Option<BloodCheckResult>,
    fuzz_result: Option<BloodTestResult>,
    replay_result: Option<BloodTestResult>,
    signature_map_result: Option<BloodSignatureMapResult>,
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
            .field("lint_result", &self.lint_result)
            .field("fuzz_result", &self.fuzz_result)
            .field("replay_result", &self.replay_result)
            .field("signature_map_result", &self.signature_map_result)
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
                version: Some("blood 0.0.28-mock".to_string()),
                binary_path: Some("/mock/bin/blood".to_string()),
                message: "blood 0.0.28-mock".to_string(),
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
            lint_result: None,
            fuzz_result: None,
            replay_result: None,
            signature_map_result: None,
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
            lint_result: None,
            fuzz_result: None,
            replay_result: None,
            signature_map_result: None,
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

    pub fn with_lint_result(mut self, result: BloodCheckResult) -> Self {
        self.lint_result = Some(result);
        self
    }

    pub fn with_fuzz_result(mut self, result: BloodTestResult) -> Self {
        self.fuzz_result = Some(result);
        self
    }

    pub fn with_replay_result(mut self, result: BloodTestResult) -> Self {
        self.replay_result = Some(result);
        self
    }

    pub fn with_signature_map_result(mut self, result: BloodSignatureMapResult) -> Self {
        self.signature_map_result = Some(result);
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
                    replay_token: None,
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

    fn lint(&self, path: &Path) -> BloodCheckResult {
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
        self.lint_result
            .clone()
            .unwrap_or_else(|| self.check_result.clone())
    }

    fn fuzz(&self, path: &Path, _max_secs: u32, _shrink_probes: u32) -> BloodTestResult {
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
                    replay_token: None,
                }],
                duration_ms: 0,
                raw_output_truncated: false,
            };
        }
        self.fuzz_result
            .clone()
            .unwrap_or_else(|| self.test_result.clone())
    }

    fn replay(&self, path: &Path, token: &str) -> BloodTestResult {
        if !is_valid_replay_token(token) {
            return BloodTestResult {
                ok: false,
                available: false,
                passed: 0,
                failed: 1,
                counterexamples: vec![ShrunkCounterexample {
                    test_name: "replay_token_validation".to_string(),
                    property: "valid_bt1_token".to_string(),
                    minimal_input: token.chars().take(128).collect(),
                    failure_message: "rejected invalid replay token (expected ^bt1_[A-Za-z0-9_-]+$)"
                        .to_string(),
                    shrink_steps: 0,
                    replay_token: None,
                }],
                duration_ms: 0,
                raw_output_truncated: false,
            };
        }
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
                    replay_token: None,
                }],
                duration_ms: 0,
                raw_output_truncated: false,
            };
        }
        self.replay_result
            .clone()
            .unwrap_or_else(|| self.test_result.clone())
    }

    fn inspect_signatures(&self, path: &Path) -> BloodSignatureMapResult {
        if let Err(msg) = validate_cli_path(path) {
            return BloodSignatureMapResult {
                ok: false,
                available: self.status.available,
                signatures: Vec::new(),
                combined_effects: BTreeSet::new(),
                error: Some(msg),
                duration_ms: 0,
            };
        }
        if let Some(res) = &self.signature_map_result {
            return res.clone();
        }
        if !self.status.available {
            return BloodSignatureMapResult {
                ok: false,
                available: false,
                signatures: Vec::new(),
                combined_effects: BTreeSet::new(),
                error: Some("blood binary not found (mock)".to_string()),
                duration_ms: 0,
            };
        }
        BloodSignatureMapResult {
            ok: true,
            available: true,
            signatures: Vec::new(),
            combined_effects: BTreeSet::from([BloodEffect::Pure]),
            error: None,
            duration_ms: 1,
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
            replay_token: Some("bt1_abc-123_XYZ".to_string()),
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

    #[test]
    fn test_real_blood_0028_probed_json_payloads() {
        let check_ok = r#"{"route":"query-v2","stage":"check","ok":true,"diagnostics":[]}"#;
        let (ok, diags) = parse_blood_check_json(check_ok).unwrap();
        assert!(ok);
        assert!(diags.is_empty());

        let check_err = r#"{"route":"query-v2","stage":"check","ok":false,"diagnostics":[{"severity":"error","message":"unhandled effect std.sys.Net","file":"main.blood","line":4,"column":2}]}"#;
        let (ok2, diags2) = parse_blood_check_json(check_err).unwrap();
        assert!(!ok2);
        assert_eq!(diags2.len(), 1);
        assert!(diags2[0].effect_error.is_some());

        let test_json = r#"{"ok":false,"passed":1,"failed":1,"choices":[{"name":"probe_pkg.bad_prop","path":"main.blood","observation":{"stop":"Failed","detail":"assertion_failed","rerun":"blood test probe_pkg.bad_prop --engine vm --replay bt1_deadbeef_42","original":"99","reduced":"1","probes":7}}],"replay":""}"#;
        let (passed, failed, ces) = parse_blood_test_output(test_json);
        assert_eq!(passed, 1);
        assert_eq!(failed, 1);
        assert_eq!(ces.len(), 1);
        assert_eq!(ces[0].test_name, "probe_pkg.bad_prop");
        assert_eq!(ces[0].minimal_input, "1");
        assert_eq!(ces[0].failure_message, "assertion_failed");
        assert_eq!(ces[0].shrink_steps, 7);
        assert_eq!(ces[0].replay_token.as_deref(), Some("bt1_deadbeef_42"));

        let lint_json = r#"{"schema_version":1,"count":1,"errors":0,"warnings":1,"advice":0,"findings":[{"severity":"warning","message":"unused binding","file":"main.blood","line":3,"column":5}]}"#;
        let (lint_ok, lint_diags) = parse_blood_lint_json(lint_json).unwrap();
        assert!(lint_ok);
        assert_eq!(lint_diags.len(), 1);
        assert_eq!(lint_diags[0].severity, BloodDiagnosticSeverity::Warning);

        let map_json = r#"{"sigs":[{"name":"probe_pkg.main","file":"main.blood","module":".","kind":"fn","visibility":"pub","sig":"pub fn probe_pkg.main() needs { std.sys.Stdio } fails { std.sys.IoError }","exprs":4,"cc":1,"callers":0,"callees":0,"wrapper":false}]}"#;
        let mapped = parse_blood_map_json(map_json);
        assert!(mapped.ok);
        assert!(mapped.available);
        assert_eq!(mapped.signatures.len(), 1);
        assert!(mapped.combined_effects.contains(&BloodEffect::Io));
        assert!(
            !mapped
                .combined_effects
                .iter()
                .any(|e| matches!(e, BloodEffect::Unknown(_)))
        );
    }

    #[test]
    fn test_discover_package_root_and_ephemeral_scratch_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("my_pkg");
        let sub_dir = pkg_dir.join("src");
        fs::create_dir_all(&sub_dir).unwrap();
        fs::write(
            pkg_dir.join("package.blood"),
            "Package { name: \"my_pkg\" version: \"0.1.0\" entry: \"my_pkg.main\" }\n",
        )
        .unwrap();
        let nested_file = sub_dir.join("mod.blood");
        fs::write(&nested_file, "namespace my_pkg\nfn id(x: i32) -> i32 { x }\n").unwrap();

        assert_eq!(
            discover_blood_package_root(&nested_file).as_deref(),
            Some(pkg_dir.as_path())
        );

        // Standalone file without package.blood ancestor -> ephemeral wrapper
        let standalone_dir = tempfile::tempdir().unwrap();
        let standalone = standalone_dir.path().join("solo.blood");
        fs::write(&standalone, "fn main() -> i32 { 0 }\n").unwrap();
        assert!(discover_blood_package_root(&standalone).is_none());

        let ws = prepare_blood_workspace(&standalone).unwrap();
        let ws_root = ws.root.clone();
        assert!(ws_root.join("package.blood").is_file());
        let wrapped_main = fs::read_to_string(ws_root.join("main.blood")).unwrap();
        assert!(wrapped_main.starts_with("namespace hgb_scratch\n"));
        drop(ws);
        assert!(!ws_root.exists());

        // Standalone file WITH namespace must not get double namespace prefix
        let standalone_ns = standalone_dir.path().join("with_ns.blood");
        fs::write(&standalone_ns, "namespace custom\nfn main() -> i32 { 0 }\n").unwrap();
        let ws2 = prepare_blood_workspace(&standalone_ns).unwrap();
        let main2 = fs::read_to_string(ws2.root.join("main.blood")).unwrap();
        assert!(main2.starts_with("namespace custom\n"));
        assert!(!main2.contains("namespace hgb_scratch"));
    }

    #[test]
    fn test_replay_token_validation_blocks_injection() {
        assert!(is_valid_replay_token("bt1_abc123-XYZ_9"));
        assert_eq!(
            extract_replay_token("rerun: blood test --replay bt1_xyz-99 --engine vm").as_deref(),
            Some("bt1_xyz-99")
        );
        assert!(!is_valid_replay_token("bt1_abc; rm -rf /"));
        assert!(!is_valid_replay_token("bt2_abc"));
        assert!(!is_valid_replay_token("--engine"));
        assert!(!is_valid_replay_token("bt1_abc def"));

        let cli = CliBloodToolchain::new("definitely-nonexistent-blood-binary-xyz-12345");
        let res = cli.replay(Path::new("main.blood"), "bt1_abc; rm -rf /");
        assert!(!res.ok);
        assert!(!res.available);
        assert_eq!(res.failed, 1);
        assert_eq!(res.counterexamples[0].test_name, "replay_token_validation");

        let mock = MockBloodToolchain::passing();
        let mock_res = mock.replay(Path::new("main.blood"), "bt1_bad$(whoami)");
        assert!(!mock_res.ok);
        assert_eq!(mock_res.failed, 1);
    }

    #[test]
    fn test_check_blood_version_compatibility() {
        assert_eq!(
            check_blood_version_compatibility("blood 0.0.28"),
            BloodVersionCompatibility::Compatible
        );
        assert_eq!(
            check_blood_version_compatibility("blood 0.0.27"),
            BloodVersionCompatibility::OlderUnsupported {
                found: "0.0.27".to_string(),
                minimum: "0.0.28".to_string(),
            }
        );
        assert_eq!(
            check_blood_version_compatibility("blood 0.1.0"),
            BloodVersionCompatibility::NewerUntested {
                found: "0.1.0".to_string(),
                tested: "0.0.28".to_string(),
            }
        );
        assert_eq!(
            check_blood_version_compatibility("blood dev-nightly"),
            BloodVersionCompatibility::Unknown
        );
    }

    #[test]
    fn test_merge_authoritative_effects_catches_transitive_net_external() {
        let static_rep = extract_blood_effects("fn call_helper() -> i32 { 0 }");
        assert!(static_rep.is_pure());

        let sig_map = parse_blood_map_json(
            r#"{"sigs":[{"name":"pkg.call_helper","file":"main.blood","kind":"fn","sig":"pub fn pkg.call_helper() needs { std.sys.Net } fails { std.sys.IoError }"}]}"#,
        );
        assert!(sig_map.ok);
        let merged = merge_authoritative_effects(static_rep, &sig_map);
        assert!(!merged.is_pure());
        assert!(merged.extracted_effects.contains(&BloodEffect::NetExternal));
        assert!(!merged.extracted_effects.contains(&BloodEffect::Pure));
        assert!(merged.function_signatures[0]
            .effects
            .contains(&BloodEffect::NetExternal));
    }

    #[test]
    fn test_mock_blood_toolchain_lint_fuzz_replay_and_signatures() {
        let lint_res = BloodCheckResult {
            ok: false,
            available: true,
            diagnostics: vec![BloodDiagnostic {
                file: Some("main.blood".to_string()),
                line: Some(1),
                column: Some(1),
                severity: BloodDiagnosticSeverity::Error,
                message: "lint violation".to_string(),
                effect_error: None,
            }],
            effect_report: None,
            duration_ms: 2,
            raw_output_truncated: false,
        };
        let fuzz_res = BloodTestResult {
            ok: false,
            available: true,
            passed: 5,
            failed: 1,
            counterexamples: vec![ShrunkCounterexample {
                test_name: "prop_fuzz".to_string(),
                property: "bounded".to_string(),
                minimal_input: "-1".to_string(),
                failure_message: "underflow".to_string(),
                shrink_steps: 4,
                replay_token: Some("bt1_fuzz_seed_1".to_string()),
            }],
            duration_ms: 10,
            raw_output_truncated: false,
        };
        let replay_res = BloodTestResult {
            ok: false,
            available: true,
            passed: 0,
            failed: 1,
            counterexamples: Vec::new(),
            duration_ms: 3,
            raw_output_truncated: false,
        };
        let sig_res = parse_blood_map_json(
            r#"{"sigs":[{"name":"m.run","file":"main.blood","kind":"fn","sig":"pub fn m.run() needs { std.sys.Clock }"}]}"#,
        );

        let mock = MockBloodToolchain::passing()
            .with_lint_result(lint_res)
            .with_fuzz_result(fuzz_res)
            .with_replay_result(replay_res)
            .with_signature_map_result(sig_res);

        assert!(!mock.lint(Path::new("main.blood")).ok);
        let fr = mock.fuzz(Path::new("main.blood"), 2, 50);
        assert!(!fr.ok);
        assert_eq!(
            fr.counterexamples[0].replay_token.as_deref(),
            Some("bt1_fuzz_seed_1")
        );
        assert!(!mock.replay(Path::new("main.blood"), "bt1_fuzz_seed_1").ok);
        let sr = mock.inspect_signatures(Path::new("main.blood"));
        assert!(sr.ok);
        assert!(sr.combined_effects.contains(&BloodEffect::Clock));
    }
}
