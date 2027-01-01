//! CLI handlers for the v2.x next-wave security, governance, supply-chain,
//! observability, scheduling, and contract-synthesis command suite.
//!
//! Covers:
//! - `hgb dlp scan <path> [--pii] [--json]`
//! - `hgb sbom export [--out <bom.cdx.json>] [--include-wasm] [--json]`
//! - `hgb bundle {export, verify, replay}`
//! - `hgb workspace {init, status, impact}`
//! - `hgb schedule {list, dry-run, run-now}`
//! - `hgb cost report [--days 7] [--json]`
//! - `hgb plugin {list, inspect, install, verify-all, revoke}`
//! - `hgb contract synth <file> [--symbol <fn>] [--spec <text>] [--json]`
//!
//! Also provides [`write_bytes_atomic_no_symlink`] reused by `blood_verify.rs`
//! for SARIF 2.1.0 exports.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Local;
use colored::Colorize;
use hgb_compiler::{
    export_workspace_sbom, read_bounded_bytes, CliBloodToolchain, ContractSynthesisRequest,
    ContractSynthesizer, CycloneDxBom, SynthesizedContractBundle, VerificationLevel,
    WasmPluginAttestationInput, BloodToolchain,
};
use hgb_core::egress_dlp_firewall::{DlpConfig, DlpFindingMetadata, EgressDlpFirewall};
use hgb_core::multi_repo_workspace::MultiRepoWorkspace;
use hgb_core::path_jail::PathJail;
use hgb_core::signed_plugin_registry::{PluginInstallRequest, SignedPluginRegistry};
use hgb_core::sovereign_alignment_gate::{
    AlignmentAuditEntry, CapabilityBudget, SovereignAlignmentGate,
};
use hgb_daemon::laptop_aware_scheduler::{
    HardwareProbe, LaptopAwareScheduler, LinuxSysfsHardwareProbe, ScheduledJobKind,
    SchedulesManifest,
};
use hgb_storage::model_cost_ledger::{CostLedgerReport, ModelCostLedger};
use hgb_storage::session_repro_bundle::{
    export_bundle, load_bundle_file, replay_bundle_dry_run, verify_bundle_file, BundleManifest,
    BundleReplayPlan, BundleVerificationReport, SessionBundlePayload,
};
use hgb_wasm_kernel::blood_effects::BloodEffect;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::cli_types::{
    BundleSubcommand, ContractSubcommand, CostSubcommand, DlpSubcommand, PluginSubcommand,
    SbomSubcommand, ScheduleSubcommand, WorkspaceSubcommand,
};
use crate::commands::blood_verify::{
    parse_manifest_effects_csv, run_verify_contracts_report, validate_path_no_nul,
};

/// Maximum plugin artifact size read from disk by `hgb plugin inspect|install` (32 MiB).
const MAX_PLUGIN_FILE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum Blood source file size read by `hgb plugin --blood-source` (2 MiB).
const MAX_BLOOD_SOURCE_FILE_BYTES: usize = 2 * 1024 * 1024;
/// Relative path to workspace schedules manifest.
const SCHEDULES_REL_PATH: &str = ".hgb/schedules.toml";
/// Relative path to workspace SQLite model cost ledger.
const COST_LEDGER_REL_PATH: &str = ".hgb/model_cost_ledger.db";
/// Relative path to workspace signed plugin registry directory.
const PLUGINS_REL_DIR: &str = ".hgb/plugins";
/// Candidate persisted kill-switch marker paths checked fail-closed by CLI gates.
const KILL_SWITCH_REL_PATHS: &[&str] = &[".hgb/kill_switch", ".hgb/kill-switch"];
/// Relative path to workspace append-only BLAKE3 hash-chained CLI audit log.
const AUDIT_CHAIN_REL_PATH: &str = ".hgb/audit_chain.jsonl";
/// Maximum persisted kill-switch file size read by [`build_workspace_alignment_gate`] (4 KiB).
const MAX_KILL_SWITCH_FILE_BYTES: usize = 4 * 1024;
/// Maximum tail bytes read when locating the previous audit chain entry (64 KiB).
const MAX_AUDIT_TAIL_BYTES: usize = 64 * 1024;

/// Single JSONL record stored in `.hgb/audit_chain.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistedAuditRecord {
    pub(crate) seq: u64,
    pub(crate) timestamp_ms: u64,
    pub(crate) event: String,
    pub(crate) detail: String,
    pub(crate) prev_hash: String,
    pub(crate) entry_hash: String,
}

/// Secret-free metadata report emitted by `hgb dlp scan`.
///
/// Intentionally omits `redacted_text` and any vault contents so raw secret
/// values can never leak into stdout, logs, or JSON pipelines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DlpScanMetadataOutput {
    pub(crate) path: String,
    pub(crate) scan_pii: bool,
    pub(crate) redacted_count: usize,
    pub(crate) audit_summary: String,
    pub(crate) findings: Vec<DlpFindingMetadata>,
}

/// Structured outcome entry for `hgb plugin verify-all --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PluginVerifyEntry {
    pub(crate) name: String,
    pub(crate) ok: bool,
    pub(crate) error: Option<String>,
}

/// Structured summary emitted by `hgb workspace status --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WorkspaceStatusOutput {
    pub(crate) root: String,
    pub(crate) workspace_name: String,
    pub(crate) repo_count: usize,
    pub(crate) repos: Vec<hgb_core::multi_repo_workspace::RepoMemberSpec>,
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn workspace_cwd() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn sanitize_audit_field(s: &str, max_chars: usize, replace_control_with_space: bool) -> String {
    s.chars()
        .filter_map(|c| {
            if c.is_control() {
                if replace_control_with_space {
                    Some(' ')
                } else {
                    None
                }
            } else {
                Some(c)
            }
        })
        .take(max_chars)
        .collect()
}

fn parse_persisted_kill_switch_content(raw: &str, rel_path: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(format!(
            "persisted kill-switch sentinel file present ({rel_path})"
        ));
    }

    if trimmed.starts_with('{') {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            return Some(format!(
                "corrupted JSON persisted kill-switch file ({rel_path}); failing closed"
            ));
        };
        let engaged_field = val
            .get("engaged")
            .or_else(|| val.get("kill_switch_engaged"))
            .and_then(|v| v.as_bool());
        return match engaged_field {
            Some(true) => Some(format!(
                "persisted kill-switch engaged via JSON ({rel_path})"
            )),
            Some(false) => None,
            None => Some(format!(
                "invalid JSON persisted kill-switch schema ({rel_path}); failing closed"
            )),
        };
    }

    match trimmed.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" | "engaged" | "locked" | "halted" | "active" => Some(format!(
            "persisted kill-switch engaged ({rel_path})"
        )),
        "0" | "false" | "no" | "off" | "released" | "inactive" | "clear" => None,
        _ => Some(format!(
            "corrupted persisted kill-switch content ({rel_path}); failing closed"
        )),
    }
}

fn check_persisted_kill_switch(workspace_root: &Path) -> Option<String> {
    let hgb_dir = workspace_root.join(".hgb");
    match fs::symlink_metadata(&hgb_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            return Some(format!(
                "failed to inspect '.hgb' for persisted kill-switch ({e}); failing closed"
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            return Some("'.hgb' directory is a symlink; failing closed".to_string());
        }
        Ok(meta) if !meta.is_dir() => {
            return Some("'.hgb' path is not a directory; failing closed".to_string());
        }
        Ok(_) => {}
    }

    for rel in KILL_SWITCH_REL_PATHS {
        let path = workspace_root.join(rel);
        let meta = match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Some(format!(
                    "persisted kill-switch unreadable ({rel}): {e}; failing closed"
                ));
            }
            Ok(m) => m,
        };
        if meta.file_type().is_symlink() {
            return Some(format!(
                "persisted kill-switch path is a symlink ({rel}); failing closed"
            ));
        }
        if !meta.is_file() {
            return Some(format!(
                "persisted kill-switch path is not a regular file ({rel}); failing closed"
            ));
        }
        if meta.len() > MAX_KILL_SWITCH_FILE_BYTES as u64 {
            return Some(format!(
                "persisted kill-switch file exceeds {MAX_KILL_SWITCH_FILE_BYTES} bytes ({rel}); failing closed"
            ));
        }
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) => {
                return Some(format!(
                    "persisted kill-switch open failed ({rel}): {e}; failing closed"
                ));
            }
        };
        let (bytes, truncated) = read_bounded_bytes(file, MAX_KILL_SWITCH_FILE_BYTES);
        if truncated {
            return Some(format!(
                "persisted kill-switch truncated during read ({rel}); failing closed"
            ));
        }
        let content = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => {
                return Some(format!(
                    "persisted kill-switch contains invalid UTF-8 ({rel}); failing closed"
                ));
            }
        };
        if let Some(reason) = parse_persisted_kill_switch_content(&content, rel) {
            return Some(reason);
        }
    }

    None
}

fn build_workspace_alignment_gate(workspace_root: &Path) -> Result<SovereignAlignmentGate, String> {
    let jail = PathJail::new(workspace_root).map_err(|e| e.to_string())?;
    let gate = SovereignAlignmentGate::new(CapabilityBudget::default(), jail.clone(), Vec::new());
    if let Some(reason) = check_persisted_kill_switch(jail.root()) {
        gate.set_kill_switch(true, reason);
    }
    Ok(gate)
}

fn read_last_audit_record(audit_path: &Path) -> Result<Option<PersistedAuditRecord>, String> {
    let mut file = match File::open(audit_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("failed to open '{AUDIT_CHAIN_REL_PATH}': {e}")),
    };
    let len = file
        .metadata()
        .map_err(|e| format!("failed to stat '{AUDIT_CHAIN_REL_PATH}': {e}"))?
        .len();
    if len == 0 {
        return Ok(None);
    }

    let tail_len = len.min(MAX_AUDIT_TAIL_BYTES as u64);
    let start = len.saturating_sub(tail_len);
    file.seek(SeekFrom::Start(start))
        .map_err(|e| format!("failed to seek '{AUDIT_CHAIN_REL_PATH}': {e}"))?;
    let mut buf = Vec::with_capacity(tail_len as usize);
    file.take(tail_len)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read '{AUDIT_CHAIN_REL_PATH}': {e}"))?;

    let text = String::from_utf8(buf)
        .map_err(|e| format!("'{AUDIT_CHAIN_REL_PATH}' is not valid UTF-8: {e}"))?;
    let slice = if start > 0 {
        let Some(pos) = text.find('\n') else {
            return Err(format!(
                "'{AUDIT_CHAIN_REL_PATH}' last line exceeds {MAX_AUDIT_TAIL_BYTES} bytes"
            ));
        };
        &text[pos + 1..]
    } else {
        text.as_str()
    };

    let Some(last_line) = slice.lines().rev().find(|line| !line.trim().is_empty()) else {
        return Ok(None);
    };
    let rec: PersistedAuditRecord = serde_json::from_str(last_line)
        .map_err(|e| format!("corrupted tail record in '{AUDIT_CHAIN_REL_PATH}': {e}"))?;
    if rec.seq == 0
        || rec.entry_hash.len() != 64
        || !rec.entry_hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!(
            "invalid seq or entry_hash in '{AUDIT_CHAIN_REL_PATH}' tail record"
        ));
    }
    Ok(Some(rec))
}

/// Appends a tamper-evident BLAKE3 hash-chained JSONL entry to `.hgb/audit_chain.jsonl`,
/// refusing symlinks on both `.hgb/` and the audit log file.
pub(crate) fn append_persisted_audit_event(
    workspace_root: &Path,
    event: &str,
    detail: &str,
) -> Result<PersistedAuditRecord, String> {
    validate_path_no_nul(workspace_root)?;
    let jail = PathJail::new(workspace_root).map_err(|e| e.to_string())?;
    let hgb_dir = jail.root().join(".hgb");

    match fs::symlink_metadata(&hgb_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err("refusing to write audit log inside symlink directory '.hgb'".to_string());
        }
        Ok(meta) if !meta.is_dir() => {
            return Err("'.hgb' is not a directory".to_string());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match fs::create_dir(&hgb_dir) {
                Ok(()) => {}
                Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&hgb_dir)
                        .map_err(|me| format!("failed to inspect '.hgb': {me}"))?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err("'.hgb' is a symlink or not a directory".to_string());
                    }
                }
                Err(ce) => return Err(format!("failed to create '.hgb' directory: {ce}")),
            }
        }
        Err(e) => return Err(format!("failed to inspect '.hgb' directory: {e}")),
    }

    let candidate = jail.root().join(AUDIT_CHAIN_REL_PATH);
    match fs::symlink_metadata(&candidate) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!("refusing to follow symlink '{AUDIT_CHAIN_REL_PATH}'"));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(format!("'{AUDIT_CHAIN_REL_PATH}' is not a regular file"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("failed to inspect '{AUDIT_CHAIN_REL_PATH}': {e}")),
    }

    let audit_path = jail
        .resolve(AUDIT_CHAIN_REL_PATH)
        .map_err(|e| e.to_string())?;
    let (seq, prev_hash) = match read_last_audit_record(&audit_path)? {
        Some(prev) => (prev.seq.saturating_add(1), prev.entry_hash),
        None => (1, "0".repeat(64)),
    };

    let clean_event = sanitize_audit_field(event, 128, false);
    let clean_detail = sanitize_audit_field(detail, 512, true);
    let timestamp_ms = current_epoch_ms();
    let entry_hash = AlignmentAuditEntry::compute_hash(
        seq,
        timestamp_ms,
        &clean_event,
        "AUDIT",
        &clean_detail,
        &prev_hash,
    );
    let record = PersistedAuditRecord {
        seq,
        timestamp_ms,
        event: clean_event,
        detail: clean_detail,
        prev_hash,
        entry_hash,
    };

    let mut line = serde_json::to_string(&record)
        .map_err(|e| format!("failed to serialize audit record: {e}"))?;
    line.push('\n');

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&audit_path)
        .map_err(|e| format!("failed to open '{AUDIT_CHAIN_REL_PATH}' for append: {e}"))?;
    file.write_all(line.as_bytes())
        .map_err(|e| format!("failed to append audit record to '{AUDIT_CHAIN_REL_PATH}': {e}"))?;
    file.sync_all()
        .map_err(|e| format!("failed to sync '{AUDIT_CHAIN_REL_PATH}': {e}"))?;

    Ok(record)
}

fn plugins_dir_ready(workspace_root: &Path) -> Result<bool, String> {
    validate_path_no_nul(workspace_root)?;
    let jail = PathJail::new(workspace_root).map_err(|e| e.to_string())?;
    let hgb_dir = jail.root().join(".hgb");
    match fs::symlink_metadata(&hgb_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("failed to inspect '.hgb' directory: {e}")),
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err("refusing to traverse symlink directory '.hgb'".to_string());
        }
        Ok(meta) if !meta.is_dir() => return Err("'.hgb' is not a directory".to_string()),
        Ok(_) => {}
    }
    let plugins_dir = jail.root().join(PLUGINS_REL_DIR);
    match fs::symlink_metadata(&plugins_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("failed to inspect '{PLUGINS_REL_DIR}': {e}")),
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("refusing to traverse symlink directory '{PLUGINS_REL_DIR}'"))
        }
        Ok(meta) if !meta.is_dir() => Err(format!("'{PLUGINS_REL_DIR}' is not a directory")),
        Ok(_) => Ok(true),
    }
}

/// Writes `bytes` to `target` atomically while refusing NUL-byte paths and symlinks
/// on both `target` and its parent directory.
pub(crate) fn write_bytes_atomic_no_symlink(target: &Path, bytes: &[u8]) -> Result<(), String> {
    validate_path_no_nul(target)?;

    match fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "refusing to overwrite symlink '{}'",
                target.display()
            ));
        }
        Ok(meta) if meta.is_dir() => {
            return Err(format!(
                "refusing to overwrite directory '{}'",
                target.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "failed to inspect output path '{}': {e}",
                target.display()
            ));
        }
    }

    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };

    match fs::symlink_metadata(&parent) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "refusing to write inside symlink directory '{}'",
                parent.display()
            ));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(format!(
                "output parent path '{}' is not a directory",
                parent.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(&parent)
                .map_err(|err| format!("failed to create directory '{}': {err}", parent.display()))?;
        }
        Err(e) => {
            return Err(format!(
                "failed to inspect output parent '{}': {e}",
                parent.display()
            ));
        }
    }

    let tmp_name = format!(".hgb-tmp-{}", Uuid::new_v4().simple());
    let tmp_path = parent.join(tmp_name);

    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("failed to create temp file '{}': {e}", tmp_path.display()))?;

    let write_res = (|| -> Result<(), String> {
        f.write_all(bytes)
            .map_err(|e| format!("failed to write temp file '{}': {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("failed to sync temp file '{}': {e}", tmp_path.display()))?;
        Ok(())
    })();
    drop(f);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to atomically move output into '{}': {e}",
            target.display()
        ));
    }

    Ok(())
}

fn read_regular_file_bounded(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    validate_path_no_nul(path)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect {label} '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to follow symlink for {label} '{}'",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!("{label} '{}' is not a regular file", path.display()));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} '{}' exceeds max size ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }
    let file = File::open(path)
        .map_err(|e| format!("failed to open {label} '{}': {e}", path.display()))?;
    let (bytes, truncated) = read_bounded_bytes(file, max_bytes);
    if truncated {
        return Err(format!(
            "{label} '{}' exceeded max size ({} bytes) during read",
            path.display(),
            max_bytes
        ));
    }
    Ok(bytes)
}

fn read_blood_source_bounded(path: &Path) -> Result<String, String> {
    let bytes = read_regular_file_bounded(path, MAX_BLOOD_SOURCE_FILE_BYTES, "Blood source file")?;
    if bytes.contains(&0) {
        return Err(format!(
            "Blood source file '{}' rejected: embedded NUL byte detected",
            path.display()
        ));
    }
    String::from_utf8(bytes)
        .map_err(|e| format!("Blood source file '{}' is not valid UTF-8: {e}", path.display()))
}

fn sanitize_plugin_stem(path: &Path) -> String {
    let raw = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("candidate");
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches(['-', '.', '_']);
    if trimmed.is_empty() {
        "candidate".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Reads an optional encryption/decryption passphrase strictly from an environment variable.
/// Never logs or embeds the secret value in error messages.
pub(crate) fn resolve_passphrase_from_env(
    env_var: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(raw_name) = env_var else {
        return Ok(None);
    };
    let name = raw_name.trim();
    if name.is_empty() || name.contains('\0') || name.contains('=') {
        return Err("invalid --passphrase-env variable name".to_string());
    }
    let val = std::env::var(name)
        .map_err(|_| format!("passphrase environment variable '{name}' is not set"))?;
    if val.is_empty() {
        return Err(format!("passphrase environment variable '{name}' is empty"));
    }
    Ok(Some(val))
}

// ============================================================================
// 1. hgb dlp scan
// ============================================================================

/// Runs a bounded DLP scan against `path`, returning secret-free metadata only.
pub(crate) fn run_dlp_scan_file(
    path: &Path,
    scan_pii: bool,
) -> Result<DlpScanMetadataOutput, String> {
    validate_path_no_nul(path)?;
    let mut fw = EgressDlpFirewall::new(DlpConfig {
        scan_pii,
        ..DlpConfig::default()
    });
    let result = fw.scan_file_bounded(path).map_err(|e| e.to_string())?;
    Ok(DlpScanMetadataOutput {
        path: path.display().to_string(),
        scan_pii,
        redacted_count: result.redacted_count,
        audit_summary: result.audit_summary,
        findings: result.findings,
    })
}

pub(crate) fn execute_dlp_subcommand(
    action: DlpSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        DlpSubcommand::Scan { path, pii, json } => {
            let report = run_dlp_scan_file(&path, pii)
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", "🛡️ Egress DLP Scan Report (metadata only)".cyan().bold());
                println!("  • File:      {}", report.path);
                println!("  • Scan PII:  {}", report.scan_pii);
                println!("  • Summary:   {}", report.audit_summary);
                for f in &report.findings {
                    println!(
                        "    - [{}] {} placeholder={} span={}..{} blake3={}..",
                        f.rule_id.yellow(),
                        f.kind.as_str(),
                        f.placeholder,
                        f.span_start,
                        f.span_end,
                        f.value_blake3_prefix
                    );
                }
            }
            Ok(())
        }
    }
}

// ============================================================================
// 3. hgb sbom export
// ============================================================================

/// Generates a CycloneDX 1.5 SBOM for `workspace_root`, optionally loading
/// installed plugin attestations from [`SignedPluginRegistry`] and writing
/// atomically (symlink-safe) to `out`.
pub(crate) fn run_sbom_export(
    workspace_root: &Path,
    include_wasm: bool,
    out: Option<&Path>,
) -> Result<CycloneDxBom, String> {
    let mut wasm_plugins = Vec::new();
    if include_wasm {
        let plugins_dir = workspace_root.join(PLUGINS_REL_DIR);
        if plugins_dir.is_dir() {
            let registry = SignedPluginRegistry::open(workspace_root).map_err(|e| e.to_string())?;
            let records = registry.list_plugins().map_err(|e| e.to_string())?;
            let verify_map: BTreeMap<String, bool> = registry
                .verify_all_installed()
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|(name, res)| (name, res.is_ok()))
                .collect();

            for rec in records {
                let signature_verified = verify_map.get(&rec.name).copied().unwrap_or(false);
                wasm_plugins.push(WasmPluginAttestationInput {
                    name: rec.name,
                    version: rec.version,
                    blake3_hash: rec.blake3_hash,
                    signature_verified,
                    granted_effects: rec.granted_effects,
                    wit_caps: rec.wit_caps,
                    verification_level: VerificationLevel::Unverified {
                        reason: "WASM plugin SBOM entry has no attached formal proof".to_string(),
                    },
                });
            }
        }
    }

    let bom = export_workspace_sbom(workspace_root, &wasm_plugins)?;
    if let Some(out_path) = out {
        let serialized = serde_json::to_string_pretty(&bom)
            .map_err(|e| format!("failed to serialize CycloneDX SBOM: {e}"))?;
        write_bytes_atomic_no_symlink(out_path, serialized.as_bytes())?;
    }
    Ok(bom)
}

pub(crate) fn execute_sbom_subcommand(
    action: SbomSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        SbomSubcommand::Export {
            out,
            include_wasm,
            json,
        } => {
            let cwd = workspace_cwd();
            let bom = run_sbom_export(&cwd, include_wasm, out.as_deref())
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&bom)?);
            } else {
                println!("{}", "📦 CycloneDX 1.5 SBOM Export".cyan().bold());
                println!("  • Format:     {} {}", bom.bom_format, bom.spec_version);
                println!("  • Serial:     {}", bom.serial_number);
                println!("  • Components: {}", bom.components.len());
                println!("  • WASM Plugs: included={include_wasm}");
                if let Some(ref out_path) = out {
                    println!("  • Written To: {}", out_path.display().to_string().green());
                } else {
                    println!("  • Tip:        pass --out <bom.cdx.json> or --json to emit BOM body");
                }
            }
            Ok(())
        }
    }
}

// ============================================================================
// 4. hgb bundle {export, verify, replay}
// ============================================================================

/// Exports `payload` to `out`, scrubbing secrets via DLP unless `no_redact` is true,
/// and optionally encrypting with the passphrase from `passphrase_env`.
pub(crate) fn run_bundle_export_from_payload(
    payload: SessionBundlePayload,
    out: &Path,
    no_redact: bool,
    passphrase_env: Option<&str>,
) -> Result<BundleManifest, String> {
    let passphrase = resolve_passphrase_from_env(passphrase_env)?;
    export_bundle(payload, out, !no_redact, passphrase.as_deref())
}

/// Verifies integrity, optional Encrypt-then-MAC authentication, audit chain linkage,
/// and path safety for a `.hgbbundle` file.
pub(crate) fn run_bundle_verify(
    file: &Path,
    passphrase_env: Option<&str>,
) -> Result<BundleVerificationReport, String> {
    let passphrase = resolve_passphrase_from_env(passphrase_env)?;
    verify_bundle_file(file, passphrase.as_deref())
}

/// Loads and generates a side-effect-free replay plan for a `.hgbbundle` file.
pub(crate) fn run_bundle_replay(
    file: &Path,
    dry_run: bool,
    passphrase_env: Option<&str>,
) -> Result<BundleReplayPlan, String> {
    if !dry_run {
        return Err(
            "live bundle replay is not yet implemented; only --dry-run is currently supported"
                .to_string(),
        );
    }
    let passphrase = resolve_passphrase_from_env(passphrase_env)?;
    let (_manifest, payload) = load_bundle_file(file, passphrase.as_deref())?;
    Ok(replay_bundle_dry_run(&payload))
}

pub(crate) fn execute_bundle_subcommand(
    action: BundleSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        BundleSubcommand::Export {
            out,
            no_redact,
            passphrase_env,
            json,
        } => {
            let cwd = workspace_cwd();
            let workspace_label = cwd
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("workspace")
                .to_string();
            let payload = SessionBundlePayload {
                bundle_version: 1,
                created_at_ms: current_epoch_ms(),
                workspace_label,
                dlp_scrubbed: false,
                dlp_redactions: 0,
                prompts: Vec::new(),
                chrono_snapshots: Vec::new(),
                blood_replay_tokens: Vec::new(),
                contract_reports_json: Vec::new(),
                audit_chain_entries: Vec::new(),
            };
            let manifest = run_bundle_export_from_payload(
                payload,
                &out,
                no_redact,
                passphrase_env.as_deref(),
            )
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!("{}", "🧳 Session Repro Bundle Exported".cyan().bold());
                println!("  • Output:     {}", out.display());
                println!("  • Format:     {}", manifest.format);
                println!("  • Redacted:   {}", !no_redact);
                println!("  • Encrypted:  {}", manifest.encrypted);
                println!("  • Entries:    {}", manifest.entry_count);
                println!("  • BLAKE3:     {}", manifest.payload_blake3);
            }
            Ok(())
        }
        BundleSubcommand::Verify {
            file,
            passphrase_env,
            json,
        } => {
            let report = run_bundle_verify(&file, passphrase_env.as_deref())
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", "🧳 Session Repro Bundle Verification".cyan().bold());
                println!("  • File:       {}", file.display());
                println!(
                    "  • Status:     {}",
                    if report.ok {
                        "VALID".green().bold()
                    } else {
                        "INVALID".red().bold()
                    }
                );
                println!("  • Encrypted:  {}", report.encrypted);
                println!("  • BLAKE3 OK:  {}", report.payload_blake3_valid);
                println!("  • MAC Valid:  {:?}", report.mac_valid);
                println!("  • Audit OK:   {}", report.audit_chain_valid);
                println!("  • Safe Paths: {}", report.safe_paths);
                for issue in &report.issues {
                    println!("    - {}", issue.red());
                }
            }
            if !report.ok {
                return Err(format!(
                    "bundle verification failed for '{}' ({} issue(s))",
                    file.display(),
                    report.issues.len()
                )
                .into());
            }
            Ok(())
        }
        BundleSubcommand::Replay {
            file,
            dry_run,
            passphrase_env,
            json,
        } => {
            let plan = run_bundle_replay(&file, dry_run, passphrase_env.as_deref())
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                println!("{}", "🧳 Session Repro Bundle Replay Plan".cyan().bold());
                println!("  • File:       {}", file.display());
                println!("  • Workspace:  {}", plan.workspace_label);
                println!("  • Dry-Run:    {}", plan.dry_run);
                println!("  • Prompts:    {}", plan.prompt_steps);
                println!("  • Snapshots:  {}", plan.snapshot_paths.len());
                println!("  • Tokens:     {}", plan.blood_replay_tokens.len());
                println!("  • Contracts:  {}", plan.contract_reports_count);
                for warning in &plan.warnings {
                    println!("    ⚠ {}", warning.yellow());
                }
            }
            Ok(())
        }
    }
}

// ============================================================================
// 5. hgb workspace {init, status, impact}
// ============================================================================

pub(crate) fn execute_workspace_subcommand(
    action: WorkspaceSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    let cwd = workspace_cwd();
    match action {
        WorkspaceSubcommand::Init { name, json } => {
            let ws_name = name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| {
                    cwd.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("hagibis-workspace")
                        .to_string()
                });
            let path = MultiRepoWorkspace::init_manifest(&cwd, &ws_name, Vec::new())
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "workspace_name": ws_name,
                        "manifest_path": path.display().to_string(),
                        "repos": [],
                    }))?
                );
            } else {
                println!("{}", "🗂️ Multi-Repo Workspace Initialized".cyan().bold());
                println!("  • Name:     {ws_name}");
                println!("  • Manifest: {}", path.display());
            }
            Ok(())
        }
        WorkspaceSubcommand::Status { json } => {
            let ws = MultiRepoWorkspace::load_from_root(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            let status = WorkspaceStatusOutput {
                root: ws.root().display().to_string(),
                workspace_name: ws.manifest().workspace_name.clone(),
                repo_count: ws.manifest().repos.len(),
                repos: ws.manifest().repos.clone(),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!("{}", "🗂️ Multi-Repo Workspace Status".cyan().bold());
                println!("  • Name:   {}", status.workspace_name);
                println!("  • Root:   {}", status.root);
                println!("  • Repos:  {}", status.repo_count);
                for repo in &status.repos {
                    println!("    - {} -> {} ({})", repo.id.bold(), repo.path, repo.role);
                }
            }
            Ok(())
        }
        WorkspaceSubcommand::Impact {
            repo_id,
            file,
            json,
        } => {
            let ws = MultiRepoWorkspace::load_from_root(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            let report = ws
                .compute_cross_repo_blast_radius(&repo_id, &file)
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", "🛰️ Cross-Repo Blast Radius Report".cyan().bold());
                println!("  • Source:    {}/{}", report.source_repo_id, report.source_file);
                println!("  • Risk:      {:.2}", report.risk_score);
                println!("  • Symbols:   {}", report.exported_symbols.join(", "));
                println!("  • Hits:      {}", report.hits.len());
                for hit in &report.hits {
                    println!(
                        "    - {}/{} (lines {:?}) [{}]",
                        hit.repo_id.bold(),
                        hit.file_rel_path,
                        hit.line_numbers,
                        hit.matched_symbols.join(", ")
                    );
                }
            }
            Ok(())
        }
    }
}

// ============================================================================
// 6. hgb schedule {list, dry-run, run-now}
// ============================================================================

fn load_schedules_or_empty(workspace_root: &Path) -> Result<SchedulesManifest, String> {
    let manifest_path = workspace_root.join(SCHEDULES_REL_PATH);
    if !manifest_path.exists() {
        return Ok(SchedulesManifest::default());
    }
    SchedulesManifest::load_from_toml(&manifest_path)
}

fn execute_allowlisted_scheduled_job(
    workspace_root: &Path,
    kind: ScheduledJobKind,
) -> Result<String, String> {
    match kind {
        ScheduledJobKind::VerifyContracts => {
            let suite = run_verify_contracts_report(workspace_root);
            Ok(format!(
                "verify_contracts overall_passed={} kernels={}",
                suite.overall_passed,
                suite.kernels.len()
            ))
        }
        ScheduledJobKind::BloodLint => {
            let res = CliBloodToolchain::default().lint(workspace_root);
            Ok(format!(
                "blood_lint available={} ok={} diagnostics={}",
                res.available,
                res.ok,
                res.diagnostics.len()
            ))
        }
        ScheduledJobKind::BloodTestVm => {
            let res = CliBloodToolchain::default().test(workspace_root);
            Ok(format!(
                "blood_test_vm available={} ok={} passed={} failed={}",
                res.available, res.ok, res.passed, res.failed
            ))
        }
        ScheduledJobKind::DlpScan => {
            let cargo_toml = workspace_root.join("Cargo.toml");
            if cargo_toml.is_file() {
                let rep = run_dlp_scan_file(&cargo_toml, false)?;
                Ok(format!("dlp_scan Cargo.toml {}", rep.audit_summary))
            } else {
                Ok("dlp_scan skipped: no Cargo.toml at workspace root".to_string())
            }
        }
        ScheduledJobKind::SbomRefresh => {
            let bom = run_sbom_export(workspace_root, false, None)?;
            Ok(format!("sbom_refresh components={}", bom.components.len()))
        }
    }
}

pub(crate) fn execute_schedule_subcommand(
    action: ScheduleSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    let cwd = workspace_cwd();
    match action {
        ScheduleSubcommand::List { json } => {
            let manifest = load_schedules_or_empty(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!("{}", "⏱️ Laptop-Aware Scheduled Jobs".cyan().bold());
                if manifest.jobs.is_empty() {
                    println!("  • No jobs configured ({SCHEDULES_REL_PATH} missing or empty).");
                } else {
                    for job in &manifest.jobs {
                        println!(
                            "  - {} [{}] cron='{}' enabled={} ac_only={} min_ram={}MB max_temp={:.0}C",
                            job.id.bold(),
                            job.kind.as_str(),
                            job.cron,
                            job.enabled,
                            job.ac_power_only,
                            job.min_ram_mb,
                            job.max_temp_c
                        );
                    }
                }
            }
            Ok(())
        }
        ScheduleSubcommand::DryRun { json } => {
            let manifest = load_schedules_or_empty(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let probe = LinuxSysfsHardwareProbe::default();
            let scheduler = LaptopAwareScheduler::new();
            let gate = build_workspace_alignment_gate(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let now = Local::now();
            let outcomes = scheduler.dry_run_manifest(&manifest, &now, &probe, Some(&gate));
            if json {
                println!("{}", serde_json::to_string_pretty(&outcomes)?);
            } else {
                println!("{}", "⏱️ Schedule Dry-Run Evaluation".cyan().bold());
                if outcomes.is_empty() {
                    println!("  • No jobs configured ({SCHEDULES_REL_PATH} missing or empty).");
                } else {
                    for out in &outcomes {
                        let status = match out.skip_reason {
                            None => "WOULD_RUN".green().bold(),
                            Some(reason) => format!("SKIP:{}", reason.as_str()).yellow(),
                        };
                        println!(
                            "  [{status}] {} ({}) — {}",
                            out.job_id.bold(),
                            out.kind.as_str(),
                            out.summary
                        );
                    }
                }
            }
            Ok(())
        }
        ScheduleSubcommand::RunNow { id, json } => {
            let manifest_path = cwd.join(SCHEDULES_REL_PATH);
            let manifest = SchedulesManifest::load_from_toml(&manifest_path)
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let Some(spec) = manifest.jobs.iter().find(|j| j.id == id) else {
                return Err(format!("scheduled job '{id}' not found in {SCHEDULES_REL_PATH}").into());
            };
            let probe = LinuxSysfsHardwareProbe::default();
            let hw = probe.snapshot();
            let now = Local::now();
            let minute_of_day = chrono::Timelike::hour(&now) * 60 + chrono::Timelike::minute(&now);
            let scheduler = LaptopAwareScheduler::new();
            let gate = build_workspace_alignment_gate(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

            let outcome = scheduler.evaluate_and_run_job(
                spec,
                &hw,
                minute_of_day,
                Some(&gate),
                |kind| execute_allowlisted_scheduled_job(&cwd, kind),
            );
            let audit_event = if outcome.executed {
                "schedule:run-now:allow"
            } else {
                "schedule:run-now:blocked"
            };
            let skip_str = outcome
                .skip_reason
                .map(|r| r.as_str())
                .unwrap_or("none");
            let audit_detail = format!(
                "job={} kind={} executed={} skip_reason={} summary={}",
                outcome.job_id,
                outcome.kind.as_str(),
                outcome.executed,
                skip_str,
                outcome.summary
            );
            if outcome.executed {
                append_persisted_audit_event(&cwd, audit_event, &audit_detail)
                    .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            } else if let Err(e) = append_persisted_audit_event(&cwd, audit_event, &audit_detail) {
                eprintln!("warning: failed to persist audit event: {e}");
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                let status = if outcome.executed {
                    "EXECUTED".green().bold()
                } else {
                    let reason = outcome
                        .skip_reason
                        .map(|r| r.as_str())
                        .unwrap_or("skipped");
                    format!("SKIP:{reason}").yellow().bold()
                };
                println!("{}", "⏱️ Schedule Run-Now Result".cyan().bold());
                println!("  • Job:     {} ({})", outcome.job_id, outcome.kind.as_str());
                println!("  • Status:  {status}");
                println!("  • Summary: {}", outcome.summary);
                println!(
                    "  • Health:  ram={}MB temp={:.1}C ac={} batt={:?}",
                    outcome.hardware.avail_ram_mb,
                    outcome.hardware.cpu_temp_c,
                    outcome.hardware.on_ac_power,
                    outcome.hardware.battery_pct
                );
            }
            Ok(())
        }
    }
}

// ============================================================================
// 7. hgb cost report
// ============================================================================

/// Opens `.hgb/model_cost_ledger.db` read-only if present (after validating
/// `.hgb/` and the DB file against symlinks), or returns an empty summary
/// without creating any database files.
pub(crate) fn run_cost_report(
    workspace_root: &Path,
    days: u32,
) -> Result<CostLedgerReport, String> {
    validate_path_no_nul(workspace_root)?;
    let jail = PathJail::new(workspace_root).map_err(|e| e.to_string())?;
    let empty_report = CostLedgerReport {
        lookback_days: days,
        total_calls: 0,
        total_tokens: 0,
        total_usd: 0.0,
        daily_usd: 0.0,
        models: Vec::new(),
    };

    let hgb_dir = jail.root().join(".hgb");
    match fs::symlink_metadata(&hgb_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(empty_report),
        Err(e) => return Err(format!("failed to inspect '.hgb' directory: {e}")),
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err("refusing to traverse symlink directory '.hgb'".to_string());
        }
        Ok(meta) if !meta.is_dir() => return Err("'.hgb' is not a directory".to_string()),
        Ok(_) => {}
    }

    let candidate_db = hgb_dir.join("model_cost_ledger.db");
    match fs::symlink_metadata(&candidate_db) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(empty_report),
        Err(e) => return Err(format!("failed to inspect '{COST_LEDGER_REL_PATH}': {e}")),
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!("refusing to open symlink '{COST_LEDGER_REL_PATH}'"));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(format!("'{COST_LEDGER_REL_PATH}' is not a regular file"));
        }
        Ok(_) => {}
    }

    let db_path = jail
        .resolve(COST_LEDGER_REL_PATH)
        .map_err(|e| e.to_string())?;
    let ledger = ModelCostLedger::open_read_only(&db_path)?;
    ledger.summary_report(days)
}

pub(crate) fn execute_cost_subcommand(
    action: CostSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        CostSubcommand::Report { days, json } => {
            let cwd = workspace_cwd();
            let report = run_cost_report(&cwd, days)
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", "💰 Model Token, Latency & Cost Report".cyan().bold());
                println!("  • Window:      {} day(s)", report.lookback_days);
                println!("  • Total Calls: {}", report.total_calls);
                println!("  • Tokens:      {}", report.total_tokens);
                println!(
                    "  • Spend (USD): ${:.4} (avg ${:.4}/day)",
                    report.total_usd, report.daily_usd
                );
                if report.models.is_empty() {
                    println!("  • No invocations recorded ({COST_LEDGER_REL_PATH} empty or absent).");
                } else {
                    for m in &report.models {
                        println!(
                            "    - {}/{} calls={} ttft_p50={}ms p50={}ms p95={}ms timeout={:.1}% usd=${:.4}",
                            m.provider,
                            m.model.bold(),
                            m.calls,
                            m.ttft_p50_ms,
                            m.total_p50_ms,
                            m.total_p95_ms,
                            m.timeout_rate * 100.0,
                            m.total_usd
                        );
                    }
                }
            }
            Ok(())
        }
    }
}

// ============================================================================
// 8. hgb plugin {list, inspect, install, verify-all, revoke}
// ============================================================================

pub(crate) fn execute_plugin_subcommand(
    action: PluginSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    let cwd = workspace_cwd();
    match action {
        PluginSubcommand::List { json } => {
            if !plugins_dir_ready(&cwd).map_err(|e| -> Box<dyn std::error::Error> { e.into() })? {
                if json {
                    println!("[]");
                } else {
                    println!("{}", "🧩 Signed Plugin Registry".cyan().bold());
                    println!("  • No plugins installed in {PLUGINS_REL_DIR}.");
                }
                return Ok(());
            }
            let registry = SignedPluginRegistry::open(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            let plugins = registry
                .list_plugins()
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&plugins)?);
            } else {
                println!("{}", "🧩 Signed Plugin Registry".cyan().bold());
                if plugins.is_empty() {
                    println!("  • No plugins installed in {PLUGINS_REL_DIR}.");
                } else {
                    for p in &plugins {
                        let status = if p.revoked {
                            "REVOKED".red().bold()
                        } else {
                            "ACTIVE".green().bold()
                        };
                        let effs: Vec<String> =
                            p.granted_effects.iter().map(BloodEffect::canonical_name).collect();
                        println!(
                            "  [{status}] {}@{} publisher={} kind={} mem_pages={} effects=[{}]",
                            p.name.bold(),
                            p.version,
                            p.publisher_id,
                            p.kind,
                            p.memory_pages,
                            effs.join(", ")
                        );
                    }
                }
            }
            Ok(())
        }
        PluginSubcommand::Inspect {
            path,
            blood_source,
            json,
        } => {
            let bytes = read_regular_file_bounded(&path, MAX_PLUGIN_FILE_BYTES, "plugin artifact")
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let blood_src = match blood_source.as_deref() {
                Some(bs_path) => Some(
                    read_blood_source_bounded(bs_path)
                        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?,
                ),
                None => None,
            };
            let name = sanitize_plugin_stem(&path);
            if !plugins_dir_ready(&cwd).map_err(|e| -> Box<dyn std::error::Error> { e.into() })? {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "name": name,
                            "initialized": false,
                            "message": format!("plugin registry '{PLUGINS_REL_DIR}' does not exist yet"),
                        }))?
                    );
                } else {
                    println!("{}", "🧩 Plugin Artifact Inspection".cyan().bold());
                    println!(
                        "  • Plugin registry '{PLUGINS_REL_DIR}' does not exist yet; run 'hgb plugin install' to initialize it."
                    );
                }
                return Ok(());
            }
            let registry = SignedPluginRegistry::open(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            let report = registry
                .inspect_artifact(&name, &bytes, blood_src.as_deref())
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", "🧩 Plugin Artifact Inspection".cyan().bold());
                println!("  • Name:      {}", report.name);
                println!("  • BLAKE3:    {}", report.blake3_hash);
                println!("  • Is WASM:   {}", report.is_wasm);
                println!("  • Mem Pages: {}", report.memory_pages);
                println!("  • WIT Caps:  [{}]", report.recommended_wit_caps.join(", "));
                for issue in &report.issues {
                    println!("    ⚠ {}", issue.yellow());
                }
            }
            Ok(())
        }
        PluginSubcommand::Install {
            path,
            name,
            version,
            publisher,
            sig,
            grant,
            blood_source,
            allow_external_net,
            allow_hitl,
            json,
        } => {
            let artifact_bytes =
                read_regular_file_bounded(&path, MAX_PLUGIN_FILE_BYTES, "plugin artifact")
                    .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let blood_src = match blood_source.as_deref() {
                Some(bs_path) => Some(
                    read_blood_source_bounded(bs_path)
                        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?,
                ),
                None => None,
            };
            let granted_effects: BTreeSet<BloodEffect> = match grant.as_deref() {
                Some(csv) => parse_manifest_effects_csv(csv)
                    .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?,
                None => BTreeSet::new(),
            };
            let gate = build_workspace_alignment_gate(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            if gate.is_kill_switch_engaged() {
                if let Err(e) = append_persisted_audit_event(
                    &cwd,
                    "plugin:install:blocked",
                    &format!("plugin={name}@{version} reason=kill_switch_engaged"),
                ) {
                    eprintln!("warning: failed to persist audit event: {e}");
                }
                return Err("kill switch engaged; plugin installation blocked".into());
            }
            let registry = SignedPluginRegistry::open(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            let req_label = format!("{name}@{version}");
            let req = PluginInstallRequest {
                name,
                version,
                publisher_id: publisher,
                artifact_bytes,
                blood_source: blood_src,
                signature_hex: sig,
                granted_effects,
                allow_external_network: allow_external_net,
                allow_hitl_privileged: allow_hitl,
                workspace_root: Some(cwd.display().to_string()),
            };
            let record = match registry.install_plugin(&req, Some(&gate)) {
                Ok(rec) => {
                    append_persisted_audit_event(
                        &cwd,
                        "plugin:install:allow",
                        &format!(
                            "plugin={}@{} publisher={} blake3={}",
                            rec.name, rec.version, rec.publisher_id, rec.blake3_hash
                        ),
                    )
                    .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
                    rec
                }
                Err(e) => {
                    if let Err(ae) = append_persisted_audit_event(
                        &cwd,
                        "plugin:install:blocked",
                        &format!("plugin={req_label} error={e}"),
                    ) {
                        eprintln!("warning: failed to persist audit event: {ae}");
                    }
                    return Err(e.to_string().into());
                }
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&record)?);
            } else {
                println!("{}", "🧩 Signed Plugin Installed".green().bold());
                println!("  • Plugin:    {}@{}", record.name, record.version);
                println!("  • Publisher: {}", record.publisher_id);
                println!("  • BLAKE3:    {}", record.blake3_hash);
                println!("  • Kind:      {} (mem_pages={})", record.kind, record.memory_pages);
                println!("  • WIT Caps:  [{}]", record.wit_caps.join(", "));
            }
            Ok(())
        }
        PluginSubcommand::VerifyAll { json } => {
            if !plugins_dir_ready(&cwd).map_err(|e| -> Box<dyn std::error::Error> { e.into() })? {
                if json {
                    println!("[]");
                } else {
                    println!("{}", "🧩 Signed Plugin Integrity Verification".cyan().bold());
                    println!("  • No plugins installed.");
                }
                return Ok(());
            }
            let registry = SignedPluginRegistry::open(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            let results = registry
                .verify_all_installed()
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            let entries: Vec<PluginVerifyEntry> = results
                .into_iter()
                .map(|(name, outcome)| match outcome {
                    Ok(()) => PluginVerifyEntry {
                        name,
                        ok: true,
                        error: None,
                    },
                    Err(e) => PluginVerifyEntry {
                        name,
                        ok: false,
                        error: Some(e.to_string()),
                    },
                })
                .collect();
            let failures = entries.iter().filter(|e| !e.ok).count();
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else {
                println!("{}", "🧩 Signed Plugin Integrity Verification".cyan().bold());
                if entries.is_empty() {
                    println!("  • No plugins installed.");
                } else {
                    for entry in &entries {
                        if entry.ok {
                            println!("  [{}] {}", "OK".green().bold(), entry.name);
                        } else {
                            println!(
                                "  [{}] {} — {}",
                                "FAIL".red().bold(),
                                entry.name,
                                entry.error.as_deref().unwrap_or("verification error").red()
                            );
                        }
                    }
                }
            }
            if failures > 0 {
                return Err(format!("{failures} installed plugin(s) failed verification").into());
            }
            Ok(())
        }
        PluginSubcommand::Revoke { name, json } => {
            let gate = build_workspace_alignment_gate(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let ks_note = if gate.is_kill_switch_engaged() {
                " kill_switch=engaged_incident_response"
            } else {
                ""
            };
            let registry = SignedPluginRegistry::open(&cwd)
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            if let Err(e) = registry.revoke_plugin(&name, Some(&gate)) {
                if let Err(ae) = append_persisted_audit_event(
                    &cwd,
                    "plugin:revoke:blocked",
                    &format!("plugin={name}{ks_note} error={e}"),
                ) {
                    eprintln!("warning: failed to persist audit event: {ae}");
                }
                return Err(e.to_string().into());
            }
            append_persisted_audit_event(
                &cwd,
                "plugin:revoke:allow",
                &format!("plugin={name}{ks_note}"),
            )
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "name": name,
                        "revoked": true,
                    }))?
                );
            } else {
                println!("{} Plugin '{}' marked revoked.", "✔".green().bold(), name);
            }
            Ok(())
        }
    }
}

// ============================================================================
// 9. hgb contract synth
// ============================================================================

/// Runs deterministic NL-to-contract synthesis for a source file, returning an
/// honestly marked `UNVERIFIED` [`SynthesizedContractBundle`].
pub(crate) fn run_contract_synth(
    file: &Path,
    symbol: Option<&str>,
    spec: Option<&str>,
) -> Result<SynthesizedContractBundle, String> {
    validate_path_no_nul(file)?;
    let req = ContractSynthesisRequest {
        file_path: Some(file.to_string_lossy().into_owned()),
        symbol: symbol.map(ToOwned::to_owned),
        source_code: None,
        plain_english_spec: spec.map(ToOwned::to_owned),
        language: "auto".to_string(),
    };
    ContractSynthesizer::new().synthesize(&req)
}

pub(crate) fn execute_contract_subcommand(
    action: ContractSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        ContractSubcommand::Synth {
            file,
            symbol,
            spec,
            json,
        } => {
            let bundle = run_contract_synth(&file, symbol.as_deref(), spec.as_deref())
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&bundle)?);
            } else {
                let badge = bundle.honest_level.badge();
                println!(
                    "{}",
                    "📜 Natural-Language-to-Contract Synthesis".cyan().bold()
                );
                println!("  • Target:    {}", bundle.spec.target.bold());
                println!("  • Status:    [{}]", badge.yellow().bold());
                let effs: Vec<String> = bundle
                    .spec
                    .allowed_effects
                    .iter()
                    .map(BloodEffect::canonical_name)
                    .collect();
                println!("  • Effects:   [{}]", effs.join(", "));
                for r in &bundle.spec.requires {
                    println!("  • requires:  {r}");
                }
                for e in &bundle.spec.ensures {
                    println!("  • ensures:   {e}");
                }
                for inv in &bundle.spec.invariants {
                    println!("  • invariant: {inv}");
                }
                for w in &bundle.warnings {
                    println!("    ⚠ {}", w.yellow());
                }
                println!("\n{}", bundle.rust_property_test);
                if let Some(ref kani_stub) = bundle.kani_harness_stub {
                    println!("\n{}", kani_stub);
                }
                if let Some(ref blood_block) = bundle.blood_test_block {
                    println!("\n{}", blood_block);
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_types::{Cli, Commands};
    use clap::Parser;
    use hgb_storage::session_repro_bundle::{BundleDiffSnapshot, BundlePromptEntry};

    fn parse_cli_result(args: &[&str]) -> Result<Cli, clap::Error> {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let handle = std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(move || Cli::try_parse_from(owned))
            .expect("spawn 32MB stack parser thread");
        handle.join().expect("parser thread join")
    }

    fn parse_cli(args: &[&str]) -> Cli {
        parse_cli_result(args).expect("CLI parse should succeed")
    }

    #[test]
    fn test_cli_parse_all_v2_next_wave_commands() {
        // 1. hgb dlp scan
        let dlp = parse_cli(&["hgb", "dlp", "scan", "config.env", "--pii", "--json"]);
        assert!(matches!(
            dlp.command,
            Some(Commands::Dlp {
                action: DlpSubcommand::Scan { ref path, pii: true, json: true }
            }) if path == Path::new("config.env")
        ));

        // 2. hgb verify --contracts --sarif
        let verify = parse_cli(&[
            "hgb",
            "verify",
            "--contracts",
            "--sarif",
            "out.sarif",
            "--json",
        ]);
        assert!(matches!(
            verify.command,
            Some(Commands::Verify {
                contracts: true,
                sarif: Some(ref p),
                json: true,
                ..
            }) if p == Path::new("out.sarif")
        ));

        // 3. hgb sbom export
        let sbom = parse_cli(&[
            "hgb",
            "sbom",
            "export",
            "--out",
            "bom.cdx.json",
            "--include-wasm",
            "--json",
        ]);
        assert!(matches!(
            sbom.command,
            Some(Commands::Sbom {
                action: SbomSubcommand::Export {
                    out: Some(ref p),
                    include_wasm: true,
                    json: true,
                }
            }) if p == Path::new("bom.cdx.json")
        ));

        // 4. hgb bundle export / verify / replay (and reject raw --passphrase)
        let b_exp = parse_cli(&[
            "hgb",
            "bundle",
            "export",
            "repro.hgbbundle",
            "--no-redact",
            "--passphrase-env",
            "HGB_BUNDLE_PW",
        ]);
        assert!(matches!(
            b_exp.command,
            Some(Commands::Bundle {
                action: BundleSubcommand::Export {
                    ref out,
                    no_redact: true,
                    passphrase_env: Some(ref env_name),
                    json: false,
                }
            }) if out == Path::new("repro.hgbbundle") && env_name == "HGB_BUNDLE_PW"
        ));
        assert!(parse_cli_result(&[
            "hgb",
            "bundle",
            "export",
            "repro.hgbbundle",
            "--passphrase",
            "leaky-secret",
        ])
        .is_err());

        let b_ver = parse_cli(&[
            "hgb",
            "bundle",
            "verify",
            "repro.hgbbundle",
            "--passphrase-env",
            "HGB_BUNDLE_PW",
        ]);
        assert!(matches!(
            b_ver.command,
            Some(Commands::Bundle {
                action: BundleSubcommand::Verify { ref file, .. }
            }) if file == Path::new("repro.hgbbundle")
        ));

        let b_rep = parse_cli(&[
            "hgb",
            "bundle",
            "replay",
            "repro.hgbbundle",
            "--dry-run",
            "--passphrase-env",
            "HGB_BUNDLE_PW",
        ]);
        assert!(matches!(
            b_rep.command,
            Some(Commands::Bundle {
                action: BundleSubcommand::Replay { ref file, dry_run: true, .. }
            }) if file == Path::new("repro.hgbbundle")
        ));

        // 5. hgb workspace init / status / impact
        let ws_init = parse_cli(&["hgb", "workspace", "init", "--name", "fed"]);
        assert!(matches!(
            ws_init.command,
            Some(Commands::Workspace {
                action: WorkspaceSubcommand::Init { name: Some(ref n), json: false }
            }) if n == "fed"
        ));
        let ws_status = parse_cli(&["hgb", "workspace", "status", "--json"]);
        assert!(matches!(
            ws_status.command,
            Some(Commands::Workspace {
                action: WorkspaceSubcommand::Status { json: true }
            })
        ));
        let ws_impact = parse_cli(&[
            "hgb", "workspace", "impact", "repo_a", "src/lib.rs", "--json",
        ]);
        assert!(matches!(
            ws_impact.command,
            Some(Commands::Workspace {
                action: WorkspaceSubcommand::Impact { ref repo_id, ref file, json: true }
            }) if repo_id == "repo_a" && file == "src/lib.rs"
        ));

        // 6. hgb schedule list / dry-run / run-now
        let sch_list = parse_cli(&["hgb", "schedule", "list", "--json"]);
        assert!(matches!(
            sch_list.command,
            Some(Commands::Schedule {
                action: ScheduleSubcommand::List { json: true }
            })
        ));
        let sch_dry = parse_cli(&["hgb", "schedule", "dry-run", "--json"]);
        assert!(matches!(
            sch_dry.command,
            Some(Commands::Schedule {
                action: ScheduleSubcommand::DryRun { json: true }
            })
        ));
        let sch_run = parse_cli(&["hgb", "schedule", "run-now", "nightly-verify", "--json"]);
        assert!(matches!(
            sch_run.command,
            Some(Commands::Schedule {
                action: ScheduleSubcommand::RunNow { ref id, json: true }
            }) if id == "nightly-verify"
        ));

        // 7. hgb cost report
        let cost = parse_cli(&["hgb", "cost", "report", "--days", "14", "--json"]);
        assert!(matches!(
            cost.command,
            Some(Commands::Cost {
                action: CostSubcommand::Report { days: 14, json: true }
            })
        ));

        // 8. hgb plugin list / inspect / install / verify-all / revoke
        let p_list = parse_cli(&["hgb", "plugin", "list", "--json"]);
        assert!(matches!(
            p_list.command,
            Some(Commands::Plugin {
                action: PluginSubcommand::List { json: true }
            })
        ));
        let p_insp = parse_cli(&[
            "hgb",
            "plugin",
            "inspect",
            "plug.wasm",
            "--blood-source",
            "main.blood",
            "--json",
        ]);
        assert!(matches!(
            p_insp.command,
            Some(Commands::Plugin {
                action: PluginSubcommand::Inspect {
                    ref path,
                    blood_source: Some(ref bs),
                    json: true,
                }
            }) if path == Path::new("plug.wasm") && bs == Path::new("main.blood")
        ));
        let p_inst = parse_cli(&[
            "hgb",
            "plugin",
            "install",
            "plug.wasm",
            "--name",
            "calc",
            "--version",
            "1.0.0",
            "--publisher",
            "acme",
            "--sig",
            "deadbeef",
            "--grant",
            "pure,clock",
            "--blood-source",
            "main.blood",
            "--allow-external-net",
            "--allow-hitl",
            "--json",
        ]);
        assert!(matches!(
            p_inst.command,
            Some(Commands::Plugin {
                action: PluginSubcommand::Install {
                    ref name,
                    ref version,
                    ref publisher,
                    ref sig,
                    allow_external_net: true,
                    allow_hitl: true,
                    json: true,
                    ..
                }
            }) if name == "calc" && version == "1.0.0" && publisher == "acme" && sig == "deadbeef"
        ));
        let p_ver = parse_cli(&["hgb", "plugin", "verify-all", "--json"]);
        assert!(matches!(
            p_ver.command,
            Some(Commands::Plugin {
                action: PluginSubcommand::VerifyAll { json: true }
            })
        ));
        let p_rev = parse_cli(&["hgb", "plugin", "revoke", "calc", "--json"]);
        assert!(matches!(
            p_rev.command,
            Some(Commands::Plugin {
                action: PluginSubcommand::Revoke { ref name, json: true }
            }) if name == "calc"
        ));

        // 9. hgb contract synth AND legacy hgb contract <symbol>
        let c_synth = parse_cli(&[
            "hgb",
            "contract",
            "synth",
            "src/lib.rs",
            "--symbol",
            "guard_path",
            "--spec",
            "no traversal",
            "--json",
        ]);
        assert!(matches!(
            c_synth.command,
            Some(Commands::Contract {
                action: Some(ContractSubcommand::Synth {
                    ref file,
                    symbol: Some(ref sym),
                    spec: Some(ref s),
                    json: true,
                }),
                ..
            }) if file == Path::new("src/lib.rs") && sym == "guard_path" && s == "no traversal"
        ));
        let c_legacy = parse_cli(&["hgb", "contract", "process_payment", "--intent", "charge"]);
        assert!(matches!(
            c_legacy.command,
            Some(Commands::Contract {
                action: None,
                symbol: Some(ref sym),
                ref intent,
            }) if sym == "process_payment" && intent == "charge"
        ));
    }

    #[test]
    fn test_dlp_scan_cli_helper_never_leaks_raw_secret() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("leak.env");
        let aws = format!("AKIA{}", "ZYXWVU9876543210");
        let gh = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2");
        fs::write(&file_path, format!("AWS={aws}\nGH={gh}\n")).expect("write leak file");

        let report = run_dlp_scan_file(&file_path, false).expect("run dlp scan");
        assert_eq!(report.redacted_count, 2);
        let json = serde_json::to_string(&report).expect("serialize metadata output");
        assert!(!json.contains(&aws), "AWS key leaked in DLP CLI JSON");
        assert!(!json.contains(&gh), "GitHub token leaked in DLP CLI JSON");
        assert!(!report.audit_summary.contains(&aws));
        assert!(!report.audit_summary.contains(&gh));
        assert!(report.findings.iter().all(|f| f.value_blake3_prefix.len() == 12));
    }

    #[test]
    fn test_bundle_export_verify_replay_cli_helpers_with_env_passphrase() {
        const ENV_KEY: &str = "HGB_TEST_BUNDLE_PASSPHRASE_W6";
        std::env::set_var(ENV_KEY, "correct-horse-battery-staple-w6");

        let dir = tempfile::tempdir().expect("tempdir");
        let out_path = dir.path().join("session.hgbbundle");
        let secret = format!("sk-proj-{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3");

        let payload = SessionBundlePayload {
            bundle_version: 1,
            created_at_ms: 1_700_000_000_000,
            workspace_label: "cli-test".to_string(),
            dlp_scrubbed: false,
            dlp_redactions: 0,
            prompts: vec![BundlePromptEntry {
                role: "user".to_string(),
                content: format!("use key {secret}"),
                ts_ms: 1_700_000_000_001,
                model: Some("local".to_string()),
            }],
            chrono_snapshots: vec![BundleDiffSnapshot {
                rel_path: "src/main.rs".to_string(),
                diff_text: "+fn main() {}".to_string(),
                checkpoint_id: Some("cp-1".to_string()),
            }],
            blood_replay_tokens: vec!["bt1_seed42_ok".to_string()],
            contract_reports_json: Vec::new(),
            audit_chain_entries: Vec::new(),
        };

        let manifest = run_bundle_export_from_payload(payload, &out_path, false, Some(ENV_KEY))
            .expect("export bundle");
        assert!(manifest.encrypted);

        let on_disk = fs::read_to_string(&out_path).expect("read bundle");
        assert!(!on_disk.contains(&secret));

        let verify_ok = run_bundle_verify(&out_path, Some(ENV_KEY)).expect("verify bundle");
        assert!(verify_ok.ok);
        assert_eq!(verify_ok.mac_valid, Some(true));
        assert!(verify_ok.safe_paths);

        let plan = run_bundle_replay(&out_path, true, Some(ENV_KEY)).expect("replay bundle");
        assert!(plan.dry_run);
        assert_eq!(plan.prompt_steps, 1);
        assert_eq!(plan.snapshot_paths, vec!["src/main.rs".to_string()]);
        assert_eq!(plan.blood_replay_tokens, vec!["bt1_seed42_ok".to_string()]);

        // Missing env var must fail explicitly.
        assert!(run_bundle_verify(&out_path, Some("HGB_TEST_MISSING_VAR_W6")).is_err());

        std::env::remove_var(ENV_KEY);
    }

    #[test]
    fn test_sbom_export_and_contract_synth_cli_helpers() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"sample-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write Cargo.toml");
        fs::create_dir_all(dir.path().join("src")).expect("mkdir src");
        let src_file = dir.path().join("src/lib.rs");
        fs::write(
            &src_file,
            "/// Validates workspace path.\npub fn check_path(p: &str) -> bool { !p.is_empty() }\n",
        )
        .expect("write lib.rs");

        // SBOM export to atomic file
        let bom_path = dir.path().join("bom.cdx.json");
        let bom = run_sbom_export(dir.path(), true, Some(&bom_path)).expect("export sbom");
        assert_eq!(bom.bom_format, "CycloneDX");
        assert_eq!(bom.spec_version, "1.5");
        assert!(bom_path.is_file());
        assert!(bom.components.iter().any(|c| c.name == "sample-app"));

        // Contract synthesis returns honest UNVERIFIED badge
        let bundle = run_contract_synth(&src_file, Some("check_path"), Some("non-empty, no traversal"))
            .expect("synth contract");
        assert_eq!(bundle.spec.target, "check_path");
        assert_eq!(bundle.honest_level.badge(), "UNVERIFIED");
        assert!(!matches!(
            bundle.honest_level,
            VerificationLevel::FormallyProven { .. }
        ));
        assert!(bundle.rust_property_test.contains("prop_check_path_boundary_contract"));

        // Empty cost ledger degrades gracefully without creating DB
        let cost = run_cost_report(dir.path(), 7).expect("empty cost report");
        assert_eq!(cost.total_calls, 0);
        assert!(!dir.path().join(COST_LEDGER_REL_PATH).exists());

        // Atomic write rejects NUL paths
        assert!(write_bytes_atomic_no_symlink(Path::new("bad\0.sarif"), b"{}").is_err());
    }

    #[test]
    fn test_build_workspace_alignment_gate_respects_persisted_kill_switch() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Absent .hgb/ => not engaged and does not create .hgb/
        let gate = build_workspace_alignment_gate(dir.path()).expect("build gate");
        assert!(!gate.is_kill_switch_engaged());
        assert!(!dir.path().join(".hgb").exists());

        let hgb_dir = dir.path().join(".hgb");
        fs::create_dir_all(&hgb_dir).expect("mkdir .hgb");

        // Explicit release values => disengaged
        fs::write(hgb_dir.join("kill_switch"), "false\n").expect("write false");
        assert!(
            !build_workspace_alignment_gate(dir.path())
                .expect("gate")
                .is_kill_switch_engaged()
        );
        fs::write(hgb_dir.join("kill_switch"), r#"{"engaged": false}"#).expect("write json false");
        assert!(
            !build_workspace_alignment_gate(dir.path())
                .expect("gate")
                .is_kill_switch_engaged()
        );

        // Engaged plain-text / sentinel / JSON values => engaged
        for content in ["1", "true", "engaged", "", r#"{"kill_switch_engaged": true}"#] {
            fs::write(hgb_dir.join("kill_switch"), content).expect("write engaged");
            assert!(
                build_workspace_alignment_gate(dir.path())
                    .expect("gate")
                    .is_kill_switch_engaged(),
                "expected kill-switch engaged for {content:?}"
            );
        }

        // Corrupt content / malformed JSON => fail-closed engaged
        for corrupt in ["garbled!!!", "{not-json", r#"{"other": 123}"#] {
            fs::write(hgb_dir.join("kill_switch"), corrupt).expect("write corrupt");
            assert!(
                build_workspace_alignment_gate(dir.path())
                    .expect("gate")
                    .is_kill_switch_engaged(),
                "expected fail-closed engaged for corrupt {corrupt:?}"
            );
        }

        // Explicit false in kill_switch + engaged in kill-switch => engaged
        fs::write(hgb_dir.join("kill_switch"), "0").expect("write 0");
        fs::write(hgb_dir.join("kill-switch"), "engaged").expect("write hyphenated");
        assert!(
            build_workspace_alignment_gate(dir.path())
                .expect("gate")
                .is_kill_switch_engaged()
        );

        #[cfg(unix)]
        {
            fs::remove_file(hgb_dir.join("kill-switch")).expect("rm kill-switch");
            fs::remove_file(hgb_dir.join("kill_switch")).expect("rm kill_switch");
            let outside = dir.path().join("target_flag");
            fs::write(&outside, "0").expect("write target");
            std::os::unix::fs::symlink(&outside, hgb_dir.join("kill_switch"))
                .expect("symlink kill_switch");
            assert!(
                build_workspace_alignment_gate(dir.path())
                    .expect("gate")
                    .is_kill_switch_engaged(),
                "expected fail-closed engaged on symlinked kill_switch"
            );
        }
    }

    #[test]
    fn test_append_persisted_audit_event_hash_chain_linkage() {
        let dir = tempfile::tempdir().expect("tempdir");

        let e1 = append_persisted_audit_event(dir.path(), "plugin:install:allow", "plugin=demo@1.0")
            .expect("append event 1");
        let e2 = append_persisted_audit_event(
            dir.path(),
            "schedule:run-now:blocked",
            "job=nightly reason=kill_switch_engaged",
        )
        .expect("append event 2");

        assert_eq!(e1.seq, 1);
        assert_eq!(e1.prev_hash, "0".repeat(64));
        assert_eq!(
            e1.entry_hash,
            AlignmentAuditEntry::compute_hash(
                e1.seq,
                e1.timestamp_ms,
                &e1.event,
                "AUDIT",
                &e1.detail,
                &e1.prev_hash,
            )
        );

        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);
        assert_eq!(
            e2.entry_hash,
            AlignmentAuditEntry::compute_hash(
                e2.seq,
                e2.timestamp_ms,
                &e2.event,
                "AUDIT",
                &e2.detail,
                &e2.prev_hash,
            )
        );

        let raw = fs::read_to_string(dir.path().join(AUDIT_CHAIN_REL_PATH)).expect("read jsonl");
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 2);
        let parsed1: PersistedAuditRecord = serde_json::from_str(lines[0]).expect("parse line 1");
        let parsed2: PersistedAuditRecord = serde_json::from_str(lines[1]).expect("parse line 2");
        assert_eq!(parsed1, e1);
        assert_eq!(parsed2, e2);
        assert_eq!(parsed2.prev_hash, parsed1.entry_hash);

        #[cfg(unix)]
        {
            let sym_dir = tempfile::tempdir().expect("sym tempdir");
            let sym_hgb = sym_dir.path().join(".hgb");
            fs::create_dir_all(&sym_hgb).expect("mkdir .hgb");
            let outside = sym_dir.path().join("outside.jsonl");
            fs::write(&outside, "").expect("touch outside");
            std::os::unix::fs::symlink(&outside, sym_hgb.join("audit_chain.jsonl"))
                .expect("symlink audit chain");
            assert!(
                append_persisted_audit_event(sym_dir.path(), "test:evt", "should fail").is_err()
            );
        }
    }

    #[test]
    fn test_run_bundle_replay_rejects_live_mode() {
        let err = run_bundle_replay(Path::new("session.hgbbundle"), false, None)
            .expect_err("dry_run=false must be rejected");
        assert!(
            err.contains("not yet implemented") && err.contains("--dry-run"),
            "unexpected error: {err}"
        );
    }
}
