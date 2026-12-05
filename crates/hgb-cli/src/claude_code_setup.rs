//! Integration 5 — Claude Code Setup: Native Developer Ergonomics & CLI Bridge
//!
//! Provides two production subsystems:
//! 1. [`ClaudeCodeSetupEngine`]: non-destructive workspace onboarding generating and
//!    merging `.mcp.json`, `.claude/settings.json`, and workspace-grounded `CLAUDE.md`.
//! 2. [`ClaudeCodeDiagnosticBridge`] & [`ConversationalDiagnosticSession`]: real HTTP/1.1
//!    telemetry probing over `tokio::net::TcpStream` against `hgbd` (`127.0.0.1:8085` or
//!    any configured control-plane URL), local Mojo/WASM artifact inspection, Cargo/rustc
//!    compiler trace decoding, and conversational translation via `hgb_core::humanizer`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::Utc;
use hgb_core::humanizer::{HagibisHumanizer, HumanToneProfile, HumanizerConfig};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::menu::InteractiveCommandCatalog;
use crate::setup_ide::deep_merge_json;

pub const DEFAULT_CONTROL_PLANE_URL: &str = "http://127.0.0.1:8085";
pub const DEFAULT_CLAUDE_MCP_URL: &str = "http://127.0.0.1:8083/mcp";
pub const DEFAULT_MCP_COMMAND: &str = "hgb";

const CLAUDE_MD_BEGIN_MARKER: &str = "<!-- HAGIBIS:CLAUDE_MD:BEGIN -->";
const CLAUDE_MD_END_MARKER: &str = "<!-- HAGIBIS:CLAUDE_MD:END -->";
const DEFAULT_HTTP_TIMEOUT_MS: u64 = 1500;

/// Configuration for Claude Code workspace onboarding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaudeCodeSetupConfig {
    pub control_url: String,
    pub mcp_url: String,
    pub mcp_command: String,
}

impl Default for ClaudeCodeSetupConfig {
    fn default() -> Self {
        Self {
            control_url: std::env::var("HGB_CONTROL_URL")
                .unwrap_or_else(|_| DEFAULT_CONTROL_PLANE_URL.to_string()),
            mcp_url: DEFAULT_CLAUDE_MCP_URL.to_string(),
            mcp_command: DEFAULT_MCP_COMMAND.to_string(),
        }
    }
}

/// Summary of an inspected Cargo crate discovered in the workspace.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrateManifestSummary {
    pub name: String,
    pub relative_path: String,
    pub has_lib: bool,
    pub has_bin: bool,
}

/// Ground-truth workspace inspection snapshot used to generate `CLAUDE.md`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceInspection {
    pub workspace_root: PathBuf,
    pub crates: Vec<CrateManifestSummary>,
    pub mojo_files: Vec<String>,
    pub wit_files: Vec<String>,
    pub scripts: Vec<String>,
    pub hgb_commands: Vec<String>,
}

/// Report produced after configuring a workspace for Claude Code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaudeCodeSetupReport {
    pub workspace_root: PathBuf,
    pub mcp_json_path: PathBuf,
    pub mcp_json_created: bool,
    pub settings_json_path: PathBuf,
    pub settings_json_created: bool,
    pub claude_md_path: PathBuf,
    pub claude_md_created: bool,
    pub discovered_crates: Vec<String>,
    pub discovered_mojo_files: Vec<String>,
    pub discovered_wit_files: Vec<String>,
    pub discovered_scripts: Vec<String>,
    pub control_url: String,
    pub mcp_url: String,
}

/// Non-destructive onboarding engine for Claude Code workspaces.
pub struct ClaudeCodeSetupEngine;

impl ClaudeCodeSetupEngine {
    /// Inspect real workspace crates, Mojo sources, WIT contracts, scripts, and CLI commands.
    pub fn inspect_workspace(workspace_root: &Path) -> WorkspaceInspection {
        let crates = discover_workspace_crates(workspace_root);
        let mojo_files = discover_files_with_extensions(
            workspace_root,
            &workspace_root.join("mojo"),
            &["mojo", "c", "toml"],
        );
        let mut wit_files = discover_files_with_extensions(
            workspace_root,
            &workspace_root.join("wit"),
            &["wit"],
        );
        let kernel_wit = discover_files_with_extensions(
            workspace_root,
            &workspace_root.join("crates/hgb-wasm-kernel/wit"),
            &["wit"],
        );
        for w in kernel_wit {
            if !wit_files.contains(&w) {
                wit_files.push(w);
            }
        }
        wit_files.sort();

        let scripts = discover_files_with_extensions(
            workspace_root,
            &workspace_root.join("scripts"),
            &["sh", "py", "c"],
        );

        let mut cmd_set = BTreeSet::new();
        for entry in InteractiveCommandCatalog::all_commands() {
            cmd_set.insert(format!("`{}` — {}", entry.syntax, entry.description));
        }
        for extra in [
            "`hgb claude setup [--path <dir>] [--control-url <url>]` — Configure Claude Code (.mcp.json, .claude/settings.json, CLAUDE.md).",
            "`hgb claude ask <QUERY>... [--control-url <url>] [--json]` — Ask conversational systems diagnostics against live hgbd telemetry.",
            "`hgb claude chat [--control-url <url>]` — Launch multi-turn interactive conversational diagnostics loop.",
            "`hgb diagnose <QUERY>... [--control-url <url>] [--stderr-file <path>] [--json]` — Translate live daemon telemetry, Mojo/WASM status, and rustc traces.",
        ] {
            cmd_set.insert(extra.to_string());
        }

        WorkspaceInspection {
            workspace_root: workspace_root.to_path_buf(),
            crates,
            mojo_files,
            wit_files,
            scripts,
            hgb_commands: cmd_set.into_iter().collect(),
        }
    }

    /// Generate or non-destructively update `.mcp.json`, `.claude/settings.json`, and `CLAUDE.md`.
    pub fn setup_workspace(
        workspace_root: &Path,
        config: &ClaudeCodeSetupConfig,
    ) -> io::Result<ClaudeCodeSetupReport> {
        fs::create_dir_all(workspace_root)?;
        let inspection = Self::inspect_workspace(workspace_root);
        let (mcp_json_path, mcp_json_created) = Self::setup_mcp_json(workspace_root, config)?;
        let (settings_json_path, settings_json_created) =
            Self::setup_claude_settings(workspace_root, config)?;
        let (claude_md_path, claude_md_created) =
            Self::setup_claude_md(workspace_root, config, &inspection)?;

        Ok(ClaudeCodeSetupReport {
            workspace_root: workspace_root.to_path_buf(),
            mcp_json_path,
            mcp_json_created,
            settings_json_path,
            settings_json_created,
            claude_md_path,
            claude_md_created,
            discovered_crates: inspection
                .crates
                .iter()
                .map(|c| format!("{} ({})", c.name, c.relative_path))
                .collect(),
            discovered_mojo_files: inspection.mojo_files,
            discovered_wit_files: inspection.wit_files,
            discovered_scripts: inspection.scripts,
            control_url: config.control_url.clone(),
            mcp_url: config.mcp_url.clone(),
        })
    }

    /// Configure workspace `.mcp.json` preserving any existing MCP servers and root keys.
    pub fn setup_mcp_json(
        workspace_root: &Path,
        config: &ClaudeCodeSetupConfig,
    ) -> io::Result<(PathBuf, bool)> {
        let mcp_path = workspace_root.join(".mcp.json");
        let (mut root, created) = load_or_init_json_object(&mcp_path)?;

        let ws_display = workspace_root
            .canonicalize()
            .unwrap_or_else(|_| workspace_root.to_path_buf())
            .display()
            .to_string();

        let patch = json!({
            "mcpServers": {
                "hagibis": {
                    "type": "stdio",
                    "command": config.mcp_command,
                    "args": ["mcp", "serve"],
                    "env": {
                        "HGB_CONTROL_URL": config.control_url,
                        "HGB_WORKSPACE": ws_display,
                    }
                },
                "hagibis-sse": {
                    "type": "sse",
                    "url": config.mcp_url
                }
            }
        });

        deep_merge_json(&mut root, &patch);
        write_pretty_json(&mcp_path, &root)?;
        Ok((mcp_path, created))
    }

    /// Merge Hagibis tool allowlists and Pre/Post diagnostic hooks into `.claude/settings.json`.
    pub fn setup_claude_settings(
        workspace_root: &Path,
        config: &ClaudeCodeSetupConfig,
    ) -> io::Result<(PathBuf, bool)> {
        let settings_path = workspace_root.join(".claude").join("settings.json");
        let (mut root, created) = load_or_init_json_object(&settings_path)?;

        let root_obj = ensure_json_object(&mut root);

        // 1. Non-destructively merge permissions.allow array
        let perms_val = root_obj
            .entry("permissions".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let perms_obj = ensure_json_object(perms_val);
        let allow_val = perms_obj
            .entry("allow".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if !allow_val.is_array() {
            *allow_val = Value::Array(Vec::new());
        }
        let allow_arr = allow_val.as_array_mut().expect("verified array");
        let required_allows = [
            "Bash(hgb *)",
            "Bash(cargo test*)",
            "Bash(cargo check*)",
            "Bash(scripts/mojo-build.sh*)",
            "Bash(scripts/build-wasm-kernel.sh*)",
            "mcp__hagibis__*",
        ];
        for rule in required_allows {
            if !allow_arr.iter().any(|v| v.as_str() == Some(rule)) {
                allow_arr.push(Value::String(rule.to_string()));
            }
        }

        // 2. Non-destructively merge environment keys
        let env_patch = json!({
            "env": {
                "HGB_CONTROL_URL": config.control_url,
                "HGB_MCP_URL": config.mcp_url,
            }
        });
        deep_merge_json(&mut root, &env_patch);

        // 3. Non-destructively merge PreToolUse / PostToolUse diagnostic hooks
        let root_obj = ensure_json_object(&mut root);
        let hooks_val = root_obj
            .entry("hooks".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let hooks_obj = ensure_json_object(hooks_val);

        let pre_cmd = format!(
            "hgb diagnose \"pre-tool telemetry check\" --control-url {}",
            config.control_url
        );
        let pre_entry = json!({
            "matcher": "Bash|Edit|Write",
            "hooks": [
                {
                    "type": "command",
                    "command": pre_cmd,
                    "hagibisHookId": "hagibis-pre-diagnostic"
                }
            ]
        });
        merge_hook_entry(hooks_obj, "PreToolUse", "hagibis-pre-diagnostic", pre_entry);

        let post_cmd = format!(
            "hgb diagnose \"post-edit compiler and governor check\" --control-url {}",
            config.control_url
        );
        let post_entry = json!({
            "matcher": "Edit|Write",
            "hooks": [
                {
                    "type": "command",
                    "command": post_cmd,
                    "hagibisHookId": "hagibis-post-diagnostic"
                }
            ]
        });
        merge_hook_entry(hooks_obj, "PostToolUse", "hagibis-post-diagnostic", post_entry);

        write_pretty_json(&settings_path, &root)?;
        Ok((settings_path, created))
    }

    /// Generate or idempotently update `CLAUDE.md` from actual discovered workspace files.
    pub fn setup_claude_md(
        workspace_root: &Path,
        config: &ClaudeCodeSetupConfig,
        inspection: &WorkspaceInspection,
    ) -> io::Result<(PathBuf, bool)> {
        let claude_md_path = workspace_root.join("CLAUDE.md");
        let managed_block = render_claude_md_managed_section(config, inspection);

        if claude_md_path.exists() {
            let existing = fs::read_to_string(&claude_md_path)?;
            let updated = if let (Some(start), Some(end)) = (
                existing.find(CLAUDE_MD_BEGIN_MARKER),
                existing.find(CLAUDE_MD_END_MARKER),
            ) {
                if start <= end {
                    let after_end = end + CLAUDE_MD_END_MARKER.len();
                    let prefix = existing[..start].trim_end_matches('\n');
                    let suffix = existing[after_end..].trim_start_matches('\n');
                    let mut rebuilt = String::new();
                    if !prefix.is_empty() {
                        rebuilt.push_str(prefix);
                        rebuilt.push_str("\n\n");
                    }
                    rebuilt.push_str(&managed_block);
                    if !suffix.is_empty() {
                        rebuilt.push_str("\n\n");
                        rebuilt.push_str(suffix);
                    }
                    if !rebuilt.ends_with('\n') {
                        rebuilt.push('\n');
                    }
                    rebuilt
                } else {
                    append_managed_block(&existing, &managed_block)
                }
            } else {
                append_managed_block(&existing, &managed_block)
            };
            fs::write(&claude_md_path, updated)?;
            Ok((claude_md_path, false))
        } else {
            fs::write(&claude_md_path, format!("{}\n", managed_block))?;
            Ok((claude_md_path, true))
        }
    }
}

fn append_managed_block(existing: &str, managed_block: &str) -> String {
    let trimmed = existing.trim_end();
    if trimmed.is_empty() {
        format!("{}\n", managed_block)
    } else {
        format!("{}\n\n{}\n", trimmed, managed_block)
    }
}

fn render_claude_md_managed_section(
    config: &ClaudeCodeSetupConfig,
    inspection: &WorkspaceInspection,
) -> String {
    let mut lines = Vec::new();
    lines.push(CLAUDE_MD_BEGIN_MARKER.to_string());
    lines.push("# Hagibis Workspace Guide for Claude Code".to_string());
    lines.push(String::new());
    lines.push(format!(
        "- **Workspace Root**: `{}`",
        inspection.workspace_root.display()
    ));
    lines.push(format!("- **Control Plane API**: `{}`", config.control_url));
    lines.push(format!(
        "- **MCP Servers (`.mcp.json`)**: stdio (`{} mcp serve`), SSE (`{}`)",
        config.mcp_command, config.mcp_url
    ));
    lines.push(String::new());

    lines.push("## Discovered Rust Crates".to_string());
    if inspection.crates.is_empty() {
        lines.push("- No `Cargo.toml` crates discovered in this workspace.".to_string());
    } else {
        for c in &inspection.crates {
            let mut kinds = Vec::new();
            if c.has_lib {
                kinds.push("lib");
            }
            if c.has_bin {
                kinds.push("bin");
            }
            let kind_tag = if kinds.is_empty() {
                "crate".to_string()
            } else {
                kinds.join("+")
            };
            lines.push(format!("- `{}` (`{}` — {})", c.name, c.relative_path, kind_tag));
        }
    }
    lines.push(String::new());

    lines.push("## Discovered Mojo Kernels & Governors".to_string());
    if inspection.mojo_files.is_empty() {
        lines.push("- No Mojo sources discovered under `mojo/`.".to_string());
    } else {
        for m in &inspection.mojo_files {
            lines.push(format!("- `{}`", m));
        }
    }
    lines.push(String::new());

    lines.push("## Discovered WIT Component Contracts".to_string());
    if inspection.wit_files.is_empty() {
        lines.push("- No `.wit` files discovered under `wit/`.".to_string());
    } else {
        for w in &inspection.wit_files {
            lines.push(format!("- `{}`", w));
        }
    }
    lines.push(String::new());

    lines.push("## Discovered Automation & Build Scripts".to_string());
    if inspection.scripts.is_empty() {
        lines.push("- No automation scripts discovered under `scripts/`.".to_string());
    } else {
        for s in &inspection.scripts {
            lines.push(format!("- `{}`", s));
        }
    }
    lines.push(String::new());

    lines.push("## Available `hgb` Diagnostics & Developer Commands".to_string());
    for cmd in inspection.hgb_commands.iter().take(24) {
        lines.push(format!("- {}", cmd));
    }
    lines.push(CLAUDE_MD_END_MARKER.to_string());
    lines.join("\n")
}

fn discover_workspace_crates(workspace_root: &Path) -> Vec<CrateManifestSummary> {
    let mut found = Vec::new();
    let crates_dir = workspace_root.join("crates");
    if crates_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&crates_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let manifest = path.join("Cargo.toml");
                    if manifest.is_file() {
                        let rel = format!(
                            "crates/{}",
                            entry.file_name().to_string_lossy()
                        );
                        found.push(read_crate_summary(&path, &manifest, rel));
                    }
                }
            }
        }
    }

    let root_manifest = workspace_root.join("Cargo.toml");
    if found.is_empty() && root_manifest.is_file() {
        if let Ok(content) = fs::read_to_string(&root_manifest) {
            if extract_cargo_package_name(&content).is_some() {
                found.push(read_crate_summary(
                    workspace_root,
                    &root_manifest,
                    ".".to_string(),
                ));
            }
        }
    }

    found.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    found
}

fn read_crate_summary(crate_dir: &Path, manifest_path: &Path, rel: String) -> CrateManifestSummary {
    let content = fs::read_to_string(manifest_path).unwrap_or_default();
    let name = extract_cargo_package_name(&content).unwrap_or_else(|| {
        crate_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown-crate")
            .to_string()
    });
    let has_lib = crate_dir.join("src/lib.rs").is_file();
    let has_bin = crate_dir.join("src/main.rs").is_file();
    CrateManifestSummary {
        name,
        relative_path: rel,
        has_lib,
        has_bin,
    }
}

fn extract_cargo_package_name(toml_src: &str) -> Option<String> {
    let mut in_package = false;
    for line in toml_src.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_package = trimmed == "[package]";
            continue;
        }
        if in_package {
            if let Some(rest) = trimmed.strip_prefix("name") {
                let rest = rest.trim_start();
                if let Some(val_part) = rest.strip_prefix('=') {
                    let val = val_part.trim();
                    let unquoted = val
                        .trim_matches('"')
                        .trim_matches('\'')
                        .trim()
                        .to_string();
                    if !unquoted.is_empty() {
                        return Some(unquoted);
                    }
                }
            }
        }
    }
    None
}

fn discover_files_with_extensions(
    workspace_root: &Path,
    dir: &Path,
    exts: &[&str],
) -> Vec<String> {
    let mut out = Vec::new();
    if !dir.is_dir() {
        return out;
    }
    collect_files_rec(workspace_root, dir, exts, &mut out);
    out.sort();
    out
}

fn collect_files_rec(root: &Path, dir: &Path, exts: &[&str], out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files_rec(root, &path, exts, out);
        } else if path.is_file() {
            let ext_match = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| exts.iter().any(|want| e.eq_ignore_ascii_case(want)));
            let is_mojo_toml = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "Mojo.toml");
            if ext_match || is_mojo_toml {
                if let Ok(rel) = path.strip_prefix(root) {
                    out.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
}

fn load_or_init_json_object(path: &Path) -> io::Result<(Value, bool)> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let content = fs::read_to_string(path)?;
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&content) {
            return Ok((Value::Object(map), false));
        }
    }
    Ok((json!({}), true))
}

fn ensure_json_object(val: &mut Value) -> &mut Map<String, Value> {
    if !val.is_object() {
        *val = Value::Object(Map::new());
    }
    val.as_object_mut().expect("verified object")
}

fn write_pretty_json(path: &Path, value: &Value) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let content = serde_json::to_string_pretty(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    fs::write(path, format!("{}\n", content))
}

fn merge_hook_entry(
    hooks_obj: &mut Map<String, Value>,
    hook_event: &str,
    hook_id: &str,
    new_entry: Value,
) {
    let event_val = hooks_obj
        .entry(hook_event.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !event_val.is_array() {
        *event_val = Value::Array(Vec::new());
    }
    let arr = event_val.as_array_mut().expect("verified array");
    let already_present = arr.iter().any(|entry| {
        serde_json::to_string(entry)
            .map(|s| s.contains(hook_id))
            .unwrap_or(false)
    });
    if already_present {
        for entry in arr.iter_mut() {
            if serde_json::to_string(entry)
                .map(|s| s.contains(hook_id))
                .unwrap_or(false)
            {
                *entry = new_entry.clone();
                return;
            }
        }
    } else {
        arr.push(new_entry);
    }
}

// ============================================================================
// Conversational Systems Diagnostics Bridge
// ============================================================================

/// Presence and size metadata for a local build artifact.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactProbe {
    pub path: String,
    pub exists: bool,
    pub size_bytes: u64,
}

/// Snapshot of local workspace build artifacts (Mojo `.so`, WASM kernel, scripts).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalBuildTelemetry {
    pub workspace_root: PathBuf,
    pub mojo_npu_so: Option<ArtifactProbe>,
    pub mojo_governor_so: Option<ArtifactProbe>,
    pub wasm_kernel_artifact: Option<ArtifactProbe>,
    pub zig_out_wasm: Option<ArtifactProbe>,
    pub mojo_build_script_exists: bool,
    pub wasm_build_script_exists: bool,
    pub crates_count: usize,
    pub mojo_files_count: usize,
    pub wit_files_count: usize,
}

/// Telemetry parsed from `/api/v1/telemetry/ring/metrics`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RingMetricsTelemetry {
    pub processed_frames: Option<u64>,
    pub executed_with_mojo: Option<bool>,
    pub latency_ns: Option<u64>,
    pub latency_us: Option<f64>,
    pub write_index: Option<u64>,
    pub read_index: Option<u64>,
    pub mpmc_pushed: Option<u64>,
    pub mpmc_popped: Option<u64>,
    pub mpmc_depth: Option<u64>,
    pub mpmc_capacity: Option<u64>,
    pub full_drops: Option<u64>,
}

/// Telemetry parsed from `/api/v1/governor/neural-pid-rl` or `/api/v1/governor/predictive-hysteresis`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GovernorTelemetry {
    pub source_endpoint: String,
    pub thermal_c: Option<f64>,
    pub mem_psi_pct: Option<f64>,
    pub npu_freq_scale: Option<f64>,
    pub throttle_risk_prob: Option<f64>,
    pub throttle_lead_ms: Option<f64>,
    pub context_prune_ratio: Option<f64>,
    pub preemptive_triggered: Option<bool>,
    pub action_regime_label: Option<String>,
    pub damping_gain: Option<f64>,
    pub deadband_lower: Option<f64>,
    pub deadband_upper: Option<f64>,
    pub pred_fail_prob: Option<f64>,
    pub pred_spike_prob: Option<f64>,
    pub is_mojo_accelerated: Option<bool>,
}

/// Telemetry parsed from `/api/v1/component-abi/status`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ComponentAbiTelemetry {
    pub wit_package: Option<String>,
    pub wit_interfaces: Vec<String>,
    pub wit_world_exports: Vec<String>,
    pub mojo_component_abi_loaded: Option<bool>,
    pub mojo_lib_path: Option<String>,
    pub bump_cursor: Option<u64>,
    pub arena_bytes: Option<u64>,
    pub generation_epoch: Option<u64>,
}

/// Telemetry parsed from `/api/v1/microvm/canary/status`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CanaryTelemetry {
    pub status: Option<String>,
    pub active_sha256: Option<String>,
    pub last_healthy_sha256: Option<String>,
    pub failed_sha256: Option<String>,
    pub symlinks_intact: Option<bool>,
    pub deploy_count: Option<u64>,
    pub rollback_count: Option<u64>,
    pub last_rollback_reason: Option<String>,
    pub last_boot_duration_ms: Option<u64>,
}

/// Combined live HTTP + local workspace diagnostic snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticSnapshot {
    pub control_url: String,
    pub control_plane_online: bool,
    pub ring_metrics: Option<RingMetricsTelemetry>,
    pub governor_telemetry: Option<GovernorTelemetry>,
    pub component_abi: Option<ComponentAbiTelemetry>,
    pub canary_status: Option<CanaryTelemetry>,
    pub local_workspace: LocalBuildTelemetry,
    pub probe_errors: Vec<String>,
}

/// Classified intent for a natural-language developer diagnostic query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiagnosticQueryIntent {
    SetupClaudeCode,
    NpuAndMojoGovernor,
    WasmKernelBuild,
    RingLatency,
    CompilerDiagnostic,
    FullOverview,
}

impl DiagnosticQueryIntent {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SetupClaudeCode => "setup_claude_code",
            Self::NpuAndMojoGovernor => "npu_and_mojo_governor",
            Self::WasmKernelBuild => "wasm_kernel_build",
            Self::RingLatency => "ring_latency",
            Self::CompilerDiagnostic => "compiler_diagnostic",
            Self::FullOverview => "full_overview",
        }
    }
}

/// Conversational diagnostic reply produced by [`ClaudeCodeDiagnosticBridge`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticReply {
    pub intent: DiagnosticQueryIntent,
    pub headline: String,
    pub conversational_summary: String,
    pub telemetry_narrative: String,
    pub compiler_guidance: Option<String>,
    pub suggested_commands: Vec<String>,
    pub alerts: Vec<String>,
    pub profile: HumanToneProfile,
    pub snapshot: DiagnosticSnapshot,
}

/// A single turn stored in [`ConversationalDiagnosticSession`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticTurn {
    pub query: String,
    pub intent: DiagnosticQueryIntent,
    pub headline: String,
    pub response: String,
    pub timestamp: String,
}

/// Raw HTTP/1.1 response from `tokio::net::TcpStream`.
#[derive(Debug, Clone)]
pub struct HttpJsonResponse {
    pub status: u16,
    pub body_text: String,
    pub json: Option<Value>,
}

/// Bridge probing live `hgbd` control-plane HTTP APIs and local workspace artifacts,
/// translating raw diagnostics into human-centered guidance via `HagibisHumanizer`.
#[derive(Debug, Clone)]
pub struct ClaudeCodeDiagnosticBridge {
    control_url: String,
    timeout: Duration,
}

impl ClaudeCodeDiagnosticBridge {
    pub fn new(control_url: impl Into<String>) -> Self {
        let raw = control_url.into();
        let trimmed = raw.trim().trim_end_matches('/').to_string();
        let normalized = if trimmed.is_empty() {
            DEFAULT_CONTROL_PLANE_URL.to_string()
        } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed
        } else {
            format!("http://{}", trimmed)
        };
        Self {
            control_url: normalized,
            timeout: Duration::from_millis(DEFAULT_HTTP_TIMEOUT_MS),
        }
    }

    pub fn from_env() -> Self {
        let url = std::env::var("HGB_CONTROL_URL")
            .unwrap_or_else(|_| DEFAULT_CONTROL_PLANE_URL.to_string());
        Self::new(url)
    }

    pub fn control_url(&self) -> &str {
        &self.control_url
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Inspect local build artifacts inside `workspace_root` (Mojo `.so`, WASM kernel, scripts).
    pub fn inspect_local_workspace(workspace_root: &Path) -> LocalBuildTelemetry {
        let inspection = ClaudeCodeSetupEngine::inspect_workspace(workspace_root);

        let mojo_npu_so = probe_first_existing(
            workspace_root,
            &[
                "target/release/libhgb_mojo_npu.so",
                "target/debug/libhgb_mojo_npu.so",
            ],
        );
        let mojo_governor_so = probe_first_existing(
            workspace_root,
            &[
                "target/release/libhgb_mojo_governor.so",
                "target/debug/libhgb_mojo_governor.so",
            ],
        );
        let wasm_kernel_artifact = probe_first_existing(
            workspace_root,
            &[
                "target/wasm32-wasi/release/hgb_kernel.wasm",
                "target/wasm32-wasip1/release/hgb_kernel.wasm",
                "hgb_kernel_wasi.wasm.o",
            ],
        );
        let zig_out_wasm = find_zig_out_wasm(workspace_root);

        LocalBuildTelemetry {
            workspace_root: workspace_root.to_path_buf(),
            mojo_npu_so,
            mojo_governor_so,
            wasm_kernel_artifact,
            zig_out_wasm,
            mojo_build_script_exists: workspace_root.join("scripts/mojo-build.sh").is_file(),
            wasm_build_script_exists: workspace_root.join("scripts/build-wasm-kernel.sh").is_file(),
            crates_count: inspection.crates.len(),
            mojo_files_count: inspection.mojo_files.len(),
            wit_files_count: inspection.wit_files.len(),
        }
    }

    /// Perform a low-level HTTP/1.1 GET request against `control_url`.
    pub async fn http_get(&self, path: &str) -> Result<HttpJsonResponse, String> {
        http_request_json(&self.control_url, "GET", path, None, self.timeout).await
    }

    /// Perform a low-level HTTP/1.1 POST request against `control_url`.
    pub async fn http_post(&self, path: &str, body: &Value) -> Result<HttpJsonResponse, String> {
        http_request_json(&self.control_url, "POST", path, Some(body), self.timeout).await
    }

    /// Probe live `hgbd` control-plane HTTP APIs and combine with local workspace build inspection.
    pub async fn probe_snapshot(&self, workspace_root: &Path) -> DiagnosticSnapshot {
        let local_workspace = Self::inspect_local_workspace(workspace_root);

        let (ring_res, gov_res, abi_res, canary_res) = tokio::join!(
            self.http_get("/api/v1/telemetry/ring/metrics"),
            self.probe_governor_endpoint(),
            self.http_get("/api/v1/component-abi/status"),
            self.http_get("/api/v1/microvm/canary/status"),
        );

        let mut probe_errors = Vec::new();
        let mut online = false;

        let ring_metrics = match ring_res {
            Ok(resp) if (200..300).contains(&resp.status) => {
                online = true;
                resp.json.as_ref().map(parse_ring_metrics)
            }
            Ok(resp) => {
                probe_errors.push(format!(
                    "/api/v1/telemetry/ring/metrics returned HTTP {}",
                    resp.status
                ));
                None
            }
            Err(e) => {
                probe_errors.push(format!("/api/v1/telemetry/ring/metrics: {}", e));
                None
            }
        };

        let governor_telemetry = match gov_res {
            Ok((ep, resp)) if (200..300).contains(&resp.status) => {
                online = true;
                resp.json
                    .as_ref()
                    .map(|val| parse_governor_telemetry(&ep, val))
            }
            Ok((ep, resp)) => {
                probe_errors.push(format!("{} returned HTTP {}", ep, resp.status));
                None
            }
            Err(e) => {
                probe_errors.push(format!("governor probe: {}", e));
                None
            }
        };

        let component_abi = match abi_res {
            Ok(resp) if (200..300).contains(&resp.status) => {
                online = true;
                resp.json.as_ref().map(parse_component_abi)
            }
            Ok(resp) => {
                probe_errors.push(format!(
                    "/api/v1/component-abi/status returned HTTP {}",
                    resp.status
                ));
                None
            }
            Err(e) => {
                probe_errors.push(format!("/api/v1/component-abi/status: {}", e));
                None
            }
        };

        let canary_status = match canary_res {
            Ok(resp) if (200..300).contains(&resp.status) => {
                online = true;
                resp.json.as_ref().map(parse_canary_status)
            }
            Ok(resp) => {
                probe_errors.push(format!(
                    "/api/v1/microvm/canary/status returned HTTP {}",
                    resp.status
                ));
                None
            }
            Err(e) => {
                probe_errors.push(format!("/api/v1/microvm/canary/status: {}", e));
                None
            }
        };

        DiagnosticSnapshot {
            control_url: self.control_url.clone(),
            control_plane_online: online,
            ring_metrics,
            governor_telemetry,
            component_abi,
            canary_status,
            local_workspace,
            probe_errors,
        }
    }

    async fn probe_governor_endpoint(&self) -> Result<(String, HttpJsonResponse), String> {
        let rl_body = json!({
            "thermal_c": 54.0,
            "dthermal_dt": 0.0,
            "mem_psi_pct": 42.0,
            "dmem_dt": 0.0,
            "cpu_load_pct": 35.0,
            "npu_freq_scale": 1.0,
            "token_pressure_ratio": 0.45,
            "error_rate": 0.0,
            "base_budget_tokens": 4096
        });

        match self.http_post("/api/v1/governor/neural-pid-rl", &rl_body).await {
            Ok(resp) if (200..300).contains(&resp.status) => {
                return Ok(("/api/v1/governor/neural-pid-rl".to_string(), resp));
            }
            Ok(resp) if resp.status == 405 => {
                if let Ok(get_resp) = self.http_get("/api/v1/governor/neural-pid-rl").await {
                    if (200..300).contains(&get_resp.status) {
                        return Ok(("/api/v1/governor/neural-pid-rl".to_string(), get_resp));
                    }
                }
            }
            Ok(_) | Err(_) => {}
        }

        let hyst_body = json!({
            "skill_id": "claude-code-diagnostics"
        });
        match self
            .http_post("/api/v1/governor/predictive-hysteresis", &hyst_body)
            .await
        {
            Ok(resp) if (200..300).contains(&resp.status) => {
                Ok(("/api/v1/governor/predictive-hysteresis".to_string(), resp))
            }
            Ok(resp) => Ok(("/api/v1/governor/predictive-hysteresis".to_string(), resp)),
            Err(e) => Err(e),
        }
    }

    /// Answer a single diagnostic query against live control-plane telemetry, local workspace
    /// build artifacts, and optional Cargo/rustc compiler stderr.
    pub async fn diagnose(
        &self,
        query: &str,
        workspace_root: &Path,
        compiler_stderr: Option<&str>,
        profile: HumanToneProfile,
    ) -> DiagnosticReply {
        let snapshot = self.probe_snapshot(workspace_root).await;
        let intent = classify_diagnostic_intent(query, compiler_stderr);
        build_diagnostic_reply(query, intent, compiler_stderr, profile, snapshot, None)
    }
}

/// Multi-turn interactive conversational diagnostics session retaining turn context
/// and prior compiler stderr across follow-up developer queries.
#[derive(Debug, Clone)]
pub struct ConversationalDiagnosticSession {
    bridge: ClaudeCodeDiagnosticBridge,
    workspace_root: PathBuf,
    profile: HumanToneProfile,
    turns: Vec<DiagnosticTurn>,
    last_snapshot: Option<DiagnosticSnapshot>,
    last_compiler_stderr: Option<String>,
}

impl ConversationalDiagnosticSession {
    pub fn new(bridge: ClaudeCodeDiagnosticBridge, workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            bridge,
            workspace_root: workspace_root.into(),
            profile: HumanToneProfile::Conversational,
            turns: Vec::new(),
            last_snapshot: None,
            last_compiler_stderr: None,
        }
    }

    pub fn with_profile(mut self, profile: HumanToneProfile) -> Self {
        self.profile = profile;
        self
    }

    pub fn set_profile(&mut self, profile: HumanToneProfile) {
        self.profile = profile;
    }

    pub fn profile(&self) -> HumanToneProfile {
        self.profile
    }

    pub fn bridge(&self) -> &ClaudeCodeDiagnosticBridge {
        &self.bridge
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn set_compiler_stderr(&mut self, stderr: impl Into<String>) {
        let s = stderr.into();
        if !s.trim().is_empty() {
            self.last_compiler_stderr = Some(s);
        }
    }

    pub fn turns(&self) -> &[DiagnosticTurn] {
        &self.turns
    }

    pub fn last_snapshot(&self) -> Option<&DiagnosticSnapshot> {
        self.last_snapshot.as_ref()
    }

    /// Process a multi-turn natural-language diagnostic query.
    pub async fn ask(&mut self, query: &str) -> DiagnosticReply {
        self.ask_with_stderr(query, None).await
    }

    /// Process a diagnostic query alongside optional inline/file compiler stderr.
    pub async fn ask_with_stderr(
        &mut self,
        query: &str,
        compiler_stderr: Option<&str>,
    ) -> DiagnosticReply {
        if let Some(err) = compiler_stderr {
            if !err.trim().is_empty() {
                self.last_compiler_stderr = Some(err.to_string());
            }
        }

        let effective_stderr = compiler_stderr
            .filter(|s| !s.trim().is_empty())
            .or(self.last_compiler_stderr.as_deref());

        let snapshot = self.bridge.probe_snapshot(&self.workspace_root).await;
        let mut intent = classify_diagnostic_intent(query, effective_stderr);

        // Multi-turn follow-up resolution: if query is a short follow-up like "how do I fix it?"
        // or "what next?", inherit the prior turn's focused intent.
        if intent == DiagnosticQueryIntent::FullOverview && is_followup_phrase(query) {
            if let Some(prev) = self.turns.last() {
                intent = prev.intent;
            }
        }

        let prev_turn = self.turns.last();
        let reply = build_diagnostic_reply(
            query,
            intent,
            effective_stderr,
            self.profile,
            snapshot.clone(),
            prev_turn,
        );

        self.last_snapshot = Some(snapshot);
        self.turns.push(DiagnosticTurn {
            query: query.to_string(),
            intent,
            headline: reply.headline.clone(),
            response: reply.conversational_summary.clone(),
            timestamp: Utc::now().to_rfc3339(),
        });

        reply
    }
}

pub fn classify_diagnostic_intent(
    query: &str,
    compiler_stderr: Option<&str>,
) -> DiagnosticQueryIntent {
    let q = query.to_ascii_lowercase();

    if compiler_stderr.is_some_and(|s| !s.trim().is_empty())
        || q.contains("rustc")
        || q.contains("stderr")
        || q.contains("compiler")
        || q.contains("borrow")
        || q.contains("moved value")
        || q.contains("error[e")
        || has_rust_error_code(&q)
    {
        return DiagnosticQueryIntent::CompilerDiagnostic;
    }

    if (q.contains("setup") || q.contains("configure") || q.contains("onboard") || q.contains(".mcp"))
        && q.contains("claude")
    {
        return DiagnosticQueryIntent::SetupClaudeCode;
    }

    if q.contains("npu")
        || q.contains("throttl")
        || q.contains("thermal")
        || q.contains("governor")
        || q.contains("mojo")
        || q.contains("psi")
        || q.contains("hysteresis")
        || q.contains("pid")
    {
        return DiagnosticQueryIntent::NpuAndMojoGovernor;
    }

    if q.contains("wasm")
        || q.contains("zig")
        || q.contains("kernel")
        || q.contains("wit")
        || q.contains("component")
        || q.contains("abi")
        || q.contains("canary")
        || q.contains("microvm")
    {
        return DiagnosticQueryIntent::WasmKernelBuild;
    }

    if q.contains("ring")
        || q.contains("latency")
        || q.contains("spsc")
        || q.contains("mpmc")
        || q.contains("shm")
        || q.contains("ipc")
    {
        return DiagnosticQueryIntent::RingLatency;
    }

    DiagnosticQueryIntent::FullOverview
}

fn has_rust_error_code(q_lower: &str) -> bool {
    let bytes = q_lower.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'e' && i + 5 <= bytes.len() {
            let digits = &bytes[i + 1..i + 5];
            if digits.iter().all(|b| b.is_ascii_digit()) {
                let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                let next_ok = i + 5 == bytes.len() || !bytes[i + 5].is_ascii_alphanumeric();
                if prev_ok && next_ok {
                    return true;
                }
            }
        }
    }
    false
}

fn is_followup_phrase(query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    q.contains("fix that")
        || q.contains("fix it")
        || q.contains("what next")
        || q.contains("how do i fix")
        || q.contains("why did that")
        || q.contains("tell me more")
        || q.contains("what command")
}

fn build_diagnostic_reply(
    query: &str,
    intent: DiagnosticQueryIntent,
    compiler_stderr: Option<&str>,
    profile: HumanToneProfile,
    snapshot: DiagnosticSnapshot,
    prev_turn: Option<&DiagnosticTurn>,
) -> DiagnosticReply {
    let humanizer = HagibisHumanizer::new(HumanizerConfig {
        default_profile: profile,
        preserve_code_blocks: true,
        strip_ai_cliches: true,
        colorize_output: false,
        max_concise_sentences: 6,
    });

    let telemetry_json = build_humanizer_telemetry_json(&snapshot);
    let telemetry_narrative = humanizer.humanize_telemetry_summary(&telemetry_json);

    let mut alerts = Vec::new();
    let mut commands = Vec::new();
    let mut prose_parts = Vec::new();

    if let Some(prev) = prev_turn {
        if is_followup_phrase(query) {
            prose_parts.push(format!(
                "Following up on your earlier {} check:",
                prev.intent.as_str().replace('_', " ")
            ));
        }
    }

    if !snapshot.control_plane_online {
        alerts.push(format!(
            "hgbd control-plane HTTP API is unreachable at `{}` (showing local workspace & offline diagnostics).",
            snapshot.control_url
        ));
    }

    // Extract compiler guidance when relevant
    let compiler_guidance = if intent == DiagnosticQueryIntent::CompilerDiagnostic {
        let diag_source = resolve_compiler_trace_source(query, compiler_stderr);
        let guidance = humanizer.humanize_compiler_diagnostic(&diag_source);
        commands.push("hgb self-heal --check".to_string());
        commands.push("cargo check --message-format=json".to_string());
        Some(guidance)
    } else {
        None
    };

    let headline = match intent {
        DiagnosticQueryIntent::NpuAndMojoGovernor => {
            if let Some(ref gov) = snapshot.governor_telemetry {
                let thermal = gov.thermal_c.unwrap_or(0.0);
                let psi = gov.mem_psi_pct.unwrap_or(0.0);
                let scale = gov.npu_freq_scale.unwrap_or(1.0);
                let risk = gov.throttle_risk_prob.unwrap_or(0.0);
                let throttling = gov.preemptive_triggered == Some(true)
                    || scale < 0.95
                    || thermal >= 78.0
                    || psi >= 75.0
                    || risk >= 0.5;

                if throttling {
                    alerts.push(format!(
                        "Governor throttling active: thermal {:.1}°C, mem PSI {:.1}%, NPU scale {:.2}x, throttle risk {:.0}%.",
                        thermal,
                        psi,
                        scale,
                        risk * 100.0
                    ));
                    prose_parts.push(format!(
                        "The Mojo Neural-PID governor (`{}`) is throttling NPU throughput to `{:.2}x` scale because silicon temperature is `{:.1}°C` and memory PSI is `{:.1}%` (throttle risk `{:.0}%`).",
                        gov.source_endpoint,
                        scale,
                        thermal,
                        psi,
                        risk * 100.0
                    ));
                    if let Some(lead) = gov.throttle_lead_ms {
                        prose_parts.push(format!(
                            "Preemptive RL intervention fired with `{:.0}ms` lead time under regime `{}`.",
                            lead,
                            gov.action_regime_label.as_deref().unwrap_or("thermal_clamp")
                        ));
                    }
                    if let Some(prune) = gov.context_prune_ratio {
                        if prune > 0.0 {
                            prose_parts.push(format!(
                                "Headroom context pruning is shedding `{:.0}%` of low-importance turns to relieve memory pressure.",
                                prune * 100.0
                            ));
                        }
                    }
                    commands.push("hgb bare-metal --relax".to_string());
                    commands.push("hgb dynatune-throttle --tune".to_string());
                    commands.push("hgb hardware --direct".to_string());
                    "NPU & Mojo Governor: Throttling Active".to_string()
                } else {
                    prose_parts.push(format!(
                        "The Mojo governor (`{}`) is nominal at `{:.1}°C`, `{:.1}%` memory PSI, and `{:.2}x` NPU frequency scale with `{:.0}%` throttle risk.",
                        gov.source_endpoint,
                        thermal,
                        psi,
                        scale,
                        risk * 100.0
                    ));
                    commands.push("hgb hardware".to_string());
                    "NPU & Mojo Governor: Nominal".to_string()
                }
            } else {
                prose_parts.push(format!(
                    "The live `hgbd` governor endpoint at `{}` is offline, so live `thermal_c` and `npu_freq_scale` telemetry could not be sampled.",
                    snapshot.control_url
                ));
                commands.push("hgb daemon status".to_string());
                commands.push("hgb hardware --direct".to_string());
                "NPU & Mojo Governor: Daemon Offline (Local Probe Only)".to_string()
            }
        }
        DiagnosticQueryIntent::WasmKernelBuild => {
            let local = &snapshot.local_workspace;
            match (&local.wasm_kernel_artifact, &local.zig_out_wasm) {
                (Some(w), _) => {
                    prose_parts.push(format!(
                        "The compiled WASM kernel artifact exists at `{}` ({} bytes).",
                        w.path, w.size_bytes
                    ));
                }
                (None, Some(z)) => {
                    prose_parts.push(format!(
                        "Zig built `{}` ({} bytes), though `target/wasm32-wasi/release/hgb_kernel.wasm` is not staged yet.",
                        z.path, z.size_bytes
                    ));
                    commands.push("bash scripts/build-wasm-kernel.sh".to_string());
                }
                (None, None) => {
                    alerts.push("No compiled `hgb_kernel.wasm` artifact found in `target/wasm32-wasi/release/` or `crates/hgb-wasm-kernel/zig-out`.".to_string());
                    prose_parts.push(
                        "No compiled `hgb_kernel.wasm` binary was found under `target/wasm32-wasi/release/` or `crates/hgb-wasm-kernel/zig-out`."
                            .to_string(),
                    );
                    commands.push("bash scripts/build-wasm-kernel.sh".to_string());
                }
            }
            if let Some(ref abi) = snapshot.component_abi {
                prose_parts.push(format!(
                    "Component ABI status reports WIT package `{}` (Mojo ABI loaded: `{}`{}).",
                    abi.wit_package.as_deref().unwrap_or("unloaded"),
                    abi.mojo_component_abi_loaded.unwrap_or(false),
                    abi.bump_cursor
                        .map(|c| format!(", arena cursor {} bytes", c))
                        .unwrap_or_default()
                ));
            }
            if let Some(ref canary) = snapshot.canary_status {
                let status = canary.status.as_deref().unwrap_or("unknown");
                let rb = canary.rollback_count.unwrap_or(0);
                if rb > 0 || canary.failed_sha256.is_some() {
                    alerts.push(format!(
                        "MicroVM canary recorded {} rollback(s){}.",
                        rb,
                        canary
                            .last_rollback_reason
                            .as_deref()
                            .map(|r| format!(": {}", r))
                            .unwrap_or_default()
                    ));
                    commands.push("bash scripts/test_microvm_canary_rollback.sh".to_string());
                }
                prose_parts.push(format!(
                    "MicroVM canary status is `{}` (symlinks intact: `{}`, rollbacks: `{}`).",
                    status,
                    canary.symlinks_intact.unwrap_or(false),
                    rb
                ));
            }
            if commands.is_empty() {
                commands.push("hgb wasm-fabric status".to_string());
            }
            "WASM Kernel & Component ABI Diagnostics".to_string()
        }
        DiagnosticQueryIntent::RingLatency => {
            if let Some(ref ring) = snapshot.ring_metrics {
                let lat_us = ring.latency_us.unwrap_or(0.0);
                let frames = ring.processed_frames.unwrap_or(0);
                let drops = ring.full_drops.unwrap_or(0);
                if drops > 0 || lat_us > 1000.0 {
                    alerts.push(format!(
                        "SHM ring latency elevated (`{:.2} µs`, full drops: `{}`).",
                        lat_us, drops
                    ));
                }
                prose_parts.push(format!(
                    "The POSIX SHM Mojo SPSC ring processed `{}` frames at `{:.2} µs` latency (Mojo accelerated: `{}`, MPMC depth: `{}`, full drops: `{}`).",
                    frames,
                    lat_us,
                    ring.executed_with_mojo.unwrap_or(false),
                    ring.mpmc_depth.unwrap_or(0),
                    drops
                ));
                commands.push("hgb shm-ring --bench".to_string());
                commands.push("hgb zero-copy-ipc --bench".to_string());
                format!("SHM Ring Latency: {:.2} µs", lat_us)
            } else {
                prose_parts.push(format!(
                    "Live ring metrics are unavailable because `{}` did not respond on `/api/v1/telemetry/ring/metrics`.",
                    snapshot.control_url
                ));
                commands.push("hgb shm-ring --status".to_string());
                "SHM Ring Latency: Control Plane Offline".to_string()
            }
        }
        DiagnosticQueryIntent::CompilerDiagnostic => {
            if let Some(ref guide) = compiler_guidance {
                prose_parts.push(guide.clone());
            }
            "Rust Compiler Diagnostic Analysis".to_string()
        }
        DiagnosticQueryIntent::SetupClaudeCode => {
            let ws = &snapshot.local_workspace.workspace_root;
            let has_mcp = ws.join(".mcp.json").is_file();
            let has_settings = ws.join(".claude/settings.json").is_file();
            let has_md = ws.join("CLAUDE.md").is_file();
            prose_parts.push(format!(
                "Claude Code workspace artifacts in `{}`: `.mcp.json`={}, `.claude/settings.json`={}, `CLAUDE.md`={}.",
                ws.display(),
                if has_mcp { "present" } else { "missing" },
                if has_settings { "present" } else { "missing" },
                if has_md { "present" } else { "missing" }
            ));
            commands.push(format!(
                "hgb claude setup --path {} --control-url {}",
                ws.display(),
                snapshot.control_url
            ));
            "Claude Code Workspace Onboarding Status".to_string()
        }
        DiagnosticQueryIntent::FullOverview => {
            let local = &snapshot.local_workspace;
            if snapshot.control_plane_online {
                prose_parts.push(format!(
                    "Connected to live `hgbd` control plane at `{}`.",
                    snapshot.control_url
                ));
            } else {
                prose_parts.push(format!(
                    "`hgbd` HTTP control plane at `{}` is offline; inspected local workspace `{}` ({} crates, {} Mojo files, {} WIT files).",
                    snapshot.control_url,
                    local.workspace_root.display(),
                    local.crates_count,
                    local.mojo_files_count,
                    local.wit_files_count
                ));
            }
            if let Some(ref ring) = snapshot.ring_metrics {
                prose_parts.push(format!(
                    "SHM ring latency is `{:.2} µs` across `{}` frame(s).",
                    ring.latency_us.unwrap_or(0.0),
                    ring.processed_frames.unwrap_or(0)
                ));
            }
            if let Some(ref gov) = snapshot.governor_telemetry {
                let thermal = gov.thermal_c.unwrap_or(0.0);
                let psi = gov.mem_psi_pct.unwrap_or(0.0);
                let scale = gov.npu_freq_scale.unwrap_or(1.0);
                let risk = gov.throttle_risk_prob.unwrap_or(0.0);
                if gov.preemptive_triggered == Some(true) || scale < 0.95 || thermal >= 78.0 {
                    alerts.push(format!(
                        "Governor pressure detected: {:.1}°C, mem PSI {:.1}%, NPU scale {:.2}x, throttle risk {:.0}%.",
                        thermal,
                        psi,
                        scale,
                        risk * 100.0
                    ));
                }
                prose_parts.push(format!(
                    "Governor reports `{:.1}°C`, `{:.1}%` memory PSI, and `{:.2}x` NPU scale.",
                    thermal, psi, scale
                ));
            }
            if local.mojo_npu_so.is_none() || local.mojo_governor_so.is_none() {
                alerts.push("One or more Mojo `.so` libraries are missing under `target/`.".to_string());
                if local.mojo_build_script_exists {
                    commands.push("bash scripts/mojo-build.sh".to_string());
                }
            } else {
                prose_parts.push("Both Mojo shared libraries (`libhgb_mojo_npu.so`, `libhgb_mojo_governor.so`) are built and ready.".to_string());
            }
            if local.wasm_kernel_artifact.is_none() && local.zig_out_wasm.is_none() {
                alerts.push("WASM kernel binary (`hgb_kernel.wasm`) has not been built yet.".to_string());
                if local.wasm_build_script_exists {
                    commands.push("bash scripts/build-wasm-kernel.sh".to_string());
                }
            }
            if commands.is_empty() {
                commands.push("hgb doctor".to_string());
                commands.push("hgb claude setup".to_string());
            }
            if snapshot.control_plane_online {
                "Hagibis Control Plane & Workspace Health: Online".to_string()
            } else {
                "Hagibis Workspace Health: Local Offline Summary".to_string()
            }
        }
    };

    // Always append Mojo `.so` check when user explicitly asked about Mojo/NPU
    if intent == DiagnosticQueryIntent::NpuAndMojoGovernor {
        let local = &snapshot.local_workspace;
        match (&local.mojo_npu_so, &local.mojo_governor_so) {
            (Some(npu), Some(gov)) => {
                prose_parts.push(format!(
                    "Local Mojo shared libs are present (`{}` at {} bytes, `{}` at {} bytes).",
                    npu.path, npu.size_bytes, gov.path, gov.size_bytes
                ));
            }
            _ => {
                alerts.push("Mojo shared library missing under `target/` (`libhgb_mojo_npu.so` / `libhgb_mojo_governor.so`).".to_string());
                prose_parts.push(
                    "One or both Mojo shared libraries are missing under `target/`, so governor inference falls back to Rust."
                        .to_string(),
                );
                commands.push("bash scripts/mojo-build.sh".to_string());
            }
        }
    }

    if !commands.is_empty() {
        let mut deduped = Vec::new();
        for c in commands {
            if !deduped.contains(&c) {
                deduped.push(c);
            }
        }
        commands = deduped;
    }

    let raw_draft = prose_parts.join(" ");
    let humanized = humanizer.humanize_response(&raw_draft, profile);

    DiagnosticReply {
        intent,
        headline,
        conversational_summary: humanized.humanized_text,
        telemetry_narrative,
        compiler_guidance,
        suggested_commands: commands,
        alerts,
        profile,
        snapshot,
    }
}

fn resolve_compiler_trace_source(query: &str, compiler_stderr: Option<&str>) -> String {
    if let Some(err) = compiler_stderr {
        if !err.trim().is_empty() {
            return err.to_string();
        }
    }
    if query.contains("error[") || query.contains("-->") || query.trim_start().starts_with('{') {
        return query.to_string();
    }
    // Extract error code like E0382 from conversational query so humanizer gives targeted guidance
    let q_upper = query.to_ascii_uppercase();
    for token in q_upper.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.len() == 5
            && token.starts_with('E')
            && token[1..].chars().all(|c| c.is_ascii_digit())
        {
            return format!(
                "error[{}]: compiler diagnostic queried via `{}`\n  --> src/lib.rs:1:1",
                token, query
            );
        }
    }
    query.to_string()
}

fn build_humanizer_telemetry_json(snapshot: &DiagnosticSnapshot) -> String {
    let mut obj = Map::new();
    if let Some(ref gov) = snapshot.governor_telemetry {
        if let Some(t) = gov.thermal_c {
            obj.insert("thermal_c".to_string(), json!(t));
        }
        if let Some(psi) = gov.mem_psi_pct {
            obj.insert("mem_pressure_pct".to_string(), json!(psi));
        }
        if let Some(scale) = gov.npu_freq_scale {
            obj.insert("npu_freq_scale".to_string(), json!(scale));
        }
        if let Some(risk) = gov.throttle_risk_prob {
            obj.insert("pred_fail_prob".to_string(), json!(risk));
        }
        if let Some(dg) = gov.damping_gain {
            obj.insert("damping_gain".to_string(), json!(dg));
        }
        if let (Some(lo), Some(hi)) = (gov.deadband_lower, gov.deadband_upper) {
            obj.insert("hyst_lower_deadband".to_string(), json!(lo));
            obj.insert("hyst_upper_deadband".to_string(), json!(hi));
        }
        if let Some(pre) = gov.preemptive_triggered {
            obj.insert("thermal_throttling".to_string(), json!(pre));
        }
        if let Some(ref regime) = gov.action_regime_label {
            obj.insert("governor_profile".to_string(), json!(regime));
        }
    }
    if let Some(ref ring) = snapshot.ring_metrics {
        if let Some(lat_us) = ring.latency_us {
            obj.insert("p99_latency_ms".to_string(), json!(lat_us / 1000.0));
        }
    }
    if obj.is_empty() {
        return String::new();
    }
    Value::Object(obj).to_string()
}

// ============================================================================
// Slash Command Helpers (/ponytail, /unslop, /goldfish, /reach, /claude chat)
// ============================================================================

/// Render a formatted conversational report for CLI stdout.
pub fn format_diagnostic_reply_text(reply: &DiagnosticReply) -> String {
    let mut out = String::new();
    out.push_str(&format!("[{}] {}\n", reply.intent.as_str(), reply.headline));
    out.push_str(&format!("{}\n", reply.conversational_summary));
    if !reply.telemetry_narrative.is_empty()
        && !reply
            .telemetry_narrative
            .contains("Telemetry stream is currently idle")
    {
        out.push_str(&format!("Telemetry: {}\n", reply.telemetry_narrative));
    }
    if !reply.alerts.is_empty() {
        out.push_str("Alerts:\n");
        for a in &reply.alerts {
            out.push_str(&format!("  - {}\n", a));
        }
    }
    if !reply.suggested_commands.is_empty() {
        out.push_str("Next actions:\n");
        for cmd in &reply.suggested_commands {
            out.push_str(&format!("  $ {}\n", cmd));
        }
    }
    out
}

/// Interactive stdin/stdout conversational loop for `hgb claude chat`.
pub async fn run_conversational_chat_loop(
    control_url: &str,
    workspace_root: &Path,
) -> io::Result<()> {
    let bridge = ClaudeCodeDiagnosticBridge::new(control_url);
    let mut session = ConversationalDiagnosticSession::new(bridge, workspace_root);

    let mut stdout = io::stdout();
    writeln!(
        stdout,
        "Hagibis Claude Code Conversational Diagnostics (control-plane: {})",
        control_url
    )?;
    writeln!(
        stdout,
        "Ask natural-language questions (e.g. \"why is NPU throttling?\", \"check wasm kernel build\")."
    )?;
    writeln!(
        stdout,
        "Commands: /setup | /refresh | /profile <conversational|concise|executive> | /exit"
    )?;
    stdout.flush()?;

    let stdin = io::stdin();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut line = String::new();

    loop {
        write!(stdout, "claude-diag> ")?;
        stdout.flush()?;
        line.clear();
        let bytes = reader.read_line(&mut line)?;
        if bytes == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "/exit" | "/quit" | "exit" | "quit" => break,
            "/setup" => {
                let cfg = ClaudeCodeSetupConfig {
                    control_url: control_url.to_string(),
                    ..ClaudeCodeSetupConfig::default()
                };
                match ClaudeCodeSetupEngine::setup_workspace(workspace_root, &cfg) {
                    Ok(rep) => {
                        writeln!(
                            stdout,
                            "Configured Claude Code workspace: {}, {}, {}",
                            rep.mcp_json_path.display(),
                            rep.settings_json_path.display(),
                            rep.claude_md_path.display()
                        )?;
                    }
                    Err(e) => writeln!(stdout, "Setup error: {}", e)?,
                }
                stdout.flush()?;
                continue;
            }
            "/refresh" => {
                let reply = session.ask("system health overview").await;
                write!(stdout, "{}", format_diagnostic_reply_text(&reply))?;
                stdout.flush()?;
                continue;
            }
            s if s.starts_with("/profile") => {
                let arg = trimmed.strip_prefix("/profile").unwrap_or("").trim();
                let profile = HumanToneProfile::from_str_loose(arg);
                session.set_profile(profile);
                writeln!(stdout, "Tone profile set to {:?}.", profile)?;
                stdout.flush()?;
                continue;
            }
            _ => {}
        }

        let reply = session.ask(trimmed).await;
        write!(stdout, "{}", format_diagnostic_reply_text(&reply))?;
        stdout.flush()?;
    }

    Ok(())
}

/// Probe TCP socket reachability and return handshake latency in microseconds.
pub async fn probe_tcp_latency_us(addr: &str, timeout_ms: u64) -> Option<u128> {
    let clean = addr
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    if clean.is_empty() {
        return None;
    }
    let start = Instant::now();
    match tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(&clean)).await {
        Ok(Ok(_stream)) => Some(start.elapsed().as_micros()),
        _ => None,
    }
}

/// Execute `/ponytail` live visual PWA + Playwright + Canary verification summary.
pub async fn translate_ponytail_status(
    bridge: &ClaudeCodeDiagnosticBridge,
    workspace_root: &Path,
    target_arg: &str,
    profile: HumanToneProfile,
) -> String {
    let humanizer = HagibisHumanizer::default();
    let trimmed = target_arg.trim();

    let pw_payload = json!({
        "url": if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed.to_string()
        } else {
            format!("{}/cockpit", bridge.control_url())
        },
        "html": if trimmed.starts_with('<') {
            trimmed.to_string()
        } else {
            "<html><body><main><h1>Hagibis Cockpit</h1><button aria-label=\"Run\">Run</button></main></body></html>".to_string()
        },
        "auto_heal": true
    });
    let (cockpit_res, canary_res, pw_res) = tokio::join!(
        bridge.http_get("/cockpit"),
        bridge.http_get("/api/v1/microvm/canary/status"),
        bridge.http_post("/api/v1/browser/playwright-verify", &pw_payload),
    );

    let mut facts = Vec::new();
    if let Ok(c) = cockpit_res {
        facts.push(format!(
            "PWA `/cockpit` responded HTTP {} ({} bytes).",
            c.status,
            c.body_text.len()
        ));
    } else {
        facts.push(format!(
            "PWA `/cockpit` is offline at `{}`.",
            bridge.control_url()
        ));
    }

    if let Ok(pw) = pw_res {
        if let Some(j) = pw.json {
            let avail = j
                .get("browser_available")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let healed = j
                .pointer("/html_audit_and_heal/was_healed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            facts.push(format!(
                "Playwright visual agent probe finished (headless browser available: `{}`, HTML auto-healed: `{}`).",
                avail, healed
            ));
        }
    }

    if let Ok(can) = canary_res {
        if let Some(j) = can.json {
            let st = j.get("status").and_then(|v| v.as_str()).unwrap_or("unknown");
            let rb = j.get("rollback_count").and_then(|v| v.as_u64()).unwrap_or(0);
            facts.push(format!(
                "Canary microVM status is `{}` with `{}` rollback(s).",
                st, rb
            ));
        }
    }

    let local = ClaudeCodeDiagnosticBridge::inspect_local_workspace(workspace_root);
    if local.wasm_kernel_artifact.is_none() && local.zig_out_wasm.is_none() {
        facts.push("Local WASM kernel is not built yet (`bash scripts/build-wasm-kernel.sh`).".to_string());
    }

    humanizer
        .humanize_response(&facts.join(" "), profile)
        .humanized_text
}

/// Execute `/unslop` translation on user text or live daemon telemetry.
pub async fn translate_unslop_status(
    bridge: &ClaudeCodeDiagnosticBridge,
    workspace_root: &Path,
    raw_text: &str,
    profile: HumanToneProfile,
) -> String {
    let humanizer = HagibisHumanizer::default();
    let trimmed = raw_text.trim();

    if !trimmed.is_empty() {
        // Prefer live daemon /api/v1/humanizer/format if online, fallback deterministically to local humanizer
        if let Ok(resp) = bridge
            .http_post(
                "/api/v1/humanizer/format",
                &json!({
                    "mode": "response",
                    "profile": profile.as_str(),
                    "text": trimmed,
                }),
            )
            .await
        {
            if (200..300).contains(&resp.status) {
                if let Some(txt) = resp
                    .json
                    .as_ref()
                    .and_then(|j| j.pointer("/result/humanized_text"))
                    .and_then(|v| v.as_str())
                {
                    return txt.to_string();
                }
            }
        }
        return humanizer.humanize_response(trimmed, profile).humanized_text;
    }

    let reply = bridge
        .diagnose("unslop live daemon status", workspace_root, None, profile)
        .await;
    if reply.telemetry_narrative.is_empty()
        || reply
            .telemetry_narrative
            .contains("Telemetry stream is currently idle")
    {
        reply.conversational_summary
    } else {
        humanizer
            .humanize_response(
                &format!("{} {}", reply.conversational_summary, reply.telemetry_narrative),
                profile,
            )
            .humanized_text
    }
}

/// Execute `/goldfish` context headroom & memory-PSI retention status translation.
pub async fn translate_goldfish_status(
    bridge: &ClaudeCodeDiagnosticBridge,
    workspace_root: &Path,
    arg: &str,
    profile: HumanToneProfile,
) -> String {
    let humanizer = HagibisHumanizer::default();
    let snap = bridge.probe_snapshot(workspace_root).await;

    let mut facts = Vec::new();
    if let Some(ref gov) = snap.governor_telemetry {
        let psi = gov.mem_psi_pct.unwrap_or(0.0);
        let prune = gov.context_prune_ratio.unwrap_or(0.0);
        let thermal = gov.thermal_c.unwrap_or(0.0);
        let risk = gov.throttle_risk_prob.unwrap_or(0.0);
        facts.push(format!(
            "Memory PSI is `{:.1}%` at `{:.1}°C` with context prune ratio `{:.0}%` and throttle risk `{:.0}%`.",
            psi,
            thermal,
            prune * 100.0,
            risk * 100.0
        ));
        if gov.preemptive_triggered == Some(true) || prune > 0.20 {
            facts.push(
                "Context retention guard is actively shedding stale tool logs; run `/compact` or `/anchor` to preserve critical invariants."
                    .to_string(),
            );
        } else {
            facts.push("Context headroom is healthy with no urgent memory compaction pressure.".to_string());
        }
    } else {
        facts.push(format!(
            "Live memory/governor telemetry at `{}` is offline; local workspace `{}` has `{}` crates indexed.",
            bridge.control_url(),
            workspace_root.display(),
            snap.local_workspace.crates_count
        ));
    }

    if !arg.trim().is_empty() {
        facts.push(format!("Focused query context: `{}`.", arg.trim()));
    }

    humanizer
        .humanize_response(&facts.join(" "), profile)
        .humanized_text
}

/// Execute `/reach` endpoint reachability & Omniroute status translation.
pub async fn translate_reach_status(
    bridge: &ClaudeCodeDiagnosticBridge,
    workspace_root: &Path,
    prompt_arg: &str,
    profile: HumanToneProfile,
) -> String {
    let humanizer = HagibisHumanizer::default();
    let mcp_addr = DEFAULT_CLAUDE_MCP_URL
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("127.0.0.1:8083");

    let (snap, ctrl_lat, mcp_lat, ollama_lat) = tokio::join!(
        bridge.probe_snapshot(workspace_root),
        probe_tcp_latency_us(bridge.control_url(), 400),
        probe_tcp_latency_us(mcp_addr, 400),
        probe_tcp_latency_us("127.0.0.1:11434", 400),
    );

    let mut parts = Vec::new();
    parts.push(format!(
        "Reachability check: control-plane `{}` is {} ({}), MCP SSE `{}` is {}, local Ollama `127.0.0.1:11434` is {}.",
        bridge.control_url(),
        if snap.control_plane_online { "ONLINE" } else { "OFFLINE" },
        ctrl_lat
            .map(|us| format!("{}µs TCP", us))
            .unwrap_or_else(|| "no TCP".to_string()),
        mcp_addr,
        mcp_lat
            .map(|us| format!("ONLINE ({}µs)", us))
            .unwrap_or_else(|| "OFFLINE".to_string()),
        ollama_lat
            .map(|us| format!("ONLINE ({}µs)", us))
            .unwrap_or_else(|| "OFFLINE".to_string()),
    ));

    if let Some(ref ring) = snap.ring_metrics {
        parts.push(format!(
            "SHM ring IPC latency is `{:.2} µs` across `{}` frame(s).",
            ring.latency_us.unwrap_or(0.0),
            ring.processed_frames.unwrap_or(0)
        ));
    }

    if !prompt_arg.trim().is_empty() && snap.control_plane_online {
        if let Ok(resp) = bridge
            .http_post(
                "/api/v1/router/omniroute",
                &json!({ "prompt": prompt_arg.trim() }),
            )
            .await
        {
            if (200..300).contains(&resp.status) {
                if let Some(j) = resp.json {
                    let provider = j
                        .pointer("/decision/selected_provider")
                        .or_else(|| j.pointer("/decision/provider"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("local");
                    let airgap = j
                        .pointer("/decision/privacy_report/airgap_enforced")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    parts.push(format!(
                        "Omniroute selected `{}` (airgap enforced: `{}`).",
                        provider, airgap
                    ));
                }
            }
        }
    }

    humanizer
        .humanize_response(&parts.join(" "), profile)
        .humanized_text
}

// ============================================================================
// Artifact & Telemetry Parsers + Minimal Zero-Dependency HTTP/1.1 Client
// ============================================================================

fn probe_first_existing(workspace_root: &Path, candidates: &[&str]) -> Option<ArtifactProbe> {
    for rel in candidates {
        let p = workspace_root.join(rel);
        if p.is_file() {
            let size_bytes = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            return Some(ArtifactProbe {
                path: rel.to_string(),
                exists: true,
                size_bytes,
            });
        }
    }
    None
}

fn find_zig_out_wasm(workspace_root: &Path) -> Option<ArtifactProbe> {
    let zig_out = workspace_root.join("crates/hgb-wasm-kernel/zig-out");
    if !zig_out.is_dir() {
        return None;
    }
    let files = discover_files_with_extensions(workspace_root, &zig_out, &["wasm"]);
    files.into_iter().next().map(|rel| {
        let full = workspace_root.join(&rel);
        let size_bytes = fs::metadata(&full).map(|m| m.len()).unwrap_or(0);
        ArtifactProbe {
            path: rel,
            exists: true,
            size_bytes,
        }
    })
}

fn parse_ring_metrics(val: &Value) -> RingMetricsTelemetry {
    let shm = val.get("shm_mojo_spsc").unwrap_or(val);
    let mpmc = val.get("mpmc_stats").unwrap_or(val);
    let latency_ns = shm.get("latency_ns").and_then(|v| v.as_u64());
    let latency_us = shm
        .get("latency_us")
        .and_then(|v| v.as_f64())
        .or_else(|| latency_ns.map(|ns| (ns as f64) / 1000.0));
    RingMetricsTelemetry {
        processed_frames: shm.get("processed_frames").and_then(|v| v.as_u64()),
        executed_with_mojo: shm.get("executed_with_mojo").and_then(|v| v.as_bool()),
        latency_ns,
        latency_us,
        write_index: shm.get("write_index").and_then(|v| v.as_u64()),
        read_index: shm.get("read_index").and_then(|v| v.as_u64()),
        mpmc_pushed: mpmc.get("pushed").and_then(|v| v.as_u64()),
        mpmc_popped: mpmc.get("popped").and_then(|v| v.as_u64()),
        mpmc_depth: mpmc.get("depth").and_then(|v| v.as_u64()),
        mpmc_capacity: mpmc.get("capacity").and_then(|v| v.as_u64()),
        full_drops: mpmc.get("full_drops").and_then(|v| v.as_u64()),
    }
}

fn parse_governor_telemetry(endpoint: &str, val: &Value) -> GovernorTelemetry {
    let rl = val.get("rl_decision");
    let nlms = val.get("nlms_npu_decision");
    let pid = val.get("pid_hysteresis");
    let hp = val.get("headroom_policy");

    let pick_f64 = |keys: &[&str]| -> Option<f64> {
        for source in [Some(val), rl, nlms, pid, hp].into_iter().flatten() {
            for k in keys {
                if let Some(n) = source.get(*k).and_then(|v| v.as_f64()) {
                    return Some(n);
                }
            }
        }
        None
    };

    let pick_bool = |keys: &[&str]| -> Option<bool> {
        for source in [Some(val), rl, nlms, pid].into_iter().flatten() {
            for k in keys {
                if let Some(b) = source.get(*k).and_then(|v| v.as_bool()) {
                    return Some(b);
                }
            }
        }
        None
    };

    let pick_str = |keys: &[&str]| -> Option<String> {
        for source in [Some(val), rl, pid, nlms].into_iter().flatten() {
            for k in keys {
                if let Some(s) = source.get(*k).and_then(|v| v.as_str()) {
                    return Some(s.to_string());
                }
            }
        }
        None
    };

    GovernorTelemetry {
        source_endpoint: endpoint.to_string(),
        thermal_c: pick_f64(&["thermal_c", "pred_thermal_next_c", "cpu_pkg_temp_c", "temp_c"]),
        mem_psi_pct: pick_f64(&["mem_psi_pct", "pred_mem_next_pct", "memory_pressure_pct", "mem_pressure_pct"]),
        npu_freq_scale: pick_f64(&["npu_freq_scale", "target_npu_freq_scale"]),
        throttle_risk_prob: pick_f64(&["throttle_risk_prob", "pred_fail_prob"]),
        throttle_lead_ms: pick_f64(&["throttle_lead_ms", "lead_time_ms"]),
        context_prune_ratio: pick_f64(&["target_context_prune_ratio", "target_prune_ratio"]),
        preemptive_triggered: pick_bool(&["preemptive_triggered", "thermal_throttling"]),
        action_regime_label: pick_str(&["action_regime_label", "next_state", "governor_profile"]),
        damping_gain: pick_f64(&["damping_gain"]),
        deadband_lower: pick_f64(&["hyst_lower_deadband"]),
        deadband_upper: pick_f64(&["hyst_upper_deadband"]),
        pred_fail_prob: pick_f64(&["pred_fail_prob", "throttle_risk_prob"]),
        pred_spike_prob: pick_f64(&["pred_spike_prob"]),
        is_mojo_accelerated: pick_bool(&["is_mojo_accelerated"]),
    }
}

fn parse_component_abi(val: &Value) -> ComponentAbiTelemetry {
    let arena = val.get("arena_header");
    let to_str_vec = |key: &str| -> Vec<String> {
        val.get(key)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    ComponentAbiTelemetry {
        wit_package: val
            .get("wit_package")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        wit_interfaces: to_str_vec("wit_interfaces"),
        wit_world_exports: to_str_vec("wit_world_exports"),
        mojo_component_abi_loaded: val
            .get("mojo_component_abi_loaded")
            .and_then(|v| v.as_bool()),
        mojo_lib_path: val
            .get("mojo_lib_path")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        bump_cursor: arena.and_then(|a| a.get("bump_cursor")).and_then(|v| v.as_u64()),
        arena_bytes: arena.and_then(|a| a.get("arena_bytes")).and_then(|v| v.as_u64()),
        generation_epoch: arena
            .and_then(|a| a.get("generation_epoch"))
            .and_then(|v| v.as_u64()),
    }
}

fn parse_canary_status(val: &Value) -> CanaryTelemetry {
    CanaryTelemetry {
        status: val.get("status").and_then(|v| v.as_str()).map(str::to_string),
        active_sha256: val
            .get("active_sha256")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        last_healthy_sha256: val
            .get("last_healthy_sha256")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        failed_sha256: val
            .get("failed_sha256")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        symlinks_intact: val.get("symlinks_intact").and_then(|v| v.as_bool()),
        deploy_count: val.get("deploy_count").and_then(|v| v.as_u64()),
        rollback_count: val.get("rollback_count").and_then(|v| v.as_u64()),
        last_rollback_reason: val
            .get("last_rollback_reason")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        last_boot_duration_ms: val.get("last_boot_duration_ms").and_then(|v| v.as_u64()),
    }
}

fn parse_http_base_url(base_url: &str) -> Result<(String, u16, String), String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let without_scheme = if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else if trimmed.starts_with("https://") {
        return Err("HTTPS URLs are not supported over raw loopback TCP client; use http://".to_string());
    } else {
        trimmed
    };

    let (authority, base_path) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], without_scheme[idx..].to_string()),
        None => (without_scheme, String::new()),
    };

    if authority.is_empty() {
        return Err(format!("Invalid control-plane URL '{}'", base_url));
    }

    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| format!("Malformed IPv6 authority in '{}'", base_url))?;
        let h = &rest[..close];
        let p_str = rest[close + 1..].strip_prefix(':').unwrap_or("80");
        let p = p_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port in '{}'", base_url))?;
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port in '{}'", base_url))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), 80)
    };

    Ok((host, port, base_path))
}

async fn http_request_json(
    base_url: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    timeout_dur: Duration,
) -> Result<HttpJsonResponse, String> {
    let (host, port, base_path) = parse_http_base_url(base_url)?;
    let full_path = if path.starts_with('/') {
        format!("{}{}", base_path, path)
    } else {
        format!("{}/{}", base_path, path)
    };

    let connect_addr = format!("{}:{}", host, port);
    let mut stream = tokio::time::timeout(timeout_dur, TcpStream::connect(&connect_addr))
        .await
        .map_err(|_| format!("HTTP connect timeout after {:?} to {}", timeout_dur, connect_addr))?
        .map_err(|e| format!("TCP connect failed to {}: {}", connect_addr, e))?;

    let body_bytes = match body {
        Some(v) => serde_json::to_vec(v).map_err(|e| format!("JSON encode error: {}", e))?,
        None => Vec::new(),
    };

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}:{}\r\nAccept: application/json\r\nConnection: close\r\n",
        method, full_path, host, port
    );
    if !body_bytes.is_empty() || method == "POST" {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");

    tokio::time::timeout(timeout_dur, async {
        stream.write_all(req.as_bytes()).await?;
        if !body_bytes.is_empty() {
            stream.write_all(&body_bytes).await?;
        }
        stream.flush().await
    })
    .await
    .map_err(|_| format!("HTTP write timeout to {}", connect_addr))?
    .map_err(|e| format!("HTTP write error to {}: {}", connect_addr, e))?;

    let raw = tokio::time::timeout(timeout_dur, read_http_response(&mut stream))
        .await
        .map_err(|_| format!("HTTP read timeout from {}", connect_addr))?
        .map_err(|e| format!("HTTP read error from {}: {}", connect_addr, e))?;

    parse_http_response(&raw)
}

async fn read_http_response(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut expected_len: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);

        if header_end.is_none() {
            if let Some(pos) = find_double_crlf(&buf) {
                header_end = Some(pos);
                let headers_str = String::from_utf8_lossy(&buf[..pos]);
                for line in headers_str.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_ascii_lowercase();
                        if key == "content-length" {
                            expected_len = val.parse::<usize>().ok();
                        } else if key == "transfer-encoding" && val.contains("chunked") {
                            is_chunked = true;
                        }
                    }
                }
            }
        }

        if let Some(hend) = header_end {
            let body_start = hend + 4;
            if let Some(len) = expected_len {
                if buf.len() >= body_start + len {
                    break;
                }
            } else if is_chunked && decode_chunked(&buf[body_start..]).is_some() {
                break;
            }
        }
    }

    Ok(buf)
}

fn find_double_crlf(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rel_crlf = body[pos..].windows(2).position(|w| w == b"\r\n")?;
        let size_str = std::str::from_utf8(&body[pos..pos + rel_crlf]).ok()?;
        let hex_part = size_str.split(';').next()?.trim();
        let size = usize::from_str_radix(hex_part, 16).ok()?;
        pos += rel_crlf + 2;
        if size == 0 {
            if body.len() >= pos + 2 {
                return Some(out);
            }
            return None;
        }
        if body.len() < pos + size + 2 {
            return None;
        }
        out.extend_from_slice(&body[pos..pos + size]);
        pos += size + 2;
    }
}

fn parse_http_response(raw: &[u8]) -> Result<HttpJsonResponse, String> {
    let hend = find_double_crlf(raw)
        .ok_or_else(|| "Malformed HTTP response: missing header terminator".to_string())?;
    let header_str = String::from_utf8_lossy(&raw[..hend]);
    let mut lines = header_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "Malformed HTTP response: empty status line".to_string())?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("Malformed HTTP status line '{}'", status_line))?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_ascii_lowercase();
            if key == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if key == "transfer-encoding" && val.contains("chunked") {
                is_chunked = true;
            }
        }
    }

    let raw_body = &raw[hend + 4..];
    let body_bytes = if is_chunked {
        decode_chunked(raw_body).unwrap_or_else(|| raw_body.to_vec())
    } else if let Some(len) = content_length {
        raw_body[..len.min(raw_body.len())].to_vec()
    } else {
        raw_body.to_vec()
    };

    let body_text = String::from_utf8_lossy(&body_bytes).to_string();
    let json = serde_json::from_str::<Value>(&body_text).ok();

    Ok(HttpJsonResponse {
        status,
        body_text,
        json,
    })
}
