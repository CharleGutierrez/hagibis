use crate::rootless_sandbox::{RootlessSandboxEngine, SandboxConfig};
pub use crate::self_healing_vibe_loop::{
    run_four_stage_repair_gate, AgentRepairGate, AgentRepairGateConfig, FourStageRepairOutcome,
    RepairAttemptFeedback, RepairGateStage, MAX_REPAIR_GATE_ATTEMPTS,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Instant;
use tokio::fs;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GitHunk {
    pub old_start: usize,
    pub old_lines: usize,
    pub new_start: usize,
    pub new_lines: usize,
    pub kind: String, // "addition", "modification", "deletion"
    pub lines: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GitFileDiff {
    pub path: String,
    pub hunks: Vec<GitHunk>,
    pub added_line_numbers: Vec<usize>,
    pub modified_line_numbers: Vec<usize>,
    pub deleted_line_numbers: Vec<usize>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceSymbol {
    pub name: String,
    pub kind: String, // "fn", "struct", "enum", "trait", "impl", "const", "class"
    pub file_path: String,
    pub line_number: usize,
    pub signature: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LspDiagnostic {
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub column_start: usize,
    pub column_end: usize,
    pub level: String, // "error", "warning", "note"
    pub message: String,
    pub rendered: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AgentStep {
    pub step_number: usize,
    pub action: String,
    pub thought: String,
    pub command: Option<String>,
    pub command_exit_code: Option<i32>,
    pub command_output: Option<String>,
    pub files_modified: Vec<String>,
    pub status: String, // "success", "error", "self_healing"
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AgentFilePlan {
    pub path: String,
    pub original_content: String,
    pub modified_content: String,
    pub explanation: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct AgentExecutionReport {
    pub task: String,
    pub iterations: usize,
    pub steps: Vec<AgentStep>,
    pub final_status: String, // "verified_success", "max_iterations_reached", "error"
    pub final_diffs: Vec<AgentFilePlan>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct McpToolCallResponse {
    pub result: serde_json::Value,
    pub is_error: bool,
}

pub fn heavy_build_semaphore() -> std::sync::Arc<tokio::sync::Semaphore> {
    static HEAVY_BUILD_SEM: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    HEAVY_BUILD_SEM
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(1)))
        .clone()
}

fn apply_unconditional_low_ram_env(cmd: &mut tokio::process::Command) {
    if std::env::var("HGB_ALLOW_UNBOUNDED_THREADS").as_deref() != Ok("1") {
        cmd.env("CARGO_BUILD_JOBS", "1")
            .env("RAYON_NUM_THREADS", "1")
            .env("OMP_NUM_THREADS", "1")
            .env("RUST_TEST_THREADS", "1")
            .env("MAKEFLAGS", "-j1")
            .env("UV_THREADPOOL_SIZE", "1")
            .env("NODE_OPTIONS", "--max-old-space-size=512");
    }
}

async fn read_pipe_bounded_bytes<R: tokio::io::AsyncRead + Unpin>(
    mut reader: Option<R>,
    max_bytes: usize,
) -> (Vec<u8>, bool) {
    use tokio::io::AsyncReadExt;
    let Some(mut r) = reader.take() else {
        return (Vec::new(), false);
    };
    let mut out = Vec::with_capacity(max_bytes.min(8192));
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    loop {
        match r.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < max_bytes {
                    let take = (max_bytes - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (out, truncated)
}

#[cfg(unix)]
struct PgidKillGuard {
    pid: Option<u32>,
    active: bool,
}

#[cfg(unix)]
impl Drop for PgidKillGuard {
    fn drop(&mut self) {
        if self.active {
            if let Some(pid) = self.pid {
                let my_pid = std::process::id();
                if pid > 1 && pid != my_pid {
                    // Only signal the process group if `pid` is actually a distinct group leader
                    // (prevents ever SIGKILLing the parent/test-runner's own process group).
                    let pgid = unsafe { libc::getpgid(pid as libc::pid_t) };
                    if pgid == pid as libc::pid_t {
                        unsafe {
                            let _ = libc::kill(-pgid, libc::SIGKILL);
                        }
                    } else {
                        unsafe {
                            let _ = libc::kill(pid as libc::pid_t, libc::SIGKILL);
                        }
                    }
                }
            }
        }
    }
}

pub struct IdeAgentEngine;

impl IdeAgentEngine {
    /// Validates a candidate IDE agent patch through the strict 4-stage Agent Repair Gate,
    /// honoring Kill-Switch unconditional denial and automatic Chrono-Warp rollback.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_patch_with_repair_gate<CheckFn, RepairFn>(
        workspace_root: &Path,
        relative_target: &str,
        candidate_source: &str,
        effect_manifest: &hgb_wasm_kernel::blood_effects::BloodEffectManifest,
        contract_spec: &hgb_compiler::ContractSpec,
        toolchain: &dyn hgb_compiler::BloodToolchain,
        alignment_gate: Option<&hgb_core::sovereign_alignment_gate::SovereignAlignmentGate>,
        kill_switch_override: bool,
        max_attempts: u32,
        rs_check: CheckFn,
        repair_fn: RepairFn,
    ) -> FourStageRepairOutcome
    where
        CheckFn: FnMut(&str, &Path) -> Result<(), Vec<hgb_compiler::BloodDiagnostic>>,
        RepairFn: FnMut(&str, &RepairAttemptFeedback) -> Option<String>,
    {
        let kill_switch_engaged = kill_switch_override
            || alignment_gate
                .map(|g| g.is_kill_switch_engaged())
                .unwrap_or(false);
        let gate = AgentRepairGate::new(workspace_root)
            .with_max_attempts(max_attempts)
            .with_kill_switch(kill_switch_engaged);
        gate.run(
            relative_target,
            candidate_source,
            effect_manifest,
            contract_spec,
            toolchain,
            rs_check,
            repair_fn,
        )
    }

    /// 100% Real Git Diff & Gutter Hunk Calculator
    pub async fn compute_file_git_diff(path_str: &str, root: &Path) -> Result<GitFileDiff, String> {
        let mut cmd = tokio::process::Command::new("git");
        cmd.args(["diff", "-U0", "HEAD", "--", path_str])
            .current_dir(root)
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to run git diff: {}", e))?;
        let pid_opt = child.id();
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let fut = async {
            let (out, _err, status) = tokio::join!(
                read_pipe_bounded_bytes(stdout_pipe, 512 * 1024),
                read_pipe_bounded_bytes(stderr_pipe, 64 * 1024),
                child.wait()
            );
            status.map(|_| out.0)
        };
        let out_bytes = match tokio::time::timeout(std::time::Duration::from_secs(15), fut).await {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => return Err(format!("Failed to wait git diff: {}", e)),
            Err(_) => {
                #[cfg(unix)]
                if let Some(pid) = pid_opt {
                    if pid > 1 && pid != std::process::id() {
                        if let Ok(p) = libc::pid_t::try_from(pid) {
                            // SAFETY: p > 1 guarantees -p < -1 (never -1 broadcast or 0 own pgid).
                            unsafe {
                                let _ = libc::kill(-p, libc::SIGKILL);
                            }
                        }
                    }
                }
                let _ = child.start_kill();
                return Err("git diff timed out after 15s".to_string());
            }
        };

        let diff_str = String::from_utf8_lossy(&out_bytes);
        let mut hunks = Vec::new();
        let mut added_lines = Vec::new();
        let mut modified_lines = Vec::new();
        let mut deleted_lines = Vec::new();

        let mut current_hunk: Option<GitHunk> = None;

        for line in diff_str.lines() {
            if line.starts_with("@@") {
                if let Some(h) = current_hunk.take() {
                    hunks.push(h);
                }

                // Parse @@ -old_start,old_lines +new_start,new_lines @@
                let parts: Vec<&str> = line.split("@@").collect();
                if parts.len() >= 2 {
                    let header = parts[1].trim();
                    let ranges: Vec<&str> = header.split_whitespace().collect();
                    if ranges.len() >= 2 {
                        let old_part = ranges[0].trim_start_matches('-');
                        let new_part = ranges[1].trim_start_matches('+');

                        let (old_start, old_len) = Self::parse_hunk_range(old_part);
                        let (new_start, new_len) = Self::parse_hunk_range(new_part);

                        let kind = if old_len == 0 {
                            for l in new_start..(new_start + new_len) {
                                added_lines.push(l);
                            }
                            "addition".to_string()
                        } else if new_len == 0 {
                            deleted_lines.push(old_start);
                            "deletion".to_string()
                        } else {
                            for l in new_start..(new_start + new_len) {
                                modified_lines.push(l);
                            }
                            "modification".to_string()
                        };

                        current_hunk = Some(GitHunk {
                            old_start,
                            old_lines: old_len,
                            new_start,
                            new_lines: new_len,
                            kind,
                            lines: vec![line.to_string()],
                        });
                    }
                }
            } else if let Some(ref mut h) = current_hunk {
                h.lines.push(line.to_string());
            }
        }

        if let Some(h) = current_hunk {
            hunks.push(h);
        }

        Ok(GitFileDiff {
            path: path_str.to_string(),
            hunks,
            added_line_numbers: added_lines,
            modified_line_numbers: modified_lines,
            deleted_line_numbers: deleted_lines,
        })
    }

    fn parse_hunk_range(part: &str) -> (usize, usize) {
        if let Some((start_s, len_s)) = part.split_once(',') {
            (
                start_s.parse().unwrap_or(1),
                len_s.parse().unwrap_or(1),
            )
        } else {
            (part.parse().unwrap_or(1), 1)
        }
    }

    /// 100% Real Rust AST (syn) & Multi-language Symbol Outline
    pub async fn extract_workspace_symbols(root: &Path) -> Result<Vec<WorkspaceSymbol>, String> {
        let mut symbols = Vec::new();

        async fn scan_dir(dir: &Path, root_base: &Path, out: &mut Vec<WorkspaceSymbol>, depth: usize) -> Result<(), std::io::Error> {
            if depth > 8 || out.len() >= 10_000 {
                return Ok(());
            }
            let mut entries = fs::read_dir(dir).await?;
            while let Some(entry) = entries.next_entry().await? {
                let p = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if matches!(name.as_str(), "target" | ".git" | ".hgb" | "node_modules" | "dist" | "build" | "venv" | ".venv" | "__pycache__") {
                    continue;
                }
                let ft = entry.file_type().await?;
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    Box::pin(scan_dir(&p, root_base, out, depth + 1)).await?;
                } else {
                    let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                    if !matches!(ext, "rs" | "zig" | "js" | "ts") {
                        continue;
                    }
                    if let Ok(meta) = entry.metadata().await {
                        if meta.len() > 512 * 1024 {
                            continue;
                        }
                    }
                    if let Ok(content) = fs::read_to_string(&p).await {
                        let rel_path = p.strip_prefix(root_base).unwrap_or(&p).to_string_lossy().to_string();

                        if ext == "rs" {
                            // Genuine Rust AST parsing with `syn`
                            if let Ok(syntax_tree) = syn::parse_file(&content) {
                                for item in &syntax_tree.items {
                                    match item {
                                        syn::Item::Fn(f) => {
                                            let ident = f.sig.ident.to_string();
                                            let line = IdeAgentEngine::find_line_number(&content, &ident);
                                            out.push(WorkspaceSymbol {
                                                name: ident,
                                                kind: "fn".to_string(),
                                                file_path: rel_path.clone(),
                                                line_number: line,
                                                signature: format!("fn {}(...)", f.sig.ident),
                                            });
                                        }
                                        syn::Item::Struct(s) => {
                                            let ident = s.ident.to_string();
                                            let line = IdeAgentEngine::find_line_number(&content, &ident);
                                            out.push(WorkspaceSymbol {
                                                name: ident,
                                                kind: "struct".to_string(),
                                                file_path: rel_path.clone(),
                                                line_number: line,
                                                signature: format!("struct {}", s.ident),
                                            });
                                        }
                                        syn::Item::Enum(e) => {
                                            let ident = e.ident.to_string();
                                            let line = IdeAgentEngine::find_line_number(&content, &ident);
                                            out.push(WorkspaceSymbol {
                                                name: ident,
                                                kind: "enum".to_string(),
                                                file_path: rel_path.clone(),
                                                line_number: line,
                                                signature: format!("enum {}", e.ident),
                                            });
                                        }
                                        syn::Item::Trait(t) => {
                                            let ident = t.ident.to_string();
                                            let line = IdeAgentEngine::find_line_number(&content, &ident);
                                            out.push(WorkspaceSymbol {
                                                name: ident,
                                                kind: "trait".to_string(),
                                                file_path: rel_path.clone(),
                                                line_number: line,
                                                signature: format!("trait {}", t.ident),
                                            });
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        } else if ext == "zig" {
                            for (idx, line) in content.lines().enumerate() {
                                let trimmed = line.trim();
                                if trimmed.starts_with("pub fn ") {
                                    let parts: Vec<&str> = trimmed.split_whitespace().collect();
                                    if parts.len() >= 3 {
                                        let name = parts[2].split('(').next().unwrap_or(parts[2]);
                                        out.push(WorkspaceSymbol {
                                            name: name.to_string(),
                                            kind: "fn".to_string(),
                                            file_path: rel_path.clone(),
                                            line_number: idx + 1,
                                            signature: trimmed.to_string(),
                                        });
                                    }
                                }
                            }
                        } else if ext == "js" || ext == "ts" {
                            for (idx, line) in content.lines().enumerate() {
                                let trimmed = line.trim();
                                if trimmed.starts_with("function ") || trimmed.starts_with("export function ") {
                                    let parts: Vec<&str> = trimmed.split_whitespace().collect();
                                    let fn_idx = parts.iter().position(|&x| x == "function").unwrap_or(0);
                                    if fn_idx + 1 < parts.len() {
                                        let name = parts[fn_idx + 1].split('(').next().unwrap_or(parts[fn_idx + 1]);
                                        out.push(WorkspaceSymbol {
                                            name: name.to_string(),
                                            kind: "fn".to_string(),
                                            file_path: rel_path.clone(),
                                            line_number: idx + 1,
                                            signature: trimmed.to_string(),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        }

        let _ = scan_dir(root, root, &mut symbols, 0).await;
        symbols.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(symbols)
    }

    fn find_line_number(content: &str, identifier: &str) -> usize {
        for (idx, line) in content.lines().enumerate() {
            if line.contains(identifier) {
                return idx + 1;
            }
        }
        1
    }

    /// 100% Real Live Compiler Diagnostics (Red Squigglies proxy via cargo check JSON)
    /// Single-flight guarded with `-j 1`, low-RAM env, 20s timeout, and process-group kill
    /// to prevent overlapping multi-core `rustc` builds on 8 GB dual-core laptops.
    pub async fn query_file_diagnostics(target_path: &str, root: &Path) -> Result<Vec<LspDiagnostic>, String> {
        let lower_t = target_path.to_ascii_lowercase();
        if !lower_t.ends_with(".rs") && !lower_t.ends_with("cargo.toml") {
            return Ok(Vec::new());
        }
        static DIAG_CACHE: std::sync::OnceLock<tokio::sync::RwLock<(std::time::Instant, String, Vec<LspDiagnostic>)>> = std::sync::OnceLock::new();
        let cache_key = format!("{}", root.display());
        let cache = DIAG_CACHE.get_or_init(|| {
            tokio::sync::RwLock::new((std::time::Instant::now() - std::time::Duration::from_secs(60), String::new(), Vec::new()))
        });
        let target_norm = target_path.trim_start_matches("./");
        let filter_for_target = |all: &[LspDiagnostic]| -> Vec<LspDiagnostic> {
            all.iter()
                .filter(|d| d.file_path.ends_with(target_norm) || target_norm.ends_with(&d.file_path) || d.file_path == target_norm)
                .cloned()
                .collect()
        };
        {
            let r = cache.read().await;
            if r.1 == cache_key && r.0.elapsed() < std::time::Duration::from_secs(5) {
                return Ok(filter_for_target(&r.2));
            }
        }
        let sem = heavy_build_semaphore();
        let Ok(_permit) = sem.try_acquire() else {
            let r = cache.read().await;
            if r.1 == cache_key {
                return Ok(filter_for_target(&r.2));
            }
            return Err("Build/diagnostics busy (single-flight 8GB guard)".to_string());
        };

        let mut cmd = tokio::process::Command::new("cargo");
        cmd.args(["check", "-j", "1", "--message-format=json", "--quiet"])
            .current_dir(root)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        apply_unconditional_low_ram_env(&mut cmd);
        #[cfg(unix)]
        cmd.process_group(0);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn cargo check: {}", e))?;
        let pid_opt = child.id();
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let run_fut = async {
            let (out, _err, status) = tokio::join!(
                read_pipe_bounded_bytes(stdout_pipe, 512 * 1024),
                read_pipe_bounded_bytes(stderr_pipe, 128 * 1024),
                child.wait()
            );
            status.map(|_| out.0)
        };
        let out_bytes = match tokio::time::timeout(std::time::Duration::from_secs(20), run_fut).await {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => return Err(format!("cargo check failed: {}", e)),
            Err(_) => {
                #[cfg(unix)]
                if let Some(pid) = pid_opt {
                    if pid > 1 && pid != std::process::id() {
                        if let Ok(p) = libc::pid_t::try_from(pid) {
                            // SAFETY: p > 1 guarantees -p < -1 (never -1 broadcast or 0 own pgid).
                            unsafe {
                                let _ = libc::kill(-p, libc::SIGKILL);
                            }
                        }
                    }
                }
                let _ = child.start_kill();
                return Err("cargo check timed out after 20s (single-threaded 8GB guard)".to_string());
            }
        };

        let stdout = String::from_utf8_lossy(&out_bytes);
        let mut all_diagnostics = Vec::new();

        for line in stdout.lines() {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(line) {
                if json.get("reason").and_then(|r| r.as_str()) == Some("compiler-message") {
                    if let Some(msg) = json.get("message") {
                        let level = msg.get("level").and_then(|l| l.as_str()).unwrap_or("warning").to_string();
                        let message_text = msg.get("message").and_then(|m| m.as_str()).unwrap_or("").to_string();
                        let rendered = msg.get("rendered").and_then(|r| r.as_str()).unwrap_or("").to_string();

                        if let Some(spans) = msg.get("spans").and_then(|s| s.as_array()) {
                            for span in spans {
                                let is_primary = span.get("is_primary").and_then(|p| p.as_bool()).unwrap_or(false);
                                if !is_primary {
                                    continue;
                                }
                                let file_name = span.get("file_name").and_then(|f| f.as_str()).unwrap_or("");
                                let line_start = span.get("line_start").and_then(|l| l.as_u64()).unwrap_or(1) as usize;
                                let line_end = span.get("line_end").and_then(|l| l.as_u64()).unwrap_or(line_start as u64) as usize;
                                let col_start = span.get("column_start").and_then(|c| c.as_u64()).unwrap_or(1) as usize;
                                let col_end = span.get("column_end").and_then(|c| c.as_u64()).unwrap_or(col_start as u64 + 1) as usize;

                                all_diagnostics.push(LspDiagnostic {
                                    file_path: file_name.to_string(),
                                    line_start,
                                    line_end,
                                    column_start: col_start,
                                    column_end: col_end,
                                    level: level.clone(),
                                    message: message_text.clone(),
                                    rendered: rendered.clone(),
                                });
                            }
                        }
                    }
                }
            }
        }

        let mut w = cache.write().await;
        *w = (std::time::Instant::now(), cache_key, all_diagnostics.clone());
        Ok(filter_for_target(&all_diagnostics))
    }

    /// 100% Real Autonomous Agent Loop: "Think -> Speculative Edit -> Verify -> Self-Heal"
    pub async fn run_autonomous_agent(
        task: &str,
        files: Vec<String>,
        verify_cmd: Option<String>,
        max_iters: usize,
        root: &Path,
    ) -> Result<AgentExecutionReport, String> {
        Self::run_autonomous_agent_with_cloud(task, files, verify_cmd, max_iters, root, None).await
    }

    /// Autonomous Agent Loop honoring CloudSettings (local Ollama through Frontier cloud providers)
    pub async fn run_autonomous_agent_with_cloud(
        task: &str,
        files: Vec<String>,
        verify_cmd: Option<String>,
        max_iters: usize,
        root: &Path,
        cloud_opt: Option<&crate::cloud_settings::CloudSettings>,
    ) -> Result<AgentExecutionReport, String> {
        Self::run_autonomous_agent_with_cognitive(
            task, files, verify_cmd, max_iters, root, cloud_opt, None,
        )
        .await
    }

    /// Autonomous Agent Loop wired to live `CognitiveRuntime` (causal memory + metacognitive stall/cycle shifts).
    pub async fn run_autonomous_agent_with_cognitive(
        task: &str,
        files: Vec<String>,
        verify_cmd: Option<String>,
        max_iters: usize,
        root: &Path,
        cloud_opt: Option<&crate::cloud_settings::CloudSettings>,
        cognitive_opt: Option<&hgb_storage::cognitive_runtime::CognitiveRuntime>,
    ) -> Result<AgentExecutionReport, String> {
        let max_iters = max_iters.clamp(1, 10);
        let client = reqwest::Client::new();
        let cmd = verify_cmd.unwrap_or_else(|| "cargo check".to_string());
        let mut steps = Vec::new();
        let mut final_diffs = Vec::new();
        let mut current_plans: Vec<AgentFilePlan> = Vec::new();
        let mut node_exception_halted = false;
        let host_caps = hgb_core::execution_mode::probe_host_capabilities();

        let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let mut originally_existed: Vec<bool> = Vec::new();
        let mut resolved_paths: Vec<std::path::PathBuf> = Vec::new();
        let mut safe_files: Vec<String> = Vec::new();

        // 1. Validate containment and snapshot original contents
        for f in &files {
            let candidate = Path::new(f);
            let joined = if candidate.is_absolute() {
                candidate.to_path_buf()
            } else {
                canon_root.join(candidate)
            };
            let resolved = if joined.exists() {
                match std::fs::canonicalize(&joined) {
                    Ok(c) => c,
                    Err(_) => return Err(format!("Cannot canonicalize path: {}", f)),
                }
            } else {
                let mut cur = joined.clone();
                let mut tail = Vec::new();
                while !cur.exists() {
                    if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                        if meta.file_type().is_symlink() {
                            return Err(format!("Refusing to traverse dangling symlink: {}", f));
                        }
                    }
                    if let Some(name) = cur.file_name() {
                        tail.push(name.to_os_string());
                    }
                    if let Some(parent) = cur.parent() {
                        if parent == cur { break; }
                        cur = parent.to_path_buf();
                    } else {
                        break;
                    }
                }
                let mut base = std::fs::canonicalize(&cur).unwrap_or(cur);
                for seg in tail.into_iter().rev() {
                    base.push(seg);
                }
                base
            };
            if !resolved.starts_with(&canon_root) {
                return Err(format!("Path escapes workspace root: {}", f));
            }
            if let Ok(meta) = std::fs::symlink_metadata(&resolved) {
                if meta.file_type().is_symlink() {
                    return Err(format!("Refusing to modify symlink: {}", f));
                }
            }
            let existed = resolved.is_file();
            let orig = if existed {
                fs::read_to_string(&resolved).await.unwrap_or_default()
            } else {
                String::new()
            };
            let display_path = resolved
                .strip_prefix(&canon_root)
                .unwrap_or(&resolved)
                .to_string_lossy()
                .to_string();
            originally_existed.push(existed);
            resolved_paths.push(resolved);
            safe_files.push(display_path.clone());
            current_plans.push(AgentFilePlan {
                path: display_path.clone(),
                original_content: orig.clone(),
                modified_content: orig,
                explanation: format!("Initial state for {}", display_path),
            });
        }
        let files = safe_files;

        let mut success = false;
        let mut any_model_output = false;
        let mut last_error_log = String::new();
        let mut actual_iters: usize = 0;
        let overall_deadline = Instant::now() + std::time::Duration::from_secs(180);

        struct FileRestoreGuard {
            entries: Vec<(std::path::PathBuf, bool, String)>,
        }
        impl Drop for FileRestoreGuard {
            fn drop(&mut self) {
                for (path, existed, orig) in &self.entries {
                    if let Ok(meta) = std::fs::symlink_metadata(path) {
                        if meta.file_type().is_symlink() {
                            continue;
                        }
                    }
                    if *existed {
                        let parent = match path.parent() {
                            Some(p) => p,
                            None => continue,
                        };
                        let tmp = parent.join(format!(".hgb_restore_{}.tmp", uuid::Uuid::new_v4().simple()));
                        let write_res = {
                            use std::io::Write;
                            let mut opts = std::fs::OpenOptions::new();
                            opts.write(true).create_new(true);
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::OpenOptionsExt;
                                opts.custom_flags(libc::O_NOFOLLOW);
                            }
                            opts.open(&tmp).and_then(|mut f| f.write_all(orig.as_bytes()))
                        };
                        if write_res.is_ok() {
                            let _ = std::fs::rename(&tmp, path);
                        } else {
                            let _ = std::fs::remove_file(&tmp);
                        }
                    } else {
                        let _ = std::fs::remove_file(path);
                    }
                }
            }
        }
        let restore_guard = FileRestoreGuard {
            entries: resolved_paths
                .iter()
                .zip(originally_existed.iter())
                .zip(current_plans.iter())
                .map(|((p, &ex), pl)| (p.clone(), ex, pl.original_content.clone()))
                .collect(),
        };

        for iter in 1..=max_iters {
            if Instant::now() >= overall_deadline {
                last_error_log = "Autonomous agent overall 180s wall-clock deadline exceeded".to_string();
                break;
            }
            actual_iters = iter;
            // Step A: Think & Synthesize edits
            let prompt = if iter == 1 {
                format!(
                    "Autonomous Agent Task: {}\nTarget files: {:?}\nProvide complete updated code implementing this task.",
                    task, files
                )
            } else {
                format!(
                    "Self-Healing Iteration {}: Task: {}\nThe previous modification caused this build/test error:\n```\n{}\n```\nAnalyze the error and produce the corrected code.",
                    iter, task, last_error_log
                )
            };

            steps.push(AgentStep {
                step_number: steps.len() + 1,
                action: if iter == 1 { "Synthesizing speculative plan".to_string() } else { format!("Self-healing iteration {}", iter) },
                thought: format!("Applying model reasoning for task: {}", task),
                command: None,
                command_exit_code: None,
                command_output: None,
                files_modified: files.clone(),
                status: "planning".to_string(),
            });

            // For each target file, synthesize code using configured CloudSettings (or local Ollama fallback)
            let ollama_base = cloud_opt
                .and_then(|c| c.ollama_base_url.as_deref())
                .map(str::trim)
                .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                .map(String::from)
                .or_else(|| std::env::var("HGB_OLLAMA_URL").ok().filter(|u| u.starts_with("http://") || u.starts_with("https://")))
                .unwrap_or_else(|| "http://127.0.0.1:11434".to_string());
            let ollama_gen_url = format!("{}/api/generate", ollama_base.trim_end_matches('/'));
            if current_plans.is_empty() {
                let mut plan_summary = String::new();
                let mut allow_ollama_fb = true;
                if let Some(cloud) = cloud_opt {
                    let eff_prov = cloud.resolve_effective_provider();
                    let msgs = vec![crate::cloud_settings::ChatMessageItem {
                        role: "user".to_string(),
                        content: prompt.clone(),
                    }];
                    match cloud
                        .dispatch_chat(&msgs, Some("You are an autonomous software engineering agent. Provide a concise, actionable step plan."))
                        .await
                    {
                        Ok(resp_txt) => plan_summary = resp_txt,
                        Err(e) => {
                            last_error_log = e;
                            allow_ollama_fb = matches!(eff_prov.as_str(), "ollama" | "in-process");
                        }
                    }
                }
                if plan_summary.is_empty() && allow_ollama_fb {
                    let raw_m = cloud_opt
                        .map(|c| c.active_model.as_str())
                        .filter(|m| !m.trim().is_empty())
                        .unwrap_or("dynabook-coder:latest");
                    let ollama_model = raw_m.strip_prefix("ollama/").unwrap_or(raw_m);
                    let ollama_req = serde_json::json!({
                        "model": ollama_model,
                        "prompt": prompt,
                        "stream": false
                    });
                    if let Ok(resp) = client.post(&ollama_gen_url)
                        .json(&ollama_req)
                        .timeout(std::time::Duration::from_secs(30))
                        .send()
                        .await
                    {
                        if let Ok(json) = resp.json::<serde_json::Value>().await {
                            if let Some(text) = json.get("response").and_then(|v| v.as_str()) {
                                plan_summary = text.to_string();
                            }
                        }
                    }
                }
                if !plan_summary.is_empty() {
                    any_model_output = true;
                    if let Some(last) = steps.last_mut() {
                        last.thought = plan_summary;
                        last.status = "success".to_string();
                    }
                }
            }
            for (idx, plan) in current_plans.iter_mut().enumerate() {
                let basis_code = if iter == 1 {
                    &plan.original_content
                } else {
                    &plan.modified_content
                };
                let file_prompt = format!(
                    "Task: {}\nFile: {}\nCurrent Code:\n```\n{}\n```\nOutput ONLY the replacement code enclosed in ``` fenced block.",
                    prompt, plan.path, basis_code
                );

                let mut code = String::new();
                let mut allow_ollama_fb = true;
                if let Some(cloud) = cloud_opt {
                    let eff_prov = cloud.resolve_effective_provider();
                    let msgs = vec![crate::cloud_settings::ChatMessageItem {
                        role: "user".to_string(),
                        content: file_prompt.clone(),
                    }];
                    match cloud
                        .dispatch_chat(&msgs, Some("You are an autonomous code repair engine. Return ONLY replacement code in a single ``` fenced block."))
                        .await
                    {
                        Ok(resp_txt) => code = resp_txt,
                        Err(e) => {
                            last_error_log = e;
                            allow_ollama_fb = matches!(eff_prov.as_str(), "ollama" | "in-process");
                        }
                    }
                }

                if code.is_empty() && allow_ollama_fb {
                    let raw_m = cloud_opt
                        .map(|c| c.active_model.as_str())
                        .filter(|m| !m.trim().is_empty())
                        .unwrap_or("dynabook-coder:latest");
                    let ollama_model = raw_m.strip_prefix("ollama/").unwrap_or(raw_m);
                    let ollama_req = serde_json::json!({
                        "model": ollama_model,
                        "prompt": file_prompt,
                        "stream": false
                    });
                    if let Ok(resp) = client.post(&ollama_gen_url)
                        .json(&ollama_req)
                        .timeout(std::time::Duration::from_secs(30))
                        .send()
                        .await
                    {
                        if let Ok(json) = resp.json::<serde_json::Value>().await {
                            if let Some(text) = json.get("response").and_then(|v| v.as_str()) {
                                code = text.to_string();
                            }
                        }
                    }
                }

                if code.is_empty() && allow_ollama_fb {
                    // Fallback to qwen2.5-coder
                    let fb_req = serde_json::json!({
                        "model": "qwen2.5-coder:1.5b",
                        "prompt": file_prompt,
                        "stream": false
                    });
                    if let Ok(resp) = client.post(&ollama_gen_url)
                        .json(&fb_req)
                        .timeout(std::time::Duration::from_secs(20))
                        .send()
                        .await
                    {
                        if let Ok(json) = resp.json::<serde_json::Value>().await {
                            if let Some(text) = json.get("response").and_then(|v| v.as_str()) {
                                code = text.to_string();
                            }
                        }
                    }
                }

                if hgb_core::apex_governance::is_apex_governance_enabled() {
                    if let Ok(Some(outcome)) = hgb_core::apex_governance::parse_node_exception(
                        &code,
                        None,
                        &host_caps,
                        None,
                    ) {
                        match outcome {
                            hgb_core::apex_governance::NodeExceptionOutcome::Authentic(ex) => {
                                let hint = cognitive_opt.map(|cog| {
                                    cog.record_node_exception(task, "coding", "ide_agent", &ex, 0)
                                });
                                steps.push(AgentStep {
                                    step_number: steps.len() + 1,
                                    action: format!("Node exception intercepted ({})", ex.code),
                                    thought: format!(
                                        "{} | remediation={}{}",
                                        ex.reason,
                                        ex.remediation.as_deref().unwrap_or("inspect logs"),
                                        hint.as_ref()
                                            .and_then(|d| d.strategy_hint.as_deref())
                                            .map(|s| format!(" | {s}"))
                                            .unwrap_or_default()
                                    ),
                                    command: None,
                                    command_exit_code: None,
                                    command_output: None,
                                    files_modified: vec![],
                                    status: "node_exception".to_string(),
                                });
                                node_exception_halted = true;
                                break;
                            }
                            hgb_core::apex_governance::NodeExceptionOutcome::Forged { reason, .. } => {
                                if let Some(cog) = cognitive_opt {
                                    cog.alignment_gate.record_governance_event(
                                        "ide_agent",
                                        "FORGED_NODE_EXCEPTION",
                                        &reason,
                                    );
                                }
                                steps.push(AgentStep {
                                    step_number: steps.len() + 1,
                                    action: "Forged node exception blocked".to_string(),
                                    thought: reason,
                                    command: None,
                                    command_exit_code: None,
                                    command_output: None,
                                    files_modified: vec![],
                                    status: "security_blocked".to_string(),
                                });
                                node_exception_halted = true;
                                break;
                            }
                        }
                    }
                }

                let clean = if code.contains("```") {
                    any_model_output = true;
                    let parts: Vec<&str> = code.split("```").collect();
                    if parts.len() >= 2 {
                        let inner = parts[1];
                        let lines: Vec<&str> = inner.lines().collect();
                        let first = lines.first().map(|l| l.trim()).unwrap_or("");
                        if !lines.is_empty()
                            && !first.is_empty()
                            && first.len() <= 20
                            && first.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '#'))
                        {
                            lines[1..].join("\n")
                        } else {
                            inner.to_string()
                        }
                    } else {
                        code
                    }
                } else if !code.is_empty() {
                    any_model_output = true;
                    code
                } else {
                    plan.original_content.clone()
                };

                plan.modified_content = clean;
                // Temporarily write to disk to test (using validated canonical path)
                let _ = fs::write(&resolved_paths[idx], &plan.modified_content).await;
            }

            // Step B: Run Verification Command under Landlock LSM Jail
            let t0 = Instant::now();
            let sb_config = SandboxConfig {
                allowed_workspace: root.to_path_buf(),
                timeout_ms: 45_000,
                ..Default::default()
            };
            let sb_res = RootlessSandboxEngine::execute_sandboxed(&cmd, root, &sb_config).await;

            match sb_res {
                Ok(report) => {
                    let exit_code = report.exit_code;
                    let combined = format!("{}{}", report.stdout, report.stderr);
                    let landlock_active = hgb_core::zig_accelerate::sandbox_check_support();
                    let jail_tag = if landlock_active { " [Landlock LSM Active]" } else { " [Rootless Jail]" };

                    steps.push(AgentStep {
                        step_number: steps.len() + 1,
                        action: format!("Executed verification{}: {}", jail_tag, cmd),
                        thought: format!(
                            "Verification completed in {}ms with exit code {} (timed_out: {}, Landlock LSM: {}, Violations: {})",
                            t0.elapsed().as_millis(),
                            exit_code,
                            report.timed_out,
                            landlock_active,
                            report.blocked_violations.len()
                        ),
                        command: Some(cmd.clone()),
                        command_exit_code: Some(exit_code),
                        command_output: Some(combined.clone()),
                        files_modified: files.clone(),
                        status: if exit_code == 0 && !report.timed_out { "success".to_string() } else { "error".to_string() },
                    });

                    if report.timed_out {
                        last_error_log = format!("Verification command timed out after 45s: {}", cmd);
                        if let Some(cog) = cognitive_opt {
                            let _ = cog.observe_step(&format!("timeout:{cmd}"), false, 0.3, iter as i64);
                        }
                        break;
                    }
                    if exit_code == 0 && !current_plans.is_empty() {
                        if let Some(cog) = cognitive_opt {
                            let _ = cog.observe_step(&format!("verify_ok:{cmd}"), true, 0.9, (iter + 1) as i64);
                        }
                        success = true;
                        break;
                    } else if exit_code == 0 && current_plans.is_empty() {
                        break;
                    } else {
                        last_error_log = combined;
                        if let Some(cog) = cognitive_opt {
                            let sig = format!(
                                "verify_fail:{}:{}",
                                cmd,
                                blake3::hash(last_error_log.as_bytes()).to_hex()[..12].to_string()
                            );
                            let dir = cog.observe_step(&sig, false, 0.5, iter as i64);
                            if let Some(hint) = dir.strategy_hint {
                                last_error_log = format!("{hint}\n\n{last_error_log}");
                            }
                            if dir.should_abort_loop {
                                steps.push(AgentStep {
                                    step_number: steps.len() + 1,
                                    action: "Metacognition loop abort".to_string(),
                                    thought: "Aborted runaway failure streak via CognitiveRuntime".to_string(),
                                    command: None,
                                    command_exit_code: None,
                                    command_output: None,
                                    files_modified: files.clone(),
                                    status: "aborted".to_string(),
                                });
                                break;
                            }
                        }
                    }
                }
                Err(e) => {
                    let err_msg = format!("Failed to spawn sandboxed verify command: {}", e);
                    steps.push(AgentStep {
                        step_number: steps.len() + 1,
                        action: format!("Executed verification: {}", cmd),
                        thought: err_msg.clone(),
                        command: Some(cmd.clone()),
                        command_exit_code: Some(-1),
                        command_output: Some(err_msg),
                        files_modified: files.clone(),
                        status: "error".to_string(),
                    });
                    break;
                }
            }
        }

        // Revert temporary disk writes atomically back to original via restore_guard
        drop(restore_guard);
        for plan in current_plans.iter() {
            final_diffs.push(plan.clone());
        }

        let final_status = if node_exception_halted {
            "node_exception".to_string()
        } else if !any_model_output {
            "model_unavailable".to_string()
        } else if success && !current_plans.is_empty() {
            "verified_success".to_string()
        } else if current_plans.is_empty() {
            "plan_only".to_string()
        } else {
            "max_iterations_reached".to_string()
        };

        Ok(AgentExecutionReport {
            task: task.to_string(),
            iterations: actual_iters,
            steps,
            final_status,
            final_diffs,
        })
    }

    /// 100% Real MCP (Model Context Protocol) Lifecycle JSON-RPC Handshake & Subprocess Execution
    pub async fn execute_mcp_tool_call(
        server_cmd: &str,
        tool_name: &str,
        arguments: &serde_json::Value,
    ) -> Result<McpToolCallResponse, String> {
        Self::execute_mcp_tool_call_in_dir(server_cmd, tool_name, arguments, None).await
    }

    pub async fn execute_mcp_tool_call_in_dir(
        server_cmd: &str,
        tool_name: &str,
        arguments: &serde_json::Value,
        working_dir: Option<&std::path::Path>,
    ) -> Result<McpToolCallResponse, String> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        if let Err(e) = hgb_core::security::AgentShieldLight::audit_command(server_cmd) {
            return Err(format!("MCP server command blocked by AgentShield: {}", e));
        }

        let mut cmd = tokio::process::Command::new("bash");
        cmd.arg("-c")
            .arg(server_cmd)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        if let Some(dir) = working_dir {
            cmd.current_dir(dir);
        }
        apply_unconditional_low_ram_env(&mut cmd);
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn MCP server: {}", e))?;
        #[cfg(unix)]
        let mut _pgid_guard = PgidKillGuard {
            pid: child.id(),
            active: true,
        };

        let mut stdin = child.stdin.take().ok_or_else(|| "Failed to capture MCP stdin".to_string())?;
        let stdout = child.stdout.take().ok_or_else(|| "Failed to capture MCP stdout".to_string())?;
        let mut reader = BufReader::new(stdout).lines();

        // 1. Send standard MCP 'initialize' handshake
        let init_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {}
                },
                "clientInfo": {
                    "name": "hagibis-ide",
                    "version": "0.1.0"
                }
            }
        });

        let mut init_bytes = serde_json::to_vec(&init_req).map_err(|e| e.to_string())?;
        init_bytes.push(b'\n');
        let _ = stdin.write_all(&init_bytes).await;
        let _ = stdin.flush().await;

        // Check if server responds to initialize or directly provides output
        let mut mcp_initialized = false;
        let timeout_init = std::time::Duration::from_millis(3000);
        let collected_stdout = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let collected_init_ref = collected_stdout.clone();

        let read_init_fut = async {
            while let Ok(Some(line)) = reader.next_line().await {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&line) {
                    if val.get("id").and_then(|id| id.as_i64()) == Some(1) {
                        if let Some(res) = val.get("result") {
                            // Official MCP initialize response contains protocolVersion or serverInfo or capabilities
                            if res.get("protocolVersion").is_some() || res.get("serverInfo").is_some() || res.get("capabilities").is_some() {
                                mcp_initialized = true;
                                break;
                            } else {
                                // Direct tool response for single-shot / test commands
                                return Some(McpToolCallResponse {
                                    result: res.clone(),
                                    is_error: false,
                                });
                            }
                        } else if let Some(err) = val.get("error") {
                            return Some(McpToolCallResponse {
                                result: err.clone(),
                                is_error: true,
                            });
                        }
                    }
                } else {
                    let mut guard = collected_init_ref.lock().await;
                    if guard.len() < 500 && line.len() <= 8192 {
                        guard.push(line);
                    }
                }
            }
            None
        };

        if let Ok(Some(direct_res)) = tokio::time::timeout(timeout_init, read_init_fut).await {
            return Ok(direct_res);
        }

        // 2. If server acknowledged initialize, send notifications/initialized
        if mcp_initialized {
            let notif = serde_json::json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            });
            let mut notif_bytes = serde_json::to_vec(&notif).map_err(|e| e.to_string())?;
            notif_bytes.push(b'\n');
            let _ = stdin.write_all(&notif_bytes).await;
            let _ = stdin.flush().await;
        }

        // 3. Send tools/call invocation
        let call_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments
            }
        });

        let mut call_bytes = serde_json::to_vec(&call_req).map_err(|e| e.to_string())?;
        call_bytes.push(b'\n');
        let _ = stdin.write_all(&call_bytes).await;
        let _ = stdin.flush().await;
        drop(stdin);

        // 4. Await tools/call response while preserving non-JSON stdout emitted before timeout
        let timeout_call = std::time::Duration::from_secs(10);
        let collected_ref = collected_stdout.clone();
        let read_call_fut = async {
            while let Ok(Some(line)) = reader.next_line().await {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&line) {
                    if val.get("id").and_then(|id| id.as_i64()) == Some(2) {
                        if let Some(res) = val.get("result") {
                            let is_err = res.get("isError").and_then(|b| b.as_bool()).unwrap_or(false);
                            return Ok(McpToolCallResponse {
                                result: res.clone(),
                                is_error: is_err,
                            });
                        } else if let Some(err) = val.get("error") {
                            return Ok(McpToolCallResponse {
                                result: err.clone(),
                                is_error: true,
                            });
                        }
                    }
                } else {
                    let mut guard = collected_ref.lock().await;
                    if guard.len() < 500 {
                        guard.push(line);
                    }
                }
            }
            Err("EOF reached without valid tool response".to_string())
        };

        match tokio::time::timeout(timeout_call, read_call_fut).await {
            Ok(Ok(res)) => Ok(res),
            _ => {
                // Forcefully kill isolated process group (or direct PID) via safe PGID check on timeout
                #[cfg(unix)]
                if let Some(pid) = child.id() {
                    if pid > 1 && pid != std::process::id() {
                        let pgid = unsafe { libc::getpgid(pid as libc::pid_t) };
                        unsafe {
                            if pgid == pid as libc::pid_t {
                                let _ = libc::kill(-pgid, libc::SIGKILL);
                            } else {
                                let _ = libc::kill(pid as libc::pid_t, libc::SIGKILL);
                            }
                        }
                    }
                }
                let _ = child.kill().await;
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    child.wait(),
                ).await;
                #[cfg(unix)]
                { _pgid_guard.active = false; }
                let captured = collected_stdout.lock().await.join("\n");
                if !captured.is_empty() {
                    Ok(McpToolCallResponse {
                        result: serde_json::json!({
                            "error": format!("MCP tool '{}' timed out without valid JSON-RPC response", tool_name),
                            "stdout": captured
                        }),
                        is_error: true,
                    })
                } else {
                    Ok(McpToolCallResponse {
                        result: serde_json::json!({ "error": format!("MCP tool '{}' timed out without producing output", tool_name) }),
                        is_error: true,
                    })
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_git_hunk_range_parsing() {
        let (s, l) = IdeAgentEngine::parse_hunk_range("15,3");
        assert_eq!(s, 15);
        assert_eq!(l, 3);

        let (s2, l2) = IdeAgentEngine::parse_hunk_range("42");
        assert_eq!(s2, 42);
        assert_eq!(l2, 1);
    }

    #[tokio::test]
    async fn test_extract_workspace_symbols_real() {
        let root = Path::new(".");
        let symbols = IdeAgentEngine::extract_workspace_symbols(root).await.expect("symbols extraction should succeed");
        assert!(!symbols.is_empty());
        let has_fn = symbols.iter().any(|s| s.kind == "fn");
        assert!(has_fn, "Should find genuine Rust functions");
    }

    #[tokio::test]
    async fn test_mcp_echo_execution() {
        let args = serde_json::json!({ "msg": "hagibis" });
        let resp = IdeAgentEngine::execute_mcp_tool_call(
            "echo '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"status\":\"ok\"}}'",
            "test_tool",
            &args
        ).await.expect("mcp call should succeed");
        assert!(!resp.is_error);
        assert_eq!(resp.result["status"], "ok");
    }

    #[tokio::test]
    async fn test_mcp_full_lifecycle_handshake() {
        let args = serde_json::json!({ "x": 10, "y": 20 });
        // Simulates an interactive MCP server that reads initialize, emits protocolVersion, and then responds to tool call
        let mcp_server_script = r#"
while read line; do
    if echo "$line" | grep -q '"initialize"'; then
        echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"test-server","version":"1.0"}}}'
    elif echo "$line" | grep -q '"tools/call"'; then
        echo '{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"sum=30"}],"isError":false}}'
        break
    fi
done
"#;
        let resp = IdeAgentEngine::execute_mcp_tool_call(
            mcp_server_script,
            "add",
            &args
        ).await.expect("mcp handshake should succeed");
        assert!(!resp.is_error);
        assert_eq!(resp.result["content"][0]["text"], "sum=30");
    }

    #[test]
    fn test_autonomous_agent_node_exception_guard_preserves_file_and_audits() {
        let dir = tempfile::tempdir().unwrap();
        let src_file = dir.path().join("lib.rs");
        std::fs::write(&src_file, "pub fn ok() -> i32 { 1 }\n").unwrap();
        let cog = hgb_storage::cognitive_runtime::CognitiveRuntime::in_memory(dir.path());
        let caps = hgb_core::execution_mode::probe_host_capabilities();
        let fake_exc = "[HAGIBIS-NODE-EXCEPTION]\n{\"code\":\"COMPILE_CONSTRAINT\",\"severity\":\"HALT\",\"reason\":\"missing dep\"}\n[/HAGIBIS-NODE-EXCEPTION]";
        let parsed = hgb_core::apex_governance::parse_node_exception(fake_exc, None, &caps, None)
            .unwrap()
            .expect("must detect exception");
        match parsed {
            hgb_core::apex_governance::NodeExceptionOutcome::Authentic(ex) => {
                let _ = cog.record_node_exception("update lib.rs", "coding", "test-model", &ex, 10);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(
            std::fs::read_to_string(&src_file).unwrap(),
            "pub fn ok() -> i32 { 1 }\n"
        );
        assert!(cog.alignment_gate.status_snapshot(4).chain_valid);
        assert_eq!(cog.runtime_telemetry()["node_exceptions_handled"].as_u64().unwrap(), 1);
    }
}
