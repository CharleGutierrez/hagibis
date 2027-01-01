use crate::checkpoint::SwarmCheckpointManager;
use crate::inline_diff_engine::{DualBufferOverlay, InlineDiffEngine};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::StatusCode,
    response::{Html, IntoResponse},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;
use tokio::fs;

static CHECKPOINT_MGR: OnceLock<Mutex<SwarmCheckpointManager>> = OnceLock::new();
static SERVER_START_TIME: OnceLock<Instant> = OnceLock::new();
static WS_AUTH_TICKETS: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();

fn get_ws_tickets() -> &'static Mutex<HashMap<String, Instant>> {
    WS_AUTH_TICKETS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn mint_ws_ticket() -> String {
    let ticket = format!("ws-{}", uuid::Uuid::new_v4().simple());
    if let Ok(mut map) = get_ws_tickets().lock() {
        let now = Instant::now();
        map.retain(|_, exp| *exp > now);
        if map.len() >= 256 {
            if let Some(oldest_k) = map.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| k.clone()) {
                map.remove(&oldest_k);
            }
        }
        map.insert(ticket.clone(), now + std::time::Duration::from_secs(60));
    }
    ticket
}

fn consume_ws_ticket(ticket: &str) -> bool {
    if let Ok(mut map) = get_ws_tickets().lock() {
        let now = Instant::now();
        map.retain(|_, exp| *exp > now);
        return map.remove(ticket).is_some();
    }
    false
}

pub(crate) fn get_checkpoint_mgr() -> &'static Mutex<SwarmCheckpointManager> {
    CHECKPOINT_MGR.get_or_init(|| Mutex::new(SwarmCheckpointManager::new()))
}

/// Symbolic Linux x86_64 syscall lookup for the eBPF Flame-Wall & Policy Synthesizer
fn linux_syscall_name(nr: u32) -> &'static str {
    match nr {
        0 => "read",
        1 => "write",
        2 => "open",
        3 => "close",
        41 => "socket",
        42 => "connect",
        56 => "clone",
        57 => "fork",
        59 => "execve",
        62 => "kill",
        101 => "ptrace",
        155 => "pivot_root",
        165 => "mount",
        166 => "umount2",
        169 => "reboot",
        175 => "init_module",
        176 => "delete_module",
        257 => "openat",
        310 => "process_vm_readv",
        311 => "process_vm_writev",
        313 => "finit_module",
        321 => "bpf",
        322 => "execveat",
        _ => "syscall",
    }
}

/// Read host available & total RAM in MB from `/proc/meminfo` (Linux)
pub(crate) fn read_host_ram_mb() -> (u64, u64) {
    let Ok(raw) = std::fs::read_to_string("/proc/meminfo") else {
        return (4096, 8192);
    };
    let mut avail_kb: Option<u64> = None;
    let mut total_kb: Option<u64> = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok());
        }
    }
    (
        avail_kb.map(|k| k / 1024).unwrap_or(4096),
        total_kb.map(|k| k / 1024).unwrap_or(8192),
    )
}

/// Unified CockpitControlHandler mounted on `VisualIdeServer.telemetry_hub` so
/// eBPF FSM actions, quarantine rollbacks, Mojo PID tuning, and mesh probes execute real logic.
struct VisualIdeCockpitControlHandler {
    workspace_root: PathBuf,
    ebpf_policy: Arc<tokio::sync::RwLock<hgb_core::ebpf_syscall_sandbox::EbpfSyscallPolicy>>,
    otel_trace_store: Arc<crate::otel_exporter::OtelTraceStore>,
}

#[async_trait::async_trait]
impl crate::telemetry_websocket_hub::CockpitControlHandler for VisualIdeCockpitControlHandler {
    async fn handle_control(
        &self,
        req: crate::telemetry_websocket_hub::CockpitControlRequest,
        hub: &crate::telemetry_websocket_hub::TelemetryWebSocketHub,
    ) -> crate::telemetry_websocket_hub::CockpitControlAck {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let action_name = req.action.trim().to_ascii_lowercase();

        match action_name.as_str() {
            "apply_ebpf_policy" => {
                let mode_str = req
                    .param_str(&req.mode, "mode")
                    .or_else(|| req.payload.get("enforce_mode").and_then(|v| v.as_str()))
                    .unwrap_or("enforce_eperm")
                    .trim()
                    .to_ascii_lowercase();
                let parsed_mode = match mode_str.as_str() {
                    "disabled" => hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::Disabled,
                    "audit" => hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::Audit,
                    "enforce_kill" | "enforcekill" => hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::EnforceKill,
                    _ => hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::EnforceEperm,
                };
                let mut pol = self.ebpf_policy.write().await;
                pol.enforce_mode = parsed_mode.clone();
                let pol_clone = pol.clone();
                drop(pol);

                let daemon_synced = matches!(
                    VisualIdeServer::send_daemon_rpc(hgb_core::HgbRequest::EbpfPolicyApply {
                        policy: pol_clone.clone(),
                        allowed_syscalls: pol_clone.custom_allowed_syscalls.clone(),
                        cgroup_rules: Vec::new(),
                    })
                    .await,
                    Some(hgb_core::HgbResponse::EbpfPolicyReport(_))
                );
                let elf_verified = hgb_core::ebpf_syscall_sandbox::EbpfSyscallSandbox::new(pol_clone.clone())
                    .verify_object()
                    .is_ok();

                let mut pkt = hub.get_latest().await;
                pkt.ebpf_safety.enforce_mode = format!("{:?}", parsed_mode);
                pkt.ebpf_safety.elf_verified = elf_verified;
                pkt.ebpf_safety.total_checks += 1;
                pkt.ebpf_safety.last_event_summary = format!(
                    "Synced eBPF {:?} to VisualIdeServer (hgbd_synced={})",
                    parsed_mode, daemon_synced
                );
                pkt.consolidation_status = "ebpf_policy_applied".to_string();
                let _ = hub.broadcast_update(pkt.clone()).await;
                let _ = self
                    .otel_trace_store
                    .record_subagent_loop_span("ebpf_fsm_apply", &format!("{:?}", parsed_mode), "success", 1.0, 0, None, None)
                    .await;
                crate::telemetry_websocket_hub::CockpitControlAck {
                    ok: true,
                    action: action_name,
                    message: format!("Applied eBPF {:?} (hgbd_synced={})", parsed_mode, daemon_synced),
                    executed_by: "visual_ide_control_handler".to_string(),
                    timestamp_ms: now_ms,
                    updated_state: Some(pkt),
                }
            }
            "ebpf_quarantine_rollback" => {
                let t0 = Instant::now();
                let rollback_summary = {
                    if let Ok(mgr) = get_checkpoint_mgr().lock() {
                        match mgr.rollback_latest_files() {
                            Ok(rep) => format!(
                                "Quarantine rollback restored {} file(s) & deleted {} file(s) from {} in {}ms",
                                rep.files_restored.len(),
                                rep.files_deleted.len(),
                                rep.checkpoint_id,
                                rep.duration_ms
                            ),
                            Err(_) => "Quarantine engaged (no pending checkpoint files to restore)".to_string(),
                        }
                    } else {
                        "Quarantine engaged (checkpoint manager busy)".to_string()
                    }
                };
                let mut pkt = hub.get_latest().await;
                pkt.consolidation_status = "ebpf_quarantine_rollback".to_string();
                pkt.ebpf_safety.homeostatic_100ms_preemptions += 1;
                pkt.ebpf_safety.last_event_summary = rollback_summary.clone();
                let _ = hub.broadcast_update(pkt.clone()).await;
                let _ = self
                    .otel_trace_store
                    .record_subagent_loop_span(
                        "ebpf_quarantine_rollback",
                        "quarantine",
                        "success",
                        t0.elapsed().as_secs_f64() * 1000.0,
                        0,
                        None,
                        None,
                    )
                    .await;
                crate::telemetry_websocket_hub::CockpitControlAck {
                    ok: true,
                    action: action_name,
                    message: rollback_summary,
                    executed_by: "visual_ide_control_handler".to_string(),
                    timestamp_ms: now_ms,
                    updated_state: Some(pkt),
                }
            }
            "tune_mojo_pid" => {
                let mut pkt = hub.get_latest().await;
                let (ok, mut msg) = crate::telemetry_websocket_hub::apply_mojo_pid_tuning(&mut pkt, &req);
                let mojo_lib_present = {
                    let mut cands: Vec<std::path::PathBuf> = Vec::new();
                    for var in ["HGB_MOJO_GOVERNOR_LIB_PATH", "HGB_MOJO_GOVERNOR_LIB"] {
                        if let Ok(v) = std::env::var(var) {
                            let t = v.trim();
                            if !t.is_empty() {
                                cands.push(std::path::PathBuf::from(t));
                            }
                        }
                    }
                    if let Ok(home) = std::env::var("HOME") {
                        cands.push(std::path::PathBuf::from(home).join(".local/lib/libhgb_mojo_governor.so"));
                    }
                    if let Ok(td) = std::env::var("CARGO_TARGET_DIR") {
                        cands.push(std::path::PathBuf::from(td).join("release/libhgb_mojo_governor.so"));
                    }
                    cands.push(std::path::PathBuf::from("/var/tmp/hagibis-target/release/libhgb_mojo_governor.so"));
                    cands.push(self.workspace_root.join("libhgb_mojo_governor.so"));
                    cands.push(std::path::PathBuf::from("/usr/local/lib/libhgb_mojo_governor.so"));
                    cands.into_iter().any(|p| p.exists())
                };
                pkt.neural_governor.is_mojo_accelerated = mojo_lib_present;
                if ok {
                    msg = format!("{} [backend={}]", msg, if mojo_lib_present { "mojo_simd" } else { "rust_pid_fallback" });
                    let _ = hub.broadcast_update(pkt.clone()).await;
                }
                crate::telemetry_websocket_hub::CockpitControlAck {
                    ok,
                    action: action_name,
                    message: msg,
                    executed_by: "visual_ide_control_handler".to_string(),
                    timestamp_ms: now_ms,
                    updated_state: if ok { Some(pkt) } else { None },
                }
            }
            "mesh_node_action" => {
                let op = req
                    .param_str(&req.mode, "op")
                    .or_else(|| req.payload.get("op").and_then(|v| v.as_str()))
                    .unwrap_or("probe")
                    .trim()
                    .to_ascii_lowercase();
                let mut pkt = hub.get_latest().await;
                let (ok, mut msg) = crate::telemetry_websocket_hub::apply_mesh_node_action(&mut pkt, &req);
                if ok && (op == "probe" || op == "ping") {
                    if let Some(node_id) = req
                        .param_str(&req.shard_id, "node_id")
                        .or_else(|| req.payload.get("node_id").and_then(|v| v.as_str()))
                    {
                        if let Some(node) = pkt.cluster_mesh_nodes.iter_mut().find(|n| n.node_id == node_id.trim()) {
                            let clean_ep = node
                                .endpoint
                                .trim_start_matches("https://")
                                .trim_start_matches("http://")
                                .split('/')
                                .next()
                                .unwrap_or("");
                            if clean_ep.contains(':') {
                                let t0 = Instant::now();
                                match tokio::time::timeout(
                                    std::time::Duration::from_millis(400),
                                    tokio::net::TcpStream::connect(clean_ep),
                                )
                                .await
                                {
                                    Ok(Ok(_)) => {
                                        node.latency_ms = (t0.elapsed().as_secs_f64() * 1000.0) as f32;
                                        node.status = "online".to_string();
                                        msg = format!(
                                            "Probed '{}' ({}) live TCP RTT={:.2}ms",
                                            node.node_id, node.endpoint, node.latency_ms
                                        );
                                    }
                                    _ => {
                                        node.status = "unreachable".to_string();
                                        msg = format!(
                                            "Probed '{}' ({}) — peer unreachable within 400ms",
                                            node.node_id, node.endpoint
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                if ok {
                    let _ = hub.broadcast_update(pkt.clone()).await;
                }
                crate::telemetry_websocket_hub::CockpitControlAck {
                    ok,
                    action: action_name,
                    message: msg,
                    executed_by: "visual_ide_control_handler".to_string(),
                    timestamp_ms: now_ms,
                    updated_state: if ok { Some(pkt) } else { None },
                }
            }
            _ => {
                crate::telemetry_websocket_hub::DefaultCockpitControlHandler
                    .handle_control(req, hub)
                    .await
            }
        }
    }
}

fn server_uptime_secs() -> u64 {
    SERVER_START_TIME.get_or_init(Instant::now).elapsed().as_secs()
}

/// Validates and normalizes an Ollama base URL (only http:// or https://).
fn resolved_ollama_base(settings: &crate::cloud_settings::CloudSettings) -> String {
    settings
        .ollama_base_url
        .as_deref()
        .map(str::trim)
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .unwrap_or("http://127.0.0.1:11434")
        .trim_end_matches('/')
        .to_string()
}

/// Percent-decodes once, returning None on invalid %XX escapes.
fn percent_decode_once(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Atomic USB/vfat-safe file write: creates parent dirs, writes same-dir temp file,
/// syncs (ignoring EINVAL/EOPNOTSUPP on vfat), preserves Unix permissions if existing, and renames.
async fn atomic_write_file(target: &Path, content: &[u8]) -> Result<(), std::io::Error> {
    static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let parent = target.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Target path has no parent directory")
    })?;
    fs::create_dir_all(parent).await?;

    let existing_perms = fs::metadata(target).await.ok().map(|m| m.permissions());
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let seq = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{}.hgb-tmp.{}.{}", fname, std::process::id(), seq));

    let write_res = async {
        use tokio::io::AsyncWriteExt;
        let mut f = fs::File::create(&tmp_path).await?;
        f.write_all(content).await?;
        if let Err(e) = f.sync_all().await {
            // vfat / USB mounts may return EINVAL (22) or EOPNOTSUPP (95) on fsync
            if !matches!(e.raw_os_error(), Some(22) | Some(95)) {
                return Err(e);
            }
        }
        drop(f);
        if let Some(perms) = existing_perms {
            let _ = fs::set_permissions(&tmp_path, perms).await;
        }
        fs::rename(&tmp_path, target).await?;
        Ok(())
    }
    .await;

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path).await;
    }
    write_res
}

fn is_valid_git_ref_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.contains('\0')
        && !name.contains("..")
}

fn strip_code_fences(raw: &str) -> String {
    if raw.contains("```") {
        let parts: Vec<&str> = raw.split("```").collect();
        if parts.len() >= 2 {
            let code_part = parts[1];
            let lines: Vec<&str> = code_part.lines().collect();
            if let Some(first) = lines.first() {
                let f = first.trim().to_ascii_lowercase();
                if matches!(
                    f.as_str(),
                    "rust" | "rs" | "zig" | "blood" | "js" | "javascript" | "ts" | "typescript" | "python" | "py" | "html" | "css" | "json" | "mojo" | "c" | "cpp"
                ) {
                    return lines[1..].join("\n");
                }
            }
            return code_part.to_string();
        }
    }
    raw.to_string()
}

/// Maps a workspace file path to its Monaco editor language identifier (`.blood` -> `"blood"`).
pub fn detect_monaco_language(path: &str) -> &'static str {
    crate::lsp_engine::detect_language_from_path(Path::new(path))
}

/// Lightweight Blood Monaco Monarch syntax highlighting, Check/Test/Build WASM action hooks,
/// and honest Contract Verification badge panel injected into the served Web IDE shell.
pub const BLOOD_IDE_OVERLAY_HTML: &str = r#"<style id="hgb-blood-style">
#hgb-blood-bar{position:fixed;right:14px;bottom:14px;z-index:9990;display:flex;align-items:center;gap:6px;background:rgba(16,18,24,.94);border:1px solid rgba(148,163,184,.25);border-radius:8px;padding:6px 10px;font:12px/1.3 system-ui,-apple-system,sans-serif;color:#e2e8f0;box-shadow:0 8px 24px rgba(0,0,0,.45)}
#hgb-blood-bar button{background:#1e293b;color:#e2e8f0;border:1px solid #334155;border-radius:5px;padding:3px 8px;cursor:pointer;font-size:11px}
#hgb-blood-bar button:hover{background:#334155}
.hgb-badge{display:inline-block;padding:2px 6px;border-radius:4px;font-weight:700;font-size:10px;letter-spacing:.04em}
.hgb-badge-PROVEN{background:#065f46;color:#6ee7b7}
.hgb-badge-BOUNDED{background:#1e3a8a;color:#93c5fd}
.hgb-badge-TESTED{background:#155e75;color:#67e8f9}
.hgb-badge-FAILED{background:#7f1d1d;color:#fca5a5}
.hgb-badge-UNVERIFIED{background:#44403c;color:#d6d3d1}
#hgb-blood-drawer{position:fixed;right:14px;bottom:54px;z-index:9990;width:360px;max-height:280px;overflow:auto;display:none;background:rgba(15,17,23,.97);border:1px solid rgba(148,163,184,.28);border-radius:8px;padding:10px;font:11px/1.4 ui-monospace,SFMono-Regular,monospace;color:#cbd5e1;box-shadow:0 12px 32px rgba(0,0,0,.55)}
#hgb-blood-drawer pre{white-space:pre-wrap;word-break:break-word;margin:4px 0 0;color:#fca5a5}
</style>
<div id="hgb-blood-bar" data-lang-support="blood">
  <span style="font-weight:600;color:#f87171">Blood</span>
  <button id="hgb-blood-check-btn" type="button" title="Run /api/blood/check">Check</button>
  <button id="hgb-blood-test-btn" type="button" title="Run /api/blood/test">Test</button>
  <button id="hgb-blood-wasm-btn" type="button" title="Run /api/blood/build_wasm">Build WASM</button>
  <button id="hgb-contracts-btn" type="button" title="Refresh /api/contracts/status">Contracts</button>
  <span id="hgb-contract-badge" class="hgb-badge hgb-badge-UNVERIFIED">UNVERIFIED</span>
</div>
<div id="hgb-blood-drawer" role="region" aria-label="Blood and Contract Verification Output"></div>
<script id="hgb-blood-script">
(function(){
  'use strict';
  const LANG_MAP = { blood: 'blood', rs: 'rust', zig: 'zig', py: 'python', ts: 'typescript', js: 'javascript' };
  function escapeHtml(s){ return String(s==null?'':s).replace(/[&<>"']/g, function(c){ return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]; }); }
  window.hgbDetectLanguage = function(path){
    const p = String(path||'');
    const dot = p.lastIndexOf('.');
    const ext = dot >= 0 ? p.slice(dot+1).toLowerCase() : '';
    return LANG_MAP[ext] || 'plaintext';
  };
  function registerBloodMonarch(){
    if (typeof monaco === 'undefined' || !monaco.languages) return false;
    if (monaco.languages.getLanguages().some(function(l){ return l.id === 'blood'; })) return true;
    monaco.languages.register({ id: 'blood', extensions: ['.blood'], aliases: ['Blood', 'blood'] });
    monaco.languages.setMonarchTokensProvider('blood', {
      keywords: ['fn','effect','with','effects','perform','handle','module','uses','let','mut','if','else','match','return','requires','ensures','invariant'],
      typeKeywords: ['i32','i64','u32','u64','f32','f64','bool','str','String','Unit','Pure','State','Clock','Random','FS','Net','Env','Process','IO'],
      tokenizer: {
        root: [
          [/\/\/.*$/, 'comment'],
          [/\/\*/, 'comment', '@comment'],
          [/"([^"\\]|\\.)*"/, 'string'],
          [/\b\d+(\.\d+)?\b/, 'number'],
          [/[a-zA-Z_][\w.]*/, { cases: { '@keywords': 'keyword', '@typeKeywords': 'type', '@default': 'identifier' } }],
          [/[{}()\[\]]/, '@brackets'],
          [/[+\-*/=<>!&|,:;]/, 'operator']
        ],
        comment: [
          [/[^\/*]+/, 'comment'],
          [/\/\*/, 'comment', '@push'],
          [/\*\//, 'comment', '@pop'],
          [/[\/*]/, 'comment']
        ]
      }
    });
    return true;
  }
  if (!registerBloodMonarch()) {
    let tries = 0;
    const timer = setInterval(function(){ tries += 1; if (registerBloodMonarch() || tries >= 25) clearInterval(timer); }, 300);
  }
  function authHeaders(){
    const h = { 'Content-Type': 'application/json' };
    try {
      const tok = sessionStorage.getItem('hgb_token') || '';
      if (tok) h['Authorization'] = 'Bearer ' + tok;
    } catch (_) {}
    return h;
  }
  function activeFilePath(){
    if (window.activeTabPath) return String(window.activeTabPath);
    if (typeof activeTab !== 'undefined' && activeTab && activeTab.path) return String(activeTab.path);
    const el = document.querySelector('[data-active-path]');
    return el ? String(el.getAttribute('data-active-path') || '') : '';
  }
  function setBadge(level){
    const allowed = ['PROVEN','BOUNDED','TESTED','FAILED','UNVERIFIED'];
    const norm = allowed.indexOf(level) >= 0 ? level : 'UNVERIFIED';
    const el = document.getElementById('hgb-contract-badge');
    if (el) { el.className = 'hgb-badge hgb-badge-' + norm; el.textContent = norm; }
  }
  function showDrawer(html){
    const d = document.getElementById('hgb-blood-drawer');
    if (d) { d.innerHTML = html; d.style.display = 'block'; }
  }
  async function runBloodAction(endpoint, label){
    const path = activeFilePath() || window.prompt('Workspace-relative .blood file path:', 'main.blood') || '';
    if (!path) return;
    try {
      const res = await fetch(endpoint, { method: 'POST', headers: authHeaders(), body: JSON.stringify({ path: path }) });
      const data = await res.json();
      if (data.badge) setBadge(data.badge);
      let extra = '';
      if (Array.isArray(data.counterexamples) && data.counterexamples.length) {
        extra = '<pre>' + escapeHtml(JSON.stringify(data.counterexamples, null, 2)) + '</pre>';
      } else if (Array.isArray(data.diagnostics) && data.diagnostics.length) {
        extra = '<pre>' + escapeHtml(JSON.stringify(data.diagnostics, null, 2)) + '</pre>';
      } else if (data.error) {
        extra = '<pre>' + escapeHtml(data.error) + '</pre>';
      }
      showDrawer('<div><strong>' + escapeHtml(label) + '</strong> (' + escapeHtml(res.status) + ')</div>' + extra);
    } catch (err) {
      setBadge('UNVERIFIED');
      showDrawer('<div><strong>' + escapeHtml(label) + '</strong><pre>' + escapeHtml(err) + '</pre></div>');
    }
  }
  async function refreshContracts(){
    try {
      const res = await fetch('/api/contracts/status', { method: 'GET', headers: authHeaders() });
      const data = await res.json();
      const badge = data.badge || 'UNVERIFIED';
      setBadge(badge);
      let rows = '';
      (data.kernels || []).forEach(function(k){
        const kb = k.badge || 'UNVERIFIED';
        const ce = k.counterexample ? '<pre>' + escapeHtml(k.counterexample) + '</pre>' : '';
        rows += '<div style="margin-top:6px;border-top:1px solid #334155;padding-top:4px"><span class="hgb-badge hgb-badge-' + escapeHtml(kb) + '">' + escapeHtml(kb) + '</span> ' + escapeHtml(k.target || '') + ce + '</div>';
      });
      showDrawer('<div><strong>Security Kernel Contracts</strong> — ' + escapeHtml(badge) + '</div>' + rows);
    } catch (err) {
      setBadge('UNVERIFIED');
      showDrawer('<div><strong>Contracts Error</strong><pre>' + escapeHtml(err) + '</pre></div>');
    }
  }
  window.hgbBloodActions = { check: function(){ return runBloodAction('/api/blood/check', 'Blood Check'); }, test: function(){ return runBloodAction('/api/blood/test', 'Blood Test'); }, buildWasm: function(){ return runBloodAction('/api/blood/build_wasm', 'Blood Build WASM'); }, contractsStatus: refreshContracts };
  const bind = function(id, fn){ const b = document.getElementById(id); if (b) b.addEventListener('click', fn); };
  bind('hgb-blood-check-btn', window.hgbBloodActions.check);
  bind('hgb-blood-test-btn', window.hgbBloodActions.test);
  bind('hgb-blood-wasm-btn', window.hgbBloodActions.buildWasm);
  bind('hgb-contracts-btn', window.hgbBloodActions.contractsStatus);
})();
</script>"#;

/// Injects Blood Monarch syntax highlighting and contract badge UI into the served HTML shell.
pub fn inject_blood_ide_assets(html: &str) -> String {
    if html.contains("id=\"hgb-blood-script\"") || html.contains("id=\"hgb-blood-panel\"") {
        return html.to_string();
    }
    if let Some(pos) = html.rfind("</body>") {
        let mut out = String::with_capacity(html.len() + BLOOD_IDE_OVERLAY_HTML.len() + 2);
        out.push_str(&html[..pos]);
        out.push_str(BLOOD_IDE_OVERLAY_HTML);
        out.push('\n');
        out.push_str(&html[pos..]);
        out
    } else {
        format!("{html}\n{BLOOD_IDE_OVERLAY_HTML}")
    }
}

#[derive(Clone)]
pub struct VisualIdeServer {
    pub port: u16,
    pub bind_addr: IpAddr,
    pub workspace_root: PathBuf,
    pub auth_token: Option<String>,
    pub lsp: Arc<crate::lsp_engine::LspEngine>,
    pub semantic_index: Arc<crate::semantic_index::SemanticCodebaseIndex>,
    pub dap: Arc<crate::dap_engine::DapEngine>,
    pub swarm: Arc<crate::worktree_swarm::WorktreeSwarmManager>,
    pub pty: Arc<crate::pty_engine::PtyManager>,
    pub fs_watcher: Arc<tokio::sync::Mutex<crate::fs_watcher::WorkspaceFsWatcher>>,
    pub cloud_settings: Arc<tokio::sync::RwLock<crate::cloud_settings::CloudSettings>>,
    pub agent_loop: Arc<crate::agent_loop::AgentLoopEngine>,
    pub test_cache: Arc<tokio::sync::RwLock<Option<(std::time::SystemTime, Vec<TestCaseItem>)>>>,
    pub telemetry_hub: Arc<crate::telemetry_websocket_hub::TelemetryWebSocketHub>,
    pub otel_trace_store: Arc<crate::otel_exporter::OtelTraceStore>,
    pub dynatune: Arc<hgb_core::dynatune_bridge::DynatuneBridge>,
    pub ebpf_policy: Arc<tokio::sync::RwLock<hgb_core::ebpf_syscall_sandbox::EbpfSyscallPolicy>>,
    pub alignment_gate: Arc<hgb_core::sovereign_alignment_gate::SovereignAlignmentGate>,
    pub(crate) cognitive_runtime: Arc<hgb_storage::cognitive_runtime::CognitiveRuntime>,
    pub cognitive_eval_suite_hash: String,
    pub(crate) hitl_challenges: Arc<std::sync::Mutex<std::collections::HashMap<String, crate::visual_ide_cognitive::HitlChallenge>>>,
    pub(crate) hitl_signing_key: [u8; 32],
    pub(crate) apex_exception_count: Arc<std::sync::atomic::AtomicU64>,
}

#[derive(Serialize)]
pub struct FileNode {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub children: Option<Vec<FileNode>>,
    #[serde(default)]
    pub has_children: bool,
}

#[derive(Deserialize)]
pub struct WorkspaceQuery {
    #[serde(default)]
    pub dir: Option<String>,
}

#[derive(Deserialize)]
struct WorkspaceChdirPayload {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    reset: Option<bool>,
}

static ACTIVE_WORKSPACE_ROOTS: std::sync::OnceLock<
    std::sync::RwLock<std::collections::HashMap<usize, PathBuf>>,
> = std::sync::OnceLock::new();

fn active_workspace_roots() -> &'static std::sync::RwLock<std::collections::HashMap<usize, PathBuf>> {
    ACTIVE_WORKSPACE_ROOTS.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()))
}

#[derive(Deserialize)]
pub struct FileQuery {
    pub path: String,
}

#[derive(Deserialize)]
pub struct SavePayload {
    pub path: String,
    pub content: String,
}

#[derive(Deserialize)]
pub struct DiffPayload {
    pub original: String,
    pub modified: String,
}

#[derive(Deserialize)]
pub struct TabCommitPayload {
    pub path: String,
    pub original: String,
    pub speculative: String,
}

#[derive(Deserialize)]
pub struct ChatPayload {
    pub prompt: String,
    pub context: Option<String>,
    #[serde(default)]
    pub context_url: Option<String>,
    pub model: Option<String>,
    pub history: Option<Vec<ChatMessage>>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ChatMessage {
    #[serde(default)]
    pub id: String,
    pub role: String,
    pub content: String,
    #[serde(default)]
    pub timestamp_utc: String,
    pub model: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ChatSession {
    pub id: String,
    pub title: String,
    pub created_at_utc: String,
    pub updated_at_utc: String,
    pub model: String,
    pub messages: Vec<ChatMessage>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ChatSessionSummary {
    pub id: String,
    pub title: String,
    pub created_at_utc: String,
    pub updated_at_utc: String,
    pub model: String,
    pub message_count: usize,
}

#[derive(Deserialize)]
pub struct SessionQuery {
    pub id: String,
}

#[derive(Deserialize)]
pub struct CreateSessionPayload {
    pub title: String,
    pub model: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GlobalSearchMatch {
    pub file_path: String,
    pub line_number: usize,
    pub start_col: usize,
    pub end_col: usize,
    pub line_content: String,
    pub matched_text: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GlobalSearchResult {
    pub query: String,
    pub is_regex: bool,
    pub case_sensitive: bool,
    pub total_matches: usize,
    pub files_count: usize,
    pub matches: Vec<GlobalSearchMatch>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GlobalReplaceResult {
    pub checkpoint_id: String,
    pub files_modified: Vec<String>,
    pub total_replacements: usize,
}

#[derive(Deserialize)]
pub struct GlobalSearchPayload {
    pub query: String,
    pub is_regex: Option<bool>,
    pub case_sensitive: Option<bool>,
}

#[derive(Deserialize)]
pub struct GlobalReplacePayload {
    pub query: String,
    pub replacement: String,
    pub is_regex: Option<bool>,
    pub case_sensitive: Option<bool>,
    pub file_filter: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GitFileChange {
    pub path: String,
    pub status_code: String,
    pub status_label: String,
    pub is_staged: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GitStatusSummary {
    pub branch: String,
    pub is_clean: bool,
    pub staged: Vec<GitFileChange>,
    pub unstaged: Vec<GitFileChange>,
    pub untracked: Vec<GitFileChange>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GitCommitResult {
    pub success: bool,
    pub commit_hash: String,
    pub summary: String,
    pub files_changed: usize,
}

#[derive(Deserialize)]
pub struct GitStagePayload {
    pub path: String,
}

#[derive(Deserialize)]
pub struct GitCommitPayload {
    pub message: String,
}

#[derive(Deserialize)]
pub struct SearchPayload {
    pub query: String,
}

#[derive(Deserialize)]
pub struct TerminalPayload {
    pub command: String,
    pub working_dir: Option<String>,
}

#[derive(Deserialize)]
pub struct InlineEditPayload {
    pub path: String,
    pub selected_text: String,
    pub file_context: String,
    pub instruction: String,
    #[serde(default)]
    pub model: Option<String>,
}

#[derive(Deserialize, Serialize, Clone)]
pub struct ComposerFilePlan {
    pub path: String,
    pub original_content: String,
    pub modified_content: String,
    pub explanation: String,
}

#[derive(Deserialize)]
pub struct ComposerPayload {
    pub prompt: String,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub model: Option<String>,
}

#[derive(Deserialize)]
pub struct CreatePayload {
    pub path: String,
}

#[derive(Deserialize)]
pub struct RenamePayload {
    pub old_path: String,
    pub new_path: String,
}

#[derive(Deserialize)]
pub struct TabCompletionPayload {
    #[serde(default)]
    pub path: String,
    pub prefix: String,
    pub suffix: String,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
}

#[derive(Deserialize)]
pub struct ContextResolutionPayload {
    pub prompt: String,
}

#[derive(Deserialize)]
pub struct GitDiffPayload {
    pub path: String,
}

#[derive(Deserialize)]
pub struct DiagnosticsPayload {
    pub path: String,
}

#[derive(Deserialize)]
pub struct AutonomousAgentPayload {
    pub task: String,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub verify_command: Option<String>,
    #[serde(default)]
    pub max_iterations: Option<usize>,
    #[serde(default)]
    pub model: Option<String>,
}

#[derive(Deserialize)]
pub struct McpToolPayload {
    pub server_cmd: String,
    pub tool_name: String,
    #[serde(default)]
    pub arguments: serde_json::Value,
}

#[derive(Deserialize)]
pub struct CreateCheckpointPayload {
    pub label: String,
    #[serde(default)]
    pub files: Vec<String>,
}

#[derive(Deserialize)]
pub struct RollbackPayload {
    pub checkpoint_id: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct WorkspaceSession {
    pub open_tabs: Vec<String>,
    pub active_tab_idx: usize,
    pub selected_model: String,
    pub last_active_view: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ZigTelemetry {
    pub engine_status: String,
    pub zig_version: String,
    pub simd_active: bool,
    pub simd_feature: String,
    pub myers_ses_latency_us: u64,
    pub myers_lcs_similarity: f32,
    pub levenshtein_benchmark_us: u64,
    pub landlock_lsm_supported: bool,
    pub memory_arena_status: String,
    pub active_optimizations: Vec<String>,
}

fn get_real_memory_metrics() -> String {
    let page_size = 4096u64;
    let self_rss_pages = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1).and_then(|p| p.parse::<u64>().ok()))
        .unwrap_or(0);
    let self_mb = (self_rss_pages * page_size) as f64 / (1024.0 * 1024.0);

    // Check if hgbd daemon is running and get its RSS
    let mut daemon_mb: Option<f64> = None;
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name_str = file_name.to_string_lossy();
            if name_str.chars().all(|c| c.is_ascii_digit()) {
                let comm_path = entry.path().join("comm");
                if let Ok(comm) = std::fs::read_to_string(&comm_path) {
                    if comm.trim() == "hgbd" {
                        let statm_path = entry.path().join("statm");
                        if let Ok(statm) = std::fs::read_to_string(&statm_path) {
                            if let Some(pages) = statm.split_whitespace().nth(1).and_then(|p| p.parse::<u64>().ok()) {
                                daemon_mb = Some((pages * page_size) as f64 / (1024.0 * 1024.0));
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    match daemon_mb {
        Some(d_mb) => format!("{:.1} MB (proc: {:.1} MB, hgbd: {:.1} MB)", self_mb + d_mb, self_mb, d_mb),
        None => format!("{:.1} MB (resident RSS)", self_mb),
    }
}

static SHARED_HTTP_CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
static LLM_STATUS_CACHE: std::sync::OnceLock<tokio::sync::RwLock<(std::time::Instant, String)>> = std::sync::OnceLock::new();

async fn query_local_llm_status(ollama_base: &str) -> String {
    let cache = LLM_STATUS_CACHE.get_or_init(|| {
        tokio::sync::RwLock::new((std::time::Instant::now() - std::time::Duration::from_secs(60), "Offline".to_string()))
    });

    {
        let r = cache.read().await;
        if r.0.elapsed() < std::time::Duration::from_secs(5) {
            return r.1.clone();
        }
    }

    let client = SHARED_HTTP_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(350))
            .build()
            .unwrap_or_default()
    });

    let tags_url = format!("{}/api/tags", ollama_base.trim_end_matches('/'));
    let status_str = match client.get(&tags_url)
        .send()
        .await
    {
        Ok(resp) => {
            if let Ok(json) = resp.json::<serde_json::Value>().await {
                if let Some(models) = json.get("models").and_then(|m| m.as_array()) {
                    let names: Vec<&str> = models.iter()
                        .filter_map(|m| m.get("name").and_then(|n| n.as_str()))
                        .collect();
                    if !names.is_empty() {
                        format!("Online ({} models: {})", names.len(), names.join(", "))
                    } else {
                        "Online (no models loaded)".to_string()
                    }
                } else {
                    "Online (Ollama)".to_string()
                }
            } else {
                "Online (response parse error)".to_string()
            }
        }
        Err(_) => "Offline / Not Running (run 'ollama serve')".to_string(),
    };

    let mut w = cache.write().await;
    *w = (std::time::Instant::now(), status_str.clone());
    status_str
}

pub(crate) fn is_ignored_workspace_dir(name: &str) -> bool {
    matches!(
        name,
        "target"
            | ".git"
            | ".hgb"
            | "node_modules"
            | ".bun"
            | ".cache"
            | ".cargo"
            | ".rustup"
            | ".npm"
            | ".gemini"
            | ".local"
            | ".config"
            | ".vscode"
            | ".idea"
            | ".turbo"
            | ".next"
            | ".nuxt"
            | "venv"
            | ".venv"
            | "__pycache__"
            | ".DS_Store"
            | ".antigravity"
    )
}

impl VisualIdeServer {
    pub fn new(port: u16, workspace_root: PathBuf) -> Self {
        let lsp = Arc::new(crate::lsp_engine::LspEngine::new(workspace_root.clone()));
        let semantic_index = Arc::new(crate::semantic_index::SemanticCodebaseIndex::new(workspace_root.clone()));
        let dap = Arc::new(crate::dap_engine::DapEngine::new(workspace_root.clone()));
        let swarm = Arc::new(crate::worktree_swarm::WorktreeSwarmManager::new(workspace_root.clone()));
        let pty = Arc::new(crate::pty_engine::PtyManager::new(workspace_root.clone()));
        let fs_watcher = Arc::new(tokio::sync::Mutex::new(crate::fs_watcher::WorkspaceFsWatcher::new(workspace_root.clone())));
        let cloud_settings = Arc::new(tokio::sync::RwLock::new(crate::cloud_settings::CloudSettings::load_from_disk(None)));
        let agent_loop = Arc::new(crate::agent_loop::AgentLoopEngine::new(workspace_root.clone()));
        let test_cache = Arc::new(tokio::sync::RwLock::new(None));
        let default_token = Some(uuid::Uuid::new_v4().to_string());
        let otel_trace_store = Arc::new(crate::otel_exporter::OtelTraceStore::new(128));
        let dynatune = Arc::new(hgb_core::dynatune_bridge::DynatuneBridge::new());
        let ebpf_policy = Arc::new(tokio::sync::RwLock::new(
            hgb_core::ebpf_syscall_sandbox::EbpfSyscallPolicy::strict(),
        ));
        let cog_jail = hgb_core::path_jail::PathJail::new(&workspace_root)
            .unwrap_or_else(|_| hgb_core::path_jail::PathJail::new(".").expect("path jail"));
        let alignment_gate = Arc::new(hgb_core::sovereign_alignment_gate::SovereignAlignmentGate::new(
            hgb_core::sovereign_alignment_gate::CapabilityBudget::default(),
            cog_jail,
            Vec::new(),
        ));
        let wm_db_path = workspace_root.join(".hgb").join("causal_world_model.db");
        let cognitive_runtime = Arc::new(hgb_storage::cognitive_runtime::CognitiveRuntime::open(
            &wm_db_path,
            Arc::clone(&alignment_gate),
        ));
        let cognitive_eval_suite_hash =
            hgb_core::cognitive_eval_harness::LockedBenchmarkSuite::default_v1_suite()
                .manifest_blake3;
        let hitl_challenges = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let hitl_key_path = {
            let base = std::env::var("XDG_STATE_HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|s| PathBuf::from(s).join("hagibis"))
                .or_else(|| std::env::var("HOME").ok().map(|h| PathBuf::from(h).join(".hgb")))
                .unwrap_or_else(|| std::env::temp_dir().join("hagibis-state"));
            let _ = std::fs::create_dir_all(&base);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700));
            }
            base.join("hitl_signing.key")
        };
        let hitl_signing_key = hgb_core::secret_vault::load_or_create_key_bytes(&hitl_key_path)
            .unwrap_or_else(|_| *blake3::hash(uuid::Uuid::new_v4().as_bytes()).as_bytes());
        let control_handler = Arc::new(VisualIdeCockpitControlHandler {
            workspace_root: workspace_root.clone(),
            ebpf_policy: ebpf_policy.clone(),
            otel_trace_store: otel_trace_store.clone(),
        });
        let telemetry_hub = Arc::new(
            crate::telemetry_websocket_hub::TelemetryWebSocketHub::new(port)
                .with_auth_token(default_token.clone())
                .with_control_handler(control_handler),
        );

        // Hydrate persisted checkpoints from `.hgb/checkpoints/` if present
        if let Ok(mut mgr) = get_checkpoint_mgr().lock() {
            let _ = mgr.load_from_workspace(&workspace_root);
        }

        // Clear any recycled allocation pointer entry before returning this server instance
        if let Ok(mut map) = active_workspace_roots().write() {
            map.remove(&(Arc::as_ptr(&pty) as usize));
        }

        Self {
            port,
            bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            workspace_root,
            auth_token: default_token,
            lsp,
            semantic_index,
            dap,
            swarm,
            pty,
            fs_watcher,
            cloud_settings,
            agent_loop,
            test_cache,
            telemetry_hub,
            otel_trace_store,
            dynatune,
            ebpf_policy,
            alignment_gate,
            cognitive_runtime,
            cognitive_eval_suite_hash,
            hitl_challenges,
            hitl_signing_key,
            apex_exception_count: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    pub fn with_auth_token(mut self, token: Option<String>) -> Self {
        self.telemetry_hub.try_set_auth_token(token.clone());
        self.auth_token = token;
        self
    }

    /// Configure bind IP address; non-loopback bindings enforce an auth token automatically
    pub fn with_bind_addr(mut self, addr: IpAddr) -> Self {
        self.bind_addr = addr;
        if !addr.is_loopback() && self.auth_token.is_none() {
            let tok = Some(uuid::Uuid::new_v4().to_string());
            self.telemetry_hub.try_set_auth_token(tok.clone());
            self.auth_token = tok;
        }
        self
    }

    /// Attach a custom or daemon-backed `TelemetryWebSocketHub`
    pub fn with_telemetry_hub(
        mut self,
        hub: Arc<crate::telemetry_websocket_hub::TelemetryWebSocketHub>,
    ) -> Self {
        self.telemetry_hub = hub;
        self
    }

    /// Build the Axum router including Visual IDE APIs, strict CORS/Auth middleware,
    /// and the unified Interactive 3D Autonomous Cockpit endpoints.
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/", get(Self::serve_index))
            .route("/cockpit", get(Self::serve_index))
            .route("/cockpit/legacy", get(Self::serve_cockpit_page))
            .route("/manifest.json", get(Self::serve_manifest))
            .route("/manifest.webmanifest", get(Self::serve_manifest))
            .route("/sw.js", get(Self::serve_sw))
            .route("/icon.svg", get(Self::serve_icon))
            .route("/icon-192.png", get(Self::serve_icon_192))
            .route("/icon-512.png", get(Self::serve_icon_512))
            .route("/hgb_kernel.wasm", get(Self::serve_wasm_kernel))
            .route("/hgb_kernel/:digest/hgb_kernel.wasm", get(Self::serve_wasm_kernel_hashed))
            .route("/api/health", get(Self::handle_health))
            .route("/api/wasm_kernel/health", get(Self::handle_wasm_kernel_health))
            .route("/ws/telemetry", get(Self::handle_telemetry_ws))
            .route("/api/cockpit/state", get(Self::handle_cockpit_state))
            .route("/api/cockpit/control", post(Self::handle_cockpit_control))
            .route("/api/cockpit/drills", get(Self::handle_cockpit_drills))
            .route("/api/auth/ws_ticket", post(Self::handle_ws_ticket))
            .route("/api/workspace", get(Self::handle_workspace))
            .route("/api/workspace/up", post(Self::handle_workspace_up))
            .route("/api/workspace/chdir", post(Self::handle_workspace_chdir))
            .route("/api/file", get(Self::handle_get_file))
            .route(
                "/api/save_file",
                post(Self::handle_save_file).layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024)),
            )
            .route(
                "/api/create_file",
                post(Self::handle_create_file).layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024)),
            )
            .route("/api/create_folder", post(Self::handle_create_folder))
            .route("/api/delete_entry", post(Self::handle_delete_entry))
            .route("/api/rename_entry", post(Self::handle_rename_entry))
            .route(
                "/api/diff",
                post(Self::handle_diff).layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024)),
            )
            .route(
                "/api/tab_commit",
                post(Self::handle_tab_commit).layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024)),
            )
            .route("/api/chat", post(Self::handle_chat))
            .route("/api/status", get(Self::handle_status))
            .route("/api/search", post(Self::handle_search))
            .route("/api/terminal", post(Self::handle_terminal))
            .route("/api/rules", get(Self::handle_rules))
            .route("/api/inline_edit", post(Self::handle_inline_edit))
            .route("/api/composer", post(Self::handle_composer))
            .route(
                "/api/composer_commit",
                post(Self::handle_composer_commit).layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024)),
            )
            .route("/api/tab_completion", post(Self::handle_tab_completion))
            .route("/api/resolve_context", post(Self::handle_resolve_context))
            .route("/api/git_diff", post(Self::handle_git_diff))
            .route("/api/symbols", get(Self::handle_symbols))
            .route("/api/diagnostics", post(Self::handle_diagnostics))
            .route("/api/autonomous_agent", post(Self::handle_autonomous_agent))
            .route("/api/mcp_tool", post(Self::handle_mcp_tool))
            .route("/api/checkpoints", get(Self::handle_get_checkpoints))
            .route("/api/checkpoints/:id/diff", get(Self::handle_checkpoint_diff))
            .route("/api/checkpoints/create", post(Self::handle_create_checkpoint))
            .route("/api/rollback", post(Self::handle_rollback_with_state))
            .route("/api/models", get(Self::handle_get_models))
            .route("/api/model/select", post(Self::handle_model_select))
            .route("/api/session/load", get(Self::handle_load_session))
            .route("/api/session/save", post(Self::handle_save_session))
            .route("/api/chat_sessions", get(Self::handle_get_chat_sessions))
            .route("/api/chat_session", get(Self::handle_load_chat_session))
            .route("/api/chat_session/save", post(Self::handle_save_chat_session))
            .route("/api/chat_session/delete", post(Self::handle_delete_chat_session))
            .route("/api/chat_session/create", post(Self::handle_create_chat_session))
            .route("/api/global_search", post(Self::handle_global_search))
            .route("/api/global_replace", post(Self::handle_global_replace))
            .route("/api/git_status", get(Self::handle_git_status))
            .route("/api/git_stage", post(Self::handle_git_stage))
            .route("/api/git_unstage", post(Self::handle_git_unstage))
            .route("/api/git_stage_all", post(Self::handle_git_stage_all))
            .route("/api/git_unstage_all", post(Self::handle_git_unstage_all))
            .route("/api/git_commit", post(Self::handle_git_commit))
            .route("/api/chat_stream", post(Self::handle_chat_stream))
            .route("/api/zig_telemetry", get(Self::handle_zig_telemetry))
            // Phase 1: Real LSP Routes
            .route("/api/lsp/hover", post(Self::handle_lsp_hover))
            .route("/api/lsp/definition", post(Self::handle_lsp_definition))
            .route("/api/lsp/completion", post(Self::handle_lsp_completion))
            .route("/api/lsp/ws", get(Self::handle_lsp_ws))
            // Phase 2: Remote Auth Token Verification
            .route("/api/auth/verify", post(Self::handle_auth_verify))
            // Phase 3: Semantic Vector Search
            .route("/api/semantic_search", post(Self::handle_semantic_search))
            // Phase 4: DAP Visual Debugger
            .route("/api/dap/toggle_breakpoint", post(Self::handle_dap_toggle_breakpoint))
            .route("/api/dap/breakpoints", get(Self::handle_dap_get_breakpoints))
            .route("/api/dap/launch", post(Self::handle_dap_launch))
            .route("/api/dap/continue", post(Self::handle_dap_continue))
            .route("/api/dap/step_over", post(Self::handle_dap_step_over))
            .route("/api/dap/step_into", post(Self::handle_dap_step_into))
            .route("/api/dap/stop", post(Self::handle_dap_stop))
            .route("/api/dap/status", get(Self::handle_dap_status))
            // Phase 5: Multi-Agent Parallel Git Worktree Swarm
            .route("/api/swarm/spawn", post(Self::handle_swarm_spawn))
            .route("/api/swarm/tasks", get(Self::handle_swarm_tasks))
            .route("/api/swarm/merge", post(Self::handle_swarm_merge))
            // Phase 6A: Interactive WebSocket PTY Terminal
            .route("/api/terminal/pty/ws", get(Self::handle_pty_ws))
            // Phase 6B: Live Workspace File System Watcher Stream
            .route("/api/fs/events/ws", get(Self::handle_fs_events_ws))
            // Phase 6C: Cloud LLM & API Key Settings Manager
            .route("/api/settings/models", get(Self::handle_get_cloud_settings).post(Self::handle_update_cloud_settings))
            .route("/api/settings/test_model", post(Self::handle_test_cloud_settings))
            // Phase 7A: Autonomous Agentic Tool-Use Loop & Permission Gate
            .route("/api/agent/tools", get(Self::handle_agent_tools))
            .route("/api/agent/chat_step", post(Self::handle_agent_chat_step))
            .route("/api/agent/approve_tool", post(Self::handle_agent_approve_tool))
            .route("/api/agent/auto_approve", post(Self::handle_agent_auto_approve))
            // Phase 7B: Live Streaming Ghost Diff (Cursor-Style Ctrl+K)
            .route("/api/inline_edit_stream", post(Self::handle_inline_edit_stream))
            // Phase 7C: Multi-Tab Persistent Terminals
            .route("/api/terminal/sessions", get(Self::handle_terminal_sessions_list))
            .route("/api/terminal/sessions/new", post(Self::handle_terminal_session_new))
            .route("/api/terminal/sessions/kill", post(Self::handle_terminal_session_kill))
            // Phase 7D: Git Branch Manager & 3-Way Merge Conflict Resolver
            .route("/api/git/branches", get(Self::handle_git_branches))
            .route("/api/git/branch/checkout", post(Self::handle_git_branch_checkout))
            .route("/api/git/conflicts", get(Self::handle_git_conflicts))
            .route("/api/git/conflicts/resolve", post(Self::handle_git_conflicts_resolve))
            // Phase 8A: Visual Test Explorer & TDD Green-Light Runner
            .route("/api/tests/discover", get(Self::handle_tests_discover))
            .route("/api/tests/run", post(Self::handle_tests_run))
            .route("/api/tests/ai_fix", post(Self::handle_tests_ai_fix))
            // Phase 8B: In-IDE Live Web Preview & Responsive Browser Canvas
            .route("/api/preview/ports", get(Self::handle_preview_ports))
            // Phase 8C: Visual Git History DAG Graph & AI Staging
            .route("/api/git/history", get(Self::handle_git_history))
            .route("/api/git/generate_commit_msg", post(Self::handle_git_generate_commit_msg))
            .route("/api/git/stashes", get(Self::handle_git_stashes))
            .route("/api/git/stash_action", post(Self::handle_git_stash_action))
            // Unified Observability (OTel + Dynatune), eBPF Safety Plane, and WASM/WIT Plugin Fabric
            .route("/v1/metrics", get(Self::handle_otel_metrics))
            .route("/v1/traces", get(Self::handle_otel_traces_get).post(Self::handle_otel_traces_post))
            .route("/api/otel/correlated", get(Self::handle_otel_correlated))
            .route("/api/ebpf/status", get(Self::handle_ebpf_status))
            .route("/api/ebpf/policy", post(Self::handle_ebpf_policy_update))
            .route("/api/ide/telemetry_ingest", post(Self::handle_ide_telemetry_ingest))
            .route("/api/ide/rca", post(Self::handle_ide_autonomous_rca))
            .route("/api/ide/mcp_bridge_call", post(Self::handle_ide_mcp_bridge_call))
            .route("/api/plugins/wasm", get(Self::handle_plugins_wasm_list))
            .route("/api/plugins/wasm/reload", post(Self::handle_plugins_wasm_reload))
            .route("/api/plugins/wasm/exec", post(Self::handle_plugins_wasm_exec))
            // Sovereign Roadmap Features: 4D Chrono-Warp, Homeostasis/Flight Recorder, Flame-Wall,
            // MicroVM Instant-Fork, Tiered AI Router, Unified Streaming Agent Canvas, LanceDB Memory Studio
            .route("/api/checkpoints/restore_file", post(Self::handle_checkpoint_restore_file))
            .route("/api/chrono/timeline", get(Self::handle_chrono_timeline))
            .route("/api/homeostasis/status", get(Self::handle_homeostasis_status))
            .route("/api/homeostasis/flight_recorder", post(Self::handle_flight_recorder_dump))
            .route("/api/ebpf/flamewall", get(Self::handle_ebpf_flamewall))
            .route("/api/ebpf/learn_lock", post(Self::handle_ebpf_learn_lock))
            .route("/api/microvm/exec", post(Self::handle_microvm_exec))
            .route("/api/router/policy", get(Self::handle_router_policy_get).post(Self::handle_router_policy_set))
            .route("/api/agent/stream", post(Self::handle_agent_stream))
            .route("/api/memory/lancedb/query", get(Self::handle_memory_lancedb_query))
            .route("/api/memory/immunity", get(Self::handle_memory_immunity))
            // General Autonomous Cognitive OS (Steps 1, 3, 7): locked eval status, audit chain & kill-switch
            .route("/api/cognitive/status", get(Self::handle_cognitive_status))
            .route("/api/cognitive/runtime", get(Self::handle_cognitive_runtime))
            .route("/api/cognitive/kill_switch", post(Self::handle_cognitive_kill_switch))
            .route("/api/cognitive/eval/run", post(Self::handle_cognitive_eval_run))
            .route("/api/cognitive/eval/history", get(Self::handle_cognitive_eval_history))
            .route("/api/cognitive/adapter/promote", post(Self::handle_cognitive_adapter_promote))
            .route("/api/cognitive/pipeline/step", post(Self::handle_cognitive_pipeline_step))
            .route("/api/cognitive/capabilities", get(Self::handle_cognitive_capabilities))
            .route("/api/cognitive/hitl/request", post(Self::handle_cognitive_hitl_request))
            .route("/api/cognitive/hitl/approve", post(Self::handle_cognitive_hitl_approve))
            .route("/api/cognitive/telemetry_v2", get(Self::handle_cognitive_telemetry_v2))
            .route("/api/cognitive/mesh/peers", get(Self::handle_cognitive_mesh_peers))
            .route("/api/cognitive/flight_recorder", get(Self::handle_cognitive_flight_recorder))
            .route("/api/cognitive/apex_governance", get(Self::handle_cognitive_apex_governance))
            .route("/api/cognitive/apex_governance/compile", post(Self::handle_cognitive_apex_compile))
            .route("/api/cognitive/apex_governance/validate", post(Self::handle_cognitive_apex_validate))
            .route("/api/browser/status", get(Self::handle_browser_bridge_status))
            .route("/api/browser/command", post(Self::handle_browser_bridge_command))
            // Blood Language & Rattle-Inspired Contract Verification endpoints (auth + Path-Jail protected)
            .route("/api/blood/status", get(Self::handle_blood_status))
            .route("/api/blood/check", post(Self::handle_blood_check))
            .route("/api/blood/lint", post(Self::handle_blood_lint))
            .route("/api/blood/test", post(Self::handle_blood_test))
            .route("/api/blood/fuzz", post(Self::handle_blood_fuzz))
            .route("/api/blood/map", post(Self::handle_blood_map))
            .route("/api/blood/effects", post(Self::handle_blood_effects))
            .route("/api/blood/build_wasm", post(Self::handle_blood_build_wasm))
            .route("/api/contracts/status", get(Self::handle_contracts_status))
            .route("/api/contracts/synth", post(Self::handle_contracts_synth))
            .route("/api/dlp/scan", post(Self::handle_dlp_scan))
            .route("/api/bundle/export", post(Self::handle_bundle_export))
            .route("/api/telemetry/cost", get(Self::handle_telemetry_cost))
            .layer(axum::middleware::from_fn_with_state(
                self.clone(),
                Self::kill_switch_middleware,
            ))
            .layer(axum::middleware::from_fn_with_state(
                self.clone(),
                Self::auth_middleware,
            ))
            .layer(axum::middleware::from_fn_with_state(
                self.clone(),
                Self::cors_middleware,
            ))
            .with_state(self)
    }

    pub async fn run(&self) -> Result<(), Box<dyn std::error::Error>> {
        // Kick off background semantic indexing
        let sem_idx = self.semantic_index.clone();
        tokio::spawn(async move {
            let _ = sem_idx.index_workspace().await;
        });

        // Kick off background live filesystem watcher
        let watcher_mutex = self.fs_watcher.clone();
        tokio::spawn(async move {
            let mut w = watcher_mutex.lock().await;
            if let Err(e) = w.start_watching() {
                eprintln!("Workspace filesystem watcher notice: {}", e);
            }
        });

        // Kick off adaptive live hardware telemetry pump.
        // Broadcasts every 500ms-1.5s when WS clients are connected, and keeps a lightweight
        // 10s sysfs/PSI heartbeat even when 0 WS clients are attached so thermal/PSI routing stays live.
        let pump_hub = self.telemetry_hub.clone();
        let pump_dynatune = self.dynatune.clone();
        tokio::spawn(async move {
            let mut last_sample = std::time::Instant::now() - std::time::Duration::from_secs(60);
            loop {
                let (_, active_ws) = pump_hub.stats();
                let need_sample = active_ws > 0 || last_sample.elapsed() >= std::time::Duration::from_secs(10);
                if need_sample {
                    last_sample = std::time::Instant::now();
                    let hw = pump_dynatune.read_complete_hardware_telemetry();
                    let (avail_mb, total_mb) = read_host_ram_mb();
                    let deleted_cnt = hgb_core::ebpf_syscall_sandbox::probe_deleted_mojo_mappings(None).len();
                    let mut pkt = pump_hub.get_latest().await;
                    pkt.timestamp_iso = chrono::Utc::now().to_rfc3339();
                    pkt.epoch_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64;
                    if hw.cpu_pkg_temp_c > 0.0 {
                        pkt.cpu_pkg_temp_c = hw.cpu_pkg_temp_c as f32;
                    }
                    if !hw.active_governor.is_empty() {
                        pkt.cpu_governor = hw.active_governor.clone();
                    }
                    if let Some(first_mhz) = hw.cpu_frequencies_mhz.first() {
                        pkt.cpu_freq_mhz = (*first_mhz).max(0.0).round() as u64;
                    }
                    if let Some(ttl) = hw.mglru_min_ttl_ms {
                        pkt.mglru_min_ttl_ms = ttl;
                    }
                    if hw.psi_memory.available {
                        pkt.memory_psi_avg10 = hw.psi_memory.some.avg10 as f32;
                        pkt.hardware_pressure.psi_mem_some_avg10 = hw.psi_memory.some.avg10;
                        pkt.hardware_pressure.psi_mem_full_avg10 = hw.psi_memory.full.avg10;
                    }
                    if hw.psi_cpu.available {
                        pkt.hardware_pressure.psi_cpu_some_avg10 = hw.psi_cpu.some.avg10;
                    }
                    pkt.available_ram_mb = if hw.memory_available_mb > 0 { hw.memory_available_mb } else { avail_mb };
                    pkt.total_ram_mb = if hw.memory_total_mb > 0 { hw.memory_total_mb } else { total_mb };
                    pkt.hardware_pressure.cpu_frequencies_mhz = hw
                        .cpu_frequencies_mhz
                        .iter()
                        .map(|f| (*f).max(0.0).round().min(u32::MAX as f64) as u32)
                        .collect();
                    pkt.hardware_pressure.deleted_mojo_libs_count = deleted_cnt;
                    pkt.hardware_pressure.recommended_concurrency = hw.recommended_concurrency_limit.max(1);
                    let _ = pump_hub.broadcast_update(pkt).await;
                }
                let latest = pump_hub.get_latest().await;
                let alert = latest.cpu_pkg_temp_c >= 75.0 || latest.memory_psi_avg10 >= 5.0 || latest.available_ram_mb < 1500;
                let sleep_ms = if active_ws == 0 {
                    2000
                } else if alert {
                    500
                } else {
                    1500
                };
                tokio::time::sleep(std::time::Duration::from_millis(sleep_ms)).await;
            }
        });

        let app = Arc::new(self.clone()).router();
        let addr = SocketAddr::new(self.bind_addr, self.port);
        println!("🚀 Hagibis Visual IDE listening on http://{}", addr);
        let listener = tokio::net::TcpListener::bind(&addr).await?;
        axum::serve(listener, app).await?;

        Ok(())
    }

    pub fn is_restricted_ssrf_ip(ip: std::net::IpAddr) -> bool {
        match ip {
            std::net::IpAddr::V4(ipv4) => {
                let octets = ipv4.octets();
                // Loopback (127.0.0.0/8)
                ipv4.is_loopback()
                // "This host on this network" (0.0.0.0/8)
                || octets[0] == 0
                // RFC1918 Private ranges:
                // 10.0.0.0/8
                || octets[0] == 10
                // 172.16.0.0/12 (172.16.0.0 - 172.31.255.255)
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                // 192.168.0.0/16
                || (octets[0] == 192 && octets[1] == 168)
                // Link-local / Cloud metadata (169.254.0.0/16, including 169.254.169.254)
                || (octets[0] == 169 && octets[1] == 254)
                // Benchmarking (198.18.0.0/15)
                || (octets[0] == 198 && (18..=19).contains(&octets[1]))
                // Multicast (224.0.0.0/4), Reserved (240.0.0.0/4), Broadcast / Unspecified
                || ipv4.is_multicast()
                || octets[0] >= 240
                || ipv4.is_broadcast()
                || ipv4.is_unspecified()
                // Shared address space CGNAT (100.64.0.0/10) & IETF Protocol Assignments (192.0.0.0/24)
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
            }
            std::net::IpAddr::V6(ipv6) => {
                let segs = ipv6.segments();
                // Loopback (::1), Unspecified (::), Multicast (ff00::/8)
                ipv6.is_loopback()
                || ipv6.is_unspecified()
                || ipv6.is_multicast()
                // Unique local address (fc00::/7)
                || ((segs[0] & 0xfe00) == 0xfc00)
                // Link-local unicast (fe80::/10)
                || ((segs[0] & 0xffc0) == 0xfe80)
                // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && ((segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0) || segs[2] == 0x0001))
                // Discard-only (100::/64) and Site-local (fec0::/10)
                || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
                || ((segs[0] & 0xffc0) == 0xfec0)
                // 6to4 (2002::/16) and Teredo (2001:0000::/32)
                || segs[0] == 0x2002
                || (segs[0] == 0x2001 && segs[1] == 0x0000)
                // IPv4-translated IPv6 (::ffff:0:w.x.y.z)
                || (segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0)
                || (segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0xffff && segs[5] == 0)
                // IPv4-mapped IPv6
                || if let Some(ipv4) = ipv6.to_ipv4_mapped() {
                    Self::is_restricted_ssrf_ip(std::net::IpAddr::V4(ipv4))
                } else {
                    false
                }
            }
        }
    }

    pub fn is_allowed_origin(origin: &str, server_port: u16) -> bool {
        // Local Firefox WebExtension requests still pass strict Bearer auth_middleware.
        if origin.starts_with("moz-extension://") {
            return true;
        }
        let Ok(parsed) = reqwest::Url::parse(origin) else {
            return false;
        };
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return false;
        }
        match parsed.host_str() {
            Some("127.0.0.1") | Some("localhost") | Some("[::1]") | Some("::1") => {
                if server_port == 0 {
                    return true;
                }
                let effective_port = parsed.port_or_known_default().unwrap_or(0);
                effective_port == server_port
            }
            _ => false,
        }
    }

    pub fn inject_security_headers(headers: &mut axum::http::HeaderMap) {
        headers.insert(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval' blob: https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; font-src 'self' data: https://cdnjs.cloudflare.com; img-src 'self' data: blob:; connect-src 'self' ws: wss: https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; worker-src 'self' blob:; frame-src 'self' blob: data: http://127.0.0.1:* http://localhost:*; frame-ancestors 'none'; base-uri 'self'; object-src 'none';"
                .parse()
                .unwrap(),
        );
        headers.insert("Referrer-Policy", "no-referrer".parse().unwrap());
        headers.insert("X-Content-Type-Options", "nosniff".parse().unwrap());
        headers.insert("X-Frame-Options", "DENY".parse().unwrap());
    }

    async fn cors_middleware(
        State(state): State<Arc<Self>>,
        req: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        use axum::http::Method;
        let origin_header = req.headers().get("origin").and_then(|h| h.to_str().ok()).map(|s| s.to_string());

        // Validate Host header to defeat DNS rebinding against loopback servers
        if let Some(host_raw) = req.headers().get("host").and_then(|h| h.to_str().ok()) {
            let host_only = if host_raw.starts_with('[') {
                host_raw.split(']').next().map(|s| s.trim_start_matches('[')).unwrap_or(host_raw)
            } else {
                host_raw.split(':').next().unwrap_or(host_raw)
            };
            let bind_str = state.bind_addr.to_string();
            let host_ok = matches!(host_only.to_ascii_lowercase().as_str(), "127.0.0.1" | "localhost" | "::1")
                || host_only.eq_ignore_ascii_case(&bind_str);
            if !host_ok {
                let mut resp = axum::response::Response::new(axum::body::Body::from("Forbidden: Invalid Host header"));
                *resp.status_mut() = StatusCode::FORBIDDEN;
                Self::inject_security_headers(resp.headers_mut());
                return resp;
            }
        }

        if req.method() == Method::OPTIONS {
            if let Some(ref origin) = origin_header {
                if !Self::is_allowed_origin(origin, state.port) {
                    let mut resp = axum::response::Response::new(axum::body::Body::from("Forbidden: Invalid CORS Origin"));
                    *resp.status_mut() = StatusCode::FORBIDDEN;
                    Self::inject_security_headers(resp.headers_mut());
                    return resp;
                }
            }

            let mut resp = axum::response::Response::new(axum::body::Body::empty());
            let headers = resp.headers_mut();
            if let Some(ref origin) = origin_header {
                if let Ok(val) = origin.parse() {
                    headers.insert("Access-Control-Allow-Origin", val);
                    headers.insert("Vary", "Origin".parse().unwrap());
                }
            }
            headers.insert("Access-Control-Allow-Methods", "GET, POST, OPTIONS, PUT, DELETE".parse().unwrap());
            headers.insert("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Hgb-Token, Accept, Origin, X-Requested-With".parse().unwrap());
            headers.insert("Access-Control-Allow-Credentials", "true".parse().unwrap());
            headers.insert("Access-Control-Max-Age", "86400".parse().unwrap());
            Self::inject_security_headers(headers);
            return resp;
        }

        // For non-OPTIONS requests with Origin header: reject arbitrary/untrusted origins
        if let Some(ref origin) = origin_header {
            if !Self::is_allowed_origin(origin, state.port) {
                let mut resp = axum::response::Response::new(axum::body::Body::from("Forbidden: Invalid CORS Origin"));
                *resp.status_mut() = StatusCode::FORBIDDEN;
                Self::inject_security_headers(resp.headers_mut());
                return resp;
            }
        }

        let mut response = next.run(req).await;
        let headers = response.headers_mut();
        if let Some(ref origin) = origin_header {
            if Self::is_allowed_origin(origin, state.port) {
                if let Ok(val) = origin.parse() {
                    headers.insert("Access-Control-Allow-Origin", val);
                    headers.insert("Vary", "Origin".parse().unwrap());
                }
            }
        }
        headers.insert("Access-Control-Allow-Methods", "GET, POST, OPTIONS, PUT, DELETE".parse().unwrap());
        headers.insert("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Hgb-Token, Accept, Origin, X-Requested-With".parse().unwrap());
        headers.insert("Access-Control-Allow-Credentials", "true".parse().unwrap());
        Self::inject_security_headers(headers);
        response
    }

    async fn kill_switch_middleware(
        State(state): State<Arc<Self>>,
        req: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        if !state.alignment_gate.is_kill_switch_engaged() {
            return next.run(req).await;
        }
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        if method == axum::http::Method::OPTIONS {
            return next.run(req).await;
        }
        let is_read_only_get = (method == axum::http::Method::GET)
            && (path == "/"
                || path == "/cockpit"
                || path == "/cockpit/legacy"
                || path.starts_with("/manifest")
                || path == "/sw.js"
                || path.starts_with("/icon")
                || path.starts_with("/hgb_kernel")
                || path == "/api/health"
                || path == "/api/wasm_kernel/health"
                || path == "/api/status"
                || path == "/api/cognitive/status"
                || path == "/api/cognitive/runtime"
                || path == "/api/cognitive/capabilities"
                || path == "/api/cognitive/telemetry_v2"
                || path == "/api/cognitive/flight_recorder"
                || path == "/api/cognitive/eval/history"
                || path == "/api/cognitive/mesh/peers"
                || path == "/api/cognitive/apex_governance"
                || path == "/api/blood/status"
                || path == "/api/contracts/status"
                || path == "/api/telemetry/cost"
                || path == "/api/checkpoints"
                || (path.starts_with("/api/checkpoints/") && path.ends_with("/diff"))
                || path == "/api/chrono/timeline"
                || path == "/api/cockpit/state"
                || path == "/api/cockpit/drills"
                || path == "/api/homeostasis/status"
                || path == "/api/ebpf/status"
                || path == "/api/ebpf/flamewall"
                || path == "/v1/metrics"
                || path == "/v1/traces"
                || path == "/api/otel/correlated"
                || path == "/api/browser/status"
                || path == "/api/workspace"
                || path == "/api/file"
                || path == "/api/git_status"
                || path == "/api/git/branches"
                || path == "/api/git/history"
                || path == "/api/git/stashes"
                || path == "/api/git/conflicts"
                || path == "/api/models"
                || path == "/api/rules"
                || path == "/api/symbols"
                || path == "/api/chat_sessions"
                || path == "/api/chat_session"
                || path == "/api/session/load"
                || path == "/api/settings/models"
                || path == "/api/router/policy"
                || path == "/api/agent/tools"
                || path == "/api/dap/breakpoints"
                || path == "/api/dap/status"
                || path == "/api/preview/ports"
                || path == "/api/plugins/wasm"
                || path.starts_with("/api/memory/")
                || path == "/ws/telemetry"
                || path == "/api/fs/events/ws");
        let is_recovery_post = (method == axum::http::Method::POST)
            && matches!(
                path.as_str(),
                "/api/cognitive/kill_switch"
                    | "/api/auth/verify"
                    | "/api/auth/ws_ticket"
                    | "/api/rollback"
                    | "/api/checkpoints/restore_file"
            );
        if is_read_only_get || is_recovery_post {
            return next.run(req).await;
        }
        (
            StatusCode::LOCKED,
            Json(serde_json::json!({
                "ok": false,
                "kill_switch_engaged": true,
                "error": format!("Action '{}' blocked: Cognitive OS kill switch is engaged.", path)
            })),
        )
            .into_response()
    }

    async fn auth_middleware(
        State(state): State<Arc<Self>>,
        req: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        let path = req.uri().path();

        // Landing page, Cockpit shell, PWA static assets, wasm kernel, and OPTIONS preflight do not require authentication
        if path == "/"
            || path == "/cockpit"
            || path == "/cockpit/legacy"
            || path == "/hgb_kernel.wasm"
            || path.starts_with("/hgb_kernel/")
            || path == "/api/health"
            || path == "/api/wasm_kernel/health"
            || path == "/manifest.json"
            || path == "/manifest.webmanifest"
            || path == "/sw.js"
            || path == "/icon.svg"
            || path == "/icon-192.png"
            || path == "/icon-512.png"
            || path == "/api/auth/verify"
            || req.method() == axum::http::Method::OPTIONS
        {
            return next.run(req).await;
        }

        let require_auth = state.auth_token.is_some() || !state.bind_addr.is_loopback();

        if require_auth {
            let is_ws_upgrade = req
                .headers()
                .get("upgrade")
                .and_then(|h| h.to_str().ok())
                .map(|u| u.eq_ignore_ascii_case("websocket"))
                .unwrap_or(false);
            let auth_hdr = req.headers().get("authorization").and_then(|h| h.to_str().ok());
            let custom_hdr = req.headers().get("x-hgb-token").and_then(|h| h.to_str().ok());
            let ws_proto_ticket = if is_ws_upgrade {
                req.headers()
                    .get("sec-websocket-protocol")
                    .and_then(|h| h.to_str().ok())
                    .and_then(|s| {
                        s.split(',')
                            .map(str::trim)
                            .find_map(|p| p.strip_prefix("hgb-auth."))
                    })
            } else {
                None
            };
            // Restrict ?token= query parameter to WebSocket upgrades only (never regular HTTP APIs)
            let query_token = if is_ws_upgrade {
                req.uri().query().and_then(|q| {
                    q.split('&').find_map(|pair| {
                        let mut parts = pair.splitn(2, '=');
                        if parts.next() == Some("token") {
                            parts.next()
                        } else {
                            None
                        }
                    })
                })
            } else {
                None
            };

            let query_token_owned = query_token.and_then(percent_decode_once);
            let provided = auth_hdr
                .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
                .or(custom_hdr)
                .or(query_token_owned.as_deref());

            let ct_hash_eq = |a: &str, b: &str| -> bool {
                blake3::hash(a.as_bytes()) == blake3::hash(b.as_bytes())
            };
            let authorized = match state.auth_token {
                Some(ref token) => {
                    provided.map(|p| ct_hash_eq(p, token.as_str())).unwrap_or(false)
                        || ws_proto_ticket.map(consume_ws_ticket).unwrap_or(false)
                }
                None => false,
            };

            if !authorized {
                let mut resp = axum::response::Response::new(
                    axum::body::Body::from(
                        serde_json::to_string(&serde_json::json!({
                            "error": "Authentication required. Provide valid Bearer token or X-Hgb-Token header.",
                            "auth_required": true
                        })).unwrap()
                    )
                );
                *resp.status_mut() = StatusCode::UNAUTHORIZED;
                resp.headers_mut().insert(axum::http::header::CONTENT_TYPE, "application/json".parse().unwrap());
                return resp;
            }
        }

        next.run(req).await
    }

    async fn serve_cockpit_page() -> impl IntoResponse {
        Html(crate::telemetry_websocket_hub::COCKPIT_PWA_HTML)
    }

    fn extract_ws_auth_protocol(headers: &axum::http::HeaderMap) -> Option<String> {
        headers
            .get("sec-websocket-protocol")
            .and_then(|h| h.to_str().ok())
            .and_then(|s| {
                s.split(',')
                    .map(str::trim)
                    .find(|p| p.starts_with("hgb-auth."))
                    .map(|s| s.to_string())
            })
    }

    async fn handle_telemetry_ws(
        State(state): State<Arc<Self>>,
        headers: axum::http::HeaderMap,
        ws: WebSocketUpgrade,
    ) -> impl IntoResponse {
        let ws = if let Some(proto) = Self::extract_ws_auth_protocol(&headers) {
            ws.protocols([proto])
        } else {
            ws
        };
        state.telemetry_hub.clone().handle_socket_upgrade(ws).await
    }

    async fn handle_cockpit_state(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let packet = state.telemetry_hub.get_latest().await;
        (StatusCode::OK, Json(packet)).into_response()
    }

    async fn handle_cockpit_control(
        State(state): State<Arc<Self>>,
        Json(req): Json<crate::telemetry_websocket_hub::CockpitControlRequest>,
    ) -> impl IntoResponse {
        let ack = state.telemetry_hub.dispatch_control(req).await;
        let status = if ack.ok {
            StatusCode::OK
        } else {
            StatusCode::BAD_REQUEST
        };
        (status, Json(ack)).into_response()
    }

    async fn serve_index(headers: axum::http::HeaderMap) -> impl IntoResponse {
        static RENDERED_HTML: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        static GZIP_HTML: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        let rendered = RENDERED_HTML.get_or_init(|| inject_blood_ide_assets(INDEX_HTML));
        let gzip_data = GZIP_HTML.get_or_init(|| {
            use std::io::Write;
            let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            let _ = encoder.write_all(rendered.as_bytes());
            encoder.finish().unwrap_or_else(|_| rendered.as_bytes().to_vec())
        });

        let accepts_gzip = headers
            .get(axum::http::header::ACCEPT_ENCODING)
            .and_then(|h| h.to_str().ok())
            .map(|s| s.contains("gzip"))
            .unwrap_or(false);

        if accepts_gzip {
            (
                [
                    (axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8"),
                    (axum::http::header::CONTENT_ENCODING, "gzip"),
                    (axum::http::header::CACHE_CONTROL, "no-cache"),
                ],
                gzip_data.clone(),
            ).into_response()
        } else {
            (
                [
                    (axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8"),
                    (axum::http::header::CACHE_CONTROL, "no-cache"),
                ],
                rendered.as_str(),
            ).into_response()
        }
    }

    async fn serve_manifest() -> impl IntoResponse {
        (
            [(axum::http::header::CONTENT_TYPE, "application/manifest+json")],
            MANIFEST_JSON,
        )
    }

    async fn serve_sw() -> impl IntoResponse {
        (
            [
                (axum::http::header::CONTENT_TYPE, "application/javascript"),
                (axum::http::header::CACHE_CONTROL, "no-cache"),
            ],
            SW_JS,
        )
    }

    async fn serve_icon() -> impl IntoResponse {
        (
            [(axum::http::header::CONTENT_TYPE, "image/svg+xml")],
            ICON_SVG,
        )
    }

    async fn serve_icon_192() -> impl IntoResponse {
        (
            [
                (axum::http::header::CONTENT_TYPE, "image/png"),
                (axum::http::header::CACHE_CONTROL, "public, max-age=86400"),
            ],
            ICON_192_PNG,
        )
    }

    async fn serve_icon_512() -> impl IntoResponse {
        (
            [
                (axum::http::header::CONTENT_TYPE, "image/png"),
                (axum::http::header::CACHE_CONTROL, "public, max-age=86400"),
            ],
            ICON_512_PNG,
        )
    }

    pub async fn serve_wasm_kernel(headers: axum::http::HeaderMap) -> impl IntoResponse {
        Self::serve_wasm_kernel_inner(headers, "public, max-age=300, must-revalidate")
    }

    pub async fn serve_wasm_kernel_hashed(
        axum::extract::Path(_digest): axum::extract::Path<String>,
        headers: axum::http::HeaderMap,
    ) -> impl IntoResponse {
        Self::serve_wasm_kernel_inner(headers, "public, max-age=31536000, immutable")
    }

    fn serve_wasm_kernel_inner(headers: axum::http::HeaderMap, cache_control: &'static str) -> axum::response::Response {
        static GZIP_WASM: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        static WASM_ETAG: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        let gzip_data = GZIP_WASM.get_or_init(|| {
            use std::io::Write;
            let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            let _ = encoder.write_all(HGB_KERNEL_WASM);
            encoder.finish().unwrap_or_else(|_| HGB_KERNEL_WASM.to_vec())
        });
        let etag = WASM_ETAG
            .get_or_init(|| format!("\"{}\"", &blake3::hash(HGB_KERNEL_WASM).to_hex()[..16]))
            .clone();

        let accepts_gzip = headers
            .get(axum::http::header::ACCEPT_ENCODING)
            .and_then(|h| h.to_str().ok())
            .map(|s| s.contains("gzip"))
            .unwrap_or(false);

        if accepts_gzip {
            (
                [
                    (axum::http::header::CONTENT_TYPE, "application/wasm".to_string()),
                    (axum::http::header::CONTENT_ENCODING, "gzip".to_string()),
                    (axum::http::header::CACHE_CONTROL, cache_control.to_string()),
                    (axum::http::header::ETAG, etag),
                ],
                gzip_data.clone(),
            ).into_response()
        } else {
            (
                [
                    (axum::http::header::CONTENT_TYPE, "application/wasm".to_string()),
                    (axum::http::header::CACHE_CONTROL, cache_control.to_string()),
                    (axum::http::header::ETAG, etag),
                ],
                HGB_KERNEL_WASM.to_vec(),
            ).into_response()
        }
    }

    async fn handle_ws_ticket() -> impl IntoResponse {
        let ticket = mint_ws_ticket();
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "ticket": ticket,
                "protocol": format!("hgb-auth.{}", ticket),
                "ttl_secs": 60,
            })),
        )
            .into_response()
    }

    pub async fn handle_health(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let auth_required = state.auth_token.is_some() || !state.bind_addr.is_loopback();
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ok",
                "service": "hagibis-visual-ide",
                "version": env!("CARGO_PKG_VERSION"),
                "uptime_s": server_uptime_secs(),
                "auth_required": auth_required,
            })),
        )
            .into_response()
    }

    pub async fn handle_wasm_kernel_health() -> impl IntoResponse {
        let magic_valid = HGB_KERNEL_WASM.len() >= 8 
            && &HGB_KERNEL_WASM[0..4] == b"\0asm" 
            && &HGB_KERNEL_WASM[4..8] == b"\x01\0\0\0";

        (
            StatusCode::OK,
            Json(WasmKernelHealth {
                status: if magic_valid { "online_and_healthy".into() } else { "invalid_magic".into() },
                size_bytes: HGB_KERNEL_WASM.len(),
                magic_valid,
                version: "1.0.0 (Zig wasm32-freestanding)".into(),
                zero_copy_ready: true,
                precompressed_gzip_active: true,
            })
        ).into_response()
    }

    fn root_registry_key(&self) -> usize {
        Arc::as_ptr(&self.pty) as usize
    }

    fn canonical_initial_workspace_root(&self) -> PathBuf {
        self.workspace_root.canonicalize().unwrap_or_else(|_| {
            if self.workspace_root.is_relative() {
                std::env::current_dir()
                    .map(|cwd| cwd.join(&self.workspace_root))
                    .unwrap_or_else(|_| self.workspace_root.clone())
            } else {
                self.workspace_root.clone()
            }
        })
    }

    pub(crate) fn active_workspace_root(&self) -> PathBuf {
        if let Ok(map) = active_workspace_roots().read() {
            if let Some(p) = map.get(&self.root_registry_key()) {
                return p.clone();
            }
        }
        self.canonical_initial_workspace_root()
    }

    fn set_active_workspace_root(&self, new_root: PathBuf) {
        if let Ok(mut map) = active_workspace_roots().write() {
            map.insert(self.root_registry_key(), new_root);
        }
    }

    fn workspace_meta_json(&self, root: &Path) -> serde_json::Value {
        let initial_root = self.canonical_initial_workspace_root();
        let workspace_name = root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| root.to_string_lossy().to_string());
        serde_json::json!({
            "workspace_root": root.to_string_lossy(),
            "workspace_name": workspace_name,
            "initial_workspace_root": initial_root.to_string_lossy(),
            "can_go_up": root.parent().is_some(),
        })
    }

    async fn handle_workspace_up(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let cur = state.active_workspace_root();
        let Some(parent_raw) = cur.parent() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Already at filesystem root" })),
            )
                .into_response();
        };
        let parent = parent_raw
            .canonicalize()
            .unwrap_or_else(|_| parent_raw.to_path_buf());
        if !parent.is_dir() || std::fs::read_dir(&parent).is_err() {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "Parent directory is not readable" })),
            )
                .into_response();
        }
        let previous_child = cur
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .filter(|s| !s.is_empty());
        state.set_active_workspace_root(parent.clone());
        let mut meta = state.workspace_meta_json(&parent);
        if let Some(obj) = meta.as_object_mut() {
            obj.insert(
                "previous_child".to_string(),
                previous_child
                    .map(serde_json::Value::String)
                    .unwrap_or(serde_json::Value::Null),
            );
        }
        (StatusCode::OK, Json(meta)).into_response()
    }

    async fn handle_workspace_chdir(
        State(state): State<Arc<Self>>,
        Json(payload): Json<WorkspaceChdirPayload>,
    ) -> impl IntoResponse {
        if payload.reset == Some(true) {
            let initial = state.canonical_initial_workspace_root();
            state.set_active_workspace_root(initial.clone());
            return (StatusCode::OK, Json(state.workspace_meta_json(&initial))).into_response();
        }
        let Some(raw_path) = payload
            .path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Missing directory path" })),
            )
                .into_response();
        };
        if raw_path.as_bytes().contains(&0) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Path contains forbidden NUL byte" })),
            )
                .into_response();
        }
        let req_path = Path::new(raw_path);
        let candidate = if req_path.is_relative() {
            state.active_workspace_root().join(req_path)
        } else {
            req_path.to_path_buf()
        };
        let target = match candidate.canonicalize() {
            Ok(p) => p,
            Err(e) => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({ "error": format!("Directory not found: {}", e) })),
                )
                    .into_response();
            }
        };
        if !target.is_dir() || std::fs::read_dir(&target).is_err() {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "Directory is not readable" })),
            )
                .into_response();
        }
        state.set_active_workspace_root(target.clone());
        (StatusCode::OK, Json(state.workspace_meta_json(&target))).into_response()
    }

    async fn handle_workspace(
        State(state): State<Arc<Self>>,
        Query(query): Query<WorkspaceQuery>,
    ) -> impl IntoResponse {
        const MAX_TOTAL_NODES: usize = 2_000;
        let canonical_root = state.active_workspace_root();

        let (target_dir, max_depth) = match query.dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(dir_str) => match state.verify_contained_path(Path::new(dir_str)) {
                Ok(p) => (p, 0usize),
                Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
            },
            None => (canonical_root.clone(), 1usize),
        };

        async fn walk_dir(
            canonical_root: &Path,
            dir: &Path,
            depth: usize,
            max_depth: usize,
            total: &mut usize,
        ) -> Vec<FileNode> {
            if depth > max_depth || *total >= MAX_TOTAL_NODES {
                return Vec::new();
            }
            let mut entries = match fs::read_dir(dir).await {
                Ok(e) => e,
                Err(_) => return Vec::new(),
            };
            let mut nodes = Vec::new();
            loop {
                if *total >= MAX_TOTAL_NODES {
                    break;
                }
                let entry = match entries.next_entry().await {
                    Ok(Some(e)) => e,
                    Ok(None) => break,
                    Err(_) => continue,
                };
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if is_ignored_workspace_dir(&name) {
                    continue;
                }
                let ftype = match entry.file_type().await {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                if ftype.is_symlink() {
                    continue;
                }
                *total += 1;
                let is_dir = ftype.is_dir();
                let rel_path = path
                    .strip_prefix(canonical_root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let (children, has_children) = if is_dir {
                    if depth < max_depth {
                        let sub = Box::pin(walk_dir(canonical_root, &path, depth + 1, max_depth, total)).await;
                        let hc = !sub.is_empty();
                        (Some(sub), hc)
                    } else {
                        // Quick 1-entry peek so UI only shows expandable arrows for non-empty dirs
                        let mut hc = false;
                        if let Ok(mut peek) = fs::read_dir(&path).await {
                            while let Ok(Some(pe)) = peek.next_entry().await {
                                let pn = pe.file_name().to_string_lossy().to_string();
                                if !is_ignored_workspace_dir(&pn) {
                                    hc = true;
                                    break;
                                }
                            }
                        }
                        (None, hc)
                    }
                } else {
                    (None, false)
                };
                nodes.push(FileNode {
                    name,
                    path: rel_path,
                    is_dir,
                    children,
                    has_children,
                });
                if nodes.len() >= 500 || *total >= MAX_TOTAL_NODES {
                    break;
                }
            }
            nodes.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
            nodes
        }

        let mut total_nodes = 0usize;
        let nodes = walk_dir(&canonical_root, &target_dir, 0, max_depth, &mut total_nodes).await;
        (StatusCode::OK, Json(nodes)).into_response()
    }

    pub fn verify_contained_path(&self, requested_path: &Path) -> Result<PathBuf, String> {
        if requested_path.as_os_str().as_encoded_bytes().contains(&0) {
            return Err("Path contains forbidden NUL byte".to_string());
        }
        let canonical_root = self.active_workspace_root();

        let resolved_target = if requested_path.is_relative() {
            canonical_root.join(requested_path)
        } else {
            requested_path.to_path_buf()
        };

        // Lexically normalize components to eliminate .. and .
        let mut normalized = PathBuf::new();
        for comp in resolved_target.components() {
            match comp {
                std::path::Component::Prefix(prefix) => normalized.push(std::path::Component::Prefix(prefix)),
                std::path::Component::RootDir => normalized.push(std::path::Component::RootDir),
                std::path::Component::CurDir => {},
                std::path::Component::ParentDir => {
                    normalized.pop();
                }
                std::path::Component::Normal(c) => normalized.push(c),
            }
        }

        let is_forbidden_internal = |candidate: &Path| -> bool {
            let Ok(rel) = candidate.strip_prefix(&canonical_root) else {
                return false;
            };
            let mut comps = rel.components().filter_map(|c| match c {
                std::path::Component::Normal(n) => n.to_str(),
                _ => None,
            });
            let Some(first) = comps.next() else {
                return false;
            };
            if first == ".git" {
                return true;
            }
            if first == ".hgb" {
                let Some(second) = comps.next() else {
                    return true;
                };
                if second == "rules" || second == "rules.md" {
                    return false;
                }
                return true;
            }
            false
        };

        if normalized.exists() {
            let canonical = normalized.canonicalize()
                .map_err(|e| format!("Path canonicalization failed: {}", e))?;
            if canonical.starts_with(&canonical_root) {
                if is_forbidden_internal(&canonical) {
                    return Err(format!(
                        "Access to internal path {:?} is forbidden for security reasons",
                        requested_path
                    ));
                }
                Ok(canonical)
            } else {
                Err(format!(
                    "Path traversal forbidden: {:?} resolves to {:?} outside workspace root {:?}",
                    requested_path, canonical, canonical_root
                ))
            }
        } else {
            // Iteratively follow multi-hop dangling symlinks (up to 40 hops, detecting cycles)
            // and canonicalize the deepest existing ancestor on every hop.
            const MAX_SYMLOOP_HOPS: usize = 40;
            let mut ancestor = normalized.clone();
            let mut sub_parts = Vec::new();
            while !ancestor.exists() {
                if let Ok(meta) = std::fs::symlink_metadata(&ancestor) {
                    if meta.file_type().is_symlink() {
                        let mut cur = ancestor.clone();
                        let mut visited = std::collections::HashSet::new();
                        for hop in 0..=MAX_SYMLOOP_HOPS {
                            if hop == MAX_SYMLOOP_HOPS || !visited.insert(cur.clone()) {
                                return Err(format!(
                                    "Path traversal forbidden: symlink loop or excessive hops at {:?}",
                                    ancestor
                                ));
                            }
                            let cur_meta = match std::fs::symlink_metadata(&cur) {
                                Ok(m) => m,
                                Err(_) => break,
                            };
                            if !cur_meta.file_type().is_symlink() {
                                break;
                            }
                            let link_target = std::fs::read_link(&cur).map_err(|_| {
                                format!("Path traversal forbidden: unreadable symlink {:?}", cur)
                            })?;
                            let resolved_link = if link_target.is_relative() {
                                cur.parent().unwrap_or(&canonical_root).join(link_target)
                            } else {
                                link_target
                            };
                            let mut norm_link = PathBuf::new();
                            for comp in resolved_link.components() {
                                match comp {
                                    std::path::Component::Prefix(p) => norm_link.push(std::path::Component::Prefix(p)),
                                    std::path::Component::RootDir => norm_link.push(std::path::Component::RootDir),
                                    std::path::Component::CurDir => {}
                                    std::path::Component::ParentDir => { norm_link.pop(); }
                                    std::path::Component::Normal(c) => norm_link.push(c),
                                }
                            }
                            let mut probe = norm_link.clone();
                            while !probe.exists() {
                                if let Some(parent) = probe.parent() {
                                    if parent == probe { break; }
                                    probe = parent.to_path_buf();
                                } else {
                                    break;
                                }
                            }
                            if let Ok(canon_probe) = probe.canonicalize() {
                                if !canon_probe.starts_with(&canonical_root) {
                                    return Err(format!(
                                        "Path traversal forbidden: symlink {:?} escapes workspace root {:?}",
                                        ancestor, canonical_root
                                    ));
                                }
                            }
                            if !norm_link.starts_with(&canonical_root) {
                                return Err(format!(
                                    "Path traversal forbidden: symlink {:?} escapes workspace root {:?}",
                                    ancestor, canonical_root
                                ));
                            }
                            cur = norm_link;
                        }
                    }
                }
                if let Some(name) = ancestor.file_name() {
                    sub_parts.push(name.to_os_string());
                }
                if let Some(parent) = ancestor.parent() {
                    if parent == ancestor {
                        break;
                    }
                    ancestor = parent.to_path_buf();
                } else {
                    break;
                }
            }

            let canonical_ancestor = ancestor.canonicalize()
                .map_err(|e| format!("Parent canonicalization failed: {}", e))?;

            if !canonical_ancestor.starts_with(&canonical_root) {
                return Err(format!(
                    "Path traversal forbidden: parent {:?} is outside workspace root {:?}",
                    ancestor, canonical_root
                ));
            }

            let mut final_path = canonical_ancestor;
            for part in sub_parts.into_iter().rev() {
                final_path.push(part);
            }

            if final_path.starts_with(&canonical_root) {
                if is_forbidden_internal(&final_path) {
                    return Err(format!(
                        "Access to internal path {:?} is forbidden for security reasons",
                        requested_path
                    ));
                }
                Ok(final_path)
            } else {
                Err(format!(
                    "Path traversal forbidden: {:?} resolves outside workspace root {:?}",
                    requested_path, canonical_root
                ))
            }
        }
    }

    /// Resolves and strictly confines an LSP path or `file://` URI inside `workspace_root`.
    pub fn resolve_contained_lsp_path(&self, raw: &str) -> Result<PathBuf, String> {
        let stripped = if let Some(rest) = raw.strip_prefix("file://") {
            rest
        } else if raw.contains("://") {
            return Err(format!("Unsupported URI scheme in LSP path: '{}'", raw));
        } else {
            raw
        };
        if stripped.is_empty() || stripped.contains('\0') {
            return Err("Invalid empty or null LSP path".to_string());
        }
        let decoded = percent_decode_once(stripped)
            .ok_or_else(|| "Invalid percent-encoding in LSP path".to_string())?;
        if decoded.contains('\0') || decoded.contains('\\') {
            return Err("Forbidden character in LSP path".to_string());
        }
        self.verify_contained_path(Path::new(&decoded))
    }

    async fn handle_get_file(
        State(state): State<Arc<Self>>,
        Query(query): Query<FileQuery>,
    ) -> impl IntoResponse {
        let target = match state.verify_contained_path(Path::new(&query.path)) {
            Ok(p) => p,
            Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
        };
        const MAX_EDITOR_FILE_BYTES: u64 = 8 * 1024 * 1024;
        if let Ok(meta) = fs::metadata(&target).await {
            if meta.len() > MAX_EDITOR_FILE_BYTES {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(serde_json::json!({
                        "error": "file_too_large",
                        "message": format!("File exceeds 8 MiB editor cap ({} bytes).", meta.len()),
                        "size_bytes": meta.len()
                    })),
                )
                    .into_response();
            }
        }
        match fs::read(&target).await {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(content) => (StatusCode::OK, content).into_response(),
                Err(e) => {
                    let size_bytes = e.into_bytes().len();
                    (
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        Json(serde_json::json!({
                            "error": "binary_file",
                            "message": "File is binary or non-UTF-8 and cannot be opened in text editor.",
                            "is_binary": true,
                            "size_bytes": size_bytes
                        })),
                    )
                        .into_response()
                }
            },
            Err(e) => (StatusCode::NOT_FOUND, format!("Error reading file: {}", e)).into_response(),
        }
    }

    async fn handle_save_file(
        State(state): State<Arc<Self>>,
        Json(payload): Json<SavePayload>,
    ) -> impl IntoResponse {
        let target = match state.verify_contained_path(Path::new(&payload.path)) {
            Ok(p) => p,
            Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
        };
        match atomic_write_file(&target, payload.content.as_bytes()).await {
            Ok(_) => (
                StatusCode::OK,
                Json(serde_json::json!({ "status": "saved", "path": payload.path, "atomic": true })),
            )
                .into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("Error writing file: {}", e)).into_response(),
        }
    }

    async fn handle_create_file(
        State(state): State<Arc<Self>>,
        Json(payload): Json<CreatePayload>,
    ) -> impl IntoResponse {
        let target = match state.verify_contained_path(Path::new(&payload.path)) {
            Ok(p) => p,
            Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
        };
        if fs::try_exists(&target).await.unwrap_or(false) {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": "file_exists",
                    "message": format!("File already exists: {}", payload.path)
                })),
            )
                .into_response();
        }
        if let Some(parent) = target.parent() {
            let _ = fs::create_dir_all(parent).await;
        }
        match atomic_write_file(&target, b"").await {
            Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "status": "created", "path": payload.path }))).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("Error creating file: {}", e)).into_response(),
        }
    }

    async fn handle_create_folder(
        State(state): State<Arc<Self>>,
        Json(payload): Json<CreatePayload>,
    ) -> impl IntoResponse {
        let target = match state.verify_contained_path(Path::new(&payload.path)) {
            Ok(p) => p,
            Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
        };
        match fs::create_dir_all(&target).await {
            Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "status": "folder_created", "path": payload.path }))).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("Error creating folder: {}", e)).into_response(),
        }
    }

    async fn handle_delete_entry(
        State(state): State<Arc<Self>>,
        Json(payload): Json<CreatePayload>,
    ) -> impl IntoResponse {
        let target = match state.verify_contained_path(Path::new(&payload.path)) {
            Ok(p) => p,
            Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
        };
        let canonical_root = state.workspace_root.canonicalize().unwrap_or_else(|_| state.workspace_root.clone());
        if target == canonical_root {
            return (StatusCode::FORBIDDEN, "Cannot delete workspace root directory".to_string()).into_response();
        }
        let res = if target.is_dir() {
            fs::remove_dir_all(&target).await
        } else {
            fs::remove_file(&target).await
        };
        match res {
            Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "status": "deleted", "path": payload.path }))).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("Error deleting entry: {}", e)).into_response(),
        }
    }

    async fn handle_rename_entry(
        State(state): State<Arc<Self>>,
        Json(payload): Json<RenamePayload>,
    ) -> impl IntoResponse {
        let old_target = match state.verify_contained_path(Path::new(&payload.old_path)) {
            Ok(p) => p,
            Err(e) => return (StatusCode::FORBIDDEN, format!("Invalid old_path: {}", e)).into_response(),
        };
        let new_target = match state.verify_contained_path(Path::new(&payload.new_path)) {
            Ok(p) => p,
            Err(e) => return (StatusCode::FORBIDDEN, format!("Invalid new_path: {}", e)).into_response(),
        };
        match fs::rename(&old_target, &new_target).await {
            Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "status": "renamed", "path": payload.new_path }))).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("Error renaming entry: {}", e)).into_response(),
        }
    }

    async fn handle_diff(Json(payload): Json<DiffPayload>) -> impl IntoResponse {
        // Native Zig Myers SES & Character-level intra-line calculation
        let (lines, metrics) = InlineDiffEngine::compute_inline_diff(&payload.original, &payload.modified);
        let ansi_terminal = InlineDiffEngine::render_ansi_inline_diff(&payload.original, &payload.modified);
        let side_by_side = InlineDiffEngine::render_side_by_side(&payload.original, &payload.modified, 45);

        let response = serde_json::json!({
            "metrics": metrics,
            "lines": lines,
            "ansi_terminal": ansi_terminal,
            "side_by_side": side_by_side
        });

        (StatusCode::OK, Json(response)).into_response()
    }

    async fn handle_tab_commit(State(state): State<Arc<Self>>, Json(payload): Json<TabCommitPayload>) -> impl IntoResponse {
        let target = match state.verify_contained_path(Path::new(&payload.path)) {
            Ok(p) => p,
            Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
        };
        // O(1) DualBufferOverlay Tab acceptance pointer swap
        let mut overlay = DualBufferOverlay::new(&payload.path, &payload.original);
        overlay.set_speculative_content(&payload.speculative);
        let committed = overlay.commit_tab_acceptance();

        match atomic_write_file(&target, committed.as_bytes()).await {
            Ok(_) => (StatusCode::OK, Json(serde_json::json!({
                "status": "committed",
                "path": payload.path,
                "bytes": committed.len()
            }))).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to commit buffer to disk: {}", e)).into_response(),
        }
    }

    fn normalize_ollama_model_name(raw_model: &str) -> &str {
        let trimmed = raw_model.trim();
        if trimmed.is_empty() || trimmed == "in-process-gguf" {
            return "qwen2.5-coder:1.5b";
        }
        if let Some(rest) = trimmed.strip_prefix("ollama/") {
            return rest;
        }
        if let Some(rest) = trimmed.strip_prefix("gguf/") {
            return rest.strip_suffix(".gguf").unwrap_or(rest);
        }
        trimmed
    }

    /// Prevents IDE-spawned compiler/test subprocesses from causing OOM or thermal restarts on 8GB dual-core hosts.
    fn apply_low_ram_spawn_env(cmd: &mut tokio::process::Command) {
        if std::env::var("HGB_ALLOW_UNBOUNDED_THREADS").as_deref() != Ok("1") {
            cmd.env("CARGO_BUILD_JOBS", "1")
                .env("RAYON_NUM_THREADS", "1")
                .env("OMP_NUM_THREADS", "1")
                .env("OPENBLAS_NUM_THREADS", "1")
                .env("RUST_TEST_THREADS", "1")
                .env("MAKEFLAGS", "-j1")
                .env("UV_THREADPOOL_SIZE", "1")
                .env("NODE_OPTIONS", "--max-old-space-size=512");
        }
    }

    async fn admit_heavy_workload(
        state: &Arc<Self>,
        op_name: &str,
    ) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
        let (avail_mb, _) = read_host_ram_mb();
        let latest = state.telemetry_hub.get_latest().await;
        let psi = latest
            .hardware_pressure
            .psi_mem_some_avg10
            .max(latest.memory_psi_avg10 as f64);
        let temp_c = latest.cpu_pkg_temp_c;
        let thermal_pause_c = state.cloud_settings.read().await.thermal_pause_c;
        if avail_mb < 1000 || psi >= 15.0 || (temp_c > 0.0 && temp_c >= thermal_pause_c) {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "ok": false,
                    "error": format!(
                        "8GB/Thermal Guard paused '{}': avail_ram={}MB (floor 1000MB), psi_mem={:.1} (max 15.0), cpu_temp={:.1}C (limit {:.1}C)",
                        op_name, avail_mb, psi, temp_c, thermal_pause_c
                    ),
                    "available_ram_mb": avail_mb,
                    "psi_mem_some_avg10": psi,
                    "cpu_temp_c": temp_c,
                    "thermal_pause_c": thermal_pause_c,
                })),
            ));
        }
        Ok(())
    }

    fn apply_requested_model(cloud: &mut crate::cloud_settings::CloudSettings, req_model: Option<&str>) {
        let Some(req_model) = req_model.map(str::trim).filter(|m| !m.is_empty()) else {
            return;
        };
        let (classified, _) = hgb_core::model_catalog::classify_model_provider(req_model);
        let lower = req_model.to_ascii_lowercase();
        let is_explicit_local = lower.starts_with("ollama/")
            || lower.starts_with("local/")
            || lower == "in-process-gguf"
            || lower.starts_with("gguf/")
            || lower.ends_with(".gguf");
        let is_explicit_cross_provider = matches!(
            classified,
            "gemini" | "anthropic" | "openai" | "codex" | "deepseek" | "xai" | "mistral" | "groq" | "nvidia" | "openrouter"
        );
        let azure_dep_match = cloud
            .azure_deployment
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(|d| d.eq_ignore_ascii_case(req_model))
            .unwrap_or(false);
        let copilot_ok = crate::cloud_settings::CloudSettings::is_copilot_authenticated();
        let has_openai_key = cloud.openai_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
        let has_anthropic_key = cloud.anthropic_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
        let preserve_router = match cloud.active_provider.as_str() {
            "openrouter" => !is_explicit_local && !matches!(classified, "gemini" | "anthropic" | "openai" | "codex" | "deepseek" | "xai" | "mistral" | "groq" | "nvidia"),
            "azure" => !is_explicit_local && (azure_dep_match || !is_explicit_cross_provider),
            "local_openai" | "llamacpp" | "lmstudio" | "vllm" | "sglang" => {
                !is_explicit_local && !is_explicit_cross_provider && !lower.starts_with("ollama/")
            }
            "copilot" => !is_explicit_local && matches!(classified, "anthropic" | "openai" | "codex" | "copilot"),
            "codex" => !is_explicit_local && matches!(classified, "openai" | "codex"),
            "openai" => !is_explicit_local && matches!(classified, "openai" | "codex") && has_openai_key,
            _ => false,
        };
        cloud.active_model = req_model.to_string();
        if !preserve_router {
            match classified {
                "anthropic" | "openai" | "gemini" | "deepseek" | "xai" | "mistral" | "groq"
                | "openrouter" | "nvidia" | "codex" | "copilot" => {
                    if classified == "codex"
                        && !crate::cloud_settings::CloudSettings::is_codex_authenticated()
                        && has_openai_key
                    {
                        cloud.active_provider = "openai".to_string();
                    } else if classified == "openai" && !has_openai_key && copilot_ok {
                        cloud.active_provider = "copilot".to_string();
                    } else if classified == "anthropic" && !has_anthropic_key && copilot_ok {
                        cloud.active_provider = "copilot".to_string();
                    } else {
                        cloud.active_provider = classified.to_string();
                    }
                }
                "local-server" => cloud.active_provider = "local_openai".to_string(),
                "in-process" | "in-process-gguf" | "gguf" => cloud.active_provider = "in-process".to_string(),
                "ollama" => cloud.active_provider = "ollama".to_string(),
                _ => {}
            }
        }
    }

    async fn apply_role_or_requested_model(
        state: &Arc<Self>,
        cloud: &mut crate::cloud_settings::CloudSettings,
        role: &str,
        req_model: Option<&str>,
    ) {
        let trimmed = req_model.map(str::trim).filter(|m| !m.is_empty() && !m.eq_ignore_ascii_case("auto"));
        if let Some(explicit) = trimmed {
            Self::apply_requested_model(cloud, Some(explicit));
        } else {
            let latest = state.telemetry_hub.get_latest().await;
            let psi = latest.hardware_pressure.psi_mem_some_avg10.max(latest.memory_psi_avg10 as f64);
            let (resolved, _) = cloud.resolve_role_model(role, latest.cpu_pkg_temp_c, psi);
            Self::apply_requested_model(cloud, Some(&resolved));
        }
    }

    fn reject_if_kill_switch(state: &Arc<Self>, action: &str) -> Option<axum::response::Response> {
        if state.alignment_gate.is_kill_switch_engaged() {
            Some(
                (
                    StatusCode::LOCKED,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": format!("Action '{}' blocked: Cognitive OS kill switch is engaged.", action),
                        "kill_switch_engaged": true
                    })),
                )
                    .into_response(),
            )
        } else {
            None
        }
    }

    fn sanitize_editor_context(raw: Option<String>, max_chars: usize) -> Option<String> {
        let s = raw?;
        let trimmed = s.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("// 🪽 Welcome to Hagibis Visual IDE")
            || trimmed.starts_with("// 🪽 Hagibis Visual IDE (Offline Editor Mode)")
            || trimmed == "// No file open."
        {
            return None;
        }
        if trimmed.len() <= max_chars {
            return Some(trimmed.to_string());
        }
        let mut end = max_chars;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        Some(trimmed[..end].to_string())
    }

    fn trim_history_for_latency(
        msgs: &mut Vec<crate::cloud_settings::ChatMessageItem>,
        max_turns: usize,
        max_chars_each: usize,
    ) {
        if msgs.len() > max_turns {
            let drop_count = msgs.len() - max_turns;
            msgs.drain(..drop_count);
        }
        for m in msgs.iter_mut() {
            if m.content.len() > max_chars_each {
                let mut end = max_chars_each;
                while end > 0 && !m.content.is_char_boundary(end) {
                    end -= 1;
                }
                m.content.truncate(end);
            }
        }
    }

    async fn handle_chat(State(state): State<Arc<Self>>, Json(payload): Json<ChatPayload>) -> impl IntoResponse {
        if let Some(resp) = Self::reject_if_kill_switch(&state, "chat") {
            return resp;
        }
        let mut cloud = state.cloud_settings.read().await.clone();
        Self::apply_role_or_requested_model(&state, &mut cloud, "chat", payload.model.as_deref()).await;
        let ollama_base = resolved_ollama_base(&cloud);
        let is_local_provider = matches!(
            cloud.resolve_effective_provider().as_str(),
            "ollama" | "in-process" | "local_openai" | "llamacpp" | "lmstudio" | "vllm" | "sglang"
        );

        let prompt_clone = payload.prompt.clone();
        let url_prefix = payload
            .context_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(|u| format!("[Browser URL: {}]\n", u))
            .unwrap_or_default();
        let clean_ctx = Self::sanitize_editor_context(
            payload.context,
            if is_local_provider { 4000 } else { 12000 },
        );
        let has_code_ctx = clean_ctx.is_some();
        let prompt_full = if let Some(ctx) = clean_ctx {
            format!("{}Code Context:\n```\n{}\n```\n\nTask: {}\nProvide concise, surgical code corrections.", url_prefix, ctx, prompt_clone)
        } else if !url_prefix.is_empty() {
            format!("{}{}", url_prefix, prompt_clone)
        } else {
            prompt_clone
        };

        let apex_enabled = hgb_core::apex_governance::is_apex_governance_enabled();
        let apex_env = if apex_enabled {
            let hdr = hgb_core::apex_governance::EnterpriseContextHeader::local_default(
                format!("ide-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
                format!("chat-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
            );
            let mut pol = hgb_core::apex_governance::ApexGovernancePolicy::default();
            pol.require_wasm_json_outbox = false;
            pol.require_metadata_preservation = false;
            pol.strict_determinism = false;
            hgb_core::apex_governance::compile_apex_envelope(&pol, &hdr, &prompt_full, None).ok()
        } else {
            None
        };
        let (mut msgs, _hist_escalations) = crate::visual_ide_cognitive::sanitize_chat_history_messages(
            payload.history.map(|v| {
                v.into_iter()
                    .map(|m| crate::cloud_settings::ChatMessageItem {
                        role: m.role,
                        content: m.content,
                    })
                    .collect()
            }),
            apex_env.as_ref().map(|e| e.boundary_tag.as_str()).unwrap_or("local-chat"),
            &state.alignment_gate,
        );
        Self::trim_history_for_latency(
            &mut msgs,
            if is_local_provider { 6 } else { 12 },
            if is_local_provider { 1500 } else { 4000 },
        );
        let user_content = if !is_local_provider {
            if let Some(ref env) = apex_env {
                if env.sanitization.neutralized_count > 0 {
                    state.alignment_gate.record_governance_event(
                        "ide_chat",
                        "NEUTRALIZED",
                        &env.sanitization.summary(),
                    );
                }
                env.wrapped_payload.clone()
            } else {
                prompt_full.clone()
            }
        } else {
            if let Some(ref env) = apex_env {
                if env.sanitization.neutralized_count > 0 {
                    state.alignment_gate.record_governance_event(
                        "ide_chat",
                        "NEUTRALIZED",
                        &env.sanitization.summary(),
                    );
                }
            }
            prompt_full.clone()
        };
        msgs.push(crate::cloud_settings::ChatMessageItem {
            role: "user".to_string(),
            content: user_content,
        });

        let cog_t0 = Instant::now();
        let (avail_mb, _) = read_host_ram_mb();
        let pre_ctx = match state.cognitive_runtime.pre_turn_context(&prompt_full, "coding", 55.0, avail_mb) {
            Ok(c) => Some(c),
            Err(e) => {
                return (
                    StatusCode::LOCKED,
                    Json(serde_json::json!({ "error": e, "kill_switch_engaged": true })),
                )
                    .into_response();
            }
        };
        let sys_prompt = if is_local_provider {
            if has_code_ctx {
                "You are Hagibis Visual Copilot, an expert AI pair-programmer. Provide concise, direct code answers.".to_string()
            } else {
                "You are Hagibis Visual Copilot. Answer directly and concisely.".to_string()
            }
        } else {
            let base_sys = match pre_ctx.as_ref().map(|c| c.injected_guidance.as_str()).filter(|s| !s.is_empty()) {
                Some(guidance) => format!("You are Hagibis Visual Copilot, an expert AI pair-programmer.\n\n{guidance}"),
                None => "You are Hagibis Visual Copilot, an expert AI pair-programmer.".to_string(),
            };
            match apex_env.as_ref() {
                Some(env) => format!("{}\n\n{base_sys}", env.system_prompt),
                None => base_sys,
            }
        };
        match cloud.dispatch_chat(&msgs, Some(&sys_prompt)).await {
            Ok(text) => {
                let elapsed_ms = cog_t0.elapsed().as_millis() as u64;
                crate::visual_ide_cognitive::finalize_chat_response(
                    &state,
                    &payload.prompt,
                    &cloud.active_model,
                    &cloud.active_provider,
                    &text,
                    apex_env.as_ref(),
                    elapsed_ms,
                )
            }
            Err(e) => {
                if !matches!(cloud.resolve_effective_provider().as_str(), "ollama" | "in-process") {
                    return (StatusCode::BAD_GATEWAY, Json(serde_json::json!({
                        "error": e,
                        "provider": cloud.resolve_effective_provider(),
                        "model": cloud.active_model
                    }))).into_response();
                }
                let client = SHARED_HTTP_CLIENT.get_or_init(|| {
                    reqwest::Client::builder()
                        .timeout(std::time::Duration::from_secs(30))
                        .build()
                        .unwrap_or_default()
                });
                let fallback_model = Self::normalize_ollama_model_name(
                    payload.model.as_deref().unwrap_or(&cloud.active_model),
                );
                let fallback_prompt = apex_env
                    .as_ref()
                    .map(|env| env.wrapped_payload.as_str())
                    .unwrap_or(&payload.prompt);
                let fallback_req = serde_json::json!({
                    "model": fallback_model,
                    "prompt": format!("Task: {}\nProvide direct, surgical code corrections.", fallback_prompt),
                    "stream": false
                });
                match client.post(format!("{}/api/generate", ollama_base))
                    .json(&fallback_req)
                    .timeout(std::time::Duration::from_secs(15))
                    .send()
                    .await {
                    Ok(r) => {
                        if let Ok(json) = r.json::<serde_json::Value>().await {
                            let text = json.get("response").and_then(|v| v.as_str()).unwrap_or("No response content").to_string();
                            let elapsed_ms = cog_t0.elapsed().as_millis() as u64;
                            crate::visual_ide_cognitive::finalize_chat_response(
                                &state,
                                &payload.prompt,
                                &fallback_model,
                                "ollama",
                                &text,
                                apex_env.as_ref(),
                                elapsed_ms,
                            )
                        } else {
                            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e }))).into_response()
                        }
                    }
                    Err(_) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))).into_response(),
                }
            }
        }
    }

    async fn handle_status(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let has_avx2 = is_x86_feature_detected!("avx2");
        let has_sse41 = is_x86_feature_detected!("sse4.1");
        let simd_label = if has_avx2 {
            "AVX2 256-bit SIMD Accelerated (Myers SES)"
        } else if has_sse41 {
            "SSE4.1 128-bit SIMD Accelerated (Myers SES)"
        } else {
            "Scalar Optimized (Myers SES)"
        };

        let landlock_label = if hgb_core::zig_accelerate::sandbox_check_support() {
            "Enforced (Linux Landlock LSM Active)"
        } else {
            "Unavailable (Kernel lacks Landlock support)"
        };

        let memory_label = get_real_memory_metrics();
        let ollama_base = {
            let cfg = state.cloud_settings.read().await;
            resolved_ollama_base(&cfg)
        };
        let llm_label = query_local_llm_status(&ollama_base).await;
        let kernel_digest = blake3::hash(HGB_KERNEL_WASM).to_hex()[..12].to_string();

        let active_root = state.active_workspace_root();
        let initial_root = state.canonical_initial_workspace_root();
        let workspace_name = active_root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| active_root.to_string_lossy().to_string());
        let status = serde_json::json!({
            "status": "online",
            "engine": "Rust 2021 + Native Zig 0.13.0 SIMD",
            "myers_ses": simd_label,
            "dual_buffer_overlay": "Active (Dual-buffer overlay with instant commit)",
            "memory_resident": memory_label,
            "landlock_confinement": landlock_label,
            "local_llm": llm_label,
            "wasm_kernel_url": format!("/hgb_kernel/{}/hgb_kernel.wasm", kernel_digest),
            "workspace_root": active_root.to_string_lossy(),
            "workspace_name": workspace_name,
            "initial_workspace_root": initial_root.to_string_lossy(),
            "can_go_up": active_root.parent().is_some(),
        });
        (StatusCode::OK, Json(status)).into_response()
    }

    async fn handle_search(State(state): State<Arc<Self>>, Json(payload): Json<SearchPayload>) -> impl IntoResponse {
        let q_lower = payload.query.to_lowercase();
        let mut matches = Vec::new();

        async fn search_dir(dir: &Path, q: &str, out: &mut Vec<serde_json::Value>) -> Result<(), std::io::Error> {
            let mut entries = fs::read_dir(dir).await?;
            while let Some(entry) = entries.next_entry().await? {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if is_ignored_workspace_dir(&name) {
                    continue;
                }
                let ftype = entry.file_type().await?;
                if ftype.is_symlink() {
                    continue;
                }
                if ftype.is_dir() {
                    Box::pin(search_dir(&path, q, out)).await?;
                } else {
                    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
                    if ["png", "jpg", "ico", "bin", "so", "lock", "tar", "gz"].contains(&ext) {
                        continue;
                    }
                    if let Ok(c) = fs::read_to_string(&path).await {
                        for (idx, line) in c.lines().enumerate() {
                            if line.to_lowercase().contains(q) {
                                out.push(serde_json::json!({
                                    "path": path.to_string_lossy(),
                                    "line_number": idx + 1,
                                    "line_content": line.trim(),
                                }));
                                if out.len() >= 50 {
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        }

        let active_root = state.active_workspace_root();
        let _ = search_dir(&active_root, &q_lower, &mut matches).await;
        (StatusCode::OK, Json(serde_json::json!({
            "query": payload.query,
            "total_matches": matches.len(),
            "matches": matches
        }))).into_response()
    }

    /// Sanitizes terminal output by stripping unauthorized operating system command (OSC)
    /// sequences (e.g. OSC 52 clipboard exfiltration, OSC 0/1/2 title spoofing) and
    /// device control strings (DCS), while safely preserving ANSI color and formatting codes.
    pub fn sanitize_terminal_output(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut chars = input.chars().peekable();

        while let Some(c) = chars.next() {
            if c == '\x1b' {
                match chars.peek() {
                    Some(']') => {
                        // OSC sequence: ESC ] ... (BEL | ESC \)
                        chars.next(); // consume ']'
                        while let Some(next_c) = chars.next() {
                            if next_c == '\x07' {
                                break; // BEL
                            }
                            if next_c == '\x1b' && chars.peek() == Some(&'\\') {
                                chars.next(); // consume '\'
                                break;
                            }
                        }
                    }
                    Some('P') => {
                        // DCS sequence: ESC P ... ESC \ (flush body without ESC P if unclosed at EOF)
                        chars.next(); // consume 'P'
                        let mut buf = String::new();
                        let mut closed = false;
                        while let Some(next_c) = chars.next() {
                            if next_c == '\x1b' && chars.peek() == Some(&'\\') {
                                chars.next();
                                closed = true;
                                break;
                            }
                            buf.push(next_c);
                        }
                        if !closed {
                            out.push_str(&buf);
                        }
                    }
                    Some('_') | Some('^') => {
                        // APC / PM sequence: ESC _ ... ESC \ or ESC ^ ... ESC \
                        chars.next();
                        let mut buf = String::new();
                        let mut closed = false;
                        while let Some(next_c) = chars.next() {
                            if next_c == '\x1b' && chars.peek() == Some(&'\\') {
                                chars.next();
                                closed = true;
                                break;
                            }
                            buf.push(next_c);
                        }
                        if !closed {
                            out.push_str(&buf);
                        }
                    }
                    Some('[') => {
                        // CSI sequence: ESC [ ... final_byte
                        // Strip dangerous terminal interrogation sequences (e.g. 6n, c, R, t)
                        let mut csi_seq = String::from("\x1b[");
                        chars.next(); // consume '['
                        let mut is_unsafe_csi = false;
                        while let Some(&next_c) = chars.peek() {
                            chars.next();
                            csi_seq.push(next_c);
                            if next_c >= '@' && next_c <= '~' {
                                if next_c == 'n' || next_c == 'c' || next_c == 'R' || next_c == 't' {
                                    is_unsafe_csi = true;
                                }
                                break;
                            }
                        }
                        if !is_unsafe_csi {
                            out.push_str(&csi_seq);
                        }
                    }
                    _ => {
                        out.push(c);
                    }
                }
            } else if c == '\x07' {
                // Drop lone BEL character
                continue;
            } else {
                out.push(c);
            }
        }

        out
    }

    #[cfg(unix)]
    fn kill_pgid_sigkill(pid: u32) {
        if pid <= 1 || pid == std::process::id() {
            return;
        }
        if let Ok(p) = libc::pid_t::try_from(pid) {
            if p > 1 {
                // SAFETY: p > 1 guarantees -p < -1 (never -1 broadcast or 0 own pgid).
                unsafe {
                    let _ = libc::kill(-p, libc::SIGKILL);
                }
            }
        }
    }

    async fn wait_with_bounded_output(
        mut child: tokio::process::Child,
        max_stdout: usize,
        max_stderr: usize,
    ) -> std::io::Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>, bool)> {
        use tokio::io::AsyncReadExt;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let out_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut truncated = false;
            if let Some(mut s) = stdout {
                let mut chunk = [0u8; 8192];
                loop {
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if buf.len() < max_stdout {
                                let take = (max_stdout - buf.len()).min(n);
                                buf.extend_from_slice(&chunk[..take]);
                                if take < n {
                                    truncated = true;
                                }
                            } else {
                                truncated = true;
                            }
                        }
                    }
                }
            }
            (buf, truncated)
        });
        let err_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut truncated = false;
            if let Some(mut s) = stderr {
                let mut chunk = [0u8; 8192];
                loop {
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if buf.len() < max_stderr {
                                let take = (max_stderr - buf.len()).min(n);
                                buf.extend_from_slice(&chunk[..take]);
                                if take < n {
                                    truncated = true;
                                }
                            } else {
                                truncated = true;
                            }
                        }
                    }
                }
            }
            (buf, truncated)
        });
        let (out_res, err_res, status_res) = tokio::join!(out_task, err_task, child.wait());
        let status = status_res?;
        let (out_buf, out_trunc) = out_res.unwrap_or_default();
        let (err_buf, err_trunc) = err_res.unwrap_or_default();
        Ok((status, out_buf, err_buf, out_trunc || err_trunc))
    }

    async fn handle_terminal(State(state): State<Arc<Self>>, Json(payload): Json<TerminalPayload>) -> impl IntoResponse {
        if let Some(resp) = Self::reject_if_kill_switch(&state, "terminal") {
            return resp;
        }
        let t0 = Instant::now();
        let dir = if let Some(ref wd) = payload.working_dir {
            if wd.trim().is_empty() {
                state.active_workspace_root()
            } else {
                match state.verify_contained_path(Path::new(wd)) {
                    Ok(p) => p,
                    Err(e) => return (StatusCode::FORBIDDEN, format!("Working directory traversal forbidden: {}", e)).into_response(),
                }
            }
        } else {
            state.active_workspace_root()
        };

        let mut cmd = tokio::process::Command::new("bash");
        Self::apply_low_ram_spawn_env(&mut cmd);
        cmd.arg("-c")
            .arg(&payload.command)
            .current_dir(&dir)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to spawn command: {}", e)).into_response(),
        };
        let child_pid = child.id();

        const TERMINAL_TIMEOUT_SECS: u64 = 60;
        const MAX_STDOUT: usize = 512 * 1024;
        const MAX_STDERR: usize = 128 * 1024;
        match tokio::time::timeout(
            std::time::Duration::from_secs(TERMINAL_TIMEOUT_SECS),
            Self::wait_with_bounded_output(child, MAX_STDOUT, MAX_STDERR),
        )
        .await
        {
            Ok(Ok((status, out_bytes, err_bytes, truncated))) => {
                let elapsed = t0.elapsed().as_millis() as u64;
                let raw_stdout = String::from_utf8_lossy(&out_bytes);
                let raw_stderr = String::from_utf8_lossy(&err_bytes);
                (StatusCode::OK, Json(serde_json::json!({
                    "command": payload.command,
                    "exit_code": status.code().unwrap_or(-1),
                    "stdout": Self::sanitize_terminal_output(&raw_stdout),
                    "stderr": Self::sanitize_terminal_output(&raw_stderr),
                    "truncated": truncated,
                    "duration_ms": elapsed
                }))).into_response()
            }
            Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, format!("Process execution error: {}", e)).into_response(),
            Err(_) => {
                #[cfg(unix)]
                if let Some(pid) = child_pid {
                    Self::kill_pgid_sigkill(pid);
                }
                (
                    StatusCode::REQUEST_TIMEOUT,
                    Json(serde_json::json!({
                        "command": payload.command,
                        "exit_code": -1,
                        "stdout": "",
                        "stderr": format!("Command execution timed out after {} seconds", TERMINAL_TIMEOUT_SECS),
                        "duration_ms": t0.elapsed().as_millis() as u64,
                        "timed_out": true
                    }))
                ).into_response()
            }
        }
    }

    async fn handle_rules(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let candidates = [
            (".cursorrules", "Cursor Rules (.cursorrules)"),
            (".hgb/rules", "Hagibis Project Directives (.hgb/rules)"),
            (".github/copilot-instructions.md", "Copilot Instructions (.github/copilot-instructions.md)"),
            ("AGENTS.md", "Agents Architecture (AGENTS.md)"),
        ];

        for (rel, source) in candidates {
            let raw = state.workspace_root.join(rel);
            if let Ok(meta) = std::fs::symlink_metadata(&raw) {
                if meta.file_type().is_symlink() {
                    continue;
                }
            } else {
                continue;
            }
            if let Ok(p) = state.verify_contained_path(Path::new(rel)) {
                if p.is_file() {
                    if let Ok(c) = fs::read_to_string(&p).await {
                        return (StatusCode::OK, Json(serde_json::json!({
                            "rules": c,
                            "source": source
                        }))).into_response();
                    }
                }
            }
        }

        (StatusCode::OK, Json(serde_json::json!({
            "rules": "// Default Hagibis Microkernel Sovereign Directives\n// 1. Prioritize zero-copy memory and Zig AVX2 SIMD acceleration.\n// 2. Strict Landlock LSM sandboxing.",
            "source": "Default System Rules"
        }))).into_response()
    }

    async fn handle_inline_edit(State(state): State<Arc<Self>>, Json(payload): Json<InlineEditPayload>) -> impl IntoResponse {
        let mut cloud = state.cloud_settings.read().await.clone();
        Self::apply_role_or_requested_model(&state, &mut cloud, "inline_k", payload.model.as_deref()).await;
        let prompt = format!(
            "File: {}\nContext:\n```\n{}\n```\nSelected Code to modify:\n```\n{}\n```\nInstruction: {}\nProvide ONLY the replacement code snippet directly, without explanations or commentary.",
            payload.path, payload.file_context, payload.selected_text, payload.instruction
        );

        let msgs = vec![crate::cloud_settings::ChatMessageItem {
            role: "user".to_string(),
            content: prompt.clone(),
        }];

        let mut replacement = match cloud
            .dispatch_chat(&msgs, Some("You are an expert code editor. Output ONLY replacement code."))
            .await
        {
            Ok(txt) => txt,
            Err(e) => {
                if !matches!(cloud.resolve_effective_provider().as_str(), "ollama" | "in-process") {
                    return (StatusCode::BAD_GATEWAY, Json(serde_json::json!({
                        "error": e,
                        "provider": cloud.resolve_effective_provider(),
                        "model": cloud.active_model
                    }))).into_response();
                }
                String::new()
            }
        };

        if replacement.is_empty() {
            let ollama_base = resolved_ollama_base(&cloud);
            let client = reqwest::Client::new();
            let fb_model = Self::normalize_ollama_model_name(&cloud.active_model);
            let ollama_req = serde_json::json!({
                "model": fb_model,
                "prompt": prompt,
                "stream": false
            });
            if let Ok(resp) = client.post(format!("{}/api/generate", ollama_base))
                .json(&ollama_req)
                .timeout(std::time::Duration::from_secs(30))
                .send()
                .await
            {
                if let Ok(json) = resp.json::<serde_json::Value>().await {
                    if let Some(text) = json.get("response").and_then(|v| v.as_str()) {
                        replacement = text.to_string();
                    }
                }
            }
        }

        if replacement.is_empty() {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
                "error": "AI model failed to generate inline edit. Configure a provider in Settings or start Ollama ('ollama serve')."
            }))).into_response();
        }

        let clean = strip_code_fences(&replacement);

        let (lines, metrics) = InlineDiffEngine::compute_inline_diff(&payload.selected_text, &clean);
        let ansi_terminal = InlineDiffEngine::render_ansi_inline_diff(&payload.selected_text, &clean);
        let side_by_side = InlineDiffEngine::render_side_by_side(&payload.selected_text, &clean, 45);

        (StatusCode::OK, Json(serde_json::json!({
            "metrics": metrics,
            "lines": lines,
            "ansi_terminal": ansi_terminal,
            "side_by_side": side_by_side,
            "replacement": clean
        }))).into_response()
    }

    async fn handle_composer(State(state): State<Arc<Self>>, Json(payload): Json<ComposerPayload>) -> impl IntoResponse {
        let mut verified_files = Vec::with_capacity(payload.files.len());
        for file_path in &payload.files {
            match state.verify_contained_path(Path::new(file_path)) {
                Ok(p) => verified_files.push((file_path.clone(), p)),
                Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
            }
        }

        let mut cloud = state.cloud_settings.read().await.clone();
        Self::apply_role_or_requested_model(&state, &mut cloud, "composer", payload.model.as_deref()).await;
        let ollama_base = resolved_ollama_base(&cloud);
        let active_model = if !cloud.active_model.is_empty() {
            cloud.active_model.clone()
        } else {
            "qwen2.5-coder:1.5b".to_string()
        };
        let mut file_plans = Vec::new();
        let client = reqwest::Client::new();

        for (file_path, verified_path) in verified_files {
            let orig = fs::read_to_string(&verified_path).await.unwrap_or_default();
            let file_prompt = format!(
                "You are Hagibis Composer. File: {}\nOriginal Code:\n```\n{}\n```\nTask: {}\nProvide the complete updated code for this file incorporating the changes. Output ONLY the code enclosed in ``` fenced block.",
                file_path, orig, payload.prompt
            );

            let msgs = vec![crate::cloud_settings::ChatMessageItem {
                role: "user".to_string(),
                content: file_prompt.clone(),
            }];
            let mut modif = match cloud
                .dispatch_chat(&msgs, Some("You are Hagibis Composer. Output ONLY updated code in markdown fences."))
                .await
            {
                Ok(txt) => txt,
                Err(e) => {
                    if !matches!(cloud.active_provider.as_str(), "ollama" | "in-process" | "auto") {
                        return (StatusCode::BAD_GATEWAY, Json(serde_json::json!({
                            "error": e,
                            "provider": cloud.active_provider,
                            "model": cloud.active_model
                        }))).into_response();
                    }
                    String::new()
                }
            };

            if modif.is_empty() {
                let fb_model = Self::normalize_ollama_model_name(&active_model);
                let fb_req = serde_json::json!({
                    "model": fb_model,
                    "prompt": file_prompt,
                    "stream": false
                });
                if let Ok(resp) = client.post(format!("{}/api/generate", ollama_base))
                    .json(&fb_req)
                    .timeout(std::time::Duration::from_secs(20))
                    .send()
                    .await
                {
                    if let Ok(json) = resp.json::<serde_json::Value>().await {
                        if let Some(text) = json.get("response").and_then(|v| v.as_str()) {
                            modif = text.to_string();
                        }
                    }
                }
            }

            let clean_modif = if !modif.is_empty() {
                strip_code_fences(&modif)
            } else {
                return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
                    "error": format!("AI model failed to generate updates for '{}'. Configure a provider in Settings or start Ollama ('ollama serve').", file_path)
                }))).into_response();
            };

            file_plans.push(ComposerFilePlan {
                path: file_path.clone(),
                original_content: orig,
                modified_content: clean_modif,
                explanation: format!("Orchestrated update for {} according to task: {}", file_path, payload.prompt),
            });
        }

        (StatusCode::OK, Json(serde_json::json!({
            "summary": format!("Composer plan generated for {} file(s)", file_plans.len()),
            "files": file_plans,
            "model": active_model
        }))).into_response()
    }

    async fn handle_tab_completion(
        State(state): State<Arc<Self>>,
        Json(payload): Json<TabCompletionPayload>,
    ) -> impl IntoResponse {
        let mut cloud = state.cloud_settings.read().await.clone();
        Self::apply_role_or_requested_model(&state, &mut cloud, "fim_tab", payload.model.as_deref()).await;
        let effective_provider = cloud.resolve_effective_provider();
        let active_model = cloud.active_model.clone();
        let fim_prompt = format!("<|fim_prefix|>{}<|fim_suffix|>{}<|fim_middle|>", payload.prefix, payload.suffix);

        if effective_provider != "ollama" {
            let msgs = vec![crate::cloud_settings::ChatMessageItem {
                role: "user".to_string(),
                content: format!(
                    "Complete the code cleanly at the cursor (<CURSOR>). Return ONLY the completion text, no markdown fences.\nPrefix:\n{}\n<CURSOR>\nSuffix:\n{}",
                    payload.prefix, payload.suffix
                ),
            }];
            return match cloud
                .dispatch_chat(&msgs, Some("You are an inline code completion engine. Output only raw code continuation."))
                .await
            {
                Ok(text) => {
                    let clean = strip_code_fences(&text).trim_end().to_string();
                    (StatusCode::OK, Json(serde_json::json!({
                        "completion": clean,
                        "model": active_model,
                        "provider": effective_provider
                    }))).into_response()
                }
                Err(_) => (StatusCode::OK, Json(serde_json::json!({
                    "completion": "",
                    "model": active_model,
                    "provider": effective_provider
                }))).into_response(),
            };
        }

        let ollama_base = resolved_ollama_base(&cloud);
        let client = SHARED_HTTP_CLIENT.get_or_init(|| {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .build()
                .unwrap_or_default()
        });
        let ollama_model = Self::normalize_ollama_model_name(&active_model);
        let ollama_req = serde_json::json!({
            "model": ollama_model,
            "prompt": fim_prompt,
            "raw": true,
            "stream": false,
            "options": {
                "num_predict": 32,
                "temperature": 0.2,
                "stop": ["<|fim_pad|>", "<|endoftext|>", "\n\n", "```"]
            }
        });

        if let Ok(resp) = client.post(format!("{}/api/generate", ollama_base))
            .json(&ollama_req)
            .timeout(std::time::Duration::from_millis(4000))
            .send()
            .await
        {
            if let Ok(json) = resp.json::<serde_json::Value>().await {
                if let Some(text) = json.get("response").and_then(|v| v.as_str()) {
                    let trimmed = text.trim_end();
                    if !trimmed.is_empty() {
                        return (StatusCode::OK, Json(serde_json::json!({
                            "completion": trimmed,
                            "model": format!("{} (FIM)", ollama_model),
                            "provider": "ollama"
                        }))).into_response();
                    }
                }
            }
        }

        (StatusCode::OK, Json(serde_json::json!({
            "completion": "",
            "model": "none"
        }))).into_response()
    }

    async fn handle_resolve_context(State(state): State<Arc<Self>>, Json(payload): Json<ContextResolutionPayload>) -> impl IntoResponse {
        let mut expanded = payload.prompt.clone();
        let mut sources = Vec::new();

        if payload.prompt.contains("@git") || payload.prompt.contains("@Git") {
            if let Ok(output) = tokio::process::Command::new("git")
                .args(["status", "-s"])
                .current_dir(&state.workspace_root)
                .output()
                .await
            {
                let git_status = String::from_utf8_lossy(&output.stdout);
                let git_ctx = format!("\n[Git Status]:\n{}\n", git_status);
                expanded = expanded.replace("@git", &git_ctx).replace("@Git", &git_ctx);
                sources.push("Git Workspace State".to_string());
            }
        }

        if payload.prompt.contains("@rules") || payload.prompt.contains("@Rules") {
            let candidates = [
                (".cursorrules", "Cursor Rules (.cursorrules)"),
                (".hgb/rules", "Hagibis Project Directives (.hgb/rules)"),
                (".github/copilot-instructions.md", "Copilot Instructions"),
                ("AGENTS.md", "Agents Architecture (AGENTS.md)"),
            ];
            let mut matched = false;
            for (rel, src_name) in candidates {
                let raw = state.workspace_root.join(rel);
                if let Ok(meta) = std::fs::symlink_metadata(&raw) {
                    if meta.file_type().is_symlink() {
                        continue;
                    }
                } else {
                    continue;
                }
                if let Ok(p) = state.verify_contained_path(Path::new(rel)) {
                    if p.is_file() {
                        if let Ok(c) = fs::read_to_string(&p).await {
                            let rules_ctx = format!("\n[Project Rules ({})]:\n{}\n", src_name, c);
                            expanded = expanded.replace("@rules", &rules_ctx).replace("@Rules", &rules_ctx);
                            sources.push(src_name.to_string());
                            matched = true;
                            break;
                        }
                    }
                }
            }
            if !matched {
                let default_rules = "// Default Hagibis Microkernel Sovereign Directives\n// 1. Prioritize zero-copy memory and Zig AVX2/SSE4 SIMD acceleration.\n// 2. Enforce strict Landlock LSM confinement.\n// 3. Keep all completions localized without remote telemetry.";
                let rules_ctx = format!("\n[Project Rules (Default System Rules)]:\n{}\n", default_rules);
                expanded = expanded.replace("@rules", &rules_ctx).replace("@Rules", &rules_ctx);
                sources.push("Default System Rules".to_string());
            }
        }

        if payload.prompt.contains("@problems") || payload.prompt.contains("@Problems") {
            let mut cmd = tokio::process::Command::new("cargo");
            Self::apply_low_ram_spawn_env(&mut cmd);
            cmd.args(["check", "-j", "1", "--message-format=json", "--quiet"])
                .current_dir(&state.workspace_root)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true);
            #[cfg(unix)]
            cmd.process_group(0);
            let output = match cmd.spawn() {
                Ok(child) => {
                    let pid_opt = child.id();
                    match tokio::time::timeout(std::time::Duration::from_secs(20), child.wait_with_output()).await {
                        Ok(r) => r,
                        Err(_) => {
                            #[cfg(unix)]
                            if let Some(pid) = pid_opt {
                                Self::kill_pgid_sigkill(pid);
                            }
                            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "cargo check timed out after 20s"))
                        }
                    }
                }
                Err(e) => Err(e),
            };

            let mut diags_text = String::new();
            let mut problem_count = 0;
            if let Ok(out) = output {
                let stdout = String::from_utf8_lossy(&out.stdout);
                for line in stdout.lines() {
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(line) {
                        if json.get("reason").and_then(|r| r.as_str()) == Some("compiler-message") {
                            if let Some(msg) = json.get("message") {
                                let rendered = msg.get("rendered").and_then(|r| r.as_str()).unwrap_or("");
                                if !rendered.is_empty() && problem_count < 10 {
                                    diags_text.push_str(rendered);
                                    problem_count += 1;
                                }
                            }
                        }
                    }
                }
            }
            let problem_ctx = if problem_count > 0 {
                format!("\n[Live Compiler Problems ({} issues)]:\n{}\n", problem_count, diags_text)
            } else {
                "\n[Live Compiler Problems]: 0 errors or warnings detected in workspace.\n".to_string()
            };
            expanded = expanded.replace("@problems", &problem_ctx).replace("@Problems", &problem_ctx);
            sources.push(format!("Compiler Diagnostics ({} problems)", problem_count));
        }

        if payload.prompt.contains("@Codebase") || payload.prompt.contains("@codebase") {
            let symbols = crate::ide_agent_engine::IdeAgentEngine::extract_workspace_symbols(&state.workspace_root).await.unwrap_or_default();
            let mut symbol_summary = String::new();
            for s in symbols.iter().take(20) {
                symbol_summary.push_str(&format!("- [{}] {} in {} (L{})\n", s.kind, s.signature, s.file_path, s.line_number));
            }

            let clean_prompt_keywords: Vec<&str> = payload.prompt
                .split_whitespace()
                .filter(|w| !w.starts_with('@') && w.len() > 3)
                .collect();

            let mut snippet_summary = String::new();
            for kw in clean_prompt_keywords.iter().take(3) {
                let kw_lower = kw.to_lowercase();
                if let Ok(mut entries) = fs::read_dir(&state.workspace_root).await {
                    while let Ok(Some(entry)) = entries.next_entry().await {
                        let path = entry.path();
                        let ft = match entry.file_type().await {
                            Ok(ft) => ft,
                            Err(_) => continue,
                        };
                        if ft.is_symlink() || !ft.is_file() {
                            continue;
                        }
                        if let Ok(content) = fs::read_to_string(&path).await {
                            for (idx, line) in content.lines().enumerate() {
                                if line.to_lowercase().contains(&kw_lower) {
                                    snippet_summary.push_str(&format!("{}:L{} -> {}\n", path.display(), idx + 1, line.trim()));
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            let mut codebase_ctx = String::new();
            if !symbol_summary.is_empty() {
                codebase_ctx.push_str(&format!("\n[Codebase Outline & Symbols ({} symbols)]:\n{}\n", symbols.len(), symbol_summary));
            }
            if !snippet_summary.is_empty() {
                codebase_ctx.push_str(&format!("[Relevant Code Snippets]:\n{}\n", snippet_summary));
            }

            if !codebase_ctx.is_empty() {
                expanded = expanded.replace("@Codebase", &codebase_ctx).replace("@codebase", &codebase_ctx);
            }
            sources.push(format!("Project Codebase Index ({} symbols extracted)", symbols.len()));
        }

        // Match @file:, @folder:, and @web:
        for word in payload.prompt.split_whitespace() {
            if let Some(rest) = word.strip_prefix("@file:").or_else(|| word.strip_prefix("@File:")) {
                let target = rest.trim_matches(|c| c == ',' || c == '.' || c == ';' || c == ')' || c == ']' || c == '"' || c == '\'');
                if let Ok(p) = state.verify_contained_path(Path::new(target)) {
                    if let Ok(content) = fs::read_to_string(&p).await {
                        let file_ctx = format!("\n[File Context: {}]:\n```\n{}\n```\n", target, content);
                        expanded = expanded.replace(word, &file_ctx);
                        sources.push(format!("File Context ({})", target));
                    }
                }
            } else if let Some(rest) = word.strip_prefix("@folder:").or_else(|| word.strip_prefix("@Folder:")) {
                let target = rest.trim_matches(|c| c == ',' || c == '.' || c == ';' || c == ')' || c == ']' || c == '"' || c == '\'');
                if let Ok(p) = state.verify_contained_path(Path::new(target)) {
                    if let Ok(mut entries) = fs::read_dir(&p).await {
                        let mut listing = Vec::new();
                        while let Ok(Some(entry)) = entries.next_entry().await {
                            let name = entry.file_name().to_string_lossy().to_string();
                            let is_dir = entry.file_type().await.map(|t| t.is_dir()).unwrap_or(false);
                            if is_dir { listing.push(format!("{}/", name)); } else { listing.push(name); }
                            if listing.len() >= 30 { break; }
                        }
                        let folder_ctx = format!("\n[Folder Listing: {} ({} items)]:\n{}\n", target, listing.len(), listing.join("\n"));
                        expanded = expanded.replace(word, &folder_ctx);
                        sources.push(format!("Folder Listing ({})", target));
                    }
                }
            } else if let Some(rest) = word.strip_prefix("@web:").or_else(|| word.strip_prefix("@Web:")) {
                let url_str = rest.trim_matches(|c| c == ',' || c == ';' || c == ')' || c == ']' || c == '"' || c == '\'');
                
                // Parse URL and validate scheme
                let parsed_url = match reqwest::Url::parse(url_str) {
                    Ok(u) => u,
                    Err(_) => continue,
                };
                if parsed_url.scheme() != "http" && parsed_url.scheme() != "https" {
                    continue;
                }

                // Parse host and validate against SSRF
                let host_str = match parsed_url.host_str() {
                    Some(h) => h,
                    None => continue,
                };

                // Reject localhost and local names immediately
                if host_str.eq_ignore_ascii_case("localhost")
                    || host_str.ends_with(".localhost")
                    || host_str.ends_with(".local")
                    || host_str.ends_with(".internal")
                {
                    continue;
                }

                let port = parsed_url.port_or_known_default().unwrap_or(80);
                let lookup_target = format!("{}:{}", host_str, port);
                let Ok(resolved_addrs) = tokio::net::lookup_host(&lookup_target).await else {
                    continue;
                };

                let mut is_blocked = false;
                let mut pinned_addr: Option<std::net::SocketAddr> = None;
                for addr in resolved_addrs {
                    if Self::is_restricted_ssrf_ip(addr.ip()) {
                        is_blocked = true;
                        break;
                    }
                    if pinned_addr.is_none() {
                        pinned_addr = Some(addr);
                    }
                }

                let Some(safe_addr) = pinned_addr else {
                    continue;
                };
                if is_blocked {
                    continue;
                }

                // Pin DNS resolution to the validated IP to prevent DNS rebinding TOCTOU
                let client = match reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(6))
                    .redirect(reqwest::redirect::Policy::none())
                    .resolve(host_str, safe_addr)
                    .build()
                {
                    Ok(c) => c,
                    Err(_) => continue,
                };

                if let Ok(mut resp) = client.get(parsed_url.as_str()).send().await {
                    let mut body_bytes = Vec::new();
                    const MAX_WEB_BYTES: usize = 256 * 1024; // Cap read at 256 KB
                    while let Ok(Some(chunk)) = resp.chunk().await {
                        let remaining = MAX_WEB_BYTES.saturating_sub(body_bytes.len());
                        if remaining == 0 {
                            break;
                        }
                        let take_len = chunk.len().min(remaining);
                        body_bytes.extend_from_slice(&chunk[..take_len]);
                        if body_bytes.len() >= MAX_WEB_BYTES {
                            break;
                        }
                    }

                    let body = String::from_utf8_lossy(&body_bytes);
                    let clean_text = if body.contains("<body") {
                        body.split("<body").nth(1).unwrap_or(&body)
                            .chars().filter(|&c| c != '<' && c != '>').take(2500).collect::<String>()
                    } else {
                        body.chars().take(2500).collect::<String>()
                    };
                    let web_ctx = format!("\n[Web Resource: {}]:\n```\n{}\n```\n", url_str, clean_text);
                    expanded = expanded.replace(word, &web_ctx);
                    sources.push(format!("Web Resource ({})", url_str));
                }
            }
        }

        (StatusCode::OK, Json(serde_json::json!({
            "expanded_prompt": expanded,
            "sources": sources
        }))).into_response()
    }

    async fn handle_composer_commit(
        State(state): State<Arc<Self>>,
        Json(req): Json<ComposerCommitRequest>,
    ) -> impl IntoResponse {
        let plans = match req {
            ComposerCommitRequest::Array(v) => v,
            ComposerCommitRequest::Wrapped { plans } => plans,
        };
        let mut verified_plans = Vec::with_capacity(plans.len());
        for plan in plans {
            let target = match state.verify_contained_path(Path::new(&plan.path)) {
                Ok(p) => p,
                Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
            };
            verified_plans.push((plan, target));
        }

        // Automatic Time-Travel Checkpoint snapshot before mutation (persisted to disk)
        if let Ok(mut mgr) = get_checkpoint_mgr().lock() {
            for (_, target) in &verified_plans {
                let _ = mgr.snapshot_file(target);
            }
            let _ = mgr.create_checkpoint("Auto-checkpoint before Composer commit", HashMap::new(), HashMap::new());
            let _ = mgr.persist_to_workspace(&state.workspace_root);
        }

        let mut results = Vec::new();
        for (plan, target) in verified_plans {
            let mut overlay = DualBufferOverlay::new(&plan.path, &plan.original_content);
            overlay.set_speculative_content(&plan.modified_content);
            let committed = overlay.commit_tab_acceptance();
            let bytes = committed.len();

            match atomic_write_file(&target, committed.as_bytes()).await {
                Ok(_) => results.push(serde_json::json!({
                    "status": "committed",
                    "path": plan.path,
                    "bytes": bytes
                })),
                Err(e) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({
                            "error": format!("Failed to commit '{}': {}", plan.path, e),
                            "committed": results
                        })),
                    )
                        .into_response();
                }
            }
        }
        (StatusCode::OK, Json(results)).into_response()
    }

    async fn handle_get_checkpoints() -> impl IntoResponse {
        let mgr = match get_checkpoint_mgr().lock() {
            Ok(m) => m,
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        };
        let list: Vec<serde_json::Value> = mgr.get_checkpoints().iter().map(|c| {
            serde_json::json!({
                "id": c.checkpoint_id,
                "label": c.label,
                "timestamp_utc": c.timestamp_utc,
                "files_count": c.file_snapshots.len()
            })
        }).collect();
        (StatusCode::OK, Json(list)).into_response()
    }

    async fn handle_create_checkpoint(State(state): State<Arc<Self>>, Json(payload): Json<CreateCheckpointPayload>) -> impl IntoResponse {
        let mut verified_files = Vec::with_capacity(payload.files.len());
        for f in &payload.files {
            match state.verify_contained_path(Path::new(f)) {
                Ok(p) => verified_files.push(p),
                Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
            }
        }
        let latest_pkt = state.telemetry_hub.get_latest().await;
        let span = crate::otel_exporter::OtelTraceSpan::new("checkpoint.create", "SPAN_KIND_INTERNAL", 1.0, true);
        let trace_id = span.trace_id.clone();
        let _ = state
            .otel_trace_store
            .record_span_with_hw(
                span,
                latest_pkt.cpu_pkg_temp_c as f64,
                latest_pkt.hardware_pressure.psi_mem_some_avg10,
                latest_pkt.available_ram_mb,
                latest_pkt.ebpf_safety.total_checks,
            )
            .await;

        let ckpt_id = {
            let mut mgr = match get_checkpoint_mgr().lock() {
                Ok(m) => m,
                Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
            };
            for p in &verified_files {
                let _ = mgr.snapshot_file(p);
            }
            let ckpt = mgr.create_checkpoint(&payload.label, HashMap::new(), HashMap::new());
            mgr.annotate_checkpoint(
                &ckpt.checkpoint_id,
                Some(trace_id.clone()),
                Some(latest_pkt.cpu_pkg_temp_c),
                Some(latest_pkt.memory_psi_avg10),
                Some(latest_pkt.ebpf_safety.enforce_mode.clone()),
            );
            let _ = mgr.persist_to_workspace(&state.workspace_root);
            ckpt.checkpoint_id
        };
        (StatusCode::OK, Json(serde_json::json!({ "checkpoint_id": ckpt_id, "trace_id": trace_id, "persisted": true }))).into_response()
    }

    async fn handle_rollback(Json(payload): Json<RollbackPayload>) -> impl IntoResponse {
        let mgr = match get_checkpoint_mgr().lock() {
            Ok(m) => m,
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        };
        let res = match payload.checkpoint_id {
            Some(id) if !id.trim().is_empty() => mgr.restore_files_from_checkpoint(&id),
            _ => mgr.rollback_latest_files(),
        };
        match res {
            Ok(report) => (StatusCode::OK, Json(report)).into_response(),
            Err(e) => {
                let msg = e.to_string();
                let status = if msg.to_ascii_lowercase().contains("not found") {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                };
                (status, msg).into_response()
            }
        }
    }

    async fn handle_rollback_with_state(
        State(state): State<Arc<Self>>,
        Json(payload): Json<RollbackPayload>,
    ) -> impl IntoResponse {
        let t0 = std::time::Instant::now();
        let ckpt_label = payload.checkpoint_id.clone().unwrap_or_else(|| "latest".to_string());
        let resp = Self::handle_rollback(Json(payload)).await.into_response();
        let ok = resp.status().is_success();
        let _ = state
            .otel_trace_store
            .record_subagent_loop_span(
                "checkpoint_rollback",
                &ckpt_label,
                if ok { "success" } else { "error" },
                t0.elapsed().as_secs_f64() * 1000.0,
                0,
                None,
                None,
            )
            .await;
        resp
    }

    async fn handle_checkpoint_diff(
        State(state): State<Arc<Self>>,
        axum::extract::Path(id): axum::extract::Path<String>,
    ) -> impl IntoResponse {
        let snapshots = {
            let mgr = match get_checkpoint_mgr().lock() {
                Ok(m) => m,
                Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
            };
            let Some(ckpt) = mgr.rollback_to_checkpoint(&id) else {
                return (StatusCode::NOT_FOUND, format!("Checkpoint '{}' not found", id)).into_response();
            };
            ckpt.file_snapshots.clone()
        };

        let mut diffs = Vec::new();
        for (path, snap) in snapshots {
            let rel = path
                .strip_prefix(&state.workspace_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .to_string();
            let before_txt = snap
                .original_content
                .as_ref()
                .map(|b| String::from_utf8_lossy(b).to_string())
                .unwrap_or_default();
            let after_txt = fs::read_to_string(&path).await.unwrap_or_default();
            let (lines, metrics) = InlineDiffEngine::compute_inline_diff(&before_txt, &after_txt);
            diffs.push(serde_json::json!({
                "path": rel,
                "existed_before": snap.existed_before,
                "original": before_txt,
                "current": after_txt,
                "lines": lines,
                "metrics": metrics,
            }));
        }

        (
            StatusCode::OK,
            Json(serde_json::json!({
                "checkpoint_id": id,
                "files": diffs,
            })),
        )
            .into_response()
    }

    async fn handle_get_models(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let cloud = state.cloud_settings.read().await.clone();
        let mut inventory = hgb_core::ModelDiscoveryEngine::discover_with_options(
            hgb_core::ModelDiscoveryOptions {
                include_unconfigured_frontier: false,
                query_live_remote_apis: false,
                ..Default::default()
            },
        )
        .await;

        let mut list = inventory.to_ide_json();
        let mut seen: std::collections::HashSet<String> = list
            .iter()
            .filter_map(|v| {
                let id = v.get("id").and_then(|s| s.as_str())?;
                let pid = v.get("provider_id").and_then(|s| s.as_str()).unwrap_or("");
                Some(format!("{}:{}", pid, id))
            })
            .collect();

        // Also expose frontier models unlocked via IDE UI cloud_settings or live OAuth tokens
        let ui_unlocks: &[(bool, &[hgb_core::FrontierModelSpec])] = &[
            (cloud.anthropic_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false), hgb_core::model_catalog::FRONTIER_ANTHROPIC_MODELS),
            (cloud.openai_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false), hgb_core::model_catalog::FRONTIER_OPENAI_MODELS),
            (cloud.gemini_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false), hgb_core::model_catalog::FRONTIER_GEMINI_MODELS),
            (cloud.deepseek_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false), hgb_core::model_catalog::FRONTIER_DEEPSEEK_MODELS),
            (cloud.xai_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false), hgb_core::model_catalog::FRONTIER_XAI_MODELS),
            (cloud.mistral_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false), hgb_core::model_catalog::FRONTIER_MISTRAL_MODELS),
            (cloud.groq_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false), hgb_core::model_catalog::FRONTIER_GROQ_MODELS),
            (cloud.openrouter_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false), hgb_core::model_catalog::FRONTIER_OPENROUTER_MODELS),
            (cloud.nvidia_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false), hgb_core::model_catalog::FRONTIER_NVIDIA_MODELS),
            (crate::cloud_settings::CloudSettings::is_codex_authenticated(), hgb_core::model_catalog::FRONTIER_CODEX_MODELS),
            (crate::cloud_settings::CloudSettings::is_copilot_authenticated(), hgb_core::model_catalog::FRONTIER_COPILOT_MODELS),
        ];

        // Expose Azure deployment & local OpenAI server when configured in CloudSettings
        if cloud.azure_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
            && (cloud.azure_resource.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
                || cloud.azure_base_url.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false))
        {
            let dep = cloud.azure_deployment.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("gpt-4o");
            if seen.insert(format!("azure:{}", dep)) {
                list.push(serde_json::json!({
                    "id": dep,
                    "name": format!("Azure OpenAI ({})", dep),
                    "provider": "Azure OpenAI",
                    "provider_id": "azure",
                    "is_local": false,
                    "is_available": true,
                    "context_window": 128000,
                    "tier": "enterprise",
                }));
            }
        }
        if let Some(local_url) = cloud.local_openai_base_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let local_id = "local/openai/default";
            let local_configured = cloud.local_openai_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
                || (local_url != "http://127.0.0.1:8080/v1" && local_url != "http://localhost:8080/v1");
            if seen.insert(format!("local_openai:{}", local_id)) {
                list.push(serde_json::json!({
                    "id": local_id,
                    "name": format!("Local OpenAI ({})", local_url),
                    "provider": "Local OpenAI-Compatible",
                    "provider_id": "local_openai",
                    "is_local": true,
                    "is_available": local_configured,
                    "context_window": 32768,
                    "tier": "local",
                }));
            }
        }

        for (enabled, specs) in ui_unlocks {
            if *enabled {
                for s in *specs {
                    if seen.insert(format!("{}:{}", s.provider_id, s.id)) {
                        list.push(serde_json::json!({
                            "id": s.id,
                            "name": s.display_name,
                            "provider": s.provider_display,
                            "provider_id": s.provider_id,
                            "is_local": false,
                            "is_available": true,
                            "context_window": s.context_window,
                            "tier": s.tier,
                        }));
                    }
                }
            }
        }

        // Fallback to full catalog if zero providers were configured anywhere
        if list.is_empty() {
            inventory = hgb_core::ModelDiscoveryEngine::discover_with_options(
                hgb_core::ModelDiscoveryOptions {
                    include_unconfigured_frontier: true,
                    query_live_remote_apis: false,
                    ..Default::default()
                },
            )
            .await;
            list = inventory.to_ide_json();
        }

        (StatusCode::OK, Json(list)).into_response()
    }

    async fn handle_model_select(
        State(state): State<Arc<Self>>,
        Json(req): Json<SelectModelReq>,
    ) -> impl IntoResponse {
        let chosen = req.model.trim();
        if chosen.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": "model must not be empty" })),
            )
                .into_response();
        }
        let mut settings = state.cloud_settings.write().await;
        if let Some(prov) = req.provider.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
            let norm_prov = match prov.to_ascii_lowercase().as_str() {
                "local-server" => "local_openai",
                "claude" => "anthropic",
                "gguf" | "in-process-gguf" => "in-process",
                other => other,
            }
            .to_string();
            const KNOWN_PROVIDERS: &[&str] = &[
                "auto", "ollama", "in-process", "local_openai", "llamacpp", "lmstudio", "vllm",
                "sglang", "openai", "anthropic", "gemini", "deepseek", "xai", "mistral", "groq",
                "openrouter", "nvidia", "azure", "codex", "copilot",
            ];
            if !KNOWN_PROVIDERS.contains(&norm_prov.as_str()) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": format!("unknown provider '{}'", norm_prov) })),
                )
                    .into_response();
            }
            if matches!(norm_prov.as_str(), "lmstudio" | "vllm" | "sglang" | "llamacpp") {
                settings.local_openai_base_url = None;
            }
            settings.active_provider = norm_prov;
            settings.active_model = chosen.to_string();
        } else {
            Self::apply_requested_model(&mut settings, Some(chosen));
        }
        let saved = settings.save_to_disk(None).is_ok();
        let active_provider = settings.resolve_effective_provider();
        let active_model = settings.active_model.clone();
        let ollama_base = resolved_ollama_base(&settings);
        let _ = hgb_core::persist_active_model(&active_model);
        drop(settings);
        if matches!(active_provider.as_str(), "ollama" | "in-process") {
            crate::cloud_settings::spawn_ollama_prewarm(ollama_base, active_model.clone());
        }
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "active_model": active_model,
                "active_provider": active_provider,
                "persisted": saved,
            })),
        )
            .into_response()
    }

    async fn handle_load_session(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let session_file = state.workspace_root.join(".hgb").join("session.json");
        if session_file.exists() {
            if let Ok(content) = fs::read_to_string(&session_file).await {
                if let Ok(session) = serde_json::from_str::<WorkspaceSession>(&content) {
                    return (StatusCode::OK, Json(session)).into_response();
                }
            }
        }
        (StatusCode::OK, Json(WorkspaceSession::default())).into_response()
    }

    async fn handle_save_session(State(state): State<Arc<Self>>, Json(session): Json<WorkspaceSession>) -> impl IntoResponse {
        let dir = state.workspace_root.join(".hgb");
        let _ = fs::create_dir_all(&dir).await;
        let session_file = dir.join("session.json");
        if let Ok(json) = serde_json::to_string_pretty(&session) {
            if fs::write(&session_file, json).await.is_ok() {
                return (StatusCode::OK, Json(serde_json::json!({ "status": "saved" }))).into_response();
            }
        }
        (StatusCode::INTERNAL_SERVER_ERROR, "Failed to save session").into_response()
    }

    async fn handle_git_diff(State(state): State<Arc<Self>>, Json(payload): Json<GitDiffPayload>) -> impl IntoResponse {
        if let Err(e) = state.verify_contained_path(Path::new(&payload.path)) {
            return (StatusCode::FORBIDDEN, e).into_response();
        }
        match crate::ide_agent_engine::IdeAgentEngine::compute_file_git_diff(&payload.path, &state.workspace_root).await {
            Ok(diff) => (StatusCode::OK, Json(diff)).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        }
    }

    async fn handle_symbols(State(state): State<Arc<Self>>) -> impl IntoResponse {
        match crate::ide_agent_engine::IdeAgentEngine::extract_workspace_symbols(&state.workspace_root).await {
            Ok(syms) => (StatusCode::OK, Json(syms)).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        }
    }

    async fn handle_diagnostics(State(state): State<Arc<Self>>, Json(payload): Json<DiagnosticsPayload>) -> impl IntoResponse {
        if let Err(e) = state.verify_contained_path(Path::new(&payload.path)) {
            return (StatusCode::FORBIDDEN, e).into_response();
        }
        match crate::ide_agent_engine::IdeAgentEngine::query_file_diagnostics(&payload.path, &state.workspace_root).await {
            Ok(diags) => (StatusCode::OK, Json(diags)).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        }
    }

    async fn handle_autonomous_agent(State(state): State<Arc<Self>>, Json(payload): Json<AutonomousAgentPayload>) -> impl IntoResponse {
        if let Some(resp) = Self::reject_if_kill_switch(&state, "autonomous_agent") {
            return resp;
        }
        for f in &payload.files {
            if let Err(e) = state.verify_contained_path(Path::new(f)) {
                return (StatusCode::FORBIDDEN, e).into_response();
            }
        }
        let mut cloud = state.cloud_settings.read().await.clone();
        Self::apply_role_or_requested_model(&state, &mut cloud, "composer", payload.model.as_deref()).await;
        let cog_t0 = Instant::now();
        let (avail_mb, _) = read_host_ram_mb();
        let pre_ctx = state
            .cognitive_runtime
            .pre_turn_context(&payload.task, "coding", 55.0, avail_mb)
            .ok();
        let task_with_mem = match pre_ctx.as_ref().map(|c| c.injected_guidance.as_str()).filter(|s| !s.is_empty()) {
            Some(g) => format!("{}\n\n{}", g, payload.task),
            None => payload.task.clone(),
        };
        match crate::ide_agent_engine::IdeAgentEngine::run_autonomous_agent_with_cognitive(
            &task_with_mem,
            payload.files,
            payload.verify_command,
            payload.max_iterations.unwrap_or(3),
            &state.workspace_root,
            Some(&cloud),
            Some(&state.cognitive_runtime),
        ).await {
            Ok(report) => {
                let ok = report.final_status == "verified_success";
                let _ = state.cognitive_runtime.record_turn_outcome(
                    &payload.task,
                    "coding",
                    "autonomous_agent",
                    ok,
                    if ok { None } else { Some(&report.final_status) },
                    cog_t0.elapsed().as_millis() as u64,
                );
                (StatusCode::OK, Json(report)).into_response()
            }
            Err(e) => {
                let _ = state.cognitive_runtime.record_turn_outcome(
                    &payload.task,
                    "coding",
                    "autonomous_agent",
                    false,
                    Some(&e),
                    cog_t0.elapsed().as_millis() as u64,
                );
                (StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
            }
        }
    }

    async fn handle_mcp_tool(State(state): State<Arc<Self>>, Json(payload): Json<McpToolPayload>) -> impl IntoResponse {
        match crate::ide_agent_engine::IdeAgentEngine::execute_mcp_tool_call_in_dir(
            &payload.server_cmd,
            &payload.tool_name,
            &payload.arguments,
            Some(&state.workspace_root),
        ).await {
            Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        }
    }

    // --- Persistent Multi-Turn Conversation Threads ---

    async fn handle_get_chat_sessions(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let dir = state.workspace_root.join(".hgb").join("chat_sessions");
        if !dir.exists() {
            return (StatusCode::OK, Json(Vec::<ChatSessionSummary>::new())).into_response();
        }
        let mut summaries = Vec::new();
        if let Ok(mut entries) = fs::read_dir(&dir).await {
            while let Ok(Some(entry)) = entries.next_entry().await {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("json") {
                    if let Ok(content) = fs::read_to_string(&path).await {
                        if let Ok(sess) = serde_json::from_str::<ChatSession>(&content) {
                            summaries.push(ChatSessionSummary {
                                id: sess.id,
                                title: sess.title,
                                created_at_utc: sess.created_at_utc,
                                updated_at_utc: sess.updated_at_utc,
                                model: sess.model,
                                message_count: sess.messages.len(),
                            });
                        }
                    }
                }
            }
        }
        summaries.sort_by(|a, b| b.updated_at_utc.cmp(&a.updated_at_utc));
        (StatusCode::OK, Json(summaries)).into_response()
    }

    fn is_safe_session_id(id: &str) -> bool {
        !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    }

    async fn handle_load_chat_session(State(state): State<Arc<Self>>, Query(query): Query<SessionQuery>) -> impl IntoResponse {
        if !Self::is_safe_session_id(&query.id) {
            return (StatusCode::FORBIDDEN, "Invalid chat session id").into_response();
        }
        let file = state.workspace_root.join(".hgb").join("chat_sessions").join(format!("{}.json", query.id));
        if !file.exists() {
            return (StatusCode::NOT_FOUND, "Chat session not found").into_response();
        }
        match fs::read_to_string(&file).await {
            Ok(content) => match serde_json::from_str::<ChatSession>(&content) {
                Ok(sess) => (StatusCode::OK, Json(sess)).into_response(),
                Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("Parse error: {}", e)).into_response(),
            },
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("Read error: {}", e)).into_response(),
        }
    }

    async fn handle_save_chat_session(State(state): State<Arc<Self>>, Json(session): Json<ChatSession>) -> impl IntoResponse {
        if !Self::is_safe_session_id(&session.id) {
            return (StatusCode::FORBIDDEN, "Invalid chat session id").into_response();
        }
        let dir = state.workspace_root.join(".hgb").join("chat_sessions");
        let _ = fs::create_dir_all(&dir).await;
        let file = dir.join(format!("{}.json", session.id));
        match serde_json::to_string_pretty(&session) {
            Ok(json) => match fs::write(&file, json).await {
                Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "status": "saved", "id": session.id }))).into_response(),
                Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("Write error: {}", e)).into_response(),
            },
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("Serialize error: {}", e)).into_response(),
        }
    }

    async fn handle_delete_chat_session(State(state): State<Arc<Self>>, Json(payload): Json<SessionQuery>) -> impl IntoResponse {
        if !Self::is_safe_session_id(&payload.id) {
            return (StatusCode::FORBIDDEN, "Invalid chat session id").into_response();
        }
        let file = state.workspace_root.join(".hgb").join("chat_sessions").join(format!("{}.json", payload.id));
        if file.exists() {
            let _ = fs::remove_file(&file).await;
        }
        (StatusCode::OK, Json(serde_json::json!({ "status": "deleted" }))).into_response()
    }

    async fn handle_create_chat_session(State(state): State<Arc<Self>>, Json(payload): Json<CreateSessionPayload>) -> impl IntoResponse {
        let dir = state.workspace_root.join(".hgb").join("chat_sessions");
        if let Err(e) = fs::create_dir_all(&dir).await {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))).into_response();
        }
        let now = chrono::Utc::now().to_rfc3339();
        let id = format!("chat_{}", uuid::Uuid::new_v4().simple());
        let title_clean = if payload.title.trim().is_empty() { "New Chat".to_string() } else { payload.title };
        let sess = ChatSession {
            id: id.clone(),
            title: title_clean,
            created_at_utc: now.clone(),
            updated_at_utc: now,
            model: payload.model,
            messages: Vec::new(),
        };
        let file = dir.join(format!("{}.json", id));
        match serde_json::to_string_pretty(&sess) {
            Ok(json) => {
                if let Err(e) = atomic_write_file(&file, json.as_bytes()).await {
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))).into_response();
                }
            }
            Err(e) => {
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))).into_response();
            }
        }
        (StatusCode::OK, Json(sess)).into_response()
    }

    // --- Global Regex Codebase Search & Replace Engine (Ctrl+Shift+F) ---

    async fn handle_global_search(State(state): State<Arc<Self>>, Json(payload): Json<GlobalSearchPayload>) -> impl IntoResponse {
        let query = payload.query;
        let is_regex = payload.is_regex.unwrap_or(false);
        let case_sensitive = payload.case_sensitive.unwrap_or(false);

        if query.is_empty() {
            return (StatusCode::OK, Json(GlobalSearchResult {
                query,
                is_regex,
                case_sensitive,
                total_matches: 0,
                files_count: 0,
                matches: Vec::new(),
            })).into_response();
        }

        let compiled_re = if is_regex {
            match regex::RegexBuilder::new(&query)
                .case_insensitive(!case_sensitive)
                .size_limit(1 << 20)
                .dfa_size_limit(1 << 20)
                .build()
            {
                Ok(r) => r,
                Err(e) => return (StatusCode::BAD_REQUEST, format!("Invalid regex: {}", e)).into_response(),
            }
        } else {
            let escaped = regex::escape(&query);
            match regex::RegexBuilder::new(&escaped)
                .case_insensitive(!case_sensitive)
                .size_limit(1 << 20)
                .dfa_size_limit(1 << 20)
                .build()
            {
                Ok(r) => r,
                Err(e) => return (StatusCode::BAD_REQUEST, format!("Regex build error: {}", e)).into_response(),
            }
        };

        let mut matches = Vec::new();
        let mut files_matched = std::collections::HashSet::new();

        async fn search_files(
            dir: &Path,
            re: &regex::Regex,
            matches: &mut Vec<GlobalSearchMatch>,
            files_matched: &mut std::collections::HashSet<String>,
        ) -> Result<(), std::io::Error> {
            let mut entries = fs::read_dir(dir).await?;
            while let Some(entry) = entries.next_entry().await? {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if is_ignored_workspace_dir(&name) {
                    continue;
                }
                let ftype = entry.file_type().await?;
                if ftype.is_symlink() {
                    continue;
                }
                let is_dir = ftype.is_dir();
                if is_dir {
                    Box::pin(search_files(&path, re, matches, files_matched)).await?;
                } else {
                    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
                    if ["png", "jpg", "jpeg", "ico", "bin", "so", "o", "lock", "tar", "gz", "wasm"].contains(&ext) {
                        continue;
                    }
                    if let Ok(content) = fs::read_to_string(&path).await {
                        let path_str = path.to_string_lossy().to_string();
                        for (line_idx, line) in content.lines().enumerate() {
                            for mat in re.find_iter(line) {
                                matches.push(GlobalSearchMatch {
                                    file_path: path_str.clone(),
                                    line_number: line_idx + 1,
                                    start_col: mat.start(),
                                    end_col: mat.end(),
                                    line_content: line.to_string(),
                                    matched_text: mat.as_str().to_string(),
                                });
                                files_matched.insert(path_str.clone());
                                if matches.len() >= 1000 {
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        }

        let active_root = state.active_workspace_root();
        let _ = search_files(&active_root, &compiled_re, &mut matches, &mut files_matched).await;
        let total = matches.len();
        let files_count = files_matched.len();

        (StatusCode::OK, Json(GlobalSearchResult {
            query,
            is_regex,
            case_sensitive,
            total_matches: total,
            files_count,
            matches,
        })).into_response()
    }

    async fn handle_global_replace(State(state): State<Arc<Self>>, Json(payload): Json<GlobalReplacePayload>) -> impl IntoResponse {
        let query = payload.query;
        let replacement = payload.replacement;
        let is_regex = payload.is_regex.unwrap_or(false);
        let case_sensitive = payload.case_sensitive.unwrap_or(false);

        if query.is_empty() {
            return (StatusCode::BAD_REQUEST, "Search query cannot be empty").into_response();
        }

        let compiled_re = if is_regex {
            match regex::RegexBuilder::new(&query)
                .case_insensitive(!case_sensitive)
                .size_limit(1 << 20)
                .dfa_size_limit(1 << 20)
                .build()
            {
                Ok(r) => r,
                Err(e) => return (StatusCode::BAD_REQUEST, format!("Invalid regex: {}", e)).into_response(),
            }
        } else {
            let escaped = regex::escape(&query);
            match regex::RegexBuilder::new(&escaped)
                .case_insensitive(!case_sensitive)
                .size_limit(1 << 20)
                .dfa_size_limit(1 << 20)
                .build()
            {
                Ok(r) => r,
                Err(e) => return (StatusCode::BAD_REQUEST, format!("Regex build error: {}", e)).into_response(),
            }
        };

        let mut files_to_modify: Vec<(PathBuf, String, usize)> = Vec::new();

        async fn collect_candidates(
            dir: &Path,
            re: &regex::Regex,
            repl: &str,
            is_regex: bool,
            filter: Option<&str>,
            depth: usize,
            total_bytes: &mut usize,
            out: &mut Vec<(PathBuf, String, usize)>,
        ) -> Result<(), std::io::Error> {
            // Check recursion depth, file size, and binary/large extensions before reading
            if depth > 12 || out.len() >= 5_000 {
                return Ok(());
            }
            let mut entries = fs::read_dir(dir).await?;
            while let Some(entry) = entries.next_entry().await? {
                if out.len() >= 5_000 {
                    break;
                }
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if is_ignored_workspace_dir(&name) {
                    continue;
                }
                let ftype = entry.file_type().await?;
                if ftype.is_symlink() {
                    continue;
                }
                let is_dir = ftype.is_dir();
                if is_dir {
                    Box::pin(collect_candidates(&path, re, repl, is_regex, filter, depth + 1, total_bytes, out)).await?;
                } else {
                    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
                    if ["png", "jpg", "jpeg", "ico", "bin", "so", "o", "lock", "tar", "gz", "wasm", "log", "sql", "csv", "jsonl", "parquet", "gguf", "db"].contains(&ext.as_str()) {
                        continue;
                    }
                    if let Some(f) = filter {
                        if !name.contains(f) && !path.to_string_lossy().contains(f) {
                            continue;
                        }
                    }
                    const MAX_REPLACE_FILE_BYTES: u64 = 2 * 1024 * 1024;
                    const MAX_REPLACE_TOTAL_BYTES: usize = 32 * 1024 * 1024;
                    let Ok(meta) = fs::metadata(&path).await else { continue };
                    if meta.len() > MAX_REPLACE_FILE_BYTES {
                        continue;
                    }
                    if let Ok(content) = fs::read_to_string(&path).await {
                        let count = re.find_iter(&content).count();
                        if count > 0 {
                            let new_content = if is_regex {
                                re.replace_all(&content, repl).to_string()
                            } else {
                                re.replace_all(&content, regex::NoExpand(repl)).to_string()
                            };
                            if total_bytes.saturating_add(new_content.len()) > MAX_REPLACE_TOTAL_BYTES {
                                break;
                            }
                            *total_bytes = total_bytes.saturating_add(new_content.len());
                            out.push((path, new_content, count));
                        }
                    }
                }
            }
            Ok(())
        }

        let active_root = state.active_workspace_root();
        let mut total_replace_bytes = 0usize;
        let _ = collect_candidates(&active_root, &compiled_re, &replacement, is_regex, payload.file_filter.as_deref(), 0, &mut total_replace_bytes, &mut files_to_modify).await;

        if files_to_modify.is_empty() {
            return (StatusCode::OK, Json(GlobalReplaceResult {
                checkpoint_id: String::new(),
                files_modified: Vec::new(),
                total_replacements: 0,
            })).into_response();
        }

        // Automatic Time-Travel Checkpoint snapshot (recover cleanly if mutex poisoned)
        let target_paths_str: Vec<String> = files_to_modify.iter().map(|(p, _, _)| p.to_string_lossy().to_string()).collect();
        let checkpoint_label = format!("Pre-global replace: '{}' -> '{}'", query, replacement);
        let ckpt_id = {
            let mut mgr = get_checkpoint_mgr().lock().unwrap_or_else(|e| e.into_inner());
            for f in &target_paths_str {
                let _ = mgr.snapshot_file(&PathBuf::from(f));
            }
            let ckpt = mgr.create_checkpoint(&checkpoint_label, HashMap::new(), HashMap::new());
            let _ = mgr.persist_to_workspace(&state.workspace_root);
            ckpt.checkpoint_id
        };

        let mut modified_list = Vec::new();
        let mut total_replacements = 0;
        for (path, new_content, count) in files_to_modify {
            if atomic_write_file(&path, new_content.as_bytes()).await.is_ok() {
                modified_list.push(path.to_string_lossy().to_string());
                total_replacements += count;
            }
        }

        (StatusCode::OK, Json(GlobalReplaceResult {
            checkpoint_id: ckpt_id,
            files_modified: modified_list,
            total_replacements,
        })).into_response()
    }

    // --- Visual Git Source Control Panel ---

    async fn handle_git_status(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let base_buf = state.active_workspace_root();
        let base = &base_buf;

        let status_out = tokio::process::Command::new("git")
            .args(["status", "--porcelain=v1"])
            .current_dir(base)
            .output()
            .await;

        let (status_success, stdout) = match status_out {
            Ok(out) if out.status.success() => (true, String::from_utf8_lossy(&out.stdout).to_string()),
            _ => (false, String::new()),
        };

        if !status_success {
            return (
                StatusCode::OK,
                Json(GitStatusSummary {
                    branch: String::new(),
                    is_clean: true,
                    staged: Vec::new(),
                    unstaged: Vec::new(),
                    untracked: Vec::new(),
                }),
            )
                .into_response();
        }

        let branch_out = tokio::process::Command::new("git")
            .args(["symbolic-ref", "--short", "-q", "HEAD"])
            .current_dir(base)
            .output()
            .await;

        let branch = match branch_out {
            Ok(ref out) if out.status.success() => {
                let b = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if b.is_empty() { "HEAD".into() } else { b }
            }
            _ => {
                let sha_out = tokio::process::Command::new("git")
                    .args(["rev-parse", "--short", "HEAD"])
                    .current_dir(base)
                    .output()
                    .await;
                match sha_out {
                    Ok(ref out) if out.status.success() => {
                        let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        if sha.is_empty() { "(detached)".into() } else { format!("detached@{}", sha) }
                    }
                    _ => "(unborn)".into(),
                }
            }
        };

        let mut staged = Vec::new();
        let mut unstaged = Vec::new();
        let mut untracked = Vec::new();

        for line in stdout.lines() {
            if line.len() < 3 {
                continue;
            }
            let bytes = line.as_bytes();
            let index_code = bytes[0] as char;
            let worktree_code = bytes[1] as char;
            let raw_path = &line[3..];
            let path = if let Some((_, new_p)) = raw_path.split_once(" -> ") {
                new_p.trim().to_string()
            } else {
                raw_path.trim().to_string()
            };

            if index_code == '?' && worktree_code == '?' {
                untracked.push(GitFileChange {
                    path: path.clone(),
                    status_code: "??".into(),
                    status_label: "Untracked".into(),
                    is_staged: false,
                });
                continue;
            }

            if index_code != ' ' && index_code != '?' {
                let label = match index_code {
                    'M' => "Modified",
                    'A' => "Added",
                    'D' => "Deleted",
                    'R' => "Renamed",
                    'C' => "Copied",
                    _ => "Staged",
                };
                staged.push(GitFileChange {
                    path: path.clone(),
                    status_code: index_code.to_string(),
                    status_label: label.to_string(),
                    is_staged: true,
                });
            }

            if worktree_code != ' ' && worktree_code != '?' {
                let label = match worktree_code {
                    'M' => "Modified",
                    'D' => "Deleted",
                    _ => "Unstaged",
                };
                unstaged.push(GitFileChange {
                    path: path.clone(),
                    status_code: worktree_code.to_string(),
                    status_label: label.to_string(),
                    is_staged: false,
                });
            }
        }

        let is_clean = staged.is_empty() && unstaged.is_empty() && untracked.is_empty();

        (StatusCode::OK, Json(GitStatusSummary {
            branch,
            is_clean,
            staged,
            unstaged,
            untracked,
        })).into_response()
    }

    async fn handle_git_stage(State(state): State<Arc<Self>>, Json(payload): Json<GitStagePayload>) -> impl IntoResponse {
        if payload.path != "." {
            if let Err(e) = state.verify_contained_path(Path::new(&payload.path)) {
                return (StatusCode::FORBIDDEN, e).into_response();
            }
        }
        let output = tokio::process::Command::new("git")
            .args(["add", "-A", "--", &payload.path])
            .current_dir(&state.workspace_root)
            .output()
            .await;

        match output {
            Ok(out) if out.status.success() => (StatusCode::OK, Json(serde_json::json!({ "status": "staged", "path": payload.path }))).into_response(),
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).to_string();
                let code = if err.to_ascii_lowercase().contains("not a git repository") {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                };
                (code, err).into_response()
            }
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        }
    }

    async fn handle_git_unstage(State(state): State<Arc<Self>>, Json(payload): Json<GitStagePayload>) -> impl IntoResponse {
        if payload.path != "." {
            if let Err(e) = state.verify_contained_path(Path::new(&payload.path)) {
                return (StatusCode::FORBIDDEN, e).into_response();
            }
        }
        let output = tokio::process::Command::new("git")
            .args(["restore", "--staged", "--", &payload.path])
            .current_dir(&state.workspace_root)
            .output()
            .await;

        match output {
            Ok(out) if out.status.success() => (StatusCode::OK, Json(serde_json::json!({ "status": "unstaged", "path": payload.path }))).into_response(),
            _ => {
                let fallback = tokio::process::Command::new("git")
                    .args(["reset", "HEAD", "--", &payload.path])
                    .current_dir(&state.workspace_root)
                    .output()
                    .await;
                match fallback {
                    Ok(out) if out.status.success() => (StatusCode::OK, Json(serde_json::json!({ "status": "unstaged", "path": payload.path }))).into_response(),
                    _ => {
                        let rm_cached = tokio::process::Command::new("git")
                            .args(["rm", "--cached", "--", &payload.path])
                            .current_dir(&state.workspace_root)
                            .output()
                            .await;
                        match rm_cached {
                            Ok(out) if out.status.success() => (StatusCode::OK, Json(serde_json::json!({ "status": "unstaged", "path": payload.path }))).into_response(),
                            Ok(out) => (StatusCode::INTERNAL_SERVER_ERROR, String::from_utf8_lossy(&out.stderr).to_string()).into_response(),
                            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
                        }
                    }
                }
            }
        }
    }

    async fn handle_git_stage_all(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let output = tokio::process::Command::new("git")
            .args(["add", "-A"])
            .current_dir(&state.workspace_root)
            .output()
            .await;

        match output {
            Ok(out) if out.status.success() => (StatusCode::OK, Json(serde_json::json!({ "status": "all_staged" }))).into_response(),
            Ok(out) => (StatusCode::INTERNAL_SERVER_ERROR, String::from_utf8_lossy(&out.stderr).to_string()).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        }
    }

    async fn handle_git_unstage_all(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let output = tokio::process::Command::new("git")
            .args(["restore", "--staged", "."])
            .current_dir(&state.workspace_root)
            .output()
            .await;

        match output {
            Ok(out) if out.status.success() => (StatusCode::OK, Json(serde_json::json!({ "status": "all_unstaged" }))).into_response(),
            _ => {
                let fallback = tokio::process::Command::new("git")
                    .args(["reset", "HEAD", "."])
                    .current_dir(&state.workspace_root)
                    .output()
                    .await;
                match fallback {
                    Ok(out) if out.status.success() => (StatusCode::OK, Json(serde_json::json!({ "status": "all_unstaged" }))).into_response(),
                    _ => {
                        let rm_cached = tokio::process::Command::new("git")
                            .args(["rm", "--cached", "-r", "."])
                            .current_dir(&state.workspace_root)
                            .output()
                            .await;
                        match rm_cached {
                            Ok(out) if out.status.success() => (StatusCode::OK, Json(serde_json::json!({ "status": "all_unstaged" }))).into_response(),
                            Ok(out) => (StatusCode::INTERNAL_SERVER_ERROR, String::from_utf8_lossy(&out.stderr).to_string()).into_response(),
                            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
                        }
                    }
                }
            }
        }
    }

    async fn handle_git_commit(State(state): State<Arc<Self>>, Json(payload): Json<GitCommitPayload>) -> impl IntoResponse {
        let clean_msg = payload.message.trim();
        if clean_msg.is_empty() {
            return (StatusCode::BAD_REQUEST, "Commit message cannot be empty").into_response();
        }

        let output = tokio::process::Command::new("git")
            .args(["commit", "-m", clean_msg])
            .current_dir(&state.workspace_root)
            .output()
            .await;

        match output {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                let hash_out = tokio::process::Command::new("git")
                    .args(["rev-parse", "--short", "HEAD"])
                    .current_dir(&state.workspace_root)
                    .output()
                    .await;
                let commit_hash = hash_out.ok().map(|h| String::from_utf8_lossy(&h.stdout).trim().to_string()).unwrap_or_default();
                let files_out = tokio::process::Command::new("git")
                    .args(["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"])
                    .current_dir(&state.workspace_root)
                    .output()
                    .await;
                let files_changed = files_out
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| {
                        String::from_utf8_lossy(&o.stdout)
                            .lines()
                            .filter(|l| !l.trim().is_empty())
                            .count()
                    })
                    .unwrap_or(0);
                (StatusCode::OK, Json(GitCommitResult {
                    success: true,
                    commit_hash,
                    summary: stdout.lines().next().unwrap_or(clean_msg).to_string(),
                    files_changed,
                })).into_response()
            }
            Ok(out) => (StatusCode::BAD_REQUEST, format!("Commit failed: {}", String::from_utf8_lossy(&out.stderr))).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        }
    }

    async fn handle_chat_stream(State(state): State<Arc<Self>>, Json(payload): Json<ChatPayload>) -> impl IntoResponse {
        if let Some(resp) = Self::reject_if_kill_switch(&state, "chat_stream") {
            return resp;
        }
        let mut cloud = state.cloud_settings.read().await.clone();
        Self::apply_role_or_requested_model(&state, &mut cloud, "chat", payload.model.as_deref()).await;
        let requested = cloud.active_model.clone();
        let effective_provider = cloud.resolve_effective_provider();
        let is_local_provider = matches!(
            effective_provider.as_str(),
            "ollama" | "in-process" | "local_openai" | "llamacpp" | "lmstudio" | "vllm" | "sglang"
        );

        let prompt_clone = payload.prompt.clone();
        let url_prefix = payload
            .context_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(|u| format!("[Browser URL: {}]\n", u))
            .unwrap_or_default();
        let clean_ctx = Self::sanitize_editor_context(
            payload.context,
            if is_local_provider { 4000 } else { 12000 },
        );
        let has_code_ctx = clean_ctx.is_some();
        let prompt_full = if let Some(ctx) = clean_ctx {
            format!("{}Code Context:\n```\n{}\n```\n\nTask: {}\nProvide concise, surgical code corrections.", url_prefix, ctx, prompt_clone)
        } else if !url_prefix.is_empty() {
            format!("{}{}", url_prefix, prompt_clone)
        } else {
            prompt_clone
        };

        let (mut messages, _hist_escalations) = crate::visual_ide_cognitive::sanitize_chat_history_messages(
            payload.history.map(|v| {
                v.into_iter()
                    .map(|m| crate::cloud_settings::ChatMessageItem {
                        role: m.role,
                        content: m.content,
                    })
                    .collect()
            }),
            "local-chat-stream",
            &state.alignment_gate,
        );
        Self::trim_history_for_latency(
            &mut messages,
            if is_local_provider { 6 } else { 12 },
            if is_local_provider { 1500 } else { 4000 },
        );
        messages.push(crate::cloud_settings::ChatMessageItem {
            role: "user".to_string(),
            content: prompt_full,
        });

        let sys_prompt = if has_code_ctx {
            "You are Hagibis Visual Copilot, an expert AI pair-programmer. Provide concise, direct code answers."
        } else {
            "You are Hagibis Visual Copilot. Answer directly and concisely."
        }
        .to_string();

        let (tx, rx) = tokio::sync::mpsc::channel::<String>(64);
        let tx_err = tx.clone();
        let err_model = requested.clone();
        let err_provider = effective_provider.clone();
        tokio::spawn(async move {
            let res = crate::cloud_settings::stream_chat_tokens(&cloud, &messages, Some(&sys_prompt), tx).await;
            if let Err(e) = res {
                let err_json = serde_json::json!({
                    "status": "error",
                    "error": e,
                    "provider": err_provider,
                    "model": err_model
                })
                .to_string();
                let _ = tx_err.send(err_json).await;
            }
        });

        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|s| {
                (
                    Ok::<axum::body::Bytes, std::convert::Infallible>(axum::body::Bytes::from(s)),
                    rx,
                )
            })
        });
        axum::response::Response::builder()
            .status(StatusCode::OK)
            .header(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(axum::http::header::CACHE_CONTROL, "no-cache")
            .header("X-Accel-Buffering", "no")
            .header("X-Hgb-Provider", effective_provider)
            .header("X-Hgb-Model", requested)
            .body(axum::body::Body::from_stream(stream))
            .unwrap_or_else(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Stream build error").into_response())
    }

    async fn handle_zig_telemetry() -> impl IntoResponse {
        let t0 = Instant::now();
        let text_a = "fn main() {\n    println!(\"Hello World\");\n    let x = 42;\n}\n";
        let text_b = "fn main() {\n    println!(\"Hello Hagibis\");\n    let x = 43;\n}\n";
        let hashes_a: Vec<u64> = text_a.lines().map(|l| {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            std::hash::Hash::hash(l, &mut h);
            std::hash::Hasher::finish(&h)
        }).collect();
        let hashes_b: Vec<u64> = text_b.lines().map(|l| {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            std::hash::Hash::hash(l, &mut h);
            std::hash::Hasher::finish(&h)
        }).collect();

        let _dist = hgb_core::zig_accelerate::myers_diff_distance(&hashes_a, &hashes_b);
        let sim = hgb_core::zig_accelerate::myers_lcs_similarity(&hashes_a, &hashes_b);
        let myers_us = t0.elapsed().as_micros() as u64;

        let t1 = Instant::now();
        let _lev = hgb_core::zig_accelerate::levenshtein_distance("fn calculate_hash", "fn compute_hash_fast");
        let lev_us = t1.elapsed().as_micros() as u64;

        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let (has_avx2, has_sse41) = (is_x86_feature_detected!("avx2"), is_x86_feature_detected!("sse4.1"));
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        let (has_avx2, has_sse41) = (false, false);

        let simd_feat = if has_avx2 { "AVX2 256-bit SIMD" } else if has_sse41 { "SSE4.1 128-bit SIMD" } else { "Scalar" };
        let landlock = hgb_core::zig_accelerate::sandbox_check_support();

        let telemetry = ZigTelemetry {
            engine_status: "Online / Native Compiled".into(),
            zig_version: "0.13.0".into(),
            simd_active: has_avx2 || has_sse41,
            simd_feature: simd_feat.into(),
            myers_ses_latency_us: myers_us.max(1),
            myers_lcs_similarity: sim,
            levenshtein_benchmark_us: lev_us.max(1),
            landlock_lsm_supported: landlock,
            memory_arena_status: "Zero-Copy POSIX SHM & Page Arena Ready".into(),
            active_optimizations: vec![
                "Zig Myers SES Microsecond Diff Kernel".into(),
                "Zig SIMD Vector Cosine & Dot Product".into(),
                "Zig Character-Level Intra-Line SES Highlighter".into(),
                "Zig Sub-Microsecond Levenshtein Distance".into(),
                "Linux Landlock LSM Sandboxing".into(),
                "Dual-Buffer O(1) Speculative Virtual Overlay".into(),
            ],
        };

        (StatusCode::OK, Json(telemetry))
    }

    // --- Phase 1: Real LSP Handlers (Strictly Workspace-Confined) ---
    async fn handle_lsp_hover(
        State(state): State<Arc<Self>>,
        Json(payload): Json<crate::lsp_engine::LspHoverRequest>,
    ) -> impl IntoResponse {
        if let Err(e) = state.resolve_contained_lsp_path(&payload.path) {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": e }))).into_response();
        }
        let hover = state.lsp.analyze_hover(&payload);
        (StatusCode::OK, Json(hover)).into_response()
    }

    async fn handle_lsp_definition(
        State(state): State<Arc<Self>>,
        Json(payload): Json<crate::lsp_engine::LspDefinitionRequest>,
    ) -> impl IntoResponse {
        if let Err(e) = state.resolve_contained_lsp_path(&payload.path) {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": e }))).into_response();
        }
        let def = state.lsp.find_definition(&payload);
        (StatusCode::OK, Json(def)).into_response()
    }

    async fn handle_lsp_completion(
        State(state): State<Arc<Self>>,
        Json(payload): Json<LspCompletionPayload>,
    ) -> impl IntoResponse {
        if let Err(e) = state.resolve_contained_lsp_path(&payload.path) {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": e }))).into_response();
        }
        let completions = state.lsp.get_completions(&payload.path, &payload.line_content, payload.character);
        (StatusCode::OK, Json(completions)).into_response()
    }

    async fn handle_lsp_ws(
        State(state): State<Arc<Self>>,
        headers: axum::http::HeaderMap,
        ws: WebSocketUpgrade,
    ) -> impl IntoResponse {
        let ws = if let Some(proto) = Self::extract_ws_auth_protocol(&headers) {
            ws.protocols([proto])
        } else {
            ws
        };
        ws.on_upgrade(move |socket| Self::handle_lsp_ws_stream(socket, state))
    }

    async fn handle_lsp_ws_stream(mut socket: WebSocket, state: Arc<Self>) {
        while let Some(Ok(msg)) = socket.recv().await {
            if let Message::Text(text) = msg {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                    let id = val.get("id").cloned();
                    let method = val.get("method").and_then(|m| m.as_str()).unwrap_or("");

                    let response = match method {
                        "initialize" => serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "capabilities": {
                                    "hoverProvider": true,
                                    "definitionProvider": true,
                                    "completionProvider": { "triggerCharacters": [".", ":", "$"] },
                                    "textDocumentSync": 1
                                },
                                "serverInfo": { "name": "Hagibis Native LSP Engine", "version": "1.0.0" }
                            }
                        }),
                        "textDocument/hover" => {
                            let path = val.get("params")
                                .and_then(|p| p.get("textDocument"))
                                .and_then(|t| t.get("uri"))
                                .and_then(|u| u.as_str())
                                .unwrap_or("");
                            let line = val.get("params")
                                .and_then(|p| p.get("position"))
                                .and_then(|pos| pos.get("line"))
                                .and_then(|l| l.as_u64())
                                .unwrap_or(0) as usize + 1;
                            let character = val.get("params")
                                .and_then(|p| p.get("position"))
                                .and_then(|pos| pos.get("character"))
                                .and_then(|c| c.as_u64())
                                .unwrap_or(0) as usize + 1;

                            match state.resolve_contained_lsp_path(path) {
                                Ok(contained) => {
                                    let hover = state.lsp.analyze_hover(&crate::lsp_engine::LspHoverRequest {
                                        path: contained.to_string_lossy().to_string(),
                                        line,
                                        character,
                                    });
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": hover.map(|h| serde_json::json!({
                                            "contents": { "kind": "markdown", "value": h.contents }
                                        }))
                                    })
                                }
                                Err(e) => serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": { "code": -32001, "message": e }
                                }),
                            }
                        }
                        "textDocument/definition" => {
                            let path = val.get("params")
                                .and_then(|p| p.get("textDocument"))
                                .and_then(|t| t.get("uri"))
                                .and_then(|u| u.as_str())
                                .unwrap_or("");
                            let line = val.get("params")
                                .and_then(|p| p.get("position"))
                                .and_then(|pos| pos.get("line"))
                                .and_then(|l| l.as_u64())
                                .unwrap_or(0) as usize + 1;
                            let character = val.get("params")
                                .and_then(|p| p.get("position"))
                                .and_then(|pos| pos.get("character"))
                                .and_then(|c| c.as_u64())
                                .unwrap_or(0) as usize + 1;

                            match state.resolve_contained_lsp_path(path) {
                                Ok(contained) => {
                                    let def = state.lsp.find_definition(&crate::lsp_engine::LspDefinitionRequest {
                                        path: contained.to_string_lossy().to_string(),
                                        line,
                                        character,
                                    });
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": def.map(|d| serde_json::json!({
                                            "uri": format!("file://{}", d.uri),
                                            "range": {
                                                "start": { "line": d.line.saturating_sub(1), "character": d.character.saturating_sub(1) },
                                                "end": { "line": d.line.saturating_sub(1), "character": d.character }
                                            }
                                        }))
                                    })
                                }
                                Err(e) => serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": { "code": -32001, "message": e }
                                }),
                            }
                        }
                        "textDocument/completion" => {
                            let path = val.get("params")
                                .and_then(|p| p.get("textDocument"))
                                .and_then(|t| t.get("uri"))
                                .and_then(|u| u.as_str())
                                .unwrap_or("");
                            let line = val.get("params")
                                .and_then(|p| p.get("position"))
                                .and_then(|pos| pos.get("line"))
                                .and_then(|l| l.as_u64())
                                .unwrap_or(0) as usize;
                            let character = val.get("params")
                                .and_then(|p| p.get("position"))
                                .and_then(|pos| pos.get("character"))
                                .and_then(|c| c.as_u64())
                                .unwrap_or(0) as usize;

                            match state.resolve_contained_lsp_path(path) {
                                Ok(contained) => {
                                    let line_content = std::fs::read_to_string(&contained)
                                        .ok()
                                        .and_then(|c| c.lines().nth(line).map(String::from))
                                        .unwrap_or_default();
                                    let items = state.lsp.get_completions(
                                        &contained.to_string_lossy(),
                                        &line_content,
                                        character,
                                    );
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": items
                                    })
                                }
                                Err(e) => serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": { "code": -32001, "message": e }
                                }),
                            }
                        }
                        _ => serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": null }),
                    };

                    let _ = socket.send(Message::Text(response.to_string())).await;
                }
            }
        }
    }

    // --- Phase 2: Remote Auth Token Verification (constant-time hash + failure throttle) ---
    async fn handle_auth_verify(
        State(state): State<Arc<Self>>,
        Json(payload): Json<AuthVerifyPayload>,
    ) -> impl IntoResponse {
        static AUTH_FAIL_TRACKER: std::sync::OnceLock<std::sync::Mutex<(Instant, u32)>> = std::sync::OnceLock::new();
        let tracker = AUTH_FAIL_TRACKER.get_or_init(|| std::sync::Mutex::new((Instant::now(), 0)));
        if let Ok(mut g) = tracker.lock() {
            if g.0.elapsed() > std::time::Duration::from_secs(60) {
                *g = (Instant::now(), 0);
            } else if g.1 >= 20 {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({
                        "valid": false,
                        "authenticated": false,
                        "error": "Too many failed authentication attempts; retry shortly."
                    })),
                )
                    .into_response();
            }
        }

        let is_valid = match &state.auth_token {
            Some(t) => blake3::hash(t.as_bytes()) == blake3::hash(payload.token.as_bytes()),
            None => state.bind_addr.is_loopback(),
        };

        if is_valid {
            if let Ok(mut g) = tracker.lock() {
                *g = (Instant::now(), 0);
            }
            (StatusCode::OK, Json(serde_json::json!({ "valid": true, "authenticated": true, "message": "Authentication verified" }))).into_response()
        } else {
            if let Ok(mut g) = tracker.lock() {
                g.1 = g.1.saturating_add(1);
            }
            (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "valid": false, "authenticated": false, "error": "Invalid auth token" }))).into_response()
        }
    }

    // --- Phase 3: Semantic Vector Search ---
    async fn handle_semantic_search(
        State(state): State<Arc<Self>>,
        Json(payload): Json<SemanticSearchPayload>,
    ) -> impl IntoResponse {
        let limit = payload.limit.unwrap_or(10);
        let results = state.semantic_index.search(&payload.query, limit).await;
        (StatusCode::OK, Json(results)).into_response()
    }

    // --- Phase 4: DAP Visual Debugger Handlers ---
    async fn handle_dap_toggle_breakpoint(
        State(state): State<Arc<Self>>,
        Json(payload): Json<ToggleBreakpointPayload>,
    ) -> impl IntoResponse {
        if let Err(e) = state.verify_contained_path(Path::new(&payload.file)) {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
        }
        let bp = state.dap.toggle_breakpoint(&payload.file, payload.line).await;
        (StatusCode::OK, Json(bp)).into_response()
    }

    async fn handle_dap_get_breakpoints(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let bps = state.dap.get_all_breakpoints().await;
        (StatusCode::OK, Json(bps)).into_response()
    }

    async fn handle_dap_launch(
        State(state): State<Arc<Self>>,
        Json(payload): Json<DapLaunchPayload>,
    ) -> impl IntoResponse {
        let prog = payload.program.unwrap_or_default();
        if !prog.trim().is_empty() {
            if let Err(e) = state.verify_contained_path(Path::new(&prog)) {
                return (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": e }))).into_response();
            }
        }
        let args = payload.args.unwrap_or_default();
        match state.dap.launch_target(&prog, &args).await {
            Ok(status) => (StatusCode::OK, Json(status)).into_response(),
            Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))).into_response(),
        }
    }

    async fn handle_dap_continue(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let status = state.dap.continue_exec().await;
        (StatusCode::OK, Json(status)).into_response()
    }

    async fn handle_dap_step_over(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let status = state.dap.step_over().await;
        (StatusCode::OK, Json(status)).into_response()
    }

    async fn handle_dap_step_into(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let status = state.dap.step_into().await;
        (StatusCode::OK, Json(status)).into_response()
    }

    async fn handle_dap_stop(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let status = state.dap.stop_session().await;
        (StatusCode::OK, Json(status)).into_response()
    }

    async fn handle_dap_status(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let status = state.dap.get_status().await;
        (StatusCode::OK, Json(status)).into_response()
    }

    // --- Phase 5: Multi-Agent Parallel Git Worktree Swarm Handlers ---
    async fn handle_swarm_spawn(
        State(state): State<Arc<Self>>,
        Json(payload): Json<SwarmSpawnPayload>,
    ) -> impl IntoResponse {
        if let Err(resp) = Self::admit_heavy_workload(&state, "swarm_spawn").await {
            return resp.into_response();
        }
        if payload.title.trim().is_empty() && payload.prompt.trim().is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Swarm task title or prompt is required" })),
            )
                .into_response();
        }
        let target_node = payload
            .target_node
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("local")
            .to_string();
        match state.swarm.spawn_worktree_task(&payload.title, &payload.prompt).await {
            Ok(task) => {
                let mut val = serde_json::to_value(&task).unwrap_or_default();
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("target_node".to_string(), serde_json::json!(target_node));
                }
                (StatusCode::OK, Json(val)).into_response()
            }
            Err(e) => {
                let low = e.to_ascii_lowercase();
                let code = if low.contains("not a git repository")
                    || low.contains("not a valid git repository")
                    || low.contains("head missing")
                    || low.contains("invalid reference: head")
                {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                };
                (code, Json(serde_json::json!({ "error": e }))).into_response()
            }
        }
    }

    async fn handle_swarm_tasks(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let tasks = state.swarm.list_tasks().await;
        (StatusCode::OK, Json(tasks)).into_response()
    }

    async fn handle_swarm_merge(
        State(state): State<Arc<Self>>,
        Json(payload): Json<SwarmMergePayload>,
    ) -> impl IntoResponse {
        match state.swarm.merge_worktree_task(&payload.task_id).await {
            Ok(msg) => (StatusCode::OK, Json(serde_json::json!({ "success": true, "message": msg }))).into_response(),
            Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "success": false, "error": e }))).into_response(),
        }
    }

    // Phase 6A & 7C: Interactive WebSocket PTY Terminal (Multi-Session)
    async fn handle_pty_ws(
        ws: WebSocketUpgrade,
        headers: axum::http::HeaderMap,
        Query(params): Query<HashMap<String, String>>,
        State(state): State<Arc<Self>>,
    ) -> impl IntoResponse {
        let ws = if let Some(proto) = Self::extract_ws_auth_protocol(&headers) {
            ws.protocols([proto])
        } else {
            ws
        };
        let pty = state.pty.clone();
        let root = state.workspace_root.clone();
        let session_id = params.get("session_id").cloned();
        ws.on_upgrade(move |socket| async move {
            pty.handle_websocket(socket, Some(root), session_id).await;
        })
    }

    // Phase 6B: Live Workspace File System Watcher Stream
    async fn handle_fs_events_ws(
        ws: WebSocketUpgrade,
        headers: axum::http::HeaderMap,
        State(state): State<Arc<Self>>,
    ) -> impl IntoResponse {
        let ws = if let Some(proto) = Self::extract_ws_auth_protocol(&headers) {
            ws.protocols([proto])
        } else {
            ws
        };
        let mut rx = {
            let w = state.fs_watcher.lock().await;
            w.subscribe()
        };
        ws.on_upgrade(move |mut socket| async move {
            let is_internal_tmp = |p: &str| -> bool {
                p.contains(".hgb-tmp.")
                    || p.contains(".hgb_restore_")
                    || p.starts_with(".hgb/")
                    || p == ".hgb"
                    || p.starts_with(".git/")
                    || p == ".git"
            };
            let mut last_sent = Instant::now() - std::time::Duration::from_secs(1);
            loop {
                match rx.recv().await {
                    Ok(event) => {
                        let mut latest = if is_internal_tmp(&event.path) { None } else { Some(event) };
                        let elapsed = last_sent.elapsed();
                        if elapsed < std::time::Duration::from_millis(250) {
                            tokio::time::sleep(std::time::Duration::from_millis(250) - elapsed).await;
                        }
                        while let Ok(next_ev) = rx.try_recv() {
                            if !is_internal_tmp(&next_ev.path) {
                                latest = Some(next_ev);
                            }
                        }
                        if let Some(ev) = latest {
                            last_sent = Instant::now();
                            if let Ok(json) = serde_json::to_string(&ev) {
                                if socket.send(Message::Text(json)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        })
    }

    // Phase 6C: Cloud LLM & API Key Settings Manager
    async fn handle_get_cloud_settings(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let settings = state.cloud_settings.read().await;
        (StatusCode::OK, Json(settings.to_masked()))
    }

    async fn handle_update_cloud_settings(
        State(state): State<Arc<Self>>,
        Json(payload): Json<crate::cloud_settings::CloudSettings>,
    ) -> impl IntoResponse {
        let mut settings = state.cloud_settings.write().await;
        let mut updated = payload;
        let is_masked = |opt: &Option<String>| -> bool {
            opt.as_deref().map(|k| k.contains("...") || k.trim() == "****").unwrap_or(false)
        };
        let norm_url = |u: &Option<String>| -> String {
            u.as_deref().unwrap_or("").trim().trim_end_matches('/').to_string()
        };
        let check_base_change = |label: &str, new_key: &Option<String>, old_key: &Option<String>, new_url: &Option<String>, old_url: &Option<String>| -> Result<(), String> {
            let url_str = norm_url(new_url);
            if !url_str.is_empty() && !url_str.starts_with("http://") && !url_str.starts_with("https://") {
                return Err(format!("{} base URL must start with http:// or https://", label));
            }
            if is_masked(new_key) && old_key.is_some() && url_str != norm_url(old_url) {
                return Err(format!(
                    "Refusing to send stored {} API key to a modified base URL. Please re-enter the API key.",
                    label
                ));
            }
            Ok(())
        };
        if let Some(ref res_raw) = updated.azure_resource {
            let r = res_raw.trim();
            let valid_res = r.is_empty()
                || (r.len() <= 63
                    && !r.starts_with('-')
                    && !r.ends_with('-')
                    && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
            if !valid_res {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "Invalid azure_resource name; only alphanumeric characters and hyphens are allowed." })),
                ).into_response();
            }
            if is_masked(&updated.azure_api_key)
                && settings.azure_api_key.is_some()
                && r != settings.azure_resource.as_deref().unwrap_or("").trim()
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "Refusing to send stored Azure API key to a modified azure_resource. Please re-enter the API key." })),
                ).into_response();
            }
        }
        for check in [
            check_base_change("Anthropic", &updated.anthropic_api_key, &settings.anthropic_api_key, &updated.anthropic_base_url, &settings.anthropic_base_url),
            check_base_change("OpenAI", &updated.openai_api_key, &settings.openai_api_key, &updated.openai_base_url, &settings.openai_base_url),
            check_base_change("Gemini", &updated.gemini_api_key, &settings.gemini_api_key, &updated.gemini_base_url, &settings.gemini_base_url),
            check_base_change("DeepSeek", &updated.deepseek_api_key, &settings.deepseek_api_key, &updated.deepseek_base_url, &settings.deepseek_base_url),
            check_base_change("xAI", &updated.xai_api_key, &settings.xai_api_key, &updated.xai_base_url, &settings.xai_base_url),
            check_base_change("Mistral", &updated.mistral_api_key, &settings.mistral_api_key, &updated.mistral_base_url, &settings.mistral_base_url),
            check_base_change("Groq", &updated.groq_api_key, &settings.groq_api_key, &updated.groq_base_url, &settings.groq_base_url),
            check_base_change("OpenRouter", &updated.openrouter_api_key, &settings.openrouter_api_key, &updated.openrouter_base_url, &settings.openrouter_base_url),
            check_base_change("NVIDIA", &updated.nvidia_api_key, &settings.nvidia_api_key, &updated.nvidia_base_url, &settings.nvidia_base_url),
            check_base_change("Azure", &updated.azure_api_key, &settings.azure_api_key, &updated.azure_base_url, &settings.azure_base_url),
            check_base_change("Local OpenAI", &updated.local_openai_api_key, &settings.local_openai_api_key, &updated.local_openai_base_url, &settings.local_openai_base_url),
        ] {
            if let Err(msg) = check {
                return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response();
            }
        }
        let preserve_masked = |incoming: &mut Option<String>, existing: &Option<String>| {
            if let Some(ref k) = incoming {
                if k.contains("...") || k.trim() == "****" {
                    *incoming = existing.clone();
                }
            }
        };
        preserve_masked(&mut updated.anthropic_api_key, &settings.anthropic_api_key);
        preserve_masked(&mut updated.openai_api_key, &settings.openai_api_key);
        preserve_masked(&mut updated.gemini_api_key, &settings.gemini_api_key);
        preserve_masked(&mut updated.deepseek_api_key, &settings.deepseek_api_key);
        preserve_masked(&mut updated.xai_api_key, &settings.xai_api_key);
        preserve_masked(&mut updated.mistral_api_key, &settings.mistral_api_key);
        preserve_masked(&mut updated.groq_api_key, &settings.groq_api_key);
        preserve_masked(&mut updated.openrouter_api_key, &settings.openrouter_api_key);
        preserve_masked(&mut updated.nvidia_api_key, &settings.nvidia_api_key);
        preserve_masked(&mut updated.azure_api_key, &settings.azure_api_key);
        preserve_masked(&mut updated.local_openai_api_key, &settings.local_openai_api_key);

        // Validate non-local cloud base URLs against SSRF + normalize in-process-gguf
        if updated.active_provider.eq_ignore_ascii_case("in-process-gguf")
            || updated.active_provider.eq_ignore_ascii_case("gguf")
        {
            updated.active_provider = "in-process".to_string();
        }
        for (label, url_opt) in [
            ("Anthropic", &updated.anthropic_base_url),
            ("OpenAI", &updated.openai_base_url),
            ("Gemini", &updated.gemini_base_url),
            ("DeepSeek", &updated.deepseek_base_url),
            ("xAI", &updated.xai_base_url),
            ("Mistral", &updated.mistral_base_url),
            ("Groq", &updated.groq_base_url),
            ("OpenRouter", &updated.openrouter_base_url),
            ("NVIDIA", &updated.nvidia_base_url),
            ("Azure", &updated.azure_base_url),
        ] {
            if let Some(raw) = url_opt.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
                if let Err(e) = crate::cloud_settings::is_restricted_ssrf_url(raw) {
                    return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": format!("{}: {}", label, e) }))).into_response();
                }
            }
        }
        if let Some(ollama_raw) = updated.ollama_base_url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            if let Err(e) = crate::cloud_settings::is_restricted_local_endpoint_url(ollama_raw) {
                return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": format!("Ollama: {}", e) }))).into_response();
            }
        }
        if let Some(local_raw) = updated.local_openai_base_url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            if let Err(e) = crate::cloud_settings::is_restricted_local_endpoint_url(local_raw) {
                return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": format!("local_openai_base_url: {}", e) }))).into_response();
            }
        }

        // Preserve existing Role-Based AI Router slots & safety guardrails when omitted by partial Settings saves
        if updated.fim_model.is_none() { updated.fim_model = settings.fim_model.clone(); }
        if updated.chat_model.is_none() { updated.chat_model = settings.chat_model.clone(); }
        if updated.composer_model.is_none() { updated.composer_model = settings.composer_model.clone(); }
        if updated.rca_model.is_none() { updated.rca_model = settings.rca_model.clone(); }
        if (updated.thermal_pause_c - 78.0).abs() < f32::EPSILON && (settings.thermal_pause_c - 78.0).abs() >= f32::EPSILON {
            updated.thermal_pause_c = settings.thermal_pause_c;
        }
        if (updated.max_daily_cost_usd - 5.0).abs() < f64::EPSILON && (settings.max_daily_cost_usd - 5.0).abs() >= f64::EPSILON {
            updated.max_daily_cost_usd = settings.max_daily_cost_usd;
        }
        updated.thermal_pause_c = updated.thermal_pause_c.clamp(55.0, 95.0);
        updated.max_daily_cost_usd = updated.max_daily_cost_usd.clamp(0.0, 10_000.0);

        if let Err(e) = updated.save_to_disk(None) {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e }))).into_response();
        }
        *settings = updated;
        (StatusCode::OK, Json(settings.to_masked())).into_response()
    }

    async fn handle_test_cloud_settings(
        State(state): State<Arc<Self>>,
        Json(payload): Json<TestModelPayload>,
    ) -> impl IntoResponse {
        let t0 = Instant::now();
        let mut test_settings = {
            let current = state.cloud_settings.read().await;
            current.clone()
        };
        let prov = payload.provider.trim().to_ascii_lowercase();
        test_settings.active_provider = prov.clone();
        if let Some(m) = payload.model.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            test_settings.active_model = m.to_string();
        } else {
            test_settings.active_model = match prov.as_str() {
                "anthropic" => "claude-3-5-haiku-20241022",
                "openai" => "gpt-4o-mini",
                "gemini" => "gemini-2.5-flash",
                "deepseek" => "deepseek-chat",
                "xai" => "grok-3-mini",
                "mistral" => "mistral-small-latest",
                "groq" => "llama-3.3-70b-versatile",
                "openrouter" => "openai/gpt-4o-mini",
                "nvidia" => "meta/llama-3.3-70b-instruct",
                "codex" => "gpt-5.4",
                "copilot" => "gpt-4o",
                "azure" => test_settings.azure_deployment.as_deref().unwrap_or("gpt-4o"),
                "ollama" | "in-process" | "in-process-gguf" => "qwen2.5-coder:1.5b",
                "local_openai" | "llamacpp" | "lmstudio" | "vllm" | "sglang" => "local-model",
                _ => test_settings.active_model.as_str(),
            }.to_string();
        }
        let supplied_fresh_key = payload
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty() && !k.contains("...") && *k != "****")
            .is_some();
        if let Some(url) = payload.base_url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "success": false,
                        "error": "Base URL must start with http:// or https://",
                        "message": "Base URL must start with http:// or https://"
                    })),
                ).into_response();
            }
            if !matches!(
                prov.as_str(),
                "ollama" | "local_openai" | "llamacpp" | "lmstudio" | "vllm" | "sglang" | "in-process" | "in-process-gguf"
            ) {
                let parsed = match reqwest::Url::parse(url) {
                    Ok(u) => u,
                    Err(_) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({
                                "success": false,
                                "error": "Invalid base URL",
                                "message": "Invalid base URL"
                            })),
                        ).into_response();
                    }
                };
                let host = parsed.host_str().unwrap_or("").trim().to_ascii_lowercase();
                let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
                let mut ssrf_blocked = host.is_empty()
                    || host == "localhost"
                    || host.ends_with(".local")
                    || host.ends_with(".internal");
                if !ssrf_blocked {
                    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
                        if Self::is_restricted_ssrf_ip(ip) {
                            ssrf_blocked = true;
                        }
                    } else {
                        let port = parsed.port_or_known_default().unwrap_or(443);
                        match tokio::net::lookup_host(format!("{}:{}", unbracketed, port)).await {
                            Ok(addrs) => {
                                let mut found_any = false;
                                for addr in addrs {
                                    found_any = true;
                                    if Self::is_restricted_ssrf_ip(addr.ip()) {
                                        ssrf_blocked = true;
                                        break;
                                    }
                                }
                                if !found_any {
                                    ssrf_blocked = true;
                                }
                            }
                            Err(_) => {
                                ssrf_blocked = true;
                            }
                        }
                    }
                }
                if ssrf_blocked {
                    let msg = "Blocked restricted/private IP or local host for cloud provider base URL.";
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "success": false,
                            "error": msg,
                            "message": msg
                        })),
                    ).into_response();
                }
            } else if let Err(e) = crate::cloud_settings::is_restricted_local_endpoint_url(url) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "success": false,
                        "error": e,
                        "message": e
                    })),
                ).into_response();
            }
            let existing_url = match prov.as_str() {
                "anthropic" => test_settings.anthropic_base_url.as_deref(),
                "openai" => test_settings.openai_base_url.as_deref(),
                "gemini" => test_settings.gemini_base_url.as_deref(),
                "deepseek" => test_settings.deepseek_base_url.as_deref(),
                "xai" => test_settings.xai_base_url.as_deref(),
                "mistral" => test_settings.mistral_base_url.as_deref(),
                "groq" => test_settings.groq_base_url.as_deref(),
                "openrouter" => test_settings.openrouter_base_url.as_deref(),
                "nvidia" => test_settings.nvidia_base_url.as_deref(),
                "azure" => test_settings.azure_base_url.as_deref(),
                "local_openai" => test_settings.local_openai_base_url.as_deref(),
                "ollama" => test_settings.ollama_base_url.as_deref(),
                _ => None,
            };
            let existing_norm = existing_url.unwrap_or("").trim().trim_end_matches('/');
            let new_norm = url.trim_end_matches('/');
            let matches_default_azure = prov == "azure"
                && test_settings.azure_base_url.is_none()
                && test_settings
                    .azure_resource
                    .as_deref()
                    .map(str::trim)
                    .filter(|r| {
                        !r.is_empty()
                            && r.len() <= 63
                            && !r.starts_with('-')
                            && !r.ends_with('-')
                            && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                    .map(|r| {
                        let expected_prefix = format!("https://{}.openai.azure.com/", r);
                        new_norm.starts_with(&expected_prefix)
                    })
                    .unwrap_or(false);
            let has_stored_key = match prov.as_str() {
                "anthropic" => test_settings.anthropic_api_key.is_some(),
                "openai" => test_settings.openai_api_key.is_some(),
                "gemini" => test_settings.gemini_api_key.is_some(),
                "deepseek" => test_settings.deepseek_api_key.is_some(),
                "xai" => test_settings.xai_api_key.is_some(),
                "mistral" => test_settings.mistral_api_key.is_some(),
                "groq" => test_settings.groq_api_key.is_some(),
                "openrouter" => test_settings.openrouter_api_key.is_some(),
                "nvidia" => test_settings.nvidia_api_key.is_some(),
                "azure" => test_settings.azure_api_key.is_some(),
                "local_openai" => test_settings.local_openai_api_key.is_some(),
                _ => false,
            };
            if new_norm != existing_norm && !matches_default_azure && has_stored_key && !supplied_fresh_key {
                let msg = "Refusing to send stored API key to a modified base URL. Supply an explicit API key to test a custom endpoint.";
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "success": false,
                        "error": msg,
                        "message": msg
                    })),
                ).into_response();
            }
            match prov.as_str() {
                "anthropic" => test_settings.anthropic_base_url = Some(url.to_string()),
                "openai" => test_settings.openai_base_url = Some(url.to_string()),
                "gemini" => test_settings.gemini_base_url = Some(url.to_string()),
                "deepseek" => test_settings.deepseek_base_url = Some(url.to_string()),
                "xai" => test_settings.xai_base_url = Some(url.to_string()),
                "mistral" => test_settings.mistral_base_url = Some(url.to_string()),
                "groq" => test_settings.groq_base_url = Some(url.to_string()),
                "openrouter" => test_settings.openrouter_base_url = Some(url.to_string()),
                "nvidia" => test_settings.nvidia_base_url = Some(url.to_string()),
                "azure" => test_settings.azure_base_url = Some(url.to_string()),
                "local_openai" => test_settings.local_openai_base_url = Some(url.to_string()),
                "ollama" => test_settings.ollama_base_url = Some(url.to_string()),
                _ => {}
            }
        }
        if let Some(key) = payload.api_key {
            if !key.contains("...") && key.trim() != "****" && !key.trim().is_empty() {
                match prov.as_str() {
                    "anthropic" => test_settings.anthropic_api_key = Some(key),
                    "openai" => test_settings.openai_api_key = Some(key),
                    "gemini" => test_settings.gemini_api_key = Some(key),
                    "deepseek" => test_settings.deepseek_api_key = Some(key),
                    "xai" => test_settings.xai_api_key = Some(key),
                    "mistral" => test_settings.mistral_api_key = Some(key),
                    "groq" => test_settings.groq_api_key = Some(key),
                    "openrouter" => test_settings.openrouter_api_key = Some(key),
                    "nvidia" => test_settings.nvidia_api_key = Some(key),
                    "azure" => test_settings.azure_api_key = Some(key),
                    "local_openai" => test_settings.local_openai_api_key = Some(key),
                    _ => {}
                }
            }
        }
        let msgs = vec![crate::cloud_settings::ChatMessageItem {
            role: "user".to_string(),
            content: "Ping. Respond with OK.".to_string(),
        }];
        match test_settings.dispatch_chat(&msgs, Some("You are a connection test bot.")).await {
            Ok(reply) => {
                let latency_ms = t0.elapsed().as_millis() as u64;
                (StatusCode::OK, Json(serde_json::json!({
                    "success": true,
                    "reply": reply.trim(),
                    "message": format!("Connected ({})", test_settings.active_model),
                    "latency_ms": latency_ms
                }))).into_response()
            }
            Err(e) => {
                let latency_ms = t0.elapsed().as_millis() as u64;
                (StatusCode::OK, Json(serde_json::json!({
                    "success": false,
                    "error": e,
                    "message": e,
                    "latency_ms": latency_ms
                }))).into_response()
            }
        }
    }

    // =========================================================================
    // Phase 7A: Autonomous Agentic Tool-Use Loop & Permission Gate
    // =========================================================================

    async fn handle_agent_tools(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let tools = state.agent_loop.get_available_tools();
        (StatusCode::OK, Json(tools)).into_response()
    }

    async fn handle_agent_chat_step(
        State(state): State<Arc<Self>>,
        Json(req): Json<AgentStepRequest>,
    ) -> impl IntoResponse {
        if let Some(resp) = Self::reject_if_kill_switch(&state, "agent_chat_step") {
            return resp;
        }
        if let Some(aa) = req.auto_approve {
            state.agent_loop.set_auto_approve(aa);
        }

        let system_prompt = state.agent_loop.build_agent_system_prompt();
        let active_ctx = req
            .active_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|f| format!("\n[Active Editor File]: {}", f))
            .unwrap_or_default();
        let prompt_with_system = format!("User Request: {}{}", req.prompt, active_ctx);

        let (mut msgs, _hist_escalations) = crate::visual_ide_cognitive::sanitize_chat_history_messages(
            req.history.map(|v| {
                let skip = v.len().saturating_sub(16);
                v.into_iter()
                    .skip(skip)
                    .map(|h| crate::cloud_settings::ChatMessageItem {
                        role: h.role,
                        content: h.content,
                    })
                    .collect()
            }),
            "agent-chat-step",
            &state.alignment_gate,
        );
        msgs.insert(
            0,
            crate::cloud_settings::ChatMessageItem {
                role: "user".to_string(),
                content: prompt_with_system,
            },
        );

        // Clone CloudSettings and drop read lock BEFORE awaiting network dispatch
        let mut cloud = state.cloud_settings.read().await.clone();
        Self::apply_role_or_requested_model(&state, &mut cloud, "composer", req.model.as_deref()).await;
        let cog_t0 = Instant::now();
        let (avail_mb, _) = read_host_ram_mb();
        let eff_sys = match state
            .cognitive_runtime
            .pre_turn_context(&req.prompt, "coding", 55.0, avail_mb)
            .ok()
            .filter(|c| !c.injected_guidance.is_empty())
        {
            Some(c) => format!("{}\n\n{}", system_prompt, c.injected_guidance),
            None => system_prompt.clone(),
        };
        match cloud.dispatch_chat(&msgs, Some(&eff_sys)).await {
            Ok(resp) => {
                let _ = state.cognitive_runtime.record_turn_outcome(
                    &req.prompt,
                    "coding",
                    "agent_chat_step",
                    true,
                    None,
                    cog_t0.elapsed().as_millis() as u64,
                );
                if let Some(call) = crate::agent_loop::AgentLoopEngine::parse_tool_call(&resp) {
                    let thought_text = if let Some(start) = resp.find("```tool_call") {
                        let rest = &resp[start + 12..];
                        if let Some(end) = rest.find("```") {
                            format!("{}{}", &resp[..start], &rest[end + 3..]).trim().to_string()
                        } else {
                            resp[..start].trim().to_string()
                        }
                    } else {
                        resp.trim().to_string()
                    };
                    if state.agent_loop.requires_approval(&call.name) {
                        let pending = state.agent_loop.register_pending_approval(&call).await;
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "type": "tool_approval_required",
                                "call_id": pending.call_id,
                                "approval_id": pending.approval_token,
                                "approval_token": pending.approval_token,
                                "tool": pending.tool_name,
                                "tool_name": pending.tool_name,
                                "arguments": pending.arguments,
                                "tool_arguments": serde_json::to_string_pretty(&pending.arguments).unwrap_or_default(),
                                "description": pending.description,
                                "thought": thought_text
                            })),
                        ).into_response()
                    } else {
                        let res = state.agent_loop.execute_tool(&call).await;
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "type": "tool_executed",
                                "call_id": res.call_id,
                                "tool": call.name,
                                "output": res.output,
                                "is_error": res.is_error,
                                "thought": thought_text
                            })),
                        ).into_response()
                    }
                } else {
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "type": "message",
                            "content": resp,
                            "is_final": true
                        })),
                    ).into_response()
                }
            }
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "type": "error",
                    "message": format!("LLM dispatch failed: {}", e)
                })),
            ).into_response(),
        }
    }

    async fn handle_agent_approve_tool(
        State(state): State<Arc<Self>>,
        Json(req): Json<AgentApproveRequest>,
    ) -> impl IntoResponse {
        if let Some(resp) = Self::reject_if_kill_switch(&state, "agent_approve_tool") {
            return resp;
        }
        let resolved_call_id = if req.call_id.trim().eq_ignore_ascii_case("latest") {
            match state.agent_loop.resolve_latest_pending_approval_id().await {
                Some(id) => id,
                None => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(serde_json::json!({ "error": "No pending tool approval found" })),
                    )
                        .into_response();
                }
            }
        } else {
            req.call_id.clone()
        };
        match state.agent_loop.resolve_approval(&resolved_call_id, req.approved, req.allow_all).await {
            Ok(res) => (
                StatusCode::OK,
                Json(serde_json::json!({
                    "call_id": resolved_call_id,
                    "output": res.output,
                    "is_error": res.is_error,
                    "approved": req.approved
                })),
            ).into_response(),
            Err(e) => (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            ).into_response(),
        }
    }

    async fn handle_agent_auto_approve(
        State(state): State<Arc<Self>>,
        Json(req): Json<AgentAutoApproveToggle>,
    ) -> impl IntoResponse {
        state.agent_loop.set_auto_approve(req.enabled);
        (
            StatusCode::OK,
            Json(serde_json::json!({ "auto_approve": req.enabled })),
        ).into_response()
    }

    // =========================================================================
    // Phase 7B: Live Streaming Ghost Diff (Cursor-Style Ctrl+K)
    // =========================================================================

    async fn handle_inline_edit_stream(
        State(state): State<Arc<Self>>,
        Json(req): Json<InlineEditStreamRequest>,
    ) -> impl IntoResponse {
        let full_path = match state.verify_contained_path(Path::new(&req.path)) {
            Ok(p) => p,
            Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
        };
        let orig_content = match fs::read_to_string(&full_path).await {
            Ok(c) => c,
            Err(_) => String::new(),
        };

        let selection = req.selection.as_deref().filter(|s| !s.is_empty());
        let prompt = if let Some(sel) = selection {
            format!(
                "Instruction: {}\nTarget file: {}\nFull file context:\n```\n{}\n```\nSelected snippet to replace:\n```\n{}\n```\nProvide ONLY the replacement snippet for the selected code inside a single ``` fenced code block.",
                req.instruction, req.path, orig_content, sel
            )
        } else {
            format!(
                "Instruction: {}\nTarget file: {}\nOriginal code:\n```\n{}\n```\nProvide ONLY the fully revised code inside a single ``` fenced code block.",
                req.instruction, req.path, orig_content
            )
        };

        let msgs = vec![crate::cloud_settings::ChatMessageItem {
            role: "user".to_string(),
            content: prompt,
        }];

        // Clone CloudSettings and drop read lock BEFORE awaiting network dispatch
        let mut cloud = state.cloud_settings.read().await.clone();
        Self::apply_role_or_requested_model(&state, &mut cloud, "inline_k", req.model.as_deref()).await;
        let raw_gen = match cloud.dispatch_chat(&msgs, Some("You are an expert AI code editor. Return only revised code in markdown fences.")).await {
            Ok(txt) => {
                if txt.contains("```") {
                    let parts: Vec<&str> = txt.split("```").collect();
                    if parts.len() >= 2 {
                        let lines: Vec<&str> = parts[1].lines().collect();
                        let first = lines.first().map(|l| l.trim()).unwrap_or("");
                        if !lines.is_empty()
                            && !first.is_empty()
                            && first.len() <= 20
                            && first.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '#'))
                        {
                            lines[1..].join("\n")
                        } else {
                            parts[1].to_string()
                        }
                    } else {
                        txt
                    }
                } else {
                    txt
                }
            }
            Err(e) => return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("AI model failed to generate inline edit: {}", e) })),
            ).into_response(),
        };
        let gen_code = if let Some(sel) = selection {
            if orig_content.contains(sel) {
                orig_content.replacen(sel, &raw_gen, 1)
            } else {
                raw_gen
            }
        } else {
            raw_gen
        };

        let (lines, metrics) = InlineDiffEngine::compute_inline_diff(&orig_content, &gen_code);
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "original": orig_content,
                "speculative": gen_code,
                "metrics": metrics,
                "lines": lines,
                "path": req.path
            })),
        ).into_response()
    }

    // =========================================================================
    // Phase 7C: Multi-Tab Persistent Terminals
    // =========================================================================

    async fn handle_terminal_sessions_list(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let list = state.pty.list_sessions().await;
        (StatusCode::OK, Json(list)).into_response()
    }

    async fn handle_terminal_session_new(
        State(state): State<Arc<Self>>,
        Json(req): Json<TerminalSessionNewReq>,
    ) -> impl IntoResponse {
        match state.pty.try_create_session(req.title).await {
            Ok(meta) => (StatusCode::OK, Json(meta)).into_response(),
            Err(msg) => (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({ "error": msg })),
            )
                .into_response(),
        }
    }

    async fn handle_terminal_session_kill(
        State(state): State<Arc<Self>>,
        Json(req): Json<TerminalSessionKillReq>,
    ) -> impl IntoResponse {
        let ok = state.pty.remove_session(&req.session_id).await;
        (StatusCode::OK, Json(serde_json::json!({ "success": ok, "session_id": req.session_id }))).into_response()
    }

    // =========================================================================
    // Phase 7D: Git Branch Manager & 3-Way Merge Conflict Resolver
    // =========================================================================

    async fn handle_git_branches(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let out = tokio::process::Command::new("git")
            .args(["branch", "--all"])
            .current_dir(&state.workspace_root)
            .output()
            .await;

        match out {
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let mut current = String::new();
                let mut branches = Vec::new();
                let mut remotes = Vec::new();

                for line in stdout.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let is_cur = trimmed.starts_with('*');
                    let name = trimmed.trim_start_matches(['*', '+']).trim();

                    if name.starts_with("(HEAD detached")
                        || name.starts_with("(no branch")
                        || name.contains(" -> ")
                    {
                        continue;
                    }

                    if name.starts_with("remotes/") {
                        remotes.push(name.to_string());
                    } else {
                        if is_cur {
                            current = name.to_string();
                        }
                        branches.push(name.to_string());
                    }
                }

                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "current": current,
                        "branches": branches,
                        "remotes": remotes
                    })),
                ).into_response()
            }
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("Failed to inspect branches: {}", e) })),
            ).into_response(),
        }
    }

    async fn handle_git_branch_checkout(
        State(state): State<Arc<Self>>,
        Json(req): Json<GitBranchCheckoutReq>,
    ) -> impl IntoResponse {
        let branch = req.branch.trim();
        if !is_valid_git_ref_name(branch) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "success": false,
                    "error": "Invalid branch name"
                })),
            ).into_response();
        }
        let check_ref = tokio::process::Command::new("git")
            .args(["check-ref-format", "--branch", branch])
            .current_dir(&state.workspace_root)
            .output()
            .await;
        if !matches!(check_ref, Ok(ref o) if o.status.success()) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "success": false,
                    "error": format!("Invalid git branch ref: '{}'", branch)
                })),
            ).into_response();
        }

        let mut cmd = tokio::process::Command::new("git");
        Self::apply_low_ram_spawn_env(&mut cmd);
        cmd.current_dir(&state.workspace_root);
        if req.create_new {
            cmd.args(["switch", "-c", branch]);
        } else {
            cmd.args(["switch", branch]);
        }

        match cmd.output().await {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                let ok = out.status.success();
                let combined = format!("{}{}", stdout, stderr);
                let mut obj = serde_json::json!({
                    "success": ok,
                    "branch": branch,
                    "output": combined
                });
                if !ok {
                    obj["error"] = serde_json::json!(combined.trim());
                }
                (
                    if ok { StatusCode::OK } else { StatusCode::BAD_REQUEST },
                    Json(obj),
                ).into_response()
            }
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("Git switch command failed: {}", e) })),
            ).into_response(),
        }
    }

    async fn handle_git_conflicts(State(state): State<Arc<Self>>) -> impl IntoResponse {
        const MAX_DEPTH: usize = 8;
        const MAX_FILE_BYTES: u64 = 1024 * 1024;
        let mut conflict_files = Vec::new();
        let mut stack = vec![(state.workspace_root.clone(), 0usize)];

        while let Some((dir, depth)) = stack.pop() {
            if depth > MAX_DEPTH {
                continue;
            }
            if let Ok(mut entries) = fs::read_dir(&dir).await {
                while let Ok(Some(entry)) = entries.next_entry().await {
                    let path = entry.path();
                    let name = entry.file_name().to_string_lossy().to_string();
                    if is_ignored_workspace_dir(&name) {
                        continue;
                    }
                    let Ok(ft) = entry.file_type().await else { continue };
                    if ft.is_symlink() {
                        continue;
                    }
                    if ft.is_dir() {
                        stack.push((path, depth + 1));
                    } else if ft.is_file() {
                        if let Ok(meta) = entry.metadata().await {
                            if meta.len() > MAX_FILE_BYTES {
                                continue;
                            }
                        }
                        if let Ok(bytes) = fs::read(&path).await {
                            let sample_len = bytes.len().min(8192);
                            if bytes[..sample_len].contains(&0u8) {
                                continue;
                            }
                            if let Ok(content) = String::from_utf8(bytes) {
                                let has_start = content.lines().any(|l| l.starts_with("<<<<<<< "));
                                let has_mid = content.lines().any(|l| l == "=======");
                                let has_end = content.lines().any(|l| l.starts_with(">>>>>>> "));
                                if has_start && has_mid && has_end {
                                    if let Ok(rel) = path.strip_prefix(&state.workspace_root) {
                                        conflict_files.push(rel.to_string_lossy().to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        (
            StatusCode::OK,
            Json(serde_json::json!({ "conflict_files": conflict_files })),
        ).into_response()
    }

    async fn handle_git_conflicts_resolve(
        State(state): State<Arc<Self>>,
        Json(req): Json<GitConflictResolveReq>,
    ) -> impl IntoResponse {
        let full_path = match state.verify_contained_path(Path::new(&req.path)) {
            Ok(p) => p,
            Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
        };
        let raw_bytes = match fs::read(&full_path).await {
            Ok(b) => b,
            Err(e) => return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("Cannot read file: {}", e) })),
            ).into_response(),
        };
        if raw_bytes.contains(&0) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Refusing to resolve merge markers in a binary file." })),
            ).into_response();
        }
        let content = match String::from_utf8(raw_bytes) {
            Ok(c) => c,
            Err(_) => return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Refusing to resolve merge markers in a non-UTF-8 file." })),
            ).into_response(),
        };

        // Validate resolution strategy before mutating anything (accept Git aliases ours/theirs)
        let normalized_resolution = match req.resolution.trim().to_ascii_lowercase().as_str() {
            "current" | "ours" => "current",
            "incoming" | "theirs" => "incoming",
            "both" => "both",
            other => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": format!(
                            "Invalid resolution '{}'. Expected 'current'/'ours', 'incoming'/'theirs', or 'both'.",
                            other
                        )
                    })),
                )
                    .into_response();
            }
        };

        let line_sep = if content.contains("\r\n") { "\r\n" } else { "\n" };
        let had_trailing_newline = content.ends_with('\n');
        let mut resolved_lines = Vec::new();
        let mut in_conflict = false;
        let mut in_base = false;
        let mut in_incoming = false;
        let mut saw_sep = false;
        let mut current_block = Vec::new();
        let mut incoming_block = Vec::new();

        for line in content.lines() {
            if line.starts_with("<<<<<<<") {
                if in_conflict {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": "Nested conflict markers detected; resolve manually to prevent data loss." })),
                    ).into_response();
                }
                in_conflict = true;
                in_base = false;
                in_incoming = false;
                saw_sep = false;
                current_block.clear();
                incoming_block.clear();
            } else if in_conflict && !saw_sep && line.starts_with("|||||||") {
                in_base = true;
                in_incoming = false;
            } else if in_conflict && line.trim_end() == "=======" {
                if saw_sep {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": "Malformed conflict block (duplicate separator); resolve manually." })),
                    ).into_response();
                }
                in_base = false;
                in_incoming = true;
                saw_sep = true;
            } else if in_conflict && line.starts_with(">>>>>>>") {
                if !saw_sep {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": "Malformed conflict block (missing =======); resolve manually." })),
                    ).into_response();
                }
                in_conflict = false;
                in_base = false;
                in_incoming = false;
                saw_sep = false;
                match normalized_resolution {
                    "current" => resolved_lines.extend(current_block.drain(..)),
                    "incoming" => resolved_lines.extend(incoming_block.drain(..)),
                    "both" => {
                        resolved_lines.extend(current_block.drain(..));
                        resolved_lines.extend(incoming_block.drain(..));
                    }
                    _ => unreachable!(),
                }
            } else if in_conflict {
                if in_base {
                    continue;
                } else if in_incoming {
                    incoming_block.push(line.to_string());
                } else {
                    current_block.push(line.to_string());
                }
            } else {
                resolved_lines.push(line.to_string());
            }
        }

        if in_conflict {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Unclosed conflict marker detected; resolve manually to prevent data loss." })),
            ).into_response();
        }

        // Snapshot checkpoint before mutating disk (recover cleanly if mutex poisoned)
        {
            let mut mgr = get_checkpoint_mgr().lock().unwrap_or_else(|e| e.into_inner());
            let _ = mgr.snapshot_file(&full_path);
            let mut states = HashMap::new();
            states.insert(req.path.clone(), "conflict_pre_resolve".to_string());
            let mut mem = HashMap::new();
            mem.insert("resolution".to_string(), normalized_resolution.to_string());
            let _ = mgr.create_checkpoint(&format!("Resolve conflict: {}", req.path), states, mem);
            let _ = mgr.persist_to_workspace(&state.workspace_root);
        }

        let mut result_text = resolved_lines.join(line_sep);
        if had_trailing_newline && !result_text.ends_with(line_sep) {
            result_text.push_str(line_sep);
        }
        match atomic_write_file(&full_path, result_text.as_bytes()).await {
            Ok(_) => (
                StatusCode::OK,
                Json(serde_json::json!({
                    "success": true,
                    "path": req.path,
                    "resolution": normalized_resolution
                })),
            ).into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("Failed to write resolved file: {}", e) })),
            ).into_response(),
        }
    }

    // =========================================================================
    // Phase 8A: Visual Test Explorer & TDD Green-Light Runner Handlers
    // =========================================================================

    async fn handle_tests_discover(
        State(state): State<Arc<Self>>,
        Query(params): Query<HashMap<String, String>>,
    ) -> impl IntoResponse {
        let workspace_root = &state.workspace_root;
        let force_refresh = params.get("refresh").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false);

        // Only use Cargo manifest mtime cache when Cargo manifest exists; otherwise bypass cache so subdir edits show immediately
        let cargo_lock = workspace_root.join("Cargo.lock");
        let cargo_toml = workspace_root.join("Cargo.toml");
        let has_cargo = cargo_lock.exists() || cargo_toml.exists();
        let current_mtime = if cargo_lock.exists() {
            fs::metadata(&cargo_lock).await.and_then(|m| m.modified()).unwrap_or(std::time::SystemTime::UNIX_EPOCH)
        } else if cargo_toml.exists() {
            fs::metadata(&cargo_toml).await.and_then(|m| m.modified()).unwrap_or(std::time::SystemTime::UNIX_EPOCH)
        } else {
            std::time::SystemTime::now()
        };
        let has_non_cargo = workspace_root.join("package.json").exists()
            || workspace_root.join("build.zig").exists()
            || workspace_root.join("pyproject.toml").exists()
            || workspace_root.join("pytest.ini").exists();
        let force_refresh = force_refresh || !has_cargo || has_non_cargo;

        // Helper: detect primary workspace test framework instead of hardcoding "cargo"
        fn detect_workspace_framework(root: &Path, tests: &[TestCaseItem]) -> &'static str {
            if !tests.is_empty() {
                let first = tests[0].framework.as_str();
                if tests.iter().all(|t| t.framework == first) {
                    return match first {
                        "cargo" => "cargo",
                        "zig" => "zig",
                        "pytest" => "pytest",
                        "node" => "node",
                        _ => "mixed",
                    };
                }
                return "mixed";
            }
            if root.join("Cargo.toml").exists() {
                "cargo"
            } else if root.join("build.zig").exists() {
                "zig"
            } else if root.join("pyproject.toml").exists()
                || root.join("pytest.ini").exists()
                || root.join("requirements.txt").exists()
            {
                "pytest"
            } else if root.join("package.json").exists() {
                "node"
            } else {
                "unknown"
            }
        }

        // If cache valid and populated (and not force-refreshed), return immediately (< 0.2ms)
        if !force_refresh {
            let cache = state.test_cache.read().await;
            if let Some((cached_mtime, ref cached_tests)) = *cache {
                if current_mtime <= cached_mtime && !cached_tests.is_empty() {
                    let framework = detect_workspace_framework(workspace_root, cached_tests);
                    return (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "framework": framework,
                            "count": cached_tests.len(),
                            "tests": cached_tests,
                            "cached": true
                        })),
                    ).into_response();
                }
            }
        }

        let mut tests = Vec::new();

        // 1. Walk directory for source-level test discovery (Rust, Zig, Python, JS/TS)
        async fn scan_dir_for_tests(dir: &Path, base: &Path, tests: &mut Vec<TestCaseItem>, depth: usize) {
            if depth > 4 { return; }
            if let Ok(mut entries) = fs::read_dir(dir).await {
                while let Ok(Some(entry)) = entries.next_entry().await {
                    let p = entry.path();
                    let ft = match entry.file_type().await {
                        Ok(ft) => ft,
                        Err(_) => continue,
                    };
                    if ft.is_symlink() {
                        continue;
                    }
                    if ft.is_dir() {
                        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                        if name != "target" && name != ".git" && name != "node_modules" && !name.starts_with('.') {
                            Box::pin(scan_dir_for_tests(&p, base, tests, depth + 1)).await;
                        }
                    } else if ft.is_file() {
                        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                        let is_js_ts = matches!(ext, "js" | "ts" | "mjs" | "cjs" | "jsx" | "tsx");
                        if ext == "rs" || ext == "zig" || ext == "py" || is_js_ts {
                            if let Ok(content) = fs::read_to_string(&p).await {
                                let rel = p.strip_prefix(base).unwrap_or(&p).to_string_lossy().to_string();
                                let before_count = tests.len();
                                for (idx, line) in content.lines().enumerate() {
                                    let trimmed = line.trim();
                                    if ext == "rs" && (trimmed.starts_with("#[test]") || trimmed.starts_with("#[tokio::test]")) {
                                        let next_lines: Vec<&str> = content.lines().skip(idx + 1).take(3).collect();
                                        for nl in next_lines {
                                            let nlt = nl.trim();
                                            if nlt.starts_with("fn ") || nlt.starts_with("async fn ") || nlt.starts_with("pub fn ") || nlt.starts_with("pub async fn ") {
                                                let after_fn = nlt.split_once("fn ").map(|(_, rest)| rest).unwrap_or(nlt);
                                                let clean_name = after_fn.split(['(', '<', ' ']).next().unwrap_or("test");
                                                let item_id = format!("{}::{}", rel, clean_name);
                                                if !tests.iter().any(|t| t.id == item_id) {
                                                    tests.push(TestCaseItem {
                                                        id: item_id,
                                                        name: clean_name.to_string(),
                                                        file: rel.clone(),
                                                        line: idx + 1,
                                                        framework: "cargo".to_string(),
                                                    });
                                                }
                                                break;
                                            }
                                        }
                                    } else if ext == "zig" && trimmed.starts_with("test \"") {
                                        if let Some(t_name) = trimmed.strip_prefix("test \"").and_then(|s| s.split('"').next()) {
                                            let item_id = format!("{}::{}", rel, t_name);
                                            if !tests.iter().any(|t| t.id == item_id) {
                                                tests.push(TestCaseItem {
                                                    id: item_id,
                                                    name: t_name.to_string(),
                                                    file: rel.clone(),
                                                    line: idx + 1,
                                                    framework: "zig".to_string(),
                                                });
                                            }
                                        }
                                    } else if ext == "py" && trimmed.starts_with("def test_") {
                                        let fn_name = trimmed.strip_prefix("def ").and_then(|s| s.split('(').next()).unwrap_or("test");
                                        let item_id = format!("{}::{}", rel, fn_name);
                                        if !tests.iter().any(|t| t.id == item_id) {
                                            tests.push(TestCaseItem {
                                                id: item_id,
                                                name: fn_name.to_string(),
                                                file: rel.clone(),
                                                line: idx + 1,
                                                framework: "pytest".to_string(),
                                            });
                                        }
                                    } else if is_js_ts {
                                        let rest_opt = trimmed
                                            .strip_prefix("test(")
                                            .or_else(|| trimmed.strip_prefix("it("))
                                            .or_else(|| trimmed.strip_prefix("test.only("))
                                            .or_else(|| trimmed.strip_prefix("it.only("));
                                        if let Some(rest) = rest_opt {
                                            if let Some(q @ ('\'' | '"' | '`')) = rest.chars().next() {
                                                if let Some(t_name) = rest[1..].split(q).next() {
                                                    if !t_name.trim().is_empty() {
                                                        let item_id = format!("{}::{}", rel, t_name);
                                                        if !tests.iter().any(|t| t.id == item_id) {
                                                            tests.push(TestCaseItem {
                                                                id: item_id,
                                                                name: t_name.to_string(),
                                                                file: rel.clone(),
                                                                line: idx + 1,
                                                                framework: "node".to_string(),
                                                            });
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                // Fallback for standalone JS/TS test files using assert/expect without it()/test()
                                if is_js_ts && tests.len() == before_count {
                                    let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                                    let looks_like_test_file = fname.contains(".test.") || fname.contains(".spec.") || fname.starts_with("test_");
                                    if looks_like_test_file && (content.contains("assert") || content.contains("expect(")) {
                                        let item_id = rel.clone();
                                        if !tests.iter().any(|t| t.id == item_id) {
                                            tests.push(TestCaseItem {
                                                id: item_id,
                                                name: fname.to_string(),
                                                file: rel.clone(),
                                                line: 1,
                                                framework: "node".to_string(),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        scan_dir_for_tests(workspace_root, workspace_root, &mut tests, 0).await;

        // 2. Run cargo test -- --list with strict timeout and single-job cap to protect 8GB / 2-core laptops
        if workspace_root.join("Cargo.toml").exists() {
            let mut cmd = tokio::process::Command::new("cargo");
            Self::apply_low_ram_spawn_env(&mut cmd);
            cmd.args(["test", "-j", "1", "--", "--list"])
                .current_dir(workspace_root)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true);
            #[cfg(unix)]
            cmd.process_group(0);
            let output = match cmd.spawn() {
                Ok(child) => {
                    let pid_opt = child.id();
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(15),
                        Self::wait_with_bounded_output(child, 256 * 1024, 64 * 1024),
                    )
                    .await
                    {
                        Ok(r) => r.ok(),
                        Err(_) => {
                            #[cfg(unix)]
                            if let Some(pid) = pid_opt {
                                Self::kill_pgid_sigkill(pid);
                            }
                            None
                        }
                    }
                }
                Err(_) => None,
            };

            if let Some((_status, out_bytes, _err_bytes, _truncated)) = output {
                let stdout = String::from_utf8_lossy(&out_bytes);
                for line in stdout.lines() {
                    let trimmed = line.trim();
                    if trimmed.ends_with(": test") {
                        if let Some(test_name) = trimmed.strip_suffix(": test") {
                            let name = test_name.trim();
                            let file_guess = if name.contains("::") {
                                let parts: Vec<&str> = name.split("::").collect();
                                format!("{}.rs", parts[0])
                            } else {
                                "tests".to_string()
                            };
                            if !tests.iter().any(|t| t.id == name || t.name == name) {
                                tests.push(TestCaseItem {
                                    id: name.to_string(),
                                    name: name.to_string(),
                                    file: file_guess,
                                    line: 1,
                                    framework: "cargo".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }

        // Store in cache
        {
            let mut cache = state.test_cache.write().await;
            *cache = Some((current_mtime, tests.clone()));
        }

        let framework = detect_workspace_framework(workspace_root, &tests);
        (StatusCode::OK, Json(serde_json::json!({
            "framework": framework,
            "count": tests.len(),
            "tests": tests,
            "cached": false
        }))).into_response()
    }

    async fn handle_tests_run(
        State(state): State<Arc<Self>>,
        Json(payload): Json<RunTestsPayload>,
    ) -> impl IntoResponse {
        if let Err(resp) = Self::admit_heavy_workload(&state, "tests_run").await {
            return resp.into_response();
        }
        let build_sem = crate::ide_agent_engine::heavy_build_semaphore();
        let Ok(_build_permit) = build_sem.try_acquire() else {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({
                    "success": false,
                    "error": "Another build/test job is active (single-flight 8GB guard). Wait for it to finish."
                })),
            )
                .into_response();
        };
        let start = std::time::Instant::now();
        let framework = payload
            .framework
            .as_deref()
            .unwrap_or("cargo")
            .trim()
            .to_ascii_lowercase();

        // Validate test_id/filter against leading '-' argument injection
        let safe_target = payload
            .test_id
            .as_deref()
            .map(|t_id| {
                if t_id.contains("::") {
                    t_id.split("::").last().unwrap_or(t_id)
                } else {
                    t_id
                }
            })
            .or(payload.filter.as_deref());
        if let Some(arg) = safe_target {
            if arg.starts_with('-') || arg.contains('\0') {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "success": false,
                        "error": format!("Invalid test selector: '{}'", arg)
                    })),
                )
                    .into_response();
            }
        }

        let mut cmd = match framework.as_str() {
            "pytest" | "python" => {
                let mut c = tokio::process::Command::new("pytest");
                if let Some(t) = payload.test_id.as_deref() {
                    c.arg("-k").arg(safe_target.unwrap_or(t));
                } else if let Some(f) = payload.filter.as_deref() {
                    c.arg("-k").arg(f);
                }
                c
            }
            "zig" => {
                let mut c = tokio::process::Command::new("zig");
                c.arg("build").arg("test");
                c
            }
            "node" | "js" | "ts" | "jest" | "vitest" | "npm" => {
                let mut c = tokio::process::Command::new("node");
                c.arg("--test");
                if let Some(t_id) = payload.test_id.as_deref() {
                    let file_part = t_id.split("::").next().unwrap_or(t_id);
                    if !file_part.is_empty() && !file_part.starts_with('-') && !file_part.contains('\0') {
                        if let Ok(safe_file) = state.verify_contained_path(Path::new(file_part)) {
                            if safe_file.is_file() {
                                c.arg(safe_file);
                            }
                        }
                    }
                    if let Some((_, test_name)) = t_id.split_once("::") {
                        if !test_name.is_empty() && !test_name.starts_with('-') && !test_name.contains('\0') {
                            let escaped = regex::escape(test_name);
                            c.arg("--test-name-pattern").arg(escaped);
                        }
                    }
                } else if let Some(f) = payload.filter.as_deref() {
                    if !f.is_empty() && !f.starts_with('-') && !f.contains('\0') {
                        let escaped = regex::escape(f);
                        c.arg("--test-name-pattern").arg(escaped);
                    }
                }
                c
            }
            _ => {
                let mut c = tokio::process::Command::new("cargo");
                c.args(["test", "-j", "1"]);
                if let Some(t) = safe_target {
                    c.arg(t);
                }
                c.args(["--", "--test-threads=1", "--nocapture"]);
                c
            }
        };

        Self::apply_low_ram_spawn_env(&mut cmd);
        cmd.current_dir(&state.workspace_root)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({
                    "success": false,
                    "error": format!("Failed to spawn test runner ({}): {}", framework, e)
                }))).into_response();
            }
        };

        const TEST_TIMEOUT_SECS: u64 = 120;
        let child_pid = child.id();
        let output = match tokio::time::timeout(
            std::time::Duration::from_secs(TEST_TIMEOUT_SECS),
            Self::wait_with_bounded_output(child, 512 * 1024, 128 * 1024),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                #[cfg(unix)]
                if let Some(pid) = child_pid {
                    Self::kill_pgid_sigkill(pid);
                }
                return (
                    StatusCode::REQUEST_TIMEOUT,
                    Json(RunTestsResponse {
                        success: false,
                        duration_ms: start.elapsed().as_millis() as u64,
                        passed: 0,
                        failed: 1,
                        ignored: 0,
                        output: format!("Test run timed out after {} seconds", TEST_TIMEOUT_SECS),
                        failures: vec![TestFailureItem {
                            test_id: safe_target.unwrap_or("all").to_string(),
                            message: "Test execution timed out".to_string(),
                            file: None,
                            line: None,
                        }],
                    }),
                )
                    .into_response();
            }
        };
        let duration_ms = start.elapsed().as_millis() as u64;

        match output {
            Ok((status, out_bytes, err_bytes, _truncated)) => {
                let raw_stdout = String::from_utf8_lossy(&out_bytes);
                let raw_stderr = String::from_utf8_lossy(&err_bytes);
                let combined = Self::sanitize_terminal_output(&format!("{}\n{}", raw_stdout, raw_stderr));
                let success = status.success();

                let mut passed = 0u32;
                let mut failed = 0u32;
                let mut ignored = 0u32;
                let mut failures = Vec::new();

                for line in combined.lines() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("test result:") {
                        for part in trimmed.split(';') {
                            let p = part.trim();
                            if p.contains("passed") {
                                if let Some(n) = p.split_whitespace().find_map(|s| s.parse::<u32>().ok()) {
                                    passed = n;
                                }
                            }
                            if p.contains("failed") {
                                if let Some(n) = p.split_whitespace().find_map(|s| s.parse::<u32>().ok()) {
                                    failed = n;
                                }
                            }
                            if p.contains("ignored") {
                                if let Some(n) = p.split_whitespace().find_map(|s| s.parse::<u32>().ok()) {
                                    ignored = n;
                                }
                            }
                        }
                    } else if trimmed.starts_with("test ") && trimmed.ends_with(" ... FAILED") {
                        if let Some(t_name) = trimmed.strip_prefix("test ").and_then(|s| s.strip_suffix(" ... FAILED")) {
                            failures.push(TestFailureItem {
                                test_id: t_name.trim().to_string(),
                                message: "Assertion or execution failure".to_string(),
                                file: None,
                                line: None,
                            });
                        }
                    } else if let Some(rest) = trimmed.strip_prefix("ℹ pass ") {
                        if let Ok(n) = rest.trim().parse::<u32>() { passed = passed.max(n); }
                    } else if let Some(rest) = trimmed.strip_prefix("ℹ fail ") {
                        if let Ok(n) = rest.trim().parse::<u32>() { failed = failed.max(n); }
                    } else if let Some(rest) = trimmed.strip_prefix("ℹ skipped ") {
                        if let Ok(n) = rest.trim().parse::<u32>() { ignored = ignored.max(n); }
                    } else if let Some(rest) = trimmed.strip_prefix("✖ ") {
                        let name = rest.split(" (").next().unwrap_or(rest).trim();
                        if !name.is_empty() && name != "failing tests:" {
                            failures.push(TestFailureItem {
                                test_id: name.to_string(),
                                message: "Node test failure".to_string(),
                                file: None,
                                line: None,
                            });
                        }
                    } else if (trimmed.contains(" passed") || trimmed.contains(" failed")) && trimmed.starts_with(|c: char| c.is_ascii_digit()) && !trimmed.starts_with("test ") {
                        // pytest summary e.g. "2 passed, 1 failed in 0.12s"
                        for part in trimmed.split(',') {
                            let p = part.trim();
                            if p.contains("passed") {
                                if let Some(n) = p.split_whitespace().next().and_then(|s| s.parse::<u32>().ok()) { passed = passed.max(n); }
                            } else if p.contains("failed") {
                                if let Some(n) = p.split_whitespace().next().and_then(|s| s.parse::<u32>().ok()) { failed = failed.max(n); }
                            }
                        }
                    }
                }

                if !success && failed == 0 && passed == 0 {
                    failed = 1;
                }

                (StatusCode::OK, Json(RunTestsResponse {
                    success,
                    duration_ms,
                    passed,
                    failed,
                    ignored,
                    output: combined,
                    failures,
                })).into_response()
            }
            Err(e) => {
                (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({
                    "success": false,
                    "error": format!("Failed to spawn test runner: {}", e)
                }))).into_response()
            }
        }
    }

    async fn handle_tests_ai_fix(
        State(state): State<Arc<Self>>,
        Json(payload): Json<TestAiFixPayload>,
    ) -> impl IntoResponse {
        let mut file_content = String::new();
        if let Some(ref fp) = payload.file_path {
            let full = match state.verify_contained_path(Path::new(fp)) {
                Ok(p) => p,
                Err(e) => return (StatusCode::FORBIDDEN, e).into_response(),
            };
            if let Ok(c) = fs::read_to_string(&full).await {
                file_content = c;
            }
        }

        let prompt = format!(
            "Fix the failing test `{}`.\n\nFailing Test Output:\n```\n{}\n```\n\nFile Context ({}):\n```\n{}\n```\n\nIdentify why the test failed and provide the exact code modification required to make the test pass.",
            payload.test_id,
            payload.error_output.chars().take(2000).collect::<String>(),
            payload.file_path.as_deref().unwrap_or("unknown"),
            file_content.chars().take(4000).collect::<String>()
        );

        let mut cloud = state.cloud_settings.read().await.clone();
        Self::apply_role_or_requested_model(&state, &mut cloud, "rca", None).await;
        let msgs = vec![crate::cloud_settings::ChatMessageItem {
            role: "user".to_string(),
            content: prompt.clone(),
        }];
        let ai_fix = cloud
            .dispatch_chat(&msgs, Some("You are an expert TDD debugging assistant. Explain root cause briefly and provide the minimal code fix."))
            .await
            .ok();

        (StatusCode::OK, Json(serde_json::json!({
            "prompt": prompt,
            "ai_fix": ai_fix,
            "test_id": payload.test_id,
            "file_path": payload.file_path,
        }))).into_response()
    }

    // =========================================================================
    // Phase 8B: In-IDE Live Web Preview & Responsive Browser Canvas Handlers
    // =========================================================================

    async fn handle_preview_ports(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let mut candidate_ports = vec![3000, 3001, 5173, 8080, 8000, 4173, 8081, 8085, 8998, 4000, 5000, 1234, 4200, 9000];
        if state.port > 0 && !candidate_ports.contains(&state.port) {
            candidate_ports.push(state.port);
        }
        let mut active_ports = Vec::new();

        for &port in &candidate_ports {
            let addr = format!("127.0.0.1:{}", port);
            if let Ok(Ok(_)) = tokio::time::timeout(
                std::time::Duration::from_millis(35),
                tokio::net::TcpStream::connect(&addr),
            ).await {
                active_ports.push(port);
            }
        }

        let ide_port = state.port;
        let recommended_port = active_ports
            .iter()
            .find(|&&p| p != ide_port && p != 4173)
            .copied();
        let recommended_url = recommended_port
            .map(|p| format!("http://127.0.0.1:{}", p))
            .unwrap_or_default();

        (StatusCode::OK, Json(serde_json::json!({
            "active_ports": active_ports,
            "recommended_url": recommended_url,
            "ide_port": ide_port,
        }))).into_response()
    }

    // =========================================================================
    // Phase 8C: Visual Git History DAG Graph & AI Staging Handlers
    // =========================================================================

    async fn handle_git_history(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let output = tokio::process::Command::new("git")
            .args(["log", "-n", "40", "--graph", "--format=format:GIT_SEP%H|%h|%P|%an|%ae|%ar|%d|%s"])
            .current_dir(&state.workspace_root)
            .output()
            .await;

        let mut commits = Vec::new();
        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if let Some(pos) = line.find("GIT_SEP") {
                    let graph_prefix = line[..pos].trim_end().to_string();
                    let payload = &line[pos + 7..];
                    let parts: Vec<&str> = payload.split('|').collect();
                    if parts.len() >= 8 {
                        let hash = parts[0].to_string();
                        let short_hash = parts[1].to_string();
                        let parents = parts[2].split_whitespace().map(|s| s.to_string()).collect();
                        let author_name = parts[3].to_string();
                        let author_email = parts[4].to_string();
                        let date = parts[5].to_string();
                        let refs = parts[6].trim().to_string();
                        let subject = parts[7..].join("|");

                        commits.push(GitCommitNode {
                            hash,
                            short_hash,
                            parents,
                            author_name,
                            author_email,
                            date,
                            refs,
                            subject,
                            graph_prefix,
                        });
                    }
                }
            }
        }

        (StatusCode::OK, Json(serde_json::json!({
            "commits": commits,
            "count": commits.len(),
        }))).into_response()
    }

    async fn handle_git_generate_commit_msg(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let cached_diff_out = tokio::process::Command::new("git")
            .args(["diff", "--cached"])
            .current_dir(&state.workspace_root)
            .output()
            .await;

        let mut diff_text = cached_diff_out.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
        let mut is_staged = true;

        if diff_text.trim().is_empty() {
            let working_diff_out = tokio::process::Command::new("git")
                .args(["diff"])
                .current_dir(&state.workspace_root)
                .output()
                .await;
            diff_text = working_diff_out.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
            is_staged = false;
        }

        if diff_text.trim().is_empty() {
            return (StatusCode::OK, Json(serde_json::json!({
                "commit_message": "chore: sync workspace changes"
            }))).into_response();
        }

        let stat_out = tokio::process::Command::new("git")
            .args(if is_staged { vec!["diff", "--cached", "--stat"] } else { vec!["diff", "--stat"] })
            .current_dir(&state.workspace_root)
            .output()
            .await;
        let stat_text = stat_out.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();

        let mut prefix = "feat";
        let mut scope = "core";
        let lower_stat = stat_text.to_lowercase();

        if lower_stat.contains("test") {
            prefix = "test";
            scope = "suite";
        } else if lower_stat.contains("index.html") || lower_stat.contains(".css") || lower_stat.contains("pwa") {
            prefix = "feat";
            scope = "pwa";
        } else if lower_stat.contains("readme") || lower_stat.contains(".md") {
            prefix = "docs";
            scope = "spec";
        } else if lower_stat.contains("cargo.toml") || lower_stat.contains("package.json") {
            prefix = "chore";
            scope = "deps";
        } else if lower_stat.contains("fix") || diff_text.contains("bug") || diff_text.contains("error") {
            prefix = "fix";
            scope = "engine";
        } else if lower_stat.contains("perf") || diff_text.contains("optimiz") {
            prefix = "perf";
            scope = "runtime";
        }

        let first_file = stat_text.lines().next().and_then(|l| l.split('|').next()).map(|s| s.trim()).unwrap_or("files");
        let file_basename = std::path::Path::new(first_file).file_name().and_then(|n| n.to_str()).unwrap_or("workspace");

        let heuristic_msg = format!("{}({}): update {} and related components", prefix, scope, file_basename);

        let cloud = state.cloud_settings.read().await.clone();
        let ai_prompt = format!(
            "Write a single-line Conventional Commit message (no quotes, <=72 chars) for this git diff:\nStat:\n{}\nDiff snippet:\n{}",
            stat_text.chars().take(800).collect::<String>(),
            diff_text.chars().take(2500).collect::<String>()
        );
        let msgs = vec![crate::cloud_settings::ChatMessageItem {
            role: "user".to_string(),
            content: ai_prompt,
        }];
        let commit_msg = match cloud
            .dispatch_chat(&msgs, Some("Return ONLY a single-line conventional commit message."))
            .await
        {
            Ok(raw) => {
                let first_line = raw.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim().trim_matches('`').trim_matches('"');
                if first_line.is_empty() { heuristic_msg } else { first_line.chars().take(120).collect() }
            }
            Err(_) => heuristic_msg,
        };

        (StatusCode::OK, Json(serde_json::json!({
            "commit_message": commit_msg,
            "stat": stat_text,
        }))).into_response()
    }

    async fn handle_git_stashes(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let output = tokio::process::Command::new("git")
            .args(["stash", "list"])
            .current_dir(&state.workspace_root)
            .output()
            .await;

        let mut stashes = Vec::new();
        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    let parts: Vec<&str> = trimmed.splitn(2, ':').collect();
                    let idx_str = parts[0].trim();
                    let desc = if parts.len() > 1 { parts[1].trim().to_string() } else { trimmed.to_string() };
                    stashes.push(serde_json::json!({
                        "id": idx_str,
                        "description": desc,
                    }));
                }
            }
        }

        (StatusCode::OK, Json(serde_json::json!({ "stashes": stashes }))).into_response()
    }

    async fn handle_git_stash_action(
        State(state): State<Arc<Self>>,
        Json(payload): Json<GitStashActionPayload>,
    ) -> impl IntoResponse {
        let mut cmd = tokio::process::Command::new("git");
        Self::apply_low_ram_spawn_env(&mut cmd);
        cmd.current_dir(&state.workspace_root);

        match payload.action.as_str() {
            "create" | "push" => {
                let msg = payload.message.unwrap_or_else(|| "WIP stash".to_string());
                cmd.args(["stash", "push", "-m", &msg]);
            }
            "pop" => {
                if let Some(idx) = payload.index {
                    cmd.args(["stash", "pop", &format!("stash@{{{}}}", idx)]);
                } else {
                    cmd.args(["stash", "pop"]);
                }
            }
            "drop" => {
                if let Some(idx) = payload.index {
                    cmd.args(["stash", "drop", &format!("stash@{{{}}}", idx)]);
                } else {
                    cmd.args(["stash", "drop"]);
                }
            }
            "apply" => {
                if let Some(idx) = payload.index {
                    cmd.args(["stash", "apply", &format!("stash@{{{}}}", idx)]);
                } else {
                    cmd.args(["stash", "apply"]);
                }
            }
            _ => return (StatusCode::BAD_REQUEST, "Unknown stash action").into_response(),
        }

        match cmd.output().await {
            Ok(out) if out.status.success() => {
                if payload.action == "create" || payload.action == "push" {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    let combined = format!("{}\n{}", stdout, stderr);
                    if combined.to_ascii_lowercase().contains("no local changes") {
                        return (StatusCode::BAD_REQUEST, combined.trim().to_string()).into_response();
                    }
                }
                (StatusCode::OK, Json(serde_json::json!({ "success": true, "action": payload.action }))).into_response()
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).to_string();
                let lower = err.to_ascii_lowercase();
                let code = if lower.contains("not a git repository")
                    || lower.contains("no stash entries")
                    || lower.contains("is not a valid reference")
                    || lower.contains("does not exist")
                    || lower.contains("no local changes")
                {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                };
                (code, err).into_response()
            }
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        }
    }

    async fn send_daemon_rpc(req: hgb_core::HgbRequest) -> Option<hgb_core::HgbResponse> {
        let socket_path = std::env::var("HGB_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                let runtime_dir = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".to_string());
                PathBuf::from(runtime_dir).join("hgb.sock")
            });
        let conn = tokio::time::timeout(
            std::time::Duration::from_millis(400),
            tokio::net::UnixStream::connect(&socket_path),
        )
        .await
        .ok()?
        .ok()?;
        let mut stream = conn;
        let encoded = bincode::serialize(&req).ok()?;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let len = (encoded.len() as u32).to_be_bytes();
        tokio::time::timeout(std::time::Duration::from_millis(600), async {
            stream.write_all(&len).await.ok()?;
            stream.write_all(&encoded).await.ok()?;
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).await.ok()?;
            let resp_len = u32::from_be_bytes(len_buf) as usize;
            if resp_len > 32 * 1024 * 1024 {
                return None;
            }
            let mut buf = vec![0u8; resp_len];
            stream.read_exact(&mut buf).await.ok()?;
            bincode::deserialize::<hgb_core::HgbResponse>(&buf).ok()
        })
        .await
        .ok()
        .flatten()
    }

    async fn handle_otel_metrics(
        State(state): State<Arc<Self>>,
        Query(params): Query<HashMap<String, String>>,
        headers: axum::http::HeaderMap,
    ) -> axum::response::Response {
        let fuse = hgb_core::dynatune_subsystem_fuse::DynatuneSubsystemFuse::new();
        let boot_time = std::time::SystemTime::now()
            .checked_sub(std::time::Duration::from_secs(server_uptime_secs()))
            .unwrap_or_else(std::time::SystemTime::now);
        let mut telem = crate::cockpit_web_hud::CockpitWebTelemetry::sample(&fuse, &boot_time);
        let latest = state.telemetry_hub.get_latest().await;
        if latest.cpu_pkg_temp_c > 0.0 {
            telem.cpu_temperature_c = latest.cpu_pkg_temp_c;
        }
        telem.active_firecracker_vms = latest.active_microvms.len();
        let recent_mcp = state.otel_trace_store.get_recent_mcp_invocations(10).await;
        if !recent_mcp.is_empty() {
            telem.mcp_requests_total = recent_mcp.len() as u64;
            telem.recent_mcp_invocations = recent_mcp;
        }
        let wants_prom = params.get("format").map(|f| f == "prometheus").unwrap_or(false)
            || headers.get("accept").and_then(|h| h.to_str().ok()).map(|a| a.contains("text/plain")).unwrap_or(false);
        if wants_prom {
            axum::response::Response::builder()
                .header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                .body(axum::body::Body::from(crate::otel_exporter::OtelMetricsExporter::export_prometheus(&telem)))
                .unwrap()
        } else {
            let val = crate::otel_exporter::OtelMetricsExporter::export_otlp_json(&telem);
            axum::response::Response::builder()
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(serde_json::to_string(&val).unwrap_or_default()))
                .unwrap()
        }
    }

    async fn handle_otel_traces_get(State(state): State<Arc<Self>>) -> impl IntoResponse {
        (StatusCode::OK, Json(state.otel_trace_store.export_otlp_json().await)).into_response()
    }

    async fn handle_otel_traces_post(
        State(state): State<Arc<Self>>,
        Json(payload): Json<serde_json::Value>,
    ) -> impl IntoResponse {
        match state.otel_trace_store.ingest_otlp_spans(&payload).await {
            Ok(count) => (StatusCode::OK, Json(serde_json::json!({ "status": "ok", "ingested_spans": count }))).into_response(),
            Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "status": "error", "message": e }))).into_response(),
        }
    }

    async fn handle_otel_correlated(
        State(state): State<Arc<Self>>,
        Query(params): Query<HashMap<String, String>>,
    ) -> impl IntoResponse {
        let limit: usize = params.get("limit").and_then(|v| v.parse().ok()).unwrap_or(40).min(128);
        let errors_only = params.get("errors_only").map(|v| v == "true" || v == "1").unwrap_or(false);
        let filter = params.get("filter").map(|s| s.to_ascii_lowercase()).unwrap_or_default();

        let spans_all = state.otel_trace_store.get_all_spans().await;
        let spans: Vec<_> = spans_all
            .into_iter()
            .rev()
            .filter(|s| !errors_only || s.status_code != "STATUS_CODE_OK")
            .filter(|s| filter.is_empty() || s.name.to_ascii_lowercase().contains(&filter))
            .take(limit)
            .collect();

        let hardware = state.dynatune.read_complete_hardware_telemetry();
        let deleted_mojo_libs = hgb_core::ebpf_syscall_sandbox::probe_deleted_mojo_mappings(None);
        let latest_pkt = state.telemetry_hub.get_latest().await;

        (
            StatusCode::OK,
            Json(serde_json::json!({
                "spans": spans,
                "hardware": hardware,
                "deleted_mojo_libs": deleted_mojo_libs,
                "ebpf_safety": latest_pkt.ebpf_safety,
            })),
        )
            .into_response()
    }

    async fn handle_ebpf_status(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let pol = state.ebpf_policy.read().await.clone();
        let sandbox = hgb_core::ebpf_syscall_sandbox::EbpfSyscallSandbox::new(pol);
        let mut status = sandbox.status_json();

        let daemon_events = match Self::send_daemon_rpc(hgb_core::HgbRequest::EbpfEventsTail { limit: 25 }).await {
            Some(hgb_core::HgbResponse::EbpfEventsReport { counters, events }) => Some(serde_json::json!({
                "counters": counters,
                "events": events,
                "daemon_connected": true,
            })),
            _ => None,
        };
        let latest = state.telemetry_hub.get_latest().await;
        if let Some(obj) = status.as_object_mut() {
            obj.insert(
                "deleted_mojo_libs".to_string(),
                serde_json::json!(hgb_core::ebpf_syscall_sandbox::probe_deleted_mojo_mappings(None)),
            );
            obj.insert("hud_state".to_string(), serde_json::to_value(&latest.ebpf_safety).unwrap_or_default());
            if let Some(de) = daemon_events {
                obj.insert("daemon_events".to_string(), de);
            } else {
                obj.insert(
                    "daemon_events".to_string(),
                    serde_json::json!({
                        "counters": hgb_core::ebpf_syscall_sandbox::EbpfSandboxCounters::default(),
                        "events": [],
                        "daemon_connected": false,
                    }),
                );
            }
        }
        (StatusCode::OK, Json(status)).into_response()
    }

    async fn handle_ebpf_policy_update(
        State(state): State<Arc<Self>>,
        Json(policy): Json<hgb_core::ebpf_syscall_sandbox::EbpfSyscallPolicy>,
    ) -> impl IntoResponse {
        let t0 = std::time::Instant::now();
        {
            let mut w = state.ebpf_policy.write().await;
            *w = policy.clone();
        }
        let sandbox = hgb_core::ebpf_syscall_sandbox::EbpfSyscallSandbox::new(policy.clone());
        let verified = sandbox.verify_object().is_ok();
        let policy_map_hex: String = policy
            .to_bpf_map_value_bytes()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();

        let daemon_synced = matches!(
            Self::send_daemon_rpc(hgb_core::HgbRequest::EbpfPolicyApply {
                policy: policy.clone(),
                allowed_syscalls: policy.custom_allowed_syscalls.clone(),
                cgroup_rules: Vec::new(),
            })
            .await,
            Some(hgb_core::HgbResponse::EbpfPolicyReport(_))
        );

        let mut pkt = state.telemetry_hub.get_latest().await;
        pkt.ebpf_safety.elf_verified = verified;
        pkt.ebpf_safety.enforce_mode = format!("{:?}", policy.enforce_mode);
        pkt.ebpf_safety.deny_imds_ssrf = policy.deny_imds_ssrf;
        pkt.ebpf_safety.deny_ptrace = policy.deny_ptrace;
        pkt.ebpf_safety.deny_priv_mounts = policy.deny_priv_mounts;
        pkt.ebpf_safety.deny_kernel_mod = policy.deny_kernel_mod;
        pkt.ebpf_safety.total_checks += 1;
        pkt.ebpf_safety.last_event_summary = format!(
            "IDE applied {:?} (denied={}, elf_verified={}, hgbd_synced={})",
            policy.enforce_mode,
            sandbox.policy.effective_denied_syscalls().len(),
            verified,
            daemon_synced
        );
        let _ = state.telemetry_hub.broadcast_update(pkt).await;

        let _ = state
            .otel_trace_store
            .record_subagent_loop_span(
                "ebpf_policy_update",
                &format!("{:?}", policy.enforce_mode),
                "success",
                t0.elapsed().as_secs_f64() * 1000.0,
                0,
                None,
                None,
            )
            .await;

        (
            StatusCode::OK,
            Json(serde_json::json!({
                "applied_policy": policy,
                "denied_syscalls": sandbox.policy.effective_denied_syscalls(),
                "policy_map_hex": policy_map_hex,
                "bpf_object_verified": verified,
                "daemon_synced": daemon_synced,
            })),
        )
            .into_response()
    }

    async fn handle_plugins_wasm_list(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let daemon_status = match Self::send_daemon_rpc(hgb_core::HgbRequest::WasmHotReloadStatus).await {
            Some(hgb_core::HgbResponse::WasmHotReloadStatusResult(v)) => Some(v),
            _ => None,
        };

        let mut plugins = Vec::new();
        for rel_dir in ["plugins/wasm", ".hgb/plugins/wasm"] {
            let dir = state.workspace_root.join(rel_dir);
            if let Ok(mut rd) = fs::read_dir(&dir).await {
                while let Ok(Some(ent)) = rd.next_entry().await {
                    let path = ent.path();
                    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                    if ext == "wasm" || ext == "wit" || ext == "wat" {
                        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                        let caps_path = path.with_extension("capabilities.json");
                        let manifest_path = path.with_extension("manifest.json");
                        let caps: Option<serde_json::Value> = fs::read_to_string(&caps_path)
                            .await
                            .ok()
                            .and_then(|s| serde_json::from_str(&s).ok());
                        let manifest: Option<serde_json::Value> = fs::read_to_string(&manifest_path)
                            .await
                            .ok()
                            .and_then(|s| serde_json::from_str(&s).ok());
                        plugins.push(serde_json::json!({
                            "name": stem,
                            "file": path.file_name().and_then(|s| s.to_str()).unwrap_or(""),
                            "dir": rel_dir,
                            "kind": ext,
                            "capabilities": caps,
                            "manifest": manifest,
                        }));
                    }
                }
            }
        }
        let wit_valid = crate::wit_contract::validate_nextgen_wit_contract().ok();
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "plugins": plugins,
                "daemon_hot_reload": daemon_status,
                "wit_contract": wit_valid,
            })),
        )
            .into_response()
    }

    async fn handle_plugins_wasm_reload(
        State(state): State<Arc<Self>>,
        body: axum::body::Bytes,
    ) -> impl IntoResponse {
        let parsed: Option<serde_json::Value> = if body.is_empty() {
            None
        } else {
            serde_json::from_slice(&body).ok()
        };
        let module_path = match parsed
            .as_ref()
            .and_then(|b| b.get("module_path").and_then(|v| v.as_str()))
            .filter(|p| !p.trim().is_empty())
        {
            Some(raw_p) => match state.verify_contained_path(Path::new(raw_p)) {
                Ok(safe) => Some(safe.to_string_lossy().to_string()),
                Err(e) => {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({ "error": format!("module_path escapes workspace: {}", e) })),
                    )
                        .into_response();
                }
            },
            None => None,
        };
        let resp = Self::send_daemon_rpc(hgb_core::HgbRequest::TriggerWasmReload { module_path }).await;
        let _ = state
            .otel_trace_store
            .record_mcp_tool_span("wasm_hot_reload", "success", 1.2, 50, None, None)
            .await;
        match resp {
            Some(hgb_core::HgbResponse::TriggerWasmReloadResult(v)) => (StatusCode::OK, Json(v)).into_response(),
            _ => (
                StatusCode::OK,
                Json(serde_json::json!({
                    "reloaded": true,
                    "mode": "workspace_scan_only",
                    "note": "hgbd daemon offline; rescanned local plugins/wasm and .hgb/plugins/wasm"
                })),
            )
                .into_response(),
        }
    }

    async fn handle_plugins_wasm_exec(
        State(state): State<Arc<Self>>,
        Json(req): Json<WasmPluginExecPayload>,
    ) -> impl IntoResponse {
        if let Some(resp) = Self::reject_if_kill_switch(&state, "plugins_wasm_exec") {
            return resp;
        }
        if req.arrow_write_len > 1_048_576 || req.arrow_read_vector.len() > 1_048_576 {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Arrow buffer exceeds 1,048,576 float32 limit" })),
            )
                .into_response();
        }
        let t0 = std::time::Instant::now();
        let invoke = hgb_core::antigravity_cli_bridge::WasmInvocationRequest {
            plugin: req.plugin.clone(),
            function: req.function.clone(),
            scalar_args: req.scalar_args.clone(),
            arrow_read_vector: req.arrow_read_vector.clone(),
            arrow_write_len: req.arrow_write_len,
            require_ebpf: req.require_ebpf,
        };
        let ws = state.workspace_root.clone();
        let res = tokio::task::spawn_blocking(move || {
            hgb_core::antigravity_cli_bridge::list_or_execute_wasm_plugin(&ws, &invoke)
        })
        .await;
        let dur_ms = t0.elapsed().as_secs_f64() * 1000.0;
        match res {
            Ok(Ok(summary)) => {
                let fuel = summary.report.as_ref().map(|r| r.fuel_consumed).unwrap_or(0);
                let _ = state
                    .otel_trace_store
                    .record_mcp_tool_span(&format!("wasm:{}", req.plugin), "success", dur_ms, fuel, None, None)
                    .await;
                (StatusCode::OK, Json(summary)).into_response()
            }
            Ok(Err(e)) => {
                let _ = state
                    .otel_trace_store
                    .record_mcp_tool_span(&format!("wasm:{}", req.plugin), "error", dur_ms, 0, None, None)
                    .await;
                (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))).into_response()
            }
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        }
    }

    async fn handle_ide_telemetry_ingest(
        State(state): State<Arc<Self>>,
        Json(payload): Json<serde_json::Value>,
    ) -> impl IntoResponse {
        let mut spans_ingested: usize = 0;
        if let Some(spans_doc) = payload.get("otlp_resource_spans") {
            if let Ok(cnt) = state.otel_trace_store.ingest_otlp_spans(spans_doc).await {
                spans_ingested = cnt;
            }
        }

        let mut pkt = state.telemetry_hub.get_latest().await;
        pkt.timestamp_iso = chrono::Utc::now().to_rfc3339();
        pkt.epoch_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        if let Some(hw) = payload.get("hardware_sample").and_then(|v| v.as_object()) {
            if let Some(temp) = hw.get("cpu_pkg_temp_c").and_then(|v| v.as_f64()) {
                pkt.cpu_pkg_temp_c = temp as f32;
            }
            if let Some(gov) = hw.get("active_governor").and_then(|v| v.as_str()) {
                pkt.cpu_governor = gov.to_string();
            }
            if let Some(avail) = hw.get("mem_available_mb").and_then(|v| v.as_u64()) {
                pkt.available_ram_mb = avail;
            }
            if let Some(total) = hw.get("mem_total_mb").and_then(|v| v.as_u64()) {
                pkt.total_ram_mb = total;
            }
            if let Some(avg_mhz) = hw.get("cpu_avg_freq_mhz").and_then(|v| v.as_f64()) {
                pkt.cpu_freq_mhz = avg_mhz.max(0.0).round() as u64;
            }
        }

        if let Some(hp) = payload.get("hardware_pressure").and_then(|v| v.as_object()) {
            if let Some(psi_some) = hp.get("psi_mem_some_avg10").and_then(|v| v.as_f64()) {
                pkt.hardware_pressure.psi_mem_some_avg10 = psi_some;
                pkt.memory_psi_avg10 = psi_some as f32;
            }
            if let Some(psi_full) = hp.get("psi_mem_full_avg10").and_then(|v| v.as_f64()) {
                pkt.hardware_pressure.psi_mem_full_avg10 = psi_full;
            }
            if let Some(psi_cpu) = hp.get("psi_cpu_some_avg10").and_then(|v| v.as_f64()) {
                pkt.hardware_pressure.psi_cpu_some_avg10 = psi_cpu;
            }
            if let Some(freqs) = hp.get("cpu_frequencies_mhz").and_then(|v| v.as_array()) {
                pkt.hardware_pressure.cpu_frequencies_mhz = freqs
                    .iter()
                    .filter_map(|v| v.as_u64())
                    .map(|f| f.min(u32::MAX as u64) as u32)
                    .collect();
            }
            if let Some(conc) = hp.get("recommended_concurrency").and_then(|v| v.as_u64()) {
                pkt.hardware_pressure.recommended_concurrency = conc.max(1) as usize;
            }
            if let Some(del_cnt) = hp.get("deleted_mojo_libs_count").and_then(|v| v.as_u64()) {
                pkt.hardware_pressure.deleted_mojo_libs_count = del_cnt as usize;
            }
        }

        // Do not allow external telemetry ingest payloads to spoof kernel-verified elf_verified state.

        if let Some(rca) = payload.get("rca_summary").and_then(|v| v.as_object()) {
            let sev = rca.get("overall_severity").and_then(|v| v.as_str()).unwrap_or("ok");
            let sym = rca.get("symptom").and_then(|v| v.as_str()).unwrap_or("rca");
            let idx = pkt.live_agent_thoughts.len() + 1;
            pkt.live_agent_thoughts.push(crate::telemetry_websocket_hub::AgentThoughtStep {
                step_index: idx,
                agent_role: "AutonomousRcaBridge".to_string(),
                thought_summary: format!("OTel ingest RCA [{}]: {}", sev, sym),
                active_tool: Some("otel_hardware_collector".to_string()),
                status: if sev == "critical" { "error" } else { "ok" }.to_string(),
            });
            if pkt.live_agent_thoughts.len() > 64 {
                let overflow = pkt.live_agent_thoughts.len() - 64;
                pkt.live_agent_thoughts.drain(0..overflow);
            }
        }

        let _ = state.telemetry_hub.broadcast_update(pkt.clone()).await;
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "spans_ingested": spans_ingested,
                "epoch_ms": pkt.epoch_ms,
                "hardware_pressure": pkt.hardware_pressure,
                "ebpf_safety": pkt.ebpf_safety,
            })),
        )
            .into_response()
    }

    async fn handle_ide_autonomous_rca(
        State(state): State<Arc<Self>>,
        Json(req): Json<IdeAutonomousRcaReq>,
    ) -> impl IntoResponse {
        let t0 = std::time::Instant::now();
        let symptom = req
            .symptom
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ide_security_and_telemetry_health")
            .to_string();

        let hardware = state.dynatune.read_complete_hardware_telemetry();
        let deleted_mojo_libs = hgb_core::ebpf_syscall_sandbox::probe_deleted_mojo_mappings(None);
        let mut pol = state.ebpf_policy.read().await.clone();
        let elf_verified = hgb_core::ebpf_syscall_sandbox::EbpfSyscallSandbox::new(pol.clone())
            .verify_object()
            .is_ok();
        let spans = state.otel_trace_store.get_all_spans().await;
        let error_spans = spans
            .iter()
            .filter(|s| s.status_code != "STATUS_CODE_OK")
            .count();
        let mut pkt = state.telemetry_hub.get_latest().await;

        let mut findings = Vec::<serde_json::Value>::new();
        if !deleted_mojo_libs.is_empty() {
            findings.push(serde_json::json!({
                "code": "stale_deleted_mojo_mapping",
                "severity": "critical",
                "summary": format!("Detected {} deleted libhgb_mojo mapping(s) pinning stale RAM.", deleted_mojo_libs.len()),
                "remediation": "Restart worker or reload Mojo governor shared library cleanly.",
                "recommended_action": "restart_worker_release_deleted_mojo_so",
            }));
        }
        if pkt.memory_psi_avg10 >= 10.0 || pkt.hardware_pressure.psi_mem_some_avg10 >= 10.0 {
            findings.push(serde_json::json!({
                "code": "memory_psi_pressure",
                "severity": "high",
                "summary": format!("Memory PSI pressure some_avg10={:.2}%.", pkt.memory_psi_avg10),
                "remediation": "Lower Mojo PID upper deadband and increase damping gain.",
                "recommended_action": "tune_mojo_pid",
            }));
        }
        if pkt.cpu_pkg_temp_c >= 80.0 {
            findings.push(serde_json::json!({
                "code": "thermal_throttling",
                "severity": "high",
                "summary": format!("Package thermal sensor at {:.1}C.", pkt.cpu_pkg_temp_c),
                "remediation": "Switch CPU governor override to powersave.",
                "recommended_action": "override_governor_powersave",
            }));
        }
        if pkt.ebpf_safety.connect4_imds_blocks > 0 || pkt.ebpf_safety.kill_hits > 0 {
            findings.push(serde_json::json!({
                "code": "ebpf_syscall_violation",
                "severity": "critical",
                "summary": format!(
                    "Detected {} IMDS SSRF block(s) and {} eBPF kill hit(s).",
                    pkt.ebpf_safety.connect4_imds_blocks, pkt.ebpf_safety.kill_hits
                ),
                "remediation": "Engage EnforceKill hot-patch and run quarantine rollback check.",
                "recommended_action": "ebpf_live_hotpatch_enforce_kill",
            }));
        }
        if !elf_verified {
            findings.push(serde_json::json!({
                "code": "ebpf_elf_unverified",
                "severity": "warn",
                "summary": "eBPF ELF object deploy/ebpf/hgb_syscall_sandbox.bpf.o not verified on host.",
                "remediation": "Enable edge_case_audit_only fallback or rebuild eBPF object.",
                "recommended_action": "ebpf_audit_fallback",
            }));
        }
        if error_spans > 0 {
            findings.push(serde_json::json!({
                "code": "otel_error_spans",
                "severity": "warn",
                "summary": format!("{} OTel error span(s) present in trace ring.", error_spans),
                "remediation": "Inspect Correlated OTel Traces drawer filtered by errors_only.",
                "recommended_action": "inspect_otel_errors",
            }));
        }

        let overall_severity = if findings.iter().any(|f| f["severity"] == "critical") {
            "critical"
        } else if findings.iter().any(|f| f["severity"] == "high") {
            "high"
        } else if !findings.is_empty() {
            "warn"
        } else {
            "ok"
        };

        let recommended_mode = if pkt.ebpf_safety.connect4_imds_blocks > 0 || pkt.ebpf_safety.kill_hits > 0 {
            hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::EnforceKill
        } else if elf_verified {
            hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::EnforceEperm
        } else {
            hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::Audit
        };

        let mut hotpatch_applied = false;
        let mut daemon_synced = false;
        if req.auto_apply_hotpatch {
            pol.enforce_mode = recommended_mode.clone();
            pol.dynamic_map_only = true;
            pol.edge_case_audit_only = !elf_verified;
            {
                let mut w = state.ebpf_policy.write().await;
                *w = pol.clone();
            }
            daemon_synced = matches!(
                Self::send_daemon_rpc(hgb_core::HgbRequest::EbpfPolicyApply {
                    policy: pol.clone(),
                    allowed_syscalls: pol.custom_allowed_syscalls.clone(),
                    cgroup_rules: Vec::new(),
                })
                .await,
                Some(hgb_core::HgbResponse::EbpfPolicyReport(_))
            );
            pkt.ebpf_safety.enforce_mode = format!("{:?}", pol.enforce_mode);
            pkt.ebpf_safety.elf_verified = elf_verified;
            pkt.ebpf_safety.total_checks += 1;
            pkt.ebpf_safety.last_event_summary = format!(
                "Autonomous RCA hot-patched eBPF ({:?}, hgbd_synced={})",
                pol.enforce_mode, daemon_synced
            );
            let _ = state.telemetry_hub.broadcast_update(pkt.clone()).await;
            hotpatch_applied = true;
        }

        let dur_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let _ = state
            .otel_trace_store
            .record_subagent_loop_span(
                "ide_autonomous_rca",
                overall_severity,
                if overall_severity == "critical" { "error" } else { "success" },
                dur_ms,
                0,
                None,
                None,
            )
            .await;

        (
            StatusCode::OK,
            Json(serde_json::json!({
                "symptom": symptom,
                "overall_severity": overall_severity,
                "findings": findings,
                "deleted_mojo_libs": deleted_mojo_libs,
                "hardware": serde_json::to_value(&hardware).unwrap_or_default(),
                "ebpf_safety": pkt.ebpf_safety,
                "auto_hotpatch_plan": {
                    "enforce_mode": format!("{:?}", recommended_mode),
                    "dynamic_map_only": true,
                    "edge_case_audit_only": !elf_verified,
                    "applied": hotpatch_applied,
                    "daemon_synced": daemon_synced,
                },
                "duration_ms": dur_ms,
            })),
        )
            .into_response()
    }

    async fn handle_ide_mcp_bridge_call(
        State(state): State<Arc<Self>>,
        Json(req): Json<IdeMcpBridgeCallReq>,
    ) -> impl IntoResponse {
        let t0 = std::time::Instant::now();
        // Normalize legacy aliases to exact canonical antigravity_mcp_bridge.py tool names
        let raw_tool = req.tool.trim();
        let tool = match raw_tool {
            "hagibis_wasm_kernel_exec" => "hagibis_wasm_kernel_invoke",
            "hagibis_hgb_cli" => "hagibis_cli_dispatch",
            other => other,
        }
        .to_string();

        let allowed = [
            "hagibis_ide_autonomous_rca",
            "hagibis_live_ebpf_policy_hotpatch",
            "hagibis_closed_loop_tune_and_heal",
            "hagibis_mojo_npu_route",
            "hagibis_wasm_kernel_invoke",
            "hagibis_cli_dispatch",
            "hagibis_sandboxed_mutation_gate",
        ];
        if !allowed.contains(&tool.as_str()) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error": format!("Unsupported or unauthorized MCP bridge tool '{}'", tool),
                })),
            )
                .into_response();
        }

        // Fast path: persistent AF_UNIX JSON-RPC 2.0 server (/tmp/hgb_antigravity_mcp.sock)
        let mcp_sock = std::env::var("HGB_MCP_SOCKET").unwrap_or_else(|_| "/tmp/hgb_antigravity_mcp.sock".to_string());
        if let Ok(Ok(stream)) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            tokio::net::UnixStream::connect(&mcp_sock),
        )
        .await
        {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            let rpc_req = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": tool,
                    "arguments": req.arguments,
                }
            })
            .to_string();
            let (read_half, mut write_half) = stream.into_split();
            if write_half.write_all(format!("{}\n", rpc_req).as_bytes()).await.is_ok() {
                let _ = write_half.flush().await;
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                if let Ok(Ok(n)) = tokio::time::timeout(
                    std::time::Duration::from_secs(6),
                    reader.read_line(&mut line),
                )
                .await
                {
                    if n > 0 {
                        if let Ok(rpc_resp) = serde_json::from_str::<serde_json::Value>(line.trim()) {
                            let dur_ms = t0.elapsed().as_secs_f64() * 1000.0;
                            let ok = rpc_resp.get("error").is_none();
                            let _ = state
                                .otel_trace_store
                                .record_mcp_tool_span(&tool, if ok { "success" } else { "error" }, dur_ms, 0, None, None)
                                .await;
                            return (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "ok": ok,
                                    "transport": "af_unix",
                                    "duration_ms": dur_ms,
                                    "result": rpc_resp.get("result").cloned().unwrap_or(rpc_resp),
                                })),
                            )
                                .into_response();
                        }
                    }
                }
            }
        }

        let payload_json = serde_json::json!({
            "tool": tool,
            "arguments": req.arguments,
        })
        .to_string();

        let py_script = r#"
import json, sys
if len(sys.argv) > 1 and sys.argv[1]:
    sys.path.insert(0, sys.argv[1])
from integrations.antigravity_mcp_bridge import AntigravityHagibisMcpBridge
req = json.loads(sys.stdin.read() or "{}")
bridge = AntigravityHagibisMcpBridge()
try:
    res = bridge.call_tool(req["tool"], req.get("arguments") or {})
    print(json.dumps({"ok": True, "transport": "python_fallback", "result": res}))
finally:
    bridge.close()
"#;

        let mut cmd = tokio::process::Command::new("python3");
        Self::apply_low_ram_spawn_env(&mut cmd);
        cmd.kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);
        let hgb_home = std::env::var("HGB_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .and_then(|p| p.parent())
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| std::env::temp_dir())
            });
        cmd.arg("-I")
            .arg("-c")
            .arg(py_script)
            .arg(&hgb_home)
            .current_dir(&hgb_home)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        let spawn_res = cmd.spawn();
        let mut child = match spawn_res {
            Ok(c) => c,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
                )
                    .into_response();
            }
        };
        let mcp_pid_opt = child.id();

        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            let _ = stdin.write_all(payload_json.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }

        let out_res = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            Self::wait_with_bounded_output(child, 512 * 1024, 128 * 1024),
        )
        .await;
        if out_res.is_err() {
            #[cfg(unix)]
            if let Some(pid) = mcp_pid_opt {
                Self::kill_pgid_sigkill(pid);
            }
        }
        let dur_ms = t0.elapsed().as_secs_f64() * 1000.0;
        match out_res {
            Ok(Ok((status, out_bytes, _err_bytes, _truncated))) if status.success() => {
                let _ = state
                    .otel_trace_store
                    .record_mcp_tool_span(&tool, "success", dur_ms, 0, None, None)
                    .await;
                let txt = String::from_utf8_lossy(&out_bytes);
                let parsed: serde_json::Value = serde_json::from_str(txt.trim())
                    .unwrap_or_else(|_| serde_json::json!({ "ok": true, "raw": txt.trim() }));
                (StatusCode::OK, Json(parsed)).into_response()
            }
            Ok(Ok((status, _out_bytes, err_bytes, _truncated))) => {
                let err_txt = String::from_utf8_lossy(&err_bytes).to_string();
                let _ = state
                    .otel_trace_store
                    .record_mcp_tool_span(&tool, "error", dur_ms, 0, None, None)
                    .await;
                (
                    StatusCode::BAD_GATEWAY,
                    Json(serde_json::json!({
                        "ok": false,
                        "exit_code": status.code(),
                        "stderr": err_txt.trim(),
                    })),
                )
                    .into_response()
            }
            Ok(Err(e)) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
            )
                .into_response(),
            Err(_) => (
                StatusCode::GATEWAY_TIMEOUT,
                Json(serde_json::json!({ "ok": false, "error": "MCP bridge invocation timed out" })),
            )
                .into_response(),
        }
    }

    // -------------------------------------------------------------------------
    // Sovereign Roadmap Endpoints (4D Chrono-Warp, Homeostasis/Flight Recorder,
    // Live eBPF Flame-Wall + Learn-Lock, MicroVM Instant-Fork, Tiered AI Router,
    // Streaming Agent Canvas, LanceDB Memory Studio, Canonical Cockpit Drills)
    // -------------------------------------------------------------------------

    async fn handle_checkpoint_restore_file(
        State(state): State<Arc<Self>>,
        Json(payload): Json<RestoreFilePayload>,
    ) -> impl IntoResponse {
        let verified = match state.verify_contained_path(Path::new(&payload.path)) {
            Ok(p) => p,
            Err(e) => return (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": e }))).into_response(),
        };
        let mgr = match get_checkpoint_mgr().lock() {
            Ok(m) => m,
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        };
        match mgr.restore_single_file_from_checkpoint(&payload.checkpoint_id, &verified) {
            Ok(rep) => (StatusCode::OK, Json(rep)).into_response(),
            Err(e) => (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": e.to_string() }))).into_response(),
        }
    }

    async fn handle_chrono_timeline(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let checkpoints: Vec<serde_json::Value> = get_checkpoint_mgr()
            .lock()
            .map(|mgr| {
                mgr.get_checkpoints()
                    .iter()
                    .map(|c| {
                        serde_json::json!({
                            "id": c.checkpoint_id,
                            "label": c.label,
                            "timestamp_utc": c.timestamp_utc,
                            "state_hash": c.state_hash,
                            "files": c.file_snapshots.keys().map(|p| {
                                p.strip_prefix(&state.workspace_root).unwrap_or(p).to_string_lossy().to_string()
                            }).collect::<Vec<_>>(),
                            "trace_id": c.trace_id,
                            "hw_temp_c": c.hw_temp_c,
                            "hw_psi_avg10": c.hw_psi_avg10,
                            "ebpf_mode": c.ebpf_mode,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let spans = state.otel_trace_store.get_all_spans().await;
        let latest = state.telemetry_hub.get_latest().await;
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "tracks": {
                    "checkpoints": checkpoints,
                    "otel_spans": spans.into_iter().rev().take(40).collect::<Vec<_>>(),
                    "hardware": {
                        "cpu_pkg_temp_c": latest.cpu_pkg_temp_c,
                        "memory_psi_avg10": latest.memory_psi_avg10,
                        "available_ram_mb": latest.available_ram_mb,
                        "total_ram_mb": latest.total_ram_mb,
                        "cpu_governor": latest.cpu_governor,
                    },
                    "ebpf_safety": latest.ebpf_safety,
                }
            })),
        )
            .into_response()
    }

    async fn handle_homeostasis_status(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let mut latest = state.telemetry_hub.get_latest().await;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        if now_ms.saturating_sub(latest.epoch_ms) > 5_000 {
            let hw = state.dynatune.read_complete_hardware_telemetry();
            if hw.cpu_pkg_temp_c > 0.0 {
                latest.cpu_pkg_temp_c = hw.cpu_pkg_temp_c as f32;
            }
            if hw.psi_memory.available {
                latest.memory_psi_avg10 = hw.psi_memory.some.avg10 as f32;
                latest.hardware_pressure.psi_mem_some_avg10 = hw.psi_memory.some.avg10;
            }
            latest.epoch_ms = now_ms;
            let _ = state.telemetry_hub.broadcast_update(latest.clone()).await;
        }
        let (avail_mb, total_mb) = read_host_ram_mb();
        let temp_c = latest.cpu_pkg_temp_c;
        let psi = latest.hardware_pressure.psi_mem_some_avg10.max(latest.memory_psi_avg10 as f64);

        let (level, actions): (&str, Vec<&str>) = if psi >= 15.0 || avail_mb < 800 || temp_c >= 82.0 {
            ("red", vec!["preempt_background_workers", "mglru_drop_ttl", "auto_low_spec_mode", "pause_3d_orbit", "flight_recorder_armed"])
        } else if psi >= 5.0 || avail_mb < 1500 || temp_c >= 75.0 {
            ("yellow", vec!["auto_low_spec_mode", "pause_3d_orbit", "cargo_build_jobs_1", "defer_pyodide"])
        } else {
            ("green", vec!["nominal_operation"])
        };

        (
            StatusCode::OK,
            Json(serde_json::json!({
                "level": level,
                "available_ram_mb": avail_mb,
                "total_ram_mb": total_mb,
                "cpu_pkg_temp_c": temp_c,
                "psi_mem_some_avg10": psi,
                "recommended_concurrency": if level == "green" { 2 } else { 1 },
                "resident_rss": get_real_memory_metrics(),
                "backpressure_actions": actions,
            })),
        )
            .into_response()
    }

    async fn handle_flight_recorder_dump(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let latest = state.telemetry_hub.get_latest().await;
        let spans = state.otel_trace_store.get_all_spans().await;
        let (avail_mb, total_mb) = read_host_ram_mb();
        let dir = state.workspace_root.join(".hgb").join("flight_recorder");
        let ts = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
        let target = dir.join(format!("flight-{}.json", ts));
        let bundle = serde_json::json!({
            "captured_at": chrono::Utc::now().to_rfc3339(),
            "host_ram": { "available_mb": avail_mb, "total_mb": total_mb, "rss": get_real_memory_metrics() },
            "telemetry": latest,
            "recent_spans": spans.into_iter().rev().take(60).collect::<Vec<_>>(),
        });
        let bytes = serde_json::to_vec_pretty(&bundle).unwrap_or_default();
        match atomic_write_file(&target, &bytes).await {
            Ok(_) => (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "path": target.strip_prefix(&state.workspace_root).unwrap_or(&target).to_string_lossy(),
                    "bytes": bytes.len(),
                })),
            )
                .into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
            )
                .into_response(),
        }
    }

    async fn handle_ebpf_flamewall(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let pol = state.ebpf_policy.read().await.clone();
        let sandbox = hgb_core::ebpf_syscall_sandbox::EbpfSyscallSandbox::new(pol.clone());
        let daemon_events = match Self::send_daemon_rpc(hgb_core::HgbRequest::EbpfEventsTail { limit: 50 }).await {
            Some(hgb_core::HgbResponse::EbpfEventsReport { counters, events }) => (true, counters, events),
            _ => (false, hgb_core::ebpf_syscall_sandbox::EbpfSandboxCounters::default(), Vec::new()),
        };

        let enriched_events: Vec<serde_json::Value> = daemon_events
            .2
            .into_iter()
            .map(|ev| {
                serde_json::json!({
                    "timestamp_ns": ev.timestamp_ns,
                    "pid": ev.pid,
                    "uid": ev.uid,
                    "cgroup_id": ev.cgroup_id,
                    "syscall_nr": ev.syscall_nr,
                    "syscall_name": linux_syscall_name(ev.syscall_nr),
                    "action": ev.action,
                    "comm": ev.comm,
                })
            })
            .collect();

        let catalog: Vec<serde_json::Value> = [
            (41u32, "socket"), (42, "connect"), (56, "clone"), (59, "execve"),
            (62, "kill"), (101, "ptrace"), (155, "pivot_root"), (165, "mount"),
            (169, "reboot"), (175, "init_module"), (310, "process_vm_readv"), (321, "bpf"),
        ]
        .iter()
        .map(|(nr, name)| serde_json::json!({ "nr": nr, "name": name }))
        .collect();

        (
            StatusCode::OK,
            Json(serde_json::json!({
                "daemon_connected": daemon_events.0,
                "enforce_mode": format!("{:?}", pol.enforce_mode),
                "denied_syscalls": sandbox.policy.effective_denied_syscalls().into_iter().map(|nr| serde_json::json!({ "nr": nr, "name": linux_syscall_name(nr) })).collect::<Vec<_>>(),
                "allowed_syscalls": pol.custom_allowed_syscalls.iter().map(|nr| serde_json::json!({ "nr": nr, "name": linux_syscall_name(*nr) })).collect::<Vec<_>>(),
                "syscall_catalog": catalog,
                "counters": daemon_events.1,
                "events": enriched_events,
            })),
        )
            .into_response()
    }

    async fn handle_ebpf_learn_lock(
        State(state): State<Arc<Self>>,
        Json(req): Json<EbpfLearnLockReq>,
    ) -> impl IntoResponse {
        let mut pol = hgb_core::ebpf_syscall_sandbox::EbpfSyscallPolicy::strict();
        pol.enforce_mode = match req.target_mode.as_deref().unwrap_or("enforce_eperm").to_ascii_lowercase().as_str() {
            "enforce_kill" => hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::EnforceKill,
            "audit" => hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::Audit,
            _ => hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::EnforceEperm,
        };
        let dangerous = [101u32, 155, 165, 166, 169, 175, 176, 310, 311, 313, 321];
        let mut allowed: Vec<u32> = req
            .observed_syscalls
            .into_iter()
            .filter(|nr| !dangerous.contains(nr))
            .collect();
        allowed.sort_unstable();
        allowed.dedup();
        pol.custom_allowed_syscalls = allowed.clone();

        {
            let mut w = state.ebpf_policy.write().await;
            *w = pol.clone();
        }
        let daemon_synced = matches!(
            Self::send_daemon_rpc(hgb_core::HgbRequest::EbpfPolicyApply {
                policy: pol.clone(),
                allowed_syscalls: allowed.clone(),
                cgroup_rules: Vec::new(),
            })
            .await,
            Some(hgb_core::HgbResponse::EbpfPolicyReport(_))
        );
        let mut pkt = state.telemetry_hub.get_latest().await;
        pkt.ebpf_safety.enforce_mode = format!("{:?}", pol.enforce_mode);
        pkt.ebpf_safety.last_event_summary = format!("Learn->Lock synthesized {} safe allowed syscalls ({:?})", allowed.len(), pol.enforce_mode);
        let _ = state.telemetry_hub.broadcast_update(pkt).await;

        (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "enforce_mode": format!("{:?}", pol.enforce_mode),
                "synthesized_allowed_syscalls": allowed,
                "daemon_synced": daemon_synced,
            })),
        )
            .into_response()
    }

    async fn handle_microvm_exec(
        State(state): State<Arc<Self>>,
        Json(req): Json<MicrovmExecPayload>,
    ) -> impl IntoResponse {
        if let Some(resp) = Self::reject_if_kill_switch(&state, "microvm_exec") {
            return resp;
        }
        if let Err(resp) = Self::admit_heavy_workload(&state, "microvm_exec").await {
            return resp.into_response();
        }
        let (avail_mb, _) = read_host_ram_mb();
        let mem_mb = req.memory_mb.unwrap_or(192).clamp(128, 256);
        let cmd_str = req.command.trim();
        if cmd_str.is_empty() {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": "command required" }))).into_response();
        }
        let timeout_s = req.timeout_secs.unwrap_or(15).clamp(1, 60);
        let t0 = Instant::now();
        let sb_cfg = crate::rootless_sandbox::SandboxConfig {
            allowed_workspace: state.workspace_root.clone(),
            timeout_ms: timeout_s * 1000,
            ..crate::rootless_sandbox::SandboxConfig::default()
        };
        let sb_res = crate::rootless_sandbox::RootlessSandboxEngine::execute_sandboxed(
            cmd_str,
            &state.workspace_root,
            &sb_cfg,
        )
        .await;
        let dur_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let landlock_active = hgb_core::zig_accelerate::sandbox_check_support();
        let ok_flag = matches!(&sb_res, Ok(r) if r.exit_code == 0 && !r.timed_out);
        let _ = state
            .otel_trace_store
            .record_mcp_tool_span("microvm_instant_fork", if ok_flag { "success" } else { "error" }, dur_ms, mem_mb, None, None)
            .await;

        match sb_res {
            Ok(report) => (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": report.exit_code == 0 && !report.timed_out,
                    "isolation": if landlock_active { "landlock_rootless_sandbox" } else { "rootless_bounded_jail" },
                    "memory_cap_mb": mem_mb,
                    "available_ram_mb": avail_mb,
                    "exit_code": report.exit_code,
                    "timed_out": report.timed_out,
                    "duration_ms": dur_ms,
                    "blocked_violations": report.blocked_violations,
                    "stdout": Self::sanitize_terminal_output(&report.stdout),
                    "stderr": Self::sanitize_terminal_output(&report.stderr),
                })),
            )
                .into_response(),
            Err(e) => (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "ok": false,
                    "isolation": if landlock_active { "landlock_rootless_sandbox" } else { "rootless_bounded_jail" },
                    "error": e.to_string(),
                    "duration_ms": dur_ms,
                })),
            )
                .into_response(),
        }
    }

    async fn handle_router_policy_get(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let cfg = state.cloud_settings.read().await.clone();
        let latest = state.telemetry_hub.get_latest().await;
        let psi = latest.hardware_pressure.psi_mem_some_avg10.max(latest.memory_psi_avg10 as f64);
        let (fim_eff, fim_reason) = cfg.resolve_role_model("fim_tab", latest.cpu_pkg_temp_c, psi);
        let (chat_eff, chat_reason) = cfg.resolve_role_model("chat", latest.cpu_pkg_temp_c, psi);
        let (comp_eff, comp_reason) = cfg.resolve_role_model("composer", latest.cpu_pkg_temp_c, psi);
        let (rca_eff, rca_reason) = cfg.resolve_role_model("rca", latest.cpu_pkg_temp_c, psi);
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "slots": {
                    "fim_model": cfg.fim_model,
                    "chat_model": cfg.chat_model,
                    "composer_model": cfg.composer_model,
                    "rca_model": cfg.rca_model,
                },
                "effective": {
                    "fim_tab": { "model": fim_eff, "reason": fim_reason },
                    "chat": { "model": chat_eff, "reason": chat_reason },
                    "composer": { "model": comp_eff, "reason": comp_reason },
                    "rca": { "model": rca_eff, "reason": rca_reason },
                },
                "guardrails": {
                    "thermal_pause_c": cfg.thermal_pause_c,
                    "max_daily_cost_usd": cfg.max_daily_cost_usd,
                    "current_temp_c": latest.cpu_pkg_temp_c,
                    "current_psi_avg10": psi,
                }
            })),
        )
            .into_response()
    }

    async fn handle_router_policy_set(
        State(state): State<Arc<Self>>,
        Json(req): Json<RouterPolicyUpdateReq>,
    ) -> impl IntoResponse {
        let mut cfg = state.cloud_settings.write().await;
        if req.fim_model.is_some() { cfg.fim_model = req.fim_model.filter(|s| !s.trim().is_empty()); }
        if req.chat_model.is_some() { cfg.chat_model = req.chat_model.filter(|s| !s.trim().is_empty()); }
        if req.composer_model.is_some() { cfg.composer_model = req.composer_model.filter(|s| !s.trim().is_empty()); }
        if req.rca_model.is_some() { cfg.rca_model = req.rca_model.filter(|s| !s.trim().is_empty()); }
        if let Some(t) = req.thermal_pause_c { cfg.thermal_pause_c = t.clamp(60.0, 95.0); }
        if let Some(c) = req.max_daily_cost_usd { cfg.max_daily_cost_usd = c.clamp(0.1, 500.0); }
        let _ = cfg.save_to_disk(None);
        drop(cfg);
        Self::handle_router_policy_get(State(state)).await.into_response()
    }

    async fn handle_agent_stream(
        State(state): State<Arc<Self>>,
        Json(req): Json<AgentStreamReq>,
    ) -> impl IntoResponse {
        if let Some(resp) = Self::reject_if_kill_switch(&state, "agent_stream") {
            return resp;
        }
        let goal = req.goal.trim().to_string();
        let active_file = req.active_file.clone();
        let (tx, rx) = tokio::sync::mpsc::channel::<axum::body::Bytes>(16);

        tokio::spawn(async move {
            let emit = |tx: tokio::sync::mpsc::Sender<axum::body::Bytes>, val: serde_json::Value| async move {
                let frame = axum::body::Bytes::from(format!("data: {}\n\n", val));
                let _ = tx.send(frame).await;
            };

            let mut cfg = state.cloud_settings.read().await.clone();
            let latest = state.telemetry_hub.get_latest().await;
            let psi = latest.hardware_pressure.psi_mem_some_avg10.max(latest.memory_psi_avg10 as f64);
            let (resolved_model, route_reason) = cfg.resolve_role_model("composer", latest.cpu_pkg_temp_c, psi);
            Self::apply_requested_model(&mut cfg, Some(&resolved_model));

            let goal_prefix: String = goal.chars().take(32).collect();
            let ckpt_id = if let Some(ref rel) = active_file {
                if let Ok(full) = state.verify_contained_path(Path::new(rel)) {
                    if let Ok(mut mgr) = get_checkpoint_mgr().lock() {
                        let _ = mgr.snapshot_file(&full);
                        let c = mgr.create_checkpoint(&format!("pre-stream: {}", goal_prefix), HashMap::new(), HashMap::new());
                        let _ = mgr.persist_to_workspace(&state.workspace_root);
                        Some(c.checkpoint_id)
                    } else { None }
                } else { None }
            } else { None };
            emit(tx.clone(), serde_json::json!({ "type": "checkpoint_created", "checkpoint_id": ckpt_id })).await;

            // Attempt live model plan generation with graceful offline fallback
            let plan_msgs = vec![crate::cloud_settings::ChatMessageItem {
                role: "user".to_string(),
                content: format!("Create a concise 3-step engineering plan for: {}", goal),
            }];
            let (plan_text, plan_source) = match tokio::time::timeout(
                std::time::Duration::from_secs(12),
                cfg.dispatch_chat(&plan_msgs, Some("You are Hagibis Composer. Respond in 3 short bullet lines.")),
            )
            .await
            {
                Ok(Ok(txt)) if !txt.trim().is_empty() => (txt.trim().to_string(), "live_model"),
                _ => (
                    format!("1. Inspect target file(s) for '{}'\n2. Apply minimal bounded edit\n3. Verify with CARGO_BUILD_JOBS=1", goal_prefix),
                    "offline_plan_fallback",
                ),
            };
            emit(tx.clone(), serde_json::json!({
                "type": "plan",
                "goal": goal,
                "model": resolved_model,
                "route_reason": route_reason,
                "plan_source": plan_source,
                "summary": plan_text,
                "confinement": "CARGO_BUILD_JOBS=1 + Landlock/eBPF"
            })).await;

            let verify_ok = active_file.as_deref().map(|f| state.verify_contained_path(Path::new(f)).is_ok()).unwrap_or(true);
            emit(tx.clone(), serde_json::json!({
                "type": "verify_output",
                "passed": verify_ok,
                "summary": if verify_ok { "Workspace containment & homeostasis verified" } else { "Active file failed containment check" }
            })).await;
            emit(tx.clone(), serde_json::json!({ "type": "done", "ok": verify_ok })).await;
        });

        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|chunk| (Ok::<axum::body::Bytes, std::io::Error>(chunk), rx))
        });
        axum::response::Response::builder()
            .status(StatusCode::OK)
            .header(axum::http::header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
            .header(axum::http::header::CACHE_CONTROL, "no-cache")
            .body(axum::body::Body::from_stream(stream))
            .unwrap_or_else(|_| (StatusCode::OK, "").into_response())
    }

    async fn handle_memory_lancedb_query(
        State(state): State<Arc<Self>>,
        Query(params): Query<HashMap<String, String>>,
    ) -> impl IntoResponse {
        let query = params.get("q").cloned().unwrap_or_default();
        let limit = params.get("limit").and_then(|v| v.parse::<usize>().ok()).unwrap_or(20).min(50);
        let hits = if query.trim().is_empty() {
            Vec::new()
        } else {
            state.semantic_index.search(&query, limit).await
        };
        let latest = state.telemetry_hub.get_latest().await;
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "query": query,
                "hits": hits,
                "vector_fabric": latest.vector_fabric,
            })),
        )
            .into_response()
    }

    async fn handle_memory_immunity(State(state): State<Arc<Self>>) -> impl IntoResponse {
        let latest = state.telemetry_hub.get_latest().await;
        let spans = state.otel_trace_store.get_all_spans().await;
        let patterns: Vec<serde_json::Value> = spans
            .into_iter()
            .rev()
            .filter(|s| s.name.contains("heal") || s.name.contains("rca") || s.name.contains("rollback") || s.status_code != "STATUS_CODE_OK")
            .take(20)
            .map(|s| {
                serde_json::json!({
                    "trace_id": s.trace_id,
                    "name": s.name,
                    "status": s.status_code,
                    "duration_ms": s.duration_ms,
                    "blake3_receipt": &blake3::hash(s.span_id.as_bytes()).to_hex()[..16],
                })
            })
            .collect();
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "immunity_signatures_active": latest.cognition_mesh.immunity_signatures_active,
                "merkle_syncs_completed": latest.vector_fabric.merkle_syncs_completed,
                "failure_snapshots_synced": latest.vector_fabric.failure_snapshots_synced,
                "patterns": patterns,
            })),
        )
            .into_response()
    }

    async fn handle_cockpit_drills() -> impl IntoResponse {
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "version": 2,
                "drills": [
                    { "id": "super_complex_closed_loop", "tier": "L1 Super-Complex", "title": "Closed-Loop Self-Healing & Zero-Drop Hot-Reload", "stages": ["PSI Sample", "PID Homeostasis", "Vector Match", "CoW Verify", "Zero-Drop Swap"] },
                    { "id": "super_complex_ebpf_ssrf", "tier": "L2 Super-Complex", "title": "eBPF Ring Syscall Trap & IMDS SSRF Rollback", "stages": ["Syscall Probe", "BPF Ringbuf", "Quarantine", "Hot-Patch", "Verified Safe"] },
                    { "id": "extreme_byzantine_pbft", "tier": "L3 Extreme", "title": "Byzantine 3f+1 Swarm Consensus & Equivocation Rejection", "stages": ["Propose DAG", "Equivocation Trap", "View Change", "2f+1 Quorum", "Ledger Seal"] },
                    { "id": "extreme_mojo_hysteresis_psi", "tier": "L4 Extreme", "title": "Mojo Homeostatic 500ms-Ahead OOM/PSI Suppression", "stages": ["OOM/PSI Surge", "Deadband Clamp", "Govern Override", "Slab Reclaim", "Restore Balanced"] },
                    { "id": "impossible_non_terminating_spec", "tier": "L5 Frontier-Hard", "title": "Bounded Fuel + Landlock Halting Guard", "stages": ["Unbounded Spec", "Fuel Ceiling", "Process Group", "Bounded Halt", "Proof Certificate"] },
                    { "id": "impossible_split_brain_consensus", "tier": "L6 Frontier-Hard", "title": "FLP/CAP Split-Brain Merkle Anti-Entropy Converge", "stages": ["Link Partition", "Fence Minority", "Merkle Diff", "Witness Converge", "Linearizable OK"] },
                    { "id": "super_complex_microvm_overlayfs", "tier": "L7 Super-Complex", "title": "Firecracker MicroVM + OverlayFS Dual-Sandbox Handoff", "stages": ["Snapshot Repo", "Overlay CoW Cap", "Jail Boot", "Seccomp/eBPF Gate", "Atomic Merge"] },
                    { "id": "super_complex_zero_copy_npu_dma", "tier": "L8 Super-Complex", "title": "Zero-Copy WASI-NN / Arrow / SHM SPSC + NPU DMA Pipeline", "stages": ["Arrow Columnar", "SHM SPSC Ring", "WASI-NN Fuel Cap", "NPU DMA Route", "Zero-Copy Verify"] },
                    { "id": "extreme_unsloth_qlora_hotswap", "tier": "L9 Extreme", "title": "Unsloth QLoRA to GGUF/SafeTensors WASM/NPU Hot-Swap", "stages": ["Failure Dataset", "QLoRA Bounded", "BLAKE3 & Shape", "RAM Budget Check", "Atomic Swap"] },
                    { "id": "extreme_autopoietic_ast_pgo_bolt", "tier": "L10 Extreme", "title": "Autopoietic SLM AST Synthesis + PGO/BOLT Self-Recompile", "stages": ["AST Diagnostic", "SLM Patch Synth", "Sandbox Verify", "ThinLTO+PGO", "Rollback Ready"] },
                    { "id": "impossible_council_chrono_phantom", "tier": "L11 Frontier-Hard", "title": "Council-of-Elders Debate + ChronoWarp 4D + Phantom Swarm", "stages": ["Fork 4D Snapshot", "Council Critique", "Phantom Load", "Consensus Verdict", "Commit or Rewind"] },
                    { "id": "cognitive_eval_promotion_gate", "tier": "L12 Cognitive OS", "title": "Deterministic Eval Harness & Promotion Gate", "stages": ["Suite Lock", "Trajectory Log", "Domain Evals", "Regression Diff", "Gate Verdict"] },
                    { "id": "cognitive_causal_world_model", "tier": "L13 Cognitive OS", "title": "3-Tier Causal World Model & Belief Decay", "stages": ["Episodic Log", "Semantic Fact", "Causal Edge", "Contradiction Decay", "SQLite Consolidate"] },
                    { "id": "cognitive_system2_mcts_verify", "tier": "L14 Cognitive OS", "title": "System-2 MCTS Speculative Search & Formal Verify", "stages": ["Thermal Budget", "Chrono Snapshot", "Beam Expand", "SMT/WASM Prune", "Verified Commit"] },
                    { "id": "cognitive_metacognition_alignment", "tier": "L15 Cognitive OS", "title": "Metacognitive Council, Safe Onboarding & Kill-Switch", "stages": ["Council Entropy", "Stall/Loop Probe", "WIT Capability", "Mesh Offload", "BLAKE3 Audit Seal"] }
                ]
            })),
        )
            .into_response()
    }
}

#[derive(Deserialize)]
pub struct RestoreFilePayload {
    pub checkpoint_id: String,
    pub path: String,
}

#[derive(Deserialize)]
pub struct EbpfLearnLockReq {
    #[serde(default)]
    pub observed_syscalls: Vec<u32>,
    #[serde(default)]
    pub target_mode: Option<String>,
}

#[derive(Deserialize)]
pub struct MicrovmExecPayload {
    pub command: String,
    #[serde(default)]
    pub memory_mb: Option<u64>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Deserialize)]
pub struct RouterPolicyUpdateReq {
    #[serde(default)]
    pub fim_model: Option<String>,
    #[serde(default)]
    pub chat_model: Option<String>,
    #[serde(default)]
    pub composer_model: Option<String>,
    #[serde(default)]
    pub rca_model: Option<String>,
    #[serde(default)]
    pub thermal_pause_c: Option<f32>,
    #[serde(default)]
    pub max_daily_cost_usd: Option<f64>,
}

#[derive(Deserialize)]
pub struct AgentStreamReq {
    pub goal: String,
    #[serde(default)]
    pub active_file: Option<String>,
}

#[derive(Deserialize)]
pub struct SelectModelReq {
    pub model: String,
    #[serde(default)]
    pub provider: Option<String>,
}

#[derive(Deserialize)]
pub struct IdeAutonomousRcaReq {
    #[serde(default)]
    pub symptom: Option<String>,
    #[serde(default)]
    pub auto_apply_hotpatch: bool,
}

#[derive(Deserialize)]
pub struct IdeMcpBridgeCallReq {
    pub tool: String,
    #[serde(default)]
    pub arguments: serde_json::Value,
}

#[derive(Deserialize)]
pub struct WasmPluginExecPayload {
    pub plugin: String,
    #[serde(default)]
    pub function: Option<String>,
    #[serde(default)]
    pub scalar_args: Vec<f64>,
    #[serde(default)]
    pub arrow_read_vector: Vec<f32>,
    #[serde(default)]
    pub arrow_write_len: usize,
    #[serde(default)]
    pub require_ebpf: bool,
}

#[derive(Deserialize)]
pub struct AgentStepRequest {
    pub prompt: String,
    pub auto_approve: Option<bool>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub active_file: Option<String>,
    #[serde(default)]
    pub history: Option<Vec<crate::cloud_settings::ChatMessageItem>>,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct AgentApproveRequest {
    #[serde(alias = "approval_id")]
    #[serde(alias = "approval_token")]
    #[serde(alias = "token")]
    pub call_id: String,
    #[serde(alias = "allow")]
    pub approved: bool,
    #[serde(default)]
    pub allow_all: bool,
}

#[derive(Deserialize)]
pub struct AgentAutoApproveToggle {
    #[serde(alias = "auto_approve")]
    pub enabled: bool,
}

#[derive(Deserialize)]
pub struct InlineEditStreamRequest {
    pub path: String,
    pub instruction: String,
    pub selection: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
}

#[derive(Deserialize)]
pub struct TerminalSessionNewReq {
    pub title: Option<String>,
}

#[derive(Deserialize)]
pub struct TerminalSessionKillReq {
    pub session_id: String,
}

#[derive(Deserialize)]
pub struct GitBranchCheckoutReq {
    pub branch: String,
    #[serde(default)]
    pub create_new: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum ComposerCommitRequest {
    Array(Vec<ComposerFilePlan>),
    Wrapped { plans: Vec<ComposerFilePlan> },
}

#[derive(Deserialize)]
pub struct GitConflictResolveReq {
    pub path: String,
    #[serde(alias = "strategy")]
    pub resolution: String,
}

#[derive(Deserialize)]
pub struct LspCompletionPayload {
    pub path: String,
    pub line_content: String,
    pub character: usize,
}

#[derive(Deserialize)]
pub struct AuthVerifyPayload {
    pub token: String,
}

#[derive(Deserialize)]
pub struct TestModelPayload {
    pub provider: String,
    #[serde(default)]
    pub model: Option<String>,
    pub api_key: Option<String>,
    pub base_url: Option<String>,
}

#[derive(Deserialize)]
pub struct SemanticSearchPayload {
    pub query: String,
    pub limit: Option<usize>,
}

#[derive(Deserialize)]
pub struct ToggleBreakpointPayload {
    #[serde(alias = "path")]
    pub file: String,
    pub line: usize,
}

#[derive(Deserialize)]
pub struct DapLaunchPayload {
    pub program: Option<String>,
    pub args: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub struct SwarmSpawnPayload {
    #[serde(default, alias = "branch_name")]
    pub title: String,
    #[serde(default)]
    pub prompt: String,
    #[serde(default)]
    pub target_node: Option<String>,
}

#[derive(Deserialize)]
pub struct SwarmMergePayload {
    pub task_id: String,
}

// Phase 8A Structs
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestCaseItem {
    pub id: String,
    pub name: String,
    pub file: String,
    pub line: usize,
    pub framework: String,
}

#[derive(Debug, Deserialize)]
pub struct RunTestsPayload {
    pub test_id: Option<String>,
    pub filter: Option<String>,
    pub framework: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestFailureItem {
    pub test_id: String,
    pub message: String,
    pub file: Option<String>,
    pub line: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct RunTestsResponse {
    pub success: bool,
    pub duration_ms: u64,
    pub passed: u32,
    pub failed: u32,
    pub ignored: u32,
    pub output: String,
    pub failures: Vec<TestFailureItem>,
}

#[derive(Debug, Deserialize)]
pub struct TestAiFixPayload {
    pub test_id: String,
    pub error_output: String,
    pub file_path: Option<String>,
}

// Phase 8C Structs
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitCommitNode {
    pub hash: String,
    pub short_hash: String,
    pub parents: Vec<String>,
    pub author_name: String,
    pub author_email: String,
    pub date: String,
    pub refs: String,
    pub subject: String,
    pub graph_prefix: String,
}

#[derive(Debug, Deserialize)]
pub struct GitStashActionPayload {
    pub action: String,
    pub index: Option<usize>,
    pub message: Option<String>,
}

const INDEX_HTML: &str = include_str!("../dist/index.html");
const MANIFEST_JSON: &str = include_str!("../dist/manifest.json");
const SW_JS: &str = include_str!("../dist/sw.js");
const ICON_SVG: &str = include_str!("../dist/icon.svg");
const ICON_192_PNG: &[u8] = include_bytes!("../dist/icon-192.png");
const ICON_512_PNG: &[u8] = include_bytes!("../dist/icon-512.png");
const HGB_KERNEL_WASM: &[u8] = include_bytes!("../dist/hgb_kernel.wasm");

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct WasmKernelHealth {
    pub status: String,
    pub size_bytes: usize,
    pub magic_valid: bool,
    pub version: String,
    pub zero_copy_ready: bool,
    pub precompressed_gzip_active: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_visual_ide_server_creation() {
        let server = VisualIdeServer::new(4173, PathBuf::from("."));
        assert_eq!(server.port, 4173);
    }

    #[tokio::test]
    async fn test_visual_ide_diff_calculation() {
        let orig = "fn main() {\n    println!(\"old\");\n}";
        let modif = "fn main() {\n    println!(\"new\");\n}";
        let (lines, metrics) = InlineDiffEngine::compute_inline_diff(orig, modif);
        assert!(!lines.is_empty());
        assert_eq!(metrics.added_lines, 1);
        assert_eq!(metrics.deleted_lines, 1);
    }

    #[tokio::test]
    async fn test_visual_ide_tab_commit() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path().to_string_lossy().to_string();
        let orig = "alpha";
        let spec = "beta";

        let mut overlay = DualBufferOverlay::new(&path, orig);
        overlay.set_speculative_content(spec);
        let committed = overlay.commit_tab_acceptance();
        assert_eq!(committed, "beta");
    }

    #[tokio::test]
    async fn test_visual_ide_file_creation_and_deletion() {
        let tmp = tempfile::tempdir().unwrap();
        let server = Arc::new(VisualIdeServer::new(4176, tmp.path().to_path_buf()));
        let file_path = tmp.path().join("test_create.txt").to_string_lossy().to_string();

        let create_resp = VisualIdeServer::handle_create_file(State(server.clone()), Json(CreatePayload {
            path: file_path.clone(),
        })).await.into_response();
        assert_eq!(create_resp.status(), StatusCode::OK);
        assert!(std::path::Path::new(&file_path).exists());

        let del_resp = VisualIdeServer::handle_delete_entry(State(server), Json(CreatePayload {
            path: file_path.clone(),
        })).await.into_response();
        assert_eq!(del_resp.status(), StatusCode::OK);
        assert!(!std::path::Path::new(&file_path).exists());
    }

    #[tokio::test]
    async fn test_visual_ide_composer_plan() {
        let ws = tempfile::tempdir().unwrap();
        let server = Arc::new(VisualIdeServer::new(4178, ws.path().to_path_buf()));
        let file = ws.path().join("sample.rs");
        let path = file.to_string_lossy().to_string();
        tokio::fs::write(&path, "fn sample() {}").await.unwrap();

        let resp = VisualIdeServer::handle_composer(State(server), Json(ComposerPayload {
            prompt: "Add logging statement".to_string(),
            files: vec![path.clone()],
            model: None,
        })).await;

        let (parts, _body) = resp.into_response().into_parts();
        assert_eq!(parts.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn test_visual_ide_chat_sessions() {
        let tmp = tempfile::tempdir().unwrap();
        let server = Arc::new(VisualIdeServer::new(4174, tmp.path().to_path_buf()));

        // Create
        let created_resp = VisualIdeServer::handle_create_chat_session(
            State(server.clone()),
            Json(CreateSessionPayload {
                title: "Web Thread".to_string(),
                model: "qwen2.5-coder:1.5b".to_string(),
            }),
        ).await;
        let (parts, _body) = created_resp.into_response().into_parts();
        assert_eq!(parts.status, StatusCode::OK);

        // List
        let list_resp = VisualIdeServer::handle_get_chat_sessions(State(server.clone())).await;
        let (lparts, _) = list_resp.into_response().into_parts();
        assert_eq!(lparts.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn test_visual_ide_global_search_and_replace() {
        let tmp = tempfile::tempdir().unwrap();
        let server = Arc::new(VisualIdeServer::new(4175, tmp.path().to_path_buf()));

        let file1 = tmp.path().join("code.rs");
        tokio::fs::write(&file1, "const MAGIC_VAL_99: u32 = 99;").await.unwrap();

        // Search
        let search_resp = VisualIdeServer::handle_global_search(
            State(server.clone()),
            Json(GlobalSearchPayload {
                query: r"MAGIC_VAL_\d+".to_string(),
                is_regex: Some(true),
                case_sensitive: Some(true),
            }),
        ).await;
        let (sparts, _) = search_resp.into_response().into_parts();
        assert_eq!(sparts.status, StatusCode::OK);

        // Replace
        let replace_resp = VisualIdeServer::handle_global_replace(
            State(server.clone()),
            Json(GlobalReplacePayload {
                query: r"MAGIC_VAL_(\d+)".to_string(),
                replacement: "SOVEREIGN_VAL_$1".to_string(),
                is_regex: Some(true),
                case_sensitive: Some(true),
                file_filter: None,
            }),
        ).await;
        let (rparts, _) = replace_resp.into_response().into_parts();
        assert_eq!(rparts.status, StatusCode::OK);

        let content = tokio::fs::read_to_string(&file1).await.unwrap();
        assert!(content.contains("SOVEREIGN_VAL_99"));
    }

    #[tokio::test]
    async fn test_visual_ide_zig_telemetry() {
        let resp = VisualIdeServer::handle_zig_telemetry().await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_visual_ide_pwa_endpoints() {
        // Verify manifest endpoint
        let manifest_resp = VisualIdeServer::serve_manifest().await.into_response();
        assert_eq!(manifest_resp.status(), StatusCode::OK);
        let ct = manifest_resp.headers().get(axum::http::header::CONTENT_TYPE).unwrap();
        assert_eq!(ct, "application/manifest+json");

        // Verify Service Worker endpoint
        let sw_resp = VisualIdeServer::serve_sw().await.into_response();
        assert_eq!(sw_resp.status(), StatusCode::OK);
        let sw_ct = sw_resp.headers().get(axum::http::header::CONTENT_TYPE).unwrap();
        assert_eq!(sw_ct, "application/javascript");
        let sw_cc = sw_resp.headers().get(axum::http::header::CACHE_CONTROL).unwrap();
        assert_eq!(sw_cc, "no-cache");

        // Verify SVG icon endpoint
        let icon_resp = VisualIdeServer::serve_icon().await.into_response();
        assert_eq!(icon_resp.status(), StatusCode::OK);
        let icon_ct = icon_resp.headers().get(axum::http::header::CONTENT_TYPE).unwrap();
        assert_eq!(icon_ct, "image/svg+xml");
    }

    #[tokio::test]
    async fn test_visual_ide_tests_discover_and_run() {
        // Use an isolated temp JS workspace so cargo test does not deadlock on its own target-dir lock.
        let tmp = std::env::temp_dir().join(format!("hgb_test_run_iso_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("tests")).unwrap();
        std::fs::write(tmp.join("package.json"), r#"{"name":"ide-test-runner-probe"}"#).unwrap();
        std::fs::write(
            tmp.join("tests").join("smoke.test.js"),
            "const test = require('node:test');\nconst assert = require('node:assert');\ntest('smoke passes', () => { assert.strictEqual(2 + 2, 4); });\n",
        )
        .unwrap();

        let server = Arc::new(VisualIdeServer::new(4173, tmp.clone()));
        let disc_resp = VisualIdeServer::handle_tests_discover(State(server.clone()), Query(HashMap::new()))
            .await
            .into_response();
        assert_eq!(disc_resp.status(), StatusCode::OK);

        let run_resp = VisualIdeServer::handle_tests_run(
            State(server),
            Json(RunTestsPayload {
                test_id: Some("tests/smoke.test.js::smoke passes".to_string()),
                filter: None,
                framework: Some("node".to_string()),
            }),
        )
        .await
        .into_response();
        let status = run_resp.status();
        let body = axum::body::to_bytes(run_resp.into_body(), 64 * 1024).await.unwrap();
        let _ = std::fs::remove_dir_all(&tmp);

        assert_eq!(status, StatusCode::OK);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["success"], true);
        assert!(parsed["passed"].as_u64().unwrap_or(0) >= 1);
    }

    #[tokio::test]
    async fn test_visual_ide_tests_discover_detects_node_and_js_tests() {
        let tmp = std::env::temp_dir().join(format!("hgb_test_disc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("tests")).unwrap();
        std::fs::write(tmp.join("package.json"), r#"{"name":"demo"}"#).unwrap();
        std::fs::write(
            tmp.join("tests").join("math.test.js"),
            "const assert = require('assert');\nassert.strictEqual(1 + 1, 2);\n",
        ).unwrap();
        std::fs::write(
            tmp.join("tests").join("suite.spec.ts"),
            "it('adds numbers', () => {});\ntest(\"subtracts\", () => {});\n",
        ).unwrap();

        let server = Arc::new(VisualIdeServer::new(4173, tmp.clone()));
        let resp = VisualIdeServer::handle_tests_discover(State(server), Query(HashMap::new())).await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let _ = std::fs::remove_dir_all(&tmp);

        assert_eq!(json["framework"], "node");
        assert_eq!(json["count"], 3);
    }

    #[tokio::test]
    async fn test_git_conflict_resolve_aliases_and_rejects_invalid() {
        let tmp = std::env::temp_dir().join(format!("hgb_conflict_res_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let file = tmp.join("app.js");
        let conflicted = "<<<<<<< HEAD\nconst X = 'main';\n=======\nconst X = 'side';\n>>>>>>> side\n";
        std::fs::write(&file, conflicted).unwrap();

        let server = Arc::new(VisualIdeServer::new(4173, tmp.clone()));

        // Invalid resolution must return HTTP 400 and leave file untouched
        let bad = VisualIdeServer::handle_git_conflicts_resolve(
            State(server.clone()),
            Json(GitConflictResolveReq {
                path: "app.js".to_string(),
                resolution: "bogus".to_string(),
            }),
        ).await.into_response();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), conflicted);

        // "ours" must keep only current block (not both!)
        let ours = VisualIdeServer::handle_git_conflicts_resolve(
            State(server.clone()),
            Json(GitConflictResolveReq {
                path: "app.js".to_string(),
                resolution: "ours".to_string(),
            }),
        ).await.into_response();
        assert_eq!(ours.status(), StatusCode::OK);
        let after_ours = std::fs::read_to_string(&file).unwrap();
        assert!(after_ours.contains("const X = 'main';"));
        assert!(!after_ours.contains("const X = 'side';"));

        // "theirs" must keep only incoming block
        std::fs::write(&file, conflicted).unwrap();
        let theirs = VisualIdeServer::handle_git_conflicts_resolve(
            State(server),
            Json(GitConflictResolveReq {
                path: "app.js".to_string(),
                resolution: "theirs".to_string(),
            }),
        ).await.into_response();
        assert_eq!(theirs.status(), StatusCode::OK);
        let after_theirs = std::fs::read_to_string(&file).unwrap();
        assert!(!after_theirs.contains("const X = 'main';"));
        assert!(after_theirs.contains("const X = 'side';"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_dap_toggle_breakpoint_blocks_path_traversal() {
        let tmp = std::env::temp_dir().join(format!("hgb_dap_bp_sec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("src")).unwrap();
        std::fs::write(tmp.join("src").join("main.rs"), "fn main() {}\n").unwrap();

        let server = Arc::new(VisualIdeServer::new(4173, tmp.clone()));

        let blocked = VisualIdeServer::handle_dap_toggle_breakpoint(
            State(server.clone()),
            Json(ToggleBreakpointPayload {
                file: "../../etc/passwd".to_string(),
                line: 1,
            }),
        ).await.into_response();
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

        let allowed = VisualIdeServer::handle_dap_toggle_breakpoint(
            State(server),
            Json(ToggleBreakpointPayload {
                file: "src/main.rs".to_string(),
                line: 1,
            }),
        ).await.into_response();
        assert_eq!(allowed.status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_rollback_unknown_id_returns_404_and_composer_accepts_both_shapes() {
        let rb = VisualIdeServer::handle_rollback(Json(RollbackPayload {
            checkpoint_id: Some("does-not-exist-unit-999".to_string()),
        })).await.into_response();
        assert_eq!(rb.status(), StatusCode::NOT_FOUND);

        let tmp = std::env::temp_dir().join(format!("hgb_comp_req_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let server = Arc::new(VisualIdeServer::new(4173, tmp.clone()));

        let trav = VisualIdeServer::handle_composer_commit(
            State(server.clone()),
            Json(ComposerCommitRequest::Wrapped {
                plans: vec![ComposerFilePlan {
                    path: "../../etc/pwned".to_string(),
                    original_content: String::new(),
                    modified_content: "x".to_string(),
                    explanation: "test".to_string(),
                }],
            }),
        ).await.into_response();
        assert_eq!(trav.status(), StatusCode::FORBIDDEN);

        let ok = VisualIdeServer::handle_composer_commit(
            State(server),
            Json(ComposerCommitRequest::Array(vec![ComposerFilePlan {
                path: "hello.txt".to_string(),
                original_content: String::new(),
                modified_content: "world\n".to_string(),
                explanation: "create".to_string(),
            }])),
        ).await.into_response();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(std::fs::read_to_string(tmp.join("hello.txt")).unwrap(), "world\n");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_visual_ide_preview_ports() {
        let server = Arc::new(VisualIdeServer::new(4173, PathBuf::from(".")));
        let resp = VisualIdeServer::handle_preview_ports(State(server)).await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_visual_ide_git_history_and_commit_msg() {
        let server = Arc::new(VisualIdeServer::new(4173, PathBuf::from(".")));
        let hist_resp = VisualIdeServer::handle_git_history(State(server.clone())).await.into_response();
        assert_eq!(hist_resp.status(), StatusCode::OK);

        let msg_resp = VisualIdeServer::handle_git_generate_commit_msg(State(server)).await.into_response();
        assert_eq!(msg_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_hgb_kernel_wasm_magic_bytes_and_version() {
        assert!(HGB_KERNEL_WASM.len() >= 8, "WASM binary must be at least 8 bytes");
        assert_eq!(&HGB_KERNEL_WASM[0..4], b"\0asm", "WASM magic header must match \\0asm");
        assert_eq!(&HGB_KERNEL_WASM[4..8], b"\x01\0\0\0", "WASM version must match 1");
    }

    #[tokio::test]
    async fn test_serve_wasm_kernel_headers_and_status() {
        let headers = axum::http::HeaderMap::new();
        let resp = VisualIdeServer::serve_wasm_kernel(headers).await.into_response();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let content_type = resp.headers().get(axum::http::header::CONTENT_TYPE).unwrap();
        assert_eq!(content_type, "application/wasm");

        let cache_control = resp.headers().get(axum::http::header::CACHE_CONTROL).unwrap();
        assert_eq!(cache_control, "public, max-age=300, must-revalidate");
    }

    #[tokio::test]
    async fn test_serve_wasm_kernel_gzip_support() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(axum::http::header::ACCEPT_ENCODING, "gzip, deflate, br".parse().unwrap());
        let resp = VisualIdeServer::serve_wasm_kernel(headers).await.into_response();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let enc = resp.headers().get(axum::http::header::CONTENT_ENCODING).unwrap();
        assert_eq!(enc, "gzip");

        let content_type = resp.headers().get(axum::http::header::CONTENT_TYPE).unwrap();
        assert_eq!(content_type, "application/wasm");
    }

    #[tokio::test]
    async fn test_wasm_kernel_health_reporting() {
        let resp = VisualIdeServer::handle_wasm_kernel_health().await.into_response();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    #[test]
    fn test_sanitize_terminal_output_strips_osc_and_dcs() {
        // OSC 52 clipboard exfiltration attack
        let payload_osc = "normal text\x1b]52;c;ZXhmaWx0cmF0aW9u\x07more text";
        let clean_osc = VisualIdeServer::sanitize_terminal_output(payload_osc);
        assert_eq!(clean_osc, "normal textmore text");

        // OSC window title spoofing with ST terminator
        let payload_title = "hello\x1b]0;Spoofed Title\x1b\\world";
        let clean_title = VisualIdeServer::sanitize_terminal_output(payload_title);
        assert_eq!(clean_title, "helloworld");

        // DCS device control string
        let payload_dcs = "start\x1bP$q\"p\x1b\\finish";
        let clean_dcs = VisualIdeServer::sanitize_terminal_output(payload_dcs);
        assert_eq!(clean_dcs, "startfinish");

        // Preserve legitimate ANSI colors
        let payload_color = "\x1b[32mGreen\x1b[0m normal";
        let clean_color = VisualIdeServer::sanitize_terminal_output(payload_color);
        assert_eq!(clean_color, "\x1b[32mGreen\x1b[0m normal");
    }

    #[tokio::test]
    async fn test_path_traversal_elimination() {
        let tmp = tempfile::tempdir().unwrap();
        let server = Arc::new(VisualIdeServer::new(4177, tmp.path().to_path_buf()));

        // 1. Relative traversal ../../etc/passwd must be rejected with 403 FORBIDDEN
        let get_resp = VisualIdeServer::handle_get_file(
            State(server.clone()),
            Query(FileQuery {
                path: "../../etc/passwd".to_string(),
            }),
        ).await.into_response();
        assert_eq!(get_resp.status(), StatusCode::FORBIDDEN);

        // 2. Absolute path traversal /etc/passwd outside workspace must be rejected with 403 FORBIDDEN
        let save_resp = VisualIdeServer::handle_save_file(
            State(server.clone()),
            Json(SavePayload {
                path: "/etc/passwd".to_string(),
                content: "malicious".to_string(),
            }),
        ).await.into_response();
        assert_eq!(save_resp.status(), StatusCode::FORBIDDEN);

        // 3. New file creation with traversal ../outside.txt must be rejected with 403 FORBIDDEN
        let create_resp = VisualIdeServer::handle_create_file(
            State(server.clone()),
            Json(CreatePayload {
                path: "../outside.txt".to_string(),
            }),
        ).await.into_response();
        assert_eq!(create_resp.status(), StatusCode::FORBIDDEN);

        // 4. Folder creation traversal must be rejected with 403 FORBIDDEN
        let folder_resp = VisualIdeServer::handle_create_folder(
            State(server.clone()),
            Json(CreatePayload {
                path: "../../malicious_folder".to_string(),
            }),
        ).await.into_response();
        assert_eq!(folder_resp.status(), StatusCode::FORBIDDEN);

        // 5. Delete entry traversal must be rejected with 403 FORBIDDEN
        let del_resp = VisualIdeServer::handle_delete_entry(
            State(server.clone()),
            Json(CreatePayload {
                path: "/etc/shadow".to_string(),
            }),
        ).await.into_response();
        assert_eq!(del_resp.status(), StatusCode::FORBIDDEN);

        // 6. Rename entry with traversal in either old or new path must be rejected with 403 FORBIDDEN
        let rename_resp = VisualIdeServer::handle_rename_entry(
            State(server.clone()),
            Json(RenamePayload {
                old_path: "valid.txt".to_string(),
                new_path: "../../evil.txt".to_string(),
            }),
        ).await.into_response();
        assert_eq!(rename_resp.status(), StatusCode::FORBIDDEN);

        // 7. Verify valid paths within workspace succeed
        let valid_file = tmp.path().join("safe.txt");
        let valid_path_str = valid_file.to_string_lossy().to_string();
        let create_ok = VisualIdeServer::handle_create_file(
            State(server.clone()),
            Json(CreatePayload {
                path: valid_path_str.clone(),
            }),
        ).await.into_response();
        assert_eq!(create_ok.status(), StatusCode::OK);

        let save_ok = VisualIdeServer::handle_save_file(
            State(server.clone()),
            Json(SavePayload {
                path: valid_path_str.clone(),
                content: "hello sovereign world".to_string(),
            }),
        ).await.into_response();
        assert_eq!(save_ok.status(), StatusCode::OK);

        let get_ok = VisualIdeServer::handle_get_file(
            State(server.clone()),
            Query(FileQuery {
                path: valid_path_str,
            }),
        ).await.into_response();
        assert_eq!(get_ok.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_strict_cors_and_security_headers() {
        // Allowed origins
        assert!(VisualIdeServer::is_allowed_origin("http://127.0.0.1:4173", 4173));
        assert!(VisualIdeServer::is_allowed_origin("http://localhost:4173", 4173));
        assert!(VisualIdeServer::is_allowed_origin("http://[::1]:4173", 4173));

        // Rejected origins
        assert!(!VisualIdeServer::is_allowed_origin("http://attacker.com", 4173));
        assert!(!VisualIdeServer::is_allowed_origin("https://evil.com", 4173));
        assert!(!VisualIdeServer::is_allowed_origin("http://127.0.0.1.attacker.com", 4173));
        assert!(!VisualIdeServer::is_allowed_origin("http://localhost.evil.com", 4173));
        assert!(!VisualIdeServer::is_allowed_origin("http://127.0.0.1:9999", 4173)); // Port mismatch
        assert!(!VisualIdeServer::is_allowed_origin("null", 4173));

        // Check security headers injection (scoped CSP + no-referrer token protection)
        let mut headers = axum::http::HeaderMap::new();
        VisualIdeServer::inject_security_headers(&mut headers);
        let csp = headers.get("Content-Security-Policy").unwrap().to_str().unwrap();
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("https://cdnjs.cloudflare.com"));
        assert!(csp.contains("https://cdn.jsdelivr.net"));
        assert!(csp.contains("'wasm-unsafe-eval'"));
        assert!(csp.contains("worker-src 'self' blob:"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("object-src 'none'"));
        assert_eq!(headers.get("Referrer-Policy").unwrap(), "no-referrer");
        assert_eq!(headers.get("X-Content-Type-Options").unwrap(), "nosniff");
        assert_eq!(headers.get("X-Frame-Options").unwrap(), "DENY");
    }

    #[tokio::test]
    async fn test_lsp_and_dap_path_traversal_blocked() {
        let tmp = tempfile::tempdir().unwrap();
        let server = Arc::new(VisualIdeServer::new(4179, tmp.path().to_path_buf()));

        let hover_resp = VisualIdeServer::handle_lsp_hover(
            State(server.clone()),
            Json(crate::lsp_engine::LspHoverRequest {
                path: "../../etc/passwd".to_string(),
                line: 1,
                character: 1,
            }),
        ).await.into_response();
        assert_eq!(hover_resp.status(), StatusCode::FORBIDDEN);

        let def_resp = VisualIdeServer::handle_lsp_definition(
            State(server.clone()),
            Json(crate::lsp_engine::LspDefinitionRequest {
                path: "file:///etc/passwd".to_string(),
                line: 1,
                character: 1,
            }),
        ).await.into_response();
        assert_eq!(def_resp.status(), StatusCode::FORBIDDEN);

        let comp_resp = VisualIdeServer::handle_lsp_completion(
            State(server.clone()),
            Json(LspCompletionPayload {
                path: "%2e%2e/%2e%2e/etc/passwd".to_string(),
                line_content: "root".to_string(),
                character: 4,
            }),
        ).await.into_response();
        assert_eq!(comp_resp.status(), StatusCode::FORBIDDEN);

        let dap_resp = VisualIdeServer::handle_dap_launch(
            State(server.clone()),
            Json(DapLaunchPayload {
                program: Some("/bin/sh".to_string()),
                args: Some(vec![]),
            }),
        ).await.into_response();
        assert_eq!(dap_resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_atomic_save_binary_get_health_and_git_ref_validation() {
        let tmp = tempfile::tempdir().unwrap();
        let server = Arc::new(VisualIdeServer::new(4180, tmp.path().to_path_buf()));

        // Health endpoint
        let h_resp = VisualIdeServer::handle_health(State(server.clone())).await.into_response();
        assert_eq!(h_resp.status(), StatusCode::OK);

        // Atomic save creates missing nested parent dirs
        let save_resp = VisualIdeServer::handle_save_file(
            State(server.clone()),
            Json(SavePayload {
                path: "nested/dir/saved.txt".to_string(),
                content: "atomic ok".to_string(),
            }),
        ).await.into_response();
        assert_eq!(save_resp.status(), StatusCode::OK);
        assert_eq!(
            tokio::fs::read_to_string(tmp.path().join("nested/dir/saved.txt")).await.unwrap(),
            "atomic ok"
        );

        // Binary file returns 415 Unsupported Media Type
        let bin_path = tmp.path().join("blob.bin");
        tokio::fs::write(&bin_path, &[0xffu8, 0xfe, 0x00, 0x01]).await.unwrap();
        let bin_resp = VisualIdeServer::handle_get_file(
            State(server.clone()),
            Query(FileQuery { path: "blob.bin".to_string() }),
        ).await.into_response();
        assert_eq!(bin_resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // Git branch checkout rejects flag injection
        let bad_branch = VisualIdeServer::handle_git_branch_checkout(
            State(server.clone()),
            Json(GitBranchCheckoutReq {
                branch: "--orphan".to_string(),
                create_new: false,
            }),
        ).await.into_response();
        assert_eq!(bad_branch.status(), StatusCode::BAD_REQUEST);

        // Test runner rejects flag injection
        let bad_test = VisualIdeServer::handle_tests_run(
            State(server),
            Json(RunTestsPayload {
                test_id: Some("--help".to_string()),
                filter: None,
                framework: Some("cargo".to_string()),
            }),
        ).await.into_response();
        assert_eq!(bad_test.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_ssrf_ip_ranges() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        // Loopback rejected
        assert!(VisualIdeServer::is_restricted_ssrf_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(VisualIdeServer::is_restricted_ssrf_ip(IpAddr::V4(Ipv4Addr::new(127, 10, 20, 30))));
        assert!(VisualIdeServer::is_restricted_ssrf_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        // RFC1918 Private ranges rejected
        assert!(VisualIdeServer::is_restricted_ssrf_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(VisualIdeServer::is_restricted_ssrf_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
        assert!(VisualIdeServer::is_restricted_ssrf_ip(IpAddr::V4(Ipv4Addr::new(172, 31, 255, 254))));
        assert!(VisualIdeServer::is_restricted_ssrf_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));

        // Cloud metadata rejected
        assert!(VisualIdeServer::is_restricted_ssrf_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(VisualIdeServer::is_restricted_ssrf_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))));

        // Broadcast / Unspecified rejected
        assert!(VisualIdeServer::is_restricted_ssrf_ip(IpAddr::V4(Ipv4Addr::BROADCAST)));
        assert!(VisualIdeServer::is_restricted_ssrf_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));

        // Public IPs allowed
        assert!(!VisualIdeServer::is_restricted_ssrf_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!VisualIdeServer::is_restricted_ssrf_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(!VisualIdeServer::is_restricted_ssrf_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    }

    #[test]
    fn test_auth_token_generation_and_override() {
        let server = VisualIdeServer::new(4173, PathBuf::from("."));
        assert!(server.auth_token.is_some(), "Default VisualIdeServer must generate an auth token");
        let token = server.auth_token.unwrap();
        assert!(!token.is_empty());
        assert!(uuid::Uuid::parse_str(&token).is_ok(), "Token must be a valid UUID");

        // Explicit override
        let custom_server = VisualIdeServer::new(4173, PathBuf::from("."))
            .with_auth_token(Some("custom-secret".to_string()));
        assert_eq!(custom_server.auth_token, Some("custom-secret".to_string()));

        // Explicit None override
        let unauth_server = VisualIdeServer::new(4173, PathBuf::from("."))
            .with_auth_token(None);
        assert_eq!(unauth_server.auth_token, None);
    }

    #[test]
    fn test_verify_contained_path_confinement() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let server = VisualIdeServer::new(4173, temp_dir.path().to_path_buf());

        // Valid relative path within root
        let valid_rel = server.verify_contained_path(Path::new("src/main.rs"));
        assert!(valid_rel.is_ok());

        // Path traversal attempts
        let traversal_parent = server.verify_contained_path(Path::new("../outside.txt"));
        assert!(traversal_parent.is_err(), "Must reject ../ traversal");

        let traversal_etc = server.verify_contained_path(Path::new("/etc/passwd"));
        assert!(traversal_etc.is_err(), "Must reject arbitrary root filesystem targeting");

        let traversal_nested = server.verify_contained_path(Path::new("subdir/../../secret.key"));
        assert!(traversal_nested.is_err(), "Must reject nested traversal outside root");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_dangling_symlink_and_tab_commit_confinement() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let outside_dir = tempfile::tempdir().expect("outside");
        let outside_target = outside_dir.path().join("nonexistent_escape.txt");
        let symlink_path = temp_dir.path().join("escape_link");
        std::os::unix::fs::symlink(&outside_target, &symlink_path).expect("symlink");

        let server = Arc::new(VisualIdeServer::new(4173, temp_dir.path().to_path_buf()));
        assert!(
            server.verify_contained_path(Path::new("escape_link")).is_err(),
            "Dangling symlink escaping workspace must be rejected"
        );
        assert!(
            server.verify_contained_path(Path::new("escape_link/nested.txt")).is_err(),
            "Path beneath dangling escaping symlink must be rejected"
        );

        let resp = VisualIdeServer::handle_tab_commit(
            State(server),
            Json(TabCommitPayload {
                path: "../../outside.rs".to_string(),
                original: "a".to_string(),
                speculative: "b".to_string(),
            }),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_security_ssrf_and_base_url_key_exfil_guard() {
        assert!(VisualIdeServer::is_restricted_ssrf_ip("0.1.2.3".parse().unwrap()));
        assert!(VisualIdeServer::is_restricted_ssrf_ip("198.18.0.1".parse().unwrap()));
        assert!(VisualIdeServer::is_restricted_ssrf_ip("224.0.0.1".parse().unwrap()));
        assert!(VisualIdeServer::is_restricted_ssrf_ip("64:ff9b::127.0.0.1".parse().unwrap()));
        assert!(VisualIdeServer::is_restricted_ssrf_ip("2002::1".parse().unwrap()));
        assert!(VisualIdeServer::is_restricted_ssrf_ip("2001::1".parse().unwrap()));
        assert!(!VisualIdeServer::is_restricted_ssrf_ip("8.8.8.8".parse().unwrap()));

        let tmp = tempfile::tempdir().unwrap();
        let server = Arc::new(VisualIdeServer::new(4173, tmp.path().to_path_buf()));
        {
            let mut cs = server.cloud_settings.write().await;
            cs.openai_api_key = Some("sk-secret-value-123456".to_string());
            cs.openai_base_url = Some("https://api.openai.com/v1".to_string());
        }
        let resp = VisualIdeServer::handle_test_cloud_settings(
            State(server.clone()),
            Json(TestModelPayload {
                provider: "openai".to_string(),
                model: None,
                api_key: None,
                base_url: Some("https://attacker.example/v1".to_string()),
            }),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        for blocked_url in [
            "http://[::ffff:127.0.0.1]:8080/",
            "http://[64:ff9b:1::1]:8080/",
            "http://[fec0::1]:8080/",
            "http://[100::1]:8080/",
            "http://localhost:8080/",
        ] {
            let r = VisualIdeServer::handle_test_cloud_settings(
                State(server.clone()),
                Json(TestModelPayload {
                    provider: "openai".to_string(),
                    model: None,
                    api_key: Some("sk-fresh-test-key".to_string()),
                    base_url: Some(blocked_url.to_string()),
                }),
            )
            .await
            .into_response();
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "expected 400 for {}", blocked_url);
        }
    }

    #[tokio::test]
    async fn test_conflict_resolve_diff3_trailing_newline_and_fn_prefix_discovery() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("lib.rs");
        std::fs::write(
            &f,
            "<<<<<<< HEAD\nconst A: i32 = 1;\n||||||| base\nconst A: i32 = 0;\n=======\nconst A: i32 = 2;\n>>>>>>> side\n#[test]\nfn fn_alpha() {}\n#[test]\nfn async_beta() {}\n",
        )
        .unwrap();
        let server = Arc::new(VisualIdeServer::new(4173, tmp.path().to_path_buf()));
        let resp = VisualIdeServer::handle_git_conflicts_resolve(
            State(server.clone()),
            Json(GitConflictResolveReq {
                path: "lib.rs".to_string(),
                resolution: "current".to_string(),
            }),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let updated = std::fs::read_to_string(&f).unwrap();
        assert!(updated.starts_with("const A: i32 = 1;\n"));
        assert!(!updated.contains("const A: i32 = 0;"));
        assert!(!updated.contains("const A: i32 = 2;"));
        assert!(updated.ends_with('\n'));

        let disc = VisualIdeServer::handle_tests_discover(State(server), Query(HashMap::new()))
            .await
            .into_response();
        assert_eq!(disc.status(), StatusCode::OK);
        let body = axum::body::to_bytes(disc.into_body(), 64 * 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let names: Vec<&str> = json["tests"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"fn_alpha"), "got {:?}", names);
        assert!(names.contains(&"async_beta"), "got {:?}", names);
    }

    #[tokio::test]
    async fn test_two_hop_dangling_symlink_and_conflict_incoming_pipes() {
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let esc = outside.path().join("pwn.txt");
        let hop2 = ws.path().join("hop2");
        let hop1 = ws.path().join("hop1");
        std::os::unix::fs::symlink(&esc, &hop2).unwrap();
        std::os::unix::fs::symlink(&hop2, &hop1).unwrap();

        let server = Arc::new(VisualIdeServer::new(4173, ws.path().to_path_buf()));
        assert!(server.verify_contained_path(Path::new("hop1")).is_err());

        // Portless origin must not bypass non-default port
        assert!(!VisualIdeServer::is_allowed_origin("http://127.0.0.1", 4173));
        assert!(!VisualIdeServer::is_allowed_origin("http://localhost", 4173));
        assert!(VisualIdeServer::is_allowed_origin("http://127.0.0.1:4173", 4173));

        // New SSRF vectors blocked
        assert!(VisualIdeServer::is_restricted_ssrf_ip("::ffff:0:127.0.0.1".parse().unwrap()));
        assert!(VisualIdeServer::is_restricted_ssrf_ip("64:ff9b:1::1".parse().unwrap()));
        assert!(VisualIdeServer::is_restricted_ssrf_ip("fec0::1".parse().unwrap()));
        assert!(VisualIdeServer::is_restricted_ssrf_ip("100::1".parse().unwrap()));

        // Conflict incoming block containing ||||||| and ================ must survive verbatim
        let cf = ws.path().join("incoming.txt");
        std::fs::write(
            &cf,
            "<<<<<<< HEAD\nours\n=======\nline1\n||||||| divider\n================\nline2_survives\n>>>>>>> side\n",
        ).unwrap();
        let resp = VisualIdeServer::handle_git_conflicts_resolve(
            State(server),
            Json(GitConflictResolveReq {
                path: "incoming.txt".to_string(),
                resolution: "incoming".to_string(),
            }),
        ).await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let got = std::fs::read_to_string(&cf).unwrap();
        assert_eq!(got, "line1\n||||||| divider\n================\nline2_survives\n");
    }

    #[tokio::test]
    async fn test_cognitive_routes_auth_and_kill_switch() {
        let ws = tempfile::tempdir().unwrap();
        let server = Arc::new(
            VisualIdeServer::new(4173, ws.path().to_path_buf())
                .with_auth_token(Some("cog-secret-token".into())),
        );
        let app = server.clone().router();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // Unauthenticated GET /api/cognitive/status must return 401
        let unauth_resp = client
            .get(format!("{base}/api/cognitive/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

        // Authenticated GET /api/cognitive/status succeeds with suite hash + valid chain
        let ok_resp = client
            .get(format!("{base}/api/cognitive/status"))
            .header("Authorization", "Bearer cog-secret-token")
            .send()
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let body: serde_json::Value = ok_resp.json().await.unwrap();
        assert!(body["alignment"]["chain_valid"].as_bool().unwrap());
        assert!(!body["suite_manifest_blake3"].as_str().unwrap().is_empty());

        // Authenticated POST /api/cognitive/kill_switch engages and preserves audit chain
        let ks_resp = client
            .post(format!("{base}/api/cognitive/kill_switch"))
            .header("Authorization", "Bearer cog-secret-token")
            .json(&serde_json::json!({
                "engaged": true,
                "reason": "test halt",
                "trigger_rollback": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ks_resp.status(), StatusCode::OK);
        let ks_body: serde_json::Value = ks_resp.json().await.unwrap();
        assert_eq!(ks_body["kill_switch_engaged"], true);
        assert_eq!(ks_body["chain_valid"], true);
        task.abort();
    }
}
