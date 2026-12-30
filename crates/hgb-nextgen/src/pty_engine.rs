use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
pub const MAX_PTY_SESSIONS: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum PtyClientMessage {
    #[serde(rename = "input")]
    Input { data: String },
    #[serde(rename = "resize")]
    Resize { cols: u16, rows: u16 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtySessionMeta {
    pub id: String,
    pub title: String,
    pub created_at: u64,
}

pub struct PtyManager {
    workspace_root: PathBuf,
    sessions: Arc<RwLock<HashMap<String, PtySessionMeta>>>,
    active_kills: Arc<RwLock<HashMap<String, tokio::sync::oneshot::Sender<()>>>>,
}

fn is_valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

const STALE_UNCONNECTED_SESSION_SECS: u64 = 300;

#[cfg(unix)]
fn parse_proc_stat_session(stat: &str) -> Option<u32> {
    let close_paren = stat.rfind(')')?;
    let tail = stat.get(close_paren + 1..)?;
    // Fields after ')' are: state(0), ppid(1), pgrp(2), session(3)
    tail.split_whitespace().nth(3)?.parse::<u32>().ok()
}

#[cfg(unix)]
fn kill_pty_session_processes(leader_pid: u32) {
    let self_pid = std::process::id();
    if leader_pid <= 1 || leader_pid == self_pid {
        return;
    }

    // Only reap the leader process group / session members if leader_pid is truly its own
    // session leader (and not sharing our own session), and use direct libc::kill so
    // PIDs starting with '1' (>= 1_000_000) can never be misparsed by procps-ng `kill`
    // as `kill(-1, SIGKILL)`.
    let self_sid = std::fs::read_to_string(format!("/proc/{}/stat", self_pid))
        .ok()
        .and_then(|s| parse_proc_stat_session(&s));
    let leader_sid = std::fs::read_to_string(format!("/proc/{}/stat", leader_pid))
        .ok()
        .and_then(|s| parse_proc_stat_session(&s));
    if leader_sid == Some(leader_pid) && self_sid != Some(leader_pid) {
        let mut pids: Vec<u32> = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                let Ok(pid) = name.parse::<u32>() else {
                    continue;
                };
                if pid <= 1 || pid == self_pid {
                    continue;
                }
                if let Ok(stat) = std::fs::read_to_string(format!("/proc/{}/stat", pid)) {
                    if parse_proc_stat_session(&stat) == Some(leader_pid) {
                        pids.push(pid);
                    }
                }
            }
        }

        // Terminate the shell's own process group (p > 1 guarantees -p < -1, never -1).
        if let Ok(p) = libc::pid_t::try_from(leader_pid) {
            if p > 1 {
                // SAFETY: p > 1 ensures we only signal the dedicated session's process group.
                unsafe {
                    let _ = libc::kill(-p, libc::SIGKILL);
                }
            }
        }

        // Also reap job-controlled background grandchildren that switched PGID while keeping SID == leader_pid
        for pid in pids {
            if pid <= 1 || pid == self_pid {
                continue;
            }
            if let Ok(p) = libc::pid_t::try_from(pid) {
                if p > 1 {
                    // SAFETY: p > 1 and pid != self_pid ensures we only signal a specific child PID.
                    unsafe {
                        let _ = libc::kill(p, libc::SIGKILL);
                    }
                }
            }
        }
    } else if let Ok(p) = libc::pid_t::try_from(leader_pid) {
        // Fallback: terminate only the exact leader PID (never a negative PGID)
        if p > 1 && leader_pid != self_pid {
            // SAFETY: p > 1 and leader_pid != self_pid ensures we signal only that process.
            unsafe {
                let _ = libc::kill(p, libc::SIGKILL);
            }
        }
    }
}

impl PtyManager {
    pub fn new(workspace_root: PathBuf) -> Self {
        Self {
            workspace_root,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            active_kills: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Reap HTTP-created sessions that never attached a WebSocket within STALE_UNCONNECTED_SESSION_SECS
    async fn reap_stale_sessions(&self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let active_ids: std::collections::HashSet<String> = {
            let kills = self.active_kills.read().await;
            kills.keys().cloned().collect()
        };
        let mut lock = self.sessions.write().await;
        lock.retain(|id, meta| {
            active_ids.contains(id) || now.saturating_sub(meta.created_at) <= STALE_UNCONNECTED_SESSION_SECS
        });
    }

    /// List all currently active terminal sessions
    pub async fn list_sessions(&self) -> Vec<PtySessionMeta> {
        self.reap_stale_sessions().await;
        let lock = self.sessions.read().await;
        let mut list: Vec<PtySessionMeta> = lock.values().cloned().collect();
        list.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
        list
    }

    /// Register a new terminal session while enforcing MAX_PTY_SESSIONS.
    pub async fn try_create_session(&self, title: Option<String>) -> Result<PtySessionMeta, String> {
        self.reap_stale_sessions().await;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut lock = self.sessions.write().await;
        if lock.len() >= MAX_PTY_SESSIONS {
            return Err(format!(
                "Maximum active terminal sessions ({}) reached. Close an existing terminal tab first.",
                MAX_PTY_SESSIONS
            ));
        }
        let next_idx = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
        let id = format!("term-{}", next_idx);
        let session_title = title.unwrap_or_else(|| format!("Terminal {}", next_idx));

        let meta = PtySessionMeta {
            id: id.clone(),
            title: session_title,
            created_at: now,
        };
        lock.insert(id, meta.clone());
        Ok(meta)
    }

    /// Register a new terminal session (reaping stale sessions and capping at MAX_PTY_SESSIONS)
    pub async fn create_session(&self, title: Option<String>) -> PtySessionMeta {
        self.reap_stale_sessions().await;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut evicted_id: Option<String> = None;
        let meta = {
            let mut lock = self.sessions.write().await;
            if lock.len() >= MAX_PTY_SESSIONS {
                if let Some(oldest_id) = lock
                    .iter()
                    .min_by_key(|(_, m)| m.created_at)
                    .map(|(k, _)| k.clone())
                {
                    lock.remove(&oldest_id);
                    evicted_id = Some(oldest_id);
                }
            }
            let next_idx = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
            let id = format!("term-{}", next_idx);
            let session_title = title.unwrap_or_else(|| format!("Terminal {}", next_idx));

            let meta = PtySessionMeta {
                id: id.clone(),
                title: session_title,
                created_at: now,
            };
            lock.insert(id, meta.clone());
            meta
        };
        if let Some(old_id) = evicted_id {
            let kill_tx = {
                let mut kills = self.active_kills.write().await;
                kills.remove(&old_id)
            };
            if let Some(tx) = kill_tx {
                let _ = tx.send(());
            }
        }
        meta
    }

    /// Remove a terminal session and signal any active PTY websocket to terminate its shell
    pub async fn remove_session(&self, session_id: &str) -> bool {
        let removed_meta = {
            let mut lock = self.sessions.write().await;
            lock.remove(session_id).is_some()
        };
        let kill_tx = {
            let mut kills = self.active_kills.write().await;
            kills.remove(session_id)
        };
        if let Some(tx) = kill_tx {
            let _ = tx.send(());
            return true;
        }
        removed_meta
    }

    pub async fn handle_websocket(
        self: Arc<Self>,
        mut socket: WebSocket,
        working_dir: Option<PathBuf>,
        session_id: Option<String>,
    ) {
        let sid = match session_id {
            Some(raw) if is_valid_session_id(&raw) => raw,
            Some(_) => {
                let _ = socket.send(Message::Text("Invalid session_id (allowed: 1-64 chars of [a-zA-Z0-9_-]).\r\n".to_string())).await;
                let _ = socket.close().await;
                return;
            }
            None => format!("default-{}", NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed)),
        };
        self.reap_stale_sessions().await;

        // Atomically reserve session slot in active_kills BEFORE opening PTY (eliminates TOCTOU race)
        let (kill_tx, mut kill_rx) = tokio::sync::oneshot::channel::<()>();
        {
            let mut kills = self.active_kills.write().await;
            if kills.contains_key(&sid) {
                drop(kills);
                let _ = socket.send(Message::Text(format!("Session '{}' already has an active PTY connection.\r\n", sid))).await;
                let _ = socket.close().await;
                return;
            }
            kills.insert(sid.clone(), kill_tx);
        }

        // Enforce MAX_PTY_SESSIONS inside handle_websocket as well as HTTP session creation
        {
            let mut lock = self.sessions.write().await;
            if !lock.contains_key(&sid) {
                if lock.len() >= MAX_PTY_SESSIONS {
                    drop(lock);
                    self.active_kills.write().await.remove(&sid);
                    let _ = socket.send(Message::Text(format!("Maximum active terminal sessions ({}) reached.\r\n", MAX_PTY_SESSIONS))).await;
                    let _ = socket.close().await;
                    return;
                }
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                lock.insert(
                    sid.clone(),
                    PtySessionMeta {
                        id: sid.clone(),
                        title: sid.clone(),
                        created_at: now,
                    },
                );
            }
        }

        let dir = working_dir.unwrap_or_else(|| self.workspace_root.clone());
        let pty_system = native_pty_system();
        let pair = match pty_system.openpty(PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        }) {
            Ok(p) => p,
            Err(e) => {
                let (mut sender, _) = socket.split();
                let _ = sender.send(Message::Text(format!("Failed to open PTY: {}", e))).await;
                self.remove_session(&sid).await;
                return;
            }
        };

        let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/bash".to_string());
        let mut cmd = CommandBuilder::new(&shell);
        cmd.cwd(&dir);
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        cmd.env("HGB_TERMINAL_SESSION", &sid);
        if std::env::var("HGB_ALLOW_UNBOUNDED_THREADS").as_deref() != Ok("1") {
            cmd.env("CARGO_BUILD_JOBS", "1");
            cmd.env("RAYON_NUM_THREADS", "1");
            cmd.env("OMP_NUM_THREADS", "1");
            cmd.env("RUST_TEST_THREADS", "1");
            cmd.env("MAKEFLAGS", "-j1");
        }

        let mut child = match pair.slave.spawn_command(cmd) {
            Ok(c) => c,
            Err(e) => {
                let (mut sender, _) = socket.split();
                let _ = sender.send(Message::Text(format!("Failed to spawn shell: {}", e))).await;
                self.remove_session(&sid).await;
                return;
            }
        };

        drop(pair.slave);

        let mut writer = match pair.master.take_writer() {
            Ok(w) => w,
            Err(e) => {
                let _ = child.kill();
                let _ = tokio::task::spawn_blocking(move || { let _ = child.wait(); }).await;
                let (mut sender, _) = socket.split();
                let _ = sender.send(Message::Text(format!("Failed to take PTY writer: {}", e))).await;
                self.remove_session(&sid).await;
                return;
            }
        };

        let mut reader = match pair.master.try_clone_reader() {
            Ok(r) => r,
            Err(e) => {
                let _ = child.kill();
                let _ = tokio::task::spawn_blocking(move || { let _ = child.wait(); }).await;
                let (mut sender, _) = socket.split();
                let _ = sender.send(Message::Text(format!("Failed to clone PTY reader: {}", e))).await;
                self.remove_session(&sid).await;
                return;
            }
        };

        let master_mutex = Arc::new(Mutex::new(pair.master));
        let (mut ws_sender, mut ws_receiver) = socket.split();

        // Background thread to read raw PTY bytes and send over channel
        let (tx_out, mut rx_out) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
        let read_handle = tokio::task::spawn_blocking(move || {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx_out.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        // Dedicated background thread for asynchronous non-blocking PTY writes
        let (tx_in, mut rx_in) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
        let write_handle = tokio::task::spawn_blocking(move || {
            while let Some(data) = rx_in.blocking_recv() {
                if writer.write_all(&data).is_err() || writer.flush().is_err() {
                    break;
                }
            }
        });

        // WebSocket transmitter task (sends Close frame on PTY EOF)
        let mut forward_task = tokio::spawn(async move {
            while let Some(data) = rx_out.recv().await {
                if ws_sender.send(Message::Binary(data)).await.is_err() {
                    break;
                }
            }
            let _ = ws_sender.send(Message::Close(None)).await;
        });

        // Incoming keystrokes & resizes from client, bounded by PTY EOF and explicit kill handle
        let master_resize = master_mutex.clone();
        loop {
            tokio::select! {
                _ = &mut kill_rx => {
                    break;
                }
                _ = &mut forward_task => {
                    break;
                }
                next_msg = ws_receiver.next() => {
                    match next_msg {
                        Some(Ok(Message::Text(text))) => {
                            if let Ok(ctrl) = serde_json::from_str::<PtyClientMessage>(&text) {
                                match ctrl {
                                    PtyClientMessage::Input { data } => {
                                        if tx_in.send(data.into_bytes()).await.is_err() {
                                            break;
                                        }
                                    }
                                    PtyClientMessage::Resize { cols, rows } => {
                                        if cols == 0 || rows == 0 {
                                            continue;
                                        }
                                        let m = master_resize.lock().await;
                                        let _ = m.resize(PtySize {
                                            rows: rows.min(200),
                                            cols: cols.min(500),
                                            pixel_width: 0,
                                            pixel_height: 0,
                                        });
                                    }
                                }
                            } else if text.trim_start().starts_with('{')
                                && serde_json::from_str::<serde_json::Value>(&text)
                                    .ok()
                                    .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(|s| matches!(s, "resize" | "input")))
                                    .unwrap_or(false)
                            {
                                // Drop malformed PTY resize/input control frames instead of typing raw JSON into the shell
                                continue;
                            } else if tx_in.send(text.into_bytes()).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Binary(bin))) => {
                            if tx_in.send(bin).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Close(_))) | None => break,
                        _ => {}
                    }
                }
            }
        }

        // Kill entire PTY session off the async worker thread
        #[cfg(unix)]
        if let Some(pid) = child.process_id() {
            let _ = tokio::task::spawn_blocking(move || kill_pty_session_processes(pid)).await;
        }
        let _ = child.kill();
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            tokio::task::spawn_blocking(move || {
                let _ = child.wait();
            }),
        )
        .await;
        drop(tx_in);
        forward_task.abort();
        // Bound reader/writer join so detached setsid grandchildren can never leak the slot
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), read_handle).await;
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), write_handle).await;

        // Clean up kill handle and session metadata upon disconnect
        {
            let mut kills = self.active_kills.write().await;
            kills.remove(&sid);
        }
        let mut lock = self.sessions.write().await;
        lock.remove(&sid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pty_client_message_serde() {
        let resize_json = r#"{"type":"resize","cols":120,"rows":35}"#;
        let msg: PtyClientMessage = serde_json::from_str(resize_json).expect("deserialize");
        match msg {
            PtyClientMessage::Resize { cols, rows } => {
                assert_eq!(cols, 120);
                assert_eq!(rows, 35);
            }
            _ => panic!("wrong variant"),
        }

        let input_json = r#"{"type":"input","data":"ls -la\n"}"#;
        let msg2: PtyClientMessage = serde_json::from_str(input_json).expect("deserialize");
        match msg2 {
            PtyClientMessage::Input { data } => {
                assert_eq!(data, "ls -la\n");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[tokio::test]
    async fn test_pty_multi_session_management() {
        let mgr = PtyManager::new(PathBuf::from("."));
        let s1 = mgr.create_session(Some("Server".to_string())).await;
        let s2 = mgr.create_session(Some("Worker".to_string())).await;

        let list = mgr.list_sessions().await;
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].title, "Server");
        assert_eq!(list[1].title, "Worker");

        assert!(mgr.remove_session(&s1.id).await);
        let list2 = mgr.list_sessions().await;
        assert_eq!(list2.len(), 1);
        assert_eq!(list2[0].id, s2.id);
    }

    #[tokio::test]
    async fn test_pty_session_id_monotonic_no_collision() {
        let mgr = PtyManager::new(PathBuf::from("."));
        let s1 = mgr.create_session(None).await;
        let s2 = mgr.create_session(None).await;
        assert_ne!(s1.id, s2.id);

        // Delete earlier session to simulate shrinking map
        assert!(mgr.remove_session(&s1.id).await);

        // Creating next session must not collide with s2
        let s3 = mgr.create_session(None).await;
        assert_ne!(s3.id, s2.id);
        assert_ne!(s3.id, s1.id);

        let list = mgr.list_sessions().await;
        assert_eq!(list.len(), 2);
        let ids: Vec<_> = list.into_iter().map(|s| s.id).collect();
        assert!(ids.contains(&s2.id));
        assert!(ids.contains(&s3.id));
    }

    #[cfg(unix)]
    #[test]
    fn test_parse_proc_stat_session_with_spaces_in_comm() {
        let sample = "793022 (my weird (proc)) S 964 793022 793003 34816 793022 4194304";
        assert_eq!(parse_proc_stat_session(sample), Some(793003));
    }
}
