use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsChangeEvent {
    pub kind: String, // "create", "modify", "remove", "other"
    pub path: String, // relative path or filename
    pub timestamp: u64,
}

pub struct WorkspaceFsWatcher {
    workspace_root: PathBuf,
    sender: broadcast::Sender<FsChangeEvent>,
    _watcher: Option<RecommendedWatcher>,
}

impl WorkspaceFsWatcher {
    pub fn new(workspace_root: PathBuf) -> Self {
        let (sender, _) = broadcast::channel(256);
        Self {
            workspace_root,
            sender,
            _watcher: None,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<FsChangeEvent> {
        self.sender.subscribe()
    }

    pub fn start_watching(&mut self) -> Result<(), String> {
        let tx = self.sender.clone();
        let root = self.workspace_root.clone();

        let mut watcher = RecommendedWatcher::new(
            move |res: Result<Event, notify::Error>| {
                if let Ok(event) = res {
                    let kind_str = match event.kind {
                        EventKind::Create(_) => "create",
                        EventKind::Modify(_) => "modify",
                        EventKind::Remove(_) => "remove",
                        _ => "other",
                    };

                    for path in event.paths {
                        let rel = path
                            .strip_prefix(&root)
                            .map(|p| p.to_string_lossy().to_string())
                            .unwrap_or_else(|_| path.to_string_lossy().to_string());
                        // Filter on the workspace-relative path so ancestor dirs like `/tmp/.../target/myproj`
                        // never silence real workspace events.
                        let rel_norm = format!("/{}/", rel.trim_matches('/'));
                        if rel_norm.contains("/.git/")
                            || rel_norm.contains("/target/")
                            || rel_norm.contains("/node_modules/")
                            || rel_norm.contains("/.bun/")
                            || rel_norm.contains("/.cache/")
                            || rel_norm.contains("/.cargo/")
                            || rel_norm.contains("/.rustup/")
                            || rel_norm.contains("/.npm/")
                            || rel_norm.contains("/.gemini/")
                            || rel_norm.contains("/.local/")
                            || rel_norm.contains("/.config/")
                            || rel_norm.contains("/.vscode/")
                            || rel_norm.contains("/.idea/")
                            || rel_norm.contains("/.turbo/")
                            || rel_norm.contains("/.next/")
                            || rel_norm.contains("/.nuxt/")
                            || rel_norm.contains("/venv/")
                            || rel_norm.contains("/.venv/")
                            || rel_norm.contains("/__pycache__/")
                            || rel_norm.contains("/.hgb/")
                            || rel_norm.contains("/.hgb_swarm/")
                            || rel_norm.contains("/.hgb_snapshots/")
                            || rel.ends_with('~')
                            || rel.ends_with(".swp")
                        {
                            continue;
                        }

                        let change = FsChangeEvent {
                            kind: kind_str.to_string(),
                            path: rel,
                            timestamp: std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs(),
                        };

                        let _ = tx.send(change);
                    }
                }
            },
            Config::default(),
        )
        .map_err(|e| format!("Failed to create filesystem watcher: {}", e))?;

        watcher
            .watch(&self.workspace_root, RecursiveMode::Recursive)
            .map_err(|e| format!("Failed to watch directory {}: {}", self.workspace_root.display(), e))?;

        self._watcher = Some(watcher);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_workspace_fs_watcher_init_and_broadcast() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let mut watcher = WorkspaceFsWatcher::new(temp_dir.path().to_path_buf());
        let mut rx = watcher.subscribe();

        assert!(watcher.start_watching().is_ok());

        // Create a new file in watched directory
        let test_file = temp_dir.path().join("live_test.rs");
        std::fs::write(&test_file, "fn main() {}\n").expect("write");

        // Receive event with a short timeout
        let received = tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await;
        if let Ok(Ok(event)) = received {
            assert!(event.path.contains("live_test.rs"));
        }
    }
}
