use blake3::Hasher;
use hgb_core::{HgbError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmEvent {
    pub sequence: u64,
    pub timestamp_utc: String,
    pub event_type: String,
    pub payload_json: String,
    pub digest: String,
}

pub struct SwarmWal {
    events: Vec<SwarmEvent>,
}

impl Default for SwarmWal {
    fn default() -> Self {
        Self::new()
    }
}

impl SwarmWal {
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    pub fn append(&mut self, event_type: &str, payload_json: &str) -> SwarmEvent {
        let sequence = (self.events.len() + 1) as u64;
        let timestamp_utc = chrono::Utc::now().to_rfc3339();
        let mut h = Hasher::new();
        h.update(payload_json.as_bytes());
        let digest = h.finalize().to_hex().to_string();

        let ev = SwarmEvent {
            sequence,
            timestamp_utc,
            event_type: event_type.to_string(),
            payload_json: payload_json.to_string(),
            digest,
        };
        const MAX_WAL_EVENTS: usize = 2_000;
        if self.events.len() >= MAX_WAL_EVENTS {
            let drain_n = self.events.len() + 1 - MAX_WAL_EVENTS;
            self.events.drain(0..drain_n);
        }
        self.events.push(ev.clone());
        ev
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

/// State of an individual file captured prior to mutation
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileSnapshotState {
    pub path: PathBuf,
    pub hash: String,
    pub original_content: Option<Vec<u8>>,
    pub existed_before: bool,
}

/// A complete checkpoint capturing agent memory, node states, and filesystem snapshots
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmCheckpoint {
    pub checkpoint_id: String,
    pub sequence: u64,
    pub label: String,
    #[serde(default)]
    pub timestamp_utc: String,
    pub node_states: HashMap<String, String>,
    pub memory: HashMap<String, String>,
    #[serde(default)]
    pub file_snapshots: HashMap<PathBuf, FileSnapshotState>,
    pub state_hash: String,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub hw_temp_c: Option<f32>,
    #[serde(default)]
    pub hw_psi_avg10: Option<f32>,
    #[serde(default)]
    pub ebpf_mode: Option<String>,
}

/// Outcome of executing a time-travel rollback
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RollbackReport {
    pub checkpoint_id: String,
    pub files_restored: Vec<PathBuf>,
    pub files_deleted: Vec<PathBuf>,
    pub duration_ms: u64,
}

pub struct SwarmCheckpointManager {
    wal: SwarmWal,
    checkpoints: Vec<SwarmCheckpoint>,
    pending_snapshots: HashMap<PathBuf, FileSnapshotState>,
    next_seq: u64,
}

impl Default for SwarmCheckpointManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SwarmCheckpointManager {
    pub fn new() -> Self {
        Self {
            wal: SwarmWal::new(),
            checkpoints: Vec::new(),
            pending_snapshots: HashMap::new(),
            next_seq: 1,
        }
    }

    pub fn record_event(&mut self, event_type: &str, payload_json: &str) -> SwarmEvent {
        self.wal.append(event_type, payload_json)
    }

    /// Snapshot a file before mutation. If already snapshotted in current pending batch, retains original.
    pub fn snapshot_file<P: AsRef<Path>>(&mut self, path: P) -> Result<()> {
        let p = path.as_ref().to_path_buf();
        if self.pending_snapshots.contains_key(&p) {
            return Ok(());
        }

        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.file_type().is_symlink() {
                return Err(HgbError::InvalidInput(format!(
                    "Refusing to snapshot symlink: {}",
                    p.display()
                )));
            }
            if meta.is_file() {
                const MAX_SNAPSHOT_BYTES: u64 = 16 * 1024 * 1024;
                if meta.len() > MAX_SNAPSHOT_BYTES {
                    return Err(HgbError::InvalidInput(format!(
                        "File exceeds snapshot size limit (16 MB): {}",
                        p.display()
                    )));
                }
                let mut file = File::open(&p)?;
                let mut buf = Vec::new();
                file.read_to_end(&mut buf)?;

                let mut h = Hasher::new();
                h.update(&buf);
                let hash = h.finalize().to_hex().to_string();

                self.pending_snapshots.insert(p.clone(), FileSnapshotState {
                    path: p,
                    hash,
                    original_content: Some(buf),
                    existed_before: true,
                });
            }
        } else {
            self.pending_snapshots.insert(p.clone(), FileSnapshotState {
                path: p,
                hash: "non_existent".to_string(),
                original_content: None,
                existed_before: false,
            });
        }

        Ok(())
    }

    pub fn create_checkpoint(
        &mut self,
        label: &str,
        node_states: HashMap<String, String>,
        memory: HashMap<String, String>,
    ) -> SwarmCheckpoint {
        let sequence = self.wal.len() as u64;
        let timestamp_utc = chrono::Utc::now().to_rfc3339();
        let mut h = Hasher::new();

        for (k, v) in &node_states {
            h.update(k.as_bytes());
            h.update(v.as_bytes());
        }
        for (k, v) in &memory {
            h.update(k.as_bytes());
            h.update(v.as_bytes());
        }
        for (path, snap) in &self.pending_snapshots {
            h.update(path.to_string_lossy().as_bytes());
            h.update(snap.hash.as_bytes());
        }

        let state_hash = h.finalize().to_hex().to_string();
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let short_uid = &uuid::Uuid::new_v4().simple().to_string()[..6];
        let checkpoint_id = format!("ckpt-{}-{}-{}", seq, &state_hash[..8], short_uid);

        let file_snapshots = std::mem::take(&mut self.pending_snapshots);

        let ckpt = SwarmCheckpoint {
            checkpoint_id,
            sequence: seq.max(sequence),
            label: label.to_string(),
            timestamp_utc,
            node_states,
            memory,
            file_snapshots,
            state_hash,
            trace_id: None,
            hw_temp_c: None,
            hw_psi_avg10: None,
            ebpf_mode: None,
        };
        const MAX_CHECKPOINTS: usize = 32;
        const MAX_TOTAL_MEMORY_BYTES: usize = 32 * 1024 * 1024;
        if self.checkpoints.len() >= MAX_CHECKPOINTS {
            let overflow = self.checkpoints.len() + 1 - MAX_CHECKPOINTS;
            self.checkpoints.drain(0..overflow);
        }
        self.checkpoints.push(ckpt.clone());
        let mut mem_bytes: usize = self
            .checkpoints
            .iter()
            .flat_map(|c| c.file_snapshots.values())
            .filter_map(|s| s.original_content.as_ref().map(|b| b.len()))
            .sum();
        if mem_bytes > MAX_TOTAL_MEMORY_BYTES {
            for old_ckpt in self.checkpoints.iter_mut() {
                if mem_bytes <= MAX_TOTAL_MEMORY_BYTES {
                    break;
                }
                for snap in old_ckpt.file_snapshots.values_mut() {
                    if let Some(ref b) = snap.original_content {
                        mem_bytes = mem_bytes.saturating_sub(b.len());
                        snap.original_content = None;
                    }
                }
            }
        }
        ckpt
    }

    /// Read checkpoint by ID (backward compatible)
    pub fn rollback_to_checkpoint(&self, checkpoint_id: &str) -> Option<&SwarmCheckpoint> {
        self.checkpoints.iter().find(|c| c.checkpoint_id == checkpoint_id)
    }

    /// Restore files from a specific checkpoint ID
    pub fn restore_files_from_checkpoint(&self, checkpoint_id: &str) -> Result<RollbackReport> {
        let start = Instant::now();
        let ckpt = self
            .rollback_to_checkpoint(checkpoint_id)
            .ok_or_else(|| HgbError::NotFound(format!("Checkpoint '{}' not found", checkpoint_id)))?;

        let mut files_restored = Vec::new();
        let mut files_deleted = Vec::new();

        for (path, snap) in &ckpt.file_snapshots {
            if let Ok(meta) = fs::symlink_metadata(path) {
                if meta.file_type().is_symlink() {
                    continue;
                }
            }
            if snap.existed_before {
                if let Some(ref content) = snap.original_content {
                    if let Some(parent) = path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let tmp = path.with_extension(format!("hgb_ckpt_tmp_{}", uuid::Uuid::new_v4().simple()));
                    let mut file = File::create(&tmp)?;
                    file.write_all(content)?;
                    let _ = file.sync_all();
                    drop(file);
                    fs::rename(&tmp, path)?;
                    files_restored.push(path.clone());
                }
            } else if path.exists() {
                let _ = fs::remove_file(path);
                files_deleted.push(path.clone());
            }
        }

        Ok(RollbackReport {
            checkpoint_id: checkpoint_id.to_string(),
            files_restored,
            files_deleted,
            duration_ms: start.elapsed().as_millis() as u64,
        })
    }

    /// Rollback files to the most recent checkpoint with file snapshots
    pub fn rollback_latest_files(&self) -> Result<RollbackReport> {
        let ckpt = self
            .checkpoints
            .iter()
            .rev()
            .find(|c| !c.file_snapshots.is_empty())
            .or_else(|| self.checkpoints.last())
            .ok_or_else(|| HgbError::NotFound("No checkpoints available for rollback".to_string()))?;

        self.restore_files_from_checkpoint(&ckpt.checkpoint_id)
    }

    /// Attach causal telemetry metadata (trace_id, thermal/PSI, eBPF mode) to a checkpoint
    pub fn annotate_checkpoint(
        &mut self,
        checkpoint_id: &str,
        trace_id: Option<String>,
        hw_temp_c: Option<f32>,
        hw_psi_avg10: Option<f32>,
        ebpf_mode: Option<String>,
    ) {
        if let Some(c) = self.checkpoints.iter_mut().find(|c| c.checkpoint_id == checkpoint_id) {
            if trace_id.is_some() { c.trace_id = trace_id; }
            if hw_temp_c.is_some() { c.hw_temp_c = hw_temp_c; }
            if hw_psi_avg10.is_some() { c.hw_psi_avg10 = hw_psi_avg10; }
            if ebpf_mode.is_some() { c.ebpf_mode = ebpf_mode; }
        }
    }

    /// Restore a single file selectively from a checkpoint ID
    pub fn restore_single_file_from_checkpoint(
        &self,
        checkpoint_id: &str,
        target_path: &Path,
    ) -> Result<RollbackReport> {
        let start = Instant::now();
        let ckpt = self
            .rollback_to_checkpoint(checkpoint_id)
            .ok_or_else(|| HgbError::NotFound(format!("Checkpoint '{}' not found", checkpoint_id)))?;

        let snap = ckpt
            .file_snapshots
            .iter()
            .find(|(p, _)| *p == target_path || p.ends_with(target_path))
            .map(|(p, s)| (p.clone(), s))
            .ok_or_else(|| {
                HgbError::NotFound(format!(
                    "File '{}' not present in checkpoint '{}'",
                    target_path.display(),
                    checkpoint_id
                ))
            })?;

        let (path, state) = snap;
        let mut files_restored = Vec::new();
        let mut files_deleted = Vec::new();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                return Err(HgbError::InvalidInput(format!("Refusing to overwrite symlink: {}", path.display())));
            }
        }
        if state.existed_before {
            if let Some(ref content) = state.original_content {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let mut file = File::create(&path)?;
                file.write_all(content)?;
                files_restored.push(path);
            }
        } else if path.exists() {
            let _ = fs::remove_file(&path);
            files_deleted.push(path);
        }

        Ok(RollbackReport {
            checkpoint_id: checkpoint_id.to_string(),
            files_restored,
            files_deleted,
            duration_ms: start.elapsed().as_millis() as u64,
        })
    }

    /// Persist checkpoints using BLAKE3 content-addressed blobs under `<workspace>/.hgb/checkpoints/`
    /// (bounded to 32 manifests / 50 MB total to protect 8GB hosts and USB disks).
    pub fn persist_to_workspace(&self, workspace_root: &Path) -> Result<()> {
        let dir = workspace_root.join(".hgb").join("checkpoints");
        let blobs_dir = dir.join("blobs");
        fs::create_dir_all(&blobs_dir)?;

        let mut manifests = Vec::new();
        let mut total_bytes: usize = 0;
        const MAX_TOTAL_BYTES: usize = 50 * 1024 * 1024;

        for ckpt in &self.checkpoints {
            let mut stripped_snaps = HashMap::new();
            for (path, snap) in &ckpt.file_snapshots {
                if let Some(ref content) = snap.original_content {
                    if total_bytes.saturating_add(content.len()) <= MAX_TOTAL_BYTES {
                        let blob_path = blobs_dir.join(&snap.hash);
                        if !blob_path.exists() {
                            let _ = fs::write(&blob_path, content);
                        }
                        total_bytes = total_bytes.saturating_add(content.len());
                    }
                }
                stripped_snaps.insert(
                    path.clone(),
                    FileSnapshotState {
                        path: snap.path.clone(),
                        hash: snap.hash.clone(),
                        original_content: None,
                        existed_before: snap.existed_before,
                    },
                );
            }
            let mut manifest = ckpt.clone();
            manifest.file_snapshots = stripped_snaps;
            manifests.push(manifest);
        }

        let index_path = dir.join("index.json");
        let tmp_path = dir.join("index.json.tmp");
        let json = serde_json::to_string_pretty(&manifests)
            .map_err(|e| HgbError::InvalidInput(format!("Checkpoint serialize error: {}", e)))?;
        fs::write(&tmp_path, json)?;
        fs::rename(&tmp_path, &index_path)?;
        Ok(())
    }

    /// Hydrate persisted checkpoints from `<workspace>/.hgb/checkpoints/` on startup
    pub fn load_from_workspace(&mut self, workspace_root: &Path) -> usize {
        let dir = workspace_root.join(".hgb").join("checkpoints");
        let index_path = dir.join("index.json");
        let blobs_dir = dir.join("blobs");
        let Ok(raw) = fs::read_to_string(&index_path) else {
            return 0;
        };
        let Ok(mut manifests) = serde_json::from_str::<Vec<SwarmCheckpoint>>(&raw) else {
            return 0;
        };
        let mut loaded = 0usize;
        let mut hydrated_bytes: usize = 0;
        const MAX_CHECKPOINTS: usize = 32;
        const MAX_HYDRATED_BYTES: usize = 32 * 1024 * 1024;
        let start_idx = manifests.len().saturating_sub(MAX_CHECKPOINTS);
        for ckpt in &mut manifests[start_idx..] {
            if self.checkpoints.iter().any(|c| c.checkpoint_id == ckpt.checkpoint_id) {
                continue;
            }
            if ckpt.sequence >= self.next_seq {
                self.next_seq = ckpt.sequence.saturating_add(1);
            }
            for snap in ckpt.file_snapshots.values_mut() {
                if snap.existed_before && snap.original_content.is_none() && snap.hash != "non_existent" {
                    let blob_path = blobs_dir.join(&snap.hash);
                    if let Ok(meta) = fs::metadata(&blob_path) {
                        if hydrated_bytes.saturating_add(meta.len() as usize) <= MAX_HYDRATED_BYTES {
                            if let Ok(bytes) = fs::read(&blob_path) {
                                hydrated_bytes = hydrated_bytes.saturating_add(bytes.len());
                                snap.original_content = Some(bytes);
                            }
                        }
                    }
                }
            }
            if self.checkpoints.len() >= MAX_CHECKPOINTS {
                self.checkpoints.remove(0);
            }
            self.checkpoints.push(ckpt.clone());
            loaded += 1;
        }
        loaded
    }

    pub fn checkpoints_count(&self) -> usize {
        self.checkpoints.len()
    }

    pub fn get_checkpoints(&self) -> &[SwarmCheckpoint] {
        &self.checkpoints
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_file_snapshot_and_rollback() {
        let temp_dir = std::env::temp_dir().join(format!("hgb_test_ckpt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let file1 = temp_dir.join("existing.txt");
        let file2 = temp_dir.join("new_file.txt");

        fs::write(&file1, b"original content v1").unwrap();

        let mut mgr = SwarmCheckpointManager::new();

        // 1. Snapshot file1 before mutation and file2 before creation
        mgr.snapshot_file(&file1).unwrap();
        mgr.snapshot_file(&file2).unwrap();

        // 2. Create checkpoint
        let ckpt = mgr.create_checkpoint("turn_1", HashMap::new(), HashMap::new());

        // 3. Mutate file1 and create file2
        fs::write(&file1, b"mutated content v2").unwrap();
        fs::write(&file2, b"brand new file").unwrap();
        assert_eq!(fs::read(&file1).unwrap(), b"mutated content v2");
        assert!(file2.exists());

        // 4. Rollback
        let report = mgr.restore_files_from_checkpoint(&ckpt.checkpoint_id).unwrap();
        assert_eq!(report.files_restored.len(), 1);
        assert_eq!(report.files_deleted.len(), 1);

        // Verify restoration
        assert_eq!(fs::read(&file1).unwrap(), b"original content v1");
        assert!(!file2.exists());

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
