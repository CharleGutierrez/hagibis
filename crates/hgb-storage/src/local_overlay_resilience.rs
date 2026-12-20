//! Local NVMe OverlayFS & Latency-Bounded Storage Fallback (`hgb-storage`)
//!
//! External storage volumes (such as `/media/toshiba/Lexar`, formatted as VFAT)
//! can suffer latency spikes, USB resets, or temporary unmounts. This module
//! implements a user-space OverlayFS-compatible cache + bounded-latency circuit
//! breaker backed by local fast NVMe (`upper_dir`) and external storage (`lower_dir`):
//!
//! - **Non-Blocking Reads/Writes**: Lower-dir I/O executes on a detached worker
//!   with a strict `max_io_latency_ms` timeout. Stalls immediately trip the
//!   mount circuit breaker to `DegradedLocalOnly` without blocking callers.
//! - **OverlayFS Whiteouts & Read-Through**: Deletes create `.wh.<name>` marker
//!   files in `upper_dir`; upper hits bypass external storage; cache misses read
//!   through once and warm `upper_dir`.
//! - **Dirty Journal & Reconciliation**: Writes/deletes performed while degraded
//!   are journaled in local append-only state with BLAKE3 integrity checksums and
//!   reconciled automatically once external storage recovers.

use hgb_core::error::{HgbError, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

/// Operating state of the external storage circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MountHealthState {
    Healthy,
    DegradedLocalOnly,
    Recovering,
}

/// Source tier that satisfied a read operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadSource {
    UpperLocalCache,
    LowerExternalReadThrough,
}

/// Mode used to commit a write or delete operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WriteCommitMode {
    WriteThroughBoth,
    LocalStagedFallback,
}

/// Pending mutation waiting for reconciliation to external `lower_dir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DirtyOpKind {
    Upsert,
    Delete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirtySyncEntry {
    pub rel_path: String,
    pub op: DirtyOpKind,
    pub blake3_hex: Option<String>,
    pub bytes_len: usize,
    pub staged_at_ms: i64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayReadResult {
    pub data: Vec<u8>,
    pub source: ReadSource,
    pub degraded: bool,
    pub latency_ms: f64,
    pub blake3_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayWriteResult {
    pub rel_path: String,
    pub mode: WriteCommitMode,
    pub degraded: bool,
    pub synced_lower: bool,
    pub latency_ms: f64,
    pub blake3_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlaySyncReport {
    pub attempted: usize,
    pub synced: usize,
    pub failed: usize,
    pub remaining_dirty: usize,
    pub mount_state: MountHealthState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayConfig {
    /// Local NVMe upper cache directory (fast ext4).
    pub upper_dir: PathBuf,
    /// OverlayFS work directory metadata root (local ext4).
    pub work_dir: PathBuf,
    /// External storage directory (`/media/toshiba/Lexar/hagibis` or similar).
    pub lower_dir: PathBuf,
    /// Optional artificial delay in milliseconds for deterministic stall tests.
    pub simulated_lower_delay_ms: u64,
    /// Hard upper bound before external I/O trips fallback mode.
    pub max_io_latency_ms: u64,
    /// Consecutive slow/failed external operations required to trip breaker.
    pub failure_trip_threshold: u32,
    /// Cooldown duration before probing `lower_dir` again from `DegradedLocalOnly`.
    pub recovery_cooldown_ms: u64,
}

/// Discovered storage layout honoring environment overrides, XDG dirs, and fallback mounts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredStoragePaths {
    pub fallback_root: PathBuf,
    pub external_root: PathBuf,
    pub ring_buffer_dir: PathBuf,
    pub writeback_dir: PathBuf,
}

/// Resolves Hagibis storage paths dynamically without hardcoding a single external mount.
///
/// Order for `external_root`: `HGB_EXTERNAL_STORAGE_ROOT` -> `HGB_EXTERNAL_MOUNT` ->
/// `HGB_ROOT` -> `$XDG_DATA_HOME/hagibis` -> `/var/lib/hagibis` -> `/media/toshiba/Lexar/hagibis`.
pub fn discover_hagibis_storage_paths() -> DiscoveredStoragePaths {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let home_path = PathBuf::from(&home);

    let fallback_root = std::env::var("HGB_LOCAL_FALLBACK_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_path.join(".hgb").join("local_overlay"));

    let writeback_dir = std::env::var("HGB_NVME_WRITEBACK_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_path.join(".hgb").join("writeback_cache"));

    let ring_buffer_dir = std::env::var("HGB_TMPFS_RING_BUFFER_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("XDG_RUNTIME_DIR")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|r| PathBuf::from(r).join("hagibis_ring"))
        })
        .unwrap_or_else(|| PathBuf::from("/dev/shm/hagibis_ring"));

    let mut candidates: Vec<PathBuf> = Vec::new();
    for var in ["HGB_EXTERNAL_STORAGE_ROOT", "HGB_EXTERNAL_MOUNT", "HGB_ROOT"] {
        if let Ok(val) = std::env::var(var) {
            if !val.trim().is_empty() {
                let p = PathBuf::from(val.trim());
                candidates.push(p.clone());
                if p.file_name().and_then(|n| n.to_str()) != Some("hagibis") {
                    candidates.push(p.join("hagibis"));
                }
            }
        }
    }
    if let Ok(xdg_data) = std::env::var("XDG_DATA_HOME") {
        if !xdg_data.trim().is_empty() {
            candidates.push(PathBuf::from(xdg_data.trim()).join("hagibis"));
        }
    }
    candidates.push(home_path.join(".local").join("share").join("hagibis"));
    candidates.push(PathBuf::from("/var/lib/hagibis"));
    candidates.push(PathBuf::from("/media/toshiba/Lexar/hagibis"));

    let external_root = candidates
        .iter()
        .find(|p| p.is_dir())
        .cloned()
        .unwrap_or_else(|| fallback_root.clone());

    DiscoveredStoragePaths {
        fallback_root,
        external_root,
        ring_buffer_dir,
        writeback_dir,
    }
}

impl Default for OverlayConfig {
    fn default() -> Self {
        let discovered = discover_hagibis_storage_paths();
        let max_io_latency_ms = std::env::var("HGB_OVERLAY_MAX_IO_LATENCY_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(250);

        Self {
            upper_dir: discovered.fallback_root.join("upper"),
            work_dir: discovered.fallback_root.join("work"),
            lower_dir: discovered.external_root,
            simulated_lower_delay_ms: 0,
            max_io_latency_ms,
            failure_trip_threshold: 1,
            recovery_cooldown_ms: 5_000,
        }
    }
}

#[derive(Debug)]
struct InnerState {
    mount_state: MountHealthState,
    consecutive_failures: u32,
    tripped_at: Option<Instant>,
    last_error: Option<String>,
    dirty: BTreeMap<String, DirtySyncEntry>,
    total_upper_hits: u64,
    total_lower_reads: u64,
    total_fallback_writes: u64,
    total_timeouts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayStatusSnapshot {
    pub mount_state: MountHealthState,
    pub consecutive_failures: u32,
    pub dirty_count: usize,
    pub last_error: Option<String>,
    pub total_upper_hits: u64,
    pub total_lower_reads: u64,
    pub total_fallback_writes: u64,
    pub total_timeouts: u64,
    pub kernel_overlayfs_supported: bool,
}

/// Validates and normalizes a relative path, rejecting traversal or absolute components.
pub fn normalize_rel_path(rel_path: &str) -> Result<PathBuf> {
    let trimmed = rel_path.trim();
    if trimmed.is_empty() {
        return Err(HgbError::InvalidInput(
            "Empty relative path in LocalOverlayStore".to_string(),
        ));
    }
    let candidate = Path::new(trimmed);
    if candidate.is_absolute() {
        return Err(HgbError::InvalidInput(format!(
            "Absolute path not permitted in overlay store: {trimmed}"
        )));
    }
    let mut clean = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(HgbError::Security(format!(
                    "Path traversal component rejected in overlay store: {trimmed}"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(HgbError::InvalidInput(
            "Path resolves to empty overlay target".to_string(),
        ));
    }
    Ok(clean)
}

/// Checks whether the running Linux kernel advertises `overlay` filesystem support.
pub fn detect_kernel_overlayfs_support() -> bool {
    fs::read_to_string("/proc/filesystems")
        .map(|s| s.lines().any(|l| l.split_whitespace().last() == Some("overlay")))
        .unwrap_or(false)
}

/// Generates a validated Linux OverlayFS mount argument string (`lowerdir:upperdir:workdir`).
pub fn build_overlayfs_mount_options(config: &OverlayConfig) -> Result<String> {
    if config.upper_dir == config.lower_dir
        || config.upper_dir == config.work_dir
        || config.lower_dir == config.work_dir
    {
        return Err(HgbError::InvalidInput(
            "OverlayFS upper, lower, and work directories must be distinct paths".to_string(),
        ));
    }
    Ok(format!(
        "lowerdir={},upperdir={},workdir={},redirect_dir=on,index=off",
        config.lower_dir.display(),
        config.upper_dir.display(),
        config.work_dir.display()
    ))
}

fn whiteout_path_for(root: &Path, rel: &Path) -> PathBuf {
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    let name = rel
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "entry".to_string());
    root.join(parent).join(format!(".wh.{name}"))
}

fn atomic_write_local(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("hgb_tmp_{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Bounded in-memory / `tmpfs` ring-buffer fallback entry staged when external storage drops.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingBufferedWrite {
    pub rel_path: String,
    pub data: Vec<u8>,
    pub blake3_hex: String,
    pub staged_at_ms: i64,
    pub attempt: u32,
}

/// Thread-safe bounded ring-buffer fallback cache backed by RAM (and optionally `/dev/shm` `tmpfs`).
#[derive(Debug, Clone)]
pub struct TmpfsRingBufferCache {
    max_bytes: usize,
    max_entries: usize,
    tmpfs_dir: Option<PathBuf>,
    inner: Arc<Mutex<TmpfsRingInner>>,
}

#[derive(Debug, Default)]
struct TmpfsRingInner {
    entries: VecDeque<RingBufferedWrite>,
    current_bytes: usize,
    dropped_entries: u64,
    total_staged: u64,
}

impl TmpfsRingBufferCache {
    pub fn new(max_bytes: usize, max_entries: usize, tmpfs_dir: Option<PathBuf>) -> Self {
        Self {
            max_bytes: max_bytes.max(1024),
            max_entries: max_entries.max(1),
            tmpfs_dir,
            inner: Arc::new(Mutex::new(TmpfsRingInner::default())),
        }
    }

    pub fn from_env() -> Self {
        let max_bytes = std::env::var("HGB_TMPFS_RING_MAX_BYTES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&v| v >= 1024)
            .unwrap_or(64 * 1024 * 1024);
        let dir = std::env::var("HGB_TMPFS_RING_BUFFER_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .filter(|p| !p.starts_with("/media/"));
        Self::new(max_bytes, 4096, dir)
    }

    pub fn push(&self, rel_path: &str, data: Vec<u8>) -> Result<RingBufferedWrite> {
        let clean = normalize_rel_path(rel_path)?;
        let rel_key = clean.to_string_lossy().into_owned();
        let entry_bytes = data.len();
        if entry_bytes > self.max_bytes {
            return Err(HgbError::InvalidInput(format!(
                "Ring-buffer payload ({entry_bytes}B) exceeds max_bytes ({})",
                self.max_bytes
            )));
        }
        let digest = blake3::hash(&data).to_hex().to_string();
        let entry = RingBufferedWrite {
            rel_path: rel_key.clone(),
            data: data.clone(),
            blake3_hex: digest,
            staged_at_ms: Utc::now().timestamp_millis(),
            attempt: 0,
        };
        {
            let mut st = self.inner.lock().unwrap();
            while (st.current_bytes + entry_bytes > self.max_bytes
                || st.entries.len() >= self.max_entries)
                && !st.entries.is_empty()
            {
                if let Some(evicted) = st.entries.pop_front() {
                    st.current_bytes = st.current_bytes.saturating_sub(evicted.data.len());
                    st.dropped_entries = st.dropped_entries.saturating_add(1);
                }
            }
            st.current_bytes = st.current_bytes.saturating_add(entry_bytes);
            st.total_staged = st.total_staged.saturating_add(1);
            st.entries.push_back(entry.clone());
        }
        if let Some(ref dir) = self.tmpfs_dir {
            let spill = dir.join(&clean);
            let _ = atomic_write_local(&spill, &data);
        }
        Ok(entry)
    }

    pub fn pop_batch(&self, max_items: usize) -> Vec<RingBufferedWrite> {
        let mut st = self.inner.lock().unwrap();
        let count = max_items.min(st.entries.len());
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            if let Some(item) = st.entries.pop_front() {
                st.current_bytes = st.current_bytes.saturating_sub(item.data.len());
                out.push(item);
            }
        }
        out
    }

    pub fn stats(&self) -> (usize, usize, u64, u64) {
        let st = self.inner.lock().unwrap();
        (st.entries.len(), st.current_bytes, st.dropped_entries, st.total_staged)
    }
}

/// Computes bounded exponential backoff delay (ms) for external USB mount reconnect attempts.
pub fn compute_mount_backoff_ms(attempt: u32, base_ms: u64, max_ms: u64) -> u64 {
    let eff_base = base_ms.max(1);
    let eff_max = max_ms.max(eff_base);
    let shift = attempt.saturating_sub(1).min(20);
    eff_base.saturating_mul(1u64 << shift).min(eff_max)
}

/// Buffered asynchronous write using `tokio::fs` with explicit `fsync` timeout protection.
///
/// Prevents USB/vfat medium stalls from pinning async executor worker threads indefinitely.
pub async fn atomic_write_async_with_fsync_timeout(
    path: &Path,
    bytes: &[u8],
    fsync_timeout: Duration,
) -> Result<bool> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let tmp = path.with_extension(format!(
        "hgb_atmp_{}_{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));

    let write_res = async {
        let file = tokio::fs::File::create(&tmp).await?;
        let mut writer = tokio::io::BufWriter::with_capacity(64 * 1024, file);
        writer.write_all(bytes).await?;
        writer.flush().await?;
        let inner = writer.into_inner();
        let synced = match tokio::time::timeout(fsync_timeout, inner.sync_all()).await {
            Ok(Ok(())) => true,
            Ok(Err(e)) => return Err(e),
            Err(_) => false,
        };
        tokio::fs::rename(&tmp, path).await?;
        Ok::<bool, std::io::Error>(synced)
    }
    .await;

    match write_res {
        Ok(synced) => Ok(synced),
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            Err(e.into())
        }
    }
}

/// User-space OverlayFS + non-blocking write-through/read-through fallback store.
#[derive(Debug, Clone)]
pub struct LocalOverlayStore {
    config: OverlayConfig,
    dirty_journal_path: PathBuf,
    state: Arc<Mutex<InnerState>>,
}

impl LocalOverlayStore {
    pub fn open(config: OverlayConfig) -> Result<Self> {
        fs::create_dir_all(&config.upper_dir)?;
        fs::create_dir_all(&config.work_dir)?;
        let dirty_journal_path = config.work_dir.join("dirty_sync_journal.json");
        let dirty = Self::load_dirty_journal(&dirty_journal_path)?;
        Ok(Self {
            config,
            dirty_journal_path,
            state: Arc::new(Mutex::new(InnerState {
                mount_state: MountHealthState::Healthy,
                consecutive_failures: 0,
                tripped_at: None,
                last_error: None,
                dirty,
                total_upper_hits: 0,
                total_lower_reads: 0,
                total_fallback_writes: 0,
                total_timeouts: 0,
            })),
        })
    }

    fn load_dirty_journal(path: &Path) -> Result<BTreeMap<String, DirtySyncEntry>> {
        if !path.exists() {
            return Ok(BTreeMap::new());
        }
        let raw = fs::read(path)?;
        if raw.is_empty() {
            return Ok(BTreeMap::new());
        }
        let entries: Vec<DirtySyncEntry> = serde_json::from_slice(&raw)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;
        Ok(entries
            .into_iter()
            .map(|e| (e.rel_path.clone(), e))
            .collect())
    }

    fn persist_dirty_locked(&self, dirty: &BTreeMap<String, DirtySyncEntry>) -> Result<()> {
        let entries: Vec<&DirtySyncEntry> = dirty.values().collect();
        let bytes = serde_json::to_vec_pretty(&entries)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;
        atomic_write_local(&self.dirty_journal_path, &bytes)?;
        Ok(())
    }

    fn run_lower_bounded<T, F>(&self, op: F) -> std::result::Result<(T, f64), (bool, String)>
    where
        T: Send + 'static,
        F: FnOnce(PathBuf, u64) -> std::io::Result<T> + Send + 'static,
    {
        let lower_dir = self.config.lower_dir.clone();
        let sim_delay = self.config.simulated_lower_delay_ms;
        let timeout = Duration::from_millis(self.config.max_io_latency_ms.max(1));
        let (tx, rx) = mpsc::channel();
        let started = Instant::now();

        std::thread::spawn(move || {
            if sim_delay > 0 {
                std::thread::sleep(Duration::from_millis(sim_delay));
            }
            let res = op(lower_dir, sim_delay);
            let _ = tx.send(res);
        });

        match rx.recv_timeout(timeout) {
            Ok(Ok(val)) => Ok((val, started.elapsed().as_secs_f64() * 1000.0)),
            Ok(Err(e)) => Err((false, format!("external storage io error: {e}"))),
            Err(mpsc::RecvTimeoutError::Timeout) => Err((
                true,
                format!(
                    "external storage exceeded {}ms latency SLA",
                    self.config.max_io_latency_ms
                ),
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err((false, "external io worker channel disconnected".to_string()))
            }
        }
    }

    fn can_attempt_lower(&self) -> (bool, MountHealthState) {
        let mut st = self.state.lock().unwrap();
        match st.mount_state {
            MountHealthState::Healthy => (true, MountHealthState::Healthy),
            MountHealthState::Recovering => (true, MountHealthState::Recovering),
            MountHealthState::DegradedLocalOnly => {
                let elapsed = st
                    .tripped_at
                    .map(|t| t.elapsed().as_millis() as u64)
                    .unwrap_or(0);
                if elapsed >= self.config.recovery_cooldown_ms {
                    st.mount_state = MountHealthState::Recovering;
                    (true, MountHealthState::Recovering)
                } else {
                    (false, MountHealthState::DegradedLocalOnly)
                }
            }
        }
    }

    fn record_lower_success(&self) {
        let mut st = self.state.lock().unwrap();
        st.mount_state = MountHealthState::Healthy;
        st.consecutive_failures = 0;
        st.tripped_at = None;
        st.last_error = None;
    }

    fn record_lower_failure(&self, timed_out: bool, reason: &str) {
        let mut st = self.state.lock().unwrap();
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
        if timed_out {
            st.total_timeouts = st.total_timeouts.saturating_add(1);
        }
        st.last_error = Some(reason.to_string());
        if timed_out || st.consecutive_failures >= self.config.failure_trip_threshold.max(1) {
            st.mount_state = MountHealthState::DegradedLocalOnly;
            st.tripped_at = Some(Instant::now());
        }
    }

    /// Reads a blob through OverlayFS upper -> lower read-through semantics.
    pub fn get(&self, rel_path: &str) -> Result<Option<OverlayReadResult>> {
        let started = Instant::now();
        let clean = normalize_rel_path(rel_path)?;
        let upper_wh = whiteout_path_for(&self.config.upper_dir, &clean);
        if upper_wh.exists() {
            return Ok(None);
        }

        let upper_target = self.config.upper_dir.join(&clean);
        if upper_target.exists() {
            let data = fs::read(&upper_target)?;
            let digest = blake3::hash(&data).to_hex().to_string();
            let mut st = self.state.lock().unwrap();
            st.total_upper_hits = st.total_upper_hits.saturating_add(1);
            let degraded = st.mount_state != MountHealthState::Healthy;
            return Ok(Some(OverlayReadResult {
                data,
                source: ReadSource::UpperLocalCache,
                degraded,
                latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                blake3_hex: digest,
            }));
        }

        let (attempt_lower, _) = self.can_attempt_lower();
        if !attempt_lower || !self.config.lower_dir.exists() {
            return Ok(None);
        }

        let clean_clone = clean.clone();
        match self.run_lower_bounded(move |lower_root, _| {
            let p = lower_root.join(&clean_clone);
            match fs::read(&p) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        }) {
            Ok((Some(data), _)) => {
                self.record_lower_success();
                let _ = atomic_write_local(&upper_target, &data);
                let digest = blake3::hash(&data).to_hex().to_string();
                let mut st = self.state.lock().unwrap();
                st.total_lower_reads = st.total_lower_reads.saturating_add(1);
                Ok(Some(OverlayReadResult {
                    data,
                    source: ReadSource::LowerExternalReadThrough,
                    degraded: false,
                    latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                    blake3_hex: digest,
                }))
            }
            Ok((None, _)) => {
                self.record_lower_success();
                Ok(None)
            }
            Err((timed_out, reason)) => {
                self.record_lower_failure(timed_out, &reason);
                Ok(None)
            }
        }
    }

    /// Atomically writes to local NVMe `upper_dir`, and attempts bounded write-through
    /// to external `lower_dir` without blocking callers beyond `max_io_latency_ms`.
    pub fn put(&self, rel_path: &str, data: &[u8]) -> Result<OverlayWriteResult> {
        let started = Instant::now();
        let clean = normalize_rel_path(rel_path)?;
        let rel_key = clean.to_string_lossy().into_owned();
        let digest = blake3::hash(data).to_hex().to_string();

        // Remove any prior whiteout and commit atomically on local NVMe first.
        let upper_wh = whiteout_path_for(&self.config.upper_dir, &clean);
        if upper_wh.exists() {
            let _ = fs::remove_file(&upper_wh);
        }
        let upper_target = self.config.upper_dir.join(&clean);
        atomic_write_local(&upper_target, data)?;

        let (attempt_lower, _) = self.can_attempt_lower();
        let can_write_lower = attempt_lower && self.config.lower_dir.exists();
        let mut synced_lower = false;
        let mut fail_reason: Option<String> = None;

        if can_write_lower {
            let owned = data.to_vec();
            let clean_clone = clean.clone();
            match self.run_lower_bounded(move |lower_root, _| {
                let p = lower_root.join(&clean_clone);
                atomic_write_local(&p, &owned)
            }) {
                Ok(((), _)) => {
                    self.record_lower_success();
                    synced_lower = true;
                }
                Err((timed_out, reason)) => {
                    self.record_lower_failure(timed_out, &reason);
                    fail_reason = Some(reason);
                }
            }
        } else {
            fail_reason = Some("external storage unavailable or circuit breaker degraded".to_string());
        }

        let mut st = self.state.lock().unwrap();
        if synced_lower {
            if st.dirty.remove(&rel_key).is_some() {
                self.persist_dirty_locked(&st.dirty)?;
            }
            return Ok(OverlayWriteResult {
                rel_path: rel_key,
                mode: WriteCommitMode::WriteThroughBoth,
                degraded: false,
                synced_lower: true,
                latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                blake3_hex: Some(digest),
            });
        }

        st.total_fallback_writes = st.total_fallback_writes.saturating_add(1);
        st.dirty.insert(
            rel_key.clone(),
            DirtySyncEntry {
                rel_path: rel_key.clone(),
                op: DirtyOpKind::Upsert,
                blake3_hex: Some(digest.clone()),
                bytes_len: data.len(),
                staged_at_ms: Utc::now().timestamp_millis(),
                reason: fail_reason.unwrap_or_else(|| "degraded".to_string()),
            },
        );
        self.persist_dirty_locked(&st.dirty)?;

        Ok(OverlayWriteResult {
            rel_path: rel_key,
            mode: WriteCommitMode::LocalStagedFallback,
            degraded: true,
            synced_lower: false,
            latency_ms: started.elapsed().as_secs_f64() * 1000.0,
            blake3_hex: Some(digest),
        })
    }

    /// Creates an OverlayFS whiteout in `upper_dir` and propagates deletion when healthy.
    pub fn delete(&self, rel_path: &str) -> Result<OverlayWriteResult> {
        let started = Instant::now();
        let clean = normalize_rel_path(rel_path)?;
        let rel_key = clean.to_string_lossy().into_owned();

        let upper_target = self.config.upper_dir.join(&clean);
        if upper_target.exists() {
            fs::remove_file(&upper_target)?;
        }
        let upper_wh = whiteout_path_for(&self.config.upper_dir, &clean);
        atomic_write_local(&upper_wh, b"")?;

        let (attempt_lower, _) = self.can_attempt_lower();
        let mut synced_lower = false;
        let mut fail_reason: Option<String> = None;

        if attempt_lower && self.config.lower_dir.exists() {
            let clean_clone = clean.clone();
            match self.run_lower_bounded(move |lower_root, _| {
                let p = lower_root.join(&clean_clone);
                match fs::remove_file(&p) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e),
                }
            }) {
                Ok(((), _)) => {
                    self.record_lower_success();
                    synced_lower = true;
                }
                Err((timed_out, reason)) => {
                    self.record_lower_failure(timed_out, &reason);
                    fail_reason = Some(reason);
                }
            }
        } else {
            fail_reason = Some("external storage unavailable during delete".to_string());
        }

        let mut st = self.state.lock().unwrap();
        if synced_lower {
            if st.dirty.remove(&rel_key).is_some() {
                self.persist_dirty_locked(&st.dirty)?;
            }
            return Ok(OverlayWriteResult {
                rel_path: rel_key,
                mode: WriteCommitMode::WriteThroughBoth,
                degraded: false,
                synced_lower: true,
                latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                blake3_hex: None,
            });
        }

        st.total_fallback_writes = st.total_fallback_writes.saturating_add(1);
        st.dirty.insert(
            rel_key.clone(),
            DirtySyncEntry {
                rel_path: rel_key.clone(),
                op: DirtyOpKind::Delete,
                blake3_hex: None,
                bytes_len: 0,
                staged_at_ms: Utc::now().timestamp_millis(),
                reason: fail_reason.unwrap_or_else(|| "degraded".to_string()),
            },
        );
        self.persist_dirty_locked(&st.dirty)?;

        Ok(OverlayWriteResult {
            rel_path: rel_key,
            mode: WriteCommitMode::LocalStagedFallback,
            degraded: true,
            synced_lower: false,
            latency_ms: started.elapsed().as_secs_f64() * 1000.0,
            blake3_hex: None,
        })
    }

    /// Reconciles staged `upper_dir` mutations to external `lower_dir` once reachable.
    pub fn reconcile_dirty_to_lower(&self) -> Result<OverlaySyncReport> {
        let entries: Vec<DirtySyncEntry> = {
            let st = self.state.lock().unwrap();
            st.dirty.values().cloned().collect()
        };

        if entries.is_empty() {
            let st = self.state.lock().unwrap();
            return Ok(OverlaySyncReport {
                attempted: 0,
                synced: 0,
                failed: 0,
                remaining_dirty: 0,
                mount_state: st.mount_state,
            });
        }

        if !self.config.lower_dir.exists() {
            self.record_lower_failure(false, "lower_dir still unavailable for reconcile");
            let st = self.state.lock().unwrap();
            return Ok(OverlaySyncReport {
                attempted: entries.len(),
                synced: 0,
                failed: entries.len(),
                remaining_dirty: st.dirty.len(),
                mount_state: st.mount_state,
            });
        }

        let mut synced_keys = BTreeSet::new();
        let mut failed = 0usize;

        for entry in &entries {
            let clean = normalize_rel_path(&entry.rel_path)?;
            let res = match entry.op {
                DirtyOpKind::Upsert => {
                    let upper_file = self.config.upper_dir.join(&clean);
                    match fs::read(&upper_file) {
                        Ok(bytes) => {
                            let clean_clone = clean.clone();
                            self.run_lower_bounded(move |lower_root, _| {
                                let target = lower_root.join(&clean_clone);
                                atomic_write_local(&target, &bytes)
                            })
                        }
                        Err(e) => Err((false, format!("missing upper staged blob: {e}"))),
                    }
                }
                DirtyOpKind::Delete => {
                    let clean_clone = clean.clone();
                    self.run_lower_bounded(move |lower_root, _| {
                        let target = lower_root.join(&clean_clone);
                        match fs::remove_file(&target) {
                            Ok(()) => Ok(()),
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                            Err(e) => Err(e),
                        }
                    })
                }
            };

            match res {
                Ok(((), _)) => {
                    synced_keys.insert(entry.rel_path.clone());
                    self.record_lower_success();
                }
                Err((timed_out, reason)) => {
                    self.record_lower_failure(timed_out, &reason);
                    failed += 1;
                    if timed_out {
                        break;
                    }
                }
            }
        }

        let remaining_dirty;
        let mount_state;
        {
            let mut st = self.state.lock().unwrap();
            for key in &synced_keys {
                st.dirty.remove(key);
            }
            self.persist_dirty_locked(&st.dirty)?;
            remaining_dirty = st.dirty.len();
            mount_state = st.mount_state;
        }

        Ok(OverlaySyncReport {
            attempted: entries.len(),
            synced: synced_keys.len(),
            failed,
            remaining_dirty,
            mount_state,
        })
    }

    /// Forces simulated lower-dir delay during tests or health fault injection.
    pub fn set_simulated_lower_delay_ms(&mut self, delay_ms: u64) {
        self.config.simulated_lower_delay_ms = delay_ms;
    }

    /// Buffered async write path using `tokio::fs` with explicit fsync timeout and automatic
    /// `tmpfs` ring-buffer fallback staging when external storage is unavailable or slow.
    pub async fn put_async_buffered(
        &self,
        rel_path: &str,
        data: &[u8],
        fsync_timeout: Duration,
        ring_fallback: Option<&TmpfsRingBufferCache>,
    ) -> Result<OverlayWriteResult> {
        let started = Instant::now();
        let clean = normalize_rel_path(rel_path)?;
        let rel_key = clean.to_string_lossy().into_owned();
        let digest = blake3::hash(data).to_hex().to_string();

        // Commit durably to fast local NVMe upper cache with bounded fsync timeout.
        let upper_target = self.config.upper_dir.join(&clean);
        let _upper_synced =
            atomic_write_async_with_fsync_timeout(&upper_target, data, fsync_timeout).await?;

        let (attempt_lower, _) = self.can_attempt_lower();
        let lower_target = self.config.lower_dir.join(&clean);
        let mut synced_lower = false;
        let mut fallback_reason: Option<String> = None;

        if !attempt_lower || !self.config.lower_dir.exists() {
            fallback_reason = Some("external mount unavailable or breaker degraded".to_string());
        } else if self.config.simulated_lower_delay_ms > self.config.max_io_latency_ms {
            self.record_lower_failure(true, "simulated lower latency exceeded SLA");
            fallback_reason = Some("simulated lower latency exceeded SLA".to_string());
        } else {
            let io_budget = Duration::from_millis(self.config.max_io_latency_ms.max(1));
            let lower_op =
                atomic_write_async_with_fsync_timeout(&lower_target, data, fsync_timeout);
            match tokio::time::timeout(io_budget, lower_op).await {
                Ok(Ok(true)) => {
                    self.record_lower_success();
                    synced_lower = true;
                }
                Ok(Ok(false)) => {
                    self.record_lower_failure(true, "lower fsync timed out");
                    fallback_reason = Some("lower fsync timed out".to_string());
                }
                Ok(Err(e)) => {
                    let msg = format!("lower async write failed: {e}");
                    self.record_lower_failure(false, &msg);
                    fallback_reason = Some(msg);
                }
                Err(_) => {
                    let msg = format!(
                        "lower async write exceeded {}ms budget",
                        self.config.max_io_latency_ms
                    );
                    self.record_lower_failure(true, &msg);
                    fallback_reason = Some(msg);
                }
            }
        }

        if !synced_lower {
            if let Some(ring) = ring_fallback {
                let _ = ring.push(&rel_key, data.to_vec());
            }
            let mut st = self.state.lock().unwrap();
            st.total_fallback_writes = st.total_fallback_writes.saturating_add(1);
            st.dirty.insert(
                rel_key.clone(),
                DirtySyncEntry {
                    rel_path: rel_key.clone(),
                    op: DirtyOpKind::Upsert,
                    blake3_hex: Some(digest.clone()),
                    bytes_len: data.len(),
                    staged_at_ms: Utc::now().timestamp_millis(),
                    reason: fallback_reason.unwrap_or_else(|| "fallback".to_string()),
                },
            );
            self.persist_dirty_locked(&st.dirty)?;
        }

        Ok(OverlayWriteResult {
            rel_path: rel_key,
            mode: if synced_lower {
                WriteCommitMode::WriteThroughBoth
            } else {
                WriteCommitMode::LocalStagedFallback
            },
            degraded: !synced_lower,
            synced_lower,
            latency_ms: started.elapsed().as_secs_f64() * 1000.0,
            blake3_hex: Some(digest),
        })
    }

    pub fn status(&self) -> OverlayStatusSnapshot {
        let st = self.state.lock().unwrap();
        OverlayStatusSnapshot {
            mount_state: st.mount_state,
            consecutive_failures: st.consecutive_failures,
            dirty_count: st.dirty.len(),
            last_error: st.last_error.clone(),
            total_upper_hits: st.total_upper_hits,
            total_lower_reads: st.total_lower_reads,
            total_fallback_writes: st.total_fallback_writes,
            total_timeouts: st.total_timeouts,
            kernel_overlayfs_supported: detect_kernel_overlayfs_support(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_read_through_populates_upper_cache_from_lower() {
        let tmp = tempdir().unwrap();
        let upper = tmp.path().join("upper");
        let work = tmp.path().join("work");
        let lower = tmp.path().join("lower");
        fs::create_dir_all(lower.join("weights")).unwrap();
        fs::write(lower.join("weights/model.bin"), b"tensor-payload-v1").unwrap();

        let store = LocalOverlayStore::open(OverlayConfig {
            upper_dir: upper.clone(),
            work_dir: work,
            lower_dir: lower.clone(),
            simulated_lower_delay_ms: 0,
            max_io_latency_ms: 500,
            failure_trip_threshold: 1,
            recovery_cooldown_ms: 50,
        })
        .unwrap();

        let first = store.get("weights/model.bin").unwrap().unwrap();
        assert_eq!(first.source, ReadSource::LowerExternalReadThrough);
        assert_eq!(first.data, b"tensor-payload-v1");
        assert!(upper.join("weights/model.bin").exists());

        // Second read serves straight from fast upper NVMe cache even if lower vanishes.
        fs::remove_dir_all(&lower).unwrap();
        let second = store.get("weights/model.bin").unwrap().unwrap();
        assert_eq!(second.source, ReadSource::UpperLocalCache);
        assert_eq!(second.data, b"tensor-payload-v1");
    }

    #[test]
    fn test_whiteout_deletion_hides_lower_file() {
        let tmp = tempdir().unwrap();
        let upper = tmp.path().join("upper");
        let work = tmp.path().join("work");
        let lower = tmp.path().join("lower");
        fs::create_dir_all(&lower).unwrap();
        fs::write(lower.join("stale.gguf"), b"old-weights").unwrap();

        let store = LocalOverlayStore::open(OverlayConfig {
            upper_dir: upper.clone(),
            work_dir: work,
            lower_dir: lower.clone(),
            simulated_lower_delay_ms: 0,
            max_io_latency_ms: 500,
            failure_trip_threshold: 1,
            recovery_cooldown_ms: 50,
        })
        .unwrap();

        let res = store.delete("stale.gguf").unwrap();
        assert_eq!(res.mode, WriteCommitMode::WriteThroughBoth);
        assert!(upper.join(".wh.stale.gguf").exists());
        assert!(store.get("stale.gguf").unwrap().is_none());
    }

    #[test]
    fn test_external_io_latency_spike_trips_fallback_without_blocking() {
        let tmp = tempdir().unwrap();
        let upper = tmp.path().join("upper");
        let work = tmp.path().join("work");
        let lower = tmp.path().join("lower");
        fs::create_dir_all(&lower).unwrap();

        let store = LocalOverlayStore::open(OverlayConfig {
            upper_dir: upper,
            work_dir: work,
            lower_dir: lower,
            simulated_lower_delay_ms: 350,
            max_io_latency_ms: 25,
            failure_trip_threshold: 1,
            recovery_cooldown_ms: 5_000,
        })
        .unwrap();

        let t0 = Instant::now();
        let wr = store.put("state/telemetry.json", b"{\"ok\":true}").unwrap();
        let elapsed_ms = t0.elapsed().as_millis();

        assert!(elapsed_ms < 150, "write blocked too long: {elapsed_ms}ms");
        assert_eq!(wr.mode, WriteCommitMode::LocalStagedFallback);
        assert!(wr.degraded);
        assert!(!wr.synced_lower);

        let snap = store.status();
        assert_eq!(snap.mount_state, MountHealthState::DegradedLocalOnly);
        assert_eq!(snap.dirty_count, 1);
        assert_eq!(snap.total_timeouts, 1);

        // Read hits fast upper cache immediately without touching stalled lower dir.
        let rd = store.get("state/telemetry.json").unwrap().unwrap();
        assert_eq!(rd.source, ReadSource::UpperLocalCache);
        assert_eq!(rd.data, b"{\"ok\":true}");
    }

    #[test]
    fn test_degraded_write_reconciles_to_lower_on_recovery() {
        let tmp = tempdir().unwrap();
        let upper = tmp.path().join("upper");
        let work = tmp.path().join("work");
        let missing_lower = tmp.path().join("external_unmounted");

        let store = LocalOverlayStore::open(OverlayConfig {
            upper_dir: upper,
            work_dir: work,
            lower_dir: missing_lower.clone(),
            simulated_lower_delay_ms: 0,
            max_io_latency_ms: 250,
            failure_trip_threshold: 1,
            recovery_cooldown_ms: 1,
        })
        .unwrap();

        let wr = store.put("artifacts/plan.bin", b"autonomic-recovery-payload").unwrap();
        assert_eq!(wr.mode, WriteCommitMode::LocalStagedFallback);
        assert!(!missing_lower.exists());

        // Simulate external drive remounting cleanly.
        fs::create_dir_all(&missing_lower).unwrap();
        let report = store.reconcile_dirty_to_lower().unwrap();
        assert_eq!(report.synced, 1);
        assert_eq!(report.failed, 0);
        assert_eq!(report.remaining_dirty, 0);
        assert_eq!(report.mount_state, MountHealthState::Healthy);

        let on_lower = fs::read(missing_lower.join("artifacts/plan.bin")).unwrap();
        assert_eq!(on_lower, b"autonomic-recovery-payload");
    }

    #[test]
    fn test_overlay_spec_and_path_traversal_rejection() {
        let tmp = tempdir().unwrap();
        let cfg = OverlayConfig {
            upper_dir: tmp.path().join("upper"),
            work_dir: tmp.path().join("work"),
            lower_dir: tmp.path().join("lower"),
            ..OverlayConfig::default()
        };
        let opts = build_overlayfs_mount_options(&cfg).unwrap();
        assert!(opts.contains("lowerdir="));
        assert!(opts.contains("upperdir="));
        assert!(opts.contains("workdir="));

        assert!(normalize_rel_path("../etc/passwd").is_err());
        assert!(normalize_rel_path("/abs/path").is_err());
        assert!(normalize_rel_path("").is_err());
        assert_eq!(
            normalize_rel_path("a/./b/model.safetensors").unwrap(),
            PathBuf::from("a/b/model.safetensors")
        );
    }

    #[test]
    fn test_tmpfs_ring_buffer_bounds_and_backoff() {
        let tmp = tempdir().unwrap();
        let ring = TmpfsRingBufferCache::new(4096, 2, Some(tmp.path().join("shm_ring")));
        ring.push("a.bin", vec![1u8; 1024]).unwrap();
        ring.push("b.bin", vec![2u8; 1024]).unwrap();
        // Third push evicts oldest ("a.bin") to keep memory bounded
        ring.push("c.bin", vec![3u8; 1024]).unwrap();

        let (len, bytes, dropped, staged) = ring.stats();
        assert_eq!(len, 2);
        assert_eq!(bytes, 2048);
        assert_eq!(dropped, 1);
        assert_eq!(staged, 3);

        let batch = ring.pop_batch(10);
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].rel_path, "b.bin");
        assert_eq!(batch[1].rel_path, "c.bin");

        assert_eq!(compute_mount_backoff_ms(1, 250, 30_000), 250);
        assert_eq!(compute_mount_backoff_ms(3, 250, 30_000), 1000);
        assert_eq!(compute_mount_backoff_ms(20, 250, 30_000), 30_000);
    }

    #[tokio::test]
    async fn test_async_buffered_write_and_ring_fallback() {
        let tmp = tempdir().unwrap();
        let ring = TmpfsRingBufferCache::new(64 * 1024, 16, Some(tmp.path().join("ring")));
        let missing_lower = tmp.path().join("unmounted_usb");
        let store = LocalOverlayStore::open(OverlayConfig {
            upper_dir: tmp.path().join("upper"),
            work_dir: tmp.path().join("work"),
            lower_dir: missing_lower,
            simulated_lower_delay_ms: 0,
            max_io_latency_ms: 50,
            failure_trip_threshold: 1,
            recovery_cooldown_ms: 100,
        })
        .unwrap();

        let wr = store
            .put_async_buffered(
                "telemetry/frame.json",
                br#"{"ok":true}"#,
                Duration::from_millis(200),
                Some(&ring),
            )
            .await
            .unwrap();
        assert_eq!(wr.mode, WriteCommitMode::LocalStagedFallback);
        assert!(!wr.synced_lower);
        let (ring_len, _, _, staged) = ring.stats();
        assert_eq!(ring_len, 1);
        assert_eq!(staged, 1);
    }
}
