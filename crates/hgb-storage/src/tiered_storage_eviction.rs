//! # tiered_storage_eviction.rs - Automated Partition Offloading & Tiered Storage Eviction Engine
//!
//! Production-grade partition pressure monitoring (`libc::statvfs`), deterministic asset
//! staleness classification, streaming Zstandard/Deflate cold-tier offloading with BLAKE3
//! round-trip verification, SQLite WAL manifest indexing, and lossless transparent hydration.
//!
//! ## Core Guarantees
//! 1. **Real Kernel Telemetry (`StatvfsMonitor`)**: Uses `libc::statvfs` on the configured
//!    primary mount (default `/`) to compute total, used, available bytes and utilization %.
//! 2. **Deterministic Asset Classification & Exclude Guards**:
//!    - Targets stale PGO training profiles (`*.profraw`, `*.profdata`, `pgo-profiles/`,
//!      `pgo_data/`, `target/pgo*`) and stale Vector/AST snapshots (`*.lance`,
//!      `*.snapshot.json`, `*.vec`, `failing_ast_snapshots/*.json`,
//!      `lancedb*/**/*.parquet|*.lance`).
//!    - Unconditionally excludes source/runtime invariants (`*.rs`, `*.mojo`, `Cargo.*`,
//!      `.git`, `*.db`, `*.db-wal`, `*.db-shm`, `*.sqlite`, cold-tier artifacts).
//! 3. **Zero-Data-Loss Atomic Offload & Verification**:
//!    - Computes BLAKE3 digest and `(size, mtime_secs)` prior to compression.
//!    - Streams compressed archive (`.hgbzst`) to secondary storage with `.meta.json` sidecar.
//!    - Decompresses and verifies BLAKE3 digest + exact byte count 100% BEFORE recording
//!      in SQLite WAL (`tiered_offload_manifest` in `tiered_eviction_index.db`) and unlinking
//!      the primary Ext4 file.
//! 4. **Lossless Re-Hydration**:
//!    - Restores exact original bytes from `.hgbzst` back to the primary or target path,
//!      verifies BLAKE3 integrity, and updates SQLite hydration telemetry.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::mem::MaybeUninit;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use hgb_core::error::{HgbError, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

// ============================================================================
// 1. Constants & Defaults
// ============================================================================

/// Default primary mount monitored for storage pressure.
pub const DEFAULT_MOUNT_PATH: &str = "/";

/// Default root partition usage percentage that triggers automated offloading.
pub const DEFAULT_EVICTION_THRESHOLD_PCT: f64 = 80.0;

/// Default secondary cold-tier storage root on external / high-capacity storage.
pub const DEFAULT_COLD_TIER_ROOT: &str = "/media/toshiba/Lexar/hagibis-cold-tier";

/// Default staleness age in seconds (60 minutes).
pub const DEFAULT_STALE_AFTER_SECS: u64 = 3600;

/// Default SQLite WAL index filename stored inside `runtime_dir`.
pub const DEFAULT_INDEX_DB_FILENAME: &str = "tiered_eviction_index.db";

/// Default background polling interval in seconds for `spawn_eviction_loop`.
pub const DEFAULT_POLL_INTERVAL_SECS: u64 = 60;

/// Extension used for Zstandard-compressed cold-tier archives.
pub const OFFLOAD_ARCHIVE_EXT: &str = "hgbzst";

/// Extension used for Deflate-compressed cold-tier archives.
pub const OFFLOAD_DEFLATE_EXT: &str = "hgbgz";

/// Extension used for cold-tier JSON metadata sidecars.
pub const OFFLOAD_SIDECAR_EXT: &str = "meta.json";

/// Extension used for optional primary-tier pointer files.
pub const OFFLOAD_POINTER_EXT: &str = "hgb.offloaded";

/// Streaming buffer size (64 KiB) for hashing and compression pipelines.
const STREAM_BUFFER_SIZE: usize = 64 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// ============================================================================
// 2. POSIX statvfs Partition Monitor
// ============================================================================

/// Real-time filesystem capacity telemetry returned by [`StatvfsMonitor`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PartitionUsage {
    /// Mount or probed path passed to `libc::statvfs`.
    pub mount_path: PathBuf,
    /// Total filesystem capacity in bytes (`f_blocks * f_frsize`).
    pub total_bytes: u64,
    /// Available capacity for unprivileged processes in bytes (`f_bavail * f_frsize`).
    pub available_bytes: u64,
    /// Used filesystem bytes (`(f_blocks - f_bfree) * f_frsize`).
    pub used_bytes: u64,
    /// Effective utilization percentage (`0.0..=100.0`).
    pub used_pct: f64,
    /// Whether `used_pct >= threshold_pct` (or forced override threshold).
    pub exceeds_threshold: bool,
}

/// POSIX `libc::statvfs` monitor for primary filesystem capacity enforcement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatvfsMonitor {
    /// Target mount point or path on the monitored partition (default `/`).
    pub mount_path: PathBuf,
    /// Utilization threshold percentage that activates offloading (default `80.0`).
    pub threshold_pct: f64,
    /// Optional threshold override for tests simulating pressure or raising threshold.
    pub force_threshold_pct: Option<f64>,
}

impl Default for StatvfsMonitor {
    fn default() -> Self {
        Self {
            mount_path: PathBuf::from(DEFAULT_MOUNT_PATH),
            threshold_pct: DEFAULT_EVICTION_THRESHOLD_PCT,
            force_threshold_pct: None,
        }
    }
}

impl StatvfsMonitor {
    /// Creates a new monitor for `mount_path` with `threshold_pct`.
    pub fn new(mount_path: impl Into<PathBuf>, threshold_pct: f64) -> Self {
        Self {
            mount_path: mount_path.into(),
            threshold_pct,
            force_threshold_pct: None,
        }
    }

    /// Sets a threshold override (primarily for tests on low-usage temp mounts or `/` gating).
    pub fn with_force_threshold_pct(mut self, force_threshold_pct: Option<f64>) -> Self {
        self.force_threshold_pct = force_threshold_pct;
        self
    }

    /// Returns the active threshold percentage (`force_threshold_pct` if set, else `threshold_pct`).
    pub fn effective_threshold_pct(&self) -> f64 {
        self.force_threshold_pct.unwrap_or(self.threshold_pct)
    }

    /// Probes the configured [`StatvfsMonitor::mount_path`] via `libc::statvfs`.
    pub fn probe(&self) -> Result<PartitionUsage> {
        Self::probe_path(&self.mount_path, self.effective_threshold_pct())
    }

    /// Probes any path via `libc::statvfs` and compares utilization against `threshold_pct`.
    pub fn probe_path(path: &Path, threshold_pct: f64) -> Result<PartitionUsage> {
        let path_str = path.to_str().ok_or_else(|| {
            HgbError::InvalidInput(format!("Non-UTF8 mount path: {}", path.display()))
        })?;
        let c_path = CString::new(path_str)
            .map_err(|e| HgbError::InvalidInput(format!("Invalid mount path CString: {}", e)))?;

        let mut stat_buf = MaybeUninit::<libc::statvfs>::zeroed();
        // SAFETY: `c_path` is a valid NUL-terminated string and `stat_buf` points to
        // properly aligned writable `libc::statvfs` memory.
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), stat_buf.as_mut_ptr()) };
        if rc != 0 {
            return Err(HgbError::Io(io::Error::last_os_error()));
        }
        // SAFETY: `libc::statvfs` returned 0, guaranteeing `stat_buf` was initialized.
        let stat = unsafe { stat_buf.assume_init() };

        let frsize = if stat.f_frsize > 0 {
            stat.f_frsize as u64
        } else {
            stat.f_bsize as u64
        };

        let total_blocks = stat.f_blocks as u64;
        let avail_blocks = stat.f_bavail as u64;
        let free_blocks_system = stat.f_bfree as u64;

        let total_bytes = total_blocks.saturating_mul(frsize);
        let available_bytes = avail_blocks.saturating_mul(frsize);
        let used_bytes = total_blocks
            .saturating_sub(free_blocks_system)
            .saturating_mul(frsize);

        let used_pct = if total_blocks > 0 {
            (100.0 - (avail_blocks as f64 / total_blocks as f64) * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };

        Ok(PartitionUsage {
            mount_path: path.to_path_buf(),
            total_bytes,
            available_bytes,
            used_bytes,
            used_pct,
            exceeds_threshold: used_pct >= threshold_pct,
        })
    }
}

// ============================================================================
// 3. Asset Classification, Exclude Guards & Domain Models
// ============================================================================

/// Tiered eviction asset categories eligible for cold offloading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OffloadAssetCategory {
    /// PGO raw/merged profile files (`*.profraw`, `*.profdata`, `pgo-profiles/`, `pgo_data/`, `target/pgo*`).
    PgoProfile,
    /// Vector indices & AST snapshots (`*.lance`, `*.snapshot.json`, `*.vec`, `failing_ast_snapshots/*.json`, `lancedb*/**/*.parquet|*.lance`).
    VectorAstSnapshot,
}

impl OffloadAssetCategory {
    /// Canonical directory/DB slug for this asset category.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PgoProfile => "pgo_profiles",
            Self::VectorAstSnapshot => "vector_ast_snapshots",
        }
    }

    /// Parses a category string stored in SQLite or sidecar JSON.
    pub fn from_db_str(s: &str) -> Result<Self> {
        match s {
            "pgo_profiles" | "PgoProfile" => Ok(Self::PgoProfile),
            "vector_ast_snapshots" | "VectorAstSnapshot" => Ok(Self::VectorAstSnapshot),
            other => Err(HgbError::InvalidInput(format!(
                "Unknown offload asset category: {}",
                other
            ))),
        }
    }
}

/// Compression codec used for cold-tier archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvictionCompressionCodec {
    /// Zstandard streaming compression (`.hgbzst`).
    Zstd,
    /// Gzip/Deflate streaming compression (`.hgbgz`).
    Deflate,
}

impl EvictionCompressionCodec {
    /// Canonical codec name stored in metadata and SQLite.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Deflate => "deflate",
        }
    }

    /// Archive file extension for this codec.
    pub fn archive_ext(&self) -> &'static str {
        match self {
            Self::Zstd => OFFLOAD_ARCHIVE_EXT,
            Self::Deflate => OFFLOAD_DEFLATE_EXT,
        }
    }

    /// Parses a codec string from SQLite or sidecar JSON.
    pub fn from_db_str(s: &str) -> Result<Self> {
        match s {
            "zstd" | "Zstd" => Ok(Self::Zstd),
            "deflate" | "Deflate" | "gzip" => Ok(Self::Deflate),
            other => Err(HgbError::InvalidInput(format!(
                "Unknown eviction compression codec: {}",
                other
            ))),
        }
    }
}

/// Lifecycle state recorded in SQLite `tiered_offload_manifest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssetOffloadStatus {
    /// Compressed and verified on secondary cold storage; primary file unlinked.
    Offloaded,
    /// Restored to primary storage and verified against BLAKE3 digest.
    Hydrated,
}

impl AssetOffloadStatus {
    /// Canonical status string stored in SQLite.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Offloaded => "OFFLOADED",
            Self::Hydrated => "HYDRATED",
        }
    }

    /// Parses status string from SQLite.
    pub fn from_db_str(s: &str) -> Result<Self> {
        match s {
            "OFFLOADED" => Ok(Self::Offloaded),
            "HYDRATED" => Ok(Self::Hydrated),
            other => Err(HgbError::InvalidInput(format!(
                "Unknown asset offload status: {}",
                other
            ))),
        }
    }
}

/// Returns `true` if `path` matches an unconditional protection guard and must NEVER be evicted.
///
/// Guards cover:
/// - Any path component `.git`
/// - `Cargo.*` manifests/locks (`Cargo.toml`, `Cargo.lock`, etc.)
/// - Rust / Mojo sources (`*.rs`, `*.mojo`)
/// - SQLite databases and WAL/SHM journals (`*.db`, `*.db-wal`, `*.db-shm`, `*.db-journal`, `*.sqlite`, `*.sqlite3`)
/// - Already-offloaded cold archives and pointer stubs (`*.hgbzst`, `*.hgbgz`, `*.hgb.offloaded`)
pub fn is_excluded_path(path: &Path) -> bool {
    for component in path.components() {
        if let Component::Normal(part) = component {
            if part == ".git" {
                return true;
            }
        }
    }

    let file_name = match path.file_name().and_then(|s| s.to_str()) {
        Some(name) => name,
        None => return true,
    };

    if file_name.starts_with("Cargo.") {
        return true;
    }

    let lower_name = file_name.to_ascii_lowercase();
    if lower_name.ends_with(".hgb.offloaded")
        || lower_name.ends_with(".hgbzst")
        || lower_name.ends_with(".hgbgz")
        || lower_name.ends_with(".db-wal")
        || lower_name.ends_with(".db-shm")
        || lower_name.ends_with(".db-journal")
    {
        return true;
    }

    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        let lower_ext = ext.to_ascii_lowercase();
        if matches!(
            lower_ext.as_str(),
            "rs" | "mojo" | "db" | "sqlite" | "sqlite3" | "hgbzst" | "hgbgz" | "offloaded"
        ) {
            return true;
        }
    }

    false
}

/// Classifies `path` into an [`OffloadAssetCategory`] if eligible and not excluded.
pub fn classify_asset_path(path: &Path) -> Option<OffloadAssetCategory> {
    if is_excluded_path(path) {
        return None;
    }

    let file_name_lower = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())?;
    let ext_lower = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    // Direct extension / suffix matches
    if ext_lower == "profraw" || ext_lower == "profdata" {
        return Some(OffloadAssetCategory::PgoProfile);
    }
    if ext_lower == "lance" || ext_lower == "vec" || file_name_lower.ends_with(".snapshot.json") {
        return Some(OffloadAssetCategory::VectorAstSnapshot);
    }

    // Ancestor directory context checks
    let dir_parts: Vec<String> = path
        .parent()
        .map(|p| {
            p.components()
                .filter_map(|c| match c {
                    Component::Normal(os) => os.to_str().map(|s| s.to_ascii_lowercase()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    for (idx, part) in dir_parts.iter().enumerate() {
        if part == "pgo-profiles" || part == "pgo_data" {
            return Some(OffloadAssetCategory::PgoProfile);
        }
        if idx > 0 && dir_parts[idx - 1] == "target" && part.starts_with("pgo") {
            return Some(OffloadAssetCategory::PgoProfile);
        }
        if part == "failing_ast_snapshots" && ext_lower == "json" {
            return Some(OffloadAssetCategory::VectorAstSnapshot);
        }
        if part.starts_with("lancedb") && (ext_lower == "parquet" || ext_lower == "lance") {
            return Some(OffloadAssetCategory::VectorAstSnapshot);
        }
    }

    None
}

/// Candidate file discovered by the deterministic staleness scanner.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScannedAssetCandidate {
    /// Path on primary storage.
    pub path: PathBuf,
    /// Classified asset category.
    pub category: OffloadAssetCategory,
    /// Uncompressed file size in bytes.
    pub size_bytes: u64,
    /// File modification timestamp in Unix epoch seconds.
    pub mtime_secs: u64,
    /// Observed age in seconds (`now_secs - mtime_secs`).
    pub age_secs: u64,
    /// Whether `age_secs >= stale_after_secs`.
    pub is_stale: bool,
}

/// JSON metadata written to `<archive>.meta.json` alongside `.hgbzst` in secondary storage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ColdSidecarMetadata {
    pub asset_id: String,
    pub original_path: PathBuf,
    pub category: OffloadAssetCategory,
    pub blake3_hash: String,
    pub codec: EvictionCompressionCodec,
    pub original_bytes: u64,
    pub compressed_bytes: u64,
    pub mtime_secs: u64,
    pub cold_archive_path: PathBuf,
    pub offloaded_at_secs: u64,
}

/// Optional `.hgb.offloaded` pointer metadata left at primary path if enabled.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OffloadedPointerStub {
    pub asset_id: String,
    pub original_path: PathBuf,
    pub blake3_hash: String,
    pub cold_archive_path: PathBuf,
    pub offloaded_at_secs: u64,
}

/// Persistent row in SQLite WAL table `tiered_offload_manifest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OffloadedAssetRecord {
    pub asset_id: String,
    pub original_path: PathBuf,
    pub category: OffloadAssetCategory,
    pub blake3_hash: String,
    pub codec: EvictionCompressionCodec,
    pub original_bytes: u64,
    pub compressed_bytes: u64,
    pub mtime_secs: u64,
    pub cold_archive_path: PathBuf,
    pub sidecar_meta_path: PathBuf,
    pub pointer_path: Option<PathBuf>,
    pub status: AssetOffloadStatus,
    pub hydration_count: u64,
    pub offloaded_at_secs: u64,
    pub last_hydrated_at_secs: Option<u64>,
}

/// Configuration for [`TieredStorageEvictionDaemon`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TieredEvictionConfig {
    /// Primary mount monitored via `libc::statvfs` (default `/`).
    pub primary_mount: PathBuf,
    /// Utilization percentage threshold triggering eviction (default `80.0`).
    pub threshold_pct: f64,
    /// Optional test override threshold percentage (default `None`).
    pub force_threshold_pct: Option<f64>,
    /// Primary directories scanned for stale PGO & Vector/AST assets.
    pub scan_roots: Vec<PathBuf>,
    /// Secondary storage root directory for compressed cold archives.
    pub cold_tier_root: PathBuf,
    /// Runtime directory where `tiered_eviction_index.db` (SQLite WAL) is stored.
    pub runtime_dir: PathBuf,
    /// Minimum age in seconds before an asset is considered stale (default `3600`).
    pub stale_after_secs: u64,
    /// Optional byte reclamation quota per pass.
    pub max_bytes_to_reclaim: Option<u64>,
    /// Explicit opt-in allowing non-stale classified assets to be evicted ONLY if
    /// `max_bytes_to_reclaim` is configured and stale assets alone do not meet it (default `false`).
    pub allow_aggressive_non_stale_eviction: bool,
    /// Compression codec for cold archives (default `Zstd`).
    pub codec: EvictionCompressionCodec,
    /// Zstandard compression level (default `3`).
    pub zstd_level: i32,
    /// Whether to write `.hgb.offloaded` pointer files alongside unlinked primary paths (default `false`).
    pub write_pointer_file: bool,
    /// Dry-run planning mode: scans and reports candidates without writing or deleting (default `false`).
    pub dry_run: bool,
    /// Polling interval in seconds for [`TieredStorageEvictionDaemon::spawn_eviction_loop`].
    pub poll_interval_secs: u64,
}

impl Default for TieredEvictionConfig {
    fn default() -> Self {
        Self {
            primary_mount: PathBuf::from(DEFAULT_MOUNT_PATH),
            threshold_pct: DEFAULT_EVICTION_THRESHOLD_PCT,
            force_threshold_pct: None,
            scan_roots: Vec::new(),
            cold_tier_root: PathBuf::from(DEFAULT_COLD_TIER_ROOT),
            runtime_dir: std::env::temp_dir().join("hagibis-runtime"),
            stale_after_secs: DEFAULT_STALE_AFTER_SECS,
            max_bytes_to_reclaim: None,
            allow_aggressive_non_stale_eviction: false,
            codec: EvictionCompressionCodec::Zstd,
            zstd_level: 3,
            write_pointer_file: false,
            dry_run: false,
            poll_interval_secs: DEFAULT_POLL_INTERVAL_SECS,
        }
    }
}

/// Summary of one [`TieredStorageEvictionDaemon::evaluate_and_evict_once`] or `offload_stale_assets` pass.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvictionPassReport {
    pub partition_usage: PartitionUsage,
    pub threshold_triggered: bool,
    pub scanned_files: usize,
    pub candidate_files: usize,
    pub offloaded_files: usize,
    pub skipped_non_stale: usize,
    pub skipped_excluded: usize,
    pub bytes_reclaimed_primary: u64,
    pub bytes_written_cold: u64,
    pub offloaded_records: Vec<OffloadedAssetRecord>,
    pub errors: Vec<String>,
    pub duration_ms: u64,
}

/// Receipt returned after lossless re-hydration of an offloaded asset.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HydrationReport {
    pub asset_id: String,
    pub original_path: PathBuf,
    pub restored_path: PathBuf,
    pub blake3_hash: String,
    pub restored_bytes: u64,
    pub hydration_count: u64,
    pub verified: bool,
}

/// Cumulative daemon & manifest telemetry returned by [`TieredStorageEvictionDaemon::stats`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TieredEvictionStats {
    pub partition_usage: PartitionUsage,
    pub offloaded_assets_count: usize,
    pub hydrated_assets_count: usize,
    pub total_hydrations: u64,
    pub total_primary_bytes_reclaimed: u64,
    pub total_cold_bytes_stored: u64,
    pub evaluation_passes: u64,
    pub eviction_passes_triggered: u64,
    pub index_db_path: PathBuf,
    pub cold_tier_root: PathBuf,
}

// ============================================================================
// 4. TieredStorageEvictionDaemon Implementation
// ============================================================================

/// Automatic partition offloading, SQLite WAL manifest, and lossless hydration daemon.
pub struct TieredStorageEvictionDaemon {
    config: TieredEvictionConfig,
    monitor: StatvfsMonitor,
    index_db_path: PathBuf,
    db_conn: Arc<Mutex<Connection>>,
}

impl TieredStorageEvictionDaemon {
    /// Initializes the daemon, opens `<runtime_dir>/tiered_eviction_index.db` in WAL mode,
    /// and ensures the `tiered_offload_manifest` schema exists.
    pub fn new(config: TieredEvictionConfig) -> Result<Self> {
        fs::create_dir_all(&config.runtime_dir)?;
        let index_db_path = config.runtime_dir.join(DEFAULT_INDEX_DB_FILENAME);

        let conn = Connection::open(&index_db_path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS tiered_offload_manifest (
                asset_id              TEXT PRIMARY KEY,
                original_path         TEXT NOT NULL UNIQUE,
                category              TEXT NOT NULL,
                blake3_hash           TEXT NOT NULL,
                codec                 TEXT NOT NULL,
                original_bytes        INTEGER NOT NULL,
                compressed_bytes      INTEGER NOT NULL,
                mtime_secs            INTEGER NOT NULL,
                cold_archive_path     TEXT NOT NULL,
                sidecar_meta_path     TEXT NOT NULL,
                pointer_path          TEXT,
                status                TEXT NOT NULL,
                hydration_count       INTEGER NOT NULL DEFAULT 0,
                offloaded_at_secs     INTEGER NOT NULL,
                last_hydrated_at_secs INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_tiered_manifest_status
                ON tiered_offload_manifest(status);

            CREATE INDEX IF NOT EXISTS idx_tiered_manifest_category
                ON tiered_offload_manifest(category);

            CREATE TABLE IF NOT EXISTS tiered_eviction_meta (
                meta_key TEXT PRIMARY KEY,
                meta_val INTEGER NOT NULL DEFAULT 0
            );

            INSERT OR IGNORE INTO tiered_eviction_meta (meta_key, meta_val)
            VALUES ('evaluation_passes', 0), ('eviction_passes_triggered', 0);
            ",
        )?;

        let monitor = StatvfsMonitor::new(&config.primary_mount, config.threshold_pct)
            .with_force_threshold_pct(config.force_threshold_pct);

        Ok(Self {
            config,
            monitor,
            index_db_path,
            db_conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Returns a reference to the `StatvfsMonitor`.
    pub fn monitor(&self) -> &StatvfsMonitor {
        &self.monitor
    }

    /// Returns the active daemon configuration.
    pub fn config(&self) -> &TieredEvictionConfig {
        &self.config
    }

    /// Returns the path to `<runtime_dir>/tiered_eviction_index.db`.
    pub fn index_db_path(&self) -> &Path {
        &self.index_db_path
    }

    /// Evaluates primary partition usage via `libc::statvfs`; if utilization meets or exceeds
    /// the configured threshold, executes stale asset offloading and returns a detailed report.
    /// When below threshold, skips all deletions/offloading and returns `threshold_triggered = false`.
    pub fn evaluate_and_evict_once(&self) -> Result<EvictionPassReport> {
        let start = Instant::now();
        let usage = self.monitor.probe()?;
        self.increment_meta_counter("evaluation_passes")?;

        if !usage.exceeds_threshold {
            return Ok(EvictionPassReport {
                partition_usage: usage,
                threshold_triggered: false,
                scanned_files: 0,
                candidate_files: 0,
                offloaded_files: 0,
                skipped_non_stale: 0,
                skipped_excluded: 0,
                bytes_reclaimed_primary: 0,
                bytes_written_cold: 0,
                offloaded_records: Vec::new(),
                errors: Vec::new(),
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }

        self.increment_meta_counter("eviction_passes_triggered")?;
        self.execute_offload_pass(usage, true, start)
    }

    /// Runs the deterministic staleness scanner and atomic offloading pipeline directly.
    pub fn offload_stale_assets(&self) -> Result<EvictionPassReport> {
        let start = Instant::now();
        let usage = self.monitor.probe()?;
        let triggered = usage.exceeds_threshold;
        self.increment_meta_counter("evaluation_passes")?;
        self.increment_meta_counter("eviction_passes_triggered")?;
        self.execute_offload_pass(usage, triggered, start)
    }

    /// Deterministically scans `scan_roots` for eligible PGO and Vector/AST assets.
    ///
    /// Returns `(scanned_files, skipped_excluded, candidates)`.
    pub fn scan_candidates(&self) -> Result<(usize, usize, Vec<ScannedAssetCandidate>)> {
        let now_secs = current_unix_secs();
        let mut scanned_files = 0usize;
        let mut skipped_excluded = 0usize;
        let mut candidates = Vec::new();
        let mut visited_dirs: HashSet<(u64, u64)> = HashSet::new();
        let mut seen_paths: HashSet<PathBuf> = HashSet::new();

        let cold_root_norm = normalize_existing_or_parent(&self.config.cold_tier_root);

        for root in &self.config.scan_roots {
            if !root.exists() {
                continue;
            }
            self.walk_scan_dir(
                root,
                &cold_root_norm,
                now_secs,
                &mut visited_dirs,
                &mut seen_paths,
                &mut scanned_files,
                &mut skipped_excluded,
                &mut candidates,
            )?;
        }

        // Deterministic sort: stale first, oldest first, largest first, path lexical order.
        candidates.sort_by(|a, b| {
            b.is_stale
                .cmp(&a.is_stale)
                .then_with(|| Reverse(a.age_secs).cmp(&Reverse(b.age_secs)))
                .then_with(|| Reverse(a.size_bytes).cmp(&Reverse(b.size_bytes)))
                .then_with(|| a.path.cmp(&b.path))
        });

        Ok((scanned_files, skipped_excluded, candidates))
    }

    /// Losslessly re-hydrates an offloaded asset identified by `asset_id` (or fallback `original_path` string).
    pub fn hydrate_asset(
        &self,
        asset_id: &str,
        target_path: Option<&Path>,
    ) -> Result<HydrationReport> {
        let record = self
            .lookup_record_by_id_or_path(asset_id)?
            .ok_or_else(|| {
                HgbError::NotFound(format!(
                    "No offloaded asset found in manifest for identifier '{}'",
                    asset_id
                ))
            })?;
        self.hydrate_record(&record, target_path)
    }

    /// Losslessly re-hydrates an offloaded asset using its original primary filesystem path.
    pub fn hydrate_by_original_path<P: AsRef<Path>>(
        &self,
        original_path: P,
        target_path: Option<&Path>,
    ) -> Result<HydrationReport> {
        let orig = original_path.as_ref();
        let norm = normalize_existing_or_parent(orig);
        let orig_str = orig.to_string_lossy().to_string();
        let norm_str = norm.to_string_lossy().to_string();

        let record = {
            let conn = self.lock_db()?;
            Self::query_record_by_original_path(&conn, &orig_str, &norm_str)?
        };

        let record = match record {
            Some(rec) => rec,
            None => {
                // Fallback: resolve via optional `.hgb.offloaded` pointer stub if present
                let pointer_path = pointer_path_for(orig);
                if pointer_path.exists() {
                    let stub: OffloadedPointerStub =
                        serde_json::from_slice(&fs::read(&pointer_path)?)
                            .map_err(|e| HgbError::Serialization(e.to_string()))?;
                    self.lookup_record_by_id_or_path(&stub.asset_id)?
                        .ok_or_else(|| {
                            HgbError::NotFound(format!(
                                "Pointer exists at '{}' for asset '{}' but SQLite manifest entry is missing",
                                pointer_path.display(),
                                stub.asset_id
                            ))
                        })?
                } else {
                    return Err(HgbError::NotFound(format!(
                        "No offloaded asset found in manifest for path '{}'",
                        orig.display()
                    )));
                }
            }
        };

        self.hydrate_record(&record, target_path)
    }

    /// Lists all assets currently in `OFFLOADED` status from the SQLite WAL manifest.
    pub fn list_offloaded_assets(&self) -> Result<Vec<OffloadedAssetRecord>> {
        self.list_manifest_records(Some(AssetOffloadStatus::Offloaded))
    }

    /// Lists manifest records optionally filtered by [`AssetOffloadStatus`].
    pub fn list_manifest_records(
        &self,
        status_filter: Option<AssetOffloadStatus>,
    ) -> Result<Vec<OffloadedAssetRecord>> {
        let conn = self.lock_db()?;
        let mut records = Vec::new();
        match status_filter {
            Some(status) => {
                let mut stmt = conn.prepare(
                    "SELECT asset_id, original_path, category, blake3_hash, codec,
                            original_bytes, compressed_bytes, mtime_secs,
                            cold_archive_path, sidecar_meta_path, pointer_path,
                            status, hydration_count, offloaded_at_secs, last_hydrated_at_secs
                     FROM tiered_offload_manifest
                     WHERE status = ?1
                     ORDER BY offloaded_at_secs ASC, original_path ASC",
                )?;
                let rows = stmt.query_map(params![status.as_str()], Self::row_to_record)?;
                for row in rows {
                    records.push(row?);
                }
            }
            None => {
                let mut stmt = conn.prepare(
                    "SELECT asset_id, original_path, category, blake3_hash, codec,
                            original_bytes, compressed_bytes, mtime_secs,
                            cold_archive_path, sidecar_meta_path, pointer_path,
                            status, hydration_count, offloaded_at_secs, last_hydrated_at_secs
                     FROM tiered_offload_manifest
                     ORDER BY offloaded_at_secs ASC, original_path ASC",
                )?;
                let rows = stmt.query_map([], Self::row_to_record)?;
                for row in rows {
                    records.push(row?);
                }
            }
        }
        Ok(records)
    }

    /// Returns cumulative partition, manifest, and hydration statistics persisted in SQLite WAL.
    pub fn stats(&self) -> Result<TieredEvictionStats> {
        let partition_usage = self.monitor.probe()?;
        let conn = self.lock_db()?;

        let (offloaded_count, offloaded_orig_bytes, offloaded_cold_bytes): (i64, i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(original_bytes), 0), COALESCE(SUM(compressed_bytes), 0)
                 FROM tiered_offload_manifest
                 WHERE status = 'OFFLOADED'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;

        let (hydrated_count, total_hydrations): (i64, i64) = conn.query_row(
            "SELECT
                COALESCE(SUM(CASE WHEN status = 'HYDRATED' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(hydration_count), 0)
             FROM tiered_offload_manifest",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;

        let evaluation_passes = Self::read_meta_counter(&conn, "evaluation_passes")?;
        let eviction_passes_triggered = Self::read_meta_counter(&conn, "eviction_passes_triggered")?;

        Ok(TieredEvictionStats {
            partition_usage,
            offloaded_assets_count: offloaded_count.max(0) as usize,
            hydrated_assets_count: hydrated_count.max(0) as usize,
            total_hydrations: total_hydrations.max(0) as u64,
            total_primary_bytes_reclaimed: offloaded_orig_bytes.max(0) as u64,
            total_cold_bytes_stored: offloaded_cold_bytes.max(0) as u64,
            evaluation_passes,
            eviction_passes_triggered,
            index_db_path: self.index_db_path.clone(),
            cold_tier_root: self.config.cold_tier_root.clone(),
        })
    }

    /// Spawns the asynchronous background eviction loop for `hgb-daemon`.
    ///
    /// Evaluates partition pressure on `config.poll_interval_secs` ticks using `spawn_blocking`
    /// so heavy streaming compression/hashing never blocks the Tokio executor, and exits cleanly
    /// when `shutdown_rx` receives `true` or closes.
    pub fn spawn_eviction_loop(
        self: Arc<Self>,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let interval = Duration::from_secs(self.config.poll_interval_secs.max(1));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }

                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        let daemon = Arc::clone(&self);
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = daemon.evaluate_and_evict_once();
                        }).await;
                    }
                }
            }
        })
    }

    // ------------------------------------------------------------------------
    // Internal Scanning, Compression, Verification & SQLite Helpers
    // ------------------------------------------------------------------------

    fn execute_offload_pass(
        &self,
        usage: PartitionUsage,
        threshold_triggered: bool,
        start: Instant,
    ) -> Result<EvictionPassReport> {
        let (scanned_files, skipped_excluded, candidates) = self.scan_candidates()?;
        let candidate_files = candidates.len();

        let mut stale_candidates = Vec::new();
        let mut non_stale_candidates = Vec::new();
        for c in candidates {
            if c.is_stale {
                stale_candidates.push(c);
            } else {
                non_stale_candidates.push(c);
            }
        }

        let mut selected: Vec<ScannedAssetCandidate> = Vec::new();
        let mut planned_reclaim: u64 = 0;

        for c in stale_candidates {
            if let Some(cap) = self.config.max_bytes_to_reclaim {
                if planned_reclaim >= cap {
                    break;
                }
            }
            planned_reclaim = planned_reclaim.saturating_add(c.size_bytes);
            selected.push(c);
        }

        let mut skipped_non_stale = non_stale_candidates.len();
        if let Some(cap) = self.config.max_bytes_to_reclaim {
            if self.config.allow_aggressive_non_stale_eviction && planned_reclaim < cap {
                let mut taken_fresh = 0usize;
                for c in non_stale_candidates {
                    if planned_reclaim >= cap {
                        break;
                    }
                    planned_reclaim = planned_reclaim.saturating_add(c.size_bytes);
                    selected.push(c);
                    taken_fresh += 1;
                }
                skipped_non_stale = skipped_non_stale.saturating_sub(taken_fresh);
            }
        }

        let mut offloaded_records = Vec::new();
        let mut errors = Vec::new();
        let mut bytes_reclaimed_primary = 0u64;
        let mut bytes_written_cold = 0u64;

        if self.config.dry_run {
            return Ok(EvictionPassReport {
                partition_usage: usage,
                threshold_triggered,
                scanned_files,
                candidate_files,
                offloaded_files: 0,
                skipped_non_stale,
                skipped_excluded,
                bytes_reclaimed_primary: 0,
                bytes_written_cold: 0,
                offloaded_records,
                errors,
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }

        for candidate in selected {
            match self.offload_single_candidate(&candidate) {
                Ok(record) => {
                    bytes_reclaimed_primary =
                        bytes_reclaimed_primary.saturating_add(record.original_bytes);
                    bytes_written_cold =
                        bytes_written_cold.saturating_add(record.compressed_bytes);
                    offloaded_records.push(record);
                }
                Err(err) => {
                    errors.push(format!("{}: {}", candidate.path.display(), err));
                }
            }
        }

        Ok(EvictionPassReport {
            partition_usage: usage,
            threshold_triggered,
            scanned_files,
            candidate_files,
            offloaded_files: offloaded_records.len(),
            skipped_non_stale,
            skipped_excluded,
            bytes_reclaimed_primary,
            bytes_written_cold,
            offloaded_records,
            errors,
            duration_ms: start.elapsed().as_millis() as u64,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_scan_dir(
        &self,
        dir: &Path,
        cold_root_norm: &Path,
        now_secs: u64,
        visited_dirs: &mut HashSet<(u64, u64)>,
        seen_paths: &mut HashSet<PathBuf>,
        scanned_files: &mut usize,
        skipped_excluded: &mut usize,
        candidates: &mut Vec<ScannedAssetCandidate>,
    ) -> Result<()> {
        let dir_norm = normalize_existing_or_parent(dir);
        if dir_norm.starts_with(cold_root_norm) {
            return Ok(());
        }

        let dir_meta = match fs::metadata(dir) {
            Ok(m) => m,
            Err(_) => return Ok(()),
        };
        if !dir_meta.is_dir() {
            return Ok(());
        }
        if !visited_dirs.insert((dir_meta.dev(), dir_meta.ino())) {
            return Ok(());
        }

        let mut entries: Vec<PathBuf> = match fs::read_dir(dir) {
            Ok(rd) => rd.filter_map(|e| e.ok().map(|entry| entry.path())).collect(),
            Err(_) => return Ok(()),
        };
        entries.sort();

        for path in entries {
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };

            // Never follow symlinks (e.g. .hgb/runtime -> tmpfs or target -> /var/tmp)
            if meta.file_type().is_symlink() {
                continue;
            }

            if meta.is_dir() {
                if path.file_name().and_then(|s| s.to_str()) == Some(".git") {
                    continue;
                }
                self.walk_scan_dir(
                    &path,
                    cold_root_norm,
                    now_secs,
                    visited_dirs,
                    seen_paths,
                    scanned_files,
                    skipped_excluded,
                    candidates,
                )?;
                continue;
            }

            if !meta.is_file() {
                continue;
            }

            let norm_file = normalize_existing_or_parent(&path);
            if norm_file.starts_with(cold_root_norm) || !seen_paths.insert(norm_file.clone()) {
                continue;
            }

            *scanned_files += 1;

            if is_excluded_path(&norm_file) {
                *skipped_excluded += 1;
                continue;
            }

            if let Some(category) = classify_asset_path(&norm_file) {
                let mtime_secs = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(now_secs);
                let age_secs = now_secs.saturating_sub(mtime_secs);
                candidates.push(ScannedAssetCandidate {
                    path: norm_file,
                    category,
                    size_bytes: meta.len(),
                    mtime_secs,
                    age_secs,
                    is_stale: age_secs >= self.config.stale_after_secs,
                });
            }
        }

        Ok(())
    }

    fn offload_single_candidate(
        &self,
        candidate: &ScannedAssetCandidate,
    ) -> Result<OffloadedAssetRecord> {
        let orig_path = &candidate.path;

        // 1. Compute BLAKE3 hash & metadata BEFORE streaming compression
        let pre_meta = fs::symlink_metadata(orig_path)?;
        if !pre_meta.is_file() {
            return Err(HgbError::InvalidState(format!(
                "Candidate is no longer a regular file: {}",
                orig_path.display()
            )));
        }
        let original_bytes = pre_meta.len();
        let mtime_secs = pre_meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(candidate.mtime_secs);

        let (blake3_hash, hashed_len) = compute_file_blake3_streaming(orig_path)?;
        if hashed_len != original_bytes {
            return Err(HgbError::InvalidState(format!(
                "Concurrent file size change detected while hashing '{}'",
                orig_path.display()
            )));
        }

        // 2. Prepare deterministic cold-tier paths
        let category_dir = self.config.cold_tier_root.join(candidate.category.as_str());
        fs::create_dir_all(&category_dir)?;

        let orig_str = orig_path.to_string_lossy().to_string();
        let path_hash_hex = blake3::hash(orig_str.as_bytes()).to_hex().to_string();
        let blake3_prefix = &blake3_hash[..16];
        let path_suffix = &path_hash_hex[..8];
        let asset_id = format!("{}_{}", blake3_prefix, path_suffix);

        let archive_filename = format!("{}.{}", asset_id, self.config.codec.archive_ext());
        let sidecar_filename = format!("{}.{}", asset_id, OFFLOAD_SIDECAR_EXT);
        let cold_archive_path = category_dir.join(&archive_filename);
        let sidecar_meta_path = category_dir.join(&sidecar_filename);

        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_archive_path = category_dir.join(format!(
            ".{}.tmp.{}.{}",
            archive_filename,
            std::process::id(),
            seq
        ));

        // 3. Stream compress primary file into temporary archive in cold_tier_root
        let streamed_hash = self.compress_to_temp_archive(orig_path, &tmp_archive_path)?;
        if streamed_hash != blake3_hash {
            let _ = fs::remove_file(&tmp_archive_path);
            return Err(HgbError::InvalidState(format!(
                "File '{}' mutated during compression; original preserved",
                orig_path.display()
            )));
        }

        // 4. Re-read & verify decompressed stream hash matches BLAKE3 100% BEFORE DB & unlink
        let (verified_hash, verified_bytes) =
            verify_compressed_archive_blake3(&tmp_archive_path, self.config.codec)?;
        if verified_hash != blake3_hash || verified_bytes != original_bytes {
            let _ = fs::remove_file(&tmp_archive_path);
            return Err(HgbError::Verification(format!(
                "Compressed archive BLAKE3/size verification failed for '{}' (expected {} / {}B, got {} / {}B); original file preserved",
                orig_path.display(),
                blake3_hash,
                original_bytes,
                verified_hash,
                verified_bytes
            )));
        }

        let compressed_bytes = fs::metadata(&tmp_archive_path)?.len();
        fs::rename(&tmp_archive_path, &cold_archive_path)?;

        let offloaded_at_secs = current_unix_secs();

        // 5. Write .meta.json sidecar atomically
        let sidecar = ColdSidecarMetadata {
            asset_id: asset_id.clone(),
            original_path: orig_path.clone(),
            category: candidate.category,
            blake3_hash: blake3_hash.clone(),
            codec: self.config.codec,
            original_bytes,
            compressed_bytes,
            mtime_secs,
            cold_archive_path: cold_archive_path.clone(),
            offloaded_at_secs,
        };
        let sidecar_bytes = serde_json::to_vec_pretty(&sidecar)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;
        atomic_write_file(&sidecar_meta_path, &sidecar_bytes)?;

        let pointer_path = if self.config.write_pointer_file {
            Some(pointer_path_for(orig_path))
        } else {
            None
        };

        // 6. Record in SQLite WAL manifest BEFORE unlinking primary file
        let mut record = OffloadedAssetRecord {
            asset_id: asset_id.clone(),
            original_path: orig_path.clone(),
            category: candidate.category,
            blake3_hash: blake3_hash.clone(),
            codec: self.config.codec,
            original_bytes,
            compressed_bytes,
            mtime_secs,
            cold_archive_path: cold_archive_path.clone(),
            sidecar_meta_path: sidecar_meta_path.clone(),
            pointer_path: pointer_path.clone(),
            status: AssetOffloadStatus::Offloaded,
            hydration_count: 0,
            offloaded_at_secs,
            last_hydrated_at_secs: None,
        };

        {
            let conn = self.lock_db()?;
            conn.execute(
                "INSERT INTO tiered_offload_manifest (
                    asset_id, original_path, category, blake3_hash, codec,
                    original_bytes, compressed_bytes, mtime_secs,
                    cold_archive_path, sidecar_meta_path, pointer_path,
                    status, hydration_count, offloaded_at_secs, last_hydrated_at_secs
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 0, ?13, NULL)
                ON CONFLICT(original_path) DO UPDATE SET
                    asset_id = excluded.asset_id,
                    category = excluded.category,
                    blake3_hash = excluded.blake3_hash,
                    codec = excluded.codec,
                    original_bytes = excluded.original_bytes,
                    compressed_bytes = excluded.compressed_bytes,
                    mtime_secs = excluded.mtime_secs,
                    cold_archive_path = excluded.cold_archive_path,
                    sidecar_meta_path = excluded.sidecar_meta_path,
                    pointer_path = excluded.pointer_path,
                    status = 'OFFLOADED',
                    offloaded_at_secs = excluded.offloaded_at_secs",
                params![
                    record.asset_id,
                    record.original_path.to_string_lossy().to_string(),
                    record.category.as_str(),
                    record.blake3_hash,
                    record.codec.as_str(),
                    record.original_bytes as i64,
                    record.compressed_bytes as i64,
                    record.mtime_secs as i64,
                    record.cold_archive_path.to_string_lossy().to_string(),
                    record.sidecar_meta_path.to_string_lossy().to_string(),
                    record
                        .pointer_path
                        .as_ref()
                        .map(|p| p.to_string_lossy().to_string()),
                    record.status.as_str(),
                    record.offloaded_at_secs as i64,
                ],
            )?;

            record.hydration_count = conn
                .query_row(
                    "SELECT hydration_count FROM tiered_offload_manifest WHERE original_path = ?1",
                    params![record.original_path.to_string_lossy().to_string()],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap_or(0)
                .max(0) as u64;
        }

        // 7. Unlink primary Ext4 file (roll back manifest/cold files if unlink fails)
        if let Err(unlink_err) = fs::remove_file(orig_path) {
            let _ = self.delete_manifest_row(&record.asset_id);
            let _ = fs::remove_file(&cold_archive_path);
            let _ = fs::remove_file(&sidecar_meta_path);
            return Err(HgbError::Io(unlink_err));
        }

        if let Some(ref ptr_path) = pointer_path {
            let stub = OffloadedPointerStub {
                asset_id: record.asset_id.clone(),
                original_path: orig_path.clone(),
                blake3_hash,
                cold_archive_path,
                offloaded_at_secs,
            };
            let ptr_bytes = serde_json::to_vec_pretty(&stub)
                .map_err(|e| HgbError::Serialization(e.to_string()))?;
            let _ = atomic_write_file(ptr_path, &ptr_bytes);
        }

        Ok(record)
    }

    fn compress_to_temp_archive(&self, src_path: &Path, tmp_archive: &Path) -> Result<String> {
        let src_file = File::open(src_path)?;
        let mut reader = BufReader::with_capacity(STREAM_BUFFER_SIZE, src_file);
        let dst_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(tmp_archive)?;
        let mut writer = BufWriter::with_capacity(STREAM_BUFFER_SIZE, dst_file);

        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; STREAM_BUFFER_SIZE];

        match self.config.codec {
            EvictionCompressionCodec::Zstd => {
                let mut encoder = zstd::stream::Encoder::new(&mut writer, self.config.zstd_level)?;
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    encoder.write_all(&buf[..n])?;
                }
                encoder.finish()?;
            }
            EvictionCompressionCodec::Deflate => {
                let mut encoder = GzEncoder::new(&mut writer, Compression::default());
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    encoder.write_all(&buf[..n])?;
                }
                encoder.finish()?;
            }
        }

        writer.flush()?;
        writer.get_ref().sync_all()?;

        Ok(hasher.finalize().to_hex().to_string())
    }

    fn hydrate_record(
        &self,
        record: &OffloadedAssetRecord,
        target_path: Option<&Path>,
    ) -> Result<HydrationReport> {
        if !record.cold_archive_path.exists() {
            return Err(HgbError::NotFound(format!(
                "Cold archive '{}' is missing for asset '{}'",
                record.cold_archive_path.display(),
                record.asset_id
            )));
        }

        let dest_path = target_path
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| record.original_path.clone());
        let dest_parent = dest_path.parent().ok_or_else(|| {
            HgbError::InvalidInput(format!(
                "Hydration destination '{}' has no parent directory",
                dest_path.display()
            ))
        })?;
        fs::create_dir_all(dest_parent)?;

        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_restore = dest_parent.join(format!(
            ".hgb_hydrate_{}_{}_{}.tmp",
            record.asset_id,
            std::process::id(),
            seq
        ));

        let restore_result = decompress_archive_to_file_and_hash(
            &record.cold_archive_path,
            &tmp_restore,
            record.codec,
        );
        let (restored_hash, restored_bytes) = match restore_result {
            Ok(v) => v,
            Err(err) => {
                let _ = fs::remove_file(&tmp_restore);
                return Err(err);
            }
        };

        if restored_hash != record.blake3_hash || restored_bytes != record.original_bytes {
            let _ = fs::remove_file(&tmp_restore);
            return Err(HgbError::Verification(format!(
                "Hydration BLAKE3/size verification failed for '{}' (expected {} / {}B, got {} / {}B)",
                record.asset_id,
                record.blake3_hash,
                record.original_bytes,
                restored_hash,
                restored_bytes
            )));
        }

        fs::rename(&tmp_restore, &dest_path)?;

        if dest_path == record.original_path {
            if let Some(ref ptr_path) = record.pointer_path {
                if ptr_path.exists() {
                    let _ = fs::remove_file(ptr_path);
                }
            }
        }

        let now_secs = current_unix_secs();
        let new_count: u64 = {
            let conn = self.lock_db()?;
            conn.execute(
                "UPDATE tiered_offload_manifest
                 SET status = 'HYDRATED',
                     hydration_count = hydration_count + 1,
                     last_hydrated_at_secs = ?2
                 WHERE asset_id = ?1",
                params![record.asset_id, now_secs as i64],
            )?;
            let cnt: i64 = conn.query_row(
                "SELECT hydration_count FROM tiered_offload_manifest WHERE asset_id = ?1",
                params![record.asset_id],
                |row| row.get(0),
            )?;
            cnt.max(0) as u64
        };

        Ok(HydrationReport {
            asset_id: record.asset_id.clone(),
            original_path: record.original_path.clone(),
            restored_path: dest_path,
            blake3_hash: restored_hash,
            restored_bytes,
            hydration_count: new_count,
            verified: true,
        })
    }

    fn lock_db(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.db_conn
            .lock()
            .map_err(|e| HgbError::Storage(format!("SQLite mutex poisoned: {}", e)))
    }

    fn delete_manifest_row(&self, asset_id: &str) -> Result<()> {
        let conn = self.lock_db()?;
        conn.execute(
            "DELETE FROM tiered_offload_manifest WHERE asset_id = ?1",
            params![asset_id],
        )?;
        Ok(())
    }

    fn increment_meta_counter(&self, key: &str) -> Result<()> {
        let conn = self.lock_db()?;
        conn.execute(
            "INSERT INTO tiered_eviction_meta (meta_key, meta_val)
             VALUES (?1, 1)
             ON CONFLICT(meta_key) DO UPDATE SET meta_val = meta_val + 1",
            params![key],
        )?;
        Ok(())
    }

    fn read_meta_counter(conn: &Connection, key: &str) -> Result<u64> {
        let val: Option<i64> = conn
            .query_row(
                "SELECT meta_val FROM tiered_eviction_meta WHERE meta_key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(val.unwrap_or(0).max(0) as u64)
    }

    fn lookup_record_by_id_or_path(&self, id_or_path: &str) -> Result<Option<OffloadedAssetRecord>> {
        let conn = self.lock_db()?;
        let by_id = conn
            .query_row(
                "SELECT asset_id, original_path, category, blake3_hash, codec,
                        original_bytes, compressed_bytes, mtime_secs,
                        cold_archive_path, sidecar_meta_path, pointer_path,
                        status, hydration_count, offloaded_at_secs, last_hydrated_at_secs
                 FROM tiered_offload_manifest
                 WHERE asset_id = ?1",
                params![id_or_path],
                Self::row_to_record,
            )
            .optional()?;

        if by_id.is_some() {
            return Ok(by_id);
        }

        let norm = normalize_existing_or_parent(Path::new(id_or_path));
        Self::query_record_by_original_path(&conn, id_or_path, &norm.to_string_lossy())
    }

    fn query_record_by_original_path(
        conn: &Connection,
        exact: &str,
        normalized: &str,
    ) -> Result<Option<OffloadedAssetRecord>> {
        let rec = conn
            .query_row(
                "SELECT asset_id, original_path, category, blake3_hash, codec,
                        original_bytes, compressed_bytes, mtime_secs,
                        cold_archive_path, sidecar_meta_path, pointer_path,
                        status, hydration_count, offloaded_at_secs, last_hydrated_at_secs
                 FROM tiered_offload_manifest
                 WHERE original_path = ?1 OR original_path = ?2",
                params![exact, normalized],
                Self::row_to_record,
            )
            .optional()?;
        Ok(rec)
    }

    fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<OffloadedAssetRecord> {
        let asset_id: String = row.get(0)?;
        let original_path: String = row.get(1)?;
        let category_str: String = row.get(2)?;
        let blake3_hash: String = row.get(3)?;
        let codec_str: String = row.get(4)?;
        let original_bytes: i64 = row.get(5)?;
        let compressed_bytes: i64 = row.get(6)?;
        let mtime_secs: i64 = row.get(7)?;
        let cold_archive_path: String = row.get(8)?;
        let sidecar_meta_path: String = row.get(9)?;
        let pointer_path: Option<String> = row.get(10)?;
        let status_str: String = row.get(11)?;
        let hydration_count: i64 = row.get(12)?;
        let offloaded_at_secs: i64 = row.get(13)?;
        let last_hydrated_at_secs: Option<i64> = row.get(14)?;

        let category = OffloadAssetCategory::from_db_str(&category_str).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Text,
                Box::new(e),
            )
        })?;
        let codec = EvictionCompressionCodec::from_db_str(&codec_str).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                4,
                rusqlite::types::Type::Text,
                Box::new(e),
            )
        })?;
        let status = AssetOffloadStatus::from_db_str(&status_str).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                11,
                rusqlite::types::Type::Text,
                Box::new(e),
            )
        })?;

        Ok(OffloadedAssetRecord {
            asset_id,
            original_path: PathBuf::from(original_path),
            category,
            blake3_hash,
            codec,
            original_bytes: original_bytes.max(0) as u64,
            compressed_bytes: compressed_bytes.max(0) as u64,
            mtime_secs: mtime_secs.max(0) as u64,
            cold_archive_path: PathBuf::from(cold_archive_path),
            sidecar_meta_path: PathBuf::from(sidecar_meta_path),
            pointer_path: pointer_path.map(PathBuf::from),
            status,
            hydration_count: hydration_count.max(0) as u64,
            offloaded_at_secs: offloaded_at_secs.max(0) as u64,
            last_hydrated_at_secs: last_hydrated_at_secs.map(|v| v.max(0) as u64),
        })
    }
}

// ============================================================================
// 5. Streaming File Hashing, Verification & Atomic I/O Utilities
// ============================================================================

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn pointer_path_for(orig_path: &Path) -> PathBuf {
    let mut os = orig_path.as_os_str().to_os_string();
    os.push(".");
    os.push(OFFLOAD_POINTER_EXT);
    PathBuf::from(os)
}

fn normalize_existing_or_parent(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            return canon_parent.join(name);
        }
    }
    path.to_path_buf()
}

fn compute_file_blake3_streaming(path: &Path) -> Result<(String, u64)> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(STREAM_BUFFER_SIZE, file);
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; STREAM_BUFFER_SIZE];
    let mut total_len = 0u64;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_len = total_len.saturating_add(n as u64);
    }

    Ok((hasher.finalize().to_hex().to_string(), total_len))
}

fn verify_compressed_archive_blake3(
    archive_path: &Path,
    codec: EvictionCompressionCodec,
) -> Result<(String, u64)> {
    let file = File::open(archive_path)?;
    let reader = BufReader::with_capacity(STREAM_BUFFER_SIZE, file);
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; STREAM_BUFFER_SIZE];
    let mut total_bytes = 0u64;

    match codec {
        EvictionCompressionCodec::Zstd => {
            let mut decoder = zstd::stream::Decoder::new(reader)?;
            loop {
                let n = decoder.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total_bytes = total_bytes.saturating_add(n as u64);
            }
        }
        EvictionCompressionCodec::Deflate => {
            let mut decoder = GzDecoder::new(reader);
            loop {
                let n = decoder.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total_bytes = total_bytes.saturating_add(n as u64);
            }
        }
    }

    Ok((hasher.finalize().to_hex().to_string(), total_bytes))
}

fn decompress_archive_to_file_and_hash(
    archive_path: &Path,
    tmp_out: &Path,
    codec: EvictionCompressionCodec,
) -> Result<(String, u64)> {
    let src_file = File::open(archive_path)?;
    let reader = BufReader::with_capacity(STREAM_BUFFER_SIZE, src_file);

    let out_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(tmp_out)?;
    let mut writer = BufWriter::with_capacity(STREAM_BUFFER_SIZE, out_file);
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; STREAM_BUFFER_SIZE];
    let mut total_bytes = 0u64;

    match codec {
        EvictionCompressionCodec::Zstd => {
            let mut decoder = zstd::stream::Decoder::new(reader)?;
            loop {
                let n = decoder.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                writer.write_all(&buf[..n])?;
                total_bytes = total_bytes.saturating_add(n as u64);
            }
        }
        EvictionCompressionCodec::Deflate => {
            let mut decoder = GzDecoder::new(reader);
            loop {
                let n = decoder.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                writer.write_all(&buf[..n])?;
                total_bytes = total_bytes.saturating_add(n as u64);
            }
        }
    }

    writer.flush()?;
    writer.get_ref().sync_all()?;
    Ok((hasher.finalize().to_hex().to_string(), total_bytes))
}

fn atomic_write_file(dest: &Path, contents: &[u8]) -> Result<()> {
    let parent = dest.parent().ok_or_else(|| {
        HgbError::InvalidInput(format!("Path '{}' has no parent directory", dest.display()))
    })?;
    fs::create_dir_all(parent)?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{}.tmp.{}.{}", file_name, std::process::id(), seq));

    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }

    fs::rename(&tmp_path, dest)?;
    Ok(())
}

// ============================================================================
// 6. Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tempfile::TempDir;

    #[test]
    fn unit_asset_classification_and_exclude_guards() {
        assert_eq!(
            classify_asset_path(Path::new("/work/target/pgo-profiles/default.profraw")),
            Some(OffloadAssetCategory::PgoProfile)
        );
        assert_eq!(
            classify_asset_path(Path::new("/work/pgo_data/merged.profdata")),
            Some(OffloadAssetCategory::PgoProfile)
        );
        assert_eq!(
            classify_asset_path(Path::new("/work/target/pgo_custom/stage1.bin")),
            Some(OffloadAssetCategory::PgoProfile)
        );
        assert_eq!(
            classify_asset_path(Path::new("/work/data/index.lance")),
            Some(OffloadAssetCategory::VectorAstSnapshot)
        );
        assert_eq!(
            classify_asset_path(Path::new("/work/ast.snapshot.json")),
            Some(OffloadAssetCategory::VectorAstSnapshot)
        );
        assert_eq!(
            classify_asset_path(Path::new("/work/failing_ast_snapshots/err_01.json")),
            Some(OffloadAssetCategory::VectorAstSnapshot)
        );
        assert_eq!(
            classify_asset_path(Path::new("/work/lancedb_ast/table/part-0.parquet")),
            Some(OffloadAssetCategory::VectorAstSnapshot)
        );

        // Exclude guards must unconditionally override directory heuristics
        assert_eq!(
            classify_asset_path(Path::new("/work/pgo-profiles/lib.rs")),
            None
        );
        assert_eq!(
            classify_asset_path(Path::new("/work/pgo_data/kernel.mojo")),
            None
        );
        assert_eq!(
            classify_asset_path(Path::new("/work/target/pgo/Cargo.toml")),
            None
        );
        assert_eq!(
            classify_asset_path(Path::new("/work/target/pgo/Cargo.lock")),
            None
        );
        assert_eq!(
            classify_asset_path(Path::new("/work/.git/objects/a.lance")),
            None
        );
        assert_eq!(
            classify_asset_path(Path::new("/work/lancedb_ast/meta.db")),
            None
        );
        assert_eq!(
            classify_asset_path(Path::new("/work/lancedb_ast/meta.db-wal")),
            None
        );
    }

    #[test]
    fn unit_statvfs_real_root_probe() {
        let monitor = StatvfsMonitor::default();
        let usage = monitor.probe().expect("statvfs('/') must succeed");
        assert!(usage.total_bytes > 0);
        assert!(usage.used_pct > 0.0 && usage.used_pct <= 100.0);
        assert_eq!(usage.exceeds_threshold, usage.used_pct >= 80.0);

        let high_gate = StatvfsMonitor::new("/", 99.9);
        let high_usage = high_gate.probe().expect("statvfs('/') with 99.9% gate");
        assert!(!high_usage.exceeds_threshold);
    }

    #[tokio::test]
    async fn unit_async_eviction_loop_shutdown() {
        let primary = TempDir::new().expect("primary");
        let cold = TempDir::new().expect("cold");
        let runtime = TempDir::new().expect("runtime");

        let config = TieredEvictionConfig {
            primary_mount: primary.path().to_path_buf(),
            threshold_pct: 99.9,
            force_threshold_pct: None,
            scan_roots: vec![primary.path().to_path_buf()],
            cold_tier_root: cold.path().to_path_buf(),
            runtime_dir: runtime.path().to_path_buf(),
            poll_interval_secs: 1,
            ..Default::default()
        };

        let daemon = Arc::new(TieredStorageEvictionDaemon::new(config).expect("daemon init"));
        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = Arc::clone(&daemon).spawn_eviction_loop(rx);

        tokio::time::sleep(Duration::from_millis(50)).await;
        tx.send(true).expect("send shutdown");
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("loop exited before timeout")
            .expect("loop task panicked");
    }
}
