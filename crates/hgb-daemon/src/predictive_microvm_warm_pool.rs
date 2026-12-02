//! # Predictive MicroVM Warm-Pooling Daemon (Sub-Millisecond Cold-Start Elimination)
//!
//! Eliminates Firecracker / Landlock RAM-CoW cold-start overhead by combining:
//! 1. **Execution-Graph Markov & EWMA Predictor (`ExecutionGraphPredictor`)**
//!    persisted to durable SQLite WAL (`warm_pool_execution_graph.db`), learning
//!    workload transition probabilities and EWMA arrival rates (`alpha = 0.35`).
//! 2. **Real Pre-Warmed MicroVM Slot Pool (`PredictiveMicroVmWarmPool`)**
//!    holding per-profile queues of pre-staged `/dev/shm` RAM-CoW rootfs overlays,
//!    seccomp policy descriptors, provisioned `FirecrackerMicroVmRunner` jails, and
//!    pre-warmed `SnapshotPrewarmReport` memory/snapshot artifacts.
//! 3. **Sub-Millisecond Checkout & Predictive Proactive Pre-Warming**
//!    popping pre-warmed slots in `< 1,000 µs` on cache hit, immediately triggering
//!    asynchronous pre-warming of predicted downstream execution-graph neighbors,
//!    and executing untrusted payloads via `FirecrackerMicroVmRunner`.
//! 4. **Background Predictive Pre-Warming Daemon (`spawn_warm_pool_daemon`)**
//!    continuously maintaining target warm readiness from live arrival EWMA and
//!    Markov transition probabilities until clean shutdown.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;
use uuid::Uuid;

use hgb_core::error::{HgbError, Result};
use hgb_core::firecracker_microvm_pipeline::{
    FirecrackerMicrovmConfig, FirecrackerMicrovmPipeline, IsolationBackend,
    SnapshotPrewarmReport,
};
use hgb_core::overlayfs_sandbox::OverlaySandbox;
use hgb_core::path_jail::PathJail;
use hgb_core::zig_accelerate::sandbox_check_support;

use crate::firecracker_microvm_runner::{
    FirecrackerExecutionReport, FirecrackerMicroVmRunner, ProvisionJailSpec,
};

/// Default EWMA smoothing factor for arrival rates and transition weights
pub const DEFAULT_EWMA_ALPHA: f64 = 0.35;

/// Default SQLite WAL database filename for execution-graph persistence
pub const DEFAULT_WARM_POOL_DB_FILENAME: &str = "warm_pool_execution_graph.db";

/// Default tick interval for the background predictive pre-warming daemon
pub const DEFAULT_DAEMON_TICK_MS: u64 = 50;

/// Target sub-millisecond checkout SLA threshold in microseconds
pub const SUB_MILLISECOND_TARGET_US: u64 = 1_000;

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn default_pool_base_dir() -> PathBuf {
    let base = if Path::new("/dev/shm").is_dir() {
        PathBuf::from("/dev/shm")
    } else {
        std::env::temp_dir()
    };
    base.join(format!(
        "hgb_warm_pool_{}_{}",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..10]
    ))
}

fn map_lock_err<T>(context: &str) -> impl FnOnce(T) -> HgbError + '_ {
    move |_| HgbError::System(format!("Lock poisoned while accessing {}", context))
}

// ============================================================================
// 1. Workload Classification & Seccomp/Hardware Profiles
// ============================================================================

/// Workload classes tracked by the execution-graph predictor and warm pool
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WorkloadProfile {
    WasmAstComponent,
    PythonTelemetryScript,
    RustCompilerHealer,
    BashSeccompProbe,
    Custom(String),
}

impl WorkloadProfile {
    /// Canonical serialization key used in SQLite tables and status maps
    pub fn as_key(&self) -> String {
        match self {
            Self::WasmAstComponent => "wasm_ast_component".to_string(),
            Self::PythonTelemetryScript => "python_telemetry_script".to_string(),
            Self::RustCompilerHealer => "rust_compiler_healer".to_string(),
            Self::BashSeccompProbe => "bash_seccomp_probe".to_string(),
            Self::Custom(name) => format!("custom:{}", name),
        }
    }

    /// Reconstruct a `WorkloadProfile` from its canonical SQLite key
    pub fn from_key(key: &str) -> Self {
        match key {
            "wasm_ast_component" => Self::WasmAstComponent,
            "python_telemetry_script" => Self::PythonTelemetryScript,
            "rust_compiler_healer" => Self::RustCompilerHealer,
            "bash_seccomp_probe" => Self::BashSeccompProbe,
            other => {
                let name = other.strip_prefix("custom:").unwrap_or(other);
                Self::Custom(name.to_string())
            }
        }
    }

    /// Filesystem-safe identifier slug for jail and snapshot directory names
    pub fn slug(&self) -> String {
        self.as_key()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
            .collect()
    }

    /// Built-in core workload profiles maintained in the warm pool
    pub fn all_builtin() -> Vec<WorkloadProfile> {
        vec![
            Self::WasmAstComponent,
            Self::PythonTelemetryScript,
            Self::RustCompilerHealer,
            Self::BashSeccompProbe,
        ]
    }

    /// Default execution language associated with this profile
    pub fn default_language(&self) -> &'static str {
        match self {
            Self::WasmAstComponent => "wat",
            Self::PythonTelemetryScript => "python",
            Self::RustCompilerHealer => "rust",
            Self::BashSeccompProbe => "bash",
            Self::Custom(_) => "bash",
        }
    }

    /// Recommended vCPU budget for this workload profile
    pub fn recommended_vcpu_count(&self) -> u32 {
        match self {
            Self::WasmAstComponent | Self::BashSeccompProbe => 1,
            Self::PythonTelemetryScript => 2,
            Self::RustCompilerHealer => 4,
            Self::Custom(_) => 2,
        }
    }

    /// Recommended memory budget (MiB) for this workload profile
    pub fn recommended_mem_mib(&self) -> u32 {
        match self {
            Self::WasmAstComponent => 64,
            Self::BashSeccompProbe => 64,
            Self::PythonTelemetryScript => 192,
            Self::RustCompilerHealer => 512,
            Self::Custom(_) => 128,
        }
    }

    /// Profile-specific seccomp syscall allowlist written into pre-warmed jails
    pub fn seccomp_allowed_syscalls(&self) -> Vec<&'static str> {
        match self {
            Self::WasmAstComponent => vec![
                "read", "write", "mmap", "munmap", "mprotect", "brk", "futex",
                "clock_gettime", "exit", "exit_group",
            ],
            Self::PythonTelemetryScript => vec![
                "read", "write", "openat", "close", "fstat", "newfstatat", "lseek",
                "mmap", "mprotect", "munmap", "brk", "rt_sigaction", "rt_sigprocmask",
                "ioctl", "getrandom", "futex", "clone", "execve", "wait4", "exit_group",
            ],
            Self::RustCompilerHealer => vec![
                "read", "write", "openat", "close", "fstat", "newfstatat", "lseek",
                "mmap", "mprotect", "munmap", "brk", "pread64", "pwrite64", "clone",
                "execve", "wait4", "futex", "getdents64", "rename", "unlinkat", "exit_group",
            ],
            Self::BashSeccompProbe | Self::Custom(_) => vec![
                "read", "write", "openat", "close", "fstat", "newfstatat", "mmap",
                "brk", "rt_sigaction", "clone", "execve", "wait4", "exit_group",
            ],
        }
    }
}

impl fmt::Display for WorkloadProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_key())
    }
}

// ============================================================================
// 2. Execution-Graph Markov & EWMA Predictor (SQLite WAL Backed)
// ============================================================================

/// Persisted directed Markov edge in the workload execution graph
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecutionGraphEdge {
    pub prev_profile: WorkloadProfile,
    pub next_profile: WorkloadProfile,
    pub transition_count: u64,
    pub ewma_weight: f64,
    pub avg_transition_latency_us: f64,
    pub last_observed_ms: u64,
}

/// Persisted arrival rate and execution latency EWMA statistics per profile
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkloadArrivalStats {
    pub profile: WorkloadProfile,
    pub total_arrivals: u64,
    pub ewma_arrival_rate_per_sec: f64,
    pub ewma_execution_latency_us: f64,
    pub last_arrival_ms: u64,
}

/// Ranked downstream workload demand prediction with target warm slot recommendation
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PredictedWorkloadDemand {
    pub profile: WorkloadProfile,
    pub transition_probability: f64,
    pub transition_count: u64,
    pub ewma_transition_weight: f64,
    pub ewma_arrival_rate_per_sec: f64,
    pub predicted_latency_us: f64,
    pub demand_score: f64,
    pub recommended_warm_slots: usize,
}

#[derive(Debug, Default)]
struct PredictorMemoryState {
    edges: HashMap<String, HashMap<String, ExecutionGraphEdge>>,
    arrivals: HashMap<String, WorkloadArrivalStats>,
}

/// Execution-graph Markov + EWMA predictor backed by durable SQLite WAL storage
pub struct ExecutionGraphPredictor {
    db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
    state: Arc<RwLock<PredictorMemoryState>>,
    alpha: f64,
}

impl ExecutionGraphPredictor {
    /// Open or create an execution-graph predictor database using `DEFAULT_EWMA_ALPHA` (0.35)
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_alpha(db_path, DEFAULT_EWMA_ALPHA)
    }

    /// Open or create an execution-graph predictor database inside `<workspace_root>/.hgb/`
    pub fn new_in_workspace(workspace_root: impl AsRef<Path>) -> Result<Self> {
        let db_path = workspace_root
            .as_ref()
            .join(".hgb")
            .join(DEFAULT_WARM_POOL_DB_FILENAME);
        Self::open(db_path)
    }

    /// Open or create an execution-graph predictor database with explicit EWMA alpha
    pub fn open_with_alpha(db_path: impl AsRef<Path>, alpha: f64) -> Result<Self> {
        let clamped_alpha = alpha.clamp(0.01, 0.99);
        let path = db_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        Self::init_schema(&conn)?;
        let loaded_state = Self::load_state_from_db(&conn)?;

        Ok(Self {
            db_path: path,
            conn: Arc::new(Mutex::new(conn)),
            state: Arc::new(RwLock::new(loaded_state)),
            alpha: clamped_alpha,
        })
    }

    fn init_schema(conn: &Connection) -> Result<()> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;

             CREATE TABLE IF NOT EXISTS execution_graph_edges (
                 prev_profile TEXT NOT NULL,
                 next_profile TEXT NOT NULL,
                 transition_count INTEGER NOT NULL DEFAULT 0,
                 ewma_weight REAL NOT NULL DEFAULT 0.0,
                 avg_transition_latency_us REAL NOT NULL DEFAULT 0.0,
                 last_observed_ms INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (prev_profile, next_profile)
             );
             CREATE INDEX IF NOT EXISTS idx_ege_prev
                 ON execution_graph_edges(prev_profile);

             CREATE TABLE IF NOT EXISTS workload_arrival_stats (
                 profile TEXT PRIMARY KEY,
                 total_arrivals INTEGER NOT NULL DEFAULT 0,
                 ewma_arrival_rate_per_sec REAL NOT NULL DEFAULT 0.0,
                 ewma_execution_latency_us REAL NOT NULL DEFAULT 0.0,
                 last_arrival_ms INTEGER NOT NULL DEFAULT 0
             );

             CREATE TABLE IF NOT EXISTS warm_pool_telemetry (
                 event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                 prev_profile TEXT,
                 profile TEXT NOT NULL,
                 observed_latency_us INTEGER NOT NULL,
                 checkout_latency_us INTEGER,
                 cache_hit INTEGER NOT NULL DEFAULT 0,
                 timestamp_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_wpt_timestamp
                 ON warm_pool_telemetry(timestamp_ms);",
        )?;
        Ok(())
    }

    fn load_state_from_db(conn: &Connection) -> Result<PredictorMemoryState> {
        let mut state = PredictorMemoryState::default();

        {
            let mut stmt = conn.prepare(
                "SELECT prev_profile, next_profile, transition_count, ewma_weight,
                        avg_transition_latency_us, last_observed_ms
                 FROM execution_graph_edges",
            )?;
            let rows = stmt.query_map([], |row| {
                let prev_key: String = row.get(0)?;
                let next_key: String = row.get(1)?;
                let count: i64 = row.get(2)?;
                let ewma_weight: f64 = row.get(3)?;
                let avg_lat: f64 = row.get(4)?;
                let last_ms: i64 = row.get(5)?;
                Ok((
                    prev_key.clone(),
                    next_key.clone(),
                    ExecutionGraphEdge {
                        prev_profile: WorkloadProfile::from_key(&prev_key),
                        next_profile: WorkloadProfile::from_key(&next_key),
                        transition_count: count.max(0) as u64,
                        ewma_weight,
                        avg_transition_latency_us: avg_lat,
                        last_observed_ms: last_ms.max(0) as u64,
                    },
                ))
            })?;
            for row in rows {
                let (prev_key, next_key, edge) = row?;
                state
                    .edges
                    .entry(prev_key)
                    .or_default()
                    .insert(next_key, edge);
            }
        }

        {
            let mut stmt = conn.prepare(
                "SELECT profile, total_arrivals, ewma_arrival_rate_per_sec,
                        ewma_execution_latency_us, last_arrival_ms
                 FROM workload_arrival_stats",
            )?;
            let rows = stmt.query_map([], |row| {
                let profile_key: String = row.get(0)?;
                let total: i64 = row.get(1)?;
                let rate: f64 = row.get(2)?;
                let lat: f64 = row.get(3)?;
                let last_ms: i64 = row.get(4)?;
                Ok((
                    profile_key.clone(),
                    WorkloadArrivalStats {
                        profile: WorkloadProfile::from_key(&profile_key),
                        total_arrivals: total.max(0) as u64,
                        ewma_arrival_rate_per_sec: rate,
                        ewma_execution_latency_us: lat,
                        last_arrival_ms: last_ms.max(0) as u64,
                    },
                ))
            })?;
            for row in rows {
                let (key, stats) = row?;
                state.arrivals.insert(key, stats);
            }
        }

        Ok(state)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn alpha(&self) -> f64 {
        self.alpha
    }

    /// Record a directed transition `(prev_profile -> next_profile)` into the Markov graph and SQLite WAL
    pub fn record_transition(
        &self,
        prev_profile: &WorkloadProfile,
        next_profile: &WorkloadProfile,
        observed_latency_us: u64,
        timestamp_ms: u64,
    ) -> Result<()> {
        self.record_execution(
            Some(prev_profile),
            next_profile,
            observed_latency_us,
            None,
            true,
            timestamp_ms,
        )
    }

    /// Record workload execution telemetry, EWMA arrival rate, and optional Markov transition edge
    pub fn record_execution(
        &self,
        prev_profile: Option<&WorkloadProfile>,
        profile: &WorkloadProfile,
        observed_latency_us: u64,
        checkout_latency_us: Option<u64>,
        cache_hit: bool,
        timestamp_ms: u64,
    ) -> Result<()> {
        let profile_key = profile.as_key();
        let prev_key_opt = prev_profile.map(WorkloadProfile::as_key);

        // Strict lock order: conn -> state to prevent lock inversion
        let mut conn = self.conn.lock().map_err(map_lock_err("predictor sqlite conn"))?;
        let mut state = self
            .state
            .write()
            .map_err(map_lock_err("predictor memory state"))?;

        let updated_arrival =
            self.compute_updated_arrival(&state, &profile_key, profile, observed_latency_us, timestamp_ms);
        let updated_edges = if let Some(ref prev_key) = prev_key_opt {
            let prev_p = prev_profile.expect("checked Some");
            self.compute_updated_outgoing_edges(
                &state,
                prev_key,
                prev_p,
                &profile_key,
                profile,
                observed_latency_us,
                timestamp_ms,
            )
        } else {
            Vec::new()
        };

        let tx = conn.transaction()?;

        tx.execute(
            "INSERT INTO workload_arrival_stats (
                 profile, total_arrivals, ewma_arrival_rate_per_sec,
                 ewma_execution_latency_us, last_arrival_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(profile) DO UPDATE SET
                 total_arrivals = excluded.total_arrivals,
                 ewma_arrival_rate_per_sec = excluded.ewma_arrival_rate_per_sec,
                 ewma_execution_latency_us = excluded.ewma_execution_latency_us,
                 last_arrival_ms = excluded.last_arrival_ms",
            params![
                profile_key,
                updated_arrival.total_arrivals as i64,
                updated_arrival.ewma_arrival_rate_per_sec,
                updated_arrival.ewma_execution_latency_us,
                updated_arrival.last_arrival_ms as i64,
            ],
        )?;

        if let Some(ref prev_key) = prev_key_opt {
            for (next_key, edge) in &updated_edges {
                tx.execute(
                    "INSERT INTO execution_graph_edges (
                         prev_profile, next_profile, transition_count,
                         ewma_weight, avg_transition_latency_us, last_observed_ms
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(prev_profile, next_profile) DO UPDATE SET
                         transition_count = excluded.transition_count,
                         ewma_weight = excluded.ewma_weight,
                         avg_transition_latency_us = excluded.avg_transition_latency_us,
                         last_observed_ms = excluded.last_observed_ms",
                    params![
                        prev_key,
                        next_key,
                        edge.transition_count as i64,
                        edge.ewma_weight,
                        edge.avg_transition_latency_us,
                        edge.last_observed_ms as i64,
                    ],
                )?;
            }
        }

        tx.execute(
            "INSERT INTO warm_pool_telemetry (
                 prev_profile, profile, observed_latency_us,
                 checkout_latency_us, cache_hit, timestamp_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                prev_key_opt,
                profile_key,
                observed_latency_us as i64,
                checkout_latency_us.map(|v| v as i64),
                if cache_hit { 1i64 } else { 0i64 },
                timestamp_ms as i64,
            ],
        )?;

        tx.commit()?;

        state.arrivals.insert(profile_key, updated_arrival);
        if let Some(prev_key) = prev_key_opt {
            let entry = state.edges.entry(prev_key).or_default();
            for (next_key, edge) in updated_edges {
                entry.insert(next_key, edge);
            }
        }

        Ok(())
    }

    fn compute_updated_arrival(
        &self,
        state: &PredictorMemoryState,
        profile_key: &str,
        profile: &WorkloadProfile,
        observed_latency_us: u64,
        timestamp_ms: u64,
    ) -> WorkloadArrivalStats {
        let existing = state.arrivals.get(profile_key);
        let (prev_count, prev_rate, prev_lat, prev_ts) = match existing {
            Some(s) => (
                s.total_arrivals,
                s.ewma_arrival_rate_per_sec,
                s.ewma_execution_latency_us,
                s.last_arrival_ms,
            ),
            None => (0, 0.0, 0.0, 0),
        };

        let inst_rate = if prev_count == 0 || prev_ts == 0 {
            1.0
        } else if timestamp_ms > prev_ts {
            let dt_secs = ((timestamp_ms - prev_ts) as f64 / 1000.0).max(0.01);
            (1.0 / dt_secs).min(100.0)
        } else {
            // Burst within the same millisecond
            (prev_rate * 1.15).clamp(10.0, 100.0)
        };

        let (new_rate, new_lat) = if prev_count == 0 {
            (inst_rate, observed_latency_us as f64)
        } else {
            (
                self.alpha * inst_rate + (1.0 - self.alpha) * prev_rate,
                self.alpha * (observed_latency_us as f64) + (1.0 - self.alpha) * prev_lat,
            )
        };

        WorkloadArrivalStats {
            profile: profile.clone(),
            total_arrivals: prev_count + 1,
            ewma_arrival_rate_per_sec: new_rate,
            ewma_execution_latency_us: new_lat,
            last_arrival_ms: timestamp_ms.max(prev_ts),
        }
    }

    fn compute_updated_outgoing_edges(
        &self,
        state: &PredictorMemoryState,
        prev_key: &str,
        prev_profile: &WorkloadProfile,
        next_key: &str,
        next_profile: &WorkloadProfile,
        observed_latency_us: u64,
        timestamp_ms: u64,
    ) -> Vec<(String, ExecutionGraphEdge)> {
        let existing_outgoing = state.edges.get(prev_key);
        let is_first_outgoing = existing_outgoing.map(|m| m.is_empty()).unwrap_or(true);
        let mut updates = Vec::new();

        if let Some(outgoing) = existing_outgoing {
            for (k, edge) in outgoing {
                let mut next_edge = edge.clone();
                if k == next_key {
                    next_edge.transition_count += 1;
                    next_edge.ewma_weight =
                        self.alpha + (1.0 - self.alpha) * next_edge.ewma_weight;
                    next_edge.avg_transition_latency_us = self.alpha
                        * (observed_latency_us as f64)
                        + (1.0 - self.alpha) * next_edge.avg_transition_latency_us;
                    next_edge.last_observed_ms = timestamp_ms.max(next_edge.last_observed_ms);
                } else {
                    next_edge.ewma_weight *= 1.0 - self.alpha;
                }
                updates.push((k.clone(), next_edge));
            }
        }

        let next_already_present = existing_outgoing
            .map(|m| m.contains_key(next_key))
            .unwrap_or(false);
        if !next_already_present {
            // Keep outgoing EWMA weights normalized on the probability simplex
            let initial_weight = if is_first_outgoing { 1.0 } else { self.alpha };
            updates.push((
                next_key.to_string(),
                ExecutionGraphEdge {
                    prev_profile: prev_profile.clone(),
                    next_profile: next_profile.clone(),
                    transition_count: 1,
                    ewma_weight: initial_weight,
                    avg_transition_latency_us: observed_latency_us as f64,
                    last_observed_ms: timestamp_ms,
                },
            ));
        }

        updates
    }

    /// Predict the top-K downstream workloads likely to follow `current`
    pub fn predict_next_workloads(
        &self,
        current: &WorkloadProfile,
        top_k: usize,
    ) -> Vec<PredictedWorkloadDemand> {
        if top_k == 0 {
            return Vec::new();
        }
        let Ok(state) = self.state.read() else {
            return Vec::new();
        };
        let current_key = current.as_key();
        let Some(outgoing) = state.edges.get(&current_key) else {
            return Vec::new();
        };
        if outgoing.is_empty() {
            return Vec::new();
        }

        let total_count: u64 = outgoing.values().map(|e| e.transition_count).sum();
        let total_ewma: f64 = outgoing.values().map(|e| e.ewma_weight).sum();

        let mut predictions: Vec<PredictedWorkloadDemand> = outgoing
            .iter()
            .map(|(next_key, edge)| {
                let p_markov = if total_count > 0 {
                    edge.transition_count as f64 / total_count as f64
                } else {
                    0.0
                };
                let p_ewma = if total_ewma > 0.0 {
                    edge.ewma_weight / total_ewma
                } else {
                    0.0
                };
                let transition_probability = 0.5 * p_markov + 0.5 * p_ewma;

                let arrival = state.arrivals.get(next_key);
                let arrival_rate = arrival
                    .map(|s| s.ewma_arrival_rate_per_sec)
                    .unwrap_or(0.0);
                let predicted_latency_us = arrival
                    .map(|s| s.ewma_execution_latency_us)
                    .unwrap_or(edge.avg_transition_latency_us);

                let demand_score =
                    transition_probability * (1.0 + (arrival_rate * 0.25).min(3.0));
                let recommended_warm_slots =
                    ((demand_score * 2.5).ceil() as usize).clamp(1, 8);

                PredictedWorkloadDemand {
                    profile: edge.next_profile.clone(),
                    transition_probability,
                    transition_count: edge.transition_count,
                    ewma_transition_weight: edge.ewma_weight,
                    ewma_arrival_rate_per_sec: arrival_rate,
                    predicted_latency_us,
                    demand_score,
                    recommended_warm_slots,
                }
            })
            .collect();

        predictions.sort_by(|a, b| {
            b.transition_probability
                .partial_cmp(&a.transition_probability)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.transition_count.cmp(&a.transition_count))
                .then_with(|| a.profile.as_key().cmp(&b.profile.as_key()))
        });
        predictions.truncate(top_k);
        predictions
    }

    /// Global top predicted workloads weighted by Markov graph out-strength and EWMA arrival rate
    pub fn global_top_predictions(&self, top_k: usize) -> Vec<PredictedWorkloadDemand> {
        if top_k == 0 {
            return Vec::new();
        }
        let Ok(state) = self.state.read() else {
            return Vec::new();
        };

        let mut incoming_count: HashMap<String, u64> = HashMap::new();
        let mut incoming_weight: HashMap<String, f64> = HashMap::new();
        let mut incoming_lat_sum: HashMap<String, f64> = HashMap::new();
        let mut total_transitions: u64 = 0;

        for outgoing in state.edges.values() {
            for (next_key, edge) in outgoing {
                *incoming_count.entry(next_key.clone()).or_insert(0) += edge.transition_count;
                *incoming_weight.entry(next_key.clone()).or_insert(0.0) += edge.ewma_weight;
                *incoming_lat_sum.entry(next_key.clone()).or_insert(0.0) +=
                    edge.avg_transition_latency_us * edge.transition_count as f64;
                total_transitions += edge.transition_count;
            }
        }

        let mut candidate_keys: HashSet<String> = state.arrivals.keys().cloned().collect();
        candidate_keys.extend(incoming_count.keys().cloned());

        let total_weight: f64 = incoming_weight.values().sum();
        let mut predictions: Vec<PredictedWorkloadDemand> = candidate_keys
            .into_iter()
            .map(|key| {
                let cnt = incoming_count.get(&key).copied().unwrap_or(0);
                let ewma_w = incoming_weight.get(&key).copied().unwrap_or(0.0);
                let p_markov = if total_transitions > 0 {
                    cnt as f64 / total_transitions as f64
                } else {
                    0.0
                };
                let p_ewma = if total_weight > 0.0 {
                    ewma_w / total_weight
                } else {
                    0.0
                };
                let transition_probability = if total_transitions > 0 {
                    0.5 * p_markov + 0.5 * p_ewma
                } else {
                    0.0
                };

                let arrival = state.arrivals.get(&key);
                let arrival_rate = arrival
                    .map(|s| s.ewma_arrival_rate_per_sec)
                    .unwrap_or(0.0);
                let predicted_latency_us = arrival
                    .map(|s| s.ewma_execution_latency_us)
                    .unwrap_or_else(|| {
                        if cnt > 0 {
                            incoming_lat_sum.get(&key).copied().unwrap_or(0.0) / cnt as f64
                        } else {
                            0.0
                        }
                    });

                let demand_score = (transition_probability + 0.1)
                    * (1.0 + (arrival_rate * 0.25).min(3.0));
                let recommended_warm_slots =
                    ((demand_score * 2.0).ceil() as usize).clamp(1, 8);

                PredictedWorkloadDemand {
                    profile: WorkloadProfile::from_key(&key),
                    transition_probability,
                    transition_count: cnt,
                    ewma_transition_weight: ewma_w,
                    ewma_arrival_rate_per_sec: arrival_rate,
                    predicted_latency_us,
                    demand_score,
                    recommended_warm_slots,
                }
            })
            .collect();

        predictions.sort_by(|a, b| {
            b.demand_score
                .partial_cmp(&a.demand_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.transition_count.cmp(&a.transition_count))
                .then_with(|| a.profile.as_key().cmp(&b.profile.as_key()))
        });
        predictions.truncate(top_k);
        predictions
    }

    /// Compute desired warm slot targets per profile from baseline minimums, EWMA arrival rates,
    /// and execution-graph transition predictions from the most recently observed profile.
    pub fn compute_target_slots(
        &self,
        min_per_profile: usize,
        max_per_profile: usize,
        active_profiles: &[WorkloadProfile],
        last_profile: Option<&WorkloadProfile>,
    ) -> HashMap<WorkloadProfile, usize> {
        let mut targets: HashMap<WorkloadProfile, usize> = HashMap::new();
        for profile in active_profiles {
            targets.insert(profile.clone(), min_per_profile.min(max_per_profile));
        }

        if let Ok(state) = self.state.read() {
            for (key, stats) in &state.arrivals {
                let profile = WorkloadProfile::from_key(key);
                let arrival_boost = if stats.ewma_arrival_rate_per_sec >= 5.0 {
                    2
                } else if stats.ewma_arrival_rate_per_sec >= 1.5 {
                    1
                } else {
                    0
                };
                let target = (min_per_profile + arrival_boost).min(max_per_profile);
                let entry = targets.entry(profile).or_insert(0);
                *entry = (*entry).max(target);
            }
        }

        if let Some(current) = last_profile {
            for pred in self.predict_next_workloads(current, 4) {
                if pred.transition_probability >= 0.25 {
                    let target = pred
                        .recommended_warm_slots
                        .max(min_per_profile)
                        .min(max_per_profile);
                    let entry = targets.entry(pred.profile).or_insert(0);
                    *entry = (*entry).max(target);
                }
            }
        }

        targets
    }

    /// Inspect a specific persisted Markov transition edge
    pub fn get_edge(
        &self,
        prev: &WorkloadProfile,
        next: &WorkloadProfile,
    ) -> Option<ExecutionGraphEdge> {
        let state = self.state.read().ok()?;
        state
            .edges
            .get(&prev.as_key())
            .and_then(|m| m.get(&next.as_key()))
            .cloned()
    }

    /// Inspect persisted arrival EWMA statistics for a profile
    pub fn get_arrival_stats(&self, profile: &WorkloadProfile) -> Option<WorkloadArrivalStats> {
        let state = self.state.read().ok()?;
        state.arrivals.get(&profile.as_key()).cloned()
    }

    /// Total directed edges currently cached in the execution graph
    pub fn edge_count(&self) -> usize {
        self.state
            .read()
            .map(|s| s.edges.values().map(|m| m.len()).sum())
            .unwrap_or(0)
    }

    /// Query authoritative edge count directly from SQLite WAL storage
    pub fn sqlite_edge_count(&self) -> Result<usize> {
        let conn = self.conn.lock().map_err(map_lock_err("predictor sqlite conn"))?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM execution_graph_edges",
            [],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    /// Query total telemetry events recorded in SQLite WAL storage
    pub fn telemetry_count(&self) -> Result<u64> {
        let conn = self.conn.lock().map_err(map_lock_err("predictor sqlite conn"))?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM warm_pool_telemetry",
            [],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as u64)
    }

    /// Trigger a passive SQLite WAL checkpoint
    pub fn checkpoint_wal(&self) -> Result<()> {
        let conn = self.conn.lock().map_err(map_lock_err("predictor sqlite conn"))?;
        conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);")?;
        Ok(())
    }
}

// ============================================================================
// 3. Warm Pool Configuration, Slot Descriptor & Telemetry Types
// ============================================================================

/// Configuration for `PredictiveMicroVmWarmPool` and its background daemon
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarmPoolConfig {
    pub workspace_root: PathBuf,
    pub db_path: PathBuf,
    pub pool_base_dir: PathBuf,
    pub min_warm_slots_per_profile: usize,
    pub max_warm_slots_per_profile: usize,
    pub max_total_warm_slots: usize,
    pub predictive_top_k: usize,
    pub daemon_tick_ms: u64,
    pub ewma_alpha: f64,
    pub initial_profiles: Vec<WorkloadProfile>,
    pub provision_runner_jails: bool,
    pub verify_overlay_during_prewarm: bool,
    pub cleanup_pool_dir_on_drop: bool,
}

impl WarmPoolConfig {
    /// Create a warm pool configuration rooted at `workspace_root`
    pub fn new(workspace_root: impl AsRef<Path>) -> Self {
        let ws = workspace_root.as_ref().to_path_buf();
        Self {
            db_path: ws.join(".hgb").join(DEFAULT_WARM_POOL_DB_FILENAME),
            pool_base_dir: default_pool_base_dir(),
            workspace_root: ws,
            min_warm_slots_per_profile: 2,
            max_warm_slots_per_profile: 6,
            max_total_warm_slots: 24,
            predictive_top_k: 2,
            daemon_tick_ms: DEFAULT_DAEMON_TICK_MS,
            ewma_alpha: DEFAULT_EWMA_ALPHA,
            initial_profiles: WorkloadProfile::all_builtin(),
            provision_runner_jails: true,
            verify_overlay_during_prewarm: true,
            cleanup_pool_dir_on_drop: true,
        }
    }

    pub fn with_db_path(mut self, db_path: impl AsRef<Path>) -> Self {
        self.db_path = db_path.as_ref().to_path_buf();
        self
    }

    pub fn with_pool_base_dir(mut self, pool_base_dir: impl AsRef<Path>) -> Self {
        self.pool_base_dir = pool_base_dir.as_ref().to_path_buf();
        self
    }

    pub fn with_min_warm_slots_per_profile(mut self, count: usize) -> Self {
        self.min_warm_slots_per_profile = count;
        self
    }

    pub fn with_max_warm_slots_per_profile(mut self, count: usize) -> Self {
        self.max_warm_slots_per_profile = count.max(1);
        self
    }

    pub fn with_max_total_warm_slots(mut self, count: usize) -> Self {
        self.max_total_warm_slots = count.max(1);
        self
    }

    pub fn with_daemon_tick_ms(mut self, tick_ms: u64) -> Self {
        self.daemon_tick_ms = tick_ms.max(5);
        self
    }

    pub fn with_initial_profiles(mut self, profiles: Vec<WorkloadProfile>) -> Self {
        self.initial_profiles = profiles;
        self
    }

    pub fn with_predictive_top_k(mut self, top_k: usize) -> Self {
        self.predictive_top_k = top_k;
        self
    }
}

/// Pre-warmed Firecracker / RAM-CoW microVM execution slot ready for sub-millisecond checkout
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarmMicrovmSlot {
    pub slot_id: String,
    pub profile: WorkloadProfile,
    pub jail_dir: PathBuf,
    pub snapshot_dir: PathBuf,
    pub snapshot_prewarm_report: SnapshotPrewarmReport,
    pub backend: IsolationBackend,
    pub created_at_ms: u64,
    pub prewarm_duration_us: u64,
    pub ram_cow_rootfs_ready: bool,
    pub seccomp_profile_ready: bool,
}

/// Receipt returned immediately by `checkout_warm_slot`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarmCheckoutReceipt {
    pub slot: WarmMicrovmSlot,
    pub warm_hit: bool,
    pub checkout_latency_us: u64,
    pub predicted_neighbors: Vec<PredictedWorkloadDemand>,
    pub predictive_prewarm_triggered: Vec<WorkloadProfile>,
}

/// End-to-end execution outcome from `execute_on_predicted_warm_slot`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarmExecutionOutcome {
    pub checkout_receipt: WarmCheckoutReceipt,
    pub execution_report: FirecrackerExecutionReport,
    pub total_latency_us: u64,
    pub workspace_reclaimed: bool,
    pub replenish_triggered: bool,
}

/// Clean telemetry snapshot of warm pool readiness and prediction state
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarmPoolStatusReport {
    pub total_warm_slots: usize,
    pub slots_by_profile: HashMap<String, usize>,
    pub warm_hits: u64,
    pub cold_misses: u64,
    pub avg_warm_checkout_us: f64,
    pub avg_cold_prewarm_us: f64,
    pub top_predictions: Vec<PredictedWorkloadDemand>,
    pub sqlite_graph_edges: usize,
    pub daemon_running: bool,
    pub db_path: String,
    pub pool_root_dir: String,
}

/// Summary counters returned when the background warm-pool daemon shuts down
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WarmPoolDaemonStats {
    pub cycles_executed: u64,
    pub slots_replenished: u64,
    pub predictive_slots_warmed: u64,
    pub clean_shutdown: bool,
}

/// Lifecycle handle for the background predictive pre-warming daemon task
pub struct WarmPoolDaemonHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: Option<JoinHandle<WarmPoolDaemonStats>>,
}

impl WarmPoolDaemonHandle {
    /// Signal the background daemon to shut down without waiting
    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Check whether the daemon task has exited
    pub fn is_finished(&self) -> bool {
        self.join_handle
            .as_ref()
            .map(|h| h.is_finished())
            .unwrap_or(true)
    }

    /// Gracefully signal shutdown and await completion of the background daemon task
    pub async fn shutdown(mut self) -> Result<WarmPoolDaemonStats> {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join_handle.take() {
            handle.await.map_err(|e| {
                HgbError::System(format!("Warm pool daemon task failed to join: {}", e))
            })
        } else {
            Ok(WarmPoolDaemonStats::default())
        }
    }
}

impl Drop for WarmPoolDaemonHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

// ============================================================================
// 4. Real Pre-Warmed Predictive MicroVM Pool & Daemon
// ============================================================================

struct PoolSlotStorage {
    queues: HashMap<WorkloadProfile, VecDeque<WarmMicrovmSlot>>,
    last_checked_out_profile: Option<WorkloadProfile>,
}

impl PoolSlotStorage {
    fn new() -> Self {
        Self {
            queues: HashMap::new(),
            last_checked_out_profile: None,
        }
    }

    fn total_len(&self) -> usize {
        self.queues.values().map(|q| q.len()).sum()
    }
}

struct PredictiveMicroVmWarmPoolInner {
    config: WarmPoolConfig,
    predictor: ExecutionGraphPredictor,
    runner: Arc<FirecrackerMicroVmRunner>,
    storage: Mutex<PoolSlotStorage>,
    pending_predictive: Mutex<VecDeque<WorkloadProfile>>,
    in_flight_prewarms: Mutex<HashMap<WorkloadProfile, usize>>,
    replenish_notify: Notify,
    daemon_active: AtomicBool,
    slot_seq: AtomicU64,
    warm_hits: AtomicU64,
    cold_misses: AtomicU64,
    total_warm_checkout_us: AtomicU64,
    total_cold_prewarm_us: AtomicU64,
    cold_prewarm_count: AtomicU64,
}

impl Drop for PredictiveMicroVmWarmPoolInner {
    fn drop(&mut self) {
        if self.config.cleanup_pool_dir_on_drop && self.config.pool_base_dir.exists() {
            let _ = fs::remove_dir_all(&self.config.pool_base_dir);
        }
    }
}

/// Real predictive microVM warm-pooling engine integrated with `FirecrackerMicroVmRunner`
#[derive(Clone)]
pub struct PredictiveMicroVmWarmPool {
    inner: Arc<PredictiveMicroVmWarmPoolInner>,
}

impl PredictiveMicroVmWarmPool {
    /// Initialize a new predictive warm pool with an isolated `FirecrackerMicroVmRunner`
    pub fn new(config: WarmPoolConfig) -> Result<Self> {
        fs::create_dir_all(&config.pool_base_dir)?;

        let mut fc_cfg = FirecrackerMicrovmConfig::load_workspace_default();
        let base_snap_dir = config.pool_base_dir.join("base_snapshots");
        fs::create_dir_all(&base_snap_dir)?;
        fc_cfg.snapshot.cache_dir = base_snap_dir.to_string_lossy().to_string();
        fc_cfg.snapshot.snapshot_path = base_snap_dir
            .join("base_template.snap")
            .to_string_lossy()
            .to_string();
        fc_cfg.snapshot.mem_file_path = base_snap_dir
            .join("base_template.mem")
            .to_string_lossy()
            .to_string();

        let pipeline = Arc::new(
            FirecrackerMicrovmPipeline::new()?
                .with_workspace_root(&config.workspace_root)
                .with_config(fc_cfg),
        );
        let runner = Arc::new(
            FirecrackerMicroVmRunner::new(&config.workspace_root)?.with_pipeline(pipeline),
        );
        Self::with_runner(config, runner)
    }

    /// Initialize a predictive warm pool reusing an existing `FirecrackerMicroVmRunner`
    pub fn with_runner(
        config: WarmPoolConfig,
        runner: Arc<FirecrackerMicroVmRunner>,
    ) -> Result<Self> {
        fs::create_dir_all(&config.pool_base_dir)?;
        let predictor = ExecutionGraphPredictor::open_with_alpha(&config.db_path, config.ewma_alpha)?;

        let inner = PredictiveMicroVmWarmPoolInner {
            config,
            predictor,
            runner,
            storage: Mutex::new(PoolSlotStorage::new()),
            pending_predictive: Mutex::new(VecDeque::new()),
            in_flight_prewarms: Mutex::new(HashMap::new()),
            replenish_notify: Notify::new(),
            daemon_active: AtomicBool::new(false),
            slot_seq: AtomicU64::new(1),
            warm_hits: AtomicU64::new(0),
            cold_misses: AtomicU64::new(0),
            total_warm_checkout_us: AtomicU64::new(0),
            total_cold_prewarm_us: AtomicU64::new(0),
            cold_prewarm_count: AtomicU64::new(0),
        };

        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    pub fn predictor(&self) -> &ExecutionGraphPredictor {
        &self.inner.predictor
    }

    pub fn runner(&self) -> &Arc<FirecrackerMicroVmRunner> {
        &self.inner.runner
    }

    pub fn config(&self) -> &WarmPoolConfig {
        &self.inner.config
    }

    /// Pre-warm a single genuine isolated microVM slot for `profile` without holding pool locks
    pub async fn prewarm_slot_for_profile(
        &self,
        profile: &WorkloadProfile,
    ) -> Result<WarmMicrovmSlot> {
        Self::prewarm_slot_inner(&self.inner, profile).await
    }

    async fn prewarm_slot_inner(
        inner: &Arc<PredictiveMicroVmWarmPoolInner>,
        profile: &WorkloadProfile,
    ) -> Result<WarmMicrovmSlot> {
        let start = Instant::now();
        let seq = inner.slot_seq.fetch_add(1, Ordering::Relaxed);
        let short_uuid = &Uuid::new_v4().simple().to_string()[..8];
        let slot_id = format!("wslot_{}_{}_{}", profile.slug(), seq, short_uuid);

        let jail_dir = inner.config.pool_base_dir.join("jails").join(&slot_id);
        let snapshot_dir = inner.config.pool_base_dir.join("snapshots").join(&slot_id);

        // 1. Pre-stage volatile RAM-CoW rootfs directories inside /dev/shm
        let ram_cow_rootfs_ready = Self::stage_ram_cow_rootfs(
            &jail_dir,
            &slot_id,
            profile,
            inner.config.verify_overlay_during_prewarm,
        )?;

        // 2. Materialize profile-specific seccomp-BPF & Landlock capability policy
        let seccomp_profile_ready = Self::stage_seccomp_policy(&jail_dir, profile)?;

        // 3. Pre-warm real Zig/WASM kernel base snapshot via FirecrackerMicroVmRunner
        //    and per-slot FirecrackerMicrovmPipeline snapshot files
        let runner_snap_report = inner.runner.prewarm_zig_kernel_snapshot().await?;
        let slot_snap_report = Self::prewarm_slot_snapshot(
            &inner.config.workspace_root,
            &snapshot_dir,
            profile,
            &runner_snap_report,
        )?;

        // 4. Provision a real isolated jail inside FirecrackerMicroVmRunner
        if inner.config.provision_runner_jails {
            let prov_spec = ProvisionJailSpec {
                vm_id: Some(slot_id.clone()),
                vcpu_count: Some(profile.recommended_vcpu_count()),
                mem_size_mib: Some(profile.recommended_mem_mib()),
                kernel_path: None,
                rootfs_path: None,
                timeout_secs: Some(3600),
            };
            inner.runner.provision(&prov_spec).await?;
        }

        let prewarm_duration_us = start.elapsed().as_micros().max(1) as u64;
        inner
            .total_cold_prewarm_us
            .fetch_add(prewarm_duration_us, Ordering::Relaxed);
        inner.cold_prewarm_count.fetch_add(1, Ordering::Relaxed);

        let backend = slot_snap_report.backend;
        Ok(WarmMicrovmSlot {
            slot_id,
            profile: profile.clone(),
            jail_dir,
            snapshot_dir,
            snapshot_prewarm_report: slot_snap_report,
            backend,
            created_at_ms: now_epoch_ms(),
            prewarm_duration_us,
            ram_cow_rootfs_ready,
            seccomp_profile_ready,
        })
    }

    fn stage_ram_cow_rootfs(
        jail_dir: &Path,
        slot_id: &str,
        profile: &WorkloadProfile,
        verify_overlay: bool,
    ) -> Result<bool> {
        let lower_dir = jail_dir.join("lower");
        let upper_dir = jail_dir.join("upper");
        let work_dir = jail_dir.join("work");
        let merged_dir = jail_dir.join("merged");

        fs::create_dir_all(&lower_dir)?;
        fs::create_dir_all(&upper_dir)?;
        fs::create_dir_all(&work_dir)?;
        fs::create_dir_all(&merged_dir)?;

        let os_release = format!(
            "NAME=HagibisPredictiveWarmMicroVM\nPROFILE={}\nSLOT_ID={}\n",
            profile.as_key(),
            slot_id
        );
        let manifest_json = serde_json::json!({
            "slot_id": slot_id,
            "profile": profile.as_key(),
            "language": profile.default_language(),
            "vcpu_count": profile.recommended_vcpu_count(),
            "mem_size_mib": profile.recommended_mem_mib(),
        })
        .to_string();

        fs::write(lower_dir.join("os-release"), os_release.as_bytes())?;
        fs::write(lower_dir.join("profile_manifest.json"), manifest_json.as_bytes())?;

        if verify_overlay {
            let overlay = OverlaySandbox::new(&lower_dir)?;
            if !overlay.merged_path().join("os-release").exists() {
                return Err(HgbError::SandboxViolation(
                    "Pre-warmed OverlaySandbox merged view missing os-release".to_string(),
                ));
            }
            let _ = overlay.rollback();
        }

        // Mirror pre-staged lower layer into jail's merged CoW directory with PathJail check
        fs::copy(lower_dir.join("os-release"), merged_dir.join("os-release"))?;
        fs::copy(
            lower_dir.join("profile_manifest.json"),
            merged_dir.join("profile_manifest.json"),
        )?;

        let path_jail = PathJail::new(jail_dir)?;
        let resolved = path_jail.resolve("merged/os-release")?;
        Ok(resolved.exists())
    }

    fn stage_seccomp_policy(jail_dir: &Path, profile: &WorkloadProfile) -> Result<bool> {
        let landlock_supported = sandbox_check_support();
        let allowed_syscalls = profile.seccomp_allowed_syscalls();
        let policy = serde_json::json!({
            "profile": profile.as_key(),
            "defaultAction": "SCMP_ACT_ERRNO",
            "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
            "syscalls": [
                {
                    "names": allowed_syscalls,
                    "action": "SCMP_ACT_ALLOW"
                }
            ],
            "landlock_lsm_available": landlock_supported,
        });

        let policy_path = jail_dir.join("seccomp_profile.json");
        fs::write(&policy_path, serde_json::to_vec_pretty(&policy).map_err(|e| HgbError::Serialization(e.to_string()))?)?;
        Ok(policy_path.exists())
    }

    fn prewarm_slot_snapshot(
        workspace_root: &Path,
        snapshot_dir: &Path,
        profile: &WorkloadProfile,
        runner_snap: &SnapshotPrewarmReport,
    ) -> Result<SnapshotPrewarmReport> {
        fs::create_dir_all(snapshot_dir)?;

        let mut cfg = FirecrackerMicrovmConfig::load_workspace_default();
        cfg.machine.vcpu_count = profile.recommended_vcpu_count();
        cfg.machine.mem_size_mib = profile.recommended_mem_mib();
        cfg.snapshot.cache_dir = snapshot_dir.to_string_lossy().to_string();
        cfg.snapshot.snapshot_path = snapshot_dir
            .join("base_template.snap")
            .to_string_lossy()
            .to_string();
        cfg.snapshot.mem_file_path = snapshot_dir
            .join("base_template.mem")
            .to_string_lossy()
            .to_string();

        let slot_pipeline = FirecrackerMicrovmPipeline::new()?
            .with_workspace_root(workspace_root)
            .with_config(cfg);
        let mut report = slot_pipeline.prewarm_base_snapshot()?;
        if !runner_snap.success {
            report.success = false;
        }
        Ok(report)
    }

    /// Pre-warm `count` slots for a single `WorkloadProfile` up to `max_warm_slots_per_profile`
    pub async fn prewarm_profile_pool(
        &self,
        profile: &WorkloadProfile,
        count: usize,
    ) -> Result<usize> {
        let mut added = 0;
        for _ in 0..count {
            let can_add = {
                let storage = self
                    .inner
                    .storage
                    .lock()
                    .map_err(map_lock_err("warm pool storage"))?;
                let current_profile = storage
                    .queues
                    .get(profile)
                    .map(|q| q.len())
                    .unwrap_or(0);
                current_profile < self.inner.config.max_warm_slots_per_profile
                    && storage.total_len() < self.inner.config.max_total_warm_slots
            };
            if !can_add {
                break;
            }
            let slot = Self::prewarm_slot_inner(&self.inner, profile).await?;
            if Self::insert_warm_slot(&self.inner, slot).await {
                added += 1;
            } else {
                break;
            }
        }
        Ok(added)
    }

    /// Pre-warm `min_warm_slots_per_profile` slots across all `config.initial_profiles`
    pub async fn prewarm_initial_pool(&self) -> Result<usize> {
        let mut total_added = 0;
        for profile in &self.inner.config.initial_profiles {
            let existing = self.slots_count_for(profile);
            let needed = self
                .inner
                .config
                .min_warm_slots_per_profile
                .saturating_sub(existing);
            if needed > 0 {
                total_added += self.prewarm_profile_pool(profile, needed).await?;
            }
        }
        Ok(total_added)
    }

    async fn insert_warm_slot(
        inner: &Arc<PredictiveMicroVmWarmPoolInner>,
        slot: WarmMicrovmSlot,
    ) -> bool {
        let inserted = {
            if let Ok(mut storage) = inner.storage.lock() {
                let profile_len = storage
                    .queues
                    .get(&slot.profile)
                    .map(|q| q.len())
                    .unwrap_or(0);
                if profile_len < inner.config.max_warm_slots_per_profile
                    && storage.total_len() < inner.config.max_total_warm_slots
                {
                    storage
                        .queues
                        .entry(slot.profile.clone())
                        .or_default()
                        .push_back(slot.clone());
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };

        if !inserted {
            Self::reclaim_slot_inner(inner, &slot).await;
        }
        inserted
    }

    /// Non-blocking sub-millisecond fast-path checkout; returns `None` if `profile` queue is empty
    pub fn try_checkout_warm_slot_fast(
        &self,
        profile: &WorkloadProfile,
    ) -> Option<WarmCheckoutReceipt> {
        let start = Instant::now();
        let popped = {
            let mut storage = self.inner.storage.lock().ok()?;
            let slot = storage.queues.get_mut(profile)?.pop_front()?;
            storage.last_checked_out_profile = Some(profile.clone());
            slot
        };

        self.inner.warm_hits.fetch_add(1, Ordering::Relaxed);
        let (predicted_neighbors, triggered) =
            Self::schedule_predictive_prewarm(&self.inner, profile);

        let checkout_latency_us = start.elapsed().as_micros() as u64;
        self.inner
            .total_warm_checkout_us
            .fetch_add(checkout_latency_us, Ordering::Relaxed);

        Some(WarmCheckoutReceipt {
            slot: popped,
            warm_hit: true,
            checkout_latency_us,
            predicted_neighbors,
            predictive_prewarm_triggered: triggered,
        })
    }

    /// Atomically pop a pre-warmed microVM slot in `< 1ms` on warm pool hit, trigger predictive
    /// pre-warming of downstream execution-graph neighbors, or transparently pre-warm on cold miss.
    pub async fn checkout_warm_slot(
        &self,
        profile: &WorkloadProfile,
    ) -> Result<WarmCheckoutReceipt> {
        let start = Instant::now();
        if let Some(receipt) = self.try_checkout_warm_slot_fast(profile) {
            return Ok(receipt);
        }

        // Cold miss path: provision real slot on demand
        self.inner.cold_misses.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut storage) = self.inner.storage.lock() {
            storage.last_checked_out_profile = Some(profile.clone());
        }

        let slot = Self::prewarm_slot_inner(&self.inner, profile).await?;
        let (predicted_neighbors, triggered) =
            Self::schedule_predictive_prewarm(&self.inner, profile);
        let checkout_latency_us = start.elapsed().as_micros() as u64;

        Ok(WarmCheckoutReceipt {
            slot,
            warm_hit: false,
            checkout_latency_us,
            predicted_neighbors,
            predictive_prewarm_triggered: triggered,
        })
    }

    fn schedule_predictive_prewarm(
        inner: &Arc<PredictiveMicroVmWarmPoolInner>,
        checked_out: &WorkloadProfile,
    ) -> (Vec<PredictedWorkloadDemand>, Vec<WorkloadProfile>) {
        let predicted = inner
            .predictor
            .predict_next_workloads(checked_out, inner.config.predictive_top_k);
        let mut to_trigger = Vec::with_capacity(1 + predicted.len());
        to_trigger.push(checked_out.clone());
        for pred in &predicted {
            if !to_trigger.contains(&pred.profile) {
                to_trigger.push(pred.profile.clone());
            }
        }

        let predictive_only: Vec<WorkloadProfile> =
            predicted.iter().map(|p| p.profile.clone()).collect();

        if let Ok(mut q) = inner.pending_predictive.lock() {
            for prof in &to_trigger {
                q.push_back(prof.clone());
            }
        }

        if inner.daemon_active.load(Ordering::Acquire) {
            inner.replenish_notify.notify_one();
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let inner_bg = Arc::clone(inner);
            let profiles_bg = to_trigger.clone();
            handle.spawn(async move {
                let _ = Self::replenish_profiles_batch(&inner_bg, &profiles_bg).await;
            });
        }

        (predicted, predictive_only)
    }

    /// Checkout a pre-warmed slot in `< 1ms`, record transition into SQLite WAL, execute real payload
    /// via `FirecrackerMicroVmRunner`, cleanly reclaim workspace, and trigger async replenish.
    pub async fn execute_on_predicted_warm_slot(
        &self,
        profile: &WorkloadProfile,
        code: &str,
        lang: &str,
        prev_profile: Option<&WorkloadProfile>,
    ) -> Result<WarmExecutionOutcome> {
        self.execute_on_predicted_warm_slot_with_timeout(profile, code, lang, prev_profile, 10_000)
            .await
    }

    /// Variant of `execute_on_predicted_warm_slot` accepting an explicit execution timeout in ms
    pub async fn execute_on_predicted_warm_slot_with_timeout(
        &self,
        profile: &WorkloadProfile,
        code: &str,
        lang: &str,
        prev_profile: Option<&WorkloadProfile>,
        timeout_ms: u64,
    ) -> Result<WarmExecutionOutcome> {
        let total_start = Instant::now();
        let checkout_receipt = self.checkout_warm_slot(profile).await?;

        let mut env_vars = HashMap::new();
        env_vars.insert(
            "HGB_WARM_SLOT_ID".to_string(),
            checkout_receipt.slot.slot_id.clone(),
        );
        env_vars.insert("HGB_WARM_PROFILE".to_string(), profile.as_key());
        env_vars.insert(
            "HGB_WARM_JAIL_DIR".to_string(),
            checkout_receipt.slot.jail_dir.to_string_lossy().to_string(),
        );
        env_vars.insert(
            "HGB_WARM_SNAPSHOT_DIR".to_string(),
            checkout_receipt.slot.snapshot_dir.to_string_lossy().to_string(),
        );
        env_vars.insert(
            "HGB_WARM_HIT".to_string(),
            if checkout_receipt.warm_hit { "1" } else { "0" }.to_string(),
        );

        let exec_res = if lang.eq_ignore_ascii_case("snapshot")
            || lang.eq_ignore_ascii_case("snapshot_resume")
        {
            self.inner
                .runner
                .execute_untrusted_plugin_snapshot_sub_2ms(code, lang)
                .await
        } else {
            self.inner
                .runner
                .execute(
                    Some(&checkout_receipt.slot.slot_id),
                    code,
                    lang,
                    &[],
                    &env_vars,
                    timeout_ms,
                    None,
                    None,
                )
                .await
        };

        let workspace_reclaimed = self.reclaim_slot(&checkout_receipt.slot).await;
        let execution_report = exec_res?;

        let observed_us = execution_report
            .duration_us
            .max(checkout_receipt.checkout_latency_us);
        self.inner.predictor.record_execution(
            prev_profile,
            profile,
            observed_us,
            Some(checkout_receipt.checkout_latency_us),
            checkout_receipt.warm_hit,
            now_epoch_ms(),
        )?;

        let (_, _) = Self::schedule_predictive_prewarm(&self.inner, profile);
        let total_latency_us = total_start.elapsed().as_micros() as u64;

        Ok(WarmExecutionOutcome {
            checkout_receipt,
            execution_report,
            total_latency_us,
            workspace_reclaimed,
            replenish_triggered: true,
        })
    }

    /// Reclaim a checked-out slot's runner jail and ephemeral `/dev/shm` directories
    pub async fn reclaim_slot(&self, slot: &WarmMicrovmSlot) -> bool {
        Self::reclaim_slot_inner(&self.inner, slot).await
    }

    async fn reclaim_slot_inner(
        inner: &Arc<PredictiveMicroVmWarmPoolInner>,
        slot: &WarmMicrovmSlot,
    ) -> bool {
        let _ = inner.runner.teardown(&slot.slot_id).await;
        let mut ok = true;
        if slot.jail_dir.exists() && fs::remove_dir_all(&slot.jail_dir).is_err() {
            ok = false;
        }
        if slot.snapshot_dir.exists() && fs::remove_dir_all(&slot.snapshot_dir).is_err() {
            ok = false;
        }
        ok
    }

    /// Execute one demand-driven replenishment sweep across active profiles & graph predictions
    pub async fn replenish_once(&self) -> Result<usize> {
        let (added, _) = Self::replenish_cycle_inner(&self.inner, None).await?;
        Ok(added)
    }

    async fn replenish_profiles_batch(
        inner: &Arc<PredictiveMicroVmWarmPoolInner>,
        profiles: &[WorkloadProfile],
    ) -> Result<(usize, usize)> {
        let mut unique = Vec::new();
        for p in profiles {
            if !unique.contains(p) {
                unique.push(p.clone());
            }
        }
        let mut total_added = 0;
        let mut predictive_added = 0;
        let last_profile = inner
            .storage
            .lock()
            .ok()
            .and_then(|s| s.last_checked_out_profile.clone());

        let demand_targets = inner.predictor.compute_target_slots(
            inner.config.min_warm_slots_per_profile,
            inner.config.max_warm_slots_per_profile,
            &inner.config.initial_profiles,
            last_profile.as_ref(),
        );

        for (idx, profile) in unique.iter().enumerate() {
            let target = demand_targets
                .get(profile)
                .copied()
                .unwrap_or(inner.config.min_warm_slots_per_profile)
                .clamp(1, inner.config.max_warm_slots_per_profile);
            let added = Self::replenish_single_profile(inner, profile, target).await?;
            total_added += added;
            if idx > 0 {
                predictive_added += added;
            }
        }
        Ok((total_added, predictive_added))
    }

    async fn replenish_single_profile(
        inner: &Arc<PredictiveMicroVmWarmPoolInner>,
        profile: &WorkloadProfile,
        target: usize,
    ) -> Result<usize> {
        let mut added = 0;
        loop {
            let reserved = {
                let storage = inner
                    .storage
                    .lock()
                    .map_err(map_lock_err("warm pool storage"))?;
                let mut inflight = inner
                    .in_flight_prewarms
                    .lock()
                    .map_err(map_lock_err("in-flight prewarm map"))?;

                let current_profile = storage
                    .queues
                    .get(profile)
                    .map(|q| q.len())
                    .unwrap_or(0);
                let inflight_profile = inflight.get(profile).copied().unwrap_or(0);
                let total_inflight: usize = inflight.values().sum();
                let capped_target = target.min(inner.config.max_warm_slots_per_profile);

                if current_profile + inflight_profile < capped_target
                    && storage.total_len() + total_inflight < inner.config.max_total_warm_slots
                {
                    *inflight.entry(profile.clone()).or_insert(0) += 1;
                    true
                } else {
                    false
                }
            };

            if !reserved {
                break;
            }

            let res = Self::prewarm_slot_inner(inner, profile).await;

            if let Ok(mut inflight) = inner.in_flight_prewarms.lock() {
                if let Some(cnt) = inflight.get_mut(profile) {
                    *cnt = cnt.saturating_sub(1);
                }
            }

            let slot = res?;
            if Self::insert_warm_slot(inner, slot).await {
                added += 1;
            } else {
                break;
            }
        }
        Ok(added)
    }

    async fn replenish_cycle_inner(
        inner: &Arc<PredictiveMicroVmWarmPoolInner>,
        shutdown_rx: Option<&watch::Receiver<bool>>,
    ) -> Result<(usize, usize)> {
        let mut pending = Vec::new();
        if let Ok(mut q) = inner.pending_predictive.lock() {
            while let Some(p) = q.pop_front() {
                pending.push(p);
            }
        }

        let last_profile = inner
            .storage
            .lock()
            .ok()
            .and_then(|s| s.last_checked_out_profile.clone());
        let mut targets = inner.predictor.compute_target_slots(
            inner.config.min_warm_slots_per_profile,
            inner.config.max_warm_slots_per_profile,
            &inner.config.initial_profiles,
            last_profile.as_ref(),
        );

        let mut predictive_set: HashSet<WorkloadProfile> = HashSet::new();
        for p in pending {
            let entry = targets.entry(p.clone()).or_insert(0);
            *entry = (*entry)
                .max(inner.config.min_warm_slots_per_profile.max(1))
                .min(inner.config.max_warm_slots_per_profile);
            predictive_set.insert(p);
        }

        let mut ordered: Vec<(WorkloadProfile, usize)> = targets.into_iter().collect();
        ordered.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.as_key().cmp(&b.0.as_key())));

        let mut total_added = 0;
        let mut predictive_added = 0;
        for (profile, target) in ordered {
            if let Some(rx) = shutdown_rx {
                if *rx.borrow() {
                    break;
                }
            }
            let added = Self::replenish_single_profile(inner, &profile, target).await?;
            total_added += added;
            if predictive_set.contains(&profile) {
                predictive_added += added;
            }
        }
        Ok((total_added, predictive_added))
    }

    /// Spawn the continuous Tokio background predictive pre-warming daemon loop
    pub fn spawn_warm_pool_daemon(&self) -> WarmPoolDaemonHandle {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let join_handle = self.spawn_warm_pool_daemon_with_shutdown(shutdown_rx);
        WarmPoolDaemonHandle {
            shutdown_tx,
            join_handle: Some(join_handle),
        }
    }

    /// Spawn the background predictive pre-warming daemon using an external shutdown `watch::Receiver<bool>`
    pub fn spawn_warm_pool_daemon_with_shutdown(
        &self,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<WarmPoolDaemonStats> {
        let inner = Arc::clone(&self.inner);
        inner.daemon_active.store(true, Ordering::Release);

        tokio::spawn(async move {
            let mut stats = WarmPoolDaemonStats::default();
            let tick = Duration::from_millis(inner.config.daemon_tick_ms.max(5));

            loop {
                if *shutdown_rx.borrow() {
                    stats.clean_shutdown = true;
                    break;
                }

                if let Ok((added, pred_added)) =
                    Self::replenish_cycle_inner(&inner, Some(&shutdown_rx)).await
                {
                    stats.cycles_executed += 1;
                    stats.slots_replenished += added as u64;
                    stats.predictive_slots_warmed += pred_added as u64;
                }

                if *shutdown_rx.borrow() {
                    stats.clean_shutdown = true;
                    break;
                }

                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            stats.clean_shutdown = true;
                            break;
                        }
                    }
                    _ = inner.replenish_notify.notified() => {}
                    _ = tokio::time::sleep(tick) => {}
                }
            }

            inner.daemon_active.store(false, Ordering::Release);
            stats
        })
    }

    /// Drain all currently queued warm slots for `profile` (useful for testing/resetting)
    pub fn drain_profile_slots(&self, profile: &WorkloadProfile) -> Vec<WarmMicrovmSlot> {
        if let Ok(mut storage) = self.inner.storage.lock() {
            if let Some(q) = storage.queues.get_mut(profile) {
                return q.drain(..).collect();
            }
        }
        Vec::new()
    }

    /// Count ready warm slots currently buffered for `profile`
    pub fn slots_count_for(&self, profile: &WorkloadProfile) -> usize {
        self.inner
            .storage
            .lock()
            .ok()
            .and_then(|s| s.queues.get(profile).map(|q| q.len()))
            .unwrap_or(0)
    }

    /// Snapshot warm pool capacity, hit/miss telemetry, average latencies, and top predictions
    pub fn status(&self) -> WarmPoolStatusReport {
        let mut slots_by_profile = HashMap::new();
        let mut total_warm_slots = 0usize;

        if let Ok(storage) = self.inner.storage.lock() {
            for (profile, q) in &storage.queues {
                let len = q.len();
                total_warm_slots += len;
                slots_by_profile.insert(profile.as_key(), len);
            }
        }

        let warm_hits = self.inner.warm_hits.load(Ordering::Relaxed);
        let cold_misses = self.inner.cold_misses.load(Ordering::Relaxed);
        let total_warm_us = self.inner.total_warm_checkout_us.load(Ordering::Relaxed);
        let total_cold_us = self.inner.total_cold_prewarm_us.load(Ordering::Relaxed);
        let cold_count = self.inner.cold_prewarm_count.load(Ordering::Relaxed);

        let avg_warm_checkout_us = if warm_hits > 0 {
            total_warm_us as f64 / warm_hits as f64
        } else {
            0.0
        };
        let avg_cold_prewarm_us = if cold_count > 0 {
            total_cold_us as f64 / cold_count as f64
        } else {
            0.0
        };

        let sqlite_graph_edges = self
            .inner
            .predictor
            .sqlite_edge_count()
            .unwrap_or_else(|_| self.inner.predictor.edge_count());

        WarmPoolStatusReport {
            total_warm_slots,
            slots_by_profile,
            warm_hits,
            cold_misses,
            avg_warm_checkout_us,
            avg_cold_prewarm_us,
            top_predictions: self.inner.predictor.global_top_predictions(5),
            sqlite_graph_edges,
            daemon_running: self.inner.daemon_active.load(Ordering::Acquire),
            db_path: self.inner.predictor.db_path().to_string_lossy().to_string(),
            pool_root_dir: self
                .inner
                .config
                .pool_base_dir
                .to_string_lossy()
                .to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_workload_profile_roundtrip_keys() {
        let profiles = vec![
            WorkloadProfile::WasmAstComponent,
            WorkloadProfile::PythonTelemetryScript,
            WorkloadProfile::RustCompilerHealer,
            WorkloadProfile::BashSeccompProbe,
            WorkloadProfile::Custom("zig-kernel".to_string()),
        ];

        for p in profiles {
            let key = p.as_key();
            let parsed = WorkloadProfile::from_key(&key);
            assert_eq!(parsed, p);
        }
    }

    #[test]
    fn test_predictor_simplex_ewma_invariants_and_persistence() {
        let tmp = TempDir::new().expect("tempdir");
        let db_path = tmp.path().join("warm_pool_execution_graph.db");

        {
            let predictor = ExecutionGraphPredictor::open(&db_path).expect("open db");
            predictor
                .record_transition(
                    &WorkloadProfile::WasmAstComponent,
                    &WorkloadProfile::RustCompilerHealer,
                    1_200,
                    1_000,
                )
                .expect("record 1");
            predictor
                .record_transition(
                    &WorkloadProfile::WasmAstComponent,
                    &WorkloadProfile::PythonTelemetryScript,
                    800,
                    1_100,
                )
                .expect("record 2");
            predictor
                .record_transition(
                    &WorkloadProfile::WasmAstComponent,
                    &WorkloadProfile::RustCompilerHealer,
                    1_000,
                    1_200,
                )
                .expect("record 3");

            let preds = predictor.predict_next_workloads(&WorkloadProfile::WasmAstComponent, 4);
            assert_eq!(preds.len(), 2);
            assert_eq!(preds[0].profile, WorkloadProfile::RustCompilerHealer);
            let sum_prob: f64 = preds.iter().map(|p| p.transition_probability).sum();
            assert!((sum_prob - 1.0).abs() < 1e-9);
            assert_eq!(predictor.sqlite_edge_count().expect("count"), 2);
        }

        let reopened = ExecutionGraphPredictor::open(&db_path).expect("reopen db");
        let preds = reopened.predict_next_workloads(&WorkloadProfile::WasmAstComponent, 4);
        assert_eq!(preds.len(), 2);
        assert_eq!(preds[0].profile, WorkloadProfile::RustCompilerHealer);
        assert_eq!(preds[0].transition_count, 2);
    }

    #[tokio::test]
    async fn test_unit_warm_slot_checkout_and_reclaim() {
        let tmp = TempDir::new().expect("tempdir");
        let pool_dir = tmp.path().join("pool_shm");
        let cfg = WarmPoolConfig::new(tmp.path())
            .with_pool_base_dir(&pool_dir)
            .with_min_warm_slots_per_profile(1)
            .with_initial_profiles(vec![WorkloadProfile::PythonTelemetryScript]);

        let pool = PredictiveMicroVmWarmPool::new(cfg).expect("init warm pool");
        let added = pool.prewarm_initial_pool().await.expect("prewarm initial");
        assert_eq!(added, 1);

        let receipt = pool
            .checkout_warm_slot(&WorkloadProfile::PythonTelemetryScript)
            .await
            .expect("checkout");
        assert!(receipt.warm_hit);
        assert!(receipt.checkout_latency_us < SUB_MILLISECOND_TARGET_US);
        assert!(receipt.slot.ram_cow_rootfs_ready);
        assert!(receipt.slot.seccomp_profile_ready);
        assert!(receipt.slot.jail_dir.join("seccomp_profile.json").exists());
        assert!(Path::new(&receipt.slot.snapshot_prewarm_report.snapshot_path).exists());

        assert!(pool.reclaim_slot(&receipt.slot).await);
        assert!(!receipt.slot.jail_dir.exists());
    }
}
