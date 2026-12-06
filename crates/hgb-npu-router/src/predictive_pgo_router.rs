//! # Hardware-Aware Predictive PGO/BOLT & NPU Optimization Router (`predictive_pgo_router`)
//!
//! Native safe-Rust companion to `skills/observability-otel/predictive_pgo_advisor.py`.
//! Ingests Linux procfs/sysfs telemetry (`/proc/stat`, `/proc/loadavg`, `/proc/meminfo`,
//! `/proc/pressure/*`, `/sys/devices/system/cpu/*/cpufreq/scaling_cur_freq`,
//! `/sys/class/thermal/thermal_zone*/temp`), runs online Ridge Linear Regression +
//! Tiny Quantized INT8 Neural Spike Prediction (`PredictivePgoWorkloadModel`) to forecast
//! `t+500ms` and `t+5000ms` thermal ceiling, CPU throttling risk, and workload burst velocity,
//! computes pre-emptive `(npu_weight, igpu_weight, cpu_weight)` allocations with exponential
//! smoothing and anti-oscillation hysteresis, emits explicit `PgoBoltSchedulingAction`
//! directives, and cleanly bridges `predictive_pgo_advisor.py` JSON output.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{NpuRouterError, Result};

const FEAT_DIM: usize = 8;
const HIDDEN_DIM: usize = 8;
const OUT_DIM: usize = 3;
const RIDGE_TARGETS: usize = 4;

fn current_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[inline]
fn sigmoid(v: f64) -> f64 {
    1.0 / (1.0 + (-v.clamp(-40.0, 40.0)).exp())
}

fn default_cpu_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .max(1)
}

fn default_true() -> bool {
    true
}

fn default_source() -> String {
    "rust_native_probe".to_string()
}

/// Real-time Linux hardware telemetry sample matching `predictive_pgo_advisor.py`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PredictiveTelemetrySample {
    #[serde(default)]
    pub cpu_util: f64,
    #[serde(default)]
    pub mem_ratio: f64,
    #[serde(default)]
    pub mem_trend: f64,
    #[serde(default)]
    pub thermal_c: f64,
    #[serde(default)]
    pub thermal_slope: f64,
    #[serde(default)]
    pub npu_queue_depth: f64,
    #[serde(default)]
    pub p99_ms: f64,

    #[serde(default)]
    pub psi_cpu_some_avg10: f64,
    #[serde(default)]
    pub psi_mem_some_avg10: f64,
    #[serde(default)]
    pub psi_mem_full_avg10: f64,
    #[serde(default)]
    pub psi_io_some_avg10: f64,
    #[serde(default)]
    pub psi_available: bool,

    #[serde(default)]
    pub load_1m: f64,
    #[serde(default)]
    pub load_5m: f64,
    #[serde(default)]
    pub load_15m: f64,
    #[serde(default = "default_cpu_count")]
    pub cpu_count: usize,
    #[serde(default)]
    pub cpufreq_avg_mhz: f64,
    #[serde(default)]
    pub cpufreq_max_mhz: f64,

    #[serde(default)]
    pub mem_total_mb: f64,
    #[serde(default)]
    pub mem_available_mb: f64,
    #[serde(default)]
    pub mem_used_mb: f64,

    #[serde(default)]
    pub npu_available: bool,
    #[serde(default)]
    pub igpu_available: bool,
    #[serde(default = "default_true")]
    pub ac_online: bool,

    #[serde(default)]
    pub cpu_stat_total_jiffies: u64,
    #[serde(default)]
    pub cpu_stat_busy_jiffies: u64,
    #[serde(default)]
    pub timestamp: f64,
    #[serde(default = "default_source")]
    pub source: String,
}

impl Default for PredictiveTelemetrySample {
    fn default() -> Self {
        Self {
            cpu_util: 0.20,
            mem_ratio: 0.40,
            mem_trend: 0.0,
            thermal_c: 45.0,
            thermal_slope: 0.0,
            npu_queue_depth: 0.0,
            p99_ms: 10.0,
            psi_cpu_some_avg10: 0.0,
            psi_mem_some_avg10: 0.0,
            psi_mem_full_avg10: 0.0,
            psi_io_some_avg10: 0.0,
            psi_available: false,
            load_1m: 0.25,
            load_5m: 0.25,
            load_15m: 0.25,
            cpu_count: default_cpu_count(),
            cpufreq_avg_mhz: 2000.0,
            cpufreq_max_mhz: 2000.0,
            mem_total_mb: 8192.0,
            mem_available_mb: 4915.2,
            mem_used_mb: 3276.8,
            npu_available: false,
            igpu_available: false,
            ac_online: true,
            cpu_stat_total_jiffies: 0,
            cpu_stat_busy_jiffies: 0,
            timestamp: current_unix_secs(),
            source: default_source(),
        }
    }
}

impl PredictiveTelemetrySample {
    /// Returns the normalized 8-D feature vector `[1.0, cpu, mem_ratio, mem_trend, therm, slope, npu_q, p99]`.
    pub fn to_features(&self) -> [f64; FEAT_DIM] {
        [
            1.0,
            self.cpu_util.clamp(0.0, 2.0),
            self.mem_ratio.clamp(0.0, 1.5),
            (self.mem_trend / 256.0).clamp(-2.0, 4.0),
            ((self.thermal_c - 45.0) / 45.0).clamp(-0.5, 2.0),
            (self.thermal_slope / 5.0).clamp(-2.0, 3.0),
            (self.npu_queue_depth / 32.0).clamp(0.0, 4.0),
            (self.p99_ms / 200.0).clamp(0.0, 5.0),
        ]
    }

    /// Probes real Linux procfs/sysfs roots cleanly (handling missing `/proc/pressure/*` gracefully).
    pub fn from_linux_roots(
        proc_root: &Path,
        sys_root: &Path,
        dev_root: &Path,
        prev: Option<&Self>,
    ) -> Self {
        let now = current_unix_secs();
        let (total_j, busy_j, cpu_cores) = read_proc_stat(proc_root);
        let (load_1m, load_5m, load_15m) = read_loadavg(proc_root);
        let (mem_total_mb, mem_available_mb, mem_used_mb, mem_ratio) = read_meminfo(proc_root);
        let (psi_cpu, psi_mem_some, psi_mem_full, psi_io, psi_available) = read_pressure(proc_root);
        let (cpufreq_avg_mhz, cpufreq_max_mhz) = read_cpufreq_mhz(sys_root);
        let thermal_c = read_thermal_c(sys_root);
        let (npu_available, igpu_available, ac_online) =
            probe_accelerators_and_power(sys_root, dev_root);

        let cpu_util = if let Some(p) = prev {
            if p.cpu_stat_total_jiffies > 0 && total_j > p.cpu_stat_total_jiffies {
                let dt_tot = (total_j - p.cpu_stat_total_jiffies) as f64;
                let dt_busy = busy_j.saturating_sub(p.cpu_stat_busy_jiffies) as f64;
                (dt_busy / dt_tot).clamp(0.0, 1.5)
            } else {
                let load_u = load_1m / (cpu_cores.max(1) as f64);
                load_u.clamp(0.0, 1.5)
            }
        } else {
            let load_u = load_1m / (cpu_cores.max(1) as f64);
            if total_j > 0 {
                let cum_u = (busy_j as f64) / (total_j as f64);
                load_u.max(0.5 * cum_u + 0.5 * load_u).clamp(0.0, 1.5)
            } else {
                load_u.clamp(0.0, 1.5)
            }
        };

        let (mem_trend, thermal_slope) = if let Some(p) = prev {
            let dt = (now - p.timestamp).max(0.05);
            (
                (mem_used_mb - p.mem_used_mb) / dt,
                (thermal_c - p.thermal_c) / dt,
            )
        } else {
            (0.0, 0.0)
        };

        Self {
            cpu_util,
            mem_ratio,
            mem_trend,
            thermal_c,
            thermal_slope,
            npu_queue_depth: prev.map(|p| p.npu_queue_depth).unwrap_or(0.0),
            p99_ms: prev.map(|p| p.p99_ms).unwrap_or(10.0),
            psi_cpu_some_avg10: psi_cpu,
            psi_mem_some_avg10: psi_mem_some,
            psi_mem_full_avg10: psi_mem_full,
            psi_io_some_avg10: psi_io,
            psi_available,
            load_1m,
            load_5m,
            load_15m,
            cpu_count: cpu_cores.max(1),
            cpufreq_avg_mhz,
            cpufreq_max_mhz,
            mem_total_mb,
            mem_available_mb,
            mem_used_mb,
            npu_available,
            igpu_available,
            ac_online,
            cpu_stat_total_jiffies: total_j,
            cpu_stat_busy_jiffies: busy_j,
            timestamp: now,
            source: "linux_procfs_sysfs".to_string(),
        }
    }
}

/// Multi-horizon thermal & throttling forecast over `t+500ms` and `t+5000ms`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareThermalForecast {
    pub pred_thermal_c_500ms: f64,
    pub pred_thermal_c_5000ms: f64,
    pub pred_thermal_c: f64,
    pub pred_cpu_util_500ms: f64,
    pub pred_throttle_prob: f64,
    pub burst_velocity: f64,
    pub ridge_mse: f64,
    pub neural_mse: f64,
    pub quant_error_rms: f64,
    pub lead_time_ms: f64,
    pub updates_count: u64,
}

/// Normalized pre-emptive routing weights across NPU, iGPU, and CPU units.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PredictiveNpuWeights {
    pub npu_weight: f64,
    pub igpu_weight: f64,
    pub cpu_weight: f64,
    #[serde(default)]
    pub hysteresis_held: bool,
    #[serde(default)]
    pub regime: String,
    #[serde(default)]
    pub reason: String,
}

impl PredictiveNpuWeights {
    pub fn balanced_default() -> Self {
        Self {
            npu_weight: 0.40,
            igpu_weight: 0.25,
            cpu_weight: 0.35,
            hysteresis_held: false,
            regime: "nominal_balanced".to_string(),
            reason: "default balanced baseline".to_string(),
        }
    }

    pub fn is_normalized(&self) -> bool {
        let sum = self.npu_weight + self.igpu_weight + self.cpu_weight;
        self.npu_weight >= 0.0
            && self.igpu_weight >= 0.0
            && self.cpu_weight >= 0.0
            && (sum - 1.0).abs() <= 1e-4
    }
}

/// Explicit PGO/BOLT compilation intensity action selected before thermal/CPU breach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PgoBoltSchedulingAction {
    #[serde(rename = "full_pgo_bolt")]
    FullPgoBolt,
    #[serde(rename = "pgo_profile_only")]
    PgoProfileOnly,
    #[serde(rename = "defer_cooldown")]
    DeferCooldown,
}

impl PgoBoltSchedulingAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FullPgoBolt => "full_pgo_bolt",
            Self::PgoProfileOnly => "pgo_profile_only",
            Self::DeferCooldown => "defer_cooldown",
        }
    }

    pub fn from_str_loose(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "defer_cooldown" | "defer" | "cooldown" => Self::DeferCooldown,
            "pgo_profile_only" | "pgo_only" | "profile_only" => Self::PgoProfileOnly,
            _ => Self::FullPgoBolt,
        }
    }

    pub fn skips_bolt(&self) -> bool {
        !matches!(self, Self::FullPgoBolt)
    }

    pub fn defers_build(&self) -> bool {
        matches!(self, Self::DeferCooldown)
    }
}

/// Complete PGO/BOLT scheduling policy output paired with pre-emptive NPU weights.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PgoBoltPolicyDecision {
    pub build_intensity: PgoBoltSchedulingAction,
    pub recommended_jobs: usize,
    pub profile_workload_focus: String,
    pub preemptive_npu_weights: PredictiveNpuWeights,
    #[serde(default)]
    pub skip_bolt: bool,
    #[serde(default)]
    pub defer_build: bool,
    #[serde(default)]
    pub cooldown_seconds_recommended: f64,
    #[serde(default)]
    pub reason: String,
}

/// Per-step online training loss diagnostics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OnlineStepTrainingMetrics {
    pub ridge_mse_before: f64,
    pub ridge_mse_after: f64,
    pub neural_mse_before: f64,
    pub neural_mse_after: f64,
    pub quant_error_rms: f64,
    pub updates_count: u64,
}

/// Multi-epoch series training convergence summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OnlineSeriesTrainingSummary {
    pub windows_trained: usize,
    pub initial_ridge_mse: f64,
    pub final_ridge_mse: f64,
    pub initial_neural_mse: f64,
    pub final_neural_mse: f64,
}

/// Full signed routing & scheduling advice JSON matching `predictive_pgo_advisor.py`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PredictivePgoAdvisorAdvice {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub timestamp: f64,
    #[serde(default)]
    pub generated_at_iso: String,
    #[serde(default)]
    pub target: String,
    pub telemetry: PredictiveTelemetrySample,
    pub forecast: HardwareThermalForecast,
    pub preemptive_npu_weights: PredictiveNpuWeights,
    pub policy: PgoBoltPolicyDecision,
    #[serde(default)]
    pub lookahead_bridge_used: bool,
    #[serde(default)]
    pub shm_updated: bool,
    #[serde(default)]
    pub advice_file: Option<String>,
    #[serde(default)]
    pub sha256_signature: String,
    #[serde(default)]
    pub signature_alg: String,
}

impl PredictivePgoAdvisorAdvice {
    fn canonicalize_value_for_sig(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Number(num) => {
                if num.as_u64().is_none() && num.as_i64().is_none() {
                    if let Some(f) = num.as_f64() {
                        let clean = if f == 0.0 { 0.0 } else { f };
                        *v = serde_json::Value::String(format!("{:.11e}", clean));
                    }
                }
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    Self::canonicalize_value_for_sig(item);
                }
            }
            serde_json::Value::Object(map) => {
                for (_, val) in map.iter_mut() {
                    Self::canonicalize_value_for_sig(val);
                }
            }
            _ => {}
        }
    }

    /// Signs this payload deterministically with SHA-256 over canonical JSON fields.
    pub fn compute_and_set_signature(&mut self) -> Result<()> {
        let mut map = BTreeMap::new();
        map.insert("schema_version", serde_json::to_value(&self.schema_version)?);
        map.insert("timestamp", serde_json::to_value(self.timestamp)?);
        map.insert("generated_at_iso", serde_json::to_value(&self.generated_at_iso)?);
        map.insert("target", serde_json::to_value(&self.target)?);
        map.insert("telemetry", serde_json::to_value(&self.telemetry)?);
        map.insert("forecast", serde_json::to_value(&self.forecast)?);
        map.insert(
            "preemptive_npu_weights",
            serde_json::to_value(&self.preemptive_npu_weights)?,
        );
        map.insert("policy", serde_json::to_value(&self.policy)?);
        map.insert(
            "lookahead_bridge_used",
            serde_json::to_value(self.lookahead_bridge_used)?,
        );
        map.insert("shm_updated", serde_json::to_value(self.shm_updated)?);
        map.insert("advice_file", serde_json::to_value(&self.advice_file)?);
        for val in map.values_mut() {
            Self::canonicalize_value_for_sig(val);
        }
        let raw = serde_json::to_vec(&map)?;
        let digest = Sha256::digest(&raw);
        self.sha256_signature = hex::encode(digest);
        self.signature_alg = "sha256".to_string();
        Ok(())
    }

    /// Verifies non-empty cryptographic SHA-256 signature integrity.
    pub fn verify_sha256_signature(&self) -> Result<bool> {
        if self.sha256_signature.is_empty() {
            return Ok(false);
        }
        let mut clone = self.clone();
        clone.compute_and_set_signature()?;
        Ok(clone.sha256_signature == self.sha256_signature)
    }
}

fn default_ridge_prior() -> [[f64; FEAT_DIM]; RIDGE_TARGETS] {
    [
        [0.0, 0.02, 0.01, 0.01, 0.99, 0.055, 0.01, 0.01],
        [0.0, 0.06, 0.02, 0.02, 0.96, 0.45, 0.03, 0.02],
        [0.02, 0.88, 0.03, 0.04, 0.02, 0.04, 0.10, 0.06],
        [-0.05, 0.35, 0.10, 0.35, 0.05, 0.55, 0.30, 0.25],
    ]
}

fn solve_multi_rhs(
    a_mat: &[[f64; FEAT_DIM]; FEAT_DIM],
    b_cols: &[[f64; FEAT_DIM]; RIDGE_TARGETS],
) -> [[f64; FEAT_DIM]; RIDGE_TARGETS] {
    let total_cols = FEAT_DIM + RIDGE_TARGETS;
    let mut mat = [[0.0f64; FEAT_DIM + RIDGE_TARGETS]; FEAT_DIM];
    for r in 0..FEAT_DIM {
        for c in 0..FEAT_DIM {
            mat[r][c] = a_mat[r][c];
        }
        for k in 0..RIDGE_TARGETS {
            mat[r][FEAT_DIM + k] = b_cols[k][r];
        }
    }

    for col in 0..FEAT_DIM {
        let mut pivot_row = col;
        let mut best_abs = mat[col][col].abs();
        for (r, row) in mat.iter().enumerate().skip(col + 1) {
            let v = row[col].abs();
            if v > best_abs {
                best_abs = v;
                pivot_row = r;
            }
        }
        if pivot_row != col {
            mat.swap(col, pivot_row);
        }
        let mut diag = mat[col][col];
        if diag.abs() < 1e-12 {
            diag = if diag >= 0.0 { 1e-12 } else { -1e-12 };
            mat[col][col] = diag;
        }
        let inv_diag = 1.0 / diag;
        for j in col..total_cols {
            mat[col][j] *= inv_diag;
        }
        for r in 0..FEAT_DIM {
            if r == col {
                continue;
            }
            let factor = mat[r][col];
            if factor == 0.0 {
                continue;
            }
            for j in col..total_cols {
                mat[r][j] -= factor * mat[col][j];
            }
        }
    }

    let mut out = [[0.0f64; FEAT_DIM]; RIDGE_TARGETS];
    for k in 0..RIDGE_TARGETS {
        for r in 0..FEAT_DIM {
            out[k][r] = mat[r][FEAT_DIM + k];
        }
    }
    out
}

/// Online Ridge Linear Regression + Tiny Quantized INT8 Neural Spike Predictor (`8 -> 8 -> 3`).
#[derive(Debug, Clone)]
pub struct PredictivePgoWorkloadModel {
    pub ridge_lambda: f64,
    pub forgetting_factor: f64,
    pub use_prior: bool,
    pub smoothing_alpha: f64,
    pub hysteresis_deadband: f64,

    a_prior: [[f64; FEAT_DIM]; FEAT_DIM],
    b_prior: [[f64; FEAT_DIM]; RIDGE_TARGETS],
    a_mat: [[f64; FEAT_DIM]; FEAT_DIM],
    b_vecs: [[f64; FEAT_DIM]; RIDGE_TARGETS],
    ridge_weights: [[f64; FEAT_DIM]; RIDGE_TARGETS],

    w1_master: [f64; HIDDEN_DIM * FEAT_DIM],
    b1_master: [f64; HIDDEN_DIM],
    w2_master: [f64; OUT_DIM * HIDDEN_DIM],
    b2_master: [f64; OUT_DIM],

    w1_q: [i8; HIDDEN_DIM * FEAT_DIM],
    w1_scales: [f64; HIDDEN_DIM],
    w2_q: [i8; OUT_DIM * HIDDEN_DIM],
    w2_scales: [f64; OUT_DIM],

    adam_m: Vec<f64>,
    adam_v: Vec<f64>,
    adam_t: u64,

    pub quant_error_rms: f64,
    pub updates_count: u64,
    pub last_ridge_mse: f64,
    pub last_neural_mse: f64,
    pub ridge_ema_mse: f64,
    pub neural_ema_mse: f64,
    pub prev_weights: Option<PredictiveNpuWeights>,
}

impl Default for PredictivePgoWorkloadModel {
    fn default() -> Self {
        Self::new(0.35, 0.985, true, 42)
    }
}

impl PredictivePgoWorkloadModel {
    /// Creates a prior-seeded model ready for both cold-start and online adaptation.
    pub fn new(ridge_lambda: f64, forgetting_factor: f64, use_prior: bool, seed: u64) -> Self {
        let lam = ridge_lambda.max(1e-4);
        let gamma = forgetting_factor.clamp(0.70, 1.0);
        let prior_w = if use_prior {
            default_ridge_prior()
        } else {
            [[0.0; FEAT_DIM]; RIDGE_TARGETS]
        };

        let mut a_prior = [[0.0f64; FEAT_DIM]; FEAT_DIM];
        for (i, row) in a_prior.iter_mut().enumerate() {
            row[i] = if i == 0 { lam.min(0.08) } else { lam };
        }
        let mut b_prior = [[0.0f64; FEAT_DIM]; RIDGE_TARGETS];
        for k in 0..RIDGE_TARGETS {
            for r in 0..FEAT_DIM {
                b_prior[k][r] = a_prior[r][r] * prior_w[k][r];
            }
        }

        let total_params = HIDDEN_DIM * FEAT_DIM + HIDDEN_DIM + OUT_DIM * HIDDEN_DIM + OUT_DIM;
        let mut model = Self {
            ridge_lambda: lam,
            forgetting_factor: gamma,
            use_prior,
            smoothing_alpha: 0.35,
            hysteresis_deadband: 0.025,
            a_prior,
            b_prior,
            a_mat: a_prior,
            b_vecs: b_prior,
            ridge_weights: prior_w,
            w1_master: [0.0; HIDDEN_DIM * FEAT_DIM],
            b1_master: [0.0; HIDDEN_DIM],
            w2_master: [0.0; OUT_DIM * HIDDEN_DIM],
            b2_master: [0.0; OUT_DIM],
            w1_q: [0; HIDDEN_DIM * FEAT_DIM],
            w1_scales: [1.0; HIDDEN_DIM],
            w2_q: [0; OUT_DIM * HIDDEN_DIM],
            w2_scales: [1.0; OUT_DIM],
            adam_m: vec![0.0; total_params],
            adam_v: vec![0.0; total_params],
            adam_t: 0,
            quant_error_rms: 0.0,
            updates_count: 0,
            last_ridge_mse: 0.0,
            last_neural_mse: 0.0,
            ridge_ema_mse: 0.0,
            neural_ema_mse: 0.0,
            prev_weights: None,
        };
        model.init_neural_weights(seed);
        model
    }

    /// Convenience constructor with uninformative zero prior for verifying from-scratch convergence.
    pub fn new_uninformative(ridge_lambda: f64) -> Self {
        Self::new(ridge_lambda, 0.99, false, 42)
    }

    fn init_neural_weights(&mut self, seed: u64) {
        let mut state = seed ^ 0x517CC1B727220A95u64;
        let mut next_sym = |amp: f64| -> f64 {
            state = state.wrapping_add(0x9E3779B97F4A7C15);
            let mut z = (state ^ (state >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
            z ^= z >> 31;
            let u = ((z >> 11) as f64) / ((1u64 << 53) as f64);
            (2.0 * u - 1.0) * amp
        };

        for r in 0..HIDDEN_DIM {
            for c in 0..FEAT_DIM {
                let diag = if r == c { 0.45 } else { 0.0 };
                self.w1_master[r * FEAT_DIM + c] = diag + next_sym(0.18);
            }
            self.b1_master[r] = if r > 0 { -0.10 } else { 0.0 };
        }
        for r in 0..OUT_DIM {
            for c in 0..HIDDEN_DIM {
                let prior = if !self.use_prior {
                    0.0
                } else if r < 2 && matches!(c, 1 | 4 | 5 | 6 | 7) {
                    0.35
                } else if r == 2 && matches!(c, 1 | 3 | 5) {
                    0.28
                } else {
                    0.10
                };
                self.w2_master[r * HIDDEN_DIM + c] = prior + next_sym(0.12);
            }
        }
        self.b2_master = if self.use_prior {
            [-0.95, -0.85, 0.0]
        } else {
            [0.0, 0.0, 0.0]
        };
        self.quantize_neural_weights();
    }

    fn quantize_neural_weights(&mut self) -> f64 {
        let mut sq_err = 0.0;
        let total_w = (self.w1_master.len() + self.w2_master.len()) as f64;

        for r in 0..HIDDEN_DIM {
            let off = r * FEAT_DIM;
            let mut max_abs = 0.0f64;
            for c in 0..FEAT_DIM {
                max_abs = max_abs.max(self.w1_master[off + c].abs());
            }
            let scale = (max_abs / 127.0).max(1e-8);
            self.w1_scales[r] = scale;
            for c in 0..FEAT_DIM {
                let w = self.w1_master[off + c];
                let qi = (w / scale).clamp(-127.0, 127.0).round() as i8;
                self.w1_q[off + c] = qi;
                let diff = w - (qi as f64) * scale;
                sq_err += diff * diff;
            }
        }

        for r in 0..OUT_DIM {
            let off = r * HIDDEN_DIM;
            let mut max_abs = 0.0f64;
            for c in 0..HIDDEN_DIM {
                max_abs = max_abs.max(self.w2_master[off + c].abs());
            }
            let scale = (max_abs / 127.0).max(1e-8);
            self.w2_scales[r] = scale;
            for c in 0..HIDDEN_DIM {
                let w = self.w2_master[off + c];
                let qi = (w / scale).clamp(-127.0, 127.0).round() as i8;
                self.w2_q[off + c] = qi;
                let diff = w - (qi as f64) * scale;
                sq_err += diff * diff;
            }
        }

        self.quant_error_rms = (sq_err / total_w.max(1.0)).sqrt();
        self.quant_error_rms
    }

    fn quantize_act8(vec: &[f64]) -> ([i8; 8], f64) {
        let mut max_abs = 0.0f64;
        for &v in vec.iter().take(8) {
            max_abs = max_abs.max(v.abs());
        }
        if max_abs < 1e-12 {
            return ([0i8; 8], 0.0);
        }
        let scale = max_abs / 127.0;
        let mut out = [0i8; 8];
        for (i, &v) in vec.iter().take(8).enumerate() {
            out[i] = (v / scale).clamp(-127.0, 127.0).round() as i8;
        }
        (out, scale)
    }

    fn neural_forward_int8(&self, x: &[f64; FEAT_DIM]) -> ([f64; HIDDEN_DIM], [f64; OUT_DIM]) {
        let (qx, sx) = Self::quantize_act8(x);
        let mut hidden = [0.0f64; HIDDEN_DIM];
        for r in 0..HIDDEN_DIM {
            let off = r * FEAT_DIM;
            let mut dot_i32 = 0i32;
            for c in 0..FEAT_DIM {
                dot_i32 += (qx[c] as i32) * (self.w1_q[off + c] as i32);
            }
            let z = (dot_i32 as f64) * sx * self.w1_scales[r] + self.b1_master[r];
            hidden[r] = z.clamp(-20.0, 20.0).tanh();
        }

        let (qh, sh) = Self::quantize_act8(&hidden);
        let mut out = [0.0f64; OUT_DIM];
        for r in 0..OUT_DIM {
            let off = r * HIDDEN_DIM;
            let mut dot_i32 = 0i32;
            for c in 0..HIDDEN_DIM {
                dot_i32 += (qh[c] as i32) * (self.w2_q[off + c] as i32);
            }
            out[r] = (dot_i32 as f64) * sh * self.w2_scales[r] + self.b2_master[r];
        }
        (hidden, out)
    }

    fn sample_targets(
        cur: &PredictiveTelemetrySample,
        fut_500: &PredictiveTelemetrySample,
        fut_5000: &PredictiveTelemetrySample,
    ) -> ([f64; RIDGE_TARGETS], [f64; OUT_DIM]) {
        let burst = (0.55 * (fut_500.thermal_c - cur.thermal_c)
            + 1.60 * (fut_500.cpu_util - cur.cpu_util)
            + 0.40 * (fut_500.npu_queue_depth - cur.npu_queue_depth) / 16.0
            + 0.25 * fut_500.thermal_slope / 2.0)
            .clamp(-2.0, 5.0);
        let ridge_y = [
            (fut_500.thermal_c - 45.0) / 45.0,
            (fut_5000.thermal_c - 45.0) / 45.0,
            fut_500.cpu_util.clamp(0.0, 2.0),
            burst,
        ];
        let spike_500 = if fut_500.thermal_c >= 78.0
            || fut_500.cpu_util >= 0.88
            || fut_500.p99_ms >= 180.0
            || fut_500.mem_ratio >= 0.88
        {
            1.0
        } else {
            0.0
        };
        let spike_5000 = if fut_5000.thermal_c >= 80.0
            || fut_5000.cpu_util >= 0.90
            || fut_5000.p99_ms >= 190.0
            || fut_5000.mem_ratio >= 0.90
        {
            1.0
        } else {
            0.0
        };
        (ridge_y, [spike_500, spike_5000, burst])
    }

    fn ridge_predict_raw(&self, x: &[f64; FEAT_DIM]) -> [f64; RIDGE_TARGETS] {
        let mut out = [0.0f64; RIDGE_TARGETS];
        for k in 0..RIDGE_TARGETS {
            let mut acc = 0.0;
            for i in 0..FEAT_DIM {
                acc += self.ridge_weights[k][i] * x[i];
            }
            out[k] = acc;
        }
        out
    }

    /// Performs one online Ridge Normal-Equation update + Quantized INT8 Neural Adam/STE step.
    pub fn observe_and_train(
        &mut self,
        current: &PredictiveTelemetrySample,
        future_500ms: &PredictiveTelemetrySample,
        future_5000ms: &PredictiveTelemetrySample,
        learning_rate: f64,
    ) -> OnlineStepTrainingMetrics {
        let x = current.to_features();
        let (ridge_y, neural_y) = Self::sample_targets(current, future_500ms, future_5000ms);

        let pre_r = self.ridge_predict_raw(&x);
        let ridge_mse_before = (0..RIDGE_TARGETS)
            .map(|k| (pre_r[k] - ridge_y[k]).powi(2))
            .sum::<f64>()
            / (RIDGE_TARGETS as f64);

        let g = self.forgetting_factor;
        let one_minus_g = 1.0 - g;
        for r in 0..FEAT_DIM {
            let xr = x[r];
            for c in 0..FEAT_DIM {
                self.a_mat[r][c] = g * self.a_mat[r][c] + one_minus_g * self.a_prior[r][c] + xr * x[c];
            }
            for k in 0..RIDGE_TARGETS {
                self.b_vecs[k][r] =
                    g * self.b_vecs[k][r] + one_minus_g * self.b_prior[k][r] + xr * ridge_y[k];
            }
        }
        self.ridge_weights = solve_multi_rhs(&self.a_mat, &self.b_vecs);

        let post_r = self.ridge_predict_raw(&x);
        let ridge_mse_after = (0..RIDGE_TARGETS)
            .map(|k| (post_r[k] - ridge_y[k]).powi(2))
            .sum::<f64>()
            / (RIDGE_TARGETS as f64);

        let (h, raw_n) = self.neural_forward_int8(&x);
        let p0 = sigmoid(raw_n[0]);
        let p1 = sigmoid(raw_n[1]);
        let neural_mse_before = ((p0 - neural_y[0]).powi(2)
            + (p1 - neural_y[1]).powi(2)
            + (raw_n[2] - neural_y[2]).powi(2))
            / 3.0;

        let d_out = [p0 - neural_y[0], p1 - neural_y[1], raw_n[2] - neural_y[2]];
        let n1 = self.w1_master.len();
        let nb1 = self.b1_master.len();
        let n2 = self.w2_master.len();
        let nb2 = self.b2_master.len();
        let off_b1 = n1;
        let off_w2 = off_b1 + nb1;
        let off_b2 = off_w2 + n2;
        let mut grads = vec![0.0f64; n1 + nb1 + n2 + nb2];

        for r in 0..OUT_DIM {
            grads[off_b2 + r] = d_out[r];
            for c in 0..HIDDEN_DIM {
                grads[off_w2 + r * HIDDEN_DIM + c] =
                    d_out[r] * h[c] + 1e-4 * self.w2_master[r * HIDDEN_DIM + c];
            }
        }
        let mut dh = [0.0f64; HIDDEN_DIM];
        for (c, dh_c) in dh.iter_mut().enumerate() {
            let mut acc = 0.0;
            for r in 0..OUT_DIM {
                acc += (self.w2_q[r * HIDDEN_DIM + c] as f64) * self.w2_scales[r] * d_out[r];
            }
            *dh_c = acc;
        }
        for r in 0..HIDDEN_DIM {
            let dz = dh[r] * (1.0 - h[r] * h[r]);
            grads[off_b1 + r] = dz;
            for c in 0..FEAT_DIM {
                grads[r * FEAT_DIM + c] = dz * x[c] + 1e-4 * self.w1_master[r * FEAT_DIM + c];
            }
        }

        let grad_norm = grads.iter().map(|v| v * v).sum::<f64>().sqrt();
        let clip = (2.0 / grad_norm.max(1e-12)).min(1.0);
        let lr = learning_rate.max(1e-4);
        self.adam_t += 1;
        let b1 = 0.9f64;
        let b2 = 0.999f64;
        let t_i = self.adam_t as i32;
        let b1c = (1.0 - b1.powi(t_i)).max(1e-6);
        let b2c = (1.0 - b2.powi(t_i)).max(1e-6);

        for (idx, g_raw) in grads.iter().enumerate() {
            let gi = g_raw * clip;
            let m = b1 * self.adam_m[idx] + (1.0 - b1) * gi;
            let v = b2 * self.adam_v[idx] + (1.0 - b2) * gi * gi;
            self.adam_m[idx] = m;
            self.adam_v[idx] = v;
            let delta = lr * (m / b1c) / ((v / b2c).sqrt() + 1e-8);
            let slot = if idx < off_b1 {
                &mut self.w1_master[idx]
            } else if idx < off_w2 {
                &mut self.b1_master[idx - off_b1]
            } else if idx < off_b2 {
                &mut self.w2_master[idx - off_w2]
            } else {
                &mut self.b2_master[idx - off_b2]
            };
            *slot = (*slot - delta).clamp(-6.0, 6.0);
        }
        self.quantize_neural_weights();

        let (_, post_n) = self.neural_forward_int8(&x);
        let np0 = sigmoid(post_n[0]);
        let np1 = sigmoid(post_n[1]);
        let neural_mse_after = ((np0 - neural_y[0]).powi(2)
            + (np1 - neural_y[1]).powi(2)
            + (post_n[2] - neural_y[2]).powi(2))
            / 3.0;

        self.updates_count += 1;
        self.last_ridge_mse = ridge_mse_after;
        self.last_neural_mse = neural_mse_after;
        if self.updates_count == 1 {
            self.ridge_ema_mse = ridge_mse_after;
            self.neural_ema_mse = neural_mse_after;
        } else {
            self.ridge_ema_mse = 0.85 * self.ridge_ema_mse + 0.15 * ridge_mse_after;
            self.neural_ema_mse = 0.85 * self.neural_ema_mse + 0.15 * neural_mse_after;
        }

        OnlineStepTrainingMetrics {
            ridge_mse_before,
            ridge_mse_after,
            neural_mse_before,
            neural_mse_after,
            quant_error_rms: self.quant_error_rms,
            updates_count: self.updates_count,
        }
    }

    /// Trains online across a telemetry trajectory and reports pre-fit vs post-fit MSE.
    pub fn train_series(
        &mut self,
        series: &[PredictiveTelemetrySample],
        step_500ms: usize,
        step_5000ms: usize,
        epochs: usize,
        learning_rate: f64,
    ) -> OnlineSeriesTrainingSummary {
        let n = series.len();
        if n <= step_500ms || step_500ms == 0 {
            return OnlineSeriesTrainingSummary {
                windows_trained: 0,
                initial_ridge_mse: self.last_ridge_mse,
                final_ridge_mse: self.last_ridge_mse,
                initial_neural_mse: self.last_neural_mse,
                final_neural_mse: self.last_neural_mse,
            };
        }

        let eval_loss = |model: &Self| -> (f64, f64) {
            let mut r_sum = 0.0;
            let mut n_sum = 0.0;
            let cnt = n - step_500ms;
            for idx in 0..cnt {
                let x = series[idx].to_features();
                let f500 = &series[idx + step_500ms];
                let f5000 = &series[(idx + step_5000ms).min(n - 1)];
                let (ry, ny) = Self::sample_targets(&series[idx], f500, f5000);
                let pr = model.ridge_predict_raw(&x);
                let (_, pn) = model.neural_forward_int8(&x);
                r_sum += (0..RIDGE_TARGETS)
                    .map(|k| (pr[k] - ry[k]).powi(2))
                    .sum::<f64>()
                    / (RIDGE_TARGETS as f64);
                n_sum += ((sigmoid(pn[0]) - ny[0]).powi(2)
                    + (sigmoid(pn[1]) - ny[1]).powi(2)
                    + (pn[2] - ny[2]).powi(2))
                    / 3.0;
            }
            (r_sum / (cnt as f64), n_sum / (cnt as f64))
        };

        let (initial_ridge_mse, initial_neural_mse) = eval_loss(self);
        let mut windows_trained = 0usize;
        for ep in 0..epochs.max(1) {
            let ep_lr = learning_rate / (1.0 + 0.15 * (ep as f64));
            for idx in 0..(n - step_500ms) {
                let f500 = &series[idx + step_500ms];
                let f5000 = &series[(idx + step_5000ms).min(n - 1)];
                self.observe_and_train(&series[idx], f500, f5000, ep_lr);
                windows_trained += 1;
            }
        }
        let (final_ridge_mse, final_neural_mse) = eval_loss(self);

        OnlineSeriesTrainingSummary {
            windows_trained,
            initial_ridge_mse,
            final_ridge_mse,
            initial_neural_mse,
            final_neural_mse,
        }
    }

    /// Forecasts `t+500ms` & `t+5000ms` thermal ceiling, throttling risk, and burst velocity.
    pub fn predict(&self, sample: &PredictiveTelemetrySample) -> HardwareThermalForecast {
        let x = sample.to_features();
        let raw_r = self.ridge_predict_raw(&x);
        let (_, raw_n) = self.neural_forward_int8(&x);

        let mut pred_therm_500 = (45.0 + 45.0 * raw_r[0]).clamp(-10.0, 130.0);
        let mut pred_therm_5000 = (45.0 + 45.0 * raw_r[1]).clamp(-10.0, 130.0);
        let pred_cpu_500 = raw_r[2].clamp(0.0, 2.0);
        let ridge_burst = raw_r[3].clamp(-2.0, 5.0);

        let neural_spike_500 = sigmoid(raw_n[0]);
        let neural_spike_5000 = sigmoid(raw_n[1]);
        let neural_burst = raw_n[2].clamp(-2.0, 5.0);

        let kinematic_500 = (sample.thermal_c + 0.5 * sample.thermal_slope).clamp(-10.0, 130.0);
        let kinematic_5000 = (sample.thermal_c
            + 5.0 * sample.thermal_slope.max(0.0)
            + 4.0 * (sample.cpu_util - 0.6).max(0.0))
        .clamp(-10.0, 130.0);
        if self.updates_count < 2 {
            pred_therm_500 = 0.65 * pred_therm_500 + 0.35 * kinematic_500;
            pred_therm_5000 = 0.65 * pred_therm_5000 + 0.35 * kinematic_5000;
        }
        let pred_therm_ceiling = pred_therm_500.max(pred_therm_5000).max(sample.thermal_c);

        let therm_risk_500 = sigmoid((pred_therm_500 - 76.0) / 3.2);
        let therm_risk_5000 = sigmoid((pred_therm_5000 - 78.0) / 3.2);
        let cpu_risk = sigmoid((sample.cpu_util.max(pred_cpu_500) - 0.84) / 0.08);
        let mem_risk = sigmoid((sample.mem_ratio - 0.85) / 0.05);
        let psi_risk = (sample.psi_cpu_some_avg10.max(sample.psi_mem_some_avg10) / 35.0).clamp(0.0, 1.0);

        let ridge_risk = therm_risk_500
            .max(therm_risk_5000)
            .max(cpu_risk)
            .max(mem_risk)
            .max(psi_risk);
        let neural_risk = neural_spike_500.max(neural_spike_5000);
        let pred_throttle_prob = (0.62 * ridge_risk + 0.38 * neural_risk).clamp(0.0, 1.0);
        let burst_velocity = 0.65 * ridge_burst + 0.35 * neural_burst;

        let lead_time_ms = if sample.thermal_slope > 0.05 && sample.thermal_c < 85.0 {
            (((85.0 - sample.thermal_c) / sample.thermal_slope) * 1000.0).clamp(120.0, 10_000.0)
        } else if pred_throttle_prob >= 0.75 {
            350.0
        } else {
            5000.0 * (1.0 - 0.7 * pred_throttle_prob)
        };

        HardwareThermalForecast {
            pred_thermal_c_500ms: pred_therm_500,
            pred_thermal_c_5000ms: pred_therm_5000,
            pred_thermal_c: pred_therm_ceiling,
            pred_cpu_util_500ms: pred_cpu_500,
            pred_throttle_prob,
            burst_velocity,
            ridge_mse: self.ridge_ema_mse,
            neural_mse: self.neural_ema_mse,
            quant_error_rms: self.quant_error_rms,
            lead_time_ms,
            updates_count: self.updates_count,
        }
    }

    /// Computes smoothed, hysteresis-damped pre-emptive `(npu_weight, igpu_weight, cpu_weight)`
    /// shifting offload away from CPU/thermal-stressed units BEFORE thermal trip occurs.
    pub fn compute_preemptive_npu_weights(
        &mut self,
        sample: &PredictiveTelemetrySample,
        forecast: &HardwareThermalForecast,
    ) -> PredictiveNpuWeights {
        let npu_congestion = (sample.npu_queue_depth / 32.0).clamp(0.0, 1.5);
        let mem_pressure = ((sample.mem_ratio - 0.65) / 0.30).clamp(0.0, 1.5);
        let thermal_stress = ((forecast.pred_thermal_c - 64.0) / 22.0).clamp(0.0, 1.5);
        let cpu_excess = ((sample.cpu_util.max(forecast.pred_cpu_util_500ms) - 0.45) / 0.50).clamp(0.0, 1.3);

        let preemptive_shift =
            (0.50 * forecast.pred_throttle_prob + 0.30 * thermal_stress + 0.20 * cpu_excess)
                .clamp(0.0, 1.0);

        let base_npu = 0.40 + if sample.npu_available { 0.04 } else { 0.0 };
        let base_igpu = 0.25 + if sample.igpu_available { 0.03 } else { 0.0 };
        let base_cpu = 0.35;

        let mut raw_cpu = (base_cpu * (1.0 - 0.82 * preemptive_shift) - 0.04 * mem_pressure).max(0.05);
        let npu_headroom = (1.0 - 0.72 * npu_congestion.min(1.2)).max(0.15);
        let mut raw_npu = base_npu + 0.40 * preemptive_shift * npu_headroom;
        let mut raw_igpu =
            base_igpu + 0.24 * preemptive_shift * (0.35 + 0.65 * npu_congestion.min(1.0));

        if npu_congestion >= 0.70 {
            let displace = ((npu_congestion - 0.65) * 0.45).min(0.28);
            raw_npu = (raw_npu - displace).max(0.12);
            raw_igpu += displace;
        }
        if !sample.ac_online {
            raw_npu *= 1.12;
            raw_cpu *= 0.85;
        }

        let total = (raw_npu + raw_igpu + raw_cpu).max(1e-9);
        let mut tgt_npu = raw_npu / total;
        let mut tgt_igpu = raw_igpu / total;
        let mut tgt_cpu = raw_cpu / total;

        let regime = if forecast.pred_throttle_prob >= 0.75 || forecast.pred_thermal_c >= 82.0 {
            "preemptive_critical_offload".to_string()
        } else if preemptive_shift >= 0.35 {
            "preemptive_thermal_shift".to_string()
        } else {
            "nominal_balanced".to_string()
        };

        if let Some(ref prev) = self.prev_weights {
            let alpha = self.smoothing_alpha.clamp(0.05, 1.0);
            let mut s_npu = prev.npu_weight + alpha * (tgt_npu - prev.npu_weight);
            let mut s_igpu = prev.igpu_weight + alpha * (tgt_igpu - prev.igpu_weight);
            let mut s_cpu = prev.cpu_weight + alpha * (tgt_cpu - prev.cpu_weight);
            let s_tot = (s_npu + s_igpu + s_cpu).max(1e-9);
            s_npu /= s_tot;
            s_igpu /= s_tot;
            s_cpu /= s_tot;

            let max_delta = (s_npu - prev.npu_weight)
                .abs()
                .max((s_igpu - prev.igpu_weight).abs())
                .max((s_cpu - prev.cpu_weight).abs());
            if max_delta < self.hysteresis_deadband && regime == prev.regime {
                return PredictiveNpuWeights {
                    npu_weight: prev.npu_weight,
                    igpu_weight: prev.igpu_weight,
                    cpu_weight: prev.cpu_weight,
                    hysteresis_held: true,
                    regime,
                    reason: format!(
                        "Hysteresis deadband hold (delta={:.4} < {:.4})",
                        max_delta, self.hysteresis_deadband
                    ),
                };
            }
            tgt_npu = s_npu;
            tgt_igpu = s_igpu;
            tgt_cpu = s_cpu;
        }

        let result = PredictiveNpuWeights {
            npu_weight: (tgt_npu * 1_000_000.0).round() / 1_000_000.0,
            igpu_weight: (tgt_igpu * 1_000_000.0).round() / 1_000_000.0,
            cpu_weight: (1.0 - (tgt_npu * 1_000_000.0).round() / 1_000_000.0
                - (tgt_igpu * 1_000_000.0).round() / 1_000_000.0)
                .max(0.0),
            hysteresis_held: false,
            regime: regime.clone(),
            reason: format!(
                "regime={}, preemptive_shift={:.3}, pred_temp={:.1}C, throttle_prob={:.3}, npu_q={:.1}",
                regime, preemptive_shift, forecast.pred_thermal_c, forecast.pred_throttle_prob, sample.npu_queue_depth
            ),
        };
        let _ = tgt_cpu;
        self.prev_weights = Some(result.clone());
        result
    }

    /// Computes explicit PGO/BOLT scheduling policy (`FullPgoBolt`, `PgoProfileOnly`, `DeferCooldown`).
    pub fn decide_pgo_policy(
        &mut self,
        sample: &PredictiveTelemetrySample,
        target: &str,
        max_jobs: Option<usize>,
    ) -> (HardwareThermalForecast, PgoBoltPolicyDecision) {
        let forecast = self.predict(sample);
        let weights = self.compute_preemptive_npu_weights(sample, &forecast);
        let cores = max_jobs.unwrap_or(sample.cpu_count).max(1);

        let defer_trigger = sample.thermal_c >= 82.0
            || forecast.pred_thermal_c_500ms >= 84.0
            || forecast.pred_thermal_c >= 87.5
            || forecast.pred_throttle_prob >= 0.78
            || sample.mem_ratio >= 0.90
            || sample.psi_mem_full_avg10 >= 25.0;

        let profile_only_trigger = sample.thermal_c >= 72.0
            || forecast.pred_thermal_c >= 76.0
            || forecast.pred_throttle_prob >= 0.45
            || sample.cpu_util >= 0.78
            || sample.mem_ratio >= 0.80
            || !sample.ac_online;

        let decision = if defer_trigger {
            let cooldown_s = (30.0 + 90.0 * forecast.pred_throttle_prob).clamp(30.0, 120.0);
            PgoBoltPolicyDecision {
                build_intensity: PgoBoltSchedulingAction::DeferCooldown,
                recommended_jobs: 1,
                profile_workload_focus: "cooldown_npu_presummary_defer_compile".to_string(),
                preemptive_npu_weights: weights,
                skip_bolt: true,
                defer_build: true,
                cooldown_seconds_recommended: cooldown_s,
                reason: format!(
                    "Deferring heavy PGO/BOLT: thermal={:.1}C, pred_ceiling={:.1}C, throttle_prob={:.3}",
                    sample.thermal_c, forecast.pred_thermal_c, forecast.pred_throttle_prob
                ),
            }
        } else if profile_only_trigger {
            let pressure = forecast
                .pred_throttle_prob
                .max(sample.cpu_util)
                .max(sample.mem_ratio);
            let scale = (1.0 - 0.65 * pressure).clamp(0.25, 0.75);
            let mut jobs = ((cores as f64) * scale).round().clamp(1.0, cores as f64) as usize;
            if cores > 1 && jobs >= cores {
                jobs = cores - 1;
            }
            let focus = if weights.npu_weight >= 0.50 {
                "npu_offload_embedding_kernels"
            } else if weights.igpu_weight >= 0.36 {
                "igpu_simd_vector_kernels"
            } else {
                "low_thermal_wasm_simd_lite"
            };
            PgoBoltPolicyDecision {
                build_intensity: PgoBoltSchedulingAction::PgoProfileOnly,
                recommended_jobs: jobs,
                profile_workload_focus: focus.to_string(),
                preemptive_npu_weights: weights,
                skip_bolt: true,
                defer_build: false,
                cooldown_seconds_recommended: 0.0,
                reason: format!(
                    "Throttled PGO profile-only pass (jobs={}/{}): pred_ceiling={:.1}C, throttle_prob={:.3}",
                    jobs, cores, forecast.pred_thermal_c, forecast.pred_throttle_prob
                ),
            }
        } else {
            let jobs = if sample.cpu_util < 0.45 && sample.thermal_c < 65.0 && sample.mem_ratio < 0.70 {
                cores
            } else if cores > 1 {
                cores - 1
            } else {
                1
            };
            let focus = match target.trim().to_ascii_lowercase().as_str() {
                "hgb-wasm-kernel" | "wasm-kernel" | "wasm_kernel" | "wasm" | "kernel" => {
                    "wasm_simd_kernel_full_bolt"
                }
                "hgbd" | "daemon" => "daemon_npu_router_full_bolt",
                "hgb" | "cli" => "cli_branch_layout_full_bolt",
                _ if sample.npu_queue_depth >= 8.0 || weights.npu_weight >= 0.52 => {
                    "npu_offload_embedding_kernels"
                }
                _ => "all_targets_masterclass_full_bolt",
            };
            PgoBoltPolicyDecision {
                build_intensity: PgoBoltSchedulingAction::FullPgoBolt,
                recommended_jobs: jobs,
                profile_workload_focus: focus.to_string(),
                preemptive_npu_weights: weights,
                skip_bolt: false,
                defer_build: false,
                cooldown_seconds_recommended: 0.0,
                reason: format!(
                    "Full PGO+BOLT headroom healthy (jobs={}/{}, pred_ceiling={:.1}C, throttle_prob={:.3})",
                    jobs, cores, forecast.pred_thermal_c, forecast.pred_throttle_prob
                ),
            }
        };

        (forecast, decision)
    }
}

/// Unified Rust + Python bridge router for Predictive PGO/BOLT & pre-emptive NPU routing.
pub struct PredictivePgoRouter {
    pub model: PredictivePgoWorkloadModel,
    pub proc_root: PathBuf,
    pub sys_root: PathBuf,
    pub dev_root: PathBuf,
    pub advisor_script_path: Option<PathBuf>,
    pub history: Vec<PredictiveTelemetrySample>,
}

impl Default for PredictivePgoRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl PredictivePgoRouter {
    pub fn new() -> Self {
        Self {
            model: PredictivePgoWorkloadModel::default(),
            proc_root: PathBuf::from("/proc"),
            sys_root: PathBuf::from("/sys"),
            dev_root: PathBuf::from("/dev"),
            advisor_script_path: Self::discover_advisor_script(),
            history: Vec::new(),
        }
    }

    pub fn with_roots(proc_root: PathBuf, sys_root: PathBuf, dev_root: PathBuf) -> Self {
        Self {
            model: PredictivePgoWorkloadModel::default(),
            proc_root,
            sys_root,
            dev_root,
            advisor_script_path: Self::discover_advisor_script(),
            history: Vec::new(),
        }
    }

    pub fn with_advisor_script(mut self, path: PathBuf) -> Self {
        self.advisor_script_path = Some(path);
        self
    }

    pub fn discover_advisor_script() -> Option<PathBuf> {
        let candidates = [
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../skills/observability-otel/predictive_pgo_advisor.py"),
            PathBuf::from("skills/observability-otel/predictive_pgo_advisor.py"),
            PathBuf::from("/home/toshiba/hagibis/skills/observability-otel/predictive_pgo_advisor.py"),
            PathBuf::from("/media/toshiba/Lexar/hagibis/skills/observability-otel/predictive_pgo_advisor.py"),
        ];
        candidates.into_iter().find(|p| p.is_file())
    }

    pub fn poll_sample(&self, prev: Option<&PredictiveTelemetrySample>) -> PredictiveTelemetrySample {
        PredictiveTelemetrySample::from_linux_roots(
            &self.proc_root,
            &self.sys_root,
            &self.dev_root,
            prev,
        )
    }

    /// Evaluates telemetry purely in-process using the Rust Ridge + INT8 Neural lookahead model.
    pub fn evaluate_in_process(
        &mut self,
        sample: &PredictiveTelemetrySample,
        target: &str,
        max_jobs: Option<usize>,
    ) -> Result<PredictivePgoAdvisorAdvice> {
        self.history.push(sample.clone());
        if self.history.len() > 32 {
            self.history.remove(0);
        }
        if self.history.len() >= 3 {
            let len = self.history.len();
            let s0 = self.history[len - 3].clone();
            let s1 = self.history[len - 2].clone();
            let s2 = self.history[len - 1].clone();
            self.model.observe_and_train(&s0, &s1, &s2, 0.025);
        }

        let (forecast, policy) = self.model.decide_pgo_policy(sample, target, max_jobs);
        let mut advice = PredictivePgoAdvisorAdvice {
            schema_version: "1.0".to_string(),
            timestamp: sample.timestamp,
            generated_at_iso: chrono::Utc::now().to_rfc3339(),
            target: target.to_string(),
            telemetry: sample.clone(),
            forecast,
            preemptive_npu_weights: policy.preemptive_npu_weights.clone(),
            policy,
            lookahead_bridge_used: false,
            shm_updated: false,
            advice_file: None,
            sha256_signature: String::new(),
            signature_alg: "sha256".to_string(),
        };
        advice.compute_and_set_signature()?;
        Ok(advice)
    }

    /// Invokes `skills/observability-otel/predictive_pgo_advisor.py` and deserializes its signed JSON.
    pub fn invoke_python_advisor(
        &self,
        target: &str,
        sample: Option<&PredictiveTelemetrySample>,
        simulate_ramp: bool,
        state_file: Option<&Path>,
        advice_file: Option<&Path>,
    ) -> Result<PredictivePgoAdvisorAdvice> {
        let script = self.advisor_script_path.as_ref().ok_or_else(|| {
            NpuRouterError::ExecutionFailed(
                "predictive_pgo_advisor.py path not discovered".to_string(),
            )
        })?;
        if !script.is_file() {
            return Err(NpuRouterError::ExecutionFailed(format!(
                "predictive_pgo_advisor.py missing at {}",
                script.display()
            )));
        }

        let mut cmd = Command::new("python3");
        cmd.arg(script).arg("--json").arg("--target").arg(target);
        if let Some(sf) = state_file {
            cmd.arg("--state-file").arg(sf);
        }
        if let Some(af) = advice_file {
            cmd.arg("--advice-file").arg(af);
        } else {
            cmd.arg("--advice-file").arg("");
        }
        if simulate_ramp {
            cmd.arg("--simulate-ramp");
        } else if let Some(s) = sample {
            let serialized = serde_json::to_string(s)?;
            cmd.arg("--telemetry-sample").arg(serialized);
        }

        let out = cmd.output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(NpuRouterError::ExecutionFailed(format!(
                "predictive_pgo_advisor.py exited with {:?}: {}",
                out.status.code(),
                stderr.trim()
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let parsed: PredictivePgoAdvisorAdvice = serde_json::from_str(stdout.trim())?;
        Ok(parsed)
    }

    /// Bridges Python advisor JSON when available and cleanly falls back to native Rust computation.
    pub fn evaluate_with_python_fallback(
        &mut self,
        sample: Option<&PredictiveTelemetrySample>,
        target: &str,
        max_jobs: Option<usize>,
    ) -> Result<PredictivePgoAdvisorAdvice> {
        let local_sample = sample
            .cloned()
            .unwrap_or_else(|| self.poll_sample(self.history.last()));
        if self.advisor_script_path.as_ref().is_some_and(|p| p.is_file()) {
            if let Ok(advice) = self.invoke_python_advisor(target, Some(&local_sample), false, None, None) {
                return Ok(advice);
            }
        }
        self.evaluate_in_process(&local_sample, target, max_jobs)
    }

    /// Atomically writes signed `npu_routing_advice.json` via temporary sibling file + `fs::rename`.
    pub fn write_signed_advice_atomic(
        &self,
        advice: &PredictivePgoAdvisorAdvice,
        dest_path: &Path,
    ) -> Result<()> {
        let parent = dest_path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut signed = advice.clone();
        if signed.sha256_signature.is_empty() {
            signed.compute_and_set_signature()?;
        }
        let json_bytes = serde_json::to_vec_pretty(&signed)?;
        let tmp_name = format!(
            ".hgb_npu_advice_{}_{}.tmp",
            std::process::id(),
            current_unix_secs().to_bits()
        );
        let tmp_path = parent.join(tmp_name);
        {
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(&json_bytes)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, dest_path)?;
        Ok(())
    }
}

fn read_proc_stat(proc_root: &Path) -> (u64, u64, usize) {
    let mut total = 0u64;
    let mut busy = 0u64;
    let mut cores = 0usize;
    if let Ok(content) = fs::read_to_string(proc_root.join("stat")) {
        for line in content.lines() {
            let mut parts = line.split_whitespace();
            let Some(head) = parts.next() else { continue };
            if head == "cpu" {
                let vals: Vec<u64> = parts.filter_map(|s| s.parse::<u64>().ok()).collect();
                if vals.len() >= 4 {
                    total = vals.iter().sum();
                    let idle = vals[3] + vals.get(4).copied().unwrap_or(0);
                    busy = total.saturating_sub(idle);
                }
            } else if let Some(rest) = head.strip_prefix("cpu") {
                if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                    cores += 1;
                }
            }
        }
    }
    (total, busy, if cores > 0 { cores } else { default_cpu_count() })
}

fn read_loadavg(proc_root: &Path) -> (f64, f64, f64) {
    if let Ok(content) = fs::read_to_string(proc_root.join("loadavg")) {
        let nums: Vec<f64> = content
            .split_whitespace()
            .take(3)
            .filter_map(|s| s.parse::<f64>().ok())
            .collect();
        if nums.len() == 3 {
            return (nums[0], nums[1], nums[2]);
        }
    }
    (0.0, 0.0, 0.0)
}

fn read_meminfo(proc_root: &Path) -> (f64, f64, f64, f64) {
    let mut total_kb = 0.0f64;
    let mut avail_kb: Option<f64> = None;
    let mut free_kb = 0.0f64;
    let mut buffers_kb = 0.0f64;
    let mut cached_kb = 0.0f64;
    if let Ok(content) = fs::read_to_string(proc_root.join("meminfo")) {
        for line in content.lines() {
            let Some((key, rest)) = line.split_once(':') else {
                continue;
            };
            let val = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0);
            match key.trim() {
                "MemTotal" => total_kb = val,
                "MemAvailable" => avail_kb = Some(val),
                "MemFree" => free_kb = val,
                "Buffers" => buffers_kb = val,
                "Cached" => cached_kb = val,
                _ => {}
            }
        }
    }
    if total_kb <= 0.0 {
        return (8192.0, 4915.2, 3276.8, 0.40);
    }
    let eff_avail = avail_kb
        .unwrap_or(free_kb + buffers_kb + cached_kb)
        .clamp(0.0, total_kb);
    let used_kb = (total_kb - eff_avail).max(0.0);
    (
        total_kb / 1024.0,
        eff_avail / 1024.0,
        used_kb / 1024.0,
        (used_kb / total_kb).clamp(0.0, 1.0),
    )
}

fn parse_psi_file(path: &Path) -> (f64, f64, bool) {
    let Ok(content) = fs::read_to_string(path) else {
        return (0.0, 0.0, false);
    };
    let mut some_10 = 0.0;
    let mut full_10 = 0.0;
    let mut parsed = false;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else { continue };
        for tok in parts {
            if let Some(raw) = tok.strip_prefix("avg10=") {
                if let Ok(v) = raw.parse::<f64>() {
                    if kind == "some" {
                        some_10 = v;
                        parsed = true;
                    } else if kind == "full" {
                        full_10 = v;
                        parsed = true;
                    }
                }
            }
        }
    }
    (some_10, full_10, parsed)
}

fn read_pressure(proc_root: &Path) -> (f64, f64, f64, f64, bool) {
    let dir = proc_root.join("pressure");
    if !dir.is_dir() {
        return (0.0, 0.0, 0.0, 0.0, false);
    }
    let (cpu_s, _, ok_c) = parse_psi_file(&dir.join("cpu"));
    let (mem_s, mem_f, ok_m) = parse_psi_file(&dir.join("memory"));
    let (io_s, _, ok_i) = parse_psi_file(&dir.join("io"));
    (cpu_s, mem_s, mem_f, io_s, ok_c || ok_m || ok_i)
}

fn read_cpufreq_mhz(sys_root: &Path) -> (f64, f64) {
    let cpu_dir = sys_root.join("devices/system/cpu");
    let mut freqs_khz = Vec::new();
    if let Ok(entries) = fs::read_dir(cpu_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(rest) = name.strip_prefix("cpu") {
                if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                    let freq_path = entry.path().join("cpufreq/scaling_cur_freq");
                    if let Ok(s) = fs::read_to_string(freq_path) {
                        if let Ok(v) = s.trim().parse::<f64>() {
                            if v > 0.0 {
                                freqs_khz.push(v);
                            }
                        }
                    }
                }
            }
        }
    }
    if freqs_khz.is_empty() {
        return (2000.0, 2000.0);
    }
    let avg = (freqs_khz.iter().sum::<f64>() / (freqs_khz.len() as f64)) / 1000.0;
    let max = freqs_khz.iter().copied().fold(0.0f64, f64::max) / 1000.0;
    (avg, max)
}

fn read_thermal_c(sys_root: &Path) -> f64 {
    let thermal_dir = sys_root.join("class/thermal");
    let mut peak = None::<f64>;
    if let Ok(entries) = fs::read_dir(thermal_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("thermal_zone") {
                continue;
            }
            if let Ok(raw_s) = fs::read_to_string(entry.path().join("temp")) {
                if let Ok(raw) = raw_s.trim().parse::<f64>() {
                    let c = if raw > 250.0 { raw / 1000.0 } else { raw };
                    if (-20.0..=150.0).contains(&c) {
                        peak = Some(peak.map_or(c, |p| p.max(c)));
                    }
                }
            }
        }
    }
    peak.unwrap_or(45.0)
}

fn probe_accelerators_and_power(sys_root: &Path, dev_root: &Path) -> (bool, bool, bool) {
    let mut npu_avail = false;
    if let Ok(mut rd) = fs::read_dir(sys_root.join("class/accel")) {
        if rd.next().is_some() {
            npu_avail = true;
        }
    }
    if !npu_avail {
        if let Ok(mut rd) = fs::read_dir(dev_root.join("accel")) {
            if rd.next().is_some() {
                npu_avail = true;
            }
        }
    }
    if !npu_avail {
        if Path::new("/var/tmp/hagibis-target/release/libhgb_mojo_npu.so").exists() {
            npu_avail = true;
        }
    }

    let mut igpu_avail = false;
    if let Ok(entries) = fs::read_dir(dev_root.join("dri")) {
        for entry in entries.flatten() {
            let n = entry.file_name().to_string_lossy().to_string();
            if n.starts_with("renderD") || n.starts_with("card") {
                igpu_avail = true;
                break;
            }
        }
    }

    let mut ac_online = true;
    if let Ok(entries) = fs::read_dir(sys_root.join("class/power_supply")) {
        for entry in entries.flatten() {
            let n = entry.file_name().to_string_lossy().to_string();
            if n.starts_with("AC") || n.starts_with("ADP") {
                if let Ok(s) = fs::read_to_string(entry.path().join("online")) {
                    ac_online = s.trim() == "1";
                    break;
                }
            }
        }
    }

    (npu_avail, igpu_avail, ac_online)
}
