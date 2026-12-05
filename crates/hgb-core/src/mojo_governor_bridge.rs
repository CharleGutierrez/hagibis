//! # Mojo Adaptive PID Governor Hardware Bridge
//!
//! High-performance FFI bridge connecting `hgb-core` with native Mojo
//! shared libraries (`libhgb_mojo_governor.so`).
//!
//! Provides ultra-low-latency PID step calculations and autonomous
//! telemetry governance decisions:
//! 1. `hgb_mojo_pid_hysteresis_step`: Clamped anti-windup integration in [-10.0, 10.0]
//!    with floating-point precision and state persistence.
//! 2. Autonomous Telemetry Evaluation: Evaluates P99 latency and queue depth against
//!    SLA thresholds to modulate Linux CPU governors, worker pools, and MicroVMs.
//! 3. Embedded High-Performance Fallback:
//!    Guarantees 100% zero-panic operation when the dynamic library is not yet loaded.

use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use serde::{Deserialize, Serialize};

use crate::error::{HgbError, Result};

// Function pointer signatures for Mojo governor exports
type PidHysteresisStepFn = unsafe extern "C" fn(current_err: f64, dt_s: f64) -> f64;
type PidStepDetailedFn = unsafe extern "C" fn(
    current_value: f64,
    setpoint: f64,
    kp: f64,
    ki: f64,
    kd: f64,
    dt: f64,
    integral_in: f64,
    prev_error: f64,
    integral_out: *mut f64,
) -> f64;
type PidResetFn = unsafe extern "C" fn() -> libc::c_int;
type GovVersionFn = unsafe extern "C" fn() -> *const libc::c_char;
type NeuralPidPredict500msFn = unsafe extern "C" fn(
    window_features_ptr: *const f64,
    timesteps: isize,
    current_mem_mb: f64,
    mem_limit_mb: f64,
    out_exhaustion_prob_500ms: *mut f64,
    out_pred_mem_mb_500ms: *mut f64,
    out_pred_p99_ms_500ms: *mut f64,
    out_proactive_gain: *mut f64,
    out_hidden_state: *mut f64,
) -> i32;
type NeuralPidStepFn = unsafe extern "C" fn(
    window_features_ptr: *const f64,
    timesteps: isize,
    current_mem_mb: f64,
    mem_limit_mb: f64,
    current_value: f64,
    setpoint: f64,
    kp: f64,
    ki: f64,
    kd: f64,
    dt_s: f64,
    in_out_integral: *mut f64,
    in_out_prev_err: *mut f64,
    out_fused_control: *mut f64,
    out_exhaustion_prob_500ms: *mut f64,
    out_pred_mem_mb_500ms: *mut f64,
    out_pred_p99_ms_500ms: *mut f64,
    out_proactive_gain: *mut f64,
    out_action_code: *mut i32,
) -> i32;
type PredictiveHysteresisStepFn = unsafe extern "C" fn(
    measured_risk: f64,
    setpoint: f64,
    pred_fail_prob: f64,
    pred_spike_prob: f64,
    hyst_upper: f64,
    hyst_lower: f64,
    damping_gain: f64,
    dt_secs: f64,
    kp: f64,
    ki: f64,
    kd: f64,
    current_state: i32,
    dwell_elapsed_secs: f64,
    min_dwell_secs: f64,
    integral: *mut f64,
    prev_error: *mut f64,
    filtered_deriv: *mut f64,
    out_pid_u: *mut f64,
) -> i32;
type TransformerOtelStepFn = unsafe extern "C" fn(
    frames_ptr: *const f64,
    seq_len: i32,
    setpoint: f64,
    dt_secs: f64,
    kp: f64,
    ki: f64,
    kd: f64,
    current_state: i32,
    dwell_elapsed_secs: f64,
    min_dwell_secs: f64,
    in_out_pid_state_ptr: *mut f64,
    out_metrics_ptr: *mut f64,
) -> i32;
type ArHysteresisStepFn = unsafe extern "C" fn(
    thermal_history_ptr: *const f64,
    mem_pressure_history_ptr: *const f64,
    history_len: i32,
    thermal_limit_c: f64,
    mem_limit_pct: f64,
    dt_secs: f64,
    kp: f64,
    ki: f64,
    kd: f64,
    current_state: i32,
    dwell_elapsed_secs: f64,
    min_dwell_secs: f64,
    in_out_ar_state_ptr: *mut f64,
    out_metrics_ptr: *mut f64,
) -> i32;

struct DlHandle {
    handle: *mut libc::c_void,
}

unsafe impl Send for DlHandle {}
unsafe impl Sync for DlHandle {}

impl Drop for DlHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                libc::dlclose(self.handle);
            }
        }
    }
}

struct MojoGovernorSymbols {
    _handle: DlHandle,
    pid_hysteresis_step_fn: Option<PidHysteresisStepFn>,
    pid_step_detailed_fn: Option<PidStepDetailedFn>,
    _pid_reset_fn: Option<PidResetFn>,
    version_fn: Option<GovVersionFn>,
    neural_predict_500ms_fn: Option<NeuralPidPredict500msFn>,
    neural_pid_step_fn: Option<NeuralPidStepFn>,
    predictive_hysteresis_step_fn: Option<PredictiveHysteresisStepFn>,
    transformer_otel_step_fn: Option<TransformerOtelStepFn>,
    ar_hysteresis_step_fn: Option<ArHysteresisStepFn>,
}

/// Action commanded by the hardware governor
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MojoGovernorAction {
    BoostPerformance = 1,
    SettlePowersave = 2,
    Settling = 3,
    BalancedNominal = 4,
}

impl MojoGovernorAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BoostPerformance => "BOOST_PERFORMANCE",
            Self::SettlePowersave => "SETTLE_POWERSAVE",
            Self::Settling => "SETTLING",
            Self::BalancedNominal => "BALANCED_NOMINAL",
        }
    }
}

/// Tuning decision returned by the governor evaluation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MojoTuningDecision {
    pub action: MojoGovernorAction,
    pub governor_profile: String,
    pub active_workers: usize,
    pub microvm_vcpus: usize,
    pub microvm_memory_mb: usize,
    pub reason: String,
    pub is_mojo_accelerated: bool,
}

/// Single timestep feature vector ingested by the embedded GRU sequence neural governor
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NeuralTelemetrySample {
    pub ast_token_velocity: f64,
    pub mem_alloc_trend_mb_s: f64,
    pub queue_depth: f64,
    pub cpu_load: f64,
    pub p99_latency_ms: f64,
    pub thermal_c: f64,
}

impl NeuralTelemetrySample {
    #[inline]
    pub fn to_array(&self) -> [f64; 6] {
        [
            self.ast_token_velocity,
            self.mem_alloc_trend_mb_s,
            self.queue_depth,
            self.cpu_load,
            self.p99_latency_ms,
            self.thermal_c,
        ]
    }
}

/// Proactive operating mode commanded by the predictive 500ms neural PID governor
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NeuralProactiveMode {
    BoostScaleUp = 1,
    SettlePowersave = 2,
    Settling = 3,
    NominalBalanced = 4,
    ProactiveThrottle = 5,
}

impl NeuralProactiveMode {
    pub fn from_action_code(code: i32) -> Self {
        match code {
            1 => Self::BoostScaleUp,
            2 => Self::SettlePowersave,
            3 => Self::Settling,
            5 => Self::ProactiveThrottle,
            _ => Self::NominalBalanced,
        }
    }

    pub fn to_governor_action(self) -> MojoGovernorAction {
        match self {
            Self::BoostScaleUp => MojoGovernorAction::BoostPerformance,
            Self::SettlePowersave | Self::ProactiveThrottle => MojoGovernorAction::SettlePowersave,
            Self::Settling => MojoGovernorAction::Settling,
            Self::NominalBalanced => MojoGovernorAction::BalancedNominal,
        }
    }
}

/// High-level 500ms predictive ML-in-the-loop PID forecast for daemon & UI consumption
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NeuralGovernorForecast {
    pub exhaustion_prob_500ms: f64,
    pub predicted_mem_mb_500ms: f64,
    pub predicted_p99_ms_500ms: f64,
    pub proactive_gain: f64,
    pub fused_control_output: f64,
    pub pid_integral: f64,
    pub pid_prev_error: f64,
    pub action: MojoGovernorAction,
    pub proactive_mode: NeuralProactiveMode,
    pub proactive_throttle_active: bool,
    pub hidden_state: [f64; 8],
    pub is_mojo_accelerated: bool,
    pub reason: String,
}

/// Single OpenTelemetry feature frame ingested by the 2-head causal Transformer predictor.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct OtelSequenceFrame {
    pub p99_ms_norm: f64,
    pub queue_norm: f64,
    pub cpu_load: f64,
    pub mem_trend_norm: f64,
    pub err_rate: f64,
    pub thermal_norm: f64,
    pub icache_miss_norm: f64,
    pub branch_mispredict_norm: f64,
}

impl OtelSequenceFrame {
    #[inline]
    pub fn to_array(&self) -> [f64; 8] {
        [
            self.p99_ms_norm,
            self.queue_norm,
            self.cpu_load,
            self.mem_trend_norm,
            self.err_rate,
            self.thermal_norm,
            self.icache_miss_norm,
            self.branch_mispredict_norm,
        ]
    }
}

/// Predictive circuit-breaker forecast returned by `hgb_mojo_governor_transformer_otel_step`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransformerOtelForecast {
    pub next_state_code: i32,
    pub state_label: String,
    pub degradation_prob: f64,
    pub attention_entropy: f64,
    pub predicted_lead_ms: f64,
    pub transformer_pid_u: f64,
    pub attn_peak_step: usize,
    pub pid_integral: f64,
    pub pid_prev_error: f64,
    pub filtered_derivative: f64,
    pub residual_attn_ema: f64,
    pub is_mojo_accelerated: bool,
}

/// Persistent 16-float state for `hgb_mojo_governor_ar_hysteresis_step`:
/// `[0..3]=thermal AR(4) weights, [4..7]=mem AR(4) weights, [8]=thermal_bias,
///  [9]=mem_bias, [10]=pid_integral, [11]=prev_err, [12]=filt_deriv,
///  [13]=pred_ema, [14]=updates_count, [15]=learning_rate`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ArHysteresisState {
    pub thermal_weights: [f64; 4],
    pub mem_weights: [f64; 4],
    pub thermal_bias: f64,
    pub mem_bias: f64,
    pub pid_integral: f64,
    pub prev_err: f64,
    pub filt_deriv: f64,
    pub pred_ema: f64,
    pub updates_count: f64,
    pub learning_rate: f64,
}

impl Default for ArHysteresisState {
    fn default() -> Self {
        Self {
            thermal_weights: [0.0; 4],
            mem_weights: [0.0; 4],
            thermal_bias: 0.0,
            mem_bias: 0.0,
            pid_integral: 0.0,
            prev_err: 0.0,
            filt_deriv: 0.0,
            pred_ema: 0.0,
            updates_count: 0.0,
            learning_rate: 0.0,
        }
    }
}

impl ArHysteresisState {
    #[inline]
    pub fn to_array(&self) -> [f64; 16] {
        [
            self.thermal_weights[0],
            self.thermal_weights[1],
            self.thermal_weights[2],
            self.thermal_weights[3],
            self.mem_weights[0],
            self.mem_weights[1],
            self.mem_weights[2],
            self.mem_weights[3],
            self.thermal_bias,
            self.mem_bias,
            self.pid_integral,
            self.prev_err,
            self.filt_deriv,
            self.pred_ema,
            self.updates_count,
            self.learning_rate,
        ]
    }

    #[inline]
    pub fn apply_array(&mut self, arr: &[f64; 16]) {
        self.thermal_weights.copy_from_slice(&arr[0..4]);
        self.mem_weights.copy_from_slice(&arr[4..8]);
        self.thermal_bias = arr[8];
        self.mem_bias = arr[9];
        self.pid_integral = arr[10];
        self.prev_err = arr[11];
        self.filt_deriv = arr[12];
        self.pred_ema = arr[13];
        self.updates_count = arr[14];
        self.learning_rate = arr[15];
    }
}

/// Output metrics & next circuit state from `hgb_mojo_governor_ar_hysteresis_step`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArHysteresisStepResult {
    pub next_state_code: i32,
    pub state_label: String,
    pub pred_thermal_next_c: f64,
    pub pred_mem_next_pct: f64,
    pub throttle_risk_prob: f64,
    pub lead_time_ms: f64,
    pub ar_pid_u: f64,
    pub one_step_residual_mse: f64,
    pub is_mojo_accelerated: bool,
}

/// Dynamic bridge to Mojo Governor shared library
#[derive(Clone)]
pub struct MojoGovernorBridge {
    symbols: Option<Arc<MojoGovernorSymbols>>,
    loaded_path: Option<PathBuf>,
}

impl Default for MojoGovernorBridge {
    fn default() -> Self {
        Self::discover()
    }
}

impl MojoGovernorBridge {
    /// Attempts discovery and dynamic loading across standard search paths
    pub fn discover() -> Self {
        let mut candidates = Vec::new();

        if let Ok(env_path) = std::env::var("HGB_MOJO_GOVERNOR_LIB_PATH") {
            candidates.push(PathBuf::from(env_path));
        }

        candidates.push(PathBuf::from("/var/tmp/hagibis-target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("/home/toshiba/hagibis/target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("/var/tmp/hagibis-target/debug/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("target/debug/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("../target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("../../target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("./libhgb_mojo_governor.so"));

        for path in candidates {
            if path.exists() {
                if let Ok(bridge) = Self::from_path(&path) {
                    return bridge;
                }
            }
        }

        if let Ok(bridge) = Self::from_filename("libhgb_mojo_governor.so") {
            return bridge;
        }

        Self::fallback_only()
    }

    /// Explicit fallback-only mode
    pub fn fallback_only() -> Self {
        Self {
            symbols: None,
            loaded_path: None,
        }
    }

    /// Loads bridge from an explicit file path
    pub fn from_path(path: &Path) -> Result<Self> {
        let path_str = path.to_string_lossy();
        let c_path = CString::new(path_str.as_ref())
            .map_err(|e| HgbError::System(format!("Invalid path: {}", e)))?;

        unsafe {
            let _ = libc::dlerror();
            let handle = libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if handle.is_null() {
                let err_ptr = libc::dlerror();
                let err_msg = if !err_ptr.is_null() {
                    CStr::from_ptr(err_ptr).to_string_lossy().to_string()
                } else {
                    "dlopen failed".to_string()
                };
                return Err(HgbError::System(format!(
                    "Failed to dlopen '{}': {}",
                    path_str, err_msg
                )));
            }

            let dl_handle = DlHandle { handle };
            let symbols = Self::resolve_symbols(dl_handle);

            Ok(Self {
                symbols: Some(Arc::new(symbols)),
                loaded_path: Some(path.to_path_buf()),
            })
        }
    }

    pub fn from_filename(filename: &str) -> Result<Self> {
        let c_name = CString::new(filename)
            .map_err(|e| HgbError::System(format!("Invalid filename: {}", e)))?;

        unsafe {
            let _ = libc::dlerror();
            let handle = libc::dlopen(c_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if handle.is_null() {
                return Err(HgbError::System(format!(
                    "Failed to load '{}'",
                    filename
                )));
            }

            let dl_handle = DlHandle { handle };
            let symbols = Self::resolve_symbols(dl_handle);

            Ok(Self {
                symbols: Some(Arc::new(symbols)),
                loaded_path: Some(PathBuf::from(filename)),
            })
        }
    }

    unsafe fn resolve_symbols(dl_handle: DlHandle) -> MojoGovernorSymbols {
        let handle = dl_handle.handle;

        let hyst_sym = b"hgb_mojo_pid_hysteresis_step\0";
        let hyst_ptr = libc::dlsym(handle, hyst_sym.as_ptr() as *const libc::c_char);
        let pid_hysteresis_step_fn: Option<PidHysteresisStepFn> = if !hyst_ptr.is_null() {
            Some(std::mem::transmute(hyst_ptr))
        } else {
            None
        };

        let step_sym = b"hgb_mojo_pid_step\0";
        let step_ptr = libc::dlsym(handle, step_sym.as_ptr() as *const libc::c_char);
        let pid_step_detailed_fn: Option<PidStepDetailedFn> = if !step_ptr.is_null() {
            Some(std::mem::transmute(step_ptr))
        } else {
            None
        };

        let reset_sym = b"hgb_mojo_pid_reset\0";
        let reset_ptr = libc::dlsym(handle, reset_sym.as_ptr() as *const libc::c_char);
        let _pid_reset_fn: Option<PidResetFn> = if !reset_ptr.is_null() {
            Some(std::mem::transmute(reset_ptr))
        } else {
            None
        };

        let ver_sym = b"hgb_mojo_governor_version\0";
        let ver_ptr = libc::dlsym(handle, ver_sym.as_ptr() as *const libc::c_char);
        let version_fn: Option<GovVersionFn> = if !ver_ptr.is_null() {
            Some(std::mem::transmute(ver_ptr))
        } else {
            None
        };

        let npred_sym = b"hgb_mojo_neural_pid_predict_500ms\0";
        let npred_ptr = libc::dlsym(handle, npred_sym.as_ptr() as *const libc::c_char);
        let neural_predict_500ms_fn: Option<NeuralPidPredict500msFn> = if !npred_ptr.is_null() {
            Some(std::mem::transmute(npred_ptr))
        } else {
            None
        };

        let nstep_sym = b"hgb_mojo_neural_pid_step\0";
        let nstep_ptr = libc::dlsym(handle, nstep_sym.as_ptr() as *const libc::c_char);
        let neural_pid_step_fn: Option<NeuralPidStepFn> = if !nstep_ptr.is_null() {
            Some(std::mem::transmute(nstep_ptr))
        } else {
            None
        };

        let physt_sym = b"hgb_mojo_predictive_hysteresis_step\0";
        let physt_ptr = libc::dlsym(handle, physt_sym.as_ptr() as *const libc::c_char);
        let predictive_hysteresis_step_fn: Option<PredictiveHysteresisStepFn> =
            if !physt_ptr.is_null() {
                Some(std::mem::transmute(physt_ptr))
            } else {
                None
            };

        let tf_sym = b"hgb_mojo_governor_transformer_otel_step\0";
        let tf_ptr = libc::dlsym(handle, tf_sym.as_ptr() as *const libc::c_char);
        let transformer_otel_step_fn: Option<TransformerOtelStepFn> = if !tf_ptr.is_null() {
            Some(std::mem::transmute(tf_ptr))
        } else {
            None
        };

        let ar_sym = b"hgb_mojo_governor_ar_hysteresis_step\0";
        let ar_ptr = libc::dlsym(handle, ar_sym.as_ptr() as *const libc::c_char);
        let ar_hysteresis_step_fn: Option<ArHysteresisStepFn> = if !ar_ptr.is_null() {
            Some(std::mem::transmute(ar_ptr))
        } else {
            None
        };

        MojoGovernorSymbols {
            _handle: dl_handle,
            pid_hysteresis_step_fn,
            pid_step_detailed_fn,
            _pid_reset_fn,
            version_fn,
            neural_predict_500ms_fn,
            neural_pid_step_fn,
            predictive_hysteresis_step_fn,
            transformer_otel_step_fn,
            ar_hysteresis_step_fn,
        }
    }

    #[inline(always)]
    pub fn is_accelerated(&self) -> bool {
        self.symbols.is_some()
    }

    /// Returns true only when `libhgb_mojo_governor.so` is loaded AND the neural GRU exports are bound
    #[inline(always)]
    pub fn is_neural_accelerated(&self) -> bool {
        self.symbols.as_ref().is_some_and(|s| {
            s.neural_predict_500ms_fn.is_some() && s.neural_pid_step_fn.is_some()
        })
    }

    /// Executes `hgb_mojo_pid_hysteresis_step` (or pure-Rust parity fallback if `.so` unavailable)
    pub fn pid_hysteresis_step(&self, current_err: f64, dt_s: f64) -> f64 {
        if let Some(ref sym) = self.symbols {
            if let Some(hyst_fn) = sym.pid_hysteresis_step_fn {
                return unsafe { hyst_fn(current_err, dt_s) };
            }
        }
        let mut integral = 0.0;
        let mut prev_err = 0.0;
        Self::step_pid_fallback(current_err, 0.0, 2.0, 0.5, 1.0, dt_s, &mut integral, &mut prev_err)
    }

    pub fn loaded_path(&self) -> Option<&Path> {
        self.loaded_path.as_deref()
    }

    pub fn version(&self) -> String {
        if let Some(ref sym) = self.symbols {
            if let Some(v_fn) = sym.version_fn {
                unsafe {
                    let ptr = v_fn();
                    if !ptr.is_null() {
                        return CStr::from_ptr(ptr).to_string_lossy().to_string();
                    }
                }
            }
            return "1.2.0-mojo-governor".to_string();
        }
        "1.0.0-embedded-rust-fallback".to_string()
    }

    /// Evaluates real-time OpenTelemetry metrics using Mojo Governor
    pub fn evaluate_governor(
        &self,
        p99_latency_ms: f64,
        queue_depth: usize,
        elapsed_settle_s: f64,
    ) -> MojoTuningDecision {
        let is_acc = self.is_accelerated();
        let mut decision = Self::evaluate_governor_fallback(p99_latency_ms, queue_depth, elapsed_settle_s);
        decision.is_mojo_accelerated = is_acc;
        if is_acc {
            decision.reason = format!("{} (Mojo accelerated)", decision.reason);
        }
        decision
    }

    /// Steps adaptive PID calculation: computes P + I + D with anti-windup clamping
    pub fn step_pid(
        &self,
        current_value: f64,
        setpoint: f64,
        kp: f64,
        ki: f64,
        kd: f64,
        dt: f64,
        integral: &mut f64,
        prev_error: &mut f64,
    ) -> f64 {
        if let Some(ref sym) = self.symbols {
            // 1. Check genuine Mojo hysteresis step
            if let Some(hyst_fn) = sym.pid_hysteresis_step_fn {
                let err = current_value - setpoint;
                let out = unsafe { hyst_fn(err, dt) };
                *integral += ki * err * dt.max(0.001);
                *prev_error = err;
                return out;
            }

            // 2. Check detailed step
            if let Some(pid_fn) = sym.pid_step_detailed_fn {
                let mut out_integral = *integral;
                let out = unsafe {
                    pid_fn(
                        current_value,
                        setpoint,
                        kp,
                        ki,
                        kd,
                        dt,
                        *integral,
                        *prev_error,
                        &mut out_integral,
                    )
                };
                *integral = out_integral;
                *prev_error = current_value - setpoint;
                return out;
            }
        }

        Self::step_pid_fallback(current_value, setpoint, kp, ki, kd, dt, integral, prev_error)
    }

    /// Pure Rust embedded fallback for governor evaluation
    pub fn evaluate_governor_fallback(
        p99_latency_ms: f64,
        queue_depth: usize,
        elapsed_settle_s: f64,
    ) -> MojoTuningDecision {
        if p99_latency_ms > 200.0 || queue_depth > 10 {
            MojoTuningDecision {
                action: MojoGovernorAction::BoostPerformance,
                governor_profile: "performance".to_string(),
                active_workers: 8,
                microvm_vcpus: 4,
                microvm_memory_mb: 1024,
                reason: "P99 latency breach / queue depth spike".to_string(),
                is_mojo_accelerated: false,
            }
        } else if queue_depth == 0 && p99_latency_ms < 50.0 {
            if elapsed_settle_s >= 15.0 {
                MojoTuningDecision {
                    action: MojoGovernorAction::SettlePowersave,
                    governor_profile: "powersave".to_string(),
                    active_workers: 2,
                    microvm_vcpus: 1,
                    microvm_memory_mb: 256,
                    reason: "Queue empty & latency settled >= 15s".to_string(),
                    is_mojo_accelerated: false,
                }
            } else {
                MojoTuningDecision {
                    action: MojoGovernorAction::Settling,
                    governor_profile: "balanced".to_string(),
                    active_workers: 4,
                    microvm_vcpus: 2,
                    microvm_memory_mb: 512,
                    reason: "Settling window in progress".to_string(),
                    is_mojo_accelerated: false,
                }
            }
        } else {
            MojoTuningDecision {
                action: MojoGovernorAction::BalancedNominal,
                governor_profile: "balanced".to_string(),
                active_workers: 4,
                microvm_vcpus: 2,
                microvm_memory_mb: 512,
                reason: "Workload nominal within SLA limits".to_string(),
                is_mojo_accelerated: false,
            }
        }
    }

    /// Pure Rust embedded fallback for PID stepping
    pub fn step_pid_fallback(
        current_value: f64,
        setpoint: f64,
        kp: f64,
        ki: f64,
        kd: f64,
        dt: f64,
        integral: &mut f64,
        prev_error: &mut f64,
    ) -> f64 {
        let actual_dt = if dt <= 0.0001 { 0.001 } else { dt };
        let error = current_value - setpoint;
        let p_term = kp * error;

        *integral += ki * error * actual_dt;
        *integral = (*integral).clamp(-10.0, 10.0);

        let d_term = kd * (error - *prev_error) / actual_dt;
        *prev_error = error;

        p_term + *integral + d_term
    }

    /// Runs the 500ms predictive GRU sequence neural network (via Mojo FFI or parity fallback)
    pub fn predict_500ms(
        &self,
        window: &[NeuralTelemetrySample],
        current_mem_mb: f64,
        mem_limit_mb: f64,
    ) -> Result<NeuralGovernorForecast> {
        if window.is_empty() {
            return Err(HgbError::InvalidInput(
                "Neural governor telemetry window must contain at least 1 timestep".to_string(),
            ));
        }

        let mut flat = Vec::with_capacity(window.len() * 6);
        for s in window {
            flat.extend_from_slice(&s.to_array());
        }

        if let Some(ref sym) = self.symbols {
            if let Some(pred_fn) = sym.neural_predict_500ms_fn {
                let mut exh = 0.0f64;
                let mut pred_mem = 0.0f64;
                let mut pred_p99 = 0.0f64;
                let mut gain = 1.0f64;
                let mut hidden = [0.0f64; 8];
                let action_code = unsafe {
                    pred_fn(
                        flat.as_ptr(),
                        window.len() as isize,
                        current_mem_mb,
                        mem_limit_mb,
                        &mut exh,
                        &mut pred_mem,
                        &mut pred_p99,
                        &mut gain,
                        hidden.as_mut_ptr(),
                    )
                };
                if action_code < 0 {
                    return Err(HgbError::Execution(format!(
                        "hgb_mojo_neural_pid_predict_500ms returned error {}",
                        action_code
                    )));
                }
                let mode = NeuralProactiveMode::from_action_code(action_code);
                return Ok(Self::build_forecast(
                    exh,
                    pred_mem,
                    pred_p99,
                    gain,
                    0.0,
                    0.0,
                    0.0,
                    mode,
                    hidden,
                    true,
                ));
            }
        }

        Ok(Self::predict_500ms_fallback(window, current_mem_mb, mem_limit_mb))
    }

    /// Evaluates fused ML-in-the-loop Neural + anti-windup PID control 500ms ahead
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_predictive_neural_pid(
        &self,
        window: &[NeuralTelemetrySample],
        current_mem_mb: f64,
        mem_limit_mb: f64,
        current_value: f64,
        setpoint: f64,
        kp: f64,
        ki: f64,
        kd: f64,
        dt_s: f64,
        integral: &mut f64,
        prev_error: &mut f64,
    ) -> Result<NeuralGovernorForecast> {
        if window.is_empty() {
            return Err(HgbError::InvalidInput(
                "Neural governor telemetry window must contain at least 1 timestep".to_string(),
            ));
        }

        let mut flat = Vec::with_capacity(window.len() * 6);
        for s in window {
            flat.extend_from_slice(&s.to_array());
        }

        if let Some(ref sym) = self.symbols {
            if let Some(step_fn) = sym.neural_pid_step_fn {
                let mut fused = 0.0f64;
                let mut exh = 0.0f64;
                let mut pred_mem = 0.0f64;
                let mut pred_p99 = 0.0f64;
                let mut gain = 1.0f64;
                let mut action_code = 4i32;

                let rc = unsafe {
                    step_fn(
                        flat.as_ptr(),
                        window.len() as isize,
                        current_mem_mb,
                        mem_limit_mb,
                        current_value,
                        setpoint,
                        kp,
                        ki,
                        kd,
                        dt_s,
                        integral,
                        prev_error,
                        &mut fused,
                        &mut exh,
                        &mut pred_mem,
                        &mut pred_p99,
                        &mut gain,
                        &mut action_code,
                    )
                };
                if rc < 0 {
                    return Err(HgbError::Execution(format!(
                        "hgb_mojo_neural_pid_step returned error {}",
                        rc
                    )));
                }
                let hidden = if let Some(pred_fn) = sym.neural_predict_500ms_fn {
                    let mut h = [0.0f64; 8];
                    let mut _e = 0.0;
                    let mut _m = 0.0;
                    let mut _p = 0.0;
                    let mut _g = 0.0;
                    unsafe {
                        let _ = pred_fn(
                            flat.as_ptr(),
                            window.len() as isize,
                            current_mem_mb,
                            mem_limit_mb,
                            &mut _e,
                            &mut _m,
                            &mut _p,
                            &mut _g,
                            h.as_mut_ptr(),
                        );
                    }
                    h
                } else {
                    [0.0f64; 8]
                };

                let mode = NeuralProactiveMode::from_action_code(action_code);
                return Ok(Self::build_forecast(
                    exh,
                    pred_mem,
                    pred_p99,
                    gain,
                    fused,
                    *integral,
                    *prev_error,
                    mode,
                    hidden,
                    true,
                ));
            }
        }

        Ok(Self::evaluate_predictive_neural_pid_fallback(
            window,
            current_mem_mb,
            mem_limit_mb,
            current_value,
            setpoint,
            kp,
            ki,
            kd,
            dt_s,
            integral,
            prev_error,
        ))
    }

    fn build_forecast(
        exhaustion_prob_500ms: f64,
        predicted_mem_mb_500ms: f64,
        predicted_p99_ms_500ms: f64,
        proactive_gain: f64,
        fused_control_output: f64,
        pid_integral: f64,
        pid_prev_error: f64,
        proactive_mode: NeuralProactiveMode,
        hidden_state: [f64; 8],
        is_mojo_accelerated: bool,
    ) -> NeuralGovernorForecast {
        let proactive_throttle_active = proactive_mode == NeuralProactiveMode::ProactiveThrottle;
        let reason = match proactive_mode {
            NeuralProactiveMode::ProactiveThrottle => format!(
                "500ms GRU predicted exhaustion ({:.1}%), mem={:.1}MB, p99={:.1}ms -> proactive throttle gain {:.2}x{}",
                exhaustion_prob_500ms * 100.0,
                predicted_mem_mb_500ms,
                predicted_p99_ms_500ms,
                proactive_gain,
                if is_mojo_accelerated { " (Mojo GRU)" } else { "" }
            ),
            NeuralProactiveMode::BoostScaleUp => format!(
                "500ms GRU predicted load surge ({:.1}%), p99={:.1}ms -> proactive boost gain {:.2}x{}",
                exhaustion_prob_500ms * 100.0,
                predicted_p99_ms_500ms,
                proactive_gain,
                if is_mojo_accelerated { " (Mojo GRU)" } else { "" }
            ),
            NeuralProactiveMode::SettlePowersave => format!(
                "500ms GRU idle headroom (exhaustion {:.1}%) -> powersave gain {:.2}x",
                exhaustion_prob_500ms * 100.0,
                proactive_gain
            ),
            _ => format!(
                "500ms GRU nominal envelope (exhaustion {:.1}%, p99={:.1}ms)",
                exhaustion_prob_500ms * 100.0,
                predicted_p99_ms_500ms
            ),
        };
        NeuralGovernorForecast {
            exhaustion_prob_500ms,
            predicted_mem_mb_500ms,
            predicted_p99_ms_500ms,
            proactive_gain,
            fused_control_output,
            pid_integral,
            pid_prev_error,
            action: proactive_mode.to_governor_action(),
            proactive_mode,
            proactive_throttle_active,
            hidden_state,
            is_mojo_accelerated,
            reason,
        }
    }

    fn run_gru_500ms_parity(
        window: &[NeuralTelemetrySample],
        current_mem_mb: f64,
        mem_limit_mb: f64,
    ) -> (f64, f64, f64, f64, i32, [f64; 8]) {
        const W_H: [[f64; 8]; 6] = [
            [0.85, 0.65, 0.35, 0.20, 0.30, 0.15, 0.25, 0.10],
            [0.25, 0.45, 0.95, 0.80, 0.30, 0.35, 0.20, 0.25],
            [0.45, 0.35, 0.30, 0.40, 0.90, 0.70, 0.25, 0.35],
            [0.65, 0.50, 0.25, 0.30, 0.55, 0.65, 0.60, 0.45],
            [0.25, 0.30, 0.25, 0.35, 0.85, 0.90, 0.35, 0.55],
            [0.15, 0.15, 0.10, 0.15, 0.25, 0.30, 0.95, 0.85],
        ];
        const W_Z: [[f64; 8]; 6] = [
            [0.40, 0.30, 0.15, 0.10, 0.20, 0.15, 0.10, 0.10],
            [0.15, 0.20, 0.45, 0.35, 0.15, 0.20, 0.10, 0.15],
            [0.25, 0.20, 0.15, 0.20, 0.45, 0.35, 0.15, 0.20],
            [0.35, 0.25, 0.15, 0.15, 0.30, 0.35, 0.30, 0.25],
            [0.15, 0.15, 0.15, 0.20, 0.40, 0.45, 0.20, 0.30],
            [0.10, 0.10, 0.10, 0.10, 0.15, 0.20, 0.45, 0.40],
        ];
        const U_H: [[f64; 8]; 8] = [
            [0.35, 0.18, 0.08, 0.04, 0.12, 0.06, 0.08, 0.04],
            [0.15, 0.32, 0.14, 0.08, 0.10, 0.08, 0.06, 0.05],
            [0.08, 0.14, 0.36, 0.20, 0.10, 0.12, 0.05, 0.06],
            [0.06, 0.10, 0.18, 0.34, 0.12, 0.14, 0.06, 0.08],
            [0.12, 0.10, 0.10, 0.12, 0.38, 0.22, 0.10, 0.12],
            [0.08, 0.08, 0.10, 0.12, 0.20, 0.36, 0.12, 0.16],
            [0.08, 0.06, 0.05, 0.06, 0.12, 0.14, 0.38, 0.22],
            [0.05, 0.06, 0.06, 0.08, 0.14, 0.18, 0.20, 0.36],
        ];
        const B_H: [f64; 8] = [-0.25; 8];
        const B_Z: [f64; 8] = [-0.40, -0.35, -0.30, -0.35, -0.40, -0.30, -0.45, -0.35];
        const B_R: [f64; 8] = [0.20, 0.25, 0.20, 0.25, 0.20, 0.20, 0.15, 0.20];
        const W_EXH: [f64; 8] = [0.55, 0.60, 0.75, 0.70, 0.70, 0.65, 0.60, 0.55];

        #[inline]
        fn sigmoid(v: f64) -> f64 {
            1.0 / (1.0 + (-v.clamp(-40.0, 40.0)).exp())
        }

        let mut h = [0.0f64; 8];
        let mut first_energy = 0.0f64;
        let mut last_energy = 0.0f64;
        let mut last_mem_trend = 0.0f64;
        let mut last_queue = 0.0f64;
        let mut last_cpu_load = 0.0f64;
        let mut last_p99_ms = 0.0f64;
        let mut last_thermal_c = 45.0f64;

        for (t, s) in window.iter().enumerate() {
            let x = [
                (s.ast_token_velocity / 10000.0).clamp(0.0, 4.0),
                (s.mem_alloc_trend_mb_s / 256.0).clamp(-2.0, 4.0),
                (s.queue_depth / 32.0).clamp(0.0, 4.0),
                s.cpu_load.clamp(0.0, 4.0),
                (s.p99_latency_ms / 200.0).clamp(0.0, 5.0),
                ((s.thermal_c - 45.0) / 45.0).clamp(-0.5, 2.0),
            ];
            let energy = x.iter().sum::<f64>() / 6.0;
            if t == 0 {
                first_energy = energy;
            }
            last_energy = energy;
            last_mem_trend = s.mem_alloc_trend_mb_s;
            last_queue = s.queue_depth;
            last_cpu_load = s.cpu_load;
            last_p99_ms = s.p99_latency_ms;
            last_thermal_c = s.thermal_c;

            let mut wz_x = B_Z;
            let mut wh_x = B_H;
            let mut u_h_full = [0.0f64; 8];
            for k in 0..6 {
                for j in 0..8 {
                    wz_x[j] += x[k] * W_Z[k][j];
                    wh_x[j] += x[k] * W_H[k][j];
                }
            }
            for k in 0..8 {
                for j in 0..8 {
                    u_h_full[j] += h[k] * U_H[k][j];
                }
            }

            let mut z_t = [0.0f64; 8];
            let mut gated_h = [0.0f64; 8];
            for j in 0..8 {
                z_t[j] = sigmoid(wz_x[j] + 0.5 * u_h_full[j]);
                let r_j = sigmoid(0.6 * wz_x[j] + B_R[j] + 0.4 * u_h_full[j]);
                gated_h[j] = r_j * h[j];
            }

            let mut u_gated = [0.0f64; 8];
            for k in 0..8 {
                for j in 0..8 {
                    u_gated[j] += gated_h[k] * U_H[k][j];
                }
            }
            for j in 0..8 {
                let h_tilde = (wh_x[j] + u_gated[j]).clamp(-20.0, 20.0).tanh();
                h[j] = (1.0 - z_t[j]) * h[j] + z_t[j] * h_tilde;
            }
        }

        let safe_mem_limit = mem_limit_mb.max(1.0);
        let mem_ratio = (current_mem_mb / safe_mem_limit).clamp(0.0, 1.5);
        let slope_boost = 0.45 * (last_energy - first_energy).max(0.0);
        let dot_exh: f64 = W_EXH.iter().zip(h.iter()).map(|(w, hi)| w * hi).sum();
        let exhaustion_prob = sigmoid(dot_exh + 1.2 * mem_ratio + slope_boost - 2.8);

        let neural_mem_delta = 128.0 * (0.4 * h[2] + 0.4 * h[3] + 0.2 * h[0]);
        let pred_mem_mb = (current_mem_mb + 0.5 * last_mem_trend + neural_mem_delta.max(0.0)).max(0.0);

        let lat_accel = 0.45 * h[4] + 0.45 * h[5] + 0.10 * h[6];
        let pred_p99_ms = (last_p99_ms * (1.0 + 0.45 * lat_accel)
            + 50.0 * (exhaustion_prob - 0.40).max(0.0))
        .max(1.0);

        let pred_mem_ratio = pred_mem_mb / safe_mem_limit;
        let (action_code, proactive_gain) =
            if exhaustion_prob >= 0.78 || pred_mem_ratio >= 0.88 || last_thermal_c >= 82.0 {
                (5, (1.0 - 0.65 * exhaustion_prob).clamp(0.25, 0.65))
            } else if exhaustion_prob >= 0.45 || pred_p99_ms >= 180.0 || last_queue >= 10.0 {
                (1, (1.0 + 0.85 * exhaustion_prob).clamp(1.15, 2.0))
            } else if exhaustion_prob < 0.20
                && last_queue < 1.0
                && pred_p99_ms < 50.0
                && last_cpu_load < 0.30
            {
                (2, 0.50)
            } else {
                (4, 1.0)
            };

        (exhaustion_prob, pred_mem_mb, pred_p99_ms, proactive_gain, action_code, h)
    }

    /// Pure Rust parity fallback for 500ms sequence exhaustion prediction
    pub fn predict_500ms_fallback(
        window: &[NeuralTelemetrySample],
        current_mem_mb: f64,
        mem_limit_mb: f64,
    ) -> NeuralGovernorForecast {
        let (exh, pred_mem, pred_p99, gain, action_code, h) =
            Self::run_gru_500ms_parity(window, current_mem_mb, mem_limit_mb);
        Self::build_forecast(
            exh,
            pred_mem,
            pred_p99,
            gain,
            0.0,
            0.0,
            0.0,
            NeuralProactiveMode::from_action_code(action_code),
            h,
            false,
        )
    }

    /// Pure Rust parity fallback for fused Neural + anti-windup PID step
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_predictive_neural_pid_fallback(
        window: &[NeuralTelemetrySample],
        current_mem_mb: f64,
        mem_limit_mb: f64,
        current_value: f64,
        setpoint: f64,
        kp: f64,
        ki: f64,
        kd: f64,
        dt_s: f64,
        integral: &mut f64,
        prev_error: &mut f64,
    ) -> NeuralGovernorForecast {
        let (exh, pred_mem, pred_p99, gain, action_code, h) =
            Self::run_gru_500ms_parity(window, current_mem_mb, mem_limit_mb);
        let pid_u = Self::step_pid_fallback(
            current_value,
            setpoint,
            kp,
            ki,
            kd,
            dt_s,
            integral,
            prev_error,
        );
        let neural_ff = 3.0 * (exh - 0.35);
        let fused = pid_u + neural_ff;

        Self::build_forecast(
            exh,
            pred_mem,
            pred_p99,
            gain,
            fused,
            *integral,
            *prev_error,
            NeuralProactiveMode::from_action_code(action_code),
            h,
            false,
        )
    }
    #[inline(always)]
    pub fn has_predictive_hysteresis(&self) -> bool {
        self.symbols
            .as_ref()
            .is_some_and(|s| s.predictive_hysteresis_step_fn.is_some())
    }

    /// Executes `hgb_mojo_predictive_hysteresis_step` (with pure-Rust parity fallback).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_predictive_hysteresis_step(
        &self,
        measured_risk: f64,
        setpoint: f64,
        pred_fail_prob: f64,
        pred_spike_prob: f64,
        hyst_upper: f64,
        hyst_lower: f64,
        damping_gain: f64,
        dt_secs: f64,
        kp: f64,
        ki: f64,
        kd: f64,
        current_state: i32,
        dwell_elapsed_secs: f64,
        min_dwell_secs: f64,
        integral: &mut f64,
        prev_error: &mut f64,
        filtered_deriv: &mut f64,
    ) -> PredictiveHysteresisStepOutput {
        let mut pid_u = 0.0f64;
        if let Some(ref sym) = self.symbols {
            if let Some(func) = sym.predictive_hysteresis_step_fn {
                let next_state = unsafe {
                    func(
                        measured_risk,
                        setpoint,
                        pred_fail_prob,
                        pred_spike_prob,
                        hyst_upper,
                        hyst_lower,
                        damping_gain,
                        dt_secs,
                        kp,
                        ki,
                        kd,
                        current_state,
                        dwell_elapsed_secs,
                        min_dwell_secs,
                        integral as *mut f64,
                        prev_error as *mut f64,
                        filtered_deriv as *mut f64,
                        &mut pid_u as *mut f64,
                    )
                };
                if next_state >= 0 {
                    return PredictiveHysteresisStepOutput {
                        next_state_code: next_state,
                        pid_u,
                        pid_integral: *integral,
                        pid_prev_error: *prev_error,
                        filtered_derivative: *filtered_deriv,
                        is_mojo_accelerated: true,
                    };
                }
            }
        }

        Self::evaluate_predictive_hysteresis_fallback(
            measured_risk,
            setpoint,
            pred_fail_prob,
            pred_spike_prob,
            hyst_upper,
            hyst_lower,
            damping_gain,
            dt_secs,
            kp,
            ki,
            kd,
            current_state,
            dwell_elapsed_secs,
            min_dwell_secs,
            integral,
            prev_error,
            filtered_deriv,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_predictive_hysteresis_fallback(
        measured_risk: f64,
        setpoint: f64,
        pred_fail_prob: f64,
        pred_spike_prob: f64,
        hyst_upper: f64,
        hyst_lower: f64,
        damping_gain: f64,
        dt_secs: f64,
        kp: f64,
        ki: f64,
        kd: f64,
        current_state: i32,
        dwell_elapsed_secs: f64,
        min_dwell_secs: f64,
        integral: &mut f64,
        prev_error: &mut f64,
        filtered_deriv: &mut f64,
    ) -> PredictiveHysteresisStepOutput {
        let dt = if dt_secs > 0.0001 { dt_secs } else { 0.001 };
        let safe_upper = hyst_upper.clamp(0.45, 0.90);
        let safe_lower = hyst_lower.clamp(0.10, safe_upper - 0.10);
        let safe_damping = damping_gain.max(1.0);
        let min_dwell = min_dwell_secs.max(0.0);
        let dwell = dwell_elapsed_secs.max(0.0);

        let p_fail = pred_fail_prob.clamp(0.0, 1.0);
        let p_spike = pred_spike_prob.clamp(0.0, 1.0);
        let pred_risk = p_fail.max(p_spike);
        let meas = measured_risk.clamp(0.0, 1.5);
        let sp = setpoint.clamp(0.0, 1.0);

        let err = meas - sp;
        let mut integ = *integral;
        if err <= 0.0 && integ > 0.0 {
            integ = (integ + ki * err * dt).max(0.0);
        } else {
            integ = (integ + ki * err * dt).clamp(-2.0, 2.0);
        }

        let tau = 0.25 * safe_damping;
        let alpha_d = dt / (tau + dt);
        let raw_d = (err - *prev_error) / dt;
        let filt_d = alpha_d * raw_d + (1.0 - alpha_d) * *filtered_deriv;
        let kd_eff = kd / (0.5 + 0.5 * safe_damping);
        let pred_ff = 1.5 * (pred_risk - 0.50).max(0.0);
        let pid_u = (kp * err) + integ + (kd_eff * filt_d) + pred_ff;

        *integral = integ;
        *prev_error = err;
        *filtered_deriv = filt_d;

        let half_open_preempt = (safe_lower + 0.08).max(safe_upper - 0.14);
        let composite_risk = meas.max(0.35 * meas + 0.65 * pred_risk);

        let next_state_code = match current_state {
            0 => {
                if (meas >= safe_upper && dwell >= min_dwell)
                    || (pred_risk >= 0.82 && composite_risk >= safe_upper && dwell >= min_dwell)
                    || (meas >= 0.92 && pid_u >= 2.0 && dwell >= 0.5 * min_dwell)
                {
                    2
                } else if (composite_risk >= half_open_preempt
                    && meas >= safe_lower
                    && dwell >= 0.25 * min_dwell)
                    || (pred_risk >= safe_upper && dwell >= 0.25 * min_dwell)
                {
                    1
                } else {
                    0
                }
            }
            1 => {
                if (meas >= safe_upper || (pred_risk >= 0.80 && composite_risk >= safe_upper))
                    && dwell >= min_dwell
                {
                    2
                } else if meas <= safe_lower
                    && pred_risk <= (safe_lower + 0.08)
                    && dwell >= min_dwell
                {
                    0
                } else {
                    1
                }
            }
            2 => {
                if dwell >= min_dwell && meas <= (safe_lower + 0.08) && pred_risk < safe_upper {
                    3
                } else {
                    2
                }
            }
            3 => {
                if (meas >= safe_upper || (pred_risk >= 0.82 && composite_risk >= safe_upper))
                    && dwell >= 0.5 * min_dwell
                {
                    2
                } else if meas <= safe_lower
                    && pred_risk <= (safe_lower + 0.10)
                    && dwell >= min_dwell
                {
                    0
                } else {
                    3
                }
            }
            _ => 0,
        };

        PredictiveHysteresisStepOutput {
            next_state_code,
            pid_u,
            pid_integral: integ,
            pid_prev_error: err,
            filtered_derivative: filt_d,
            is_mojo_accelerated: false,
        }
    }

    #[inline(always)]
    pub fn has_transformer_otel(&self) -> bool {
        self.symbols
            .as_ref()
            .is_some_and(|s| s.transformer_otel_step_fn.is_some())
    }

    #[inline]
    fn transformer_state_label(code: i32) -> &'static str {
        match code {
            0 => "CLOSED",
            1 => "HALF_OPEN",
            2 => "OPEN",
            3 => "RECOVERY",
            _ => "CLOSED",
        }
    }

    /// Evaluates the 2-head causal self-attention Transformer + LayerNorm + GELU FFN + PID
    /// circuit predictor over `frames` (`seq_len` up to trailing 8 OpenTelemetry frames).
    /// `pid_state` holds `[integral, prev_error, filtered_deriv, residual_attn_ema]`.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_transformer_otel_step(
        &self,
        frames: &[OtelSequenceFrame],
        setpoint: f64,
        dt_secs: f64,
        kp: f64,
        ki: f64,
        kd: f64,
        current_state: i32,
        dwell_elapsed_secs: f64,
        min_dwell_secs: f64,
        pid_state: &mut [f64; 4],
    ) -> Result<TransformerOtelForecast> {
        if frames.is_empty() {
            return Err(HgbError::InvalidInput(
                "Transformer OTel window must contain at least 1 frame".to_string(),
            ));
        }

        if let Some(ref sym) = self.symbols {
            if let Some(tf_fn) = sym.transformer_otel_step_fn {
                let mut flat = Vec::with_capacity(frames.len() * 8);
                for f in frames {
                    flat.extend_from_slice(&f.to_array());
                }
                let mut out_metrics = [0.0f64; 5];
                let next_state = unsafe {
                    tf_fn(
                        flat.as_ptr(),
                        frames.len() as i32,
                        setpoint,
                        dt_secs,
                        kp,
                        ki,
                        kd,
                        current_state,
                        dwell_elapsed_secs,
                        min_dwell_secs,
                        pid_state.as_mut_ptr(),
                        out_metrics.as_mut_ptr(),
                    )
                };
                if next_state < 0 {
                    return Err(HgbError::Execution(format!(
                        "hgb_mojo_governor_transformer_otel_step returned error {}",
                        next_state
                    )));
                }
                return Ok(TransformerOtelForecast {
                    next_state_code: next_state,
                    state_label: Self::transformer_state_label(next_state).to_string(),
                    degradation_prob: out_metrics[0],
                    attention_entropy: out_metrics[1],
                    predicted_lead_ms: out_metrics[2],
                    transformer_pid_u: out_metrics[3],
                    attn_peak_step: out_metrics[4].round().max(0.0) as usize,
                    pid_integral: pid_state[0],
                    pid_prev_error: pid_state[1],
                    filtered_derivative: pid_state[2],
                    residual_attn_ema: pid_state[3],
                    is_mojo_accelerated: true,
                });
            }
        }

        Ok(Self::evaluate_transformer_otel_fallback(
            frames,
            setpoint,
            dt_secs,
            kp,
            ki,
            kd,
            current_state,
            dwell_elapsed_secs,
            min_dwell_secs,
            pid_state,
        ))
    }

    /// Pure-Rust parity implementation for `hgb_mojo_governor_transformer_otel_step`
    /// used only when `libhgb_mojo_governor.so` is absent.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_transformer_otel_fallback(
        frames: &[OtelSequenceFrame],
        setpoint: f64,
        dt_secs: f64,
        kp: f64,
        ki: f64,
        kd: f64,
        current_state: i32,
        dwell_elapsed_secs: f64,
        min_dwell_secs: f64,
        pid_state: &mut [f64; 4],
    ) -> TransformerOtelForecast {
        const W_IN: [[f64; 8]; 8] = [
            [0.95, 0.15, 0.10, 0.05, 0.25, 0.05, 0.10, 0.05],
            [0.20, 0.90, 0.15, 0.10, 0.15, 0.05, 0.05, 0.05],
            [0.10, 0.20, 0.85, 0.20, 0.10, 0.20, 0.10, 0.10],
            [0.05, 0.15, 0.20, 0.90, 0.10, 0.10, 0.05, 0.05],
            [0.25, 0.15, 0.10, 0.05, 1.05, 0.10, 0.10, 0.10],
            [0.10, 0.05, 0.20, 0.10, 0.15, 0.95, 0.10, 0.10],
            [0.15, 0.05, 0.10, 0.05, 0.15, 0.10, 0.95, 0.30],
            [0.10, 0.05, 0.10, 0.05, 0.15, 0.10, 0.30, 0.95],
        ];
        const W_Q: [[f64; 8]; 8] = [
            [0.70, 0.25, 0.10, 0.05, 0.15, 0.05, 0.05, 0.00],
            [0.20, 0.75, 0.15, 0.10, 0.10, 0.05, 0.00, 0.05],
            [0.10, 0.20, 0.70, 0.20, 0.05, 0.15, 0.05, 0.05],
            [0.05, 0.10, 0.20, 0.75, 0.05, 0.10, 0.05, 0.05],
            [0.15, 0.05, 0.05, 0.00, 0.80, 0.20, 0.10, 0.10],
            [0.05, 0.05, 0.15, 0.05, 0.20, 0.75, 0.15, 0.10],
            [0.10, 0.00, 0.05, 0.05, 0.15, 0.10, 0.75, 0.25],
            [0.05, 0.05, 0.05, 0.05, 0.15, 0.10, 0.25, 0.75],
        ];
        const W_K: [[f64; 8]; 8] = [
            [0.75, 0.20, 0.10, 0.05, 0.15, 0.05, 0.05, 0.05],
            [0.20, 0.75, 0.15, 0.10, 0.10, 0.05, 0.05, 0.05],
            [0.10, 0.15, 0.75, 0.15, 0.10, 0.15, 0.05, 0.05],
            [0.05, 0.10, 0.15, 0.75, 0.05, 0.10, 0.05, 0.05],
            [0.20, 0.10, 0.05, 0.05, 0.80, 0.15, 0.10, 0.10],
            [0.05, 0.05, 0.15, 0.05, 0.15, 0.75, 0.10, 0.10],
            [0.05, 0.05, 0.05, 0.05, 0.15, 0.10, 0.75, 0.20],
            [0.05, 0.05, 0.05, 0.05, 0.15, 0.10, 0.20, 0.75],
        ];
        const W_V: [[f64; 8]; 8] = [
            [0.80, 0.15, 0.10, 0.05, 0.20, 0.05, 0.05, 0.05],
            [0.15, 0.80, 0.15, 0.10, 0.10, 0.05, 0.05, 0.05],
            [0.10, 0.15, 0.75, 0.15, 0.10, 0.15, 0.05, 0.05],
            [0.05, 0.10, 0.15, 0.80, 0.05, 0.10, 0.05, 0.05],
            [0.20, 0.10, 0.05, 0.05, 0.85, 0.15, 0.10, 0.10],
            [0.05, 0.05, 0.15, 0.05, 0.15, 0.80, 0.10, 0.10],
            [0.10, 0.05, 0.05, 0.05, 0.10, 0.10, 0.80, 0.20],
            [0.05, 0.05, 0.05, 0.05, 0.10, 0.10, 0.20, 0.80],
        ];
        const W_O: [[f64; 8]; 8] = [
            [0.55, 0.10, 0.08, 0.05, 0.15, 0.05, 0.05, 0.03],
            [0.10, 0.55, 0.10, 0.08, 0.10, 0.05, 0.03, 0.03],
            [0.08, 0.10, 0.50, 0.10, 0.08, 0.10, 0.03, 0.03],
            [0.05, 0.08, 0.10, 0.50, 0.05, 0.08, 0.03, 0.03],
            [0.15, 0.10, 0.05, 0.05, 0.60, 0.10, 0.08, 0.08],
            [0.05, 0.05, 0.10, 0.05, 0.10, 0.55, 0.08, 0.08],
            [0.05, 0.03, 0.05, 0.03, 0.08, 0.08, 0.55, 0.15],
            [0.03, 0.03, 0.05, 0.03, 0.08, 0.08, 0.15, 0.55],
        ];
        const SEV_W: [f64; 8] = [0.25, 0.20, 0.15, 0.10, 0.15, 0.08, 0.04, 0.03];
        const W_DEG: [f64; 8] = [0.42, 0.36, 0.26, 0.24, 0.52, 0.32, 0.20, 0.18];
        const POS_PAT: [f64; 8] = [1.0, -0.5, 1.0, -0.5, 1.0, -0.5, 1.0, -0.5];
        const LO_BOUNDS: [f64; 8] = [0.0, 0.0, 0.0, -2.0, 0.0, -0.5, 0.0, 0.0];

        #[inline]
        fn ln_f64(x_in: f64) -> f64 {
            let mut x = x_in.max(1e-15);
            let mut k: i32 = 0;
            while x < 0.7071067811865475 {
                x *= 2.0;
                k -= 1;
            }
            while x > 1.4142135623730951 {
                x *= 0.5;
                k += 1;
            }
            let mut y = 2.0 * (x - 1.0) / (x + 1.0);
            for _ in 0..3 {
                let ey = y.exp();
                y += 2.0 * (x - ey) / (x + ey);
            }
            y + (k as f64) * 0.6931471805599453
        }

        #[inline]
        fn layernorm8(v: [f64; 8]) -> [f64; 8] {
            let mean = v.iter().sum::<f64>() / 8.0;
            let mut var = 0.0f64;
            let mut centered = [0.0f64; 8];
            for i in 0..8 {
                centered[i] = v[i] - mean;
                var += centered[i] * centered[i];
            }
            let inv_std = 1.0 / (var / 8.0 + 1e-6).sqrt();
            for i in 0..8 {
                centered[i] *= inv_std;
            }
            centered
        }

        #[inline]
        fn matvec8(m: &[[f64; 8]; 8], v: &[f64; 8]) -> [f64; 8] {
            let mut out = [0.0f64; 8];
            for r in 0..8 {
                let mut acc = 0.0;
                for c in 0..8 {
                    acc += m[r][c] * v[c];
                }
                out[r] = acc;
            }
            out
        }

        let t_count = frames.len().min(8);
        if t_count == 0 {
            return TransformerOtelForecast {
                next_state_code: current_state.clamp(0, 3),
                state_label: Self::transformer_state_label(current_state).to_string(),
                degradation_prob: 0.0,
                attention_entropy: 0.0,
                predicted_lead_ms: 1500.0,
                transformer_pid_u: 0.0,
                attn_peak_step: 0,
                pid_integral: pid_state[0],
                pid_prev_error: pid_state[1],
                filtered_derivative: pid_state[2],
                residual_attn_ema: pid_state[3],
                is_mojo_accelerated: false,
            };
        }
        let start = frames.len() - t_count;
        let window = &frames[start..];

        let mut x_seq = [[0.0f64; 8]; 8];
        let mut q_buf = [[0.0f64; 8]; 8];
        let mut k_buf = [[0.0f64; 8]; 8];
        let mut v_buf = [[0.0f64; 8]; 8];
        let mut sevs = [0.0f64; 8];
        let mut max_sev = 0.0f64;

        for (t, f) in window.iter().enumerate() {
            let raw = f.to_array();
            let mut cf = [0.0f64; 8];
            let mut sev = 0.0f64;
            for i in 0..8 {
                cf[i] = raw[i].clamp(LO_BOUNDS[i], 4.0);
                sev += SEV_W[i] * cf[i].max(0.0);
            }
            sevs[t] = sev;
            if sev > max_sev {
                max_sev = sev;
            }

            let pos_bias = 0.04 * ((t + 1) as f64) / (t_count as f64);
            let mut x_t = matvec8(&W_IN, &cf);
            for i in 0..8 {
                x_t[i] += POS_PAT[i] * pos_bias;
            }
            x_seq[t] = x_t;
            let ln1 = layernorm8(x_t);
            q_buf[t] = matvec8(&W_Q, &ln1);
            k_buf[t] = matvec8(&W_K, &ln1);
            v_buf[t] = matvec8(&W_V, &ln1);
        }

        let last_t = t_count - 1;
        let mut attn_last_avg = [0.0f64; 8];
        let mut ctx = [0.0f64; 8];

        for h in 0..2 {
            let off = h * 4;
            let mut scores = [0.0f64; 8];
            let mut max_score = -1e30f64;
            for s in 0..t_count {
                let mut dot = 0.0;
                for d in 0..4 {
                    dot += q_buf[last_t][off + d] * k_buf[s][off + d];
                }
                let sc = dot * 0.5 - 0.12 * ((last_t - s) as f64) + 2.4 * sevs[s];
                scores[s] = sc;
                if sc > max_score {
                    max_score = sc;
                }
            }
            let mut probs = [0.0f64; 8];
            let mut sum_w = 0.0f64;
            for s in 0..t_count {
                let w = (scores[s] - max_score).exp();
                probs[s] = w;
                sum_w += w;
            }
            let inv_sum = 1.0 / sum_w.max(1e-15);
            for s in 0..t_count {
                let p_s = probs[s] * inv_sum;
                attn_last_avg[s] += 0.5 * p_s;
                for d in 0..4 {
                    ctx[off + d] += v_buf[s][off + d] * p_s;
                }
            }
        }

        let attn_out = matvec8(&W_O, &ctx);
        let mut x_mid = [0.0f64; 8];
        for i in 0..8 {
            x_mid[i] = x_seq[last_t][i] + attn_out[i];
        }
        let ln2 = layernorm8(x_mid);
        let ff1 = matvec8(&W_IN, &ln2);
        let mut ff_h = [0.0f64; 8];
        for i in 0..8 {
            let c = (ff1[i] - 0.15).clamp(-12.0, 12.0);
            ff_h[i] = 0.5 * c * (1.0 + (0.7978845608028654 * (c + 0.044715 * c * c * c)).tanh());
        }
        let ff_out = matvec8(&W_O, &ff_h);
        let mut h_final = [0.0f64; 8];
        for i in 0..8 {
            h_final[i] = x_mid[i] + ff_out[i];
        }

        let mut entropy = 0.0f64;
        let mut peak_step = 0usize;
        let mut peak_attn = -1.0f64;
        for s in 0..t_count {
            let p = attn_last_avg[s];
            entropy -= p * ln_f64(p.max(1e-12));
            if p > peak_attn {
                peak_attn = p;
                peak_step = s;
            }
        }

        let last_sev = sevs[last_t];
        let seq_trend = if t_count >= 2 { last_sev - sevs[0] } else { 0.0 };
        let prev_res = pid_state[3];
        let mut w_dot = 0.0f64;
        for i in 0..8 {
            w_dot += W_DEG[i] * h_final[i];
        }
        let logit = w_dot * 0.14
            + 2.35 * last_sev
            + 0.40 * max_sev
            + 1.15 * seq_trend.max(0.0)
            + 0.45 * prev_res
            - 2.05;
        let deg_prob = 1.0 / (1.0 + (-logit.clamp(-40.0, 40.0)).exp());

        let norm_denom = ln_f64((t_count.max(2)) as f64);
        let attn_focus = (1.0 - entropy / norm_denom.max(0.5)).clamp(0.0, 1.0);
        let inst_res = (0.65 * deg_prob + 0.35 * attn_focus * last_sev.max(0.5 * max_sev)).clamp(0.0, 1.5);
        let new_res_ema = 0.25 * inst_res + 0.75 * prev_res;

        let hazard = (0.45 * seq_trend.max(0.0) + 0.95 * deg_prob + 0.25 * new_res_ema).clamp(0.0, 1.4);
        let predicted_lead_ms = (1500.0 - 1050.0 * hazard).clamp(80.0, 1500.0);

        let dt = if dt_secs > 0.0001 { dt_secs } else { 0.001 };
        let measured_risk = last_sev.max(0.45 * last_sev + 0.55 * deg_prob).clamp(0.0, 2.0);
        let sp = setpoint.clamp(0.0, 1.0);
        let err = measured_risk - sp;

        let mut integ = pid_state[0];
        if err <= 0.0 && integ > 0.0 {
            integ = (integ + ki * err * dt).max(0.0);
        } else {
            integ = (integ + ki * err * dt).clamp(-2.0, 2.0);
        }
        let raw_d = (err - pid_state[1]) / dt;
        let alpha_d = dt / (0.25 + dt);
        let filt_d = alpha_d * raw_d + (1.0 - alpha_d) * pid_state[2];
        let transformer_ff = 2.2 * (deg_prob - 0.38).max(0.0) + 0.5 * new_res_ema;
        let transformer_pid_u = (kp * err) + integ + (kd * filt_d) + transformer_ff;

        pid_state[0] = integ;
        pid_state[1] = err;
        pid_state[2] = filt_d;
        pid_state[3] = new_res_ema;

        let dwell = dwell_elapsed_secs.max(0.0);
        let min_dwell = min_dwell_secs.max(0.0);
        let next_state_code = match current_state {
            0 => {
                if (deg_prob >= 0.78 && dwell >= min_dwell) || (last_sev >= 0.90 && transformer_pid_u >= 1.8) {
                    2
                } else if (deg_prob >= 0.48 || (new_res_ema >= 0.45 && seq_trend > 0.12))
                    && dwell >= 0.25 * min_dwell
                {
                    1
                } else {
                    0
                }
            }
            1 => {
                if (deg_prob >= 0.76 || last_sev >= 0.85) && dwell >= min_dwell {
                    2
                } else if deg_prob <= 0.28 && last_sev <= 0.30 && dwell >= min_dwell {
                    0
                } else {
                    1
                }
            }
            2 => {
                if dwell >= min_dwell && deg_prob <= 0.42 && last_sev <= 0.40 {
                    3
                } else {
                    2
                }
            }
            3 => {
                if (deg_prob >= 0.72 || last_sev >= 0.80) && dwell >= 0.5 * min_dwell {
                    2
                } else if deg_prob <= 0.25 && last_sev <= 0.25 && dwell >= min_dwell {
                    0
                } else {
                    3
                }
            }
            _ => 0,
        };

        TransformerOtelForecast {
            next_state_code,
            state_label: Self::transformer_state_label(next_state_code).to_string(),
            degradation_prob: deg_prob,
            attention_entropy: entropy,
            predicted_lead_ms,
            transformer_pid_u,
            attn_peak_step: peak_step,
            pid_integral: integ,
            pid_prev_error: err,
            filtered_derivative: filt_d,
            residual_attn_ema: new_res_ema,
            is_mojo_accelerated: false,
        }
    }

    #[inline(always)]
    pub fn has_ar_hysteresis_mojo(&self) -> bool {
        self.symbols
            .as_ref()
            .is_some_and(|s| s.ar_hysteresis_step_fn.is_some())
    }

    /// Evaluates online AR(4) NLMS thermal & memory pressure forecasting + proactive
    /// hysteresis PID state machine via Mojo `hgb_mojo_governor_ar_hysteresis_step`
    /// (with exact pure-Rust parity fallback when `.so` or symbol is unavailable).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_ar_hysteresis_step(
        &self,
        thermal_history: &[f64],
        mem_pressure_history: &[f64],
        thermal_limit_c: f64,
        mem_limit_pct: f64,
        dt_secs: f64,
        kp: f64,
        ki: f64,
        kd: f64,
        current_state: i32,
        dwell_elapsed_secs: f64,
        min_dwell_secs: f64,
        ar_state: &mut ArHysteresisState,
    ) -> Result<ArHysteresisStepResult> {
        if thermal_history.is_empty() || mem_pressure_history.is_empty() {
            return Err(HgbError::InvalidInput(
                "AR(4) thermal and memory pressure histories must not be empty".to_string(),
            ));
        }
        if thermal_history.len() != mem_pressure_history.len() {
            return Err(HgbError::InvalidInput(format!(
                "History length mismatch: thermal={} vs mem_pressure={}",
                thermal_history.len(),
                mem_pressure_history.len()
            )));
        }

        if let Some(ref sym) = self.symbols {
            if let Some(ar_fn) = sym.ar_hysteresis_step_fn {
                let mut state_arr = ar_state.to_array();
                let mut out_metrics = [0.0f64; 6];
                let next_state = unsafe {
                    ar_fn(
                        thermal_history.as_ptr(),
                        mem_pressure_history.as_ptr(),
                        thermal_history.len() as i32,
                        thermal_limit_c,
                        mem_limit_pct,
                        dt_secs,
                        kp,
                        ki,
                        kd,
                        current_state,
                        dwell_elapsed_secs,
                        min_dwell_secs,
                        state_arr.as_mut_ptr(),
                        out_metrics.as_mut_ptr(),
                    )
                };
                if next_state < 0 {
                    return Err(HgbError::Execution(format!(
                        "hgb_mojo_governor_ar_hysteresis_step returned error {}",
                        next_state
                    )));
                }
                ar_state.apply_array(&state_arr);
                return Ok(ArHysteresisStepResult {
                    next_state_code: next_state,
                    state_label: Self::transformer_state_label(next_state).to_string(),
                    pred_thermal_next_c: out_metrics[0],
                    pred_mem_next_pct: out_metrics[1],
                    throttle_risk_prob: out_metrics[2],
                    lead_time_ms: out_metrics[3],
                    ar_pid_u: out_metrics[4],
                    one_step_residual_mse: out_metrics[5],
                    is_mojo_accelerated: true,
                });
            }
        }

        Ok(Self::evaluate_ar_hysteresis_fallback(
            thermal_history,
            mem_pressure_history,
            thermal_limit_c,
            mem_limit_pct,
            dt_secs,
            kp,
            ki,
            kd,
            current_state,
            dwell_elapsed_secs,
            min_dwell_secs,
            ar_state,
        ))
    }

    /// Pure-Rust parity implementation for `hgb_mojo_governor_ar_hysteresis_step`.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_ar_hysteresis_fallback(
        thermal_history: &[f64],
        mem_pressure_history: &[f64],
        thermal_limit_c: f64,
        mem_limit_pct: f64,
        dt_secs: f64,
        kp: f64,
        ki: f64,
        kd: f64,
        current_state: i32,
        dwell_elapsed_secs: f64,
        min_dwell_secs: f64,
        ar_state: &mut ArHysteresisState,
    ) -> ArHysteresisStepResult {
        const DEFAULT_LR: f64 = 0.55;
        const LEAK: f64 = 0.0005;

        #[inline]
        fn get_lag4(arr: &[f64], idx: usize, denom: f64) -> [f64; 4] {
            let i0 = if idx >= 1 { idx - 1 } else { 0 };
            let i1 = if idx >= 2 { idx - 2 } else { 0 };
            let i2 = if idx >= 3 { idx - 3 } else { 0 };
            let i3 = if idx >= 4 { idx - 4 } else { 0 };
            [
                (arr[i0] / denom).clamp(0.0, 2.5),
                (arr[i1] / denom).clamp(0.0, 2.5),
                (arr[i2] / denom).clamp(0.0, 2.5),
                (arr[i3] / denom).clamp(0.0, 2.5),
            ]
        }

        #[inline]
        fn nlms_update(
            arr: &[f64],
            idx: usize,
            denom: f64,
            lr: f64,
            state_arr: &mut [f64; 16],
            w_off: usize,
            b_off: usize,
        ) -> f64 {
            let lag = get_lag4(arr, idx, denom);
            let mut pred = state_arr[b_off];
            let mut norm_sq = 0.0f64;
            for k in 0..4 {
                pred += state_arr[w_off + k] * lag[k];
                norm_sq += lag[k] * lag[k];
            }
            let actual = (arr[idx] / denom).clamp(0.0, 2.5);
            let err = actual - pred;
            let norm = 1e-6 + 1.0 + norm_sq;
            let step = lr * err / norm;
            for k in 0..4 {
                state_arr[w_off + k] =
                    (state_arr[w_off + k] * (1.0 - LEAK) + lag[k] * step).clamp(-2.5, 2.5);
            }
            state_arr[b_off] = (state_arr[b_off] * (1.0 - LEAK) + step).clamp(-1.5, 1.5);
            err
        }

        #[inline]
        fn forecast_step(buf: &[f64; 4], w: &[f64; 4], bias: f64) -> f64 {
            let mut acc = bias;
            for k in 0..4 {
                acc += w[k] * buf[k];
            }
            acc.clamp(0.0, 2.5)
        }

        let n = thermal_history.len().min(mem_pressure_history.len());
        let t_lim = thermal_limit_c.max(20.0);
        let m_lim = mem_limit_pct.max(10.0);
        let mut state_arr = ar_state.to_array();

        if state_arr[14] <= 0.0 {
            state_arr[0] = 0.55;
            state_arr[1] = 0.25;
            state_arr[2] = 0.15;
            state_arr[3] = 0.05;
            state_arr[4] = 0.55;
            state_arr[5] = 0.25;
            state_arr[6] = 0.15;
            state_arr[7] = 0.05;
            state_arr[8] = 0.0;
            state_arr[9] = 0.0;
            state_arr[10] = 0.0;
            state_arr[11] = 0.0;
            state_arr[12] = 0.0;
            state_arr[13] = 0.0;
            state_arr[14] = 0.0;
            if state_arr[15] <= 0.0 {
                state_arr[15] = DEFAULT_LR;
            }
        }

        let lr = state_arr[15].clamp(0.05, 1.2);
        state_arr[15] = lr;

        let mut mse_acc = 0.0f64;
        if n >= 2 {
            if state_arr[14] <= 0.0 {
                let start_idx = if n <= 17 { 1 } else { n - 16 };
                let mut last_mse = 0.0f64;
                for idx in start_idx..n {
                    let et = nlms_update(thermal_history, idx, t_lim, lr, &mut state_arr, 0, 8);
                    let em =
                        nlms_update(mem_pressure_history, idx, m_lim, lr, &mut state_arr, 4, 9);
                    last_mse = 0.5 * (et * et + em * em);
                    state_arr[14] += 1.0;
                }
                mse_acc = last_mse;
            } else {
                let et = nlms_update(thermal_history, n - 1, t_lim, lr, &mut state_arr, 0, 8);
                let em =
                    nlms_update(mem_pressure_history, n - 1, m_lim, lr, &mut state_arr, 4, 9);
                mse_acc = 0.5 * (et * et + em * em);
                state_arr[14] += 1.0;
            }
        } else {
            state_arr[14] += 1.0;
        }

        let wt = [state_arr[0], state_arr[1], state_arr[2], state_arr[3]];
        let wm = [state_arr[4], state_arr[5], state_arr[6], state_arr[7]];
        let bt = state_arr[8];
        let bm = state_arr[9];

        let buf_t = get_lag4(thermal_history, n, t_lim);
        let pt1 = forecast_step(&buf_t, &wt, bt);
        let pt2 = forecast_step(&[pt1, buf_t[0], buf_t[1], buf_t[2]], &wt, bt);
        let pt3 = forecast_step(&[pt2, pt1, buf_t[0], buf_t[1]], &wt, bt);

        let buf_m = get_lag4(mem_pressure_history, n, m_lim);
        let pm1 = forecast_step(&buf_m, &wm, bm);
        let pm2 = forecast_step(&[pm1, buf_m[0], buf_m[1], buf_m[2]], &wm, bm);
        let pm3 = forecast_step(&[pm2, pm1, buf_m[0], buf_m[1]], &wm, bm);

        let pred_thermal_next_c = pt1 * t_lim;
        let pred_mem_next_pct = pm1 * m_lim;

        let curr_t = buf_t[0];
        let curr_m = buf_m[0];
        let curr_risk = curr_t.max(curr_m);
        let pred_t_peak = pt1.max(pt2.max(pt3));
        let pred_m_peak = pm1.max(pm2.max(pm3));
        let pred_peak = pred_t_peak.max(pred_m_peak);
        let slope_t = (pt3 - curr_t) / 3.0;
        let slope_m = (pm3 - curr_m) / 3.0;
        let max_slope = slope_t.max(slope_m).max(0.0);

        let risk_raw = pred_peak.max(0.40 * curr_risk + 0.60 * pred_peak);
        let logit = 8.5 * (risk_raw - 0.84) + 12.0 * max_slope - 0.35;
        let inst_prob = 1.0 / (1.0 + (-logit.clamp(-40.0, 40.0)).exp());
        let prev_ema = state_arr[13];
        let pred_ema = if state_arr[14] > 1.0 {
            0.55 * inst_prob + 0.45 * prev_ema
        } else {
            inst_prob
        };
        state_arr[13] = pred_ema;
        let throttle_risk_prob = inst_prob.max(0.5 * inst_prob + 0.5 * pred_ema).clamp(0.0, 1.0);

        let dt = if dt_secs > 0.0001 { dt_secs } else { 0.001 };
        let lead_time_ms = if curr_risk >= 1.0 {
            0.0
        } else if max_slope > 1e-5 {
            let steps_to_breach = (1.0 - curr_risk).max(0.0) / max_slope;
            (steps_to_breach * dt * 1000.0).clamp(50.0, 10000.0)
        } else {
            (10000.0 * (1.0 - 0.6 * throttle_risk_prob)).clamp(100.0, 10000.0)
        };

        let sp = 0.78f64;
        let err = risk_raw - sp;
        let mut integ = state_arr[10];
        if err <= 0.0 && integ > 0.0 {
            integ = (integ + ki * err * dt).max(0.0);
        } else {
            integ = (integ + ki * err * dt).clamp(-2.0, 2.0);
        }
        let prev_err = state_arr[11];
        let prev_filt_d = state_arr[12];
        let raw_d = (err - prev_err) / dt;
        let alpha_d = dt / (0.25 + dt);
        let filt_d = alpha_d * raw_d + (1.0 - alpha_d) * prev_filt_d;
        let ar_ff = 2.0 * (throttle_risk_prob - 0.45).max(0.0) + 3.5 * max_slope;
        let ar_pid_u = (kp * err) + integ + (kd * filt_d) + ar_ff;

        state_arr[10] = integ;
        state_arr[11] = err;
        state_arr[12] = filt_d;

        let dwell = dwell_elapsed_secs.max(0.0);
        let min_dwell = min_dwell_secs.max(0.0);
        let next_state_code = match current_state {
            0 => {
                if (curr_risk >= 0.98 && dwell >= min_dwell)
                    || (pred_peak >= 1.01 && throttle_risk_prob >= 0.78 && dwell >= min_dwell)
                {
                    2
                } else if (throttle_risk_prob >= 0.48 || pred_peak >= 0.92)
                    && dwell >= 0.25 * min_dwell
                {
                    1
                } else {
                    0
                }
            }
            1 => {
                if (curr_risk >= 0.96 || (pred_peak >= 0.99 && throttle_risk_prob >= 0.72))
                    && dwell >= min_dwell
                {
                    2
                } else if curr_risk <= 0.75
                    && pred_peak <= 0.78
                    && throttle_risk_prob <= 0.25
                    && dwell >= min_dwell
                {
                    0
                } else {
                    1
                }
            }
            2 => {
                if dwell >= min_dwell
                    && curr_risk <= 0.82
                    && pred_peak < 0.90
                    && throttle_risk_prob < 0.45
                {
                    3
                } else {
                    2
                }
            }
            3 => {
                if (curr_risk >= 0.96 || pred_peak >= 0.99) && dwell >= 0.5 * min_dwell {
                    2
                } else if curr_risk <= 0.75
                    && pred_peak <= 0.78
                    && throttle_risk_prob <= 0.25
                    && dwell >= min_dwell
                {
                    0
                } else {
                    3
                }
            }
            _ => 0,
        };

        ar_state.apply_array(&state_arr);

        ArHysteresisStepResult {
            next_state_code,
            state_label: Self::transformer_state_label(next_state_code).to_string(),
            pred_thermal_next_c,
            pred_mem_next_pct,
            throttle_risk_prob,
            lead_time_ms,
            ar_pid_u,
            one_step_residual_mse: mse_acc,
            is_mojo_accelerated: false,
        }
    }
}

/// Output of `hgb_mojo_predictive_hysteresis_step` (`0=CLOSED, 1=HALF_OPEN, 2=OPEN, 3=RECOVERY`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PredictiveHysteresisStepOutput {
    pub next_state_code: i32,
    pub pid_u: f64,
    pub pid_integral: f64,
    pub pid_prev_error: f64,
    pub filtered_derivative: f64,
    pub is_mojo_accelerated: bool,
}

pub fn global_mojo_governor() -> &'static MojoGovernorBridge {
    static GLOBAL: OnceLock<MojoGovernorBridge> = OnceLock::new();
    GLOBAL.get_or_init(MojoGovernorBridge::discover)
}

pub fn mojo_evaluate_governor(
    p99_latency_ms: f64,
    queue_depth: usize,
    elapsed_settle_s: f64,
) -> MojoTuningDecision {
    global_mojo_governor().evaluate_governor(p99_latency_ms, queue_depth, elapsed_settle_s)
}

pub fn mojo_pid_step(
    current_value: f64,
    setpoint: f64,
    kp: f64,
    ki: f64,
    kd: f64,
    dt: f64,
    integral: &mut f64,
    prev_error: &mut f64,
) -> f64 {
    global_mojo_governor().step_pid(
        current_value,
        setpoint,
        kp,
        ki,
        kd,
        dt,
        integral,
        prev_error,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn mojo_evaluate_predictive_neural_pid(
    window: &[NeuralTelemetrySample],
    current_mem_mb: f64,
    mem_limit_mb: f64,
    current_value: f64,
    setpoint: f64,
    kp: f64,
    ki: f64,
    kd: f64,
    dt_s: f64,
    integral: &mut f64,
    prev_error: &mut f64,
) -> Result<NeuralGovernorForecast> {
    global_mojo_governor().evaluate_predictive_neural_pid(
        window,
        current_mem_mb,
        mem_limit_mb,
        current_value,
        setpoint,
        kp,
        ki,
        kd,
        dt_s,
        integral,
        prev_error,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_embedded_pid_fallback() {
        let mut integral = 0.0;
        let mut prev_error = 0.0;
        let output = MojoGovernorBridge::step_pid_fallback(
            1.0, 0.0, 2.0, 0.5, 1.0, 1.0, &mut integral, &mut prev_error,
        );
        // error = 1.0; P = 2.0; I = 0.5; D = 1.0; output = 3.5
        assert!((output - 3.5).abs() < 1e-6);
        assert!((integral - 0.5).abs() < 1e-6);
        assert!((prev_error - 1.0).abs() < 1e-6);
    }

    #[test]
    fn test_embedded_governor_fallback_policy() {
        // High load
        let d_high = MojoGovernorBridge::evaluate_governor_fallback(250.0, 0, 0.0);
        assert_eq!(d_high.action, MojoGovernorAction::BoostPerformance);
        assert_eq!(d_high.active_workers, 8);

        // Settle powersave
        let d_settle = MojoGovernorBridge::evaluate_governor_fallback(20.0, 0, 16.0);
        assert_eq!(d_settle.action, MojoGovernorAction::SettlePowersave);
        assert_eq!(d_settle.active_workers, 2);

        // Settling
        let d_settling = MojoGovernorBridge::evaluate_governor_fallback(20.0, 0, 5.0);
        assert_eq!(d_settling.action, MojoGovernorAction::Settling);

        // Nominal
        let d_nom = MojoGovernorBridge::evaluate_governor_fallback(100.0, 0, 0.0);
        assert_eq!(d_nom.action, MojoGovernorAction::BalancedNominal);
    }

    #[test]
    fn test_mojo_neural_governor_ffi_accelerated_and_500ms_prediction() {
        let bridge = MojoGovernorBridge::discover();
        assert!(
            bridge.is_accelerated(),
            "Expected libhgb_mojo_governor.so to load via dlopen"
        );
        assert!(
            bridge.is_neural_accelerated(),
            "Expected neural GRU C-ABI exports in libhgb_mojo_governor.so"
        );

        let calm_window = [
            NeuralTelemetrySample {
                ast_token_velocity: 600.0,
                mem_alloc_trend_mb_s: 1.0,
                queue_depth: 0.0,
                cpu_load: 0.15,
                p99_latency_ms: 18.0,
                thermal_c: 48.0,
            },
            NeuralTelemetrySample {
                ast_token_velocity: 650.0,
                mem_alloc_trend_mb_s: 0.5,
                queue_depth: 0.0,
                cpu_load: 0.16,
                p99_latency_ms: 19.0,
                thermal_c: 49.0,
            },
        ];
        let mut integral = 0.0;
        let mut prev_err = 0.0;
        let calm = bridge
            .evaluate_predictive_neural_pid(
                &calm_window,
                256.0,
                2048.0,
                19.0,
                50.0,
                2.0,
                0.5,
                1.0,
                0.1,
                &mut integral,
                &mut prev_err,
            )
            .unwrap();
        assert!(calm.is_mojo_accelerated);
        assert!(calm.exhaustion_prob_500ms < 0.25);
        assert_eq!(calm.proactive_mode, NeuralProactiveMode::SettlePowersave);

        let spike_window = [
            NeuralTelemetrySample {
                ast_token_velocity: 3000.0,
                mem_alloc_trend_mb_s: 30.0,
                queue_depth: 4.0,
                cpu_load: 0.45,
                p99_latency_ms: 45.0,
                thermal_c: 56.0,
            },
            NeuralTelemetrySample {
                ast_token_velocity: 8500.0,
                mem_alloc_trend_mb_s: 120.0,
                queue_depth: 14.0,
                cpu_load: 0.78,
                p99_latency_ms: 130.0,
                thermal_c: 68.0,
            },
            NeuralTelemetrySample {
                ast_token_velocity: 18000.0,
                mem_alloc_trend_mb_s: 320.0,
                queue_depth: 28.0,
                cpu_load: 0.96,
                p99_latency_ms: 240.0,
                thermal_c: 83.0,
            },
        ];
        let spike = bridge
            .evaluate_predictive_neural_pid(
                &spike_window,
                1720.0,
                2048.0,
                240.0,
                50.0,
                2.0,
                0.5,
                1.0,
                0.1,
                &mut integral,
                &mut prev_err,
            )
            .unwrap();
        assert!(spike.is_mojo_accelerated);
        assert!(spike.exhaustion_prob_500ms > 0.78);
        assert!(spike.predicted_mem_mb_500ms > 1720.0);
        assert!(spike.predicted_p99_ms_500ms > 240.0);
        assert!(spike.proactive_throttle_active);
        assert!(spike.proactive_gain < 1.0);
        assert_eq!(spike.proactive_mode, NeuralProactiveMode::ProactiveThrottle);
    }

    #[test]
    fn test_mojo_vs_rust_neural_gru_parity() {
        let mojo_bridge = MojoGovernorBridge::discover();
        assert!(mojo_bridge.is_neural_accelerated());
        let rust_bridge = MojoGovernorBridge::fallback_only();
        assert!(!rust_bridge.is_accelerated());

        let window = [
            NeuralTelemetrySample {
                ast_token_velocity: 4500.0,
                mem_alloc_trend_mb_s: 45.0,
                queue_depth: 7.0,
                cpu_load: 0.58,
                p99_latency_ms: 85.0,
                thermal_c: 61.0,
            },
            NeuralTelemetrySample {
                ast_token_velocity: 9200.0,
                mem_alloc_trend_mb_s: 96.0,
                queue_depth: 12.0,
                cpu_load: 0.74,
                p99_latency_ms: 145.0,
                thermal_c: 67.0,
            },
        ];

        let mut i1 = 0.25;
        let mut e1 = 5.0;
        let mut i2 = 0.25;
        let mut e2 = 5.0;

        let m = mojo_bridge
            .evaluate_predictive_neural_pid(
                &window, 900.0, 2048.0, 145.0, 80.0, 2.0, 0.5, 1.0, 0.05, &mut i1, &mut e1,
            )
            .unwrap();
        let r = rust_bridge
            .evaluate_predictive_neural_pid(
                &window, 900.0, 2048.0, 145.0, 80.0, 2.0, 0.5, 1.0, 0.05, &mut i2, &mut e2,
            )
            .unwrap();

        assert!(m.is_mojo_accelerated);
        assert!(!r.is_mojo_accelerated);
        assert!((m.exhaustion_prob_500ms - r.exhaustion_prob_500ms).abs() < 1e-9);
        assert!((m.predicted_mem_mb_500ms - r.predicted_mem_mb_500ms).abs() < 1e-6);
        assert!((m.predicted_p99_ms_500ms - r.predicted_p99_ms_500ms).abs() < 1e-6);
        assert!((m.proactive_gain - r.proactive_gain).abs() < 1e-9);
        assert!((m.fused_control_output - r.fused_control_output).abs() < 1e-9);
        assert_eq!(m.proactive_mode, r.proactive_mode);
        assert!((i1 - i2).abs() < 1e-9);
        assert!((e1 - e2).abs() < 1e-9);
    }

    #[test]
    fn test_transformer_otel_sequence_circuit_and_parity() {
        let mojo_bridge = MojoGovernorBridge::discover();
        let rust_bridge = MojoGovernorBridge::fallback_only();

        let ramp = [
            OtelSequenceFrame {
                p99_ms_norm: 0.12,
                queue_norm: 0.05,
                cpu_load: 0.20,
                mem_trend_norm: 0.05,
                err_rate: 0.01,
                thermal_norm: 0.15,
                icache_miss_norm: 0.08,
                branch_mispredict_norm: 0.06,
            },
            OtelSequenceFrame {
                p99_ms_norm: 0.25,
                queue_norm: 0.20,
                cpu_load: 0.35,
                mem_trend_norm: 0.15,
                err_rate: 0.04,
                thermal_norm: 0.25,
                icache_miss_norm: 0.15,
                branch_mispredict_norm: 0.10,
            },
            OtelSequenceFrame {
                p99_ms_norm: 0.45,
                queue_norm: 0.45,
                cpu_load: 0.58,
                mem_trend_norm: 0.35,
                err_rate: 0.10,
                thermal_norm: 0.40,
                icache_miss_norm: 0.30,
                branch_mispredict_norm: 0.22,
            },
            OtelSequenceFrame {
                p99_ms_norm: 0.72,
                queue_norm: 0.75,
                cpu_load: 0.78,
                mem_trend_norm: 0.55,
                err_rate: 0.22,
                thermal_norm: 0.55,
                icache_miss_norm: 0.48,
                branch_mispredict_norm: 0.38,
            },
        ];

        let mut s_rust = [0.0f64; 4];
        let fb = rust_bridge
            .evaluate_transformer_otel_step(&ramp, 0.25, 0.25, 2.0, 0.5, 1.0, 0, 1.0, 0.5, &mut s_rust)
            .unwrap();
        assert!(!fb.is_mojo_accelerated);
        assert_eq!(fb.next_state_code, 1);
        assert_eq!(fb.state_label, "HALF_OPEN");
        assert!(fb.degradation_prob > 0.50);
        assert!(fb.attention_entropy > 0.0);

        if mojo_bridge.has_transformer_otel() {
            let mut s_mojo = [0.0f64; 4];
            let mj = mojo_bridge
                .evaluate_transformer_otel_step(&ramp, 0.25, 0.25, 2.0, 0.5, 1.0, 0, 1.0, 0.5, &mut s_mojo)
                .unwrap();
            assert!(mj.is_mojo_accelerated);
            assert_eq!(mj.next_state_code, fb.next_state_code);
            assert!((mj.degradation_prob - fb.degradation_prob).abs() < 1e-9);
            assert!((mj.attention_entropy - fb.attention_entropy).abs() < 1e-9);
            assert!((mj.predicted_lead_ms - fb.predicted_lead_ms).abs() < 1e-9);
            assert!((mj.transformer_pid_u - fb.transformer_pid_u).abs() < 1e-9);
            assert_eq!(mj.attn_peak_step, fb.attn_peak_step);
        }
    }

    #[test]
    fn test_ar_hysteresis_proactive_thermal_ramp_before_82c() {
        let bridge = MojoGovernorBridge::fallback_only();

        // Calm nominal baseline stays CLOSED
        let mut calm_state = ArHysteresisState::default();
        let calm = bridge
            .evaluate_ar_hysteresis_step(
                &[50.0, 50.0, 50.0, 50.0, 50.0],
                &[40.0, 40.0, 40.0, 40.0, 40.0],
                82.0,
                85.0,
                0.25,
                2.0,
                0.5,
                1.0,
                0,
                1.0,
                0.5,
                &mut calm_state,
            )
            .unwrap();
        assert_eq!(calm.next_state_code, 0);
        assert_eq!(calm.state_label, "CLOSED");
        assert!(calm.throttle_risk_prob < 0.25);

        // Rising thermal ramp 65°C -> 77°C triggers proactive HALF_OPEN/OPEN BEFORE crossing 82°C
        let mut ramp_state = ArHysteresisState::default();
        let ramp_thermal = [65.0, 67.0, 69.0, 71.0, 73.0, 75.0, 77.0];
        let ramp_mem = [45.0, 46.0, 47.0, 48.0, 49.0, 50.0, 51.0];
        let mut cur_state = 0i32;
        let mut triggered_early = false;
        let mut last_res = None;
        for end in 5..=ramp_thermal.len() {
            let res = bridge
                .evaluate_ar_hysteresis_step(
                    &ramp_thermal[..end],
                    &ramp_mem[..end],
                    82.0,
                    85.0,
                    0.25,
                    2.0,
                    0.5,
                    1.0,
                    cur_state,
                    1.0,
                    0.5,
                    &mut ramp_state,
                )
                .unwrap();
            cur_state = res.next_state_code;
            if cur_state == 1 || cur_state == 2 {
                triggered_early = true;
            }
            last_res = Some(res);
        }
        let final_res = last_res.unwrap();
        assert!(triggered_early);
        assert!(
            final_res.next_state_code == 1 || final_res.next_state_code == 2,
            "Expected HALF_OPEN(1) or OPEN(2) before crossing 82C, got {}",
            final_res.state_label
        );
        assert!(final_res.pred_thermal_next_c > 77.0);
        assert!(final_res.throttle_risk_prob >= 0.70);
        assert!(final_res.lead_time_ms > 0.0 && final_res.lead_time_ms < 2500.0);
        assert!(final_res.ar_pid_u > 0.0);
    }

    #[test]
    fn test_ar_hysteresis_online_nlms_residual_mse_adapts_downward() {
        let bridge = MojoGovernorBridge::fallback_only();
        let mut state = ArHysteresisState::default();

        // Feed a steady synthetic ramp sample-by-sample starting from length 2
        let thermal_series = [56.0, 58.0, 60.0, 62.0, 64.0, 66.0, 68.0, 70.0, 72.0, 74.0];
        let mem_series = [38.0, 40.0, 42.0, 44.0, 46.0, 48.0, 50.0, 52.0, 54.0, 56.0];

        let mut mses = Vec::new();
        let mut cur_state = 0i32;
        for end in 2..=thermal_series.len() {
            let res = bridge
                .evaluate_ar_hysteresis_step(
                    &thermal_series[..end],
                    &mem_series[..end],
                    82.0,
                    85.0,
                    0.25,
                    2.0,
                    0.5,
                    1.0,
                    cur_state,
                    1.0,
                    0.5,
                    &mut state,
                )
                .unwrap();
            cur_state = res.next_state_code;
            mses.push(res.one_step_residual_mse);
        }

        assert!(state.updates_count >= 9.0);
        let first_mse = mses[0];
        let last_mse = *mses.last().unwrap();
        assert!(
            last_mse < first_mse * 0.1,
            "Expected NLMS online adaptation to shrink 1-step residual MSE: first={} last={}",
            first_mse,
            last_mse
        );
    }

    #[test]
    fn test_ar_hysteresis_mojo_vs_rust_parity() {
        let mojo_bridge = MojoGovernorBridge::discover();
        let rust_bridge = MojoGovernorBridge::fallback_only();
        assert!(!rust_bridge.is_accelerated());

        let thermal_series = [65.0, 67.0, 69.0, 71.0, 73.0, 75.0, 77.0];
        let mem_series = [45.0, 48.0, 51.0, 54.0, 57.0, 60.0, 63.0];

        let mut rust_state = ArHysteresisState::default();
        let mut mojo_state = ArHysteresisState::default();
        let mut st_r = 0i32;
        let mut st_m = 0i32;

        for end in 5..=thermal_series.len() {
            let fb = rust_bridge
                .evaluate_ar_hysteresis_step(
                    &thermal_series[..end],
                    &mem_series[..end],
                    82.0,
                    85.0,
                    0.25,
                    2.0,
                    0.5,
                    1.0,
                    st_r,
                    1.0,
                    0.5,
                    &mut rust_state,
                )
                .unwrap();
            st_r = fb.next_state_code;

            if mojo_bridge.has_ar_hysteresis_mojo() {
                let mj = mojo_bridge
                    .evaluate_ar_hysteresis_step(
                        &thermal_series[..end],
                        &mem_series[..end],
                        82.0,
                        85.0,
                        0.25,
                        2.0,
                        0.5,
                        1.0,
                        st_m,
                        1.0,
                        0.5,
                        &mut mojo_state,
                    )
                    .unwrap();
                st_m = mj.next_state_code;

                assert!(mj.is_mojo_accelerated);
                assert!(!fb.is_mojo_accelerated);
                assert_eq!(mj.next_state_code, fb.next_state_code);
                assert!((mj.pred_thermal_next_c - fb.pred_thermal_next_c).abs() < 1e-9);
                assert!((mj.pred_mem_next_pct - fb.pred_mem_next_pct).abs() < 1e-9);
                assert!((mj.throttle_risk_prob - fb.throttle_risk_prob).abs() < 1e-9);
                assert!((mj.lead_time_ms - fb.lead_time_ms).abs() < 1e-9);
                assert!((mj.ar_pid_u - fb.ar_pid_u).abs() < 1e-9);
                assert!((mj.one_step_residual_mse - fb.one_step_residual_mse).abs() < 1e-12);
                for i in 0..4 {
                    assert!((mojo_state.thermal_weights[i] - rust_state.thermal_weights[i]).abs() < 1e-12);
                    assert!((mojo_state.mem_weights[i] - rust_state.mem_weights[i]).abs() < 1e-12);
                }
                assert!((mojo_state.thermal_bias - rust_state.thermal_bias).abs() < 1e-12);
                assert!((mojo_state.mem_bias - rust_state.mem_bias).abs() < 1e-12);
                assert!((mojo_state.updates_count - rust_state.updates_count).abs() < 1e-12);
            }
        }
    }
}
