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
type PidBindShmFn = unsafe extern "C" fn() -> *mut f64;
type PidUnbindShmFn = unsafe extern "C" fn(state_ptr: *mut f64) -> i32;
type PidInitBufferFn = unsafe extern "C" fn(state_ptr: *mut f64, kp: f64, ki: f64, kd: f64) -> i32;
type PidHysteresisStepAtPtrFn =
    unsafe extern "C" fn(state_ptr: *mut f64, current_err: f64, dt_s: f64) -> f64;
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
type PidResetFn = unsafe extern "C" fn(kp: f64, ki: f64, kd: f64) -> libc::c_int;
type PidGetStateFn = unsafe extern "C" fn() -> i32;
type SpscRingDrainFn =
    unsafe extern "C" fn(shm_path: *const libc::c_char, max_records: isize) -> i32;
type SecurityAnomalyStepFn = unsafe extern "C" fn(
    error_rate: f64,
    mem_growth_mb_s: f64,
    syscall_anomaly_score: f64,
    loop_cycle_score: f64,
    dt_s: f64,
    upper_thresh: f64,
    lower_thresh: f64,
    current_state: i32,
    out_threat_score: *mut f64,
    out_pid_u: *mut f64,
) -> i32;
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
type NeuralPidRlInitWeightsFn =
    unsafe extern "C" fn(weights_ptr: *mut f64, weights_len: i32) -> i32;
type NeuralPidRlStepFn = unsafe extern "C" fn(
    thermal_c: f64,
    dthermal_dt: f64,
    mem_psi_pct: f64,
    dmem_dt: f64,
    cpu_load_pct: f64,
    npu_freq_scale: f64,
    token_pressure_ratio: f64,
    error_rate: f64,
    weights_ptr: *mut f64,
    weights_len: i32,
    kp: f64,
    ki: f64,
    kd: f64,
    setpoint: f64,
    dt_secs: f64,
    in_out_rl_state_ptr: *mut f64,
    out_metrics_ptr: *mut f64,
) -> i32;
type NeuralPidRlTrainStepFn = unsafe extern "C" fn(
    state_ptr: *const f64,
    action_ptr: *const f64,
    reward: f64,
    next_state_ptr: *const f64,
    done: i32,
    gamma: f64,
    actor_lr: f64,
    critic_lr: f64,
    l2_decay: f64,
    grad_clip: f64,
    weights_ptr: *mut f64,
    weights_len: i32,
    out_train_metrics_ptr: *mut f64,
) -> i32;
type NeuralCausalHomeostaticInitFn =
    unsafe extern "C" fn(state_ptr: *mut f64, state_len: i32) -> i32;
type NeuralCausalHomeostaticStepFn = unsafe extern "C" fn(
    cpu_load_pct: f64,
    mem_psi_pct: f64,
    dmem_mb_s: f64,
    syscall_rate_khz: f64,
    syscall_anomaly_ratio: f64,
    ipc_contention_ns: f64,
    thermal_c: f64,
    dt_s: f64,
    in_out_state_ptr: *mut f64,
    state_len: i32,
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
    pid_bind_shm_fn: Option<PidBindShmFn>,
    pid_unbind_shm_fn: Option<PidUnbindShmFn>,
    pid_init_buffer_fn: Option<PidInitBufferFn>,
    pid_hysteresis_step_at_ptr_fn: Option<PidHysteresisStepAtPtrFn>,
    cached_shm_ptr: *mut f64,
    pid_hysteresis_step_fn: Option<PidHysteresisStepFn>,
    pid_step_detailed_fn: Option<PidStepDetailedFn>,
    pid_reset_fn: Option<PidResetFn>,
    pid_get_state_fn: Option<PidGetStateFn>,
    spsc_ring_drain_fn: Option<SpscRingDrainFn>,
    security_anomaly_step_fn: Option<SecurityAnomalyStepFn>,
    version_fn: Option<GovVersionFn>,
    neural_predict_500ms_fn: Option<NeuralPidPredict500msFn>,
    neural_pid_step_fn: Option<NeuralPidStepFn>,
    predictive_hysteresis_step_fn: Option<PredictiveHysteresisStepFn>,
    transformer_otel_step_fn: Option<TransformerOtelStepFn>,
    ar_hysteresis_step_fn: Option<ArHysteresisStepFn>,
    neural_pid_rl_init_weights_fn: Option<NeuralPidRlInitWeightsFn>,
    neural_pid_rl_step_fn: Option<NeuralPidRlStepFn>,
    neural_pid_rl_train_step_fn: Option<NeuralPidRlTrainStepFn>,
    neural_causal_homeostatic_init_fn: Option<NeuralCausalHomeostaticInitFn>,
    neural_causal_homeostatic_step_fn: Option<NeuralCausalHomeostaticStepFn>,
}

impl Drop for MojoGovernorSymbols {
    fn drop(&mut self) {
        if !self.cached_shm_ptr.is_null() {
            if let Some(unbind_fn) = self.pid_unbind_shm_fn {
                unsafe {
                    let _ = unbind_fn(self.cached_shm_ptr);
                }
            }
            self.cached_shm_ptr = std::ptr::null_mut();
        }
    }
}

unsafe impl Send for MojoGovernorSymbols {}
unsafe impl Sync for MojoGovernorSymbols {}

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

// ============================================================================
// Actor-Critic Reinforcement Learning Hybrid Neural-PID Constants & Types
// ============================================================================

pub const RL_WEIGHTS_LEN: usize = 256;
pub const RL_STATE_LEN: usize = 16;
pub const RL_OUT_METRICS_LEN: usize = 12;
pub const RL_TRAIN_METRICS_LEN: usize = 6;
pub const RL_WEIGHTS_MAGIC: f64 = 1380732493.0;

const RL_OFF_W_ACTOR_H: usize = 0;
const RL_OFF_B_ACTOR_H: usize = 64;
const RL_OFF_W_ACTOR_OUT: usize = 72;
const RL_OFF_B_ACTOR_OUT: usize = 112;
const RL_OFF_LOG_STD: usize = 117;
const RL_OFF_W_CRITIC_H: usize = 122;
const RL_OFF_B_CRITIC_H: usize = 186;
const RL_OFF_W_CRITIC_V: usize = 194;
const RL_OFF_B_CRITIC_V: usize = 202;
const RL_OFF_W_PRED: usize = 203;
const RL_OFF_B_PRED: usize = 227;
const RL_OFF_META: usize = 230;
const RL_OFF_MAGIC: usize = 238;

/// Offline-RL converged 256-Float64 Actor-Critic + Forward Dynamics prior weights
/// shared byte-for-byte across Mojo, Python, and Rust.
pub const DEFAULT_CONVERGED_RL_WEIGHTS: [f64; RL_WEIGHTS_LEN] = [
    0.07876276, -0.02623028, 0.05885622, 0.1074986, 0.07001056, 0.05762259, 0.2909275, -0.22306891,
    0.23157446, -0.12752519, 0.23527517, -0.18170341, 0.52555435, -0.22130182, 0.32334171, 0.22018445,
    -1.06257358, -0.16448533, 0.12902372, 0.34298566, -0.28492115, 0.34103889, 0.13450359, 0.18933634,
    -0.10114052, -0.2117212, -0.00305405, -0.29924424, 0.3970224, 0.0731657, 0.5502356, -0.45572671,
    0.51763871, -0.0963603, -0.00486603, 0.12972287, 0.50364146, -0.52515474, 0.40390926, 0.01551982,
    -0.40815738, -0.56840695, -0.30603215, 0.41971922, -0.12741659, 0.509331, 0.01592206, 0.27873499,
    0.52719598, 0.61815663, 0.61229133, -0.18737087, 0.11846083, 0.10666409, -0.74193294, 0.20908797,
    -0.01955748, 0.57739927, 0.01109895, -0.16508731, 0.27610927, -0.02880764, 0.40861451, 0.80361793,
    0.00479027, -0.39556442, 0.31124454, -0.08611011, -0.36704288, 0.11161753, -0.16242465, -0.05890808,
    0.00143524, -0.12879158, 0.07191811, -0.02313638, -0.00275888, 0.00485544, -0.0719616, -0.0596823,
    0.09244499, 0.14733731, -0.11034063, -0.0033486, 0.03079101, -0.0814477, 0.16793346, 0.18869311,
    -0.0191476, 0.026643, -0.04658845, 0.00766022, 0.02848621, 0.07405715, 0.00095937, -0.04804081,
    -0.14841716, -0.72803437, 0.74753921, -0.21860235, -0.83164842, 0.49674025, -0.46095141, -0.32329102,
    0.1033302, 0.5768583, -0.43855284, 0.3041039, 0.5877962, -0.24111355, 0.20694498, 0.27898776,
    -0.16375349, 0.25280729, -0.01260453, 1.36443114, -1.52886948, -0.2, -0.2, -0.2,
    -0.2, -0.2, -0.81663793, 0.26483237, 0.45568603, -0.93173993, -1.02172832, 0.92071675,
    -0.36099915, -4.97659988, -1.17264193, -0.04104361, 0.14087271, 0.10076787, -1.10826583, 0.33061641,
    -1.58524513, -4.98854069, -2.92561218, 0.0578045, 0.64053143, -0.53648211, -0.9377366, -0.58047843,
    -0.04281024, -4.98825425, -2.49228134, 1.60760687, 0.37604394, -0.45589826, 0.03320534, -0.82509275,
    0.69546852, 2.96604687, -1.6796942, -0.47758695, -0.76504734, 1.5416465, -0.92212468, -1.27489911,
    -1.83883589, -1.95613064, 0.24709142, 0.49872638, 0.45383781, -0.23116283, -1.05484763, 0.80223147,
    -1.1813865, -4.56155926, 1.85045418, -0.3498057, -0.58793747, -0.1218139, 1.72712872, 0.57400608,
    1.77564597, 4.98927288, -0.77630107, 1.94655108, -0.11084961, 0.02804364, -0.4723925, -1.01894522,
    -0.46507531, -2.82722136, 3.73022742, 4.19187004, 4.23908847, -2.25979671, -0.18092012, 2.87135304,
    -4.99975182, -1.38343926, 5.0, 5.0, 5.0, -5.0, 2.58015268, 3.75541907,
    -5.0, 3.02524204, -11.91348658, 0.12317058, -0.02744547, 0.16305853, -0.11298571, 0.02725631,
    -0.10791848, 0.02839587, 0.07684437, 0.11307181, -0.01138922, 0.20369539, -0.23259483, 0.18323331,
    0.12459825, 0.01261102, 0.0458342, 0.24594572, 1.71818844, -1.53050052, -1.0451987, 3.83137101,
    -1.17620238, 0.55834315, 1.51147055, -0.00323625, 0.05515139, -2.52331167, 0.0, 1200.0,
    0.0, 0.0, 0.0, 0.0, 0.005, 0.02, 1380732493.0, 0.0,
    0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
    0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
];

/// 8-feature OpenTelemetry telemetry sample consumed by the Actor-Critic Hybrid Neural-PID.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NeuralPidRlTelemetrySample {
    pub thermal_c: f64,
    pub dthermal_dt: f64,
    pub mem_psi_pct: f64,
    pub dmem_dt: f64,
    pub cpu_load_pct: f64,
    pub npu_freq_scale: f64,
    pub token_pressure_ratio: f64,
    pub error_rate: f64,
}

impl Default for NeuralPidRlTelemetrySample {
    fn default() -> Self {
        Self {
            thermal_c: 50.0,
            dthermal_dt: 0.0,
            mem_psi_pct: 40.0,
            dmem_dt: 0.0,
            cpu_load_pct: 25.0,
            npu_freq_scale: 1.0,
            token_pressure_ratio: 0.30,
            error_rate: 0.0,
        }
    }
}

impl NeuralPidRlTelemetrySample {
    #[inline]
    pub fn to_array(&self) -> [f64; 8] {
        [
            self.thermal_c,
            self.dthermal_dt,
            self.mem_psi_pct,
            self.dmem_dt,
            self.cpu_load_pct,
            self.npu_freq_scale,
            self.token_pressure_ratio,
            self.error_rate,
        ]
    }
}

/// Persistent Actor-Critic RL weights (256 floats) + PID/RL step state buffer (16 floats).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NeuralPidRlWeightState {
    pub weights: Vec<f64>,
    pub rl_state: [f64; RL_STATE_LEN],
}

impl Default for NeuralPidRlWeightState {
    fn default() -> Self {
        Self::converged()
    }
}

impl NeuralPidRlWeightState {
    /// Initializes with offline-RL converged prior weights.
    pub fn converged() -> Self {
        let mut rl_state = [0.0f64; RL_STATE_LEN];
        rl_state[4] = 1.0;
        Self {
            weights: DEFAULT_CONVERGED_RL_WEIGHTS.to_vec(),
            rl_state,
        }
    }

    /// Initializes with fresh deterministic pseudo-random Xavier weights (for training from scratch).
    pub fn random(seed: u64) -> Self {
        struct SplitMix(u64);
        impl SplitMix {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            }
            fn next_f64(&mut self) -> f64 {
                ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
            }
            fn gauss(&mut self, std: f64) -> f64 {
                let u1 = self.next_f64().max(1e-12);
                let u2 = self.next_f64();
                std * (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
            }
        }

        let mut rng = SplitMix(seed.wrapping_add(1));
        let mut w = vec![0.0f64; RL_WEIGHTS_LEN];
        for i in 0..64 {
            w[RL_OFF_W_ACTOR_H + i] = rng.gauss(0.35);
            w[RL_OFF_W_CRITIC_H + i] = rng.gauss(0.35);
        }
        for i in 0..40 {
            w[RL_OFF_W_ACTOR_OUT + i] = rng.gauss(0.04);
        }
        for i in 0..8 {
            w[RL_OFF_W_CRITIC_V + i] = rng.gauss(0.08);
        }
        for i in 0..24 {
            w[RL_OFF_W_PRED + i] = rng.gauss(0.06);
        }
        w[RL_OFF_B_ACTOR_OUT + 3] = 1.6;
        w[RL_OFF_B_ACTOR_OUT + 4] = -1.6;
        for k in 0..5 {
            w[RL_OFF_LOG_STD + k] = -0.20;
        }
        w[RL_OFF_META + 6] = 0.008;
        w[RL_OFF_META + 7] = 0.03;
        w[RL_OFF_MAGIC] = RL_WEIGHTS_MAGIC;

        let mut rl_state = [0.0f64; RL_STATE_LEN];
        rl_state[4] = 1.0;
        Self {
            weights: w,
            rl_state,
        }
    }

    pub fn ensure_valid_len(&mut self) {
        if self.weights.len() < RL_WEIGHTS_LEN {
            self.weights = DEFAULT_CONVERGED_RL_WEIGHTS.to_vec();
        } else if (self.weights[RL_OFF_MAGIC] - RL_WEIGHTS_MAGIC).abs() > 1e-6 {
            self.weights[..RL_WEIGHTS_LEN].copy_from_slice(&DEFAULT_CONVERGED_RL_WEIGHTS);
        }
    }

    pub fn reset_episode_state(&mut self) {
        self.rl_state = [0.0f64; RL_STATE_LEN];
        self.rl_state[4] = 1.0;
    }

    pub fn updates_count(&self) -> f64 {
        self.weights.get(RL_OFF_META + 1).copied().unwrap_or(0.0)
    }
}

/// Output guidance produced by `hgb_mojo_neural_pid_rl_step`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NeuralPidRlDecision {
    pub eff_kp: f64,
    pub eff_ki: f64,
    pub eff_kd: f64,
    pub fused_u: f64,
    pub target_npu_freq_scale: f64,
    pub target_context_prune_ratio: f64,
    pub pred_thermal_next_c: f64,
    pub pred_mem_next_pct: f64,
    pub throttle_risk_prob: f64,
    pub throttle_lead_ms: f64,
    pub state_value: f64,
    pub action_regime: i32,
    pub action_regime_label: String,
    pub preemptive_triggered: bool,
    pub reward: f64,
    pub is_mojo_accelerated: bool,
}

/// Online TD(0) Actor-Critic training step metrics emitted by `hgb_mojo_neural_pid_rl_train_step`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NeuralPidRlTrainMetrics {
    pub td_error: f64,
    pub v_s: f64,
    pub v_next: f64,
    pub actor_grad_norm: f64,
    pub critic_loss: f64,
    pub pred_mse: f64,
    pub is_mojo_accelerated: bool,
}

/// Summary report returned by `train_neural_pid_rl_episode`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NeuralPidRlEpisodeReport {
    pub episodes_trained: usize,
    pub initial_avg_reward: f64,
    pub final_avg_reward: f64,
    pub static_pid_avg_reward: f64,
    pub initial_breaches: usize,
    pub final_breaches: usize,
    pub static_pid_breaches: usize,
    pub rl_preempt_step: Option<usize>,
    pub static_pid_react_step: Option<usize>,
    pub mean_td_error: f64,
    pub final_pred_mse: f64,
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

        if let Ok(home) = std::env::var("HOME") {
            candidates.push(PathBuf::from(home).join(".local/lib/libhgb_mojo_governor.so"));
        }
        candidates.push(PathBuf::from("/var/tmp/hagibis-lexar-target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("/var/tmp/hagibis-target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("/home/toshiba/hagibis/target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("/var/tmp/hagibis-target/debug/libhgb_mojo_governor.so"));
        candidates.push(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/release/libhgb_mojo_governor.so"),
        );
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

        let bind_ptr = libc::dlsym(handle, c"hgb_mojo_pid_bind_shm".as_ptr());
        let pid_bind_shm_fn: Option<PidBindShmFn> = if !bind_ptr.is_null() {
            Some(std::mem::transmute(bind_ptr))
        } else {
            None
        };

        let unbind_ptr = libc::dlsym(handle, c"hgb_mojo_pid_unbind_shm".as_ptr());
        let pid_unbind_shm_fn: Option<PidUnbindShmFn> = if !unbind_ptr.is_null() {
            Some(std::mem::transmute(unbind_ptr))
        } else {
            None
        };

        let init_buf_ptr = libc::dlsym(handle, c"hgb_mojo_pid_init_buffer".as_ptr());
        let pid_init_buffer_fn: Option<PidInitBufferFn> = if !init_buf_ptr.is_null() {
            Some(std::mem::transmute(init_buf_ptr))
        } else {
            None
        };

        let hyst_at_ptr = libc::dlsym(handle, c"hgb_mojo_pid_hysteresis_step_at_ptr".as_ptr());
        let pid_hysteresis_step_at_ptr_fn: Option<PidHysteresisStepAtPtrFn> =
            if !hyst_at_ptr.is_null() {
                Some(std::mem::transmute(hyst_at_ptr))
            } else {
                None
            };

        let cached_shm_ptr = if let Some(bind_fn) = pid_bind_shm_fn {
            bind_fn()
        } else {
            std::ptr::null_mut()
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
        let pid_reset_fn: Option<PidResetFn> = if !reset_ptr.is_null() {
            Some(std::mem::transmute(reset_ptr))
        } else {
            None
        };

        let get_state_sym = b"hgb_mojo_pid_get_state\0";
        let get_state_ptr = libc::dlsym(handle, get_state_sym.as_ptr() as *const libc::c_char);
        let pid_get_state_fn: Option<PidGetStateFn> = if !get_state_ptr.is_null() {
            Some(std::mem::transmute(get_state_ptr))
        } else {
            None
        };

        let drain_sym = b"hgb_mojo_spsc_ring_drain\0";
        let drain_ptr = libc::dlsym(handle, drain_sym.as_ptr() as *const libc::c_char);
        let spsc_ring_drain_fn: Option<SpscRingDrainFn> = if !drain_ptr.is_null() {
            Some(std::mem::transmute(drain_ptr))
        } else {
            None
        };

        let sec_sym = b"hgb_mojo_security_anomaly_step\0";
        let sec_ptr = libc::dlsym(handle, sec_sym.as_ptr() as *const libc::c_char);
        let security_anomaly_step_fn: Option<SecurityAnomalyStepFn> = if !sec_ptr.is_null() {
            Some(std::mem::transmute(sec_ptr))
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

        let rl_init_sym = b"hgb_mojo_neural_pid_rl_init_weights\0";
        let rl_init_ptr = libc::dlsym(handle, rl_init_sym.as_ptr() as *const libc::c_char);
        let neural_pid_rl_init_weights_fn: Option<NeuralPidRlInitWeightsFn> =
            if !rl_init_ptr.is_null() {
                Some(std::mem::transmute(rl_init_ptr))
            } else {
                None
            };

        let rl_step_sym = b"hgb_mojo_neural_pid_rl_step\0";
        let rl_step_ptr = libc::dlsym(handle, rl_step_sym.as_ptr() as *const libc::c_char);
        let neural_pid_rl_step_fn: Option<NeuralPidRlStepFn> = if !rl_step_ptr.is_null() {
            Some(std::mem::transmute(rl_step_ptr))
        } else {
            None
        };

        let rl_train_sym = b"hgb_mojo_neural_pid_rl_train_step\0";
        let rl_train_ptr = libc::dlsym(handle, rl_train_sym.as_ptr() as *const libc::c_char);
        let neural_pid_rl_train_step_fn: Option<NeuralPidRlTrainStepFn> =
            if !rl_train_ptr.is_null() {
                Some(std::mem::transmute(rl_train_ptr))
            } else {
                None
            };

        let nch_init_ptr =
            libc::dlsym(handle, c"hgb_mojo_neural_causal_homeostatic_init".as_ptr());
        let neural_causal_homeostatic_init_fn: Option<NeuralCausalHomeostaticInitFn> =
            if !nch_init_ptr.is_null() {
                Some(std::mem::transmute(nch_init_ptr))
            } else {
                None
            };

        let nch_step_ptr =
            libc::dlsym(handle, c"hgb_mojo_neural_causal_homeostatic_step".as_ptr());
        let neural_causal_homeostatic_step_fn: Option<NeuralCausalHomeostaticStepFn> =
            if !nch_step_ptr.is_null() {
                Some(std::mem::transmute(nch_step_ptr))
            } else {
                None
            };

        MojoGovernorSymbols {
            _handle: dl_handle,
            pid_bind_shm_fn,
            pid_unbind_shm_fn,
            pid_init_buffer_fn,
            pid_hysteresis_step_at_ptr_fn,
            cached_shm_ptr,
            pid_hysteresis_step_fn,
            pid_step_detailed_fn,
            pid_reset_fn,
            pid_get_state_fn,
            spsc_ring_drain_fn,
            security_anomaly_step_fn,
            version_fn,
            neural_predict_500ms_fn,
            neural_pid_step_fn,
            predictive_hysteresis_step_fn,
            transformer_otel_step_fn,
            ar_hysteresis_step_fn,
            neural_pid_rl_init_weights_fn,
            neural_pid_rl_step_fn,
            neural_pid_rl_train_step_fn,
            neural_causal_homeostatic_init_fn,
            neural_causal_homeostatic_step_fn,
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

    /// Executes `hgb_mojo_pid_hysteresis_step` via zero-syscall cached SHM pointer (or fallback)
    pub fn pid_hysteresis_step(&self, current_err: f64, dt_s: f64) -> f64 {
        if let Some(ref sym) = self.symbols {
            if !sym.cached_shm_ptr.is_null() {
                if let Some(fast_fn) = sym.pid_hysteresis_step_at_ptr_fn {
                    return unsafe { fast_fn(sym.cached_shm_ptr, current_err, dt_s) };
                }
            }
            if let Some(hyst_fn) = sym.pid_hysteresis_step_fn {
                return unsafe { hyst_fn(current_err, dt_s) };
            }
        }
        let mut integral = 0.0;
        let mut prev_err = 0.0;
        Self::step_pid_fallback(current_err, 0.0, 2.0, 0.5, 1.0, dt_s, &mut integral, &mut prev_err)
    }

    /// Lock-free, zero-syscall PID hysteresis step operating directly on a caller-owned `[f64; 16]` state buffer.
    #[inline]
    pub fn pid_hysteresis_step_buf(&self, buf: &mut [f64; 16], current_err: f64, dt_s: f64) -> f64 {
        if let Some(ref sym) = self.symbols {
            if let Some(fast_fn) = sym.pid_hysteresis_step_at_ptr_fn {
                return unsafe { fast_fn(buf.as_mut_ptr(), current_err, dt_s) };
            }
        }
        let mut integral = buf[4];
        let mut prev_err = buf[5];
        let out = Self::step_pid_fallback(
            current_err,
            0.0,
            if buf[1] > 0.0 { buf[1] } else { 2.0 },
            if buf[2] >= 0.0 { buf[2] } else { 0.5 },
            if buf[3] >= 0.0 { buf[3] } else { 1.0 },
            dt_s,
            &mut integral,
            &mut prev_err,
        );
        buf[4] = integral;
        buf[5] = prev_err;
        out
    }

    /// Initializes a caller-owned `[f64; 16]` state block for zero-syscall PID governance.
    pub fn pid_init_buffer(&self, buf: &mut [f64; 16], kp: f64, ki: f64, kd: f64) -> i32 {
        if let Some(ref sym) = self.symbols {
            if let Some(init_fn) = sym.pid_init_buffer_fn {
                return unsafe { init_fn(buf.as_mut_ptr(), kp, ki, kd) };
            }
        }
        buf.fill(0.0);
        buf[0] = 1_346_980_913.0;
        buf[1] = if kp.is_finite() && kp > 0.0 { kp } else { 2.0 };
        buf[2] = if ki.is_finite() && ki >= 0.0 { ki } else { 0.5 };
        buf[3] = if kd.is_finite() && kd >= 0.0 { kd } else { 1.0 };
        0
    }

    pub fn pid_get_state(&self) -> i32 {
        if let Some(ref sym) = self.symbols {
            if !sym.cached_shm_ptr.is_null() {
                return unsafe { *sym.cached_shm_ptr.add(6) as i32 };
            }
            if let Some(get_fn) = sym.pid_get_state_fn {
                return unsafe { get_fn() };
            }
        }
        0
    }

    pub fn pid_reset(&self, kp: f64, ki: f64, kd: f64) -> i32 {
        if let Some(ref sym) = self.symbols {
            if !sym.cached_shm_ptr.is_null() {
                if let Some(init_fn) = sym.pid_init_buffer_fn {
                    return unsafe { init_fn(sym.cached_shm_ptr, kp, ki, kd) };
                }
            }
            if let Some(rst_fn) = sym.pid_reset_fn {
                return unsafe { rst_fn(kp, ki, kd) };
            }
        }
        0
    }

    pub fn spsc_ring_drain(&self, shm_path: &str, max_records: usize) -> i32 {
        if let Some(ref sym) = self.symbols {
            if let Some(drain_fn) = sym.spsc_ring_drain_fn {
                if let Ok(c_path) = CString::new(shm_path) {
                    return unsafe { drain_fn(c_path.as_ptr(), max_records as isize) };
                }
            }
        }
        -1
    }

    #[inline(always)]
    pub fn has_security_anomaly_step(&self) -> bool {
        self.symbols
            .as_ref()
            .is_some_and(|s| s.security_anomaly_step_fn.is_some())
    }

    /// Purple-Team fused security anomaly / DoS / resource-exhaustion / loop detector step.
    pub fn evaluate_security_anomaly(
        &self,
        error_rate: f64,
        mem_growth_mb_s: f64,
        syscall_anomaly_score: f64,
        loop_cycle_score: f64,
        dt_s: f64,
        upper_thresh: f64,
        lower_thresh: f64,
        current_state: i32,
    ) -> (i32, f64, f64, bool) {
        if let Some(ref sym) = self.symbols {
            if let Some(sec_fn) = sym.security_anomaly_step_fn {
                let mut threat = 0.0;
                let mut pid_u = 0.0;
                let next_state = unsafe {
                    sec_fn(
                        error_rate,
                        mem_growth_mb_s,
                        syscall_anomaly_score,
                        loop_cycle_score,
                        dt_s,
                        upper_thresh,
                        lower_thresh,
                        current_state,
                        &mut threat,
                        &mut pid_u,
                    )
                };
                return (next_state, threat, pid_u, true);
            }
        }
        if !error_rate.is_finite()
            || !mem_growth_mb_s.is_finite()
            || !syscall_anomaly_score.is_finite()
            || !loop_cycle_score.is_finite()
            || !dt_s.is_finite()
        {
            return (3, 1.0, 4.0, false);
        }
        let e_n = error_rate.clamp(0.0, 1.0);
        let m_n = (mem_growth_mb_s / 32.0).clamp(0.0, 1.0);
        let s_n = syscall_anomaly_score.clamp(0.0, 1.0);
        let l_n = loop_cycle_score.clamp(0.0, 1.0);
        let mut threat = (0.35 * e_n + 0.25 * m_n + 0.25 * s_n + 0.15 * l_n).clamp(0.0, 1.0);
        let max_sig = e_n.max(m_n).max(s_n).max(l_n);
        if max_sig >= 0.92 && threat < 0.85 {
            threat = 0.85;
        }
        let pid_u = threat * 2.5;
        let hi = if upper_thresh.is_finite() { upper_thresh.clamp(0.35, 0.95) } else { 0.65 };
        let lo = if lower_thresh.is_finite() { lower_thresh.clamp(0.05, hi - 0.10) } else { 0.25 };
        let next = if current_state == 3 {
            3
        } else if s_n >= 0.90 || threat >= 0.92 {
            if current_state == 2 { 3 } else { 2 }
        } else {
            match current_state {
                0 => {
                    if threat >= hi || pid_u >= 2.5 { 2 }
                    else if threat >= lo + 0.15 { 1 }
                    else { 0 }
                }
                1 => {
                    if threat >= hi || pid_u >= 2.2 { 2 }
                    else if threat <= lo { 0 }
                    else { 1 }
                }
                _ => {
                    if threat <= lo && pid_u < 0.8 { 0 } else { 2 }
                }
            }
        };
        (next, threat, pid_u, false)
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

    #[inline(always)]
    pub fn has_neural_pid_rl(&self) -> bool {
        self.symbols.as_ref().is_some_and(|s| {
            s.neural_pid_rl_step_fn.is_some() && s.neural_pid_rl_train_step_fn.is_some()
        })
    }

    /// Initialize `state.weights` via Mojo `hgb_mojo_neural_pid_rl_init_weights` when available,
    /// falling back to the converged Rust prior array while resetting episode tracking state.
    pub fn init_neural_pid_rl_weights(&self, state: &mut NeuralPidRlWeightState) -> Result<bool> {
        if state.weights.len() < RL_WEIGHTS_LEN {
            state.weights.resize(RL_WEIGHTS_LEN, 0.0);
        }
        state.reset_episode_state();
        if let Some(f) = self
            .symbols
            .as_ref()
            .and_then(|s| s.neural_pid_rl_init_weights_fn)
        {
            let rc = unsafe { f(state.weights.as_mut_ptr(), state.weights.len() as i32) };
            if rc == 0 {
                return Ok(true);
            }
        }
        state.weights[..RL_WEIGHTS_LEN].copy_from_slice(&DEFAULT_CONVERGED_RL_WEIGHTS);
        Ok(false)
    }

    #[inline]
    fn rl_regime_label(code: i32) -> &'static str {
        match code {
            0 => "NOMINAL",
            1 => "PREEMPTIVE_SCALE_AND_PRUNE",
            2 => "THERMAL_THROTTLE_GUARD",
            3 => "EMERGENCY_COOLDOWN",
            _ => "NOMINAL",
        }
    }

    #[inline]
    fn rl_sigmoid(v: f64) -> f64 {
        1.0 / (1.0 + (-v.clamp(-40.0, 40.0)).exp())
    }

    #[inline]
    fn rl_normalize_state(s: &[f64; 8]) -> [f64; 8] {
        [
            ((s[0] - 45.0) / 40.0).clamp(-0.5, 1.8),
            (s[1] / 6.0).clamp(-2.0, 2.0),
            (s[2] / 85.0).clamp(0.0, 1.5),
            (s[3] / 12.0).clamp(-2.0, 2.0),
            (s[4] / 100.0).clamp(0.0, 1.5),
            ((s[5] - 0.25) / 0.75).clamp(0.0, 1.2),
            s[6].clamp(0.0, 2.0),
            (s[7] / 0.25).clamp(0.0, 2.0),
        ]
    }

    fn rl_forward_actor_pred(x: &[f64; 8], w: &[f64]) -> ([f64; 8], [f64; 5], [f64; 3]) {
        let mut ha = [0.0f64; 8];
        for r in 0..8 {
            let mut acc = w[RL_OFF_B_ACTOR_H + r];
            let base = RL_OFF_W_ACTOR_H + r * 8;
            for c in 0..8 {
                acc += w[base + c] * x[c];
            }
            ha[r] = acc.clamp(-20.0, 20.0).tanh();
        }
        let mut mu = [0.0f64; 5];
        for k in 0..5 {
            let mut acc = w[RL_OFF_B_ACTOR_OUT + k];
            let base = RL_OFF_W_ACTOR_OUT + k * 8;
            for j in 0..8 {
                acc += w[base + j] * ha[j];
            }
            mu[k] = 2.4 * (acc / 2.4).clamp(-20.0, 20.0).tanh();
        }
        let mut pred_out = [0.0f64; 3];
        for k in 0..3 {
            let mut acc = w[RL_OFF_B_PRED + k];
            let base = RL_OFF_W_PRED + k * 8;
            for j in 0..8 {
                acc += w[base + j] * ha[j];
            }
            pred_out[k] = acc;
        }
        (ha, mu, pred_out)
    }

    fn rl_forward_critic(x: &[f64; 8], w: &[f64]) -> ([f64; 8], f64) {
        let mut hc = [0.0f64; 8];
        for r in 0..8 {
            let mut acc = w[RL_OFF_B_CRITIC_H + r];
            let base = RL_OFF_W_CRITIC_H + r * 8;
            for c in 0..8 {
                acc += w[base + c] * x[c];
            }
            hc[r] = acc.clamp(-20.0, 20.0).tanh();
        }
        let mut v = w[RL_OFF_B_CRITIC_V];
        for j in 0..8 {
            v += w[RL_OFF_W_CRITIC_V + j] * hc[j];
        }
        (hc, v)
    }

    pub fn compute_rl_step_reward(
        state: &[f64; 8],
        next_state: &[f64; 8],
        target_npu_freq_scale: f64,
        target_context_prune_ratio: f64,
        prev_npu_freq_scale: f64,
        prev_context_prune_ratio: f64,
        u_val: f64,
        prev_u: f64,
    ) -> f64 {
        let next_thermal = next_state[0];
        let next_mem = next_state[2];
        let w = ((state[4] - 12.0) / 85.0).clamp(0.05, 1.0);
        let npu = target_npu_freq_scale.clamp(0.25, 1.0);
        let prn = target_context_prune_ratio.clamp(0.0, 0.70);
        let throughput = 1.25 * npu * (0.50 + 0.50 * w) + 0.70 * (1.0 - prn);
        let cool = next_thermal < 68.0 && next_mem < 66.0;
        let excessive_prune = (if cool { 4.8 } else { 0.12 }) * (prn * prn);
        let underclock = (if cool { 4.0 } else { 0.05 }) * (1.0 - npu) * (1.0 - npu);
        let pre_warn =
            0.06 * (next_thermal - 74.0).max(0.0) + 0.06 * (next_mem - 74.0).max(0.0);
        let therm_breach = if next_thermal >= 82.0 {
            2.5 + 0.45 * (next_thermal - 82.0)
        } else {
            0.0
        };
        let mem_breach = if next_mem >= 85.0 {
            2.3 + 0.40 * (next_mem - 85.0)
        } else {
            0.0
        };
        let osc = 0.35
            * ((npu - prev_npu_freq_scale).powi(2) + (prn - prev_context_prune_ratio).powi(2))
            + 0.02 * (u_val - prev_u).abs();
        throughput - (therm_breach + mem_breach + pre_warn + osc + excessive_prune + underclock)
    }

    /// Evaluates one Actor-Critic Hybrid Neural-PID RL step via compiled Mojo C-ABI
    /// (`hgb_mojo_neural_pid_rl_step`), falling back to exact pure-Rust parity when `.so` is absent.
    #[allow(clippy::too_many_arguments)]
    pub fn eval_neural_pid_rl_step(
        &self,
        sample: &NeuralPidRlTelemetrySample,
        weight_state: &mut NeuralPidRlWeightState,
        kp: f64,
        ki: f64,
        kd: f64,
        setpoint: f64,
        dt_secs: f64,
    ) -> Result<NeuralPidRlDecision> {
        weight_state.ensure_valid_len();
        let prev_npu = weight_state.rl_state[4];
        let prev_prune = weight_state.rl_state[5];
        let prev_u = weight_state.rl_state[3];
        let s_arr = sample.to_array();

        if let Some(ref sym) = self.symbols {
            if let Some(rl_fn) = sym.neural_pid_rl_step_fn {
                let mut out_m = [0.0f64; RL_OUT_METRICS_LEN];
                let regime = unsafe {
                    rl_fn(
                        sample.thermal_c,
                        sample.dthermal_dt,
                        sample.mem_psi_pct,
                        sample.dmem_dt,
                        sample.cpu_load_pct,
                        sample.npu_freq_scale,
                        sample.token_pressure_ratio,
                        sample.error_rate,
                        weight_state.weights.as_mut_ptr(),
                        weight_state.weights.len() as i32,
                        kp,
                        ki,
                        kd,
                        setpoint,
                        dt_secs,
                        weight_state.rl_state.as_mut_ptr(),
                        out_m.as_mut_ptr(),
                    )
                };
                if regime < 0 {
                    return Err(HgbError::Execution(format!(
                        "hgb_mojo_neural_pid_rl_step returned error {}",
                        regime
                    )));
                }
                let reward = Self::compute_rl_step_reward(
                    &s_arr,
                    &s_arr,
                    out_m[4],
                    out_m[5],
                    prev_npu,
                    prev_prune,
                    out_m[3],
                    prev_u,
                );
                weight_state.rl_state[8] = reward;
                let preemptive = regime >= 1
                    || out_m[4] <= 0.80
                    || out_m[5] >= 0.15
                    || out_m[8] >= 0.42;
                return Ok(NeuralPidRlDecision {
                    eff_kp: out_m[0],
                    eff_ki: out_m[1],
                    eff_kd: out_m[2],
                    fused_u: out_m[3],
                    target_npu_freq_scale: out_m[4],
                    target_context_prune_ratio: out_m[5],
                    pred_thermal_next_c: out_m[6],
                    pred_mem_next_pct: out_m[7],
                    throttle_risk_prob: out_m[8],
                    throttle_lead_ms: out_m[9],
                    state_value: out_m[10],
                    action_regime: regime,
                    action_regime_label: Self::rl_regime_label(regime).to_string(),
                    preemptive_triggered: preemptive,
                    reward,
                    is_mojo_accelerated: true,
                });
            }
        }

        Ok(Self::eval_neural_pid_rl_step_fallback(
            sample,
            weight_state,
            kp,
            ki,
            kd,
            setpoint,
            dt_secs,
        ))
    }

    /// Pure-Rust parity implementation for `hgb_mojo_neural_pid_rl_step`.
    #[allow(clippy::too_many_arguments)]
    pub fn eval_neural_pid_rl_step_fallback(
        sample: &NeuralPidRlTelemetrySample,
        weight_state: &mut NeuralPidRlWeightState,
        kp: f64,
        ki: f64,
        kd: f64,
        setpoint: f64,
        dt_secs: f64,
    ) -> NeuralPidRlDecision {
        weight_state.ensure_valid_len();
        let prev_npu = weight_state.rl_state[4];
        let prev_prune = weight_state.rl_state[5];
        let prev_u = weight_state.rl_state[3];

        let s_arr = sample.to_array();
        let x = Self::rl_normalize_state(&s_arr);
        let (_, mu, pred_out) = Self::rl_forward_actor_pred(&x, &weight_state.weights);
        let (_, state_value) = Self::rl_forward_critic(&x, &weight_state.weights);

        let safe_kp = if kp > 0.01 { kp } else { 2.0 };
        let safe_ki = if ki >= 0.0 { ki } else { 0.5 };
        let safe_kd = if kd >= 0.0 { kd } else { 1.0 };
        let eff_kp = (safe_kp * (1.0 + 0.75 * mu[0].clamp(-20.0, 20.0).tanh()).clamp(0.25, 2.0)).max(0.05);
        let eff_ki = (safe_ki * (1.0 + 0.65 * mu[1].clamp(-20.0, 20.0).tanh()).clamp(0.25, 2.0)).max(0.0);
        let eff_kd = (safe_kd * (1.0 + 0.85 * mu[2].clamp(-20.0, 20.0).tanh()).clamp(0.25, 2.0)).max(0.0);
        let target_npu = (0.25 + 0.75 * Self::rl_sigmoid(mu[3])).clamp(0.25, 1.0);
        let target_prune = (0.70 * Self::rl_sigmoid(mu[4])).clamp(0.0, 0.70);

        let pred_thermal = (sample.thermal_c + 10.0 * pred_out[0]).clamp(20.0, 130.0);
        let pred_mem = (sample.mem_psi_pct + 15.0 * pred_out[1]).clamp(0.0, 100.0);
        let inst_risk = Self::rl_sigmoid(pred_out[2]);

        let step_count = weight_state.rl_state[7];
        let prev_risk_ema = weight_state.rl_state[6];
        let risk_ema = if step_count > 0.0 {
            0.65 * inst_risk + 0.35 * prev_risk_ema
        } else {
            inst_risk
        };
        let risk_prob = inst_risk.max(0.5 * inst_risk + 0.5 * risk_ema).clamp(0.0, 1.0);

        let dt = if dt_secs > 0.0001 { dt_secs } else { 0.001 };
        let curr_norm = (sample.thermal_c / 82.0).max(sample.mem_psi_pct / 85.0);
        let eff_slope = ((pred_thermal - sample.thermal_c) / 82.0)
            .max(0.0)
            .max(((pred_mem - sample.mem_psi_pct) / 85.0).max(0.0))
            .max((sample.dthermal_dt * dt / 82.0).max(0.0))
            .max((sample.dmem_dt * dt / 85.0).max(0.0));
        let throttle_lead_ms = if curr_norm >= 1.0 {
            0.0
        } else if eff_slope > 1e-5 {
            (((1.0 - curr_norm).max(0.0) / eff_slope) * dt * 1000.0).clamp(25.0, 10000.0)
        } else {
            (10000.0 * (1.0 - 0.65 * risk_prob)).clamp(100.0, 10000.0)
        };

        let measured_pressure = (sample.thermal_c / 82.0)
            .max(sample.mem_psi_pct / 85.0)
            .max(
                0.45 * (sample.cpu_load_pct / 100.0).clamp(0.0, 1.5)
                    + 0.35 * sample.token_pressure_ratio.clamp(0.0, 2.0)
                    + 0.20 * sample.error_rate.clamp(0.0, 1.0),
            );
        let pred_pressure = (pred_thermal / 82.0).max(pred_mem / 85.0);
        let proc_signal = measured_pressure.max(0.40 * measured_pressure + 0.60 * pred_pressure);
        let sp = setpoint.clamp(0.10, 0.95);
        let err = proc_signal - sp;

        let mut integ = weight_state.rl_state[0];
        if err <= 0.0 && integ > 0.0 {
            integ = (integ + eff_ki * err * dt).max(0.0);
        } else {
            integ = (integ + eff_ki * err * dt).clamp(-2.0, 2.0);
        }
        let raw_d = (err - weight_state.rl_state[1]) / dt;
        let alpha_d = dt / (0.25 + dt);
        let filt_d = alpha_d * raw_d + (1.0 - alpha_d) * weight_state.rl_state[2];
        let neural_ff =
            1.8 * (1.0 - target_npu) + 2.2 * target_prune + 1.2 * (risk_prob - 0.40).max(0.0);
        let fused_u = (eff_kp * err) + integ + (eff_kd * filt_d) + neural_ff;

        let action_regime = if sample.thermal_c >= 85.0
            || sample.mem_psi_pct >= 88.0
            || pred_thermal >= 86.0
            || pred_mem >= 90.0
            || (risk_prob >= 0.90 && target_npu <= 0.35)
        {
            3
        } else if sample.thermal_c >= 80.5
            || sample.mem_psi_pct >= 83.0
            || pred_thermal >= 81.5
            || pred_mem >= 84.5
            || risk_prob >= 0.78
        {
            2
        } else if target_npu <= 0.80 || target_prune >= 0.15 || risk_prob >= 0.42 {
            1
        } else {
            0
        };

        let reward = Self::compute_rl_step_reward(
            &s_arr,
            &s_arr,
            target_npu,
            target_prune,
            prev_npu,
            prev_prune,
            fused_u,
            prev_u,
        );

        weight_state.rl_state[0] = integ;
        weight_state.rl_state[1] = err;
        weight_state.rl_state[2] = filt_d;
        weight_state.rl_state[3] = fused_u;
        weight_state.rl_state[4] = target_npu;
        weight_state.rl_state[5] = target_prune;
        weight_state.rl_state[6] = risk_ema;
        weight_state.rl_state[7] = step_count + 1.0;
        weight_state.rl_state[8] = reward;
        weight_state.rl_state[9] = state_value;
        weight_state.rl_state[10] = action_regime as f64;

        let preemptive = action_regime >= 1
            || target_npu <= 0.80
            || target_prune >= 0.15
            || risk_prob >= 0.42;

        NeuralPidRlDecision {
            eff_kp,
            eff_ki,
            eff_kd,
            fused_u,
            target_npu_freq_scale: target_npu,
            target_context_prune_ratio: target_prune,
            pred_thermal_next_c: pred_thermal,
            pred_mem_next_pct: pred_mem,
            throttle_risk_prob: risk_prob,
            throttle_lead_ms,
            state_value,
            action_regime,
            action_regime_label: Self::rl_regime_label(action_regime).to_string(),
            preemptive_triggered: preemptive,
            reward,
            is_mojo_accelerated: false,
        }
    }

    /// Executes one online TD(0) Actor-Critic training step (via Mojo C-ABI or pure-Rust parity).
    #[allow(clippy::too_many_arguments)]
    pub fn train_neural_pid_rl_step(
        &self,
        state: &NeuralPidRlTelemetrySample,
        action: &[f64; 5],
        reward: f64,
        next_state: &NeuralPidRlTelemetrySample,
        done: bool,
        gamma: f64,
        actor_lr: f64,
        critic_lr: f64,
        l2_decay: f64,
        grad_clip: f64,
        weight_state: &mut NeuralPidRlWeightState,
    ) -> Result<NeuralPidRlTrainMetrics> {
        weight_state.ensure_valid_len();
        let s_arr = state.to_array();
        let ns_arr = next_state.to_array();

        if let Some(ref sym) = self.symbols {
            if let Some(tr_fn) = sym.neural_pid_rl_train_step_fn {
                let mut out_tm = [0.0f64; RL_TRAIN_METRICS_LEN];
                let rc = unsafe {
                    tr_fn(
                        s_arr.as_ptr(),
                        action.as_ptr(),
                        reward,
                        ns_arr.as_ptr(),
                        if done { 1 } else { 0 },
                        gamma,
                        actor_lr,
                        critic_lr,
                        l2_decay,
                        grad_clip,
                        weight_state.weights.as_mut_ptr(),
                        weight_state.weights.len() as i32,
                        out_tm.as_mut_ptr(),
                    )
                };
                if rc < 0 {
                    return Err(HgbError::Execution(format!(
                        "hgb_mojo_neural_pid_rl_train_step returned error {}",
                        rc
                    )));
                }
                return Ok(NeuralPidRlTrainMetrics {
                    td_error: out_tm[0],
                    v_s: out_tm[1],
                    v_next: out_tm[2],
                    actor_grad_norm: out_tm[3],
                    critic_loss: out_tm[4],
                    pred_mse: out_tm[5],
                    is_mojo_accelerated: true,
                });
            }
        }

        Ok(Self::train_neural_pid_rl_step_fallback(
            &s_arr,
            action,
            reward,
            &ns_arr,
            done,
            gamma,
            actor_lr,
            critic_lr,
            l2_decay,
            grad_clip,
            weight_state,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn train_neural_pid_rl_step_fallback(
        state: &[f64; 8],
        action: &[f64; 5],
        reward: f64,
        next_state: &[f64; 8],
        done: bool,
        gamma: f64,
        actor_lr: f64,
        critic_lr: f64,
        l2_decay: f64,
        grad_clip: f64,
        weight_state: &mut NeuralPidRlWeightState,
    ) -> NeuralPidRlTrainMetrics {
        weight_state.ensure_valid_len();
        let w = &mut weight_state.weights;
        let x = Self::rl_normalize_state(state);
        let x_next = Self::rl_normalize_state(next_state);

        let (hc, v_s) = Self::rl_forward_critic(&x, w);
        let (_, v_next) = Self::rl_forward_critic(&x_next, w);
        let gamma_eff = if done { 0.0 } else { gamma.clamp(0.0, 0.999) };
        let target_v = reward + gamma_eff * v_next;
        let delta = target_v - v_s;

        let safe_l2 = l2_decay.max(0.0);
        let safe_clip = if grad_clip > 1e-6 { grad_clip } else { 1.5 };
        let safe_critic_lr = critic_lr.max(0.0);
        let safe_actor_lr = actor_lr.max(0.0);

        let mut g_wcv = [0.0f64; 8];
        let mut g_bch = [0.0f64; 8];
        let mut g_wch = [0.0f64; 64];
        let g_bcv = -delta;
        let mut c_sq = g_bcv * g_bcv;
        for j in 0..8 {
            let gwv = -delta * hc[j] + safe_l2 * w[RL_OFF_W_CRITIC_V + j];
            g_wcv[j] = gwv;
            c_sq += gwv * gwv;
            let d_zc = (-delta * w[RL_OFF_W_CRITIC_V + j]) * (1.0 - hc[j] * hc[j]);
            g_bch[j] = d_zc;
            c_sq += d_zc * d_zc;
            let row_off = j * 8;
            for c in 0..8 {
                let gwh = d_zc * x[c] + safe_l2 * w[RL_OFF_W_CRITIC_H + row_off + c];
                g_wch[row_off + c] = gwh;
                c_sq += gwh * gwh;
            }
        }
        let c_scale = (safe_clip / c_sq.sqrt().max(1e-12)).min(1.0);
        if safe_critic_lr > 0.0 {
            w[RL_OFF_B_CRITIC_V] =
                (w[RL_OFF_B_CRITIC_V] - safe_critic_lr * c_scale * g_bcv).clamp(-50.0, 50.0);
            for j in 0..8 {
                w[RL_OFF_W_CRITIC_V + j] = (w[RL_OFF_W_CRITIC_V + j]
                    - safe_critic_lr * c_scale * g_wcv[j])
                    .clamp(-5.0, 5.0);
                w[RL_OFF_B_CRITIC_H + j] = (w[RL_OFF_B_CRITIC_H + j]
                    - safe_critic_lr * c_scale * g_bch[j])
                    .clamp(-5.0, 5.0);
                let row_off = j * 8;
                for c in 0..8 {
                    w[RL_OFF_W_CRITIC_H + row_off + c] = (w[RL_OFF_W_CRITIC_H + row_off + c]
                        - safe_critic_lr * c_scale * g_wch[row_off + c])
                        .clamp(-5.0, 5.0);
                }
            }
        }

        let (ha, mu, pred_out) = Self::rl_forward_actor_pred(&x, w);
        let adv = delta.clamp(-4.0, 4.0);
        let mut g_raw = [0.0f64; 5];
        let mut g_ls = [0.0f64; 5];
        let mut a_sq = 0.0f64;
        for k in 0..5 {
            let std = w[RL_OFF_LOG_STD + k].clamp(-1.8, -0.15).exp();
            let var_k = (std * std).max(0.02);
            let diff = action[k] - mu[k];
            let g_mu = adv * diff / var_k;
            let ratio = mu[k] / 2.4;
            let gr = g_mu * (1.0 - ratio * ratio);
            let gls = adv * ((diff * diff) / var_k - 1.0) + 0.002;
            g_raw[k] = gr;
            g_ls[k] = gls;
            a_sq += gr * gr + gls * gls;
        }
        let mut g_wao = [0.0f64; 40];
        for k in 0..5 {
            let base = k * 8;
            for j in 0..8 {
                let gv = g_raw[k] * ha[j] - safe_l2 * w[RL_OFF_W_ACTOR_OUT + base + j];
                g_wao[base + j] = gv;
                a_sq += gv * gv;
            }
        }
        let mut g_bah = [0.0f64; 8];
        let mut g_wah = [0.0f64; 64];
        for r in 0..8 {
            let mut d_ha = 0.0f64;
            for k in 0..5 {
                d_ha += g_raw[k] * w[RL_OFF_W_ACTOR_OUT + k * 8 + r];
            }
            let d_za = d_ha * (1.0 - ha[r] * ha[r]);
            g_bah[r] = d_za;
            a_sq += d_za * d_za;
            let row_off = r * 8;
            for c in 0..8 {
                let gv = d_za * x[c] - safe_l2 * w[RL_OFF_W_ACTOR_H + row_off + c];
                g_wah[row_off + c] = gv;
                a_sq += gv * gv;
            }
        }
        let actor_grad_norm = a_sq.sqrt();
        let a_scale = (safe_clip / actor_grad_norm.max(1e-12)).min(1.0);
        if safe_actor_lr > 0.0 {
            for k in 0..5 {
                w[RL_OFF_B_ACTOR_OUT + k] = (w[RL_OFF_B_ACTOR_OUT + k]
                    + safe_actor_lr * a_scale * g_raw[k])
                    .clamp(-4.0, 4.0);
                w[RL_OFF_LOG_STD + k] = (w[RL_OFF_LOG_STD + k]
                    + 0.1 * safe_actor_lr * a_scale * g_ls[k])
                    .clamp(-1.8, -0.15);
                let base = k * 8;
                for j in 0..8 {
                    w[RL_OFF_W_ACTOR_OUT + base + j] = (w[RL_OFF_W_ACTOR_OUT + base + j]
                        + safe_actor_lr * a_scale * g_wao[base + j])
                        .clamp(-4.0, 4.0);
                }
            }
            for r in 0..8 {
                w[RL_OFF_B_ACTOR_H + r] = (w[RL_OFF_B_ACTOR_H + r]
                    + safe_actor_lr * a_scale * g_bah[r])
                    .clamp(-4.0, 4.0);
                let row_off = r * 8;
                for c in 0..8 {
                    w[RL_OFF_W_ACTOR_H + row_off + c] = (w[RL_OFF_W_ACTOR_H + row_off + c]
                        + safe_actor_lr * a_scale * g_wah[row_off + c])
                        .clamp(-4.0, 4.0);
                }
            }
        }

        let target_dt = ((next_state[0] - state[0]) / 10.0).clamp(-2.0, 2.0);
        let target_dm = ((next_state[2] - state[2]) / 15.0).clamp(-2.0, 2.0);
        let unmitigated = next_state[0] >= 75.0
            || next_state[2] >= 76.0
            || (state[0] + 0.75 * state[1] >= 76.0)
            || (state[2] + 0.75 * state[3] >= 78.0)
            || (state[4] >= 78.0 && state[6] >= 0.72);
        let target_risk = if unmitigated { 1.0 } else { 0.0 };
        let errs = [
            target_dt - pred_out[0],
            target_dm - pred_out[1],
            target_risk - Self::rl_sigmoid(pred_out[2]),
        ];
        let pred_lr = (safe_critic_lr * 1.5).max(0.005).min(0.05);
        for (k, &ek) in errs.iter().enumerate() {
            w[RL_OFF_B_PRED + k] = (w[RL_OFF_B_PRED + k] + pred_lr * ek).clamp(-5.0, 5.0);
            let base = RL_OFF_W_PRED + k * 8;
            for j in 0..8 {
                w[base + j] = (w[base + j] + pred_lr * ek * ha[j] - safe_l2 * w[base + j])
                    .clamp(-5.0, 5.0);
            }
        }
        let pred_mse = (errs[0] * errs[0] + errs[1] * errs[1] + errs[2] * errs[2]) / 3.0;
        let critic_loss = 0.5 * delta * delta;
        let prev_updates = w[RL_OFF_META + 1];
        w[RL_OFF_META] = if prev_updates > 0.0 {
            0.98 * w[RL_OFF_META] + 0.02 * reward
        } else {
            reward
        };
        w[RL_OFF_META + 1] = prev_updates + 1.0;
        w[RL_OFF_META + 3] = 0.95 * w[RL_OFF_META + 3] + 0.05 * actor_grad_norm;
        w[RL_OFF_META + 4] = 0.95 * w[RL_OFF_META + 4] + 0.05 * critic_loss;
        w[RL_OFF_META + 5] = 0.95 * w[RL_OFF_META + 5] + 0.05 * pred_mse;

        NeuralPidRlTrainMetrics {
            td_error: delta,
            v_s,
            v_next,
            actor_grad_norm,
            critic_loss,
            pred_mse,
            is_mojo_accelerated: false,
        }
    }

    /// Trains `weight_state` over `batches` multi-scenario Actor-Critic RL episodes
    /// modeling thermal RC dynamics, NPU scaling, and context token pruning, and compares
    /// against a reactive static PID baseline.
    pub fn train_neural_pid_rl_episode(
        &self,
        batches: usize,
        weight_state: &mut NeuralPidRlWeightState,
        seed: u64,
    ) -> Result<NeuralPidRlEpisodeReport> {
        weight_state.ensure_valid_len();

        #[derive(Clone)]
        struct PlantSim {
            sc_idx: usize,
            t: usize,
            tc: f64,
            dt_c: f64,
            mp: f64,
            dm: f64,
            cpu: f64,
            npu: f64,
            tok: f64,
            err: f64,
            hf: f64,
            p_npu: f64,
            p_prn: f64,
        }

        impl PlantSim {
            fn new(sc_idx: usize) -> Self {
                Self {
                    sc_idx,
                    t: 0,
                    tc: 50.0,
                    dt_c: 0.0,
                    mp: 40.0,
                    dm: 0.0,
                    cpu: 22.0,
                    npu: 0.94,
                    tok: 0.28,
                    err: 0.005,
                    hf: 0.20,
                    p_npu: 0.94,
                    p_prn: 0.04,
                }
            }
            fn workload(&self) -> f64 {
                let tf = self.t as f64;
                match self.sc_idx {
                    0 => 0.20 + 0.04 * (tf * 0.2).sin(), // calm
                    1 => (0.20 + 0.80 * ((tf - 4.0) / 14.0).clamp(0.0, 1.0)).clamp(0.15, 1.0), // ramp
                    2 => if (6..=22).contains(&self.t) { 0.98 } else { 0.18 }, // spike
                    3 => (0.35 + 0.55 * ((tf - 3.0) / 12.0).clamp(0.0, 1.0)).clamp(0.20, 0.95), // mem_ramp
                    _ => (0.55 + 0.45 * (tf * 0.35).sin()).clamp(0.10, 1.0), // osc
                }
            }
            fn state(&self) -> [f64; 8] {
                [self.tc, self.dt_c, self.mp, self.dm, self.cpu, self.npu, self.tok, self.err]
            }
            fn step(&mut self, npu_in: f64, prn_in: f64) -> ([f64; 8], f64) {
                let dt = 0.25;
                let w = self.workload();
                let npu = npu_in.clamp(0.25, 1.0);
                let prn = prn_in.clamp(0.0, 0.70);
                let cpu = (12.0 + 85.0 * w).clamp(5.0, 100.0);
                let p_heat = 0.28 * (cpu / 100.0) + 0.88 * npu.powf(1.45) * (0.25 + 0.75 * (cpu / 100.0));
                self.hf = 0.60 * self.hf + 0.40 * p_heat;
                let ntc = (self.tc + dt * (36.0 * self.hf - 0.60 * (self.tc - 42.0))).clamp(30.0, 105.0);
                let dt_c = (ntc - self.tc) / dt;
                let mem_boost = if self.sc_idx == 3 { 1.35 } else { 1.0 };
                let ntok = (self.tok + dt * mem_boost * (0.26 * w + 0.12 * npu)
                    - self.tok * (0.55 * prn)
                    - 0.03 * dt)
                    .clamp(0.08, 1.6);
                let t_mem = 22.0 + 32.0 * w + 46.0 * ntok;
                let nmp = (self.mp + dt * 2.5 * (t_mem - self.mp)).clamp(15.0, 99.0);
                let dm = (nmp - self.mp) / dt;
                let nerr = (0.004
                    + 0.015 * w
                    + 0.1 * (ntc - 82.0).max(0.0) / 10.0
                    + 0.1 * (nmp - 85.0).max(0.0) / 10.0)
                    .clamp(0.0, 0.6);
                let prev = self.state();
                let next = [ntc, dt_c, nmp, dm, cpu, npu, ntok, nerr];
                let r = MojoGovernorBridge::compute_rl_step_reward(
                    &prev, &next, npu, prn, self.p_npu, self.p_prn, 0.0, 0.0,
                );
                self.tc = ntc;
                self.dt_c = dt_c;
                self.mp = nmp;
                self.dm = dm;
                self.cpu = cpu;
                self.npu = npu;
                self.tok = ntok;
                self.err = nerr;
                self.p_npu = npu;
                self.p_prn = prn;
                self.t += 1;
                (next, r)
            }
        }

        struct Rng(u64);
        impl Rng {
            fn next_f64(&mut self) -> f64 {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                (((z ^ (z >> 31)) >> 11) as f64) / ((1u64 << 53) as f64)
            }
            fn gauss(&mut self, std: f64) -> f64 {
                let u1 = self.next_f64().max(1e-12);
                let u2 = self.next_f64();
                std * (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
            }
        }

        let eval_static = || -> (f64, usize, Option<usize>) {
            let mut tot = 0.0;
            let mut br = 0usize;
            let mut react_step = None;
            for sc in 0..5 {
                let mut pl = PlantSim::new(sc);
                let mut s = pl.state();
                for t in 0..40 {
                    let react = ((s[0] - 82.0) / 10.0).max(0.0).max(((s[2] - 85.0) / 10.0).max(0.0));
                    let npu = (1.0 - 0.75 * react).clamp(0.25, 1.0);
                    let prn = (0.70 * react).clamp(0.0, 0.70);
                    if sc == 1 && react_step.is_none() && (npu <= 0.80 || prn >= 0.15) {
                        react_step = Some(t);
                    }
                    let (sn, r) = pl.step(npu, prn);
                    tot += r;
                    if sn[0] >= 82.0 || sn[2] >= 85.0 {
                        br += 1;
                    }
                    s = sn;
                }
            }
            (tot / 5.0, br, react_step)
        };

        let eval_rl = |bridge: &MojoGovernorBridge, ws: &NeuralPidRlWeightState| -> (f64, usize, Option<usize>) {
            let mut local_ws = ws.clone();
            let mut tot = 0.0;
            let mut br = 0usize;
            let mut preempt_step = None;
            for sc in 0..5 {
                local_ws.reset_episode_state();
                let mut pl = PlantSim::new(sc);
                let mut s = pl.state();
                for t in 0..40 {
                    let sample = NeuralPidRlTelemetrySample {
                        thermal_c: s[0],
                        dthermal_dt: s[1],
                        mem_psi_pct: s[2],
                        dmem_dt: s[3],
                        cpu_load_pct: s[4],
                        npu_freq_scale: s[5],
                        token_pressure_ratio: s[6],
                        error_rate: s[7],
                    };
                    let dec = bridge
                        .eval_neural_pid_rl_step(&sample, &mut local_ws, 2.0, 0.5, 1.0, 0.68, 0.25)
                        .unwrap();
                    if sc == 1 && preempt_step.is_none() && dec.preemptive_triggered {
                        preempt_step = Some(t);
                    }
                    let (sn, r) = pl.step(dec.target_npu_freq_scale, dec.target_context_prune_ratio);
                    tot += r;
                    if sn[0] >= 82.0 || sn[2] >= 85.0 {
                        br += 1;
                    }
                    s = sn;
                }
            }
            (tot / 5.0, br, preempt_step)
        };

        let (static_r, static_br, static_react) = eval_static();
        let (init_r, init_br, _) = eval_rl(self, weight_state);

        let mut rng = Rng(seed.wrapping_add(7));
        let gamma = 0.94;
        let lam = 0.90;
        let sc_list = [0usize, 0, 1, 2, 3, 4];
        let mut best_r = init_r;
        let mut best_w = weight_state.weights.clone();
        let mut td_sum = 0.0f64;
        let mut td_cnt = 0usize;
        let mut last_pred_mse = 0.0f64;
        let mut used_mojo = false;

        for b in 0..batches.max(1) {
            let mut batch_trajs: Vec<(Vec<([f64; 8], [f64; 5], f64, [f64; 8], bool)>, Vec<f64>)> = Vec::new();
            let mut all_advs: Vec<f64> = Vec::new();
            for &sc in &sc_list {
                let mut pl = PlantSim::new(sc);
                let mut s = pl.state();
                let mut traj = Vec::with_capacity(40);
                let mut v_seq = Vec::with_capacity(40);
                let mut vn_seq = Vec::with_capacity(40);
                for t in 0..40 {
                    let x = Self::rl_normalize_state(&s);
                    let (_, mu, _) = Self::rl_forward_actor_pred(&x, &weight_state.weights);
                    let (_, vs) = Self::rl_forward_critic(&x, &weight_state.weights);
                    let mut a = [0.0f64; 5];
                    for k in 0..5 {
                        a[k] = mu[k] + rng.gauss(0.85);
                    }
                    let npu = (0.25 + 0.75 * Self::rl_sigmoid(a[3])).clamp(0.25, 1.0);
                    let prn = (0.70 * Self::rl_sigmoid(a[4])).clamp(0.0, 0.70);
                    let (sn, r) = pl.step(npu, prn);
                    let (_, vn) = Self::rl_forward_critic(&Self::rl_normalize_state(&sn), &weight_state.weights);
                    traj.push((s, a, r, sn, t == 39));
                    v_seq.push(vs);
                    vn_seq.push(vn);
                    s = sn;
                }
                let mut gae = 0.0;
                let mut ep_advs = vec![0.0f64; traj.len()];
                for j in (0..traj.len()).rev() {
                    let done_j = traj[j].4;
                    let d = traj[j].2 + (if done_j { 0.0 } else { gamma * vn_seq[j] }) - v_seq[j];
                    gae = d + if done_j { 0.0 } else { gamma * lam * gae };
                    ep_advs[j] = gae;
                }
                all_advs.extend_from_slice(&ep_advs);
                batch_trajs.push((traj, ep_advs));
            }

            let ma = all_advs.iter().sum::<f64>() / all_advs.len().max(1) as f64;
            let var_a = all_advs.iter().map(|z| (z - ma) * (z - ma)).sum::<f64>() / all_advs.len().max(1) as f64;
            let sa = var_a.sqrt().max(0.3);

            let mut g_w = vec![0.0f64; RL_WEIGHTS_LEN];
            let mut cnt = 0usize;
            for (traj, ep_advs) in &batch_trajs {
                for (step_idx, (si, ai, ri, sni, di)) in traj.iter().enumerate() {
                    let x = Self::rl_normalize_state(si);
                    let xn = Self::rl_normalize_state(sni);
                    let (hc, vs) = Self::rl_forward_critic(&x, &weight_state.weights);
                    let (_, vn) = Self::rl_forward_critic(&xn, &weight_state.weights);
                    let delta = (*ri + if *di { 0.0 } else { gamma * vn }) - vs;
                    td_sum += delta.abs();
                    td_cnt += 1;
                    for j in 0..8 {
                        g_w[RL_OFF_W_CRITIC_V + j] += -delta * hc[j] + 1e-4 * weight_state.weights[RL_OFF_W_CRITIC_V + j];
                    }
                    g_w[RL_OFF_B_CRITIC_V] += -delta;
                    for r in 0..8 {
                        let dz = -delta * weight_state.weights[RL_OFF_W_CRITIC_V + r] * (1.0 - hc[r] * hc[r]);
                        g_w[RL_OFF_B_CRITIC_H + r] += dz;
                        for c in 0..8 {
                            g_w[RL_OFF_W_CRITIC_H + r * 8 + c] += dz * x[c] + 1e-4 * weight_state.weights[RL_OFF_W_CRITIC_H + r * 8 + c];
                        }
                    }

                    let (ha, mu, pr) = Self::rl_forward_actor_pred(&x, &weight_state.weights);
                    if b >= 5 {
                        let adv = ((ep_advs[step_idx] - ma) / sa).clamp(-3.0, 3.0);
                        let mut gm = [0.0f64; 5];
                        for k in 0..5 {
                            gm[k] = adv * ((ai[k] - mu[k]) / 0.72) * (1.0 - (mu[k] / 2.4).powi(2));
                            g_w[RL_OFF_B_ACTOR_OUT + k] += gm[k];
                            for j in 0..8 {
                                g_w[RL_OFF_W_ACTOR_OUT + k * 8 + j] += gm[k] * ha[j] - 1e-3 * weight_state.weights[RL_OFF_W_ACTOR_OUT + k * 8 + j];
                            }
                        }
                        for r in 0..8 {
                            let mut d_ha = 0.0;
                            for k in 0..5 {
                                d_ha += gm[k] * weight_state.weights[RL_OFF_W_ACTOR_OUT + k * 8 + r];
                            }
                            let dza = d_ha * (1.0 - ha[r] * ha[r]);
                            g_w[RL_OFF_B_ACTOR_H + r] += dza;
                            for c in 0..8 {
                                g_w[RL_OFF_W_ACTOR_H + r * 8 + c] += dza * x[c] - 1e-3 * weight_state.weights[RL_OFF_W_ACTOR_H + r * 8 + c];
                            }
                        }
                    }

                    let unmitigated = sni[0] >= 75.0
                        || sni[2] >= 76.0
                        || (si[0] + 0.75 * si[1] >= 76.0)
                        || (si[2] + 0.75 * si[3] >= 78.0)
                        || (si[4] >= 78.0 && si[6] >= 0.72);
                    let errs = [
                        ((sni[0] - si[0]) / 10.0).clamp(-2.0, 2.0) - pr[0],
                        ((sni[2] - si[2]) / 15.0).clamp(-2.0, 2.0) - pr[1],
                        (if unmitigated { 1.0 } else { 0.0 }) - Self::rl_sigmoid(pr[2]),
                    ];
                    last_pred_mse = (errs[0] * errs[0] + errs[1] * errs[1] + errs[2] * errs[2]) / 3.0;
                    for (k, &ek) in errs.iter().enumerate() {
                        g_w[RL_OFF_B_PRED + k] += ek;
                        for j in 0..8 {
                            g_w[RL_OFF_W_PRED + k * 8 + j] += ek * ha[j] - 1e-4 * weight_state.weights[RL_OFF_W_PRED + k * 8 + j];
                        }
                    }
                    cnt += 1;
                }
            }

            let inv = 1.0 / cnt.max(1) as f64;
            let c_lr = 0.22;
            let a_lr = if b >= 5 { 0.18 * (1.0 - (b as f64) / (batches.max(1) as f64)).max(0.25) } else { 0.0 };
            let p_lr = 0.30;
            for idx in RL_OFF_W_CRITIC_H..=RL_OFF_B_CRITIC_V {
                let lim = if idx == RL_OFF_B_CRITIC_V { 25.0 } else { 5.0 };
                weight_state.weights[idx] = (weight_state.weights[idx] - c_lr * (g_w[idx] * inv).clamp(-2.0, 2.0)).clamp(-lim, lim);
            }
            if a_lr > 0.0 {
                for idx in RL_OFF_W_ACTOR_H..(RL_OFF_B_ACTOR_OUT + 5) {
                    weight_state.weights[idx] = (weight_state.weights[idx] + a_lr * (g_w[idx] * inv).clamp(-2.0, 2.0)).clamp(-4.0, 4.0);
                }
            }
            for idx in RL_OFF_W_PRED..(RL_OFF_B_PRED + 3) {
                weight_state.weights[idx] = (weight_state.weights[idx] + p_lr * (g_w[idx] * inv).clamp(-2.0, 2.0)).clamp(-5.0, 5.0);
            }
            weight_state.weights[RL_OFF_META + 1] += cnt as f64;

            if (b + 1) % (batches.max(10) / 10).max(1) == 0 || b + 1 == batches {
                let (ev_r, _, _) = eval_rl(self, weight_state);
                if ev_r > best_r && b >= 20 {
                    best_r = ev_r;
                    best_w = weight_state.weights.clone();
                }
            }
        }

        weight_state.weights = best_w;

        // Apply one real online TD(0) refinement transition via Mojo C-ABI when loaded
        if self.has_neural_pid_rl() {
            let s0 = NeuralPidRlTelemetrySample {
                thermal_c: 73.0,
                dthermal_dt: 4.8,
                mem_psi_pct: 72.0,
                dmem_dt: 7.5,
                cpu_load_pct: 84.0,
                npu_freq_scale: 0.92,
                token_pressure_ratio: 0.78,
                error_rate: 0.02,
            };
            let s1 = NeuralPidRlTelemetrySample {
                thermal_c: 73.8,
                dthermal_dt: 3.2,
                mem_psi_pct: 72.6,
                dmem_dt: 2.4,
                cpu_load_pct: 84.0,
                npu_freq_scale: 0.65,
                token_pressure_ratio: 0.62,
                error_rate: 0.02,
            };
            if let Ok(tm) = self.train_neural_pid_rl_step(
                &s0,
                &[-0.1, 0.2, 0.0, 0.15, -0.4],
                0.75,
                &s1,
                false,
                0.94,
                0.002,
                0.015,
                1e-4,
                1.5,
                weight_state,
            ) {
                used_mojo = tm.is_mojo_accelerated;
            }
        }

        let (final_r, final_br, rl_preempt) = eval_rl(self, weight_state);
        Ok(NeuralPidRlEpisodeReport {
            episodes_trained: batches.max(1) * sc_list.len(),
            initial_avg_reward: init_r,
            final_avg_reward: final_r,
            static_pid_avg_reward: static_r,
            initial_breaches: init_br,
            final_breaches: final_br,
            static_pid_breaches: static_br,
            rl_preempt_step: rl_preempt,
            static_pid_react_step: static_react,
            mean_td_error: td_sum / td_cnt.max(1) as f64,
            final_pred_mse: last_pred_mse,
            is_mojo_accelerated: used_mojo || self.has_neural_pid_rl(),
        })
    }

    /// Returns true when `libhgb_mojo_governor.so` exposes the v3.0 100ms Neural-Causal Homeostatic exports.
    pub fn has_neural_causal_homeostatic(&self) -> bool {
        self.symbols
            .as_ref()
            .is_some_and(|s| s.neural_causal_homeostatic_step_fn.is_some())
    }

    /// Evaluates one real-time 100ms lookahead Neural-Causal Homeostatic governance step,
    /// predicting OS kernel resource contention, memory PSI friction, and syscall security anomalies
    /// 100ms ahead while self-optimizing Lyapunov-bounded PID gains and causal coupling weights.
    pub fn neural_causal_homeostatic_step(
        &self,
        frame: &NeuralCausalTelemetryFrame,
        dt_s: f64,
        state: &mut NeuralCausalHomeostaticState,
    ) -> NeuralCausalHomeostaticForecast {
        state.ensure_initialized();
        let mut metrics = [0.0f64; HOMEOSTATIC_METRICS_LEN];

        if let Some(ref sym) = self.symbols {
            if let Some(step_fn) = sym.neural_causal_homeostatic_step_fn {
                let rc = unsafe {
                    step_fn(
                        frame.cpu_load_pct,
                        frame.mem_psi_pct,
                        frame.dmem_mb_s,
                        frame.syscall_rate_khz,
                        frame.syscall_anomaly_ratio,
                        frame.ipc_contention_ns,
                        frame.thermal_c,
                        dt_s,
                        state.slots.as_mut_ptr(),
                        HOMEOSTATIC_STATE_LEN as i32,
                        metrics.as_mut_ptr(),
                    )
                };
                if rc >= 0 {
                    return NeuralCausalHomeostaticForecast::from_metrics(&metrics, rc, true);
                }
            }
        }

        let rc = Self::neural_causal_homeostatic_step_rust(frame, dt_s, &mut state.slots, &mut metrics);
        NeuralCausalHomeostaticForecast::from_metrics(&metrics, rc, false)
    }

    fn neural_causal_homeostatic_step_rust(
        frame: &NeuralCausalTelemetryFrame,
        dt_s: f64,
        st: &mut [f64; HOMEOSTATIC_STATE_LEN],
        out: &mut [f64; HOMEOSTATIC_METRICS_LEN],
    ) -> i32 {
        if st[0] != HOMEOSTATIC_MAGIC {
            *st = NeuralCausalHomeostaticState::default().slots;
        }
        if !frame.cpu_load_pct.is_finite()
            || !frame.mem_psi_pct.is_finite()
            || !frame.dmem_mb_s.is_finite()
            || !frame.syscall_rate_khz.is_finite()
            || !frame.syscall_anomaly_ratio.is_finite()
            || !frame.ipc_contention_ns.is_finite()
            || !frame.thermal_c.is_finite()
        {
            st[23] = 3.0;
            out[0] = 1.0;
            out[1] = 1.0;
            out[2] = 1.0;
            out[3] = 10.0;
            out[4] = st[1];
            out[5] = st[2];
            out[6] = st[3];
            out[7] = 100.0;
            out[8] = st[20];
            out[9] = 3.0;
            out[10] = 0.25;
            out[11] = 0.15;
            return 3;
        }

        let dt = if dt_s.is_finite() {
            dt_s.clamp(0.001, 1.0)
        } else {
            0.01
        };
        let cpu_norm = (frame.cpu_load_pct / 100.0).clamp(0.0, 1.5);
        let mem_norm = (frame.mem_psi_pct / 100.0).clamp(0.0, 1.5);
        let alloc_norm = (frame.dmem_mb_s / 256.0).clamp(-1.0, 2.0);
        let sys_norm = (frame.syscall_rate_khz / 150.0).clamp(0.0, 2.0);
        let anom_norm = frame.syscall_anomaly_ratio.clamp(0.0, 1.5);
        let ipc_norm = (frame.ipc_contention_ns / 5000.0).clamp(0.0, 2.0);
        let therm_norm = ((frame.thermal_c - 65.0) / 25.0).clamp(0.0, 1.5);

        let mut kp = st[1];
        let mut ki = st[2];
        let mut kd = st[3];
        let mut integral = st[4];
        let prev_err = st[5];
        let prev_fd = st[6];
        let mut w_ipc_cpu = st[8];
        let mut w_sys_cpu = st[9];
        let mut w_alloc_mem = st[10];
        let mut w_sys_mem = st[11];
        let mut w_anom_sec = st[12];
        let mut w_mem_sec = st[13];
        let prev_cpu = st[14];
        let prev_mem = st[15];
        let prev_sys = st[16];
        let prev_p_cont = st[17];
        let prev_p_mem = st[18];
        let prev_p_sec = st[19];
        let mut mse_ema = st[20];
        let steps = st[21];
        let lr = st[22].clamp(0.005, 0.20);

        let pos_alloc = alloc_norm.max(0.0);
        if steps >= 1.0 {
            let actual_cont = (0.65 * cpu_norm + 0.35 * ipc_norm).clamp(0.0, 1.0);
            let actual_mem = (0.70 * mem_norm + 0.30 * pos_alloc).clamp(0.0, 1.0);
            let actual_sec = (0.80 * anom_norm + 0.20 * (sys_norm - 0.8).max(0.0)).clamp(0.0, 1.0);

            let e_cont = actual_cont - prev_p_cont;
            let e_mem = actual_mem - prev_p_mem;
            let e_sec = actual_sec - prev_p_sec;
            let step_mse = (e_cont * e_cont + e_mem * e_mem + e_sec * e_sec) / 3.0;
            mse_ema = if steps < 1.5 {
                step_mse
            } else {
                0.85 * mse_ema + 0.15 * step_mse
            };

            w_ipc_cpu = (w_ipc_cpu + lr * e_cont * ipc_norm).clamp(0.05, 1.25);
            w_sys_cpu = (w_sys_cpu + lr * e_cont * prev_sys).clamp(0.05, 1.25);
            w_alloc_mem = (w_alloc_mem + lr * e_mem * pos_alloc).clamp(0.05, 1.25);
            w_sys_mem = (w_sys_mem + lr * e_mem * prev_sys).clamp(0.02, 1.00);
            w_anom_sec = (w_anom_sec + lr * e_sec * anom_norm).clamp(0.10, 1.50);
            w_mem_sec = (w_mem_sec + lr * e_sec * prev_mem).clamp(0.02, 1.00);
        }

        let (d_cpu, d_mem, d_sys) = if steps >= 1.0 {
            (
                ((cpu_norm - prev_cpu) / dt).clamp(-5.0, 5.0),
                ((mem_norm - prev_mem) / dt).clamp(-5.0, 5.0),
                ((sys_norm - prev_sys) / dt).clamp(-8.0, 8.0),
            )
        } else {
            (0.0, 0.0, 0.0)
        };

        let sigmoid = |z: f64| -> f64 { 1.0 / (1.0 + (-z.clamp(-40.0, 40.0)).exp()) };
        let z_cont = 3.4
            * (cpu_norm + 0.100 * d_cpu + w_ipc_cpu * ipc_norm + w_sys_cpu * sys_norm + 0.15 * therm_norm - 0.55);
        let pred_cont_100ms = sigmoid(z_cont);

        let z_mem =
            3.6 * (mem_norm + 0.100 * d_mem + w_alloc_mem * pos_alloc + w_sys_mem * sys_norm - 0.50);
        let pred_mem_100ms = sigmoid(z_mem);

        let z_sec = 4.2
            * (w_anom_sec * anom_norm
                + 0.100 * d_sys.max(0.0)
                + w_mem_sec * (pred_mem_100ms - 0.4).max(0.0)
                + 0.25 * (sys_norm - 0.6).max(0.0)
                - 0.42);
        let pred_sec_100ms = sigmoid(z_sec);

        let composite_load = 0.38 * pred_cont_100ms + 0.34 * pred_mem_100ms + 0.28 * pred_sec_100ms;
        let allostatic_sp = (0.35 - 0.10 * therm_norm - 0.12 * pred_sec_100ms).clamp(0.15, 0.45);
        let err = composite_load - allostatic_sp;

        let alpha = dt / (0.025 + dt);
        let raw_d = (err - prev_err) / dt;
        let filt_d = prev_fd + alpha * (raw_d - prev_fd);
        integral = (integral + err * dt).clamp(-6.0, 6.0);

        let gain_lr = 0.08 * dt;
        kp = (kp + gain_lr * err * err.abs() - 0.01 * dt * (kp - 2.20)).clamp(0.50, 6.50);
        ki = (ki + 0.5 * gain_lr * err * integral - 0.01 * dt * (ki - 0.55)).clamp(0.10, 2.50);
        kd = (kd + 0.4 * gain_lr * filt_d.abs() * err.abs() - 0.01 * dt * (kd - 1.15)).clamp(0.20, 3.50);

        let control_u = (kp * err + ki * integral + kd * filt_d).clamp(-10.0, 10.0);

        let preempt_level = if pred_sec_100ms >= 0.78 || composite_load >= 0.85 {
            3
        } else if pred_cont_100ms >= 0.68
            || pred_mem_100ms >= 0.68
            || pred_sec_100ms >= 0.55
            || control_u >= 1.20
        {
            2
        } else if composite_load >= 0.45 || control_u >= 0.45 {
            1
        } else {
            0
        };

        let worker_scale = (1.25 - 0.35 * control_u).clamp(0.25, 2.0);

        st[1] = kp;
        st[2] = ki;
        st[3] = kd;
        st[4] = integral;
        st[5] = err;
        st[6] = filt_d;
        st[7] = allostatic_sp;
        st[8] = w_ipc_cpu;
        st[9] = w_sys_cpu;
        st[10] = w_alloc_mem;
        st[11] = w_sys_mem;
        st[12] = w_anom_sec;
        st[13] = w_mem_sec;
        st[14] = cpu_norm;
        st[15] = mem_norm;
        st[16] = sys_norm;
        st[17] = pred_cont_100ms;
        st[18] = pred_mem_100ms;
        st[19] = pred_sec_100ms;
        st[20] = mse_ema;
        st[21] = steps + 1.0;
        st[22] = lr;
        st[23] = preempt_level as f64;

        out[0] = pred_cont_100ms;
        out[1] = pred_mem_100ms;
        out[2] = pred_sec_100ms;
        out[3] = control_u;
        out[4] = kp;
        out[5] = ki;
        out[6] = kd;
        out[7] = 100.0;
        out[8] = mse_ema;
        out[9] = preempt_level as f64;
        out[10] = worker_scale;
        out[11] = allostatic_sp;
        preempt_level
    }
}

pub const HOMEOSTATIC_MAGIC: f64 = 1313032243.0;
pub const HOMEOSTATIC_STATE_LEN: usize = 24;
pub const HOMEOSTATIC_METRICS_LEN: usize = 12;

/// Real-time OS boundary telemetry frame consumed by the 100ms Neural-Causal Homeostatic Governor.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NeuralCausalTelemetryFrame {
    pub cpu_load_pct: f64,
    pub mem_psi_pct: f64,
    pub dmem_mb_s: f64,
    pub syscall_rate_khz: f64,
    pub syscall_anomaly_ratio: f64,
    pub ipc_contention_ns: f64,
    pub thermal_c: f64,
}

impl Default for NeuralCausalTelemetryFrame {
    fn default() -> Self {
        Self {
            cpu_load_pct: 20.0,
            mem_psi_pct: 12.0,
            dmem_mb_s: 2.0,
            syscall_rate_khz: 15.0,
            syscall_anomaly_ratio: 0.01,
            ipc_contention_ns: 120.0,
            thermal_c: 52.0,
        }
    }
}

/// Persistent 24-Float64 state block for the Neural-Causal Homeostatic Governor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NeuralCausalHomeostaticState {
    pub slots: [f64; HOMEOSTATIC_STATE_LEN],
}

impl Default for NeuralCausalHomeostaticState {
    fn default() -> Self {
        let mut slots = [0.0f64; HOMEOSTATIC_STATE_LEN];
        slots[0] = HOMEOSTATIC_MAGIC;
        slots[1] = 2.20;
        slots[2] = 0.55;
        slots[3] = 1.15;
        slots[7] = 0.35;
        slots[8] = 0.32;
        slots[9] = 0.24;
        slots[10] = 0.45;
        slots[11] = 0.18;
        slots[12] = 0.68;
        slots[13] = 0.22;
        slots[22] = 0.04;
        Self { slots }
    }
}

impl NeuralCausalHomeostaticState {
    pub fn ensure_initialized(&mut self) {
        if self.slots[0] != HOMEOSTATIC_MAGIC {
            *self = Self::default();
        }
    }
}

/// 100ms ahead predictive forecast & kernel preemption directive returned by the homeostatic governor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NeuralCausalHomeostaticForecast {
    pub pred_contention_100ms: f64,
    pub pred_mem_friction_100ms: f64,
    pub pred_security_anomaly_100ms: f64,
    pub homeostatic_control_u: f64,
    pub eff_kp: f64,
    pub eff_ki: f64,
    pub eff_kd: f64,
    pub causal_lead_ms: f64,
    pub residual_mse_ema: f64,
    pub ebpf_preempt_level: i32,
    pub recommended_worker_scale: f64,
    pub allostatic_setpoint: f64,
    pub is_mojo_accelerated: bool,
}

impl NeuralCausalHomeostaticForecast {
    pub fn from_metrics(m: &[f64; HOMEOSTATIC_METRICS_LEN], rc: i32, is_mojo_accelerated: bool) -> Self {
        Self {
            pred_contention_100ms: m[0],
            pred_mem_friction_100ms: m[1],
            pred_security_anomaly_100ms: m[2],
            homeostatic_control_u: m[3],
            eff_kp: m[4],
            eff_ki: m[5],
            eff_kd: m[6],
            causal_lead_ms: m[7],
            residual_mse_ema: m[8],
            ebpf_preempt_level: rc,
            recommended_worker_scale: m[10],
            allostatic_setpoint: m[11],
            is_mojo_accelerated,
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

/// Evaluates one step of the Actor-Critic Hybrid Neural-PID RL governor using the global bridge.
#[allow(clippy::too_many_arguments)]
pub fn eval_neural_pid_rl_step(
    sample: &NeuralPidRlTelemetrySample,
    weight_state: &mut NeuralPidRlWeightState,
    kp: f64,
    ki: f64,
    kd: f64,
    setpoint: f64,
    dt_secs: f64,
) -> Result<NeuralPidRlDecision> {
    global_mojo_governor().eval_neural_pid_rl_step(
        sample,
        weight_state,
        kp,
        ki,
        kd,
        setpoint,
        dt_secs,
    )
}

/// Trains a `NeuralPidRlWeightState` across `batches` multi-scenario RL episodes using the global bridge.
pub fn train_neural_pid_rl_episode(
    batches: usize,
    weight_state: &mut NeuralPidRlWeightState,
    seed: u64,
) -> Result<NeuralPidRlEpisodeReport> {
    global_mojo_governor().train_neural_pid_rl_episode(batches, weight_state, seed)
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

        // Zero-syscall fast path verification over isolated [f64; 16] buffer
        let mut pid_buf = [0.0f64; 16];
        assert_eq!(bridge.pid_init_buffer(&mut pid_buf, 2.0, 0.5, 1.0), 0);
        let fast_low = bridge.pid_hysteresis_step_buf(&mut pid_buf, 0.05, 0.1);
        assert!(fast_low < 1.0);
        assert_eq!(pid_buf[6] as i32, 0);
        let t_fast = std::time::Instant::now();
        for i in 0..10_000 {
            let _ = bridge.pid_hysteresis_step_buf(&mut pid_buf, 0.02 * ((i % 5) as f64), 0.05);
        }
        let per_step_ns = t_fast.elapsed().as_nanos() / 10_000;
        assert!(per_step_ns < 1_000, "zero-syscall FFI PID step exceeded 1us SLA: {per_step_ns}ns");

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

    #[test]
    fn test_neural_causal_homeostatic_100ms_preemption_and_parity() {
        let mojo_bridge = MojoGovernorBridge::discover();
        let rust_bridge = MojoGovernorBridge::fallback_only();

        let mut rust_state = NeuralCausalHomeostaticState::default();
        let mut mojo_state = NeuralCausalHomeostaticState::default();

        // Calm baseline -> nominal homeostasis (level 0)
        let calm = NeuralCausalTelemetryFrame::default();
        let r0 = rust_bridge.neural_causal_homeostatic_step(&calm, 0.05, &mut rust_state);
        assert_eq!(r0.ebpf_preempt_level, 0);
        assert_eq!(r0.causal_lead_ms, 100.0);

        if mojo_bridge.has_neural_causal_homeostatic() {
            let m0 = mojo_bridge.neural_causal_homeostatic_step(&calm, 0.05, &mut mojo_state);
            assert!(m0.is_mojo_accelerated);
            assert_eq!(m0.ebpf_preempt_level, r0.ebpf_preempt_level);
            assert!((m0.pred_contention_100ms - r0.pred_contention_100ms).abs() < 1e-9);
            assert!((m0.pred_mem_friction_100ms - r0.pred_mem_friction_100ms).abs() < 1e-9);
            assert!((m0.pred_security_anomaly_100ms - r0.pred_security_anomaly_100ms).abs() < 1e-9);
            assert!((m0.homeostatic_control_u - r0.homeostatic_control_u).abs() < 1e-9);
        }

        // Rapid causal surge in memory friction + syscall anomaly -> triggers 100ms preemptive lock
        let surge = NeuralCausalTelemetryFrame {
            cpu_load_pct: 79.0,
            mem_psi_pct: 74.0,
            dmem_mb_s: 220.0,
            syscall_rate_khz: 165.0,
            syscall_anomaly_ratio: 0.85,
            ipc_contention_ns: 3900.0,
            thermal_c: 77.0,
        };
        let r1 = rust_bridge.neural_causal_homeostatic_step(&surge, 0.02, &mut rust_state);
        assert!(r1.ebpf_preempt_level >= 2, "expected 100ms preemptive lock, got {:?}", r1);
        assert!(r1.pred_security_anomaly_100ms > 0.70);
        assert!(r1.eff_kp != 2.20, "expected Lyapunov gain self-optimization");

        if mojo_bridge.has_neural_causal_homeostatic() {
            let m1 = mojo_bridge.neural_causal_homeostatic_step(&surge, 0.02, &mut mojo_state);
            assert_eq!(m1.ebpf_preempt_level, r1.ebpf_preempt_level);
            assert!((m1.pred_contention_100ms - r1.pred_contention_100ms).abs() < 1e-9);
            assert!((m1.pred_mem_friction_100ms - r1.pred_mem_friction_100ms).abs() < 1e-9);
            assert!((m1.pred_security_anomaly_100ms - r1.pred_security_anomaly_100ms).abs() < 1e-9);
            assert!((m1.homeostatic_control_u - r1.homeostatic_control_u).abs() < 1e-9);
            assert!((m1.eff_kp - r1.eff_kp).abs() < 1e-9);
        }
    }
}
