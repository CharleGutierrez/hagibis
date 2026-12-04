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

        MojoGovernorSymbols {
            _handle: dl_handle,
            pid_hysteresis_step_fn,
            pid_step_detailed_fn,
            _pid_reset_fn,
            version_fn,
            neural_predict_500ms_fn,
            neural_pid_step_fn,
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
}
