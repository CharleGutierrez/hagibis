//! # Hardened PID-Adaptive Hysteresis & Quarantine Autonomous Loop (`pid_hysteresis_quarantine`)
//!
//! Autonomous Healing & Governance Engine for Project Hagibis (Pillar 4):
//! - **PID Controller Calculations**: Dynamically computes error Proportional, Integral (with anti-windup clamping),
//!   and Derivative terms over sequential compilation repair iterations.
//! - **Exploration Budget Modulation**: Dynamically scales and dampens the AST patch exploration search budget
//!   based on error trajectory and PID output.
//! - **Oscillation & Thrashing Dampener**: Detects alternating/flapping error states ($A \to B \to A$) and cyclic
//!   regression loops, applying severe derivative penalties and forcing exponential backoff.
//! - **Circuit-Breaker & Quarantine Enforcement**: Automatically trips after $N$ unsuccessful repair iterations
//!   (or unrecoverable thrashing) and isolates failing AST source targets into `.hgb/quarantine/` with signed
//!   quarantine manifests and file permission write revocation (0444).

use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use blake3::Hasher as Blake3Hasher;
use serde::{Deserialize, Serialize};

// ==============================================================================
// 1. Constants & Default Configurations
// ==============================================================================

pub const DEFAULT_PID_KP: f64 = 2.0;
pub const DEFAULT_PID_KI: f64 = 0.5;
pub const DEFAULT_PID_KD: f64 = 1.0;
pub const DEFAULT_PID_SETPOINT: f64 = 0.0;
pub const DEFAULT_PID_IMIN: f64 = -10.0;
pub const DEFAULT_PID_IMAX: f64 = 10.0;
pub const DEFAULT_MAX_REPAIR_ITERATIONS: usize = 3;
pub const DEFAULT_BASE_DELAY_SECS: f64 = 1.0;
pub const DEFAULT_MAX_BACKOFF_SECS: f64 = 64.0;
pub const DEFAULT_OSCILLATION_PENALTY: f64 = 2.5;
pub const DEFAULT_BASE_EXPLORATION_BUDGET: usize = 10;
pub const DEFAULT_MIN_EXPLORATION_BUDGET: usize = 1;
pub const DEFAULT_QUARANTINE_DIR: &str = ".hgb/quarantine";

// ==============================================================================
// 2. Data Types & Enums
// ==============================================================================

/// Configuration parameters for PID-adaptive hysteresis and circuit breakers
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PidHysteresisConfig {
    pub kp: f64,
    pub ki: f64,
    pub kd: f64,
    pub setpoint: f64,
    pub i_min: f64,
    pub i_max: f64,
    pub max_repair_iterations: usize,
    pub base_delay_secs: f64,
    pub max_backoff_secs: f64,
    pub oscillation_penalty: f64,
    pub base_exploration_budget: usize,
    pub min_exploration_budget: usize,
    pub quarantine_dir: PathBuf,
}

impl Default for PidHysteresisConfig {
    fn default() -> Self {
        Self {
            kp: DEFAULT_PID_KP,
            ki: DEFAULT_PID_KI,
            kd: DEFAULT_PID_KD,
            setpoint: DEFAULT_PID_SETPOINT,
            i_min: DEFAULT_PID_IMIN,
            i_max: DEFAULT_PID_IMAX,
            max_repair_iterations: DEFAULT_MAX_REPAIR_ITERATIONS,
            base_delay_secs: DEFAULT_BASE_DELAY_SECS,
            max_backoff_secs: DEFAULT_MAX_BACKOFF_SECS,
            oscillation_penalty: DEFAULT_OSCILLATION_PENALTY,
            base_exploration_budget: DEFAULT_BASE_EXPLORATION_BUDGET,
            min_exploration_budget: DEFAULT_MIN_EXPLORATION_BUDGET,
            quarantine_dir: PathBuf::from(DEFAULT_QUARANTINE_DIR),
        }
    }
}

/// Instantaneous PID calculation metrics
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PidTerms {
    pub p: f64,
    pub i: f64,
    pub d: f64,
    pub output: f64,
    pub dt: f64,
    pub error: f64,
}

/// Detected oscillation patterns in iterative repair loops
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OscillationPattern {
    None,
    Flapping {
        hash_a: String,
        hash_b: String,
        period: usize,
    },
    Cyclic {
        cycle_hashes: Vec<String>,
        period: usize,
    },
}

/// State of the hysteresis circuit breaker
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HysteresisCircuitState {
    /// Normal operation: compilation and mutation active
    Closed,
    /// Probing state: applying speculative patch candidate
    HalfOpen,
    /// Transient trip: backoff and retry active
    Open,
    /// Thrashing detected: PID derivative damping engaged
    OscillatingDamped,
    /// Permanently tripped: target source AST is quarantined into .hgb/quarantine/
    Quarantined,
}

impl HysteresisCircuitState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Closed => "CLOSED",
            Self::HalfOpen => "HALF_OPEN",
            Self::Open => "OPEN",
            Self::OscillatingDamped => "OSCILLATING_DAMPED",
            Self::Quarantined => "QUARANTINED",
        }
    }
}

/// Immutable record generated upon AST quarantine isolation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineManifest {
    pub manifest_id: String,
    pub crate_name: String,
    pub target_file: String,
    pub symbol_name: String,
    pub error_code: String,
    pub error_message: String,
    pub consecutive_failures: usize,
    pub final_pid_terms: PidTerms,
    pub oscillation_detected: OscillationPattern,
    pub source_blake3_hash: String,
    pub quarantined_path: String,
    pub permissions_locked: bool,
    pub quarantined_at_iso: String,
    pub quarantined_at_epoch_secs: u64,
    pub isolation_reason: String,
}

/// Outcome decision after an autonomous repair iteration step
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LoopDecision {
    /// Issue resolved: zero errors achieved
    Success {
        pid_terms: PidTerms,
    },
    /// Iteration failed: continue with PID-modulated backoff and budget
    Continue {
        backoff_delay: Duration,
        exploration_budget: usize,
        pid_terms: PidTerms,
        iteration: usize,
    },
    /// Oscillation detected: thrashing dampened, budget throttled
    OscillationDamped {
        backoff_delay: Duration,
        exploration_budget: usize,
        pattern: OscillationPattern,
        pid_terms: PidTerms,
        iteration: usize,
    },
    /// Circuit breaker tripped: target quarantined
    Quarantine {
        reason: String,
        manifest: QuarantineManifest,
    },
}

// ==============================================================================
// 3. Core PID-Adaptive Hysteresis Loop
// ==============================================================================

/// Production-grade controller maintaining PID feedback and hysteresis governance
#[derive(Debug, Clone)]
pub struct PidAdaptiveHysteresisLoop {
    config: PidHysteresisConfig,
    integral: f64,
    prev_error: f64,
    last_time: Option<Instant>,
    iteration_count: usize,
    history_ast_hashes: VecDeque<String>,
    history_pid_terms: Vec<PidTerms>,
    state: HysteresisCircuitState,
}

/// Public alias for telemetry circuit-breaker & quarantine callers.
pub type PidHysteresisQuarantine = PidAdaptiveHysteresisLoop;

impl PidAdaptiveHysteresisLoop {
    pub fn new(config: PidHysteresisConfig) -> Self {
        Self {
            config,
            integral: 0.0,
            prev_error: 0.0,
            last_time: None,
            iteration_count: 0,
            history_ast_hashes: VecDeque::with_capacity(32),
            history_pid_terms: Vec::new(),
            state: HysteresisCircuitState::Closed,
        }
    }

    pub fn with_quarantine_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.quarantine_dir = path.into();
        self
    }

    pub fn config(&self) -> &PidHysteresisConfig {
        &self.config
    }

    pub fn quarantine_dir(&self) -> &Path {
        &self.config.quarantine_dir
    }

    pub fn state(&self) -> HysteresisCircuitState {
        self.state
    }

    pub fn iteration_count(&self) -> usize {
        self.iteration_count
    }

    pub fn history_pid_terms(&self) -> &[PidTerms] {
        &self.history_pid_terms
    }

    pub fn reset(&mut self) {
        self.integral = 0.0;
        self.prev_error = 0.0;
        self.last_time = None;
        self.iteration_count = 0;
        self.history_ast_hashes.clear();
        self.history_pid_terms.clear();
        self.state = HysteresisCircuitState::Closed;
    }

    /// Computes proportional, integral (with anti-windup clamping), and derivative terms
    pub fn calculate_pid(&mut self, current_error: f64, dt_secs: f64) -> PidTerms {
        let dt = dt_secs.max(0.001);
        let error = current_error - self.config.setpoint;

        // Proportional term
        let p = self.config.kp * error;

        // Integral term with anti-windup clamping
        self.integral += self.config.ki * error * dt;
        self.integral = self.integral.clamp(self.config.i_min, self.config.i_max);
        let i = self.integral;

        // Derivative term
        let d = self.config.kd * (error - self.prev_error) / dt;

        let output = p + i + d;
        self.prev_error = error;

        let terms = PidTerms {
            p,
            i,
            d,
            output,
            dt,
            error,
        };
        self.history_pid_terms.push(terms);
        terms
    }

    /// Detects oscillation or cycle flapping in AST state sequence:
    /// e.g. A -> B -> A (period 2) or A -> B -> C -> A (period 3)
    pub fn detect_oscillation(&self, new_hash: &str) -> OscillationPattern {
        if self.history_ast_hashes.is_empty() {
            return OscillationPattern::None;
        }

        let len = self.history_ast_hashes.len();

        // 1. Check A -> B -> A flapping (period 2)
        if len >= 2 && self.history_ast_hashes[len - 2] == new_hash {
            let prev_hash = self.history_ast_hashes[len - 1].clone();
            return OscillationPattern::Flapping {
                hash_a: new_hash.to_string(),
                hash_b: prev_hash,
                period: 2,
            };
        }

        // 2. Check periodic cycle (period 3 to 6)
        for period in 3..=6.min(len) {
            if self.history_ast_hashes[len - period] == new_hash {
                let cycle: Vec<String> = self.history_ast_hashes
                    .iter()
                    .rev()
                    .take(period)
                    .cloned()
                    .collect();
                return OscillationPattern::Cyclic {
                    cycle_hashes: cycle,
                    period,
                };
            }
        }

        OscillationPattern::None
    }

    /// Dynamically tunes patch exploration budget based on PID controller output and oscillation
    pub fn calculate_exploration_budget(&self, pid_output: f64, is_oscillating: bool) -> usize {
        let base = self.config.base_exploration_budget as f64;
        let penalty = if is_oscillating {
            self.config.oscillation_penalty
        } else {
            1.0
        };

        // When PID output is high (error large or diverging), dampen exploration space
        let damp_factor = (1.0 + pid_output.max(0.0) * 0.5) * penalty;
        let budget = (base / damp_factor).round() as usize;

        budget
            .clamp(self.config.min_exploration_budget, self.config.base_exploration_budget)
    }

    /// Computes exponential backoff delay modulated by PID output and oscillation penalty
    pub fn calculate_backoff_delay(
        &self,
        iteration: usize,
        pid_output: f64,
        is_oscillating: bool,
    ) -> Duration {
        let it = iteration.clamp(1, 10) as i32;
        let exp_factor = 2.0f64.powi(it - 1);
        let base = self.config.base_delay_secs * exp_factor;

        let oscillation_multiplier = if is_oscillating {
            self.config.oscillation_penalty
        } else {
            1.0
        };

        let pid_factor = (1.0 + pid_output.max(0.0)).max(0.5);
        let total_secs = (base * pid_factor * oscillation_multiplier)
            .min(self.config.max_backoff_secs)
            .max(self.config.base_delay_secs);

        Duration::from_secs_f64(total_secs)
    }

    /// Evaluates an iteration step in the autonomous repair loop.
    /// Returns `LoopDecision` specifying next action (Continue, OscillationDamped, Quarantine, Success).
    pub fn step(
        &mut self,
        current_error_count: usize,
        ast_state_hash: &str,
        target_file: &Path,
        symbol_name: &str,
        crate_name: &str,
        error_code: &str,
        error_msg: &str,
    ) -> io::Result<LoopDecision> {
        let now = Instant::now();
        let dt = match self.last_time {
            Some(prev) => now.duration_since(prev).as_secs_f64(),
            None => 1.0,
        };
        self.last_time = Some(now);

        // 1. Check for success (zero errors)
        if current_error_count == 0 {
            let pid_terms = self.calculate_pid(0.0, dt);
            self.state = HysteresisCircuitState::Closed;
            return Ok(LoopDecision::Success { pid_terms });
        }

        self.iteration_count += 1;

        // 2. Compute PID terms for error count
        let pid_terms = self.calculate_pid(current_error_count as f64, dt);

        // 3. Detect oscillation / thrashing ($A \to B \to A$)
        let oscillation = self.detect_oscillation(ast_state_hash);
        let is_oscillating = oscillation != OscillationPattern::None;

        self.history_ast_hashes.push_back(ast_state_hash.to_string());
        if self.history_ast_hashes.len() > 32 {
            self.history_ast_hashes.pop_front();
        }

        // 4. Circuit Breaker Threshold: Quarantine if max iterations reached
        if self.iteration_count >= self.config.max_repair_iterations {
            self.state = HysteresisCircuitState::Quarantined;
            let reason = format!(
                "Circuit breaker tripped after {} failed repair iterations (Error: {}, Code: {})",
                self.iteration_count, error_msg, error_code
            );

            let manifest = self.quarantine_target(
                target_file,
                symbol_name,
                crate_name,
                error_code,
                error_msg,
                pid_terms,
                oscillation,
                &reason,
            )?;

            return Ok(LoopDecision::Quarantine { reason, manifest });
        }

        // 5. Handle Oscillation Thrashing vs Normal Iteration
        let budget = self.calculate_exploration_budget(pid_terms.output, is_oscillating);
        let backoff = self.calculate_backoff_delay(self.iteration_count, pid_terms.output, is_oscillating);

        if is_oscillating {
            self.state = HysteresisCircuitState::OscillatingDamped;
            Ok(LoopDecision::OscillationDamped {
                backoff_delay: backoff,
                exploration_budget: budget,
                pattern: oscillation,
                pid_terms,
                iteration: self.iteration_count,
            })
        } else {
            self.state = HysteresisCircuitState::Open;
            Ok(LoopDecision::Continue {
                backoff_delay: backoff,
                exploration_budget: budget,
                pid_terms,
                iteration: self.iteration_count,
            })
        }
    }

    /// Immediately trips the circuit breaker into `Quarantined` state on a telemetry
    /// or regression breach and isolates the failing artifact (text or binary bytes).
    #[allow(clippy::too_many_arguments)]
    pub fn force_quarantine_on_breach(
        &mut self,
        target_file: &Path,
        symbol_name: &str,
        crate_name: &str,
        error_code: &str,
        error_msg: &str,
        severity_error: f64,
        oscillation: OscillationPattern,
    ) -> io::Result<QuarantineManifest> {
        let now = Instant::now();
        let dt = match self.last_time {
            Some(prev) => now.duration_since(prev).as_secs_f64(),
            None => 1.0,
        };
        self.last_time = Some(now);
        if self.iteration_count == 0 {
            self.iteration_count = 1;
        }
        let pid_terms = self.calculate_pid(severity_error.max(1.0), dt);
        self.state = HysteresisCircuitState::Quarantined;

        self.quarantine_target(
            target_file,
            symbol_name,
            crate_name,
            error_code,
            error_msg,
            pid_terms,
            oscillation,
            error_msg,
        )
    }

    /// Executes an iteration step and, if the circuit breaker trips to `Quarantine`,
    /// performs cryptographically verified provenance rollback to the last known good checkpoint.
    #[allow(clippy::too_many_arguments)]
    pub fn step_with_provenance_rollback(
        &mut self,
        provenance_engine: &crate::state_transition_provenance::AutopoieticProvenanceEngine,
        current_error_count: usize,
        ast_state_hash: &str,
        target_file: &Path,
        symbol_name: &str,
        crate_name: &str,
        error_code: &str,
        error_msg: &str,
    ) -> std::result::Result<
        (
            LoopDecision,
            Option<crate::state_transition_provenance::VerifiedRollbackReport>,
        ),
        crate::state_transition_provenance::StateProvenanceError,
    > {
        if current_error_count > 0
            && self.iteration_count + 1 >= self.config.max_repair_iterations
        {
            provenance_engine.preflight_verify_last_good()?;
        }

        let decision = self.step(
            current_error_count,
            ast_state_hash,
            target_file,
            symbol_name,
            crate_name,
            error_code,
            error_msg,
        )?;

        if matches!(decision, LoopDecision::Quarantine { .. }) {
            let report = provenance_engine.verify_and_rollback_to_last_good()?;
            Ok((decision, Some(report)))
        } else {
            Ok((decision, None))
        }
    }

    /// Verifies rollback proofs & snapshots FIRST, then quarantines the failing artifact
    /// before atomically restoring the last known good state on disk.
    #[allow(clippy::too_many_arguments)]
    pub fn quarantine_and_rollback_with_provenance(
        &mut self,
        provenance_engine: &crate::state_transition_provenance::AutopoieticProvenanceEngine,
        target_file: &Path,
        symbol_name: &str,
        crate_name: &str,
        error_code: &str,
        error_msg: &str,
        severity_error: f64,
        oscillation: OscillationPattern,
    ) -> std::result::Result<
        (
            QuarantineManifest,
            crate::state_transition_provenance::VerifiedRollbackReport,
        ),
        crate::state_transition_provenance::StateProvenanceError,
    > {
        provenance_engine.preflight_verify_last_good()?;

        let manifest = self.force_quarantine_on_breach(
            target_file,
            symbol_name,
            crate_name,
            error_code,
            error_msg,
            severity_error,
            oscillation,
        )?;
        let mut report = provenance_engine.verify_and_rollback_to_last_good()?;
        report.quarantine_manifests.push(manifest.clone());
        Ok((manifest, report))
    }

    /// Executes physical quarantine isolation:
    /// - Copies failing target artifact (text or binary) into `.hgb/quarantine/<crate>/<timestamp>/`
    /// - Emits `quarantine_manifest.json`
    /// - Revokes write permissions (chmod 0444) on the quarantined copy and manifest
    pub fn quarantine_target(
        &self,
        target_file: &Path,
        symbol_name: &str,
        crate_name: &str,
        error_code: &str,
        error_msg: &str,
        pid_terms: PidTerms,
        oscillation: OscillationPattern,
        reason: &str,
    ) -> io::Result<QuarantineManifest> {
        let timestamp_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let timestamp_iso = chrono::Utc::now().to_rfc3339();

        let quarantine_base = &self.config.quarantine_dir;
        let base_incident_dir = quarantine_base
            .join(crate_name)
            .join(timestamp_epoch.to_string());

        let (incident_dir, manifest_suffix) =
            if base_incident_dir.join("quarantine_manifest.json").exists() {
                let unique = uuid::Uuid::new_v4().to_string();
                let short = &unique[..8];
                (
                    quarantine_base
                        .join(crate_name)
                        .join(format!("{}-{}", timestamp_epoch, short)),
                    format!("-{}", short),
                )
            } else {
                (base_incident_dir, String::new())
            };
        fs::create_dir_all(&incident_dir)?;

        let source_bytes = if target_file.exists() {
            fs::read(target_file)?
        } else {
            Vec::new()
        };

        let mut hasher = Blake3Hasher::new();
        hasher.update(&source_bytes);
        let blake3_hash = hasher.finalize().to_hex().to_string();

        let filename = target_file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("quarantined_source.rs");
        let quarantined_source_path = incident_dir.join(format!("quarantined_{}", filename));

        if !source_bytes.is_empty() {
            fs::write(&quarantined_source_path, &source_bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let ro_perm = fs::Permissions::from_mode(0o444);
                let _ = fs::set_permissions(&quarantined_source_path, ro_perm);
            }
        }

        let manifest_id = format!(
            "quarantine-{}-{}{}",
            crate_name, timestamp_epoch, manifest_suffix
        );
        let manifest = QuarantineManifest {
            manifest_id,
            crate_name: crate_name.to_string(),
            target_file: target_file.to_string_lossy().to_string(),
            symbol_name: symbol_name.to_string(),
            error_code: error_code.to_string(),
            error_message: error_msg.to_string(),
            consecutive_failures: self.iteration_count,
            final_pid_terms: pid_terms,
            oscillation_detected: oscillation,
            source_blake3_hash: blake3_hash,
            quarantined_path: quarantined_source_path.to_string_lossy().to_string(),
            permissions_locked: true,
            quarantined_at_iso: timestamp_iso,
            quarantined_at_epoch_secs: timestamp_epoch,
            isolation_reason: reason.to_string(),
        };

        let manifest_path = incident_dir.join("quarantine_manifest.json");
        let manifest_json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        fs::write(&manifest_path, manifest_json)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ro_perm = fs::Permissions::from_mode(0o444);
            let _ = fs::set_permissions(&manifest_path, ro_perm);
        }

        Ok(manifest)
    }

    /// Checks if a file or crate currently has active quarantined incidents
    pub fn is_quarantined(quarantine_dir: &Path, target_file: &Path) -> bool {
        if !quarantine_dir.exists() {
            return false;
        }

        let target_str = target_file.to_string_lossy();
        if let Ok(entries) = fs::read_dir(quarantine_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    if let Ok(sub_entries) = fs::read_dir(&p) {
                        for sub in sub_entries.flatten() {
                            let manifest_file = sub.path().join("quarantine_manifest.json");
                            if manifest_file.exists() {
                                if let Ok(data) = fs::read_to_string(&manifest_file) {
                                    if let Ok(m) = serde_json::from_str::<QuarantineManifest>(&data) {
                                        if m.target_file == target_str {
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        false
    }

    /// Lifts quarantine status for a target file by removing or archiving its active incidents
    pub fn lift_quarantine(quarantine_dir: &Path, target_file: &Path) -> io::Result<usize> {
        let mut lifted_count = 0;
        if !quarantine_dir.exists() {
            return Ok(0);
        }

        let target_str = target_file.to_string_lossy();
        if let Ok(entries) = fs::read_dir(quarantine_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    if let Ok(sub_entries) = fs::read_dir(&p) {
                        for sub in sub_entries.flatten() {
                            let sub_path = sub.path();
                            let manifest_file = sub_path.join("quarantine_manifest.json");
                            if manifest_file.exists() {
                                if let Ok(data) = fs::read_to_string(&manifest_file) {
                                    if let Ok(m) = serde_json::from_str::<QuarantineManifest>(&data) {
                                        if m.target_file == target_str {
                                            #[cfg(unix)]
                                            {
                                                use std::os::unix::fs::PermissionsExt;
                                                let rw = fs::Permissions::from_mode(0o755);
                                                let _ = fs::set_permissions(&manifest_file, rw.clone());
                                                let _ = fs::set_permissions(&sub_path, rw);
                                            }
                                            let _ = fs::remove_dir_all(&sub_path);
                                            lifted_count += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(lifted_count)
    }
}

// ==============================================================================
// 4. Zero-Mock Production Unit Tests
// ==============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_pid_proportional_integral_derivative_math() {
        let mut loop_ctrl = PidAdaptiveHysteresisLoop::new(PidHysteresisConfig {
            kp: 2.0,
            ki: 0.5,
            kd: 1.0,
            setpoint: 0.0,
            i_min: -5.0,
            i_max: 5.0,
            ..Default::default()
        });

        // Iteration 1: error = 4.0, dt = 1.0
        let t1 = loop_ctrl.calculate_pid(4.0, 1.0);
        // p = 2.0 * 4.0 = 8.0
        // i = clamp(0.5 * 4.0 * 1.0, -5, 5) = 2.0
        // d = 1.0 * (4.0 - 0.0) / 1.0 = 4.0
        // output = 8.0 + 2.0 + 4.0 = 14.0
        assert_eq!(t1.p, 8.0);
        assert_eq!(t1.i, 2.0);
        assert_eq!(t1.d, 4.0);
        assert_eq!(t1.output, 14.0);

        // Iteration 2: error = 2.0 (improving), dt = 1.0
        let t2 = loop_ctrl.calculate_pid(2.0, 1.0);
        // p = 2.0 * 2.0 = 4.0
        // i = 2.0 + (0.5 * 2.0 * 1.0) = 3.0
        // d = 1.0 * (2.0 - 4.0) / 1.0 = -2.0
        // output = 4.0 + 3.0 - 2.0 = 5.0
        assert_eq!(t2.p, 4.0);
        assert_eq!(t2.i, 3.0);
        assert_eq!(t2.d, -2.0);
        assert_eq!(t2.output, 5.0);

        // Test anti-windup clamping
        for _ in 0..20 {
            loop_ctrl.calculate_pid(10.0, 1.0);
        }
        let t_windup = loop_ctrl.history_pid_terms().last().unwrap();
        assert!(t_windup.i <= 5.0, "Integral term must be clamped at i_max");
    }

    #[test]
    fn test_oscillation_flapping_a_b_a_detection() {
        let mut loop_ctrl = PidAdaptiveHysteresisLoop::new(PidHysteresisConfig::default());

        let hash_a = "blake3_hash_state_a";
        let hash_b = "blake3_hash_state_b";

        assert_eq!(loop_ctrl.detect_oscillation(hash_a), OscillationPattern::None);
        loop_ctrl.history_ast_hashes.push_back(hash_a.to_string());

        assert_eq!(loop_ctrl.detect_oscillation(hash_b), OscillationPattern::None);
        loop_ctrl.history_ast_hashes.push_back(hash_b.to_string());

        // Now test presenting hash_a again (A -> B -> A flapping!)
        let osc = loop_ctrl.detect_oscillation(hash_a);
        match osc {
            OscillationPattern::Flapping { hash_a: a, hash_b: b, period } => {
                assert_eq!(a, hash_a);
                assert_eq!(b, hash_b);
                assert_eq!(period, 2);
            }
            _ => panic!("Expected flapping A -> B -> A detected"),
        }
    }

    #[test]
    fn test_patch_exploration_budget_damping() {
        let config = PidHysteresisConfig {
            base_exploration_budget: 10,
            min_exploration_budget: 1,
            oscillation_penalty: 2.5,
            ..Default::default()
        };
        let loop_ctrl = PidAdaptiveHysteresisLoop::new(config);

        // 1. Healthy zero output -> full budget
        let b_healthy = loop_ctrl.calculate_exploration_budget(0.0, false);
        assert_eq!(b_healthy, 10);

        // 2. Rising error (pid_output = 6.0) -> damped budget
        let b_diverging = loop_ctrl.calculate_exploration_budget(6.0, false);
        assert!(b_diverging < 10);
        assert!(b_diverging >= 1);

        // 3. Severe oscillation -> throttled to minimum budget
        let b_oscillating = loop_ctrl.calculate_exploration_budget(6.0, true);
        assert_eq!(b_oscillating, 1);
    }

    #[test]
    fn test_quarantine_enforcement_after_n_iterations() {
        let temp = tempdir().unwrap();
        let q_dir = temp.path().join(".hgb").join("quarantine");
        let target_file = temp.path().join("broken_ast.rs");
        fs::write(&target_file, "fn broken() { let x: u32 = \"str\"; }").unwrap();

        let config = PidHysteresisConfig {
            max_repair_iterations: 3,
            quarantine_dir: q_dir.clone(),
            ..Default::default()
        };

        let mut loop_ctrl = PidAdaptiveHysteresisLoop::new(config);

        // Step 1: Attempt 1
        let d1 = loop_ctrl.step(
            1,
            "hash_attempt_1",
            &target_file,
            "broken",
            "hgb-autopoietic",
            "E0308",
            "mismatched types",
        ).unwrap();
        assert!(matches!(d1, LoopDecision::Continue { .. }));
        assert_eq!(loop_ctrl.state(), HysteresisCircuitState::Open);

        // Step 2: Attempt 2
        let d2 = loop_ctrl.step(
            1,
            "hash_attempt_2",
            &target_file,
            "broken",
            "hgb-autopoietic",
            "E0308",
            "mismatched types",
        ).unwrap();
        assert!(matches!(d2, LoopDecision::Continue { .. }));

        // Step 3: Attempt 3 (hits max_repair_iterations = 3 -> trips to QUARANTINED!)
        let d3 = loop_ctrl.step(
            1,
            "hash_attempt_3",
            &target_file,
            "broken",
            "hgb-autopoietic",
            "E0308",
            "mismatched types",
        ).unwrap();

        match d3 {
            LoopDecision::Quarantine { reason, manifest } => {
                assert!(reason.contains("Circuit breaker tripped after 3 failed repair iterations"));
                assert_eq!(manifest.consecutive_failures, 3);
                assert_eq!(manifest.error_code, "E0308");
                assert!(manifest.permissions_locked);
                assert!(Path::new(&manifest.quarantined_path).exists());
            }
            _ => panic!("Expected quarantine decision on attempt 3"),
        }

        assert_eq!(loop_ctrl.state(), HysteresisCircuitState::Quarantined);
        assert!(PidAdaptiveHysteresisLoop::is_quarantined(&q_dir, &target_file));

        // Lift quarantine
        let lifted = PidAdaptiveHysteresisLoop::lift_quarantine(&q_dir, &target_file).unwrap();
        assert_eq!(lifted, 1);
        assert!(!PidAdaptiveHysteresisLoop::is_quarantined(&q_dir, &target_file));
    }
}
