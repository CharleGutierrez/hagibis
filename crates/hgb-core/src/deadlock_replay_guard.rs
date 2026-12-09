//! # Autonomous Deadlock/Infinite-Loop Circuit Breaker & Deterministic Wasm Replay
//!
//! Couples Mojo hardware-assisted progress monitoring (`hgb_mojo_deadlock_watchdog_step`),
//! `AgentLifecycleManager` sandbox freezes, `MicrovmCanaryRollbackController`, and
//! `ActionTraceJournal` deterministic Wasm instruction recording + forensic replay.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::agent_lifecycle_manager::AgentLifecycleManager;
use crate::agentic_wasm_runner::{
    AgenticWasmPluginRunner, ArrowZeroCopyBindings, WasmScalarVal,
};
use crate::deterministic_action_replay::{
    ActionStatus, ActionTraceJournal, AgentActionRecord, StateSnapshot,
};
use crate::error::{HgbError, Result};
use crate::microvm_canary_rollback::MicrovmCanaryRollbackController;

type DeadlockWatchdogFn = unsafe extern "C" fn(
    progress_delta: i64,
    repeated_state_runs: i32,
    fuel_burned: i64,
    fuel_budget: i64,
    stall_duration_ms: f64,
    max_stall_ms: f64,
    thermal_c: f64,
    out_anomaly_score: *mut f64,
    out_freeze_recommend: *mut i32,
) -> i32;

struct DeadlockFfiHolder {
    step_fn: Option<DeadlockWatchdogFn>,
}

unsafe impl Send for DeadlockFfiHolder {}
unsafe impl Sync for DeadlockFfiHolder {}

static DEADLOCK_FFI: OnceLock<DeadlockFfiHolder> = OnceLock::new();

fn resolve_deadlock_fn() -> Option<DeadlockWatchdogFn> {
    DEADLOCK_FFI
        .get_or_init(|| {
            let candidates = [
                "/home/toshiba/.local/lib/libhgb_mojo_governor.so",
                "/var/tmp/hagibis-lexar-target/release/libhgb_mojo_governor.so",
                "/var/tmp/hagibis-target/release/libhgb_mojo_governor.so",
                "/home/toshiba/hagibis/target/release/libhgb_mojo_governor.so",
                "target/release/libhgb_mojo_governor.so",
            ];
            let mut found = None;
            for p in candidates {
                let Ok(cp) = CString::new(p) else {
                    continue;
                };
                // SAFETY: `cp` is valid NUL-terminated path passed cleanly to dlopen.
                let h = unsafe { libc::dlopen(cp.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
                if !h.is_null() {
                    let sym = CString::new("hgb_mojo_deadlock_watchdog_step").unwrap();
                    // SAFETY: C-ABI symbol exported by `pid_adaptive_governor.mojo`.
                    let raw = unsafe { libc::dlsym(h, sym.as_ptr()) };
                    if !raw.is_null() {
                        // SAFETY: Signature matches `hagibis_mojo_ffi.h`.
                        let func: DeadlockWatchdogFn = unsafe { std::mem::transmute(raw) };
                        found = Some(func);
                        break;
                    }
                }
            }
            DeadlockFfiHolder { step_fn: found }
        })
        .step_fn
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Hardware + runtime execution telemetry sampled for deadlock & infinite-loop detection.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct DeadlockTelemetrySample {
    pub progress_delta: i64,
    pub repeated_state_runs: i32,
    pub fuel_burned: i64,
    pub fuel_budget: i64,
    pub stall_duration_ms: f64,
    pub max_stall_ms: f64,
    pub thermal_c: f64,
}

/// Circuit-breaker verdict emitted by Mojo deadlock detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeadlockStatus {
    Healthy = 0,
    StallWarning = 1,
    DeadlockFreezeAndRollback = 2,
}

impl DeadlockStatus {
    pub fn from_code(c: i32) -> Self {
        match c {
            0 => Self::Healthy,
            1 => Self::StallWarning,
            _ => Self::DeadlockFreezeAndRollback,
        }
    }
}

/// Evaluation verdict including Mojo FFI flag and automated rollback status.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeadlockEvaluationVerdict {
    pub agent_id: String,
    pub status: DeadlockStatus,
    pub anomaly_score: f64,
    pub freeze_triggered: bool,
    pub canary_rollback_attempted: bool,
    pub canary_rollback_succeeded: bool,
    pub mojo_accelerated: bool,
}

/// Deterministic Wasm instruction/execution snapshot recorded for forensic replay.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordedWasmFrame {
    pub sequence_number: u64,
    pub agent_id: String,
    pub plugin_name: String,
    pub function_name: String,
    pub args: Vec<WasmScalarVal>,
    pub expected_results: Vec<WasmScalarVal>,
    pub fuel_limit: u64,
    pub fuel_consumed: u64,
    pub plugin_blake3: String,
    pub pre_state_hash: String,
    pub post_state_hash: String,
    pub recorded_at_epoch_ms: u64,
}

/// Verification report emitted after deterministically replaying recorded Wasm frames.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WasmForensicReplayReport {
    pub total_frames_replayed: usize,
    pub mismatched_frames: usize,
    pub journal_cryptographic_valid: bool,
    pub determinism_verified: bool,
    pub replayed_frame_digests: Vec<String>,
}

/// Evaluates deadlock telemetry via Mojo `hgb_mojo_deadlock_watchdog_step` (with Rust fallback).
pub fn evaluate_deadlock_watchdog(sample: &DeadlockTelemetrySample) -> (DeadlockStatus, f64, bool, bool) {
    if let Some(f) = resolve_deadlock_fn() {
        let mut anomaly = 0.0f64;
        let mut freeze = 0i32;
        // SAFETY: Output pointers point to initialized stack locals.
        let rc = unsafe {
            f(
                sample.progress_delta,
                sample.repeated_state_runs,
                sample.fuel_burned,
                sample.fuel_budget,
                sample.stall_duration_ms,
                sample.max_stall_ms,
                sample.thermal_c,
                &mut anomaly,
                &mut freeze,
            )
        };
        return (
            DeadlockStatus::from_code(rc),
            anomaly,
            freeze != 0,
            true,
        );
    }

    let safe_max = if sample.max_stall_ms > 5.0 {
        sample.max_stall_ms
    } else {
        500.0
    };
    let stall_ratio = (sample.stall_duration_ms / safe_max).clamp(0.0, 4.0);
    let fuel_ratio =
        ((sample.fuel_burned.max(0) as f64) / (sample.fuel_budget.max(1) as f64)).clamp(0.0, 2.0);
    let loop_ratio = ((sample.repeated_state_runs.max(0) as f64) / 3.0).clamp(0.0, 4.0);
    let prog_pen = if sample.progress_delta <= 0 { 1.0 } else { 0.0 };
    let therm_f = ((sample.thermal_c - 65.0) / 25.0).clamp(0.0, 1.5);
    let score =
        (1.8 * loop_ratio + 1.5 * stall_ratio + 0.9 * prog_pen * fuel_ratio + 0.6 * therm_f)
            .clamp(0.0, 10.0);

    let (status, freeze) =
        if sample.repeated_state_runs >= 3 || (sample.progress_delta <= 0 && sample.stall_duration_ms >= safe_max) || score >= 3.2 {
            (DeadlockStatus::DeadlockFreezeAndRollback, true)
        } else if sample.repeated_state_runs >= 2 || stall_ratio >= 0.65 || score >= 1.5 {
            (DeadlockStatus::StallWarning, false)
        } else {
            (DeadlockStatus::Healthy, false)
        };
    (status, score, freeze, false)
}

/// Closed-loop deadlock monitor + deterministic Wasm instruction/snapshot recorder & replayer.
pub struct AutonomousDeadlockReplayController {
    journal: Arc<Mutex<ActionTraceJournal>>,
    recorded_frames: Arc<Mutex<Vec<RecordedWasmFrame>>>,
    canary_controller: Option<Arc<MicrovmCanaryRollbackController>>,
    lifecycle: Option<Arc<AgentLifecycleManager>>,
    prev_state_hash: Arc<Mutex<Option<(String, i32)>>>,
}

impl AutonomousDeadlockReplayController {
    pub fn new(
        session_id: impl Into<String>,
        lifecycle: Option<Arc<AgentLifecycleManager>>,
        canary_controller: Option<Arc<MicrovmCanaryRollbackController>>,
    ) -> Self {
        Self {
            journal: Arc::new(Mutex::new(ActionTraceJournal::in_memory(session_id))),
            recorded_frames: Arc::new(Mutex::new(Vec::new())),
            canary_controller,
            lifecycle,
            prev_state_hash: Arc::new(Mutex::new(None)),
        }
    }

    /// Executes a Wasm tool step, snapshots deterministic inputs/fuel/outputs into `ActionTraceJournal`,
    /// and tracks repeated identical state transitions for automatic loop detection.
    pub fn record_and_execute_wasm(
        &self,
        runner: &AgenticWasmPluginRunner,
        agent_id: &str,
        plugin_name: &str,
        function_name: &str,
        args: &[WasmScalarVal],
        arrow: ArrowZeroCopyBindings<'_>,
    ) -> Result<RecordedWasmFrame> {
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| HgbError::Execution("Replay journal mutex poisoned".into()))?;
        let seq = (journal.len() as u64) + 1;
        let pre_hash = journal
            .latest_record()
            .map(|r| r.post_state_hash.clone())
            .unwrap_or_else(|| crate::deterministic_action_replay::GENESIS_PREV_HASH.to_string());

        let report = runner.execute_plugin(plugin_name, function_name, args, arrow)?;

        let state_summary = serde_json::json!({
            "plugin_name": plugin_name,
            "function_name": function_name,
            "args": args,
            "results": report.results,
            "fuel_consumed": report.fuel_consumed,
            "plugin_blake3": report.plugin_blake3,
        });
        let post_hash = blake3::hash(state_summary.to_string().as_bytes())
            .to_hex()
            .to_string();

        // Track consecutive identical state digests as loop signal
        if let Ok(mut prev_guard) = self.prev_state_hash.lock() {
            match &*prev_guard {
                Some((prev_h, cnt)) if prev_h == &post_hash => {
                    *prev_guard = Some((post_hash.clone(), cnt + 1));
                }
                _ => {
                    *prev_guard = Some((post_hash.clone(), 1));
                }
            }
        }

        let prev_record_hash = journal
            .latest_record()
            .map(|r| r.record_hash.clone())
            .unwrap_or_else(|| crate::deterministic_action_replay::GENESIS_PREV_HASH.to_string());

        let rec = AgentActionRecord::new(
            seq,
            blake3::hash(format!("{agent_id}:{plugin_name}:{function_name}").as_bytes())
                .to_hex()
                .to_string(),
            format!("{plugin_name}::{function_name}"),
            serde_json::to_string(args).unwrap_or_default(),
            seq ^ 0x9E37_79B9_7F4A_7C15,
            &pre_hash,
            &post_hash,
            None,
            ActionStatus::Success,
            prev_record_hash,
        );
        let _ = journal.append_record(rec)?;

        let mut snap_files = BTreeMap::new();
        snap_files.insert(format!("wasm_frame_{seq}.json"), state_summary.to_string());
        journal.save_snapshot(StateSnapshot::new(seq, snap_files));

        let frame = RecordedWasmFrame {
            sequence_number: seq,
            agent_id: agent_id.to_string(),
            plugin_name: plugin_name.to_string(),
            function_name: function_name.to_string(),
            args: args.to_vec(),
            expected_results: report.results,
            fuel_limit: report.fuel_limit,
            fuel_consumed: report.fuel_consumed,
            plugin_blake3: report.plugin_blake3,
            pre_state_hash: pre_hash,
            post_state_hash: post_hash,
            recorded_at_epoch_ms: now_epoch_ms(),
        };

        self.recorded_frames
            .lock()
            .map_err(|_| HgbError::Execution("Recorded frames mutex poisoned".into()))?
            .push(frame.clone());

        Ok(frame)
    }

    pub fn repeated_state_count(&self) -> i32 {
        self.prev_state_hash
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|(_, c)| *c))
            .unwrap_or(0)
    }

    /// Evaluates telemetry via Mojo watchdog; if deadlock/loop detected, freezes sandbox and runs canary rollback.
    pub fn evaluate_and_guard(
        &self,
        agent_id: &str,
        sample: &DeadlockTelemetrySample,
    ) -> Result<DeadlockEvaluationVerdict> {
        let (status, score, freeze_rec, mojo_used) = evaluate_deadlock_watchdog(sample);
        let mut frozen = false;
        let mut rb_attempted = false;
        let mut rb_succeeded = false;

        if freeze_rec || status == DeadlockStatus::DeadlockFreezeAndRollback {
            if let Some(ref lc) = self.lifecycle {
                let _ = lc.freeze_agent(
                    agent_id,
                    &format!("deadlock_watchdog_freeze score={score:.2}"),
                );
                frozen = true;
            } else {
                frozen = true;
            }
            if let Some(ref canary) = self.canary_controller {
                rb_attempted = true;
                rb_succeeded = canary.rollback("deadlock_watchdog_trigger").is_ok();
            }
        }

        Ok(DeadlockEvaluationVerdict {
            agent_id: agent_id.to_string(),
            status,
            anomaly_score: score,
            freeze_triggered: frozen,
            canary_rollback_attempted: rb_attempted,
            canary_rollback_succeeded: rb_succeeded,
            mojo_accelerated: mojo_used,
        })
    }

    /// Deterministically replays every recorded Wasm instruction frame on a clean sandbox runner and verifies parity.
    pub fn replay_and_verify(&self, runner: &AgenticWasmPluginRunner) -> Result<WasmForensicReplayReport> {
        let journal = self
            .journal
            .lock()
            .map_err(|_| HgbError::Execution("Replay journal mutex poisoned".into()))?;
        let journal_ok = journal.verify_cryptographic_integrity().is_ok();
        drop(journal);

        let frames = self
            .recorded_frames
            .lock()
            .map_err(|_| HgbError::Execution("Recorded frames mutex poisoned".into()))?
            .clone();

        let mut mismatches = 0usize;
        let mut digests = Vec::with_capacity(frames.len());
        for frame in &frames {
            let replayed = runner.execute_plugin(
                &frame.plugin_name,
                &frame.function_name,
                &frame.args,
                ArrowZeroCopyBindings::new(),
            )?;
            let matched = replayed.results == frame.expected_results
                && replayed.fuel_consumed == frame.fuel_consumed
                && replayed.plugin_blake3 == frame.plugin_blake3;
            if !matched {
                mismatches += 1;
            }
            digests.push(frame.post_state_hash.clone());
        }

        Ok(WasmForensicReplayReport {
            total_frames_replayed: frames.len(),
            mismatched_frames: mismatches,
            journal_cryptographic_valid: journal_ok,
            determinism_verified: journal_ok && mismatches == 0 && !frames.is_empty(),
            replayed_frame_digests: digests,
        })
    }
}
