//! crates/hgb-daemon/src/purple_team_security.rs
//!
//! Unified Purple Team Security Controller bridging Hagibis's Defensive Layer
//! (execve/seccomp boundary checks, Wasmtime validation, Mojo/PID adaptive governor
//! circuit breaking, eBPF syscall sentinel, epoll eventfd self-healer) with
//! unified OpenTelemetry security incident observability and autonomous healing.

use std::collections::{HashSet, VecDeque};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Mutex as TokioMutex;
use uuid::Uuid;

use hgb_core::adaptive_pid_circuit_breaker::{
    AdaptivePidCircuitBreaker, CircuitState, McpUnlockReceipt, McpUnlockRequest,
};
use hgb_core::circular_circuit_breaker::{CircuitBreakerReport, CircularCircuitBreaker};
use hgb_core::ebpf_telemetry::{MonitoredTarget, SyscallTelemetry};
use hgb_core::mojo_governor_bridge::MojoGovernorBridge;
use hgb_core::{AppSecReport, AppSecSentinel, Result};

use crate::ebpf_autonomous_sentinel::{
    EbpfAutonomousSentinel, ProductionWasmSandboxController, SentinelConfig,
};
use crate::enterprise_control_plane::EnterpriseControlPlane;
use crate::enterprise_otel_sink_bridge::OtelSinkEvent;
use crate::epoll_circuit_breaker_self_healer::{
    CircuitBreakerConfig as EpollCircuitConfig, EpollCircuitBreakerSelfHealer, TripReason,
};
use crate::unified_cognitive_substrate::UnifiedCognitiveSubstrate;

const MAX_RECENT_INCIDENTS: usize = 128;
const DEFAULT_MAX_WASM_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAnomalyEvaluationRequest {
    pub skill_id: Option<String>,
    pub error_rate: f64,
    pub mem_growth_mb_s: f64,
    pub syscall_anomaly_score: f64,
    pub loop_cycle_score: f64,
    pub dt_s: Option<f64>,
    pub upper_thresh: Option<f64>,
    pub lower_thresh: Option<f64>,
    pub syscall_nr: Option<u32>,
    pub trigger_healer: Option<bool>,
    pub wasm_base64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAnomalyEvaluationReceipt {
    pub skill_id: String,
    pub previous_state: String,
    pub next_state: String,
    pub mojo_next_state_code: i32,
    pub anomaly_score: f64,
    pub pid_output: f64,
    pub is_mojo_accelerated: bool,
    pub epoll_tripped: bool,
    pub epoll_trip_count: u64,
    pub ebpf_remediation: Option<String>,
    pub wasm_validation_ok: Option<bool>,
    pub otel_event_emitted: bool,
    pub healer_triggered: bool,
    pub timestamp_iso: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityIncidentRecord {
    pub incident_id: String,
    pub component: String,
    pub incident_type: String,
    pub severity: String,
    pub target: String,
    pub mitigation: String,
    pub summary: String,
    pub timestamp_iso: String,
    pub unix_ms: u64,
    pub details: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalSecurityAlertRequest {
    pub component: Option<String>,
    pub incident_type: Option<String>,
    pub severity: Option<String>,
    pub target: Option<String>,
    pub mitigation: Option<String>,
    pub reason: Option<String>,
    pub summary: Option<String>,
    pub event_type: Option<String>,
    pub details: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSecAuditHttpRequest {
    pub file_path: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurpleTeamSecurityStatus {
    pub global_circuit_state: String,
    pub mojo_governor_accelerated: bool,
    pub mojo_security_anomaly_ready: bool,
    pub mojo_library_path: Option<String>,
    pub epoll_phase: String,
    pub epoll_total_trips: u64,
    pub ebpf_remediation_count: usize,
    pub execve_shim_present: bool,
    pub execve_shim_path: String,
    pub kernel_lsm_list: String,
    pub seccomp_mode_status: String,
    pub total_evaluations: u64,
    pub total_trips: u64,
    pub total_blocked_audits: u64,
    pub total_healer_invocations: u64,
    pub last_evaluation_epoch_ms: u64,
    pub recent_incidents: Vec<SecurityIncidentRecord>,
}

/// Orchestrates runtime anomaly detection, syscall/WASM guardrails, OTel incident emission,
/// and autonomous compiler/canister healing triggers across `hgb-daemon`.
pub struct PurpleTeamSecurityController {
    workspace_root: PathBuf,
    runtime_dir: PathBuf,
    pid_governor: Arc<AdaptivePidCircuitBreaker>,
    mojo_governor: Arc<TokioMutex<MojoGovernorBridge>>,
    cognitive_substrate: Arc<UnifiedCognitiveSubstrate>,
    epoll_healer: Arc<EpollCircuitBreakerSelfHealer>,
    ebpf_sentinel: Arc<EbpfAutonomousSentinel>,
    sandbox_controller: Arc<ProductionWasmSandboxController>,
    registered_targets: StdMutex<HashSet<String>>,
    recent_incidents: StdMutex<VecDeque<SecurityIncidentRecord>>,
    total_evaluations: AtomicU64,
    total_trips: AtomicU64,
    total_blocked_audits: AtomicU64,
    total_healer_invocations: AtomicU64,
    last_evaluation_epoch_ms: AtomicU64,
}

impl PurpleTeamSecurityController {
    pub fn new(
        workspace_root: impl AsRef<Path>,
        runtime_dir: impl AsRef<Path>,
        pid_governor: Arc<AdaptivePidCircuitBreaker>,
        mojo_governor: Arc<TokioMutex<MojoGovernorBridge>>,
        cognitive_substrate: Arc<UnifiedCognitiveSubstrate>,
    ) -> Result<Self> {
        let ws = workspace_root.as_ref().to_path_buf();
        let rt = runtime_dir.as_ref().to_path_buf();
        let epoll_healer = Arc::new(EpollCircuitBreakerSelfHealer::new(
            &ws,
            EpollCircuitConfig::default(),
        )?);
        let sandbox_controller = Arc::new(ProductionWasmSandboxController::new());
        let ebpf_sentinel = Arc::new(EbpfAutonomousSentinel::new(
            SentinelConfig::default(),
            sandbox_controller.clone(),
            None,
        ));

        Ok(Self {
            workspace_root: ws,
            runtime_dir: rt,
            pid_governor,
            mojo_governor,
            cognitive_substrate,
            epoll_healer,
            ebpf_sentinel,
            sandbox_controller,
            registered_targets: StdMutex::new(HashSet::new()),
            recent_incidents: StdMutex::new(VecDeque::with_capacity(MAX_RECENT_INCIDENTS)),
            total_evaluations: AtomicU64::new(0),
            total_trips: AtomicU64::new(0),
            total_blocked_audits: AtomicU64::new(0),
            total_healer_invocations: AtomicU64::new(0),
            last_evaluation_epoch_ms: AtomicU64::new(0),
        })
    }

    fn now_epoch_parts() -> (String, u64, f64) {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let ms = dur.as_millis() as u64;
        let secs = dur.as_secs_f64();
        let iso = chrono::Utc::now().to_rfc3339();
        (iso, ms, secs)
    }

    fn resolve_otel_sink_path(&self) -> PathBuf {
        if let Ok(p) = std::env::var("HGB_OTEL_SINK") {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        let default_tmp = PathBuf::from("/tmp/hgb_otel_events.jsonl");
        if default_tmp
            .parent()
            .is_some_and(|parent| parent.exists())
        {
            default_tmp
        } else {
            self.runtime_dir.join("security_otel_events.jsonl")
        }
    }

    fn append_otel_jsonl_record(&self, rec: &SecurityIncidentRecord) -> bool {
        let path = self.resolve_otel_sink_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if std::fs::metadata(&path).map(|m| m.len() >= 5 * 1024 * 1024).unwrap_or(false) {
            let mut backup = path.as_os_str().to_os_string();
            backup.push(".1");
            let _ = std::fs::rename(&path, backup);
        }
        let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) else {
            return false;
        };
        let line = json!({
            "event_id": rec.incident_id,
            "event_type": "security_incident_event",
            "severity": rec.severity,
            "component": rec.component,
            "incident_type": rec.incident_type,
            "target": rec.target,
            "mitigation": rec.mitigation,
            "summary": rec.summary,
            "timestamp": rec.timestamp_iso,
            "unix_ms": rec.unix_ms,
            "details": rec.details,
        });
        writeln!(file, "{}", line).is_ok()
    }

    fn ensure_ebpf_target_registered(&self, skill_id: &str) -> MonitoredTarget {
        let mut reg = self.registered_targets.lock().unwrap();
        if reg.insert(skill_id.to_string()) {
            self.sandbox_controller
                .register_instance(skill_id, 64, 1_000_000);
            let tgt = MonitoredTarget::WasmSandbox {
                sandbox_id: skill_id.to_string(),
                instance_id: reg.len() as u64,
            };
            self.ebpf_sentinel.register_target(tgt.clone());
            tgt
        } else {
            MonitoredTarget::WasmSandbox {
                sandbox_id: skill_id.to_string(),
                instance_id: 1,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_and_emit_incident(
        &self,
        component: &str,
        incident_type: &str,
        severity: &str,
        target: &str,
        mitigation: &str,
        summary: &str,
        details: Value,
    ) -> SecurityIncidentRecord {
        let (iso, unix_ms, _) = Self::now_epoch_parts();
        let rec = SecurityIncidentRecord {
            incident_id: Uuid::new_v4().to_string(),
            component: component.to_string(),
            incident_type: incident_type.to_string(),
            severity: severity.to_string(),
            target: target.to_string(),
            mitigation: mitigation.to_string(),
            summary: summary.to_string(),
            timestamp_iso: iso,
            unix_ms,
            details: details.clone(),
        };

        {
            let mut q = self.recent_incidents.lock().unwrap();
            if q.len() >= MAX_RECENT_INCIDENTS {
                q.pop_front();
            }
            q.push_back(rec.clone());
        }

        self.append_otel_jsonl_record(&rec);

        if let Ok(mgr) = self.cognitive_substrate.ensure_otel_sink_manager().await {
            let hw = mgr.collect_hardware_telemetry();
            let ev = OtelSinkEvent::security_incident(
                mgr.config().tenant_id.clone(),
                mgr.config().node_id.clone(),
                component,
                incident_type,
                severity,
                target,
                mitigation,
                summary,
                details,
                Some(hw),
            );
            let _ = mgr.record_and_stream_event(ev).await;
        }

        rec
    }

    fn spawn_autonomous_healer_for_incident(&self, payload: &Value) -> bool {
        let healer_script = self
            .workspace_root
            .join("scripts")
            .join("autonomous-compiler-healer.sh");
        if !healer_script.exists() {
            return false;
        }
        let Ok(payload_str) = serde_json::to_string(payload) else {
            return false;
        };
        self.total_healer_invocations
            .fetch_add(1, Ordering::Relaxed);
        let ws = self.workspace_root.clone();
        let otel_sink = self.resolve_otel_sink_path();
        std::thread::spawn(move || {
            let _ = Command::new("bash")
                .arg(&healer_script)
                .arg("--security-incident")
                .arg(&payload_str)
                .arg("--workspace")
                .arg(&ws)
                .arg("--otel-sink")
                .arg(&otel_sink)
                .status();
        });
        true
    }

    /// Evaluates Wasm binary payload strictly against `hgb-wasm-kernel` header/size guardrails.
    pub fn validate_wasm_payload(
        &self,
        bytes: &[u8],
        max_bytes: usize,
    ) -> std::result::Result<(), String> {
        hgb_wasm_kernel::validate_wasm_module_bytes(bytes, max_bytes)
    }

    /// Evaluates telemetry, DoS/error rate spikes, syscall loop anomalies, and optional Wasm bytes
    /// through Mojo PID hysteresis + eBPF sentinel + epoll eventfd circuit breaking + OTel sink.
    pub async fn evaluate_security_anomaly(
        &self,
        req: SecurityAnomalyEvaluationRequest,
    ) -> SecurityAnomalyEvaluationReceipt {
        let (iso, now_ms, now_secs) = Self::now_epoch_parts();
        self.total_evaluations.fetch_add(1, Ordering::Relaxed);
        self.last_evaluation_epoch_ms
            .store(now_ms, Ordering::Relaxed);

        let skill_id = req
            .skill_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("__purple_team_global__")
            .to_string();

        let (_, prev_state, _) = self.pid_governor.check_mutation_eligibility(&skill_id, now_secs);
        let prev_code = match prev_state {
            CircuitState::Closed => 0,
            CircuitState::HalfOpen => 1,
            CircuitState::Open | CircuitState::LocalOpen | CircuitState::GlobalOpen => 2,
            CircuitState::Recovery => 3,
            CircuitState::PermTripped | CircuitState::PermTrippedCryptolocked => 2,
        };

        // Fail closed on non-finite attacker-controlled inputs as well as overload spikes
        let non_finite = !req.error_rate.is_finite()
            || !req.mem_growth_mb_s.is_finite()
            || !req.syscall_anomaly_score.is_finite()
            || !req.loop_cycle_score.is_finite();

        let dt_s = req.dt_s.unwrap_or(0.5).clamp(0.01, 60.0);
        let upper = req.upper_thresh.unwrap_or(1.5);
        let lower = req.lower_thresh.unwrap_or(0.35);

        let (mut mojo_next_code, mut anomaly_score, mut pid_output, is_mojo) = {
            let bridge = self.mojo_governor.lock().await;
            bridge.evaluate_security_anomaly(
                req.error_rate,
                req.mem_growth_mb_s,
                req.syscall_anomaly_score,
                req.loop_cycle_score,
                dt_s,
                upper,
                lower,
                prev_code,
            )
        };

        if non_finite || !anomaly_score.is_finite() {
            mojo_next_code = 2;
            anomaly_score = f64::MAX / 4.0;
            pid_output = 100.0;
        }

        let mut wasm_validation_ok = None;
        if let Some(ref b64) = req.wasm_base64 {
            let valid = match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                Ok(raw) => self
                    .validate_wasm_payload(&raw, DEFAULT_MAX_WASM_BYTES)
                    .is_ok(),
                Err(_) => false,
            };
            wasm_validation_ok = Some(valid);
            if !valid {
                mojo_next_code = 2;
            }
        }

        let mut ebpf_remediation = None;
        if let Some(syscall_nr) = req.syscall_nr {
            let tgt = self.ensure_ebpf_target_registered(&skill_id);
            let mono_ns = now_ms.saturating_mul(1_000_000);
            let telem = SyscallTelemetry {
                target: tgt,
                syscall_nr,
                args: [0; 6],
                return_code: 0,
                latency_ns: 1_000,
                timestamp_mono_ns: mono_ns,
            };
            if let Ok(Some(receipt)) = self.ebpf_sentinel.ingest_syscall(telem) {
                ebpf_remediation = Some(format!("{:?}", receipt.directive));
                mojo_next_code = 2;
            }
        }

        let predictive_metric = if non_finite { 10.0 } else { anomaly_score.max(0.0) };
        let (_, mut next_state) = self.pid_governor.evaluate_predictive_telemetry(
            &skill_id,
            predictive_metric,
            now_secs,
        );

        let hard_trip = mojo_next_code == 2
            || req.error_rate >= 0.45
            || req.syscall_anomaly_score >= 0.85
            || req.loop_cycle_score >= 0.85
            || wasm_validation_ok == Some(false)
            || ebpf_remediation.is_some();

        let mut epoll_tripped = false;
        let mut otel_event_emitted = false;
        let mut healer_triggered = false;

        if hard_trip {
            if !matches!(
                next_state,
                CircuitState::PermTripped | CircuitState::PermTrippedCryptolocked
            ) {
                next_state = self.pid_governor.force_operator_circuit_state(
                    &skill_id,
                    CircuitState::Open,
                    now_secs,
                );
            }
            let reason_str = format!(
                "Purple Team security trip on {}: mojo_code={}, score={:.3}, err_rate={:.3}, mem_mb_s={:.2}, syscall={:.3}, loop={:.3}",
                skill_id,
                mojo_next_code,
                if anomaly_score.is_finite() { anomaly_score } else { 9999.0 },
                if req.error_rate.is_finite() { req.error_rate } else { 1.0 },
                if req.mem_growth_mb_s.is_finite() { req.mem_growth_mb_s } else { 9999.0 },
                if req.syscall_anomaly_score.is_finite() { req.syscall_anomaly_score } else { 1.0 },
                if req.loop_cycle_score.is_finite() { req.loop_cycle_score } else { 1.0 },
            );
            let trip_reason = TripReason::TelemetryAnomalySpike {
                error_rate_pct: if req.error_rate.is_finite() {
                    req.error_rate * 100.0
                } else {
                    100.0
                },
                p99_latency_ms: if pid_output.is_finite() {
                    pid_output.abs() * 10.0
                } else {
                    9999.0
                },
                cpu_temp_c: 0.0,
                reason: reason_str.clone(),
            };
            if self.epoll_healer.trip_circuit_breaker(trip_reason).is_ok() {
                epoll_tripped = true;
            }
            self.total_trips.fetch_add(1, Ordering::Relaxed);

            let details = json!({
                "skill_id": skill_id,
                "mojo_next_state_code": mojo_next_code,
                "anomaly_score": if anomaly_score.is_finite() { Value::from(anomaly_score) } else { Value::from("non_finite") },
                "pid_output": if pid_output.is_finite() { Value::from(pid_output) } else { Value::from("non_finite") },
                "wasm_validation_ok": wasm_validation_ok,
                "ebpf_remediation": ebpf_remediation,
            });
            let _rec = self
                .record_and_emit_incident(
                    "purple-team-pid-governor",
                    "dos_or_security_anomaly_trip",
                    "CRITICAL",
                    &skill_id,
                    "circuit_breaker_open_and_eventfd_trip",
                    &reason_str,
                    details.clone(),
                )
                .await;
            otel_event_emitted = true;

            if req.trigger_healer.unwrap_or(false) {
                let healer_payload = json!({
                    "component": "purple-team-pid-governor",
                    "incident_type": "security_anomaly_trip",
                    "severity": "CRITICAL",
                    "target": skill_id,
                    "reason": reason_str,
                    "quarantine": false,
                    "rollback": false,
                });
                healer_triggered = self.spawn_autonomous_healer_for_incident(&healer_payload);
            }
        }

        SecurityAnomalyEvaluationReceipt {
            skill_id,
            previous_state: prev_state.as_str().to_string(),
            next_state: next_state.as_str().to_string(),
            mojo_next_state_code: mojo_next_code,
            anomaly_score: if anomaly_score.is_finite() {
                anomaly_score
            } else {
                9999.0
            },
            pid_output: if pid_output.is_finite() {
                pid_output
            } else {
                100.0
            },
            is_mojo_accelerated: is_mojo,
            epoll_tripped,
            epoll_trip_count: self.epoll_healer.notifier().trip_count(),
            ebpf_remediation,
            wasm_validation_ok,
            otel_event_emitted,
            healer_triggered,
            timestamp_iso: iso,
        }
    }

    /// Stateful UDS daemon handler replacing ephemeral `CircularCircuitBreaker` checks with
    /// persistent PID governor state, AppSec content auditing, and OTel incident alerts.
    pub async fn evaluate_daemon_request(
        &self,
        target_id: &str,
        turn_number: usize,
        files: &[(&str, &str)],
        error_output: Option<&str>,
        intent: &str,
    ) -> Result<CircuitBreakerReport> {
        let (_, _, now_secs) = Self::now_epoch_parts();
        let (_, current_state, reason_msg) =
            self.pid_governor.check_mutation_eligibility(target_id, now_secs);

        let mut breaker = CircularCircuitBreaker::new(5, 3);
        let mut rep = breaker.record_and_evaluate(turn_number, files, error_output, intent)?;

        let mut appsec_blocked = false;
        for (path, content) in files {
            let audit = self.audit_code(path, content).await;
            if !audit.is_safe_to_apply {
                appsec_blocked = true;
            }
        }

        let err_score = if error_output.is_some_and(|e| !e.trim().is_empty()) {
            0.55
        } else {
            0.05
        };
        let eval_req = SecurityAnomalyEvaluationRequest {
            skill_id: Some(target_id.to_string()),
            error_rate: err_score,
            mem_growth_mb_s: 0.0,
            syscall_anomaly_score: if appsec_blocked { 0.9 } else { 0.0 },
            loop_cycle_score: if rep.is_tripped { 0.9 } else { 0.0 },
            dt_s: Some(0.5),
            upper_thresh: None,
            lower_thresh: None,
            syscall_nr: None,
            trigger_healer: Some(false),
            wasm_base64: None,
        };
        let receipt = self.evaluate_security_anomaly(eval_req).await;

        if current_state.is_blocked() || appsec_blocked || receipt.next_state == "OPEN" {
            rep.is_tripped = true;
            if appsec_blocked {
                rep.loop_description =
                    "Purple Team AppSecSentinel blocked unsafe mutation payload".to_string();
            } else if current_state.is_blocked() {
                rep.loop_description = reason_msg;
            }
        }

        Ok(rep)
    }

    pub async fn audit_code(&self, file_path: &str, content: &str) -> AppSecReport {
        let rep = AppSecSentinel::audit_content(file_path, content);
        if !rep.is_safe_to_apply {
            self.total_blocked_audits.fetch_add(1, Ordering::Relaxed);
            let _ = self
                .record_and_emit_incident(
                    "appsec-sentinel",
                    "vulnerability_blocked",
                    "CRITICAL",
                    file_path,
                    "blocked_pre_apply",
                    &rep.summary,
                    json!({
                        "critical_count": rep.critical_count,
                        "high_count": rep.high_count,
                        "findings": rep.findings,
                    }),
                )
                .await;
        }
        rep
    }

    pub async fn ingest_external_alert(
        &self,
        alert: ExternalSecurityAlertRequest,
    ) -> SecurityIncidentRecord {
        let component = alert
            .component
            .as_deref()
            .unwrap_or("external-security-source");
        let inc_type = alert
            .incident_type
            .as_deref()
            .or(alert.event_type.as_deref())
            .unwrap_or("security_incident_event");
        let severity = alert.severity.as_deref().unwrap_or("WARN");
        let target = alert.target.as_deref().unwrap_or("runtime");
        let mitigation = alert.mitigation.as_deref().unwrap_or("alert_logged");
        let summary = alert
            .summary
            .as_deref()
            .or(alert.reason.as_deref())
            .unwrap_or("External security alert received");
        let details = alert.details.unwrap_or_else(|| json!({}));

        if severity.eq_ignore_ascii_case("CRITICAL") {
            let (_, _, now_secs) = Self::now_epoch_parts();
            self.pid_governor
                .force_operator_circuit_state(target, CircuitState::Open, now_secs);
            let _ = self.epoll_healer.trip_circuit_breaker(TripReason::ManualIntervention {
                reason: format!("Critical external alert on {}: {}", target, summary),
            });
            self.total_trips.fetch_add(1, Ordering::Relaxed);
        }

        self.record_and_emit_incident(
            component, inc_type, severity, target, mitigation, summary, details,
        )
        .await
    }

    pub fn operator_unlock(&self, req: McpUnlockRequest) -> Result<McpUnlockReceipt> {
        self.pid_governor.operator_unlock(req)
    }

    pub async fn status_snapshot(&self) -> PurpleTeamSecurityStatus {
        let (_, _, now_secs) = Self::now_epoch_parts();
        let (_, global_state, _) = self
            .pid_governor
            .check_mutation_eligibility("__purple_team_global__", now_secs);

        let (mojo_accel, mojo_sec, mojo_path) = {
            let bridge = self.mojo_governor.lock().await;
            (
                bridge.is_accelerated(),
                bridge.has_security_anomaly_step(),
                bridge
                    .loaded_path()
                    .map(|p| p.display().to_string()),
            )
        };

        let shim_path = self.workspace_root.join("scripts").join("execve_shim.so");
        let kernel_lsm_list = std::fs::read_to_string("/sys/kernel/security/lsm")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unavailable".to_string());
        let seccomp_mode_status = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("Seccomp:") || l.starts_with("NoNewPrivs:"))
                    .map(|l| l.trim().to_string())
            })
            .unwrap_or_else(|| "unknown".to_string());

        let recent_incidents = self
            .recent_incidents
            .lock()
            .unwrap()
            .iter()
            .cloned()
            .collect();

        PurpleTeamSecurityStatus {
            global_circuit_state: global_state.as_str().to_string(),
            mojo_governor_accelerated: mojo_accel,
            mojo_security_anomaly_ready: mojo_sec,
            mojo_library_path: mojo_path,
            epoll_phase: format!("{:?}", self.epoll_healer.current_phase()),
            epoll_total_trips: self.epoll_healer.notifier().trip_count(),
            ebpf_remediation_count: self.ebpf_sentinel.get_audit_log().len(),
            execve_shim_present: shim_path.exists(),
            execve_shim_path: shim_path.display().to_string(),
            kernel_lsm_list,
            seccomp_mode_status,
            total_evaluations: self.total_evaluations.load(Ordering::Relaxed),
            total_trips: self.total_trips.load(Ordering::Relaxed),
            total_blocked_audits: self.total_blocked_audits.load(Ordering::Relaxed),
            total_healer_invocations: self.total_healer_invocations.load(Ordering::Relaxed),
            last_evaluation_epoch_ms: self.last_evaluation_epoch_ms.load(Ordering::Relaxed),
            recent_incidents,
        }
    }
}

/// Spawns the periodic background Purple Team security monitor loop in `HagibisDaemon::run`.
pub fn spawn_background_security_monitor(
    enterprise: Arc<EnterpriseControlPlane>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_rss_mb = crate::get_memory_rss_mb();
        let interval_s = interval.as_secs_f64().max(1.0);
        loop {
            tokio::time::sleep(interval).await;
            let rss_mb = crate::get_memory_rss_mb();
            let mem_growth_mb_s = ((rss_mb - last_rss_mb) / interval_s).max(0.0);
            last_rss_mb = rss_mb;

            let metrics = enterprise.purple_security.epoll_healer.metrics();
            let err_rate = if metrics.total_requests > 0 {
                (metrics.total_trips_to_open as f64) / (metrics.total_requests as f64)
            } else {
                0.0
            };

            let req = SecurityAnomalyEvaluationRequest {
                skill_id: Some("__purple_team_global__".to_string()),
                error_rate: err_rate.clamp(0.0, 1.0),
                mem_growth_mb_s,
                syscall_anomaly_score: 0.0,
                loop_cycle_score: 0.0,
                dt_s: Some(interval_s),
                upper_thresh: None,
                lower_thresh: None,
                syscall_nr: None,
                trigger_healer: Some(false),
                wasm_base64: None,
            };
            let _ = enterprise
                .purple_security
                .evaluate_security_anomaly(req)
                .await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use hgb_core::adaptive_pid_circuit_breaker::{CircuitBreakerConfig, GovernorKeypair};
    use tower::ServiceExt;

    static OTEL_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    async fn build_test_controller(tmp: &Path) -> Arc<PurpleTeamSecurityController> {
        let pid_gov = Arc::new(AdaptivePidCircuitBreaker::with_seed(
            CircuitBreakerConfig::default(),
            b"purple-team-test-seed-0001",
        ));
        let mojo_gov = Arc::new(TokioMutex::new(MojoGovernorBridge::default()));
        let substrate = Arc::new(UnifiedCognitiveSubstrate::new(
            tmp.to_path_buf(),
            tmp.join("rt"),
        ));
        Arc::new(
            PurpleTeamSecurityController::new(tmp, tmp.join("rt"), pid_gov, mojo_gov, substrate)
                .expect("create controller"),
        )
    }

    #[tokio::test]
    async fn test_pid_governor_dos_spike_and_nan_poison_trip_circuit_and_otel() {
        let _guard = OTEL_ENV_LOCK.lock().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let otel_file = tmp.path().join("otel.jsonl");
        std::env::set_var("HGB_OTEL_SINK", &otel_file);

        let ctrl = build_test_controller(tmp.path()).await;

        // 1. Healthy baseline remains CLOSED
        let ok_res = ctrl
            .evaluate_security_anomaly(SecurityAnomalyEvaluationRequest {
                skill_id: Some("dos-target".to_string()),
                error_rate: 0.01,
                mem_growth_mb_s: 0.1,
                syscall_anomaly_score: 0.0,
                loop_cycle_score: 0.0,
                dt_s: Some(0.5),
                upper_thresh: None,
                lower_thresh: None,
                syscall_nr: None,
                trigger_healer: Some(false),
                wasm_base64: None,
            })
            .await;
        assert_eq!(ok_res.next_state, "CLOSED");
        assert!(!ok_res.epoll_tripped);

        // 2. Simulated DoS flood + memory leak trips OPEN & emits OTel incident
        let dos_res = ctrl
            .evaluate_security_anomaly(SecurityAnomalyEvaluationRequest {
                skill_id: Some("dos-target".to_string()),
                error_rate: 0.92,
                mem_growth_mb_s: 128.0,
                syscall_anomaly_score: 0.95,
                loop_cycle_score: 0.9,
                dt_s: Some(0.5),
                upper_thresh: None,
                lower_thresh: None,
                syscall_nr: None,
                trigger_healer: Some(false),
                wasm_base64: None,
            })
            .await;
        assert_eq!(dos_res.next_state, "OPEN");
        assert!(dos_res.epoll_tripped);
        assert!(dos_res.epoll_trip_count >= 1);
        assert!(dos_res.otel_event_emitted);

        // 3. NaN poisoning fails closed to OPEN
        let nan_res = ctrl
            .evaluate_security_anomaly(SecurityAnomalyEvaluationRequest {
                skill_id: Some("nan-target".to_string()),
                error_rate: f64::NAN,
                mem_growth_mb_s: 0.0,
                syscall_anomaly_score: 0.0,
                loop_cycle_score: 0.0,
                dt_s: Some(0.5),
                upper_thresh: None,
                lower_thresh: None,
                syscall_nr: None,
                trigger_healer: Some(false),
                wasm_base64: None,
            })
            .await;
        assert_eq!(nan_res.mojo_next_state_code, 2);
        assert_eq!(nan_res.next_state, "OPEN");

        let logged = std::fs::read_to_string(&otel_file).unwrap_or_default();
        assert!(logged.contains("security_incident_event"));
        std::env::remove_var("HGB_OTEL_SINK");
    }

    #[tokio::test]
    async fn test_ebpf_infinite_syscall_loop_detected_and_remediated() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ctrl = build_test_controller(tmp.path()).await;

        let mut remediation_seen = None;
        for _ in 0..8 {
            let res = ctrl
                .evaluate_security_anomaly(SecurityAnomalyEvaluationRequest {
                    skill_id: Some("wasm-loop-plugin".to_string()),
                    error_rate: 0.05,
                    mem_growth_mb_s: 0.0,
                    syscall_anomaly_score: 0.2,
                    loop_cycle_score: 0.2,
                    dt_s: Some(0.1),
                    upper_thresh: None,
                    lower_thresh: None,
                    syscall_nr: Some(60), // repeated tight loop syscall
                    trigger_healer: Some(false),
                    wasm_base64: None,
                })
                .await;
            if res.ebpf_remediation.is_some() {
                remediation_seen = res.ebpf_remediation;
                assert_eq!(res.next_state, "OPEN");
                break;
            }
        }
        assert!(
            remediation_seen.is_some(),
            "eBPF sentinel must intercept infinite syscall loop"
        );
    }

    #[tokio::test]
    async fn test_wasm_malformed_payload_rejected_and_appsec_blocks_secrets() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ctrl = build_test_controller(tmp.path()).await;

        // Invalid magic/header WASM rejected
        assert!(ctrl.validate_wasm_payload(b"NOT_WASM", 4096).is_err());
        assert!(ctrl
            .validate_wasm_payload(b"\0asm\x02\x00\x00\x00", 4096)
            .is_err());
        // Valid minimal WASM v1 module header accepted
        assert!(ctrl
            .validate_wasm_payload(b"\0asm\x01\x00\x00\x00", 4096)
            .is_ok());

        // AppSec blocks hardcoded AWS key & SQL string concat
        let rep = ctrl
            .audit_code(
                "src/evil_handler.rs",
                "const KEY: &str = \"AKIAIOSFODNN7EXAMPLE\";",
            )
            .await;
        assert!(!rep.is_safe_to_apply);
        assert!(rep.critical_count >= 1);

        let daemon_rep = ctrl
            .evaluate_daemon_request(
                "daemon-appsec-test",
                1,
                &[("src/evil.rs", "const K: &str = \"AKIAIOSFODNN7EXAMPLE\";")],
                None,
                "update route",
            )
            .await
            .expect("evaluate daemon request");
        assert!(daemon_rep.is_tripped);
    }

    #[tokio::test]
    async fn test_external_alert_and_operator_unlock_replay_protection() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ctrl = build_test_controller(tmp.path()).await;

        let rec = ctrl
            .ingest_external_alert(ExternalSecurityAlertRequest {
                component: Some("test-fuzzer".to_string()),
                incident_type: Some("wasm_trap".to_string()),
                severity: Some("CRITICAL".to_string()),
                target: Some("wasm-quarantine-target".to_string()),
                mitigation: Some("quarantine".to_string()),
                reason: Some("Simulated red-team Wasm trap".to_string()),
                summary: None,
                event_type: None,
                details: None,
            })
            .await;
        assert_eq!(rec.severity, "CRITICAL");

        let status = ctrl.status_snapshot().await;
        assert!(!status.recent_incidents.is_empty());

        let kp = GovernorKeypair::generate_deterministic(b"operator-test-seed");
        let req = McpUnlockRequest {
            skill_id: "wasm-quarantine-target".to_string(),
            operator_id: "secops-1".to_string(),
            lockout_id: "lock-1".to_string(),
            nonce: 42,
            ed25519_signature: kp.sign_payload(b"UNLOCK:secops-1:wasm-quarantine-target:lock-1:42"),
            operator_public_key: kp.public_key_hex(),
            restore_permissions: false,
        };
        let first = ctrl.operator_unlock(req.clone());
        assert!(first.is_ok());

        // Same nonce MUST be blocked against replay attack
        let replay = ctrl.operator_unlock(req);
        assert!(replay.is_err());
    }

    #[tokio::test]
    async fn test_http_security_routes_and_otel_envelope() {
        let _guard = OTEL_ENV_LOCK.lock().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let otel_file = tmp.path().join("http_security_otel.jsonl");
        std::env::set_var("HGB_OTEL_SINK", &otel_file);

        // 1. OtelSinkEvent::security_incident + Power Automate envelope mapping
        let ev = OtelSinkEvent::security_incident(
            "tenant-purple",
            "node-purple",
            "purple-team-fuzzer",
            "wasm_escape_probe",
            "CRITICAL",
            "plugin.wasm",
            "quarantine",
            "Blocked Wasm escape attempt",
            json!({"blocked": true}),
            None,
        );
        assert_eq!(ev.event_type, "security_incident_event");
        let envelope = crate::enterprise_otel_sink_bridge::build_power_automate_envelope(&ev, "nonce-1");
        assert_eq!(
            envelope["copilot_studio_context"]["recommended_action"],
            "trigger_purple_team_quarantine_and_healer"
        );

        // 2. McpSseServer (:8083) POST /api/v1/alerts (requires Bearer auth)
        let mcp_state = Arc::new(crate::mcp_sse_server::McpSseState::new(tmp.path(), 8083));
        let mcp_token = mcp_state.auth_token.clone();
        let mcp_router = crate::mcp_sse_server::McpSseServer::create_router(mcp_state);
        let resp = mcp_router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/alerts")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", mcp_token))
                    .body(Body::from(r#"{"component":"healer","severity":"CRITICAL","reason":"smoke"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 3. EnterpriseControlPlane (:8085) security routes (require loopback + Bearer auth)
        let enterprise = Arc::new(
            EnterpriseControlPlane::new(tmp.path(), tmp.path().join("rt"), None)
                .expect("init EnterpriseControlPlane"),
        );
        let router = crate::enterprise_control_plane::create_enterprise_control_plane_router(enterprise);
        let ent_token = crate::mcp_sse_server::get_or_create_auth_token().expect("auth token");

        let unauth_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/security/status")
                    .header("host", "127.0.0.1:8085")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

        let st_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/security/status")
                    .header("host", "127.0.0.1:8085")
                    .header("authorization", format!("Bearer {}", ent_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(st_resp.status(), StatusCode::OK);

        let audit_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/security/audit")
                    .header("host", "127.0.0.1:8085")
                    .header("authorization", format!("Bearer {}", ent_token))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"file_path":"bad.rs","content":"const K: &str = \"AKIAIOSFODNN7EXAMPLE\";"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(audit_resp.status(), StatusCode::FORBIDDEN);

        let eval_resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/security/evaluate-anomaly")
                    .header("host", "127.0.0.1:8085")
                    .header("authorization", format!("Bearer {}", ent_token))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"skill_id":"http-dos-probe","error_rate":0.95,"mem_growth_mb_s":64.0,"syscall_anomaly_score":0.9,"loop_cycle_score":0.8,"trigger_healer":false}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(eval_resp.status(), StatusCode::OK);

        let logged = std::fs::read_to_string(&otel_file).unwrap_or_default();
        assert!(logged.contains("security_incident_event"));
        std::env::remove_var("HGB_OTEL_SINK");
    }
}
