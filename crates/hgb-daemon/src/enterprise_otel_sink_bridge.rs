//! # Native Hardware-Aware Enterprise OTel Sinks (`enterprise_otel_sink_bridge`)
//!
//! Real-time streaming bridge inside `hgb-daemon` connecting Linux kernel hardware
//! telemetry (`/proc/meminfo`, `/proc/loadavg`, `/proc/pressure/memory`, `/proc/pressure/cpu`,
//! and `/sys/class/thermal/thermal_zone*/temp`) and Hagibis runtime events
//! (`node_health`, `microvm_canary_rollback`, `autonomous_healing_event`) to:
//! 1. **Oracle APEX ORDS REST Ingestion** (`/ords/hagibis/v1/otel/metrics`,
//!    `/ords/hagibis/v1/otel/canary-events`, `/ords/hagibis/v1/otel/healing-events`)
//! 2. **Microsoft Power Automate & Copilot Studio Webhooks** with RFC 2104 HMAC-SHA256
//!    signatures (`X-Hagibis-Signature-256: sha256=...`) and Adaptive Card v1.5 payloads.
//!
//! Zero mocks: uses `reqwest::Client` keep-alive connection pooling, SQLite WAL dead-letter
//! spooling (`HGB_OTEL_SINK_SPOOL`), circuit-breaker state recovery (`CLOSED`/`OPEN`/`HALF_OPEN`),
//! and hardware-aware dynamic batch cadence modulation.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::Utc;
use reqwest::Client;
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use hgb_core::dynatune_bridge::DynatuneBridge;
use hgb_core::error::{HgbError, Result};
use hgb_core::webhook_gateway::WebhookGateway;

pub const DEFAULT_OTEL_SPOOL_DB_FILENAME: &str = "enterprise_otel_sink_spool.db";
pub const DEFAULT_HMAC_HEADER_NAME: &str = "X-Hagibis-Signature-256";

/// Supported enterprise OTel sink event categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtelSinkEventKind {
    NodeHealth,
    MicrovmCanaryRollback,
    AutonomousHealingEvent,
    Office365SyncEvent,
    OssOfficeEvent,
    SecurityIncident,
}

impl OtelSinkEventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NodeHealth => "node_health",
            Self::MicrovmCanaryRollback => "microvm_canary_rollback",
            Self::AutonomousHealingEvent => "autonomous_healing_event",
            Self::Office365SyncEvent => "office365_sync_event",
            Self::OssOfficeEvent => "oss_office_event",
            Self::SecurityIncident => "security_incident_event",
        }
    }

    pub fn ords_subpath(&self) -> &'static str {
        match self {
            Self::NodeHealth => "otel/metrics",
            Self::MicrovmCanaryRollback => "otel/canary-events",
            Self::AutonomousHealingEvent => "otel/healing-events",
            Self::Office365SyncEvent => "otel/office365-events",
            Self::OssOfficeEvent => "otel/oss-office-events",
            Self::SecurityIncident => "otel/security-events",
        }
    }
}

/// Hardware-aware dynamic batch cadence policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicCadencePolicy {
    pub mode: String,
    pub interval_ms: u64,
    pub max_batch_size: usize,
    pub reason: String,
}

/// Thermal zone reading from Linux sysfs (`/sys/class/thermal/thermal_zone*`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SysfsThermalZone {
    pub name: String,
    pub zone_type: String,
    pub temp_c: f64,
}

/// Live Linux hardware telemetry snapshot normalized for OTel sinks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareTelemetrySample {
    pub node_id: String,
    pub tenant_id: String,
    pub timestamp_iso: String,
    pub timestamp_unix_ms: u64,
    pub timestamp_unix_nano: u64,
    pub cpu_count: usize,
    pub cpu_frequencies_mhz: Vec<f64>,
    pub cpu_avg_freq_mhz: f64,
    pub active_governor: String,
    pub thermal_available: bool,
    pub thermal_zones: Vec<SysfsThermalZone>,
    pub cpu_pkg_temp_c: f64,
    pub max_temp_c: f64,
    pub mem_total_mb: u64,
    pub mem_available_mb: u64,
    pub mem_used_mb: u64,
    pub mem_used_pct: f64,
    pub load_1m: f64,
    pub load_5m: f64,
    pub load_15m: f64,
    pub running_threads: u64,
    pub total_threads: u64,
    pub psi_mem_available: bool,
    pub psi_mem_some_avg10: f64,
    pub psi_mem_some_avg60: f64,
    pub psi_mem_full_avg10: f64,
    pub psi_cpu_available: bool,
    pub psi_cpu_some_avg10: f64,
    pub is_thermal_throttled: bool,
    pub is_memory_pressured: bool,
    pub is_cpu_pressured: bool,
    pub cadence_policy: DynamicCadencePolicy,
}

impl HardwareTelemetrySample {
    /// Converts sample to OTLP/HTTP JSON `resourceMetrics` payload.
    pub fn to_otlp_resource_metrics(&self) -> Value {
        let ts = self.timestamp_unix_nano.to_string();
        let gauge = |name: &str, unit: &str, val: f64| {
            json!({
                "name": name,
                "unit": unit,
                "gauge": {
                    "dataPoints": [{
                        "timeUnixNano": ts,
                        "asDouble": (val * 10_000.0).round() / 10_000.0
                    }]
                }
            })
        };

        json!({
            "resourceMetrics": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": "hgb-daemon-otel-sink" } },
                        { "key": "host.name", "value": { "stringValue": self.node_id } },
                        { "key": "hagibis.tenant_id", "value": { "stringValue": self.tenant_id } },
                        { "key": "hagibis.cpu.governor", "value": { "stringValue": self.active_governor } }
                    ]
                },
                "scopeMetrics": [{
                    "scope": { "name": "hgb_daemon.hardware_otel", "version": "1.0.0" },
                    "metrics": [
                        gauge("system.cpu.count", "{cpu}", self.cpu_count as f64),
                        gauge("system.cpu.frequency.avg_mhz", "MHz", self.cpu_avg_freq_mhz),
                        gauge("system.load_average.1m", "1", self.load_1m),
                        gauge("system.load_average.5m", "1", self.load_5m),
                        gauge("system.load_average.15m", "1", self.load_15m),
                        gauge("system.memory.total_mb", "MiBy", self.mem_total_mb as f64),
                        gauge("system.memory.available_mb", "MiBy", self.mem_available_mb as f64),
                        gauge("system.memory.used_mb", "MiBy", self.mem_used_mb as f64),
                        gauge("system.memory.utilization_pct", "%", self.mem_used_pct),
                        gauge("system.thermal.cpu_pkg_temp_c", "Cel", self.cpu_pkg_temp_c),
                        gauge("system.thermal.max_temp_c", "Cel", self.max_temp_c),
                        gauge("system.psi.memory.some.avg10", "%", self.psi_mem_some_avg10),
                        gauge("system.psi.memory.full.avg10", "%", self.psi_mem_full_avg10),
                        gauge("system.psi.cpu.some.avg10", "%", self.psi_cpu_some_avg10)
                    ]
                }]
            }]
        })
    }
}

/// Structured OTel sink event dispatched to Oracle APEX ORDS and Power Automate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtelSinkEvent {
    pub event_id: String,
    pub event_kind: OtelSinkEventKind,
    pub event_type: String,
    pub tenant_id: String,
    pub node_id: String,
    pub severity: String,
    pub timestamp_iso: String,
    pub timestamp_unix_ms: u64,
    pub timestamp_unix_nano: u64,
    pub trace_id: String,
    pub span_id: String,
    pub traceparent: String,
    pub summary: String,
    pub hardware_sample: Option<HardwareTelemetrySample>,
    pub attributes: Value,
}

impl OtelSinkEvent {
    pub fn node_health(sample: HardwareTelemetrySample, extra_attrs: Value) -> Self {
        let trace_id = Uuid::new_v4().simple().to_string();
        let span_id = Uuid::new_v4().simple().to_string()[..16].to_string();
        let severity = if sample.thermal_available && sample.max_temp_c >= 82.0 {
            "CRITICAL"
        } else if sample.is_thermal_throttled || sample.is_memory_pressured || sample.is_cpu_pressured {
            "WARN"
        } else {
            "INFO"
        }
        .to_string();

        let summary = format!(
            "Node {} health ({}): temp={:.1}C mem={:.1}% load1m={:.2} psi_mem10={:.2}",
            sample.node_id,
            severity,
            sample.cpu_pkg_temp_c,
            sample.mem_used_pct,
            sample.load_1m,
            sample.psi_mem_some_avg10
        );
        let mut attrs = json!({
            "cpu_count": sample.cpu_count,
            "cpu_pkg_temp_c": sample.cpu_pkg_temp_c,
            "max_temp_c": sample.max_temp_c,
            "mem_used_pct": sample.mem_used_pct,
            "mem_available_mb": sample.mem_available_mb,
            "load_1m": sample.load_1m,
            "psi_mem_some_avg10": sample.psi_mem_some_avg10,
            "psi_cpu_some_avg10": sample.psi_cpu_some_avg10,
        });
        if let (Some(dst), Some(src)) = (attrs.as_object_mut(), extra_attrs.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }

        Self {
            event_id: Uuid::new_v4().to_string(),
            event_kind: OtelSinkEventKind::NodeHealth,
            event_type: OtelSinkEventKind::NodeHealth.as_str().to_string(),
            tenant_id: sample.tenant_id.clone(),
            node_id: sample.node_id.clone(),
            severity,
            timestamp_iso: sample.timestamp_iso.clone(),
            timestamp_unix_ms: sample.timestamp_unix_ms,
            timestamp_unix_nano: sample.timestamp_unix_nano,
            traceparent: format!("00-{}-{}-01", trace_id, span_id),
            trace_id,
            span_id,
            summary,
            hardware_sample: Some(sample),
            attributes: attrs,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn canary_rollback(
        tenant_id: impl Into<String>,
        node_id: impl Into<String>,
        vm_id: impl Into<String>,
        failed_sha256: impl Into<String>,
        restored_sha256: impl Into<String>,
        reason: impl Into<String>,
        boot_duration_ms: u64,
        rollback_count: u64,
        hardware_sample: Option<HardwareTelemetrySample>,
    ) -> Self {
        let (iso, now_ms, now_ns) = utc_now_parts();
        let trace_id = Uuid::new_v4().simple().to_string();
        let span_id = Uuid::new_v4().simple().to_string()[..16].to_string();
        let vm = vm_id.into();
        let failed = failed_sha256.into();
        let restored = restored_sha256.into();
        let rsn = reason.into();

        Self {
            event_id: Uuid::new_v4().to_string(),
            event_kind: OtelSinkEventKind::MicrovmCanaryRollback,
            event_type: OtelSinkEventKind::MicrovmCanaryRollback.as_str().to_string(),
            tenant_id: tenant_id.into(),
            node_id: node_id.into(),
            severity: "CRITICAL".to_string(),
            timestamp_iso: iso,
            timestamp_unix_ms: now_ms,
            timestamp_unix_nano: now_ns,
            traceparent: format!("00-{}-{}-01", trace_id, span_id),
            trace_id,
            span_id,
            summary: format!(
                "MicroVM canary rollback on {}: {} -> {} ({})",
                vm,
                &failed[..failed.len().min(12)],
                &restored[..restored.len().min(12)],
                rsn
            ),
            hardware_sample,
            attributes: json!({
                "vm_id": vm,
                "failed_sha256": failed,
                "restored_sha256": restored,
                "rollback_reason": rsn,
                "boot_duration_ms": boot_duration_ms,
                "rollback_count": rollback_count,
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn autonomous_healing(
        tenant_id: impl Into<String>,
        node_id: impl Into<String>,
        target_crate: impl Into<String>,
        target_file: impl Into<String>,
        diagnostic_code: impl Into<String>,
        patch_blake3: impl Into<String>,
        healing_duration_ms: f64,
        first_green: bool,
        compiler_backend: impl Into<String>,
        hardware_sample: Option<HardwareTelemetrySample>,
    ) -> Self {
        let (iso, now_ms, now_ns) = utc_now_parts();
        let trace_id = Uuid::new_v4().simple().to_string();
        let span_id = Uuid::new_v4().simple().to_string()[..16].to_string();
        let krate = target_crate.into();
        let file = target_file.into();
        let diag = diagnostic_code.into();
        let blake = patch_blake3.into();
        let backend = compiler_backend.into();

        Self {
            event_id: Uuid::new_v4().to_string(),
            event_kind: OtelSinkEventKind::AutonomousHealingEvent,
            event_type: OtelSinkEventKind::AutonomousHealingEvent.as_str().to_string(),
            tenant_id: tenant_id.into(),
            node_id: node_id.into(),
            severity: if first_green { "INFO" } else { "WARN" }.to_string(),
            timestamp_iso: iso,
            timestamp_unix_ms: now_ms,
            timestamp_unix_nano: now_ns,
            traceparent: format!("00-{}-{}-01", trace_id, span_id),
            trace_id,
            span_id,
            summary: format!(
                "Autonomous healing {} {} ({}) via {} in {:.1}ms",
                if first_green { "first-green" } else { "repaired" },
                krate,
                diag,
                backend,
                healing_duration_ms
            ),
            hardware_sample,
            attributes: json!({
                "target_crate": krate,
                "target_file": file,
                "diagnostic_code": diag,
                "patch_blake3": blake,
                "healing_duration_ms": healing_duration_ms,
                "first_green": first_green,
                "compiler_backend": backend,
            }),
        }
    }

    /// Builds an OTel span event describing a Microsoft Office 365 Web or Desktop operation.
    #[allow(clippy::too_many_arguments)]
    pub fn office365_sync(
        tenant_id: impl Into<String>,
        node_id: impl Into<String>,
        operation: impl Into<String>,
        document_id: impl Into<String>,
        app: impl Into<String>,
        surface: impl Into<String>,
        sync_latency_ms: f64,
        conflict_resolved: bool,
        queued_offline: bool,
        status_ok: bool,
        circuit_state: impl Into<String>,
        hardware_sample: Option<HardwareTelemetrySample>,
    ) -> Self {
        let (iso, now_ms, now_ns) = utc_now_parts();
        let trace_id = Uuid::new_v4().simple().to_string();
        let span_id = Uuid::new_v4().simple().to_string()[..16].to_string();
        let op = operation.into();
        let doc = document_id.into();
        let app_s = app.into();
        let surf_s = surface.into();
        let cb_s = circuit_state.into();
        let severity = if !status_ok && !queued_offline {
            "CRITICAL"
        } else if queued_offline || conflict_resolved || !status_ok {
            "WARN"
        } else {
            "INFO"
        };

        Self {
            event_id: Uuid::new_v4().to_string(),
            event_kind: OtelSinkEventKind::Office365SyncEvent,
            event_type: OtelSinkEventKind::Office365SyncEvent.as_str().to_string(),
            tenant_id: tenant_id.into(),
            node_id: node_id.into(),
            severity: severity.to_string(),
            timestamp_iso: iso,
            timestamp_unix_ms: now_ms,
            timestamp_unix_nano: now_ns,
            traceparent: format!("00-{}-{}-01", trace_id, span_id),
            trace_id,
            span_id,
            summary: format!(
                "Office365 {} [{}/{}] doc={} latency={:.2}ms offline_queued={} circuit={}",
                op, app_s, surf_s, doc, sync_latency_ms, queued_offline, cb_s
            ),
            hardware_sample,
            attributes: json!({
                "office.operation": op,
                "office.document_id": doc,
                "office.app": app_s,
                "office.surface": surf_s,
                "office.sync_latency_ms": sync_latency_ms,
                "office.conflict_resolved": conflict_resolved,
                "office.queued_offline": queued_offline,
                "office.status_ok": status_ok,
                "office.circuit_state": cb_s,
            }),
        }
    }

    /// Builds an OTel span event for any Top 10 Open Source Office integration operation.
    #[allow(clippy::too_many_arguments)]
    pub fn oss_office(
        tenant_id: impl Into<String>,
        node_id: impl Into<String>,
        software: impl Into<String>,
        category: impl Into<String>,
        operation: impl Into<String>,
        document_id: impl Into<String>,
        duration_ms: f64,
        sandbox_tier: impl Into<String>,
        circuit_state: impl Into<String>,
        throttled: bool,
        status_ok: bool,
        hardware_sample: Option<HardwareTelemetrySample>,
    ) -> Self {
        let (iso, now_ms, now_ns) = utc_now_parts();
        let trace_id = Uuid::new_v4().simple().to_string();
        let span_id = Uuid::new_v4().simple().to_string()[..16].to_string();
        let sw = software.into();
        let cat = category.into();
        let op = operation.into();
        let doc = document_id.into();
        let sb = sandbox_tier.into();
        let cb_s = circuit_state.into();
        let severity = if !status_ok && !throttled {
            "CRITICAL"
        } else if throttled || !status_ok {
            "WARN"
        } else {
            "INFO"
        };

        Self {
            event_id: Uuid::new_v4().to_string(),
            event_kind: OtelSinkEventKind::OssOfficeEvent,
            event_type: OtelSinkEventKind::OssOfficeEvent.as_str().to_string(),
            tenant_id: tenant_id.into(),
            node_id: node_id.into(),
            severity: severity.to_string(),
            timestamp_iso: iso,
            timestamp_unix_ms: now_ms,
            timestamp_unix_nano: now_ns,
            traceparent: format!("00-{}-{}-01", trace_id, span_id),
            trace_id,
            span_id,
            summary: format!(
                "OSS-Office {} [{}/{}] doc={} dur={:.2}ms sandbox={} circuit={}",
                op, sw, cat, doc, duration_ms, sb, cb_s
            ),
            hardware_sample,
            attributes: json!({
                "oss_office.software": sw,
                "oss_office.category": cat,
                "oss_office.operation": op,
                "oss_office.document_id": doc,
                "oss_office.duration_ms": duration_ms,
                "oss_office.sandbox_tier": sb,
                "oss_office.circuit_state": cb_s,
                "oss_office.throttled": throttled,
                "oss_office.status_ok": status_ok,
            }),
        }
    }

    /// Builds a Purple Team security incident, circuit-breaker trip, or containment event.
    #[allow(clippy::too_many_arguments)]
    pub fn security_incident(
        tenant_id: impl Into<String>,
        node_id: impl Into<String>,
        component: impl Into<String>,
        incident_type: impl Into<String>,
        severity: impl Into<String>,
        target: impl Into<String>,
        mitigation: impl Into<String>,
        summary: impl Into<String>,
        details: Value,
        hardware_sample: Option<HardwareTelemetrySample>,
    ) -> Self {
        let (iso, now_ms, now_ns) = utc_now_parts();
        let trace_id = Uuid::new_v4().simple().to_string();
        let span_id = Uuid::new_v4().simple().to_string()[..16].to_string();
        let comp = component.into();
        let kind = incident_type.into();
        let sev = severity.into();
        let tgt = target.into();
        let mit = mitigation.into();
        let sum = summary.into();

        Self {
            event_id: Uuid::new_v4().to_string(),
            event_kind: OtelSinkEventKind::SecurityIncident,
            event_type: OtelSinkEventKind::SecurityIncident.as_str().to_string(),
            tenant_id: tenant_id.into(),
            node_id: node_id.into(),
            severity: if sev.is_empty() { "CRITICAL".to_string() } else { sev },
            timestamp_iso: iso,
            timestamp_unix_ms: now_ms,
            timestamp_unix_nano: now_ns,
            traceparent: format!("00-{}-{}-01", trace_id, span_id),
            trace_id,
            span_id,
            summary: sum,
            hardware_sample,
            attributes: json!({
                "security.component": comp,
                "security.incident_type": kind,
                "security.target": tgt,
                "security.mitigation": mit,
                "security.details": details,
            }),
        }
    }

    /// Builds an OTLP/HTTP JSON `resourceSpans` representation of this event.
    pub fn to_otlp_resource_spans(&self) -> Value {
        let status_code = if self.severity == "CRITICAL" { 2 } else { 1 };
        json!({
            "resourceSpans": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": "hagibis-enterprise-otel-sink" } },
                        { "key": "host.name", "value": { "stringValue": self.node_id } },
                        { "key": "hagibis.tenant_id", "value": { "stringValue": self.tenant_id } }
                    ]
                },
                "scopeSpans": [{
                    "scope": { "name": "hgb_daemon.otel_events", "version": "1.0.0" },
                    "spans": [{
                        "traceId": self.trace_id,
                        "spanId": self.span_id,
                        "name": format!("hagibis.{}", self.event_type),
                        "kind": 1,
                        "startTimeUnixNano": self.timestamp_unix_nano.to_string(),
                        "endTimeUnixNano": (self.timestamp_unix_nano + 1_000_000).to_string(),
                        "attributes": [
                            { "key": "hagibis.event_id", "value": { "stringValue": self.event_id } },
                            { "key": "hagibis.event_type", "value": { "stringValue": self.event_type } },
                            { "key": "hagibis.severity", "value": { "stringValue": self.severity } },
                            { "key": "hagibis.attributes_json", "value": { "stringValue": self.attributes.to_string() } }
                        ],
                        "status": { "code": status_code, "message": self.summary }
                    }]
                }]
            }]
        })
    }
}

/// Circuit breaker states for downstream webhook delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SinkCircuitState {
    Closed,
    Open,
    HalfOpen,
}

impl SinkCircuitState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Closed => "CLOSED",
            Self::Open => "OPEN",
            Self::HalfOpen => "HALF_OPEN",
        }
    }
}

#[derive(Debug, Clone)]
struct CircuitBreakerTracker {
    state: SinkCircuitState,
    consecutive_failures: u32,
    failure_threshold: u32,
    recovery_timeout: Duration,
    opened_at: Option<Instant>,
    last_error: Option<String>,
    total_trips: u64,
}

impl CircuitBreakerTracker {
    fn new(failure_threshold: u32, recovery_timeout_secs: u64) -> Self {
        Self {
            state: SinkCircuitState::Closed,
            consecutive_failures: 0,
            failure_threshold: failure_threshold.max(1),
            recovery_timeout: Duration::from_secs(recovery_timeout_secs.max(1)),
            opened_at: None,
            last_error: None,
            total_trips: 0,
        }
    }

    fn allow_request(&mut self) -> std::result::Result<(), String> {
        match self.state {
            SinkCircuitState::Closed | SinkCircuitState::HalfOpen => Ok(()),
            SinkCircuitState::Open => {
                if let Some(opened) = self.opened_at {
                    if opened.elapsed() >= self.recovery_timeout {
                        self.state = SinkCircuitState::HalfOpen;
                        return Ok(());
                    }
                }
                Err(self
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "circuit breaker open".to_string()))
            }
        }
    }

    fn record_success(&mut self) {
        self.state = SinkCircuitState::Closed;
        self.consecutive_failures = 0;
        self.opened_at = None;
        self.last_error = None;
    }

    fn record_failure(&mut self, error: String) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.last_error = Some(error);
        if self.state == SinkCircuitState::HalfOpen
            || self.consecutive_failures >= self.failure_threshold
        {
            if self.state != SinkCircuitState::Open {
                self.total_trips = self.total_trips.saturating_add(1);
            }
            self.state = SinkCircuitState::Open;
            self.opened_at = Some(Instant::now());
        }
    }
}

/// Configuration for `EnterpriseOtelSinkManager`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnterpriseOtelSinkConfig {
    pub spool_db_path: PathBuf,
    pub apex_ords_base_url: Option<String>,
    pub apex_bearer_token: Option<String>,
    pub power_automate_webhook_url: Option<String>,
    pub hmac_secret: String,
    pub node_id: String,
    pub tenant_id: String,
    pub request_timeout_ms: u64,
    pub base_interval_ms: u64,
    pub circuit_breaker_failure_threshold: u32,
    pub circuit_breaker_recovery_secs: u64,
    pub thermal_spike_threshold_c: f64,
    pub psi_memory_spike_threshold: f64,
}

impl EnterpriseOtelSinkConfig {
    pub fn from_env(data_dir: impl AsRef<Path>) -> Self {
        let dir = data_dir.as_ref();
        let apex_ords_base_url = std::env::var("HGB_ORACLE_ORDS_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let apex_bearer_token = std::env::var("HGB_ORACLE_ORDS_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let power_automate_webhook_url = std::env::var("HGB_POWER_AUTOMATE_WEBHOOK_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let hmac_secret = std::env::var("HGB_POWER_AUTOMATE_SECRET")
            .or_else(|_| std::env::var("HGB_ORACLE_HMAC_SECRET"))
            .or_else(|_| std::env::var("HGB_WEBHOOK_SECRET"))
            .unwrap_or_else(|_| "hagibis-enterprise-otel-hmac-secret".to_string());
        let node_id = std::env::var("HGB_NODE_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(default_hostname);
        let tenant_id = std::env::var("HGB_TENANT_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "default".to_string());

        Self {
            spool_db_path: dir.join(DEFAULT_OTEL_SPOOL_DB_FILENAME),
            apex_ords_base_url,
            apex_bearer_token,
            power_automate_webhook_url,
            hmac_secret,
            node_id,
            tenant_id,
            request_timeout_ms: 3_000,
            base_interval_ms: 1_500,
            circuit_breaker_failure_threshold: 3,
            circuit_breaker_recovery_secs: 5,
            thermal_spike_threshold_c: 75.0,
            psi_memory_spike_threshold: 10.0,
        }
    }
}

#[derive(Debug, Clone)]
struct ProcSysPaths {
    meminfo: PathBuf,
    loadavg: PathBuf,
    psi_memory: PathBuf,
    psi_cpu: PathBuf,
    thermal_sysfs: PathBuf,
    cpu_sysfs: PathBuf,
}

impl Default for ProcSysPaths {
    fn default() -> Self {
        Self {
            meminfo: PathBuf::from("/proc/meminfo"),
            loadavg: PathBuf::from("/proc/loadavg"),
            psi_memory: PathBuf::from("/proc/pressure/memory"),
            psi_cpu: PathBuf::from("/proc/pressure/cpu"),
            thermal_sysfs: PathBuf::from("/sys/class/thermal"),
            cpu_sysfs: PathBuf::from("/sys/devices/system/cpu"),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApexBatchDispatchReport {
    pub attempted_batches: usize,
    pub delivered_events: usize,
    pub spooled_events: usize,
    pub endpoint_urls: Vec<String>,
    pub http_statuses: Vec<u16>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerAutomateDispatchReport {
    pub delivered: bool,
    pub spooled: bool,
    pub endpoint_url: String,
    pub http_status: Option<u16>,
    pub hmac_signature: String,
    pub circuit_state: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedSinkDispatchReceipt {
    pub event_id: String,
    pub event_type: String,
    pub apex_report: Option<ApexBatchDispatchReport>,
    pub power_automate_report: Option<PowerAutomateDispatchReport>,
    pub pending_spool_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpoolFlushReport {
    pub attempted: usize,
    pub replayed: usize,
    pub failed: usize,
    pub remaining_pending: usize,
    pub circuit_state: String,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnterpriseOtelSinkStatus {
    pub node_id: String,
    pub tenant_id: String,
    pub apex_configured: bool,
    pub power_automate_configured: bool,
    pub circuit_state: String,
    pub circuit_consecutive_failures: u32,
    pub circuit_total_trips: u64,
    pub pending_apex_spool: usize,
    pub pending_power_automate_spool: usize,
    pub sent_total: usize,
    pub delivered_total: u64,
    pub spooled_total: u64,
    pub replayed_total: u64,
    pub latest_hardware: HardwareTelemetrySample,
}

/// Hardware-aware Enterprise OpenTelemetry sink manager for Oracle APEX ORDS & Power Automate.
pub struct EnterpriseOtelSinkManager {
    config: EnterpriseOtelSinkConfig,
    http_client: Client,
    spool_conn: Arc<Mutex<Connection>>,
    circuit_breaker: Arc<Mutex<CircuitBreakerTracker>>,
    dynatune: DynatuneBridge,
    proc_paths: ProcSysPaths,
    delivered_count: Arc<Mutex<u64>>,
    spooled_count: Arc<Mutex<u64>>,
    replayed_count: Arc<Mutex<u64>>,
}

impl EnterpriseOtelSinkManager {
    pub fn new(config: EnterpriseOtelSinkConfig) -> Result<Self> {
        Self::with_proc_sys_paths_inner(config, ProcSysPaths::default())
    }

    /// Creates a sink manager targeting custom Linux procfs/sysfs paths (for deterministic sensor tests).
    pub fn with_custom_proc_sys_paths(
        config: EnterpriseOtelSinkConfig,
        meminfo_path: impl Into<PathBuf>,
        loadavg_path: impl Into<PathBuf>,
        psi_memory_path: impl Into<PathBuf>,
        psi_cpu_path: impl Into<PathBuf>,
        thermal_sysfs_base: impl Into<PathBuf>,
        cpu_sysfs_base: impl Into<PathBuf>,
    ) -> Result<Self> {
        Self::with_proc_sys_paths_inner(
            config,
            ProcSysPaths {
                meminfo: meminfo_path.into(),
                loadavg: loadavg_path.into(),
                psi_memory: psi_memory_path.into(),
                psi_cpu: psi_cpu_path.into(),
                thermal_sysfs: thermal_sysfs_base.into(),
                cpu_sysfs: cpu_sysfs_base.into(),
            },
        )
    }

    fn with_proc_sys_paths_inner(
        config: EnterpriseOtelSinkConfig,
        proc_paths: ProcSysPaths,
    ) -> Result<Self> {
        if let Some(parent) = config.spool_db_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let conn = Connection::open_with_flags(
            &config.spool_db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.busy_timeout(Duration::from_millis(5_000))?;
        init_spool_schema(&conn)?;

        let timeout = Duration::from_millis(config.request_timeout_ms.max(200));
        let http_client = Client::builder()
            .timeout(timeout)
            .pool_max_idle_per_host(4)
            .pool_idle_timeout(Duration::from_secs(60))
            .tcp_keepalive(Duration::from_secs(30))
            .build()
            .map_err(|e| HgbError::Network(format!("Failed to build reqwest HTTP client: {e}")))?;

        let dynatune = DynatuneBridge::with_sysfs_bases(
            "/sys/class/power_supply",
            proc_paths.cpu_sysfs.clone(),
            proc_paths.thermal_sysfs.clone(),
            proc_paths.cpu_sysfs.join("intel_pstate"),
            "/sys/kernel/mm/lru_gen",
        );

        let cb = CircuitBreakerTracker::new(
            config.circuit_breaker_failure_threshold,
            config.circuit_breaker_recovery_secs,
        );

        Ok(Self {
            config,
            http_client,
            spool_conn: Arc::new(Mutex::new(conn)),
            circuit_breaker: Arc::new(Mutex::new(cb)),
            dynatune,
            proc_paths,
            delivered_count: Arc::new(Mutex::new(0)),
            spooled_count: Arc::new(Mutex::new(0)),
            replayed_count: Arc::new(Mutex::new(0)),
        })
    }

    pub fn config(&self) -> &EnterpriseOtelSinkConfig {
        &self.config
    }

    /// Computes RFC 2104 HMAC-SHA256 signature (`sha256=<hex>`) via `WebhookGateway`.
    pub fn sign_payload(&self, raw_body: &[u8]) -> Result<String> {
        let hex_sig = WebhookGateway::new(&self.config.hmac_secret).compute_hmac_hex(raw_body)?;
        Ok(format!("sha256={hex_sig}"))
    }

    /// Collects real live Linux hardware telemetry from `/proc/meminfo`, `/proc/loadavg`,
    /// `/proc/pressure/memory`, `/proc/pressure/cpu`, and `/sys/class/thermal/thermal_zone*`.
    pub fn collect_hardware_telemetry(&self) -> HardwareTelemetrySample {
        let (iso, now_ms, now_ns) = utc_now_parts();
        let cpu_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);

        let (thermal_available, thermal_zones, cpu_pkg_temp_c, max_temp_c) =
            read_thermal_zones(&self.proc_paths.thermal_sysfs);
        let (mem_total_mb, mem_available_mb, mem_used_mb, mem_used_pct) =
            read_proc_meminfo(&self.proc_paths.meminfo);
        let (load_1m, load_5m, load_15m, running_threads, total_threads) =
            read_proc_loadavg(&self.proc_paths.loadavg);
        let psi_mem = read_psi_file(&self.proc_paths.psi_memory);
        let psi_cpu = read_psi_file(&self.proc_paths.psi_cpu);
        let cpu_frequencies_mhz = self.dynatune.read_cpu_frequencies();
        let cpu_avg_freq_mhz = if cpu_frequencies_mhz.is_empty() {
            0.0
        } else {
            let sum: f64 = cpu_frequencies_mhz.iter().sum();
            ((sum / cpu_frequencies_mhz.len() as f64) * 100.0).round() / 100.0
        };
        let active_governor = self.dynatune.read_scaling_governor();

        let is_thermal_throttled = thermal_available
            && (cpu_pkg_temp_c >= self.config.thermal_spike_threshold_c
                || max_temp_c >= self.config.thermal_spike_threshold_c);
        let is_memory_pressured = (psi_mem.available
            && psi_mem.some_avg10 >= self.config.psi_memory_spike_threshold)
            || mem_used_pct >= 85.0;
        let is_cpu_pressured =
            (psi_cpu.available && psi_cpu.some_avg10 >= 25.0) || load_1m >= (cpu_count as f64 * 0.9);

        let cadence_policy = compute_dynamic_cadence(
            self.config.base_interval_ms,
            cpu_count,
            thermal_available,
            max_temp_c,
            psi_mem.some_avg10,
            psi_cpu.some_avg10,
            load_1m,
            mem_used_pct,
            self.config.thermal_spike_threshold_c,
            self.config.psi_memory_spike_threshold,
        );

        HardwareTelemetrySample {
            node_id: self.config.node_id.clone(),
            tenant_id: self.config.tenant_id.clone(),
            timestamp_iso: iso,
            timestamp_unix_ms: now_ms,
            timestamp_unix_nano: now_ns,
            cpu_count,
            cpu_frequencies_mhz,
            cpu_avg_freq_mhz,
            active_governor,
            thermal_available,
            thermal_zones,
            cpu_pkg_temp_c,
            max_temp_c,
            mem_total_mb,
            mem_available_mb,
            mem_used_mb,
            mem_used_pct,
            load_1m,
            load_5m,
            load_15m,
            running_threads,
            total_threads,
            psi_mem_available: psi_mem.available,
            psi_mem_some_avg10: psi_mem.some_avg10,
            psi_mem_some_avg60: psi_mem.some_avg60,
            psi_mem_full_avg10: psi_mem.full_avg10,
            psi_cpu_available: psi_cpu.available,
            psi_cpu_some_avg10: psi_cpu.some_avg10,
            is_thermal_throttled,
            is_memory_pressured,
            is_cpu_pressured,
            cadence_policy,
        }
    }

    /// Streams a batch of `OtelSinkEvent`s to Oracle APEX ORDS endpoints
    /// (`/ords/hagibis/v1/otel/{metrics,canary-events,healing-events}`), spooling to SQLite
    /// WAL on any transient network failure or non-2xx HTTP status.
    pub async fn send_apex_otel_batch(
        &self,
        events: &[OtelSinkEvent],
    ) -> Result<ApexBatchDispatchReport> {
        let Some(ref base_url) = self.config.apex_ords_base_url else {
            return Ok(ApexBatchDispatchReport::default());
        };
        if events.is_empty() {
            return Ok(ApexBatchDispatchReport::default());
        }

        let mut grouped: HashMap<OtelSinkEventKind, Vec<&OtelSinkEvent>> = HashMap::new();
        for ev in events {
            grouped.entry(ev.event_kind).or_default().push(ev);
        }

        let mut report = ApexBatchDispatchReport::default();
        for (kind, batch) in grouped {
            report.attempted_batches += 1;
            let full_url = resolve_ords_url(base_url, kind.ords_subpath());
            report.endpoint_urls.push(full_url.clone());

            let items: Vec<Value> = batch
                .iter()
                .map(|ev| {
                    let mut v = serde_json::to_value(ev).unwrap_or_else(|_| json!({}));
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("otlp_resource_spans".to_string(), ev.to_otlp_resource_spans());
                        if let Some(ref hw) = ev.hardware_sample {
                            obj.insert(
                                "otlp_resource_metrics".to_string(),
                                hw.to_otlp_resource_metrics(),
                            );
                        }
                    }
                    v
                })
                .collect();

            let resource_metrics: Vec<Value> = batch
                .iter()
                .filter_map(|ev| ev.hardware_sample.as_ref().map(|h| h.to_otlp_resource_metrics()))
                .collect();
            let resource_spans: Vec<Value> =
                batch.iter().map(|ev| ev.to_otlp_resource_spans()).collect();

            let batch_body = json!({
                "schema_version": "1.0",
                "batch_id": Uuid::new_v4().to_string(),
                "event_type": kind.as_str(),
                "node_id": self.config.node_id,
                "tenant_id": self.config.tenant_id,
                "sent_at": Utc::now().to_rfc3339(),
                "count": batch.len(),
                "items": items,
                "resourceMetrics": resource_metrics,
                "resourceSpans": resource_spans,
            });
            let body_str = serde_json::to_string(&batch_body)
                .map_err(|e| HgbError::Serialization(e.to_string()))?;
            let sig = self.sign_payload(body_str.as_bytes())?;
            let blake3_hex = blake3::hash(body_str.as_bytes()).to_hex().to_string();
            let traceparent = batch[0].traceparent.clone();

            match self
                .post_json_http(
                    &full_url,
                    &body_str,
                    &sig,
                    None,
                    &traceparent,
                    Some(&blake3_hex),
                    self.config.apex_bearer_token.as_deref(),
                )
                .await
            {
                Ok(status) if (200..300).contains(&status) => {
                    report.delivered_events += batch.len();
                    report.http_statuses.push(status);
                    *self.delivered_count.lock().unwrap() += batch.len() as u64;
                }
                Ok(status) => {
                    let err_msg = format!("ORDS endpoint {} returned HTTP {}", full_url, status);
                    report.http_statuses.push(status);
                    report.errors.push(err_msg.clone());
                    report.spooled_events += batch.len();
                    self.insert_spool_entry(
                        "apex_ords",
                        &full_url,
                        kind.as_str(),
                        &body_str,
                        &sig,
                        "",
                        &traceparent,
                        Some(status),
                        &err_msg,
                    )?;
                }
                Err(err_msg) => {
                    report.errors.push(err_msg.clone());
                    report.spooled_events += batch.len();
                    self.insert_spool_entry(
                        "apex_ords",
                        &full_url,
                        kind.as_str(),
                        &body_str,
                        &sig,
                        "",
                        &traceparent,
                        None,
                        &err_msg,
                    )?;
                }
            }
        }

        Ok(report)
    }

    /// Dispatches a single HMAC-SHA256 signed Adaptive Card v1.5 + OTel JSON payload
    /// to Microsoft Power Automate / Copilot Studio webhook, respecting circuit breaker
    /// state and spooling to SQLite WAL on outage.
    pub async fn send_power_automate_webhook(
        &self,
        event: &OtelSinkEvent,
    ) -> Result<PowerAutomateDispatchReport> {
        let Some(ref webhook_url) = self.config.power_automate_webhook_url else {
            return Ok(PowerAutomateDispatchReport {
                delivered: false,
                spooled: false,
                endpoint_url: String::new(),
                http_status: None,
                hmac_signature: String::new(),
                circuit_state: self.current_circuit_state(),
                error: Some("power_automate_webhook_url not configured".to_string()),
            });
        };

        let nonce = Uuid::new_v4().simple().to_string();
        let envelope = build_power_automate_envelope(event, &nonce);
        let body_str = serde_json::to_string(&envelope)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;
        let sig = self.sign_payload(body_str.as_bytes())?;

        let gate_res = {
            let mut cb = self.circuit_breaker.lock().unwrap();
            cb.allow_request()
        };

        if let Err(open_reason) = gate_res {
            let err_msg = format!("Circuit breaker OPEN: {open_reason}");
            self.insert_spool_entry(
                "power_automate",
                webhook_url,
                &event.event_type,
                &body_str,
                &sig,
                &nonce,
                &event.traceparent,
                None,
                &err_msg,
            )?;
            return Ok(PowerAutomateDispatchReport {
                delivered: false,
                spooled: true,
                endpoint_url: webhook_url.clone(),
                http_status: None,
                hmac_signature: sig,
                circuit_state: self.current_circuit_state(),
                error: Some(err_msg),
            });
        }

        match self
            .post_json_http(
                webhook_url,
                &body_str,
                &sig,
                Some(&nonce),
                &event.traceparent,
                None,
                None,
            )
            .await
        {
            Ok(status) if (200..300).contains(&status) => {
                let state_str = {
                    let mut cb = self.circuit_breaker.lock().unwrap();
                    cb.record_success();
                    cb.state.as_str().to_string()
                };
                *self.delivered_count.lock().unwrap() += 1;
                Ok(PowerAutomateDispatchReport {
                    delivered: true,
                    spooled: false,
                    endpoint_url: webhook_url.clone(),
                    http_status: Some(status),
                    hmac_signature: sig,
                    circuit_state: state_str,
                    error: None,
                })
            }
            Ok(status) => {
                let err_msg = format!("Power Automate webhook returned HTTP {status}");
                let state_str = {
                    let mut cb = self.circuit_breaker.lock().unwrap();
                    cb.record_failure(err_msg.clone());
                    cb.state.as_str().to_string()
                };
                self.insert_spool_entry(
                    "power_automate",
                    webhook_url,
                    &event.event_type,
                    &body_str,
                    &sig,
                    &nonce,
                    &event.traceparent,
                    Some(status),
                    &err_msg,
                )?;
                Ok(PowerAutomateDispatchReport {
                    delivered: false,
                    spooled: true,
                    endpoint_url: webhook_url.clone(),
                    http_status: Some(status),
                    hmac_signature: sig,
                    circuit_state: state_str,
                    error: Some(err_msg),
                })
            }
            Err(err_msg) => {
                let state_str = {
                    let mut cb = self.circuit_breaker.lock().unwrap();
                    cb.record_failure(err_msg.clone());
                    cb.state.as_str().to_string()
                };
                self.insert_spool_entry(
                    "power_automate",
                    webhook_url,
                    &event.event_type,
                    &body_str,
                    &sig,
                    &nonce,
                    &event.traceparent,
                    None,
                    &err_msg,
                )?;
                Ok(PowerAutomateDispatchReport {
                    delivered: false,
                    spooled: true,
                    endpoint_url: webhook_url.clone(),
                    http_status: None,
                    hmac_signature: sig,
                    circuit_state: state_str,
                    error: Some(err_msg),
                })
            }
        }
    }

    /// Streams an `OtelSinkEvent` to all configured enterprise sinks (APEX ORDS and
    /// Power Automate), automatically spooling any failed delivery into SQLite WAL.
    pub async fn record_and_stream_event(
        &self,
        event: OtelSinkEvent,
    ) -> Result<UnifiedSinkDispatchReceipt> {
        let apex_report = if self.config.apex_ords_base_url.is_some() {
            Some(self.send_apex_otel_batch(std::slice::from_ref(&event)).await?)
        } else {
            None
        };

        let power_automate_report = if self.config.power_automate_webhook_url.is_some() {
            Some(self.send_power_automate_webhook(&event).await?)
        } else {
            None
        };

        let pending_spool_count = self.pending_spool_count(None)?;
        Ok(UnifiedSinkDispatchReceipt {
            event_id: event.event_id,
            event_type: event.event_type,
            apex_report,
            power_automate_report,
            pending_spool_count,
        })
    }

    /// Collects live Linux hardware telemetry and streams a `node_health` event immediately.
    pub async fn collect_and_stream_health(&self) -> Result<UnifiedSinkDispatchReceipt> {
        let hw = self.collect_hardware_telemetry();
        let event = OtelSinkEvent::node_health(hw, json!({}));
        self.record_and_stream_event(event).await
    }

    /// Replays queued / failed SQLite dead-letter spool entries against live endpoints.
    pub async fn flush_spooled_events(&self, max_items: usize) -> Result<SpoolFlushReport> {
        let rows: Vec<(String, String, String, String, String, String, String)> = {
            let conn = self.spool_conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT spool_id, sink_target, endpoint_url, payload_json, hmac_signature, nonce, traceparent
                 FROM HGB_OTEL_SINK_SPOOL
                 WHERE status IN ('QUEUED', 'FAILED_RETRY')
                 ORDER BY id ASC
                 LIMIT ?1",
            )?;
            let mapped = stmt
                .query_map(params![max_items.max(1) as i64], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                    ))
                })?
                .flatten()
                .collect();
            mapped
        };

        let mut report = SpoolFlushReport {
            attempted: rows.len(),
            circuit_state: self.current_circuit_state(),
            ..Default::default()
        };

        for (spool_id, sink_target, endpoint_url, payload_json, hmac_sig, nonce, traceparent) in rows {
            if sink_target == "power_automate" {
                let allowed = {
                    let mut cb = self.circuit_breaker.lock().unwrap();
                    cb.allow_request()
                };
                if let Err(err) = allowed {
                    report.failed += 1;
                    report.errors.push(format!("Skipped {spool_id}: circuit breaker OPEN ({err})"));
                    continue;
                }
            }

            let bearer = if sink_target == "apex_ords" {
                self.config.apex_bearer_token.as_deref()
            } else {
                None
            };
            let blake_opt = if sink_target == "apex_ords" {
                Some(blake3::hash(payload_json.as_bytes()).to_hex().to_string())
            } else {
                None
            };
            let nonce_opt = if nonce.is_empty() {
                None
            } else {
                Some(nonce.as_str())
            };

            match self
                .post_json_http(
                    &endpoint_url,
                    &payload_json,
                    &hmac_sig,
                    nonce_opt,
                    &traceparent,
                    blake_opt.as_deref(),
                    bearer,
                )
                .await
            {
                Ok(status) if (200..300).contains(&status) => {
                    if sink_target == "power_automate" {
                        let mut cb = self.circuit_breaker.lock().unwrap();
                        cb.record_success();
                    }
                    let conn = self.spool_conn.lock().unwrap();
                    conn.execute(
                        "UPDATE HGB_OTEL_SINK_SPOOL
                         SET status = 'SENT', last_http_status = ?1, sent_at = ?2, last_error = NULL
                         WHERE spool_id = ?3",
                        params![status as i64, Utc::now().to_rfc3339(), spool_id],
                    )?;
                    drop(conn);
                    report.replayed += 1;
                    *self.replayed_count.lock().unwrap() += 1;
                    *self.delivered_count.lock().unwrap() += 1;
                }
                Ok(status) => {
                    let err_msg = format!("Replay HTTP {status} from {endpoint_url}");
                    if sink_target == "power_automate" {
                        let mut cb = self.circuit_breaker.lock().unwrap();
                        cb.record_failure(err_msg.clone());
                    }
                    self.mark_spool_retry(&spool_id, Some(status), &err_msg)?;
                    report.failed += 1;
                    report.errors.push(err_msg);
                }
                Err(err_msg) => {
                    if sink_target == "power_automate" {
                        let mut cb = self.circuit_breaker.lock().unwrap();
                        cb.record_failure(err_msg.clone());
                    }
                    self.mark_spool_retry(&spool_id, None, &err_msg)?;
                    report.failed += 1;
                    report.errors.push(err_msg);
                }
            }
        }

        report.remaining_pending = self.pending_spool_count(None)?;
        report.circuit_state = self.current_circuit_state();
        Ok(report)
    }

    /// Returns live hardware status, circuit breaker state, and SQLite spool counters.
    pub fn status_snapshot(&self) -> Result<EnterpriseOtelSinkStatus> {
        let latest_hardware = self.collect_hardware_telemetry();
        let (circuit_state, circuit_consecutive_failures, circuit_total_trips) = {
            let cb = self.circuit_breaker.lock().unwrap();
            (
                cb.state.as_str().to_string(),
                cb.consecutive_failures,
                cb.total_trips,
            )
        };
        let pending_apex_spool = self.pending_spool_count(Some("apex_ords"))?;
        let pending_power_automate_spool = self.pending_spool_count(Some("power_automate"))?;
        let sent_total = self.sent_spool_count()?;
        let delivered_total = *self.delivered_count.lock().unwrap();
        let spooled_total = *self.spooled_count.lock().unwrap();
        let replayed_total = *self.replayed_count.lock().unwrap();

        Ok(EnterpriseOtelSinkStatus {
            node_id: self.config.node_id.clone(),
            tenant_id: self.config.tenant_id.clone(),
            apex_configured: self.config.apex_ords_base_url.is_some(),
            power_automate_configured: self.config.power_automate_webhook_url.is_some(),
            circuit_state,
            circuit_consecutive_failures,
            circuit_total_trips,
            pending_apex_spool,
            pending_power_automate_spool,
            sent_total,
            delivered_total,
            spooled_total,
            replayed_total,
            latest_hardware,
        })
    }

    pub fn pending_spool_count(&self, sink_target: Option<&str>) -> Result<usize> {
        let conn = self.spool_conn.lock().unwrap();
        let cnt: i64 = match sink_target {
            Some(target) => conn.query_row(
                "SELECT count(*) FROM HGB_OTEL_SINK_SPOOL
                 WHERE sink_target = ?1 AND status IN ('QUEUED', 'FAILED_RETRY')",
                params![target],
                |r| r.get(0),
            )?,
            None => conn.query_row(
                "SELECT count(*) FROM HGB_OTEL_SINK_SPOOL
                 WHERE status IN ('QUEUED', 'FAILED_RETRY')",
                [],
                |r| r.get(0),
            )?,
        };
        Ok(cnt.max(0) as usize)
    }

    pub fn sent_spool_count(&self) -> Result<usize> {
        let conn = self.spool_conn.lock().unwrap();
        let cnt: i64 = conn.query_row(
            "SELECT count(*) FROM HGB_OTEL_SINK_SPOOL WHERE status = 'SENT'",
            [],
            |r| r.get(0),
        )?;
        Ok(cnt.max(0) as usize)
    }

    fn current_circuit_state(&self) -> String {
        self.circuit_breaker.lock().unwrap().state.as_str().to_string()
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_spool_entry(
        &self,
        sink_target: &str,
        endpoint_url: &str,
        event_type: &str,
        payload_json: &str,
        hmac_signature: &str,
        nonce: &str,
        traceparent: &str,
        last_http_status: Option<u16>,
        last_error: &str,
    ) -> Result<()> {
        let spool_id = Uuid::new_v4().to_string();
        let payload_blake3 = blake3::hash(payload_json.as_bytes()).to_hex().to_string();
        let now_iso = Utc::now().to_rfc3339();
        let conn = self.spool_conn.lock().unwrap();
        conn.execute(
            "INSERT INTO HGB_OTEL_SINK_SPOOL (
                spool_id, sink_target, endpoint_url, event_type, payload_json,
                payload_blake3, hmac_signature, nonce, traceparent, status,
                retry_count, last_http_status, last_error, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'QUEUED', 0, ?10, ?11, ?12)",
            params![
                spool_id,
                sink_target,
                endpoint_url,
                event_type,
                payload_json,
                payload_blake3,
                hmac_signature,
                nonce,
                traceparent,
                last_http_status.map(|s| s as i64),
                last_error,
                now_iso,
            ],
        )?;
        drop(conn);
        *self.spooled_count.lock().unwrap() += 1;
        Ok(())
    }

    fn mark_spool_retry(
        &self,
        spool_id: &str,
        http_status: Option<u16>,
        err_msg: &str,
    ) -> Result<()> {
        let conn = self.spool_conn.lock().unwrap();
        conn.execute(
            "UPDATE HGB_OTEL_SINK_SPOOL
             SET status = 'FAILED_RETRY', retry_count = retry_count + 1,
                 last_http_status = ?1, last_error = ?2
             WHERE spool_id = ?3",
            params![http_status.map(|s| s as i64), err_msg, spool_id],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn post_json_http(
        &self,
        url: &str,
        body_json: &str,
        hmac_signature: &str,
        nonce: Option<&str>,
        traceparent: &str,
        blake3_digest: Option<&str>,
        bearer_token: Option<&str>,
    ) -> std::result::Result<u16, String> {
        let mut req = self
            .http_client
            .post(url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .header(DEFAULT_HMAC_HEADER_NAME, hmac_signature)
            .header("X-PowerAutomate-Signature", hmac_signature)
            .header("traceparent", traceparent);

        if let Some(n) = nonce {
            req = req.header("X-Hgb-Nonce", n);
        }
        if let Some(b) = blake3_digest {
            req = req.header("X-Hgb-Payload-Blake3", b);
        }
        if let Some(tok) = bearer_token {
            req = req.header("Authorization", format!("Bearer {tok}"));
        }

        let resp = req
            .body(body_json.to_string())
            .send()
            .await
            .map_err(|e| format!("HTTP request failed to {url}: {e}"))?;
        Ok(resp.status().as_u16())
    }
}

fn init_spool_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS HGB_OTEL_SINK_SPOOL (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            spool_id         TEXT NOT NULL UNIQUE,
            sink_target      TEXT NOT NULL,
            endpoint_url     TEXT NOT NULL,
            event_type       TEXT NOT NULL,
            payload_json     TEXT NOT NULL,
            payload_blake3   TEXT NOT NULL,
            hmac_signature   TEXT NOT NULL,
            nonce            TEXT NOT NULL DEFAULT '',
            traceparent      TEXT NOT NULL DEFAULT '',
            status           TEXT NOT NULL DEFAULT 'QUEUED',
            retry_count      INTEGER NOT NULL DEFAULT 0,
            last_http_status INTEGER,
            last_error       TEXT,
            created_at       TEXT NOT NULL,
            sent_at          TEXT
        );
        CREATE INDEX IF NOT EXISTS IDX_HGB_OTEL_SPOOL_STATUS
            ON HGB_OTEL_SINK_SPOOL (status, id);",
    )?;
    Ok(())
}

pub fn build_adaptive_card_v1_5(event: &OtelSinkEvent, nonce: &str) -> Value {
    let style = if event.severity == "CRITICAL" {
        "attention"
    } else if event.severity == "WARN" {
        "warning"
    } else {
        "good"
    };

    let mut facts = vec![
        json!({ "title": "Event Type", "value": event.event_type }),
        json!({ "title": "Node ID", "value": event.node_id }),
        json!({ "title": "Severity", "value": event.severity }),
        json!({ "title": "Traceparent", "value": event.traceparent }),
        json!({ "title": "Nonce", "value": nonce }),
        json!({ "title": "Timestamp (UTC)", "value": event.timestamp_iso }),
    ];

    if let Some(ref hw) = event.hardware_sample {
        facts.push(json!({
            "title": "CPU Temp / Max",
            "value": format!("{:.1}C / {:.1}C", hw.cpu_pkg_temp_c, hw.max_temp_c)
        }));
        facts.push(json!({
            "title": "Memory Used",
            "value": format!("{:.1}% ({} MB free)", hw.mem_used_pct, hw.mem_available_mb)
        }));
        facts.push(json!({
            "title": "Load 1m / PSI Mem10",
            "value": format!("{:.2} / {:.2}%", hw.load_1m, hw.psi_mem_some_avg10)
        }));
    }

    json!({
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.5",
        "speak": format!("Hagibis {}: {}", event.event_type, event.summary),
        "body": [
            {
                "type": "Container",
                "style": style,
                "bleed": true,
                "items": [
                    {
                        "type": "TextBlock",
                        "text": format!("Hagibis OTel Telemetry // {}", event.event_type),
                        "size": "Large",
                        "weight": "Bolder",
                        "wrap": true
                    },
                    {
                        "type": "TextBlock",
                        "text": event.summary,
                        "wrap": true,
                        "spacing": "Small"
                    }
                ]
            },
            {
                "type": "FactSet",
                "spacing": "Medium",
                "facts": facts
            }
        ],
        "actions": [
            {
                "type": "Action.Submit",
                "id": "acknowledge_otel_event",
                "title": "Acknowledge Telemetry",
                "style": "positive",
                "data": {
                    "action": "acknowledge",
                    "event_id": event.event_id,
                    "event_type": event.event_type,
                    "node_id": event.node_id,
                    "nonce": nonce
                }
            },
            {
                "type": "Action.Submit",
                "id": "trigger_autonomous_healer",
                "title": "Run Autonomous Diagnostics",
                "style": "destructive",
                "data": {
                    "action": "diagnose",
                    "event_id": event.event_id,
                    "node_id": event.node_id,
                    "nonce": nonce
                }
            }
        ]
    })
}

pub fn build_power_automate_envelope(event: &OtelSinkEvent, nonce: &str) -> Value {
    let adaptive_card = build_adaptive_card_v1_5(event, nonce);
    json!({
        "schema_version": "1.0",
        "event": event.event_type,
        "event_type": event.event_type,
        "event_id": event.event_id,
        "timestamp": event.timestamp_iso,
        "tenant_id": event.tenant_id,
        "node_id": event.node_id,
        "severity": event.severity,
        "nonce": nonce,
        "traceparent": event.traceparent,
        "otel_event": event,
        "otlp_resource_spans": event.to_otlp_resource_spans(),
        "copilot_studio_context": {
            "summary": event.summary,
            "recommended_action": match event.event_kind {
                OtelSinkEventKind::MicrovmCanaryRollback => "inspect_microvm_canary_artifacts",
                OtelSinkEventKind::AutonomousHealingEvent => "review_ast_patch_provenance",
                OtelSinkEventKind::NodeHealth => "evaluate_dynatune_governor_and_psi",
                OtelSinkEventKind::Office365SyncEvent => "inspect_office365_sync_and_replay_queue",
                OtelSinkEventKind::OssOfficeEvent => "inspect_oss_office_sandbox_and_pid_governor",
                OtelSinkEventKind::SecurityIncident => "trigger_purple_team_quarantine_and_healer",
            },
            "attributes": event.attributes,
        },
        "adaptive_card": adaptive_card,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn compute_dynamic_cadence(
    base_interval_ms: u64,
    cpu_count: usize,
    thermal_available: bool,
    max_temp_c: f64,
    psi_mem_some_avg10: f64,
    psi_cpu_some_avg10: f64,
    load_1m: f64,
    mem_used_pct: f64,
    thermal_spike_c: f64,
    psi_spike_avg10: f64,
) -> DynamicCadencePolicy {
    let base = base_interval_ms.max(250);
    let thermal_spike = thermal_available && max_temp_c >= thermal_spike_c;
    let psi_spike = psi_mem_some_avg10 >= psi_spike_avg10 || psi_cpu_some_avg10 >= 25.0;
    let high_load = load_1m >= (cpu_count.max(1) as f64 * 0.85) || mem_used_pct >= 88.0;

    if thermal_spike || psi_spike || high_load {
        let mut reasons = Vec::new();
        if thermal_spike {
            reasons.push(format!("thermal={max_temp_c:.1}C"));
        }
        if psi_spike {
            reasons.push(format!("psi_mem={psi_mem_some_avg10:.2}%"));
        }
        if high_load {
            reasons.push(format!("load1m={load_1m:.2}"));
        }
        DynamicCadencePolicy {
            mode: "spike_burst".to_string(),
            interval_ms: (base / 4).clamp(250, 500),
            max_batch_size: 2,
            reason: reasons.join(","),
        }
    } else if (!thermal_available || max_temp_c < 62.0)
        && psi_mem_some_avg10 < 1.5
        && psi_cpu_some_avg10 < 5.0
        && load_1m < (cpu_count.max(1) as f64 * 0.35)
        && mem_used_pct < 75.0
    {
        DynamicCadencePolicy {
            mode: "healthy_idle".to_string(),
            interval_ms: (base * 4).min(15_000),
            max_batch_size: 20,
            reason: "healthy_idle_headroom".to_string(),
        }
    } else {
        DynamicCadencePolicy {
            mode: "active".to_string(),
            interval_ms: base,
            max_batch_size: 8,
            reason: "nominal_active_load".to_string(),
        }
    }
}

fn resolve_ords_url(base_url: &str, subpath: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/ords/hagibis/v1") || trimmed.ends_with("/v1") {
        format!("{trimmed}/{subpath}")
    } else if trimmed.ends_with("/ords/hagibis") {
        format!("{trimmed}/v1/{subpath}")
    } else {
        format!("{trimmed}/ords/hagibis/v1/{subpath}")
    }
}

fn read_thermal_zones(base: &Path) -> (bool, Vec<SysfsThermalZone>, f64, f64) {
    let mut zones = Vec::new();
    if let Ok(entries) = fs::read_dir(base) {
        let mut dirs: Vec<_> = entries
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("thermal_zone"))
            .collect();
        dirs.sort_by_key(|e| e.file_name());
        for d in dirs {
            let p = d.path();
            let name = d.file_name().to_string_lossy().to_string();
            let Ok(temp_raw) = fs::read_to_string(p.join("temp")) else {
                continue;
            };
            let Ok(milli_c) = temp_raw.trim().parse::<i64>() else {
                continue;
            };
            let temp_c = (milli_c as f64 / 1000.0 * 100.0).round() / 100.0;
            if !(-40.0..=150.0).contains(&temp_c) {
                continue;
            }
            let zone_type = fs::read_to_string(p.join("type"))
                .unwrap_or_else(|_| "unknown".to_string())
                .trim()
                .to_string();
            zones.push(SysfsThermalZone {
                name,
                zone_type,
                temp_c,
            });
        }
    }
    if zones.is_empty() {
        return (false, zones, 0.0, 0.0);
    }
    let max_temp = zones.iter().map(|z| z.temp_c).fold(f64::MIN, f64::max);
    let pkg_temp = ["x86_pkg_temp", "cpu-thermal", "k10temp", "acpitz"]
        .iter()
        .find_map(|pref| {
            zones
                .iter()
                .find(|z| z.zone_type == *pref && z.temp_c > 0.0 && z.temp_c < 125.0)
                .map(|z| z.temp_c)
        })
        .unwrap_or(max_temp);
    (true, zones, pkg_temp, max_temp)
}

fn read_proc_meminfo(path: &Path) -> (u64, u64, u64, f64) {
    let Ok(content) = fs::read_to_string(path) else {
        return (0, 0, 0, 0.0);
    };
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    let mut free_kb = 0u64;
    let mut buffers_kb = 0u64;
    let mut cached_kb = 0u64;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(k) = parts.next() else { continue };
        let Some(v_str) = parts.next() else { continue };
        let Ok(v) = v_str.parse::<u64>() else { continue };
        match k {
            "MemTotal:" => total_kb = v,
            "MemAvailable:" => avail_kb = v,
            "MemFree:" => free_kb = v,
            "Buffers:" => buffers_kb = v,
            "Cached:" => cached_kb = v,
            _ => {}
        }
    }
    if avail_kb == 0 && total_kb > 0 {
        avail_kb = free_kb.saturating_add(buffers_kb).saturating_add(cached_kb);
    }
    let total_mb = total_kb / 1024;
    let avail_mb = avail_kb / 1024;
    let used_mb = total_mb.saturating_sub(avail_mb);
    let used_pct = if total_kb > 0 {
        ((total_kb.saturating_sub(avail_kb) as f64 / total_kb as f64) * 100.0 * 100.0).round()
            / 100.0
    } else {
        0.0
    };
    (total_mb, avail_mb, used_mb, used_pct.clamp(0.0, 100.0))
}

fn read_proc_loadavg(path: &Path) -> (f64, f64, f64, u64, u64) {
    let Ok(content) = fs::read_to_string(path) else {
        return (0.0, 0.0, 0.0, 0, 0);
    };
    let parts: Vec<&str> = content.split_whitespace().collect();
    if parts.len() < 4 {
        return (0.0, 0.0, 0.0, 0, 0);
    }
    let l1 = parts[0].parse::<f64>().unwrap_or(0.0);
    let l5 = parts[1].parse::<f64>().unwrap_or(0.0);
    let l15 = parts[2].parse::<f64>().unwrap_or(0.0);
    let (run, tot) = parts[3]
        .split_once('/')
        .map(|(r, t)| (r.parse::<u64>().unwrap_or(0), t.parse::<u64>().unwrap_or(0)))
        .unwrap_or((0, 0));
    (l1, l5, l15, run, tot)
}

#[derive(Default)]
struct ParsedPsi {
    available: bool,
    some_avg10: f64,
    some_avg60: f64,
    full_avg10: f64,
}

fn read_psi_file(path: &Path) -> ParsedPsi {
    let Ok(content) = fs::read_to_string(path) else {
        return ParsedPsi::default();
    };
    let mut out = ParsedPsi {
        available: true,
        ..Default::default()
    };
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        let mut avg10 = 0.0;
        let mut avg60 = 0.0;
        for token in &parts[1..] {
            if let Some((k, v)) = token.split_once('=') {
                match k {
                    "avg10" => avg10 = v.parse::<f64>().unwrap_or(0.0),
                    "avg60" => avg60 = v.parse::<f64>().unwrap_or(0.0),
                    _ => {}
                }
            }
        }
        if parts[0] == "some" {
            out.some_avg10 = avg10;
            out.some_avg60 = avg60;
        } else if parts[0] == "full" {
            out.full_avg10 = avg10;
        }
    }
    out
}

fn utc_now_parts() -> (String, u64, u64) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ms = dur.as_millis() as u64;
    let ns = dur.as_nanos() as u64;
    (Utc::now().to_rfc3339(), ms, ns)
}

fn default_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "hagibis-node".to_string())
}
