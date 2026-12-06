//! OpenTelemetry Span Instrumentation & Adaptive PID Circuit-Breaker Governor
//! for Microsoft Office 365 operations.

use std::collections::VecDeque;
use std::sync::Mutex;

use chrono::Utc;

use crate::types::{CircuitBreakerState, EditSurface, OfficeApp, OfficeOtelSpan};

const MAX_RECENT_SPANS: usize = 32;
const LATENCY_SETPOINT_MS: f64 = 250.0;

#[derive(Debug)]
struct GovernorState {
    circuit_state: CircuitBreakerState,
    consecutive_failures: u32,
    consecutive_successes: u32,
    ema_latency_ms: f64,
    last_latency_ms: f64,
    pid_integral: f64,
    pid_prev_error: f64,
    pid_output: f64,
    total_opens: u64,
    total_saves: u64,
    total_conflicts_resolved: u64,
    total_replayed: u64,
    total_desktop_launches: u64,
    last_protocol_uri: String,
    recent_spans: VecDeque<OfficeOtelSpan>,
}

impl Default for GovernorState {
    fn default() -> Self {
        Self {
            circuit_state: CircuitBreakerState::Closed,
            consecutive_failures: 0,
            consecutive_successes: 0,
            ema_latency_ms: 0.0,
            last_latency_ms: 0.0,
            pid_integral: 0.0,
            pid_prev_error: 0.0,
            pid_output: 0.0,
            total_opens: 0,
            total_saves: 0,
            total_conflicts_resolved: 0,
            total_replayed: 0,
            total_desktop_launches: 0,
            last_protocol_uri: String::new(),
            recent_spans: VecDeque::with_capacity(MAX_RECENT_SPANS),
        }
    }
}

/// Snapshot of counters and PID/circuit state exported by `OfficeTelemetryGovernor`.
#[derive(Debug, Clone)]
pub struct TelemetryStats {
    pub circuit_state: CircuitBreakerState,
    pub pid_output: f64,
    pub ema_latency_ms: f64,
    pub last_latency_ms: f64,
    pub total_opens: u64,
    pub total_saves: u64,
    pub total_conflicts_resolved: u64,
    pub total_replayed: u64,
    pub total_desktop_launches: u64,
    pub last_protocol_uri: String,
    pub recent_spans: Vec<OfficeOtelSpan>,
}

/// Records W3C OTel spans and drives PID + hysteresis circuit-breaker feedback.
pub struct OfficeTelemetryGovernor {
    state: Mutex<GovernorState>,
    failure_trip_threshold: u32,
    recovery_threshold: u32,
}

impl Default for OfficeTelemetryGovernor {
    fn default() -> Self {
        Self::new(3, 2)
    }
}

impl OfficeTelemetryGovernor {
    pub fn new(failure_trip_threshold: u32, recovery_threshold: u32) -> Self {
        Self {
            state: Mutex::new(GovernorState::default()),
            failure_trip_threshold: failure_trip_threshold.max(1),
            recovery_threshold: recovery_threshold.max(1),
        }
    }

    /// Generates a W3C Trace Context identifier triple `(trace_id, span_id, traceparent)`.
    pub fn generate_trace_ids() -> (String, String, String) {
        let trace_id = uuid::Uuid::new_v4().simple().to_string();
        let span_full = uuid::Uuid::new_v4().simple().to_string();
        let span_id = span_full[..16].to_string();
        let traceparent = format!("00-{}-{}-01", trace_id, span_id);
        (trace_id, span_id, traceparent)
    }

    /// Updates PID control loop and circuit state, then stores the resulting `OfficeOtelSpan`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_span(
        &self,
        operation: &str,
        document_id: &str,
        app: OfficeApp,
        surface: EditSurface,
        sync_latency_ms: f64,
        conflict_resolved: bool,
        queued_offline: bool,
        status_ok: bool,
        protocol_uri: Option<&str>,
    ) -> OfficeOtelSpan {
        let (trace_id, span_id, traceparent) = Self::generate_trace_ids();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());

        // Update EMA latency & lightweight discrete PID controller (Kp=0.4, Ki=0.05, Kd=0.15).
        let lat = sync_latency_ms.max(0.0);
        guard.last_latency_ms = lat;
        if guard.ema_latency_ms <= 0.0 {
            guard.ema_latency_ms = lat;
        } else {
            guard.ema_latency_ms = 0.25 * lat + 0.75 * guard.ema_latency_ms;
        }

        let norm_err = ((guard.ema_latency_ms - LATENCY_SETPOINT_MS) / LATENCY_SETPOINT_MS)
            + if status_ok && !queued_offline { 0.0 } else { 1.0 };
        guard.pid_integral = (guard.pid_integral + norm_err).clamp(-4.0, 4.0);
        let deriv = norm_err - guard.pid_prev_error;
        guard.pid_prev_error = norm_err;
        guard.pid_output = (0.4 * norm_err + 0.05 * guard.pid_integral + 0.15 * deriv).clamp(0.0, 5.0);

        if status_ok && !queued_offline {
            guard.consecutive_failures = 0;
            guard.consecutive_successes += 1;
            if guard.circuit_state == CircuitBreakerState::Open {
                guard.circuit_state = CircuitBreakerState::HalfOpen;
            } else if guard.circuit_state == CircuitBreakerState::HalfOpen
                && guard.consecutive_successes >= self.recovery_threshold
            {
                guard.circuit_state = CircuitBreakerState::Closed;
            }
        } else {
            guard.consecutive_successes = 0;
            guard.consecutive_failures += 1;
            if guard.consecutive_failures >= self.failure_trip_threshold {
                guard.circuit_state = CircuitBreakerState::Open;
            }
        }

        match operation {
            "document_open" => guard.total_opens += 1,
            "document_save" => guard.total_saves += 1,
            "desktop_handoff" => {
                guard.total_desktop_launches += 1;
                if let Some(uri) = protocol_uri {
                    guard.last_protocol_uri = uri.to_string();
                }
            }
            "offline_replay" => guard.total_replayed += 1,
            _ => {}
        }
        if conflict_resolved {
            guard.total_conflicts_resolved += 1;
        }

        let span = OfficeOtelSpan {
            trace_id,
            span_id,
            traceparent,
            operation: operation.to_string(),
            document_id: document_id.to_string(),
            app,
            surface,
            sync_latency_ms: lat,
            conflict_resolved,
            queued_offline,
            circuit_state: guard.circuit_state,
            pid_output: guard.pid_output,
            status_ok,
            timestamp_iso: Utc::now().to_rfc3339(),
        };

        if guard.recent_spans.len() >= MAX_RECENT_SPANS {
            guard.recent_spans.pop_front();
        }
        guard.recent_spans.push_back(span.clone());

        tracing::info!(
            target: "hagibis.office365.otel",
            traceparent = %span.traceparent,
            operation = %span.operation,
            document_id = %span.document_id,
            latency_ms = span.sync_latency_ms,
            queued_offline = span.queued_offline,
            conflict_resolved = span.conflict_resolved,
            circuit_state = ?span.circuit_state,
            "office365 telemetry span emitted"
        );

        span
    }

    pub fn stats(&self) -> TelemetryStats {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        TelemetryStats {
            circuit_state: guard.circuit_state,
            pid_output: guard.pid_output,
            ema_latency_ms: guard.ema_latency_ms,
            last_latency_ms: guard.last_latency_ms,
            total_opens: guard.total_opens,
            total_saves: guard.total_saves,
            total_conflicts_resolved: guard.total_conflicts_resolved,
            total_replayed: guard.total_replayed,
            total_desktop_launches: guard.total_desktop_launches,
            last_protocol_uri: guard.last_protocol_uri.clone(),
            recent_spans: guard.recent_spans.iter().cloned().collect(),
        }
    }
}
