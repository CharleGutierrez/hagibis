//! Hermes-Style Autonomous Reflection & Self-Correction Engine (`hgb-autopoietic`).
//!
//! Captures tool execution errors and enterprise connector failures (SAP, NetSuite, Odoo,
//! Microsoft Graph), encodes them into normalized 16-dim feature vectors compatible with
//! `mojo/kernels/npu_tensor_router.mojo`, selects the highest-scoring remediation strategy
//! via cosine similarity, guards against infinite reflection loops, and emits permanent
//! semantic records for `integrations/planetary_ontology_graph.py`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

pub const REFLECTION_EMBED_DIM: usize = 16;
pub const DEFAULT_MAX_REFLECTION_ATTEMPTS: u32 = 4;

/// Failure signal captured from a tool call or enterprise connector execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolFailureSignal {
    pub signal_id: String,
    pub source_component: String,
    pub provider: String,
    pub operation: String,
    pub error_code: Option<u16>,
    pub error_message: String,
    pub latency_ms: f64,
    pub retryable: bool,
    pub attempt: u32,
    pub timestamp_ms: u64,
}

impl ToolFailureSignal {
    pub fn new(
        source_component: impl Into<String>,
        provider: impl Into<String>,
        operation: impl Into<String>,
        error_code: Option<u16>,
        error_message: impl Into<String>,
        latency_ms: f64,
        retryable: bool,
        attempt: u32,
    ) -> Self {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let msg = error_message.into();
        let src = source_component.into();
        let prov = provider.into();
        let op = operation.into();
        let mut h = blake3::Hasher::new();
        h.update(src.as_bytes());
        h.update(b"|");
        h.update(prov.as_bytes());
        h.update(b"|");
        h.update(op.as_bytes());
        h.update(b"|");
        h.update(msg.as_bytes());
        let id = format!("sig-{}", &h.finalize().to_hex()[..16]);
        Self {
            signal_id: id,
            source_component: src,
            provider: prov,
            operation: op,
            error_code,
            error_message: msg,
            latency_ms: latency_ms.max(0.0),
            retryable,
            attempt,
            timestamp_ms: now_ms,
        }
    }

    /// Encodes this failure into a unit-normalized 16-dim vector for NPU tensor routing.
    pub fn to_npu_embedding(&self) -> [f32; REFLECTION_EMBED_DIM] {
        let lower = self.error_message.to_lowercase();
        let code = self.error_code.unwrap_or(0);
        let mut v = [0.0f32; REFLECTION_EMBED_DIM];
        v[0] = if code == 429 || lower.contains("rate limit") || lower.contains("too many requests") { 1.0 } else { 0.0 };
        v[1] = if code == 401 || code == 403 || lower.contains("unauthorized") || lower.contains("oauth") || lower.contains("token") { 1.0 } else { 0.0 };
        v[2] = if code == 404 || lower.contains("not found") || lower.contains("unknown model") { 1.0 } else { 0.0 };
        v[3] = if code >= 500 || lower.contains("503") || lower.contains("capacity") || lower.contains("timeout") { 1.0 } else { 0.0 };
        v[4] = if lower.contains("schema") || lower.contains("invalid") || lower.contains("poison") || code == 422 || code == 400 { 1.0 } else { 0.0 };
        v[5] = if lower.contains("missing tool") || lower.contains("unsupported") || lower.contains("not implemented") { 1.0 } else { 0.0 };
        v[6] = if lower.contains("disk") || lower.contains("vfat") || lower.contains("mount") || lower.contains("io error") { 1.0 } else { 0.0 };
        v[7] = if lower.contains("memory") || lower.contains("oom") || lower.contains("pressure") { 1.0 } else { 0.0 };
        v[8] = if self.retryable { 0.7 } else { 0.0 };
        v[9] = (!self.retryable) as u8 as f32 * 0.9;
        v[10] = (self.latency_ms / 2000.0).min(1.0) as f32;
        v[11] = (self.attempt as f32 / 5.0).min(1.0);
        v[12] = if self.provider.contains("sap") || self.provider.contains("odoo") || self.provider.contains("netsuite") { 0.5 } else { 0.0 };
        v[13] = if self.provider.contains("graph") || self.provider.contains("office") { 0.5 } else { 0.0 };
        v[14] = if lower.contains("circuit") || lower.contains("open") { 0.8 } else { 0.0 };
        v[15] = if lower.contains("sandbox") || lower.contains("ebpf") || lower.contains("permission") { 0.9 } else { 0.0 };

        let norm = (v.iter().map(|x| x * x).sum::<f32>() + 1e-12).sqrt();
        for x in &mut v {
            *x /= norm;
        }
        v
    }
}

/// Strategy identifier produced by Hermes reflection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RemediationAction {
    RetryJitteredBackoff,
    RefreshOAuthToken,
    SwitchFallbackEndpointOrModel,
    QuarantineDlqAndAlert,
    SynthesizeWasmTool,
    SpillToTmpfsRingAndBackoff,
    ThrottleAndShedLoad,
    HardenAndAuditSandbox,
}

impl RemediationAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RetryJitteredBackoff => "retry_jittered_backoff",
            Self::RefreshOAuthToken => "refresh_oauth_token",
            Self::SwitchFallbackEndpointOrModel => "switch_fallback_endpoint_or_model",
            Self::QuarantineDlqAndAlert => "quarantine_dlq_and_alert",
            Self::SynthesizeWasmTool => "synthesize_wasm_tool",
            Self::SpillToTmpfsRingAndBackoff => "spill_to_tmpfs_ring_and_backoff",
            Self::ThrottleAndShedLoad => "throttle_and_shed_load",
            Self::HardenAndAuditSandbox => "harden_and_audit_sandbox",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OntologyReflectionRecord {
    pub failure_node_id: String,
    pub remediation_node_id: String,
    pub relation: String,
    pub provider: String,
    pub operation: String,
    pub action: String,
    pub confidence: f32,
    pub reason: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReflectionDecision {
    pub signal_id: String,
    pub action: RemediationAction,
    pub confidence: f32,
    pub escalated: bool,
    pub suggested_backoff_ms: u64,
    pub rationale: String,
    pub ontology_record: OntologyReflectionRecord,
}

/// Prototype library aligned with `mojo/kernels/npu_tensor_router.mojo` cosine routing.
fn prototype_for_action(action: RemediationAction) -> [f32; REFLECTION_EMBED_DIM] {
    let mut p = [0.0f32; REFLECTION_EMBED_DIM];
    match action {
        RemediationAction::RetryJitteredBackoff => { p[0] = 0.8; p[3] = 0.7; p[8] = 0.7; p[14] = 0.5; }
        RemediationAction::RefreshOAuthToken => { p[1] = 1.0; p[8] = 0.4; }
        RemediationAction::SwitchFallbackEndpointOrModel => { p[2] = 1.0; p[3] = 0.4; }
        RemediationAction::QuarantineDlqAndAlert => { p[4] = 1.0; p[9] = 1.0; }
        RemediationAction::SynthesizeWasmTool => { p[5] = 1.0; p[9] = 0.5; }
        RemediationAction::SpillToTmpfsRingAndBackoff => { p[6] = 1.0; p[8] = 0.5; }
        RemediationAction::ThrottleAndShedLoad => { p[0] = 0.6; p[7] = 1.0; p[10] = 0.5; }
        RemediationAction::HardenAndAuditSandbox => { p[15] = 1.0; p[9] = 0.6; }
    }
    let norm = (p.iter().map(|x| x * x).sum::<f32>() + 1e-12).sqrt();
    for x in &mut p {
        *x /= norm;
    }
    p
}

fn cosine_sim(a: &[f32; REFLECTION_EMBED_DIM], b: &[f32; REFLECTION_EMBED_DIM]) -> f32 {
    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    dot.clamp(-1.0, 1.0)
}

/// Hermes-style self-correction & reflection engine with anti-loop escalation bounds.
pub struct HermesReflectionEngine {
    max_attempts: u32,
    history: HashMap<String, u32>,
}

impl Default for HermesReflectionEngine {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_REFLECTION_ATTEMPTS)
    }
}

impl HermesReflectionEngine {
    pub fn new(max_attempts: u32) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            history: HashMap::new(),
        }
    }

    /// Evaluates a failure signal against NPU prototype vectors and emits a corrected strategy.
    pub fn reflect(&mut self, signal: &ToolFailureSignal) -> ReflectionDecision {
        let count_key = format!("{}:{}", signal.provider, signal.operation);
        let seen = self.history.entry(count_key).or_insert(0);
        *seen = seen.saturating_add(1);
        let escalated = *seen > self.max_attempts || signal.attempt > self.max_attempts;

        let embed = signal.to_npu_embedding();
        let candidates = [
            RemediationAction::RetryJitteredBackoff,
            RemediationAction::RefreshOAuthToken,
            RemediationAction::SwitchFallbackEndpointOrModel,
            RemediationAction::QuarantineDlqAndAlert,
            RemediationAction::SynthesizeWasmTool,
            RemediationAction::SpillToTmpfsRingAndBackoff,
            RemediationAction::ThrottleAndShedLoad,
            RemediationAction::HardenAndAuditSandbox,
        ];

        let (mut best_action, mut best_score) = (RemediationAction::RetryJitteredBackoff, -1.0f32);
        for cand in candidates {
            let sim = cosine_sim(&embed, &prototype_for_action(cand));
            if sim > best_score {
                best_score = sim;
                best_action = cand;
            }
        }

        if escalated {
            best_action = RemediationAction::QuarantineDlqAndAlert;
        }

        let backoff_ms = match best_action {
            RemediationAction::RetryJitteredBackoff | RemediationAction::SpillToTmpfsRingAndBackoff => {
                (100u64.saturating_mul(1u64 << signal.attempt.min(8))).min(30_000)
            }
            RemediationAction::ThrottleAndShedLoad => 1500,
            _ => 0,
        };

        let rationale = if escalated {
            format!(
                "Reflection anti-loop limit ({}) reached for {}:{}; quarantining to DLQ",
                self.max_attempts, signal.provider, signal.operation
            )
        } else {
            format!(
                "NPU cosine routing selected '{}' (score={:.3}) for {}:{}: {}",
                best_action.as_str(),
                best_score,
                signal.provider,
                signal.operation,
                signal.error_message
            )
        };

        let record = OntologyReflectionRecord {
            failure_node_id: format!("reflection:failure:{}", signal.signal_id),
            remediation_node_id: format!("reflection:strategy:{}", best_action.as_str()),
            relation: "RESOLVED_BY".to_string(),
            provider: signal.provider.clone(),
            operation: signal.operation.clone(),
            action: best_action.as_str().to_string(),
            confidence: best_score.max(0.0),
            reason: rationale.clone(),
            timestamp_ms: signal.timestamp_ms,
        };

        ReflectionDecision {
            signal_id: signal.signal_id.clone(),
            action: best_action,
            confidence: best_score.max(0.0),
            escalated,
            suggested_backoff_ms: backoff_ms,
            rationale,
            ontology_record: record,
        }
    }

    /// Resets reflection attempt counter once an operation succeeds.
    pub fn record_recovery(&mut self, provider: &str, operation: &str) {
        self.history.remove(&format!("{provider}:{operation}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hermes_reflection_routes_failures_and_prevents_loops() {
        let mut engine = HermesReflectionEngine::new(3);

        let oauth_sig = ToolFailureSignal::new(
            "erp_suite", "microsoft_graph", "sync_mail", Some(401), "OAuth token expired", 45.0, true, 1,
        );
        let d1 = engine.reflect(&oauth_sig);
        assert_eq!(d1.action, RemediationAction::RefreshOAuthToken);
        assert!(d1.confidence > 0.5);

        let poison_sig = ToolFailureSignal::new(
            "erp_suite", "sap", "post_journal", Some(422), "Invalid poisoned schema payload", 12.0, false, 1,
        );
        assert_eq!(engine.reflect(&poison_sig).action, RemediationAction::QuarantineDlqAndAlert);

        let not_found_sig = ToolFailureSignal::new(
            "hgb_core", "gemini", "complete", Some(404), "Requested entity not found", 120.0, true, 1,
        );
        assert_eq!(engine.reflect(&not_found_sig).action, RemediationAction::SwitchFallbackEndpointOrModel);

        let vfat_sig = ToolFailureSignal::new(
            "hgb_storage", "lexar", "write_blob", None, "vfat USB mount io error", 350.0, true, 1,
        );
        assert_eq!(engine.reflect(&vfat_sig).action, RemediationAction::SpillToTmpfsRingAndBackoff);

        let tool_gap_sig = ToolFailureSignal::new(
            "hgb_cli", "agent", "invoke", None, "missing tool unsupported task", 5.0, false, 1,
        );
        assert_eq!(engine.reflect(&tool_gap_sig).action, RemediationAction::SynthesizeWasmTool);

        // Escalation after max_attempts prevents infinite self-correction loops
        for att in 1..=4 {
            let s = ToolFailureSignal::new("erp", "odoo", "loop_op", Some(503), "timeout", 500.0, true, att);
            let dec = engine.reflect(&s);
            if att >= 4 {
                assert!(dec.escalated);
                assert_eq!(dec.action, RemediationAction::QuarantineDlqAndAlert);
            }
        }
        engine.record_recovery("odoo", "loop_op");
    }
}
