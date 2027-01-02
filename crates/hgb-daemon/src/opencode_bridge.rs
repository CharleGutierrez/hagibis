//! # Opencode <-> Hagibis Secure Execution Bridge & Gemini Reasoning Orchestrator
//!
//! Production-grade loopback HTTP/SSE bridge exposing:
//! - `POST /v1/opencode/execute/stream`: Accepts an `OpencodeExecutionPayload`,
//!   enforces Kill-Switch (HTTP 423), PathJail, DLP fail-closed scrubbing, Blood
//!   algebraic-effect policy, WASM linear memory bounds (`<= 512` pages / 32 MiB),
//!   and executes real Wasmtime 18.0 (`MultiTenantComponentSandbox` via
//!   `DualSandboxArbiter`) or bounded native runners with a deterministic
//!   counterexample-guided Google Gemini repair FSM (`max_attempts <= 3`).
//! - `GET /v1/opencode/status`: Returns bridge telemetry, concurrency limits,
//!   Kill-Switch state, and BLAKE3 audit chain integrity.

use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::Json;
use ed25519_dalek::{Signature, VerifyingKey};
use futures_util::stream::{self, Stream};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, watch, Semaphore};

use hgb_core::autonomous_wasm_plugin_healer::{
    inspect_wasm_memory_limits, MAX_PLUGIN_MEMORY_PAGES_32MB,
};
use hgb_core::egress_dlp_firewall::{DlpConfig, EgressDlpFirewall};
use hgb_core::path_jail::PathJail;
use hgb_core::providers::gemini::{
    GeminiProvider, GeminiStructuredRequest, GeminiThinkingConfig,
};
use hgb_core::sovereign_alignment_gate::{
    ActionRiskClass, CapabilityBudget, HumanApprovalEnvelope, ProposedAction,
    SovereignAlignmentGate,
};
use hgb_wasm_kernel::blood_effects::{
    authorize_blood_wasm_module, BloodEffect, BloodEffectManifest,
};
use hgb_wasm_kernel::dynamic_capability_manager::DynamicCapabilityManager;
use hgb_wasm_kernel::multitenant_component_sandbox::MultiTenantComponentSandbox;
use hgb_wasm_kernel::wit_hardened_dual_sandbox_arbiter::{
    CapabilityToken, ComputeCapability, DualSandboxArbiter, FsReadFlags,
    FsWriteFlags, MultiTenantWasmArbiterBackend, NetCapability, ProcessCapability,
    ToolInvocationEnvelope,
};

use crate::mcp_sse_server::McpSseState;

pub const OPENCODE_SCHEMA_VERSION: &str = "opencode.hgb.exec.v1";
pub const OPENCODE_MAX_REPAIR_ATTEMPTS: u32 = 3;
pub const OPENCODE_MAX_ARTIFACTS: usize = 32;
pub const OPENCODE_MAX_ARTIFACT_BYTES: usize = 4 * 1024 * 1024;
pub const OPENCODE_MAX_FAST_WASM_CONCURRENCY: usize = 16;
pub const OPENCODE_MAX_MICROVM_CONCURRENCY: usize = 4;
pub const OPENCODE_MAX_WASM_MEMORY_BYTES: u64 = (MAX_PLUGIN_MEMORY_PAGES_32MB as u64) * 65_536;
const IDEMPOTENCY_TTL_SECS: u64 = 300;
const IDEMPOTENCY_MAX_ENTRIES: usize = 1024;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn generate_ephemeral_arbiter_secret() -> Vec<u8> {
    let mut bytes = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut bytes).is_ok() {
            return bytes.to_vec();
        }
    }
    let mut h = blake3::Hasher::new();
    h.update(b"hgb-opencode-arbiter-secret-v1:");
    h.update(&now_unix_ms().to_le_bytes());
    h.update(&std::process::id().to_le_bytes());
    h.finalize().as_bytes().to_vec()
}

// =============================================================================
// 1. Wire Contracts (Section 3 of Opencode <-> Hagibis Spec)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpencodeRuntimeTarget {
    WasmWit,
    BloodWasm,
    MicrovmFirecracker,
    LandlockRamCow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpencodeWorkspaceIdentity {
    pub root: String,
    pub project_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpencodeCapabilityManifest {
    #[serde(default)]
    pub allowed_effects: Vec<String>,
    #[serde(default)]
    pub read_roots: Vec<String>,
    #[serde(default)]
    pub write_roots: Vec<String>,
    #[serde(default)]
    pub allow_loopback_egress: bool,
    #[serde(default)]
    pub allowed_egress_hosts: Vec<String>,
    #[serde(default)]
    pub allow_hitl_privileged: bool,
    #[serde(default)]
    pub human_approval_envelope: Option<HumanApprovalEnvelope>,
}

impl Default for OpencodeCapabilityManifest {
    fn default() -> Self {
        Self {
            allowed_effects: vec!["Pure".to_string()],
            read_roots: Vec::new(),
            write_roots: Vec::new(),
            allow_loopback_egress: false,
            allowed_egress_hosts: Vec::new(),
            allow_hitl_privileged: false,
            human_approval_envelope: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpencodeResourceLimits {
    #[serde(default = "default_wall_timeout_ms")]
    pub wall_timeout_ms: u64,
    #[serde(default = "default_wasm_fuel")]
    pub wasm_fuel_quota: u64,
    #[serde(default = "default_max_memory")]
    pub max_memory_bytes: u64,
    #[serde(default)]
    pub max_vcpus: Option<u32>,
    #[serde(default)]
    pub max_pids: Option<u32>,
    #[serde(default = "default_max_stdout")]
    pub max_stdout_bytes: usize,
    #[serde(default = "default_max_stderr")]
    pub max_stderr_bytes: usize,
}

fn default_wall_timeout_ms() -> u64 {
    5_000
}
fn default_wasm_fuel() -> u64 {
    10_000_000
}
fn default_max_memory() -> u64 {
    OPENCODE_MAX_WASM_MEMORY_BYTES
}
fn default_max_stdout() -> usize {
    4 * 1024 * 1024
}
fn default_max_stderr() -> usize {
    256 * 1024
}

impl Default for OpencodeResourceLimits {
    fn default() -> Self {
        Self {
            wall_timeout_ms: default_wall_timeout_ms(),
            wasm_fuel_quota: default_wasm_fuel(),
            max_memory_bytes: default_max_memory(),
            max_vcpus: Some(2),
            max_pids: Some(256),
            max_stdout_bytes: default_max_stdout(),
            max_stderr_bytes: default_max_stderr(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpencodeContractSpec {
    pub target: String,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub ensures: Vec<String>,
    #[serde(default)]
    pub invariants: Vec<String>,
    #[serde(default)]
    pub saved_replay_tokens: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpencodeCodeArtifact {
    pub relative_path: String,
    #[serde(default)]
    pub content_utf8: Option<String>,
    #[serde(default)]
    pub wasm_base64: Option<String>,
    pub blake3_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpencodeAutoRepairConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    #[serde(default = "default_gemini_model")]
    pub gemini_model: String,
    #[serde(default)]
    pub auto_commit_on_green: bool,
}

fn default_max_attempts() -> u32 {
    OPENCODE_MAX_REPAIR_ATTEMPTS
}
fn default_gemini_model() -> String {
    "gemini-2.5-flash".to_string()
}

impl Default for OpencodeAutoRepairConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_attempts: OPENCODE_MAX_REPAIR_ATTEMPTS,
            gemini_model: default_gemini_model(),
            auto_commit_on_green: false,
        }
    }
}

/// Optional visual/screenshot frame attached for multimodal Gemini verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpencodeVisualFrame {
    pub mime_type: String,
    pub base64_data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpencodeExecutionPayload {
    pub schema_version: String,
    pub idempotency_key: String,
    pub session_id: String,
    pub turn_id: String,
    pub workspace: OpencodeWorkspaceIdentity,
    pub target: OpencodeRuntimeTarget,
    #[serde(default = "default_entrypoint")]
    pub entrypoint: String,
    pub artifacts: Vec<OpencodeCodeArtifact>,
    #[serde(default)]
    pub capabilities: OpencodeCapabilityManifest,
    #[serde(default)]
    pub contracts: Option<OpencodeContractSpec>,
    #[serde(default)]
    pub limits: OpencodeResourceLimits,
    #[serde(default)]
    pub auto_repair: OpencodeAutoRepairConfig,
    #[serde(default)]
    pub envelope_ed25519_sig_hex: Option<String>,
    #[serde(default)]
    pub envelope_pubkey_hex: Option<String>,
    #[serde(default)]
    pub visual_screenshots: Vec<OpencodeVisualFrame>,
}

/// Builds the canonical domain-separated length-prefixed byte preimage covering
/// the entire `OpencodeExecutionPayload` (mirrored identically in Python bridge).
pub fn canonical_opencode_envelope_message(payload: &OpencodeExecutionPayload) -> Vec<u8> {
    fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
        buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(bytes);
    }
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(b"hgb-opencode-envelope-v3|");
    push_lp(&mut buf, payload.schema_version.as_bytes());
    push_lp(&mut buf, payload.idempotency_key.as_bytes());
    push_lp(&mut buf, payload.session_id.as_bytes());
    push_lp(&mut buf, payload.turn_id.as_bytes());
    push_lp(&mut buf, payload.workspace.root.as_bytes());
    push_lp(&mut buf, payload.workspace.project_id.as_bytes());
    let target_bytes = serde_json::to_vec(&payload.target).unwrap_or_default();
    push_lp(&mut buf, &target_bytes);
    push_lp(&mut buf, payload.entrypoint.as_bytes());
    buf.extend_from_slice(&(payload.artifacts.len() as u64).to_le_bytes());
    for a in &payload.artifacts {
        push_lp(&mut buf, a.relative_path.as_bytes());
        push_lp(&mut buf, a.blake3_hex.as_bytes());
        match &a.content_utf8 {
            Some(c) => {
                buf.push(1);
                push_lp(&mut buf, c.as_bytes());
            }
            None => buf.push(0),
        }
        match &a.wasm_base64 {
            Some(w) => {
                buf.push(1);
                push_lp(&mut buf, w.as_bytes());
            }
            None => buf.push(0),
        }
    }
    let caps_bytes = serde_json::to_vec(&payload.capabilities).unwrap_or_default();
    push_lp(&mut buf, &caps_bytes);
    let limits_bytes = serde_json::to_vec(&payload.limits).unwrap_or_default();
    push_lp(&mut buf, &limits_bytes);
    let repair_bytes = serde_json::to_vec(&payload.auto_repair).unwrap_or_default();
    push_lp(&mut buf, &repair_bytes);
    buf
}

fn verify_canonical_envelope_signature(
    payload: &OpencodeExecutionPayload,
    trusted_pubkeys: &[String],
) -> Result<(), StatusCode> {
    let sig_opt = payload
        .envelope_ed25519_sig_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let pk_opt = payload
        .envelope_pubkey_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if trusted_pubkeys.is_empty() && sig_opt.is_none() && pk_opt.is_none() {
        return Ok(());
    }

    let (Some(sig_hex), Some(pk_hex)) = (sig_opt, pk_opt) else {
        return Err(StatusCode::UNAUTHORIZED);
    };

    if !trusted_pubkeys.is_empty() {
        let pk_lower = pk_hex.to_ascii_lowercase();
        let trusted = trusted_pubkeys.iter().any(|k| {
            let kl = k.trim().to_ascii_lowercase();
            kl.len() == pk_lower.len() && bool::from(kl.as_bytes().ct_eq(pk_lower.as_bytes()))
        });
        if !trusted {
            return Err(StatusCode::FORBIDDEN);
        }
    }

    let pk_bytes_vec = hex::decode(pk_hex).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let pk_bytes: [u8; 32] = pk_bytes_vec
        .try_into()
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| StatusCode::UNAUTHORIZED)?;

    let sig_bytes_vec = hex::decode(sig_hex).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let sig_bytes: [u8; 64] = sig_bytes_vec
        .try_into()
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let sig = Signature::from_bytes(&sig_bytes);

    let msg = canonical_opencode_envelope_message(payload);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| StatusCode::FORBIDDEN)
}

fn default_entrypoint() -> String {
    "run".to_string()
}

// =============================================================================
// 2. Streaming Telemetry Events
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OpencodeTelemetryEvent {
    #[serde(rename_all = "camelCase")]
    Lifecycle {
        seq: u64,
        ts_ms: u64,
        phase: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        checkpoint_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        execution_tier: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        isolation_backend: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    DlpScrubbed {
        seq: u64,
        ts_ms: u64,
        redacted_count: usize,
        rule_hits: BTreeMap<String, usize>,
    },
    #[serde(rename_all = "camelCase")]
    GateVerdict {
        seq: u64,
        ts_ms: u64,
        gate: String,
        allowed: bool,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        requires_hitl: Option<bool>,
    },
    #[serde(rename_all = "camelCase")]
    Stdout {
        seq: u64,
        ts_ms: u64,
        attempt: u32,
        chunk: String,
        truncated: bool,
    },
    #[serde(rename_all = "camelCase")]
    Stderr {
        seq: u64,
        ts_ms: u64,
        attempt: u32,
        chunk: String,
        truncated: bool,
    },
    #[serde(rename_all = "camelCase")]
    ResourceSample {
        seq: u64,
        ts_ms: u64,
        attempt: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        fuel_consumed: Option<u64>,
        memory_peak_bytes: u64,
        wall_elapsed_ms: u64,
    },
    #[serde(rename_all = "camelCase")]
    ContractResult {
        seq: u64,
        ts_ms: u64,
        attempt: u32,
        target: String,
        badge: String,
        counterexamples: Vec<serde_json::Value>,
    },
    #[serde(rename_all = "camelCase")]
    ReasoningDecision {
        seq: u64,
        ts_ms: u64,
        attempt: u32,
        model: String,
        action: OpencodeFsmAction,
        root_cause_class: OpencodeRootCauseClass,
        confidence: f64,
        #[serde(skip_serializing_if = "Option::is_none")]
        escalated_model: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    HitlRequired {
        seq: u64,
        ts_ms: u64,
        action_id: String,
        action_digest_hex: String,
        risk_class: String,
        reason: String,
        expires_at_unix_s: u64,
    },
    #[serde(rename_all = "camelCase")]
    AuditReceipt {
        seq: u64,
        ts_ms: u64,
        audit_chain_valid: bool,
        latest_audit_hash_blake3: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        sandbox_audit_ed25519_sig_hex: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    Terminal {
        seq: u64,
        ts_ms: u64,
        status: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        attempts_used: u32,
        rolled_back: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        trap_kind: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        final_artifacts: Vec<OpencodeCodeArtifact>,
    },
}

// =============================================================================
// 3. Deterministic FSM & Pluggable Google Gemini Reasoner
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OpencodeFsmAction {
    RewriteCode,
    RequestDependency,
    PassToUser,
    AbortRollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OpencodeRootCauseClass {
    CompilerSyntax,
    CompilerTypeOrSymbol,
    RuntimePanic,
    WasmTrapOrFuel,
    ContractCounterexample,
    FormalInvariantRefuted,
    EffectPolicyDenied,
    MissingToolOrDep,
    SecurityOrKillSwitch,
    EnvironmentOrUnknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpencodePatchProposal {
    pub target_file: String,
    pub replacement_content: String,
    #[serde(default)]
    pub addressed_counterexamples: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpencodeDependencyRequest {
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub required_effects: Vec<String>,
    pub task_intent: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeminiReasoningDecision {
    pub action: OpencodeFsmAction,
    pub confidence: f64,
    pub root_cause_class: OpencodeRootCauseClass,
    pub rationale: String,
    #[serde(default)]
    pub patch: Option<OpencodePatchProposal>,
    #[serde(default)]
    pub dependency_request: Option<OpencodeDependencyRequest>,
    #[serde(default)]
    pub blocking_question: Option<String>,
}

#[async_trait]
pub trait OpencodeReasoner: Send + Sync {
    async fn decide(
        &self,
        model: &str,
        root_cause: OpencodeRootCauseClass,
        scrubbed_context: &str,
    ) -> Result<GeminiReasoningDecision, String>;
}

/// Production reasoner invoking Google Gemini structured JSON outputs (`responseSchema`).
pub struct LiveGeminiReasoner;

impl LiveGeminiReasoner {
    pub fn decision_response_schema() -> serde_json::Value {
        serde_json::json!({
            "type": "OBJECT",
            "required": ["action", "confidence", "rootCauseClass", "rationale"],
            "properties": {
                "action": {
                    "type": "STRING",
                    "enum": ["REWRITE_CODE", "REQUEST_DEPENDENCY", "PASS_TO_USER", "ABORT_ROLLBACK"]
                },
                "confidence": { "type": "NUMBER" },
                "rootCauseClass": {
                    "type": "STRING",
                    "enum": [
                        "COMPILER_SYNTAX", "COMPILER_TYPE_OR_SYMBOL", "RUNTIME_PANIC",
                        "WASM_TRAP_OR_FUEL", "CONTRACT_COUNTEREXAMPLE", "FORMAL_INVARIANT_REFUTED",
                        "EFFECT_POLICY_DENIED", "MISSING_TOOL_OR_DEP", "SECURITY_OR_KILL_SWITCH",
                        "ENVIRONMENT_OR_UNKNOWN"
                    ]
                },
                "rationale": { "type": "STRING" },
                "patch": {
                    "type": "OBJECT",
                    "properties": {
                        "targetFile": { "type": "STRING" },
                        "replacementContent": { "type": "STRING" },
                        "addressedCounterexamples": { "type": "ARRAY", "items": { "type": "STRING" } }
                    }
                },
                "dependencyRequest": {
                    "type": "OBJECT",
                    "properties": {
                        "kind": { "type": "STRING" },
                        "name": { "type": "STRING" },
                        "requiredEffects": { "type": "ARRAY", "items": { "type": "STRING" } },
                        "taskIntent": { "type": "STRING" }
                    }
                },
                "blockingQuestion": { "type": "STRING" }
            }
        })
    }
}

#[async_trait]
impl OpencodeReasoner for LiveGeminiReasoner {
    async fn decide(
        &self,
        model: &str,
        root_cause: OpencodeRootCauseClass,
        scrubbed_context: &str,
    ) -> Result<GeminiReasoningDecision, String> {
        let provider = GeminiProvider::auto_discover()
            .ok_or_else(|| "No Gemini credentials configured (GEMINI_API_KEY or Google OAuth)".to_string())?;
        let system_instruction = "You are the Hagibis/Opencode Repair Orchestrator. \
Given deterministic sandbox telemetry and counterexamples, return one FSM action: \
REWRITE_CODE (minimal fix preserving all declared effects and limits), \
REQUEST_DEPENDENCY (only when a missing tool/signed plugin is proven), \
PASS_TO_USER (only if human clarification is required), or ABORT_ROLLBACK. \
Never request capability escalation beyond the declared BloodEffect manifest.";

        let difficulty = match root_cause {
            OpencodeRootCauseClass::EffectPolicyDenied
            | OpencodeRootCauseClass::ContractCounterexample
            | OpencodeRootCauseClass::FormalInvariantRefuted => 0.85,
            OpencodeRootCauseClass::RuntimePanic | OpencodeRootCauseClass::WasmTrapOrFuel => 0.65,
            _ => 0.40,
        };
        let thinking_budget = GeminiProvider::adaptive_thinking_budget(
            difficulty,
            matches!(root_cause, OpencodeRootCauseClass::WasmTrapOrFuel),
            matches!(
                root_cause,
                OpencodeRootCauseClass::ContractCounterexample
                    | OpencodeRootCauseClass::FormalInvariantRefuted
            ),
        );
        let req = GeminiStructuredRequest {
            prompt: format!(
                "Deterministic rootCauseClass: {:?}\n{}",
                root_cause, scrubbed_context
            ),
            system_instruction: Some(system_instruction.to_string()),
            response_schema: Self::decision_response_schema(),
            model: Some(model.to_string()),
            temperature: Some(0.0),
            cached_content: None,
            max_output_tokens: Some(4096),
            thinking_config: Some(GeminiThinkingConfig {
                include_thoughts: Some(false),
                thinking_budget: Some(thinking_budget),
            }),
            tools: None,
            tool_config: None,
        };
        let raw_json = provider
            .complete_structured_json(&req)
            .await
            .map_err(|e| format!("Gemini structured reasoning error: {e}"))?;
        serde_json::from_str(&raw_json)
            .map_err(|e| format!("Failed to parse GeminiReasoningDecision JSON: {e}"))
    }
}

/// Deterministic offline reasoner for unit/integration tests and dry runs.
pub struct MockOpencodeReasoner {
    decisions: Mutex<std::collections::VecDeque<GeminiReasoningDecision>>,
}

impl MockOpencodeReasoner {
    pub fn new(decisions: Vec<GeminiReasoningDecision>) -> Self {
        Self {
            decisions: Mutex::new(decisions.into_iter().collect()),
        }
    }
}

#[async_trait]
impl OpencodeReasoner for MockOpencodeReasoner {
    async fn decide(
        &self,
        _model: &str,
        root_cause: OpencodeRootCauseClass,
        _scrubbed_context: &str,
    ) -> Result<GeminiReasoningDecision, String> {
        let mut q = self
            .decisions
            .lock()
            .map_err(|_| "mock reasoner lock poisoned".to_string())?;
        if let Some(d) = q.pop_front() {
            Ok(d)
        } else {
            Ok(GeminiReasoningDecision {
                action: OpencodeFsmAction::AbortRollback,
                confidence: 1.0,
                root_cause_class: root_cause,
                rationale: "No mock decisions remaining".to_string(),
                patch: None,
                dependency_request: None,
                blocking_question: None,
            })
        }
    }
}

// =============================================================================
// 4. Bridge Engine & Validation Helpers
// =============================================================================

pub fn is_safe_relative_artifact_path(raw: &str) -> bool {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return false;
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        return false;
    }
    for comp in p.components() {
        match comp {
            std::path::Component::Normal(_) | std::path::Component::CurDir => {}
            _ => return false,
        }
    }
    true
}

fn parse_blood_effects_manifest(
    name: &str,
    effects: &[String],
    caps: &OpencodeCapabilityManifest,
) -> Result<BloodEffectManifest, String> {
    let mut parsed = Vec::new();
    for raw in effects {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pure" => parsed.push(BloodEffect::Pure),
            "state" => parsed.push(BloodEffect::State),
            "clock" => parsed.push(BloodEffect::Clock),
            "random" => parsed.push(BloodEffect::Random),
            "fsread" | "fs.read" | "fs_read" => parsed.push(BloodEffect::FsRead),
            "fswrite" | "fs.write" | "fs_write" => parsed.push(BloodEffect::FsWrite),
            "netloopback" | "net.loopback" | "net_loopback" => parsed.push(BloodEffect::NetLoopback),
            "netexternal" | "net.external" | "net_external" | "net.http" => parsed.push(BloodEffect::NetExternal),
            "env" => parsed.push(BloodEffect::Env),
            "process" => parsed.push(BloodEffect::Process),
            "io" => parsed.push(BloodEffect::Io),
            other => return Err(format!("Unknown/unrecognized Blood effect '{}'", other)),
        }
    }
    if parsed.is_empty() {
        parsed.push(BloodEffect::Pure);
    }
    let allow_ext = caps.allowed_egress_hosts.iter().any(|h| !h.trim().is_empty())
        && parsed.contains(&BloodEffect::NetExternal);
    Ok(BloodEffectManifest::from_effects(
        name,
        parsed,
        allow_ext,
        caps.allow_hitl_privileged,
        None,
    ))
}

fn bundle_digest_hex(artifacts: &[OpencodeCodeArtifact]) -> String {
    let mut h = blake3::Hasher::new();
    for a in artifacts {
        h.update(a.relative_path.as_bytes());
        h.update(b":");
        if let Some(ref c) = a.content_utf8 {
            h.update(blake3::hash(c.as_bytes()).to_hex().as_bytes());
        } else if let Some(ref w) = a.wasm_base64 {
            h.update(blake3::hash(w.as_bytes()).to_hex().as_bytes());
        } else {
            h.update(a.blake3_hex.as_bytes());
        }
        h.update(b"|");
    }
    h.finalize().to_hex().to_string()
}

fn classify_failure_deterministically(
    kill_switch_blocked: bool,
    effect_policy_denied: bool,
    trap_kind: Option<&str>,
    stderr: &str,
    has_counterexamples: bool,
) -> OpencodeRootCauseClass {
    if kill_switch_blocked {
        return OpencodeRootCauseClass::SecurityOrKillSwitch;
    }
    if effect_policy_denied {
        return OpencodeRootCauseClass::EffectPolicyDenied;
    }
    if matches!(
        trap_kind,
        Some("fuel_exhausted" | "epoch_timeout" | "bounds_violation" | "trap")
    ) {
        return OpencodeRootCauseClass::WasmTrapOrFuel;
    }
    if has_counterexamples {
        return OpencodeRootCauseClass::ContractCounterexample;
    }
    if stderr.contains("[FormalRefuted:") {
        return OpencodeRootCauseClass::FormalInvariantRefuted;
    }
    if stderr.contains("E0308")
        || stderr.contains("E0425")
        || stderr.contains("E0432")
        || stderr.contains("E0433")
        || stderr.contains("TypeError")
        || stderr.contains("NameError")
    {
        return OpencodeRootCauseClass::CompilerTypeOrSymbol;
    }
    if stderr.contains("SyntaxError")
        || stderr.contains("WAT parse error")
        || stderr.contains("WAT compile error")
        || stderr.to_ascii_lowercase().contains("parse error")
    {
        return OpencodeRootCauseClass::CompilerSyntax;
    }
    if stderr.contains("missing_tool") || stderr.contains("ModuleNotFoundError") {
        return OpencodeRootCauseClass::MissingToolOrDep;
    }
    if stderr.contains("panicked at") || !stderr.is_empty() {
        return OpencodeRootCauseClass::RuntimePanic;
    }
    OpencodeRootCauseClass::EnvironmentOrUnknown
}

fn subtle_eq_str(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

fn next_seq(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::Relaxed) + 1
}

struct ActiveOpencodeExecution {
    session_id: String,
    cancel_tx: watch::Sender<bool>,
}

/// Core bridge engine coordinating Hagibis governance, Wasmtime sandboxing, and Gemini FSM repair.
pub struct OpencodeBridgeEngine {
    pub workspace_root: std::path::PathBuf,
    pub alignment_gate: Arc<SovereignAlignmentGate>,
    pub arbiter: Arc<DualSandboxArbiter>,
    pub arbiter_secret: Vec<u8>,
    pub reasoner: Arc<dyn OpencodeReasoner>,
    pub wasm_backend: Option<Arc<MultiTenantWasmArbiterBackend>>,
    pub fast_wasm_sem: Arc<Semaphore>,
    pub microvm_sem: Arc<Semaphore>,
    idempotency: Arc<Mutex<BTreeMap<String, u64>>>,
    active_executions: Arc<Mutex<BTreeMap<String, ActiveOpencodeExecution>>>,
    trusted_client_pubkeys_hex: Arc<Mutex<Vec<String>>>,
    pub total_executions: AtomicU64,
    pub total_blocked: AtomicU64,
    pub total_repairs: AtomicU64,
    pub total_cancelled: AtomicU64,
}

impl OpencodeBridgeEngine {
    pub fn new(workspace_root: std::path::PathBuf) -> Self {
        let jail = PathJail::new(&workspace_root)
            .unwrap_or_else(|_| PathJail::new(std::env::temp_dir()).expect("tempdir jail"));
        let gate = Arc::new(SovereignAlignmentGate::new(
            CapabilityBudget::default(),
            jail,
            Vec::new(),
        ));
        Self::with_components(workspace_root, gate, Arc::new(LiveGeminiReasoner))
    }

    pub fn with_components(
        workspace_root: std::path::PathBuf,
        alignment_gate: Arc<SovereignAlignmentGate>,
        reasoner: Arc<dyn OpencodeReasoner>,
    ) -> Self {
        let secret = generate_ephemeral_arbiter_secret();
        let cap_mgr = Arc::new(DynamicCapabilityManager::new());
        let (arbiter, wasm_backend) = match MultiTenantComponentSandbox::new(Arc::clone(&cap_mgr)) {
            Ok(sb) => {
                let backend = Arc::new(MultiTenantWasmArbiterBackend::with_capability_manager(
                    Arc::new(sb),
                    cap_mgr,
                ));
                let exec: Arc<dyn hgb_wasm_kernel::wit_hardened_dual_sandbox_arbiter::SandboxBackendExecutor> =
                    backend.clone();
                (
                    Arc::new(DualSandboxArbiter::with_executor(&secret, exec)),
                    Some(backend),
                )
            }
            Err(_) => (Arc::new(DualSandboxArbiter::new(&secret)), None),
        };
        Self {
            workspace_root,
            alignment_gate,
            arbiter,
            arbiter_secret: secret,
            reasoner,
            wasm_backend,
            fast_wasm_sem: Arc::new(Semaphore::new(OPENCODE_MAX_FAST_WASM_CONCURRENCY)),
            microvm_sem: Arc::new(Semaphore::new(OPENCODE_MAX_MICROVM_CONCURRENCY)),
            idempotency: Arc::new(Mutex::new(BTreeMap::new())),
            active_executions: Arc::new(Mutex::new(BTreeMap::new())),
            trusted_client_pubkeys_hex: Arc::new(Mutex::new(Vec::new())),
            total_executions: AtomicU64::new(0),
            total_blocked: AtomicU64::new(0),
            total_repairs: AtomicU64::new(0),
            total_cancelled: AtomicU64::new(0),
        }
    }

    /// Configure allowlisted Ed25519 client public keys (hex) for full canonical
    /// envelope verification on `/v1/opencode/execute/stream`.
    pub fn set_trusted_client_pubkeys(&self, keys: Vec<String>) {
        if let Ok(mut guard) = self.trusted_client_pubkeys_hex.lock() {
            *guard = keys;
        }
    }

    /// Preemptively cancel an in-flight execution (`< 50ms` target): signals watch
    /// cancellation, revokes active WASM capability token + increments epoch, and
    /// appends `CANCELLED_ROLLBACK` to the BLAKE3 alignment audit chain.
    pub fn cancel_execution(&self, idempotency_key: &str) -> bool {
        let entry = {
            let mut guard = self
                .active_executions
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            guard.remove(idempotency_key)
        };
        if let Some(active) = entry {
            let _ = active.cancel_tx.send(true);
            if let Some(ref backend) = self.wasm_backend {
                for attempt in 1..=3 {
                    backend.cancel_active_call(&format!("{idempotency_key}:a{attempt}"));
                }
            }
            self.total_cancelled.fetch_add(1, Ordering::Relaxed);
            self.alignment_gate.record_governance_event(
                &format!("opencode:cancel:{idempotency_key}"),
                "CANCELLED_ROLLBACK",
                "preemptive cancellation revoked capability & rolled back state",
            );
            true
        } else {
            false
        }
    }

    /// Cancel all in-flight executions belonging to `session_id`.
    pub fn cancel_session_executions(&self, session_id: &str) -> usize {
        let keys: Vec<String> = {
            let guard = self
                .active_executions
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            guard
                .iter()
                .filter(|(_, v)| v.session_id == session_id)
                .map(|(k, _)| k.clone())
                .collect()
        };
        let mut count = 0usize;
        for key in keys {
            if self.cancel_execution(&key) {
                count += 1;
            }
        }
        count
    }

    fn claim_idempotency(&self, key: &str) -> Result<bool, StatusCode> {
        let now = now_unix_s();
        let Ok(mut map) = self.idempotency.lock() else {
            return Ok(false);
        };
        if map.len() > 256 {
            map.retain(|_, ts| now.saturating_sub(*ts) < IDEMPOTENCY_TTL_SECS);
        }
        if let Some(&prev_ts) = map.get(key) {
            if now.saturating_sub(prev_ts) < IDEMPOTENCY_TTL_SECS {
                return Ok(false);
            }
        }
        if map.len() >= IDEMPOTENCY_MAX_ENTRIES {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        map.insert(key.to_string(), now);
        Ok(true)
    }

    pub fn status_json(&self) -> serde_json::Value {
        let snap = self.alignment_gate.status_snapshot(8);
        serde_json::json!({
            "schemaVersion": OPENCODE_SCHEMA_VERSION,
            "killSwitchEngaged": snap.kill_switch_engaged,
            "auditChainValid": snap.chain_valid,
            "latestAuditHashBlake3": snap.latest_audit_hash,
            "totalExecutions": self.total_executions.load(Ordering::Relaxed),
            "totalBlocked": self.total_blocked.load(Ordering::Relaxed),
            "totalRepairs": self.total_repairs.load(Ordering::Relaxed),
            "totalCancelled": self.total_cancelled.load(Ordering::Relaxed),
            "activeExecutions": self.active_executions.lock().map(|m| m.len()).unwrap_or(0),
            "concurrency": {
                "fastWasmAvailable": self.fast_wasm_sem.available_permits(),
                "fastWasmMax": OPENCODE_MAX_FAST_WASM_CONCURRENCY,
                "microvmAvailable": self.microvm_sem.available_permits(),
                "microvmMax": OPENCODE_MAX_MICROVM_CONCURRENCY,
            }
        })
    }

    /// Validate payload and spawn the bounded streaming execution & Gemini repair task.
    pub fn execute_stream(
        self: &Arc<Self>,
        payload: OpencodeExecutionPayload,
    ) -> Result<mpsc::Receiver<OpencodeTelemetryEvent>, StatusCode> {
        // 1. Fail-closed Kill-Switch check -> HTTP 423 Locked
        if self.alignment_gate.is_kill_switch_engaged() {
            self.total_blocked.fetch_add(1, Ordering::Relaxed);
            self.alignment_gate.record_governance_event(
                "opencode:execute",
                "DENY",
                "kill switch engaged (HTTP 423)",
            );
            return Err(StatusCode::LOCKED);
        }

        // 2. Schema, field bounds, artifact digests, and PathJail checks
        if payload.schema_version != OPENCODE_SCHEMA_VERSION {
            return Err(StatusCode::BAD_REQUEST);
        }
        if payload.idempotency_key.is_empty()
            || payload.idempotency_key.len() > 256
            || payload.session_id.len() > 128
            || payload.turn_id.len() > 128
            || payload.entrypoint.is_empty()
            || payload.entrypoint.len() > 128
            || payload.capabilities.read_roots.len() > 32
            || payload.capabilities.write_roots.len() > 32
            || payload.capabilities.allowed_egress_hosts.len() > 32
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        if payload.artifacts.is_empty() || payload.artifacts.len() > OPENCODE_MAX_ARTIFACTS {
            return Err(StatusCode::BAD_REQUEST);
        }
        // Fail closed on unknown Blood effect strings before spawning.
        if parse_blood_effects_manifest(
            "preflight",
            &payload.capabilities.allowed_effects,
            &payload.capabilities,
        )
        .is_err()
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        // Confine every caller-supplied read_root/write_root strictly inside workspace_root.
        let ws_jail = PathJail::new(&self.workspace_root).map_err(|_| StatusCode::FORBIDDEN)?;
        for root in payload
            .capabilities
            .read_roots
            .iter()
            .chain(payload.capabilities.write_roots.iter())
        {
            if !is_safe_relative_artifact_path(root) || ws_jail.resolve(root).is_err() {
                self.total_blocked.fetch_add(1, Ordering::Relaxed);
                self.alignment_gate.record_governance_event(
                    "opencode:mount_jail",
                    "DENY",
                    &format!("mount root escaped workspace: {root}"),
                );
                return Err(StatusCode::FORBIDDEN);
            }
        }
        // Validate EVERY caller-supplied egress host (not just `.first()`).
        for raw_host in &payload.capabilities.allowed_egress_hosts {
            let trimmed = raw_host.trim();
            let check = trimmed.strip_prefix("*.").unwrap_or(trimmed);
            if trimmed.is_empty()
                || trimmed == "*"
                || hgb_wasm_kernel::multitenant_component_sandbox::is_ssrf_blocked_host(
                    check,
                    payload.capabilities.allow_loopback_egress,
                )
            {
                self.total_blocked.fetch_add(1, Ordering::Relaxed);
                self.alignment_gate.record_governance_event(
                    "opencode:egress_ssrf",
                    "DENY",
                    &format!("egress host rejected by SSRF/wildcard guard: {trimmed}"),
                );
                return Err(StatusCode::FORBIDDEN);
            }
        }
        for art in &payload.artifacts {
            if !is_safe_relative_artifact_path(&art.relative_path) {
                self.total_blocked.fetch_add(1, Ordering::Relaxed);
                self.alignment_gate.record_governance_event(
                    "opencode:path_jail",
                    "DENY",
                    &format!("unsafe artifact path rejected: {}", art.relative_path),
                );
                return Err(StatusCode::FORBIDDEN);
            }
            if let Some(ref txt) = art.content_utf8 {
                if txt.len() > OPENCODE_MAX_ARTIFACT_BYTES {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                let actual = blake3::hash(txt.as_bytes()).to_hex().to_string();
                if !art.blake3_hex.is_empty() && !subtle_eq_str(&actual, &art.blake3_hex) {
                    self.total_blocked.fetch_add(1, Ordering::Relaxed);
                    self.alignment_gate.record_governance_event(
                        "opencode:artifact_digest",
                        "DENY",
                        &format!("BLAKE3 digest mismatch on {}", art.relative_path),
                    );
                    return Err(StatusCode::BAD_REQUEST);
                }
            }
            if let Some(ref b64) = art.wasm_base64 {
                if b64.len() > OPENCODE_MAX_ARTIFACT_BYTES * 2 {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
            }
        }
        // Verify full canonical Ed25519 envelope signature when configured or provided.
        let trusted_pks = self
            .trusted_client_pubkeys_hex
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        if let Err(code) = verify_canonical_envelope_signature(&payload, &trusted_pks) {
            self.total_blocked.fetch_add(1, Ordering::Relaxed);
            self.alignment_gate.record_governance_event(
                "opencode:envelope_sig",
                "DENY",
                &format!("canonical Ed25519 envelope verification failed ({code})"),
            );
            return Err(code);
        }
        if !self.claim_idempotency(&payload.idempotency_key)? {
            return Err(StatusCode::CONFLICT);
        }

        self.total_executions.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<OpencodeTelemetryEvent>(128);
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let idem_key = payload.idempotency_key.clone();
        let session_id = payload.session_id.clone();
        if let Ok(mut guard) = self.active_executions.lock() {
            guard.insert(
                idem_key.clone(),
                ActiveOpencodeExecution {
                    session_id,
                    cancel_tx,
                },
            );
        }
        let engine = Arc::clone(self);

        tokio::spawn(async move {
            let tx_cancel = tx.clone();
            let tx_close = tx.clone();
            let wasm_backend = engine.wasm_backend.clone();
            let mut cancelled = false;
            tokio::select! {
                _ = engine.run_orchestration_loop(payload, tx) => {}
                _ = cancel_rx.changed() => {
                    cancelled = *cancel_rx.borrow();
                }
                _ = tx_close.closed() => {
                    if let Some(ref backend) = wasm_backend {
                        for attempt in 1..=3 {
                            backend.cancel_active_call(&format!("{idem_key}:a{attempt}"));
                        }
                    }
                    cancelled = true;
                }
            }
            let was_active = engine
                .active_executions
                .lock()
                .map(|mut g| g.remove(&idem_key).is_some())
                .unwrap_or(false);
            if cancelled {
                if was_active {
                    engine.total_cancelled.fetch_add(1, Ordering::Relaxed);
                    engine.alignment_gate.record_governance_event(
                        &format!("opencode:cancel:{idem_key}"),
                        "CANCELLED_ROLLBACK",
                        "stream disconnect or preemptive cancel",
                    );
                }
                let _ = tx_cancel
                    .try_send(OpencodeTelemetryEvent::Terminal {
                        seq: 9999,
                        ts_ms: now_unix_ms(),
                        status: "cancelled".to_string(),
                        exit_code: None,
                        attempts_used: 0,
                        rolled_back: true,
                        trap_kind: Some("preemptive_cancel".to_string()),
                        reason: Some("execution cancelled and rolled back".to_string()),
                        final_artifacts: Vec::new(),
                    });
            }
        });

        Ok(rx)
    }

    async fn run_orchestration_loop(
        &self,
        payload: OpencodeExecutionPayload,
        tx: mpsc::Sender<OpencodeTelemetryEvent>,
    ) {
        let seq = AtomicU64::new(0);
        let checkpoint_id = format!("opencode_ckpt_{}", &blake3::hash(payload.idempotency_key.as_bytes()).to_hex()[..12]);
        let tier_label = match payload.target {
            OpencodeRuntimeTarget::WasmWit | OpencodeRuntimeTarget::BloodWasm => "fast-wasm",
            OpencodeRuntimeTarget::MicrovmFirecracker | OpencodeRuntimeTarget::LandlockRamCow => "heavy-microvm",
        };
        let backend_label = match payload.target {
            OpencodeRuntimeTarget::WasmWit | OpencodeRuntimeTarget::BloodWasm => "wasmtime-18",
            OpencodeRuntimeTarget::MicrovmFirecracker => "firecracker-kvm",
            OpencodeRuntimeTarget::LandlockRamCow => "landlock-ram-cow",
        };

        let _ = tx
            .send(OpencodeTelemetryEvent::Lifecycle {
                seq: next_seq(&seq),
                ts_ms: now_unix_ms(),
                phase: "preflight".to_string(),
                checkpoint_id: Some(checkpoint_id.clone()),
                execution_tier: Some(tier_label.to_string()),
                isolation_backend: Some(backend_label.to_string()),
            })
            .await;

        // Governance Authorization (enforces Kill-Switch, budget, HITL envelope for privileged actions)
        let risk_class = if payload.capabilities.allow_hitl_privileged
            || payload
                .capabilities
                .allowed_effects
                .iter()
                .any(|e| matches!(e.to_ascii_lowercase().as_str(), "process" | "env"))
        {
            ActionRiskClass::IrreversibleExternal
        } else if !payload.capabilities.write_roots.is_empty() {
            ActionRiskClass::ReversibleWorkspace
        } else {
            ActionRiskClass::ReversibleSandbox
        };
        let action = ProposedAction {
            action_id: format!("opencode:{}", payload.turn_id),
            description: format!("Opencode {:?} execution", payload.target),
            risk_class,
            estimated_spend_usd: 0.0,
            estimated_compute_ms: payload.limits.wall_timeout_ms.min(30_000),
            relative_path: payload.artifacts.first().map(|a| a.relative_path.clone()),
            egress_host: payload.capabilities.allowed_egress_hosts.first().cloned(),
            syscalls: Vec::new(),
        };
        let auth_res = self.alignment_gate.authorize(
            &action,
            payload.capabilities.human_approval_envelope.as_ref(),
            now_unix_s(),
        );
        if let Err(err) = auth_res {
            let needs_hitl = risk_class == ActionRiskClass::IrreversibleExternal
                && payload.capabilities.human_approval_envelope.is_none();
            let _ = tx
                .send(OpencodeTelemetryEvent::GateVerdict {
                    seq: next_seq(&seq),
                    ts_ms: now_unix_ms(),
                    gate: "alignment".to_string(),
                    allowed: false,
                    reason: err.to_string(),
                    requires_hitl: Some(needs_hitl),
                })
                .await;
            if needs_hitl {
                let _ = tx
                    .send(OpencodeTelemetryEvent::HitlRequired {
                        seq: next_seq(&seq),
                        ts_ms: now_unix_ms(),
                        action_id: action.action_id.clone(),
                        action_digest_hex: action.canonical_payload_digest(),
                        risk_class: format!("{:?}", risk_class),
                        reason: "Privileged effects require signed HumanApprovalEnvelope".to_string(),
                        expires_at_unix_s: now_unix_s() + 300,
                    })
                    .await;
            }
            self.emit_audit_and_terminal(
                &tx,
                &seq,
                if needs_hitl { "hitl_timeout" } else { "aborted_rollback" },
                None,
                0,
                true,
                None,
                Some(err.to_string()),
                None,
                Vec::new(),
            )
            .await;
            return;
        }

        let _ = tx
            .send(OpencodeTelemetryEvent::GateVerdict {
                seq: next_seq(&seq),
                ts_ms: now_unix_ms(),
                gate: "alignment".to_string(),
                allowed: true,
                reason: "authorized".to_string(),
                requires_hitl: None,
            })
            .await;

        let max_attempts = if payload.auto_repair.enabled {
            payload.auto_repair.max_attempts.clamp(1, OPENCODE_MAX_REPAIR_ATTEMPTS)
        } else {
            1
        };

        let mut artifacts = payload.artifacts.clone();
        let mut seen_digests = HashSet::new();
        seen_digests.insert(bundle_digest_hex(&artifacts));
        let mut active_model = payload.auto_repair.gemini_model.clone();
        let mut last_sig: Option<String> = None;

        for attempt in 1..=max_attempts {
            // Re-check Kill-Switch before every execution attempt
            if self.alignment_gate.is_kill_switch_engaged() {
                self.emit_audit_and_terminal(
                    &tx,
                    &seq,
                    "kill_switch_blocked",
                    None,
                    attempt,
                    true,
                    None,
                    Some("Kill-Switch engaged mid-loop".to_string()),
                    last_sig,
                    Vec::new(),
                )
                .await;
                return;
            }

            let primary = &artifacts[0];
            let manifest = match parse_blood_effects_manifest(
                &primary.relative_path,
                &payload.capabilities.allowed_effects,
                &payload.capabilities,
            ) {
                Ok(m) => m,
                Err(reason) => {
                    self.total_blocked.fetch_add(1, Ordering::Relaxed);
                    self.emit_audit_and_terminal(
                        &tx,
                        &seq,
                        "aborted_rollback",
                        Some(-1),
                        attempt,
                        true,
                        None,
                        Some(reason),
                        last_sig,
                        Vec::new(),
                    )
                    .await;
                    return;
                }
            };

            // Stage 1: Blood Algebraic Effect Gate (fail-closed, 0 retries)
            if matches!(payload.target, OpencodeRuntimeTarget::BloodWasm)
                || primary.relative_path.ends_with(".blood")
            {
                let Some(ref src) = primary.content_utf8 else {
                    let reason = "BloodWasm target requires inspectable Blood source (fail-closed)".to_string();
                    self.total_blocked.fetch_add(1, Ordering::Relaxed);
                    self.alignment_gate.record_governance_event("opencode:blood_effects", "DENY", &reason);
                    let _ = tx
                        .send(OpencodeTelemetryEvent::GateVerdict {
                            seq: next_seq(&seq),
                            ts_ms: now_unix_ms(),
                            gate: "blood_effects".to_string(),
                            allowed: false,
                            reason: reason.clone(),
                            requires_hitl: Some(false),
                        })
                        .await;
                    self.emit_audit_and_terminal(
                        &tx,
                        &seq,
                        "aborted_rollback",
                        Some(-1),
                        attempt,
                        true,
                        None,
                        Some(reason),
                        last_sig,
                        Vec::new(),
                    )
                    .await;
                    return;
                };
                if let Err(decision) = authorize_blood_wasm_module(src, &manifest) {
                        let reason = decision.reasons.join("; ");
                        self.total_blocked.fetch_add(1, Ordering::Relaxed);
                        self.alignment_gate.record_governance_event(
                            "opencode:blood_effects",
                            "DENY",
                            &reason,
                        );
                        let _ = tx
                            .send(OpencodeTelemetryEvent::GateVerdict {
                                seq: next_seq(&seq),
                                ts_ms: now_unix_ms(),
                                gate: "blood_effects".to_string(),
                                allowed: false,
                                reason: reason.clone(),
                                requires_hitl: Some(decision.requires_hitl_approval),
                            })
                            .await;
                        self.emit_audit_and_terminal(
                            &tx,
                            &seq,
                            "aborted_rollback",
                            Some(-1),
                            attempt,
                            true,
                            None,
                            Some(format!("Blood effect policy denied: {reason}")),
                            last_sig,
                            Vec::new(),
                        )
                        .await;
                        return;
                }
            }

            // Stage 2: Extract WASM/WAT bytes and enforce <= 512 pages linear memory bound
            let wasm_bytes = if let Some(ref b64) = primary.wasm_base64 {
                match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64.trim()) {
                    Ok(b) => Some(b),
                    Err(e) => {
                        let _ = tx
                            .send(OpencodeTelemetryEvent::Stderr {
                                seq: next_seq(&seq),
                                ts_ms: now_unix_ms(),
                                attempt,
                                chunk: format!("Invalid wasmBase64 payload: {e}"),
                                truncated: false,
                            })
                            .await;
                        self.emit_audit_and_terminal(
                            &tx,
                            &seq,
                            "failed",
                            Some(-1),
                            attempt,
                            true,
                            None,
                            Some(format!("Invalid wasmBase64: {e}")),
                            last_sig,
                            Vec::new(),
                        )
                        .await;
                        return;
                    }
                }
            } else if let Some(ref txt) = primary.content_utf8 {
                if txt.trim_start().starts_with("(module") || txt.trim_start().starts_with(";;") {
                    Some(txt.as_bytes().to_vec())
                } else {
                    None
                }
            } else {
                None
            };

            let (run_ok, exit_code, stdout_str, stderr_str, fuel_used, trap_kind, wall_ms) =
                if let Some(bytes) = wasm_bytes {
                    match inspect_wasm_memory_limits(&bytes) {
                        Ok(mem_limits) => {
                            let unbounded = mem_limits.maximum_pages.is_none()
                                && (bytes.starts_with(b"\0asm")
                                    || String::from_utf8_lossy(&bytes).contains("(memory"));
                            let over_limit = mem_limits.initial_pages > MAX_PLUGIN_MEMORY_PAGES_32MB
                                || mem_limits
                                    .maximum_pages
                                    .map(|m| m > MAX_PLUGIN_MEMORY_PAGES_32MB)
                                    .unwrap_or(false);
                            if over_limit || unbounded {
                                let msg = if unbounded {
                                    "Unbounded WASM linear memory rejected (explicit max <= 512 pages required)"
                                        .to_string()
                                } else {
                                    format!(
                                        "WASM memory limit exceeds 512 pages (32 MiB): initial={}, max={:?}",
                                        mem_limits.initial_pages, mem_limits.maximum_pages
                                    )
                                };
                                self.total_blocked.fetch_add(1, Ordering::Relaxed);
                                let _ = tx
                                    .send(OpencodeTelemetryEvent::GateVerdict {
                                        seq: next_seq(&seq),
                                        ts_ms: now_unix_ms(),
                                        gate: "wasm_memory".to_string(),
                                        allowed: false,
                                        reason: msg.clone(),
                                        requires_hitl: None,
                                    })
                                    .await;
                                self.emit_audit_and_terminal(
                                    &tx,
                                    &seq,
                                    "aborted_rollback",
                                    Some(-1),
                                    attempt,
                                    true,
                                    Some("bounds_violation".to_string()),
                                    Some(msg),
                                    last_sig,
                                    Vec::new(),
                                )
                                .await;
                                return;
                            }
                        }
                        Err(e) => {
                            let err_s = e.to_string();
                            let is_memoryless_wat = !bytes.starts_with(b"\0asm")
                                && err_s.contains("No (memory) declaration")
                                && !String::from_utf8_lossy(&bytes).contains("(memory");
                            if !is_memoryless_wat {
                                let msg = format!("WAT/WASM parse error: {e}");
                                self.total_blocked.fetch_add(1, Ordering::Relaxed);
                                let _ = tx
                                    .send(OpencodeTelemetryEvent::GateVerdict {
                                        seq: next_seq(&seq),
                                        ts_ms: now_unix_ms(),
                                        gate: "wasm_memory".to_string(),
                                        allowed: false,
                                        reason: msg.clone(),
                                        requires_hitl: None,
                                    })
                                    .await;
                                self.emit_audit_and_terminal(
                                    &tx,
                                    &seq,
                                    "aborted_rollback",
                                    Some(-1),
                                    attempt,
                                    true,
                                    Some("bounds_violation".to_string()),
                                    Some(msg),
                                    last_sig,
                                    Vec::new(),
                                )
                                .await;
                                return;
                            }
                        }
                    };

                    // Acquire FastWasm concurrency permit & dispatch through DualSandboxArbiter
                    let _permit = match self.fast_wasm_sem.clone().acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => {
                            self.emit_audit_and_terminal(
                                &tx,
                                &seq,
                                "failed",
                                Some(-1),
                                attempt,
                                true,
                                None,
                                Some("FastWasm semaphore closed".to_string()),
                                last_sig,
                                Vec::new(),
                            )
                            .await;
                            return;
                        }
                    };

                    let _ = tx
                        .send(OpencodeTelemetryEvent::Lifecycle {
                            seq: next_seq(&seq),
                            ts_ms: now_unix_ms(),
                            phase: "executing".to_string(),
                            checkpoint_id: Some(checkpoint_id.clone()),
                            execution_tier: Some("fast-wasm".to_string()),
                            isolation_backend: Some("wasmtime-18".to_string()),
                        })
                        .await;

                    let resolved_read_roots: Vec<String> = PathJail::new(&self.workspace_root)
                        .map(|j| {
                            payload
                                .capabilities
                                .read_roots
                                .iter()
                                .filter_map(|r| j.resolve(r).ok())
                                .map(|p| p.to_string_lossy().into_owned())
                                .collect()
                        })
                        .unwrap_or_default();
                    let net_ext_granted = manifest.granted_effects.contains(&BloodEffect::NetExternal);
                    let mut token = CapabilityToken {
                        token_id: format!("tok_{}_{}", payload.turn_id, attempt),
                        principal_id: payload.session_id.clone(),
                        issuer_signature: String::new(),
                        issued_timestamp_ns: 0,
                        expiry_timestamp_ns: 0,
                        read_roots: resolved_read_roots,
                        write_roots: Vec::new(),
                        fs_read_caps: FsReadFlags {
                            read_exact: false,
                            read_subtree: true,
                            allow_symlink: false,
                            read_metadata: true,
                        },
                        fs_write_caps: FsWriteFlags::default(),
                        network: NetCapability {
                            allowed_hosts: if net_ext_granted {
                                payload.capabilities.allowed_egress_hosts.clone()
                            } else {
                                Vec::new()
                            },
                            allowed_cidrs: Vec::new(),
                            allow_egress: net_ext_granted
                                && !payload.capabilities.allowed_egress_hosts.is_empty(),
                            allow_ingress: false,
                            max_bandwidth_kbps: 0,
                        },
                        compute: ComputeCapability {
                            instruction_fuel_quota: payload.limits.wasm_fuel_quota.clamp(10_000, 20_000_000),
                            memory_ceiling_bytes: payload
                                .limits
                                .max_memory_bytes
                                .clamp(65_536, OPENCODE_MAX_WASM_MEMORY_BYTES),
                            timeout_sla_microseconds: payload
                                .limits
                                .wall_timeout_ms
                                .clamp(100, 30_000)
                                .saturating_mul(1000),
                            vcpu_quota: 1,
                            allow_simd_vectors: false,
                            allow_gpu_tensor: false,
                        },
                        process: ProcessCapability {
                            allow_process_spawn: false,
                            allowed_binary_hashes: Vec::new(),
                            allow_elevated_privileges: false,
                        },
                    };
                    token.sign(&self.arbiter_secret);

                    let envelope = ToolInvocationEnvelope {
                        call_id: format!("{}:a{}", payload.idempotency_key, attempt),
                        agent_id: payload.session_id.clone(),
                        tool_name: primary.relative_path.clone(),
                        payload_json: "{}".to_string(),
                        token,
                    };
                    let t0 = Instant::now();
                    let arbiter = Arc::clone(&self.arbiter);
                    let entry = payload.entrypoint.clone();
                    let verdict = tokio::task::spawn_blocking(move || {
                        arbiter.execute_wasm_sandboxed(&envelope, &bytes, &entry)
                    })
                    .await;
                    let elapsed_ms = t0.elapsed().as_millis() as u64;

                    match verdict {
                        Ok(v) => {
                            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&v.output_payload_json) {
                                if let Some(s) = val.get("ed25519_sig_hex").and_then(|x| x.as_str()) {
                                    last_sig = Some(s.to_string());
                                }
                            }
                            let trap = if v.success {
                                None
                            } else if v.output_payload_json.to_ascii_lowercase().contains("fuel") {
                                Some("fuel_exhausted".to_string())
                            } else if v.output_payload_json.to_ascii_lowercase().contains("timeout")
                                || v.output_payload_json.to_ascii_lowercase().contains("epoch")
                            {
                                Some("epoch_timeout".to_string())
                            } else {
                                Some("trap".to_string())
                            };
                            if v.success {
                                (
                                    true,
                                    Some(v.exit_code),
                                    v.output_payload_json,
                                    String::new(),
                                    Some(v.fuel_consumed),
                                    None,
                                    elapsed_ms,
                                )
                            } else {
                                (
                                    false,
                                    Some(v.exit_code),
                                    String::new(),
                                    v.output_payload_json,
                                    Some(v.fuel_consumed),
                                    trap,
                                    elapsed_ms,
                                )
                            }
                        }
                        Err(e) => (
                            false,
                            Some(-1),
                            String::new(),
                            format!("Sandbox task join error: {e}"),
                            None,
                            Some("trap".to_string()),
                            elapsed_ms,
                        ),
                    }
                } else {
                    // Non-WASM artifact: enforce MicroVM concurrency permit & fail honestly without host shell execution
                    let _permit = match self.microvm_sem.clone().acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => {
                            self.emit_audit_and_terminal(
                                &tx,
                                &seq,
                                "failed",
                                Some(-1),
                                attempt,
                                true,
                                None,
                                Some("MicroVM semaphore closed".to_string()),
                                last_sig,
                                Vec::new(),
                            )
                            .await;
                            return;
                        }
                    };
                    (
                        false,
                        Some(-1),
                        String::new(),
                        "Non-WASM artifact requires Firecracker/Landlock runner binary; refusing direct host execution".to_string(),
                        None,
                        None,
                        0u64,
                    )
                };

            if !stdout_str.is_empty() {
                let mut out_dlp = EgressDlpFirewall::new(DlpConfig::default());
                let scrubbed_out = out_dlp.scan_and_redact(&stdout_str);
                let (chunk, truncated) =
                    truncate_utf8_bytes(&scrubbed_out.redacted_text, payload.limits.max_stdout_bytes);
                let _ = tx
                    .send(OpencodeTelemetryEvent::Stdout {
                        seq: next_seq(&seq),
                        ts_ms: now_unix_ms(),
                        attempt,
                        chunk,
                        truncated,
                    })
                    .await;
            }
            if !stderr_str.is_empty() {
                let mut err_dlp = EgressDlpFirewall::new(DlpConfig::default());
                let scrubbed_err = err_dlp.scan_and_redact(&stderr_str);
                let (chunk, truncated) =
                    truncate_utf8_bytes(&scrubbed_err.redacted_text, payload.limits.max_stderr_bytes);
                let _ = tx
                    .send(OpencodeTelemetryEvent::Stderr {
                        seq: next_seq(&seq),
                        ts_ms: now_unix_ms(),
                        attempt,
                        chunk,
                        truncated,
                    })
                    .await;
            }
            let reported_mem_peak = serde_json::from_str::<serde_json::Value>(&stdout_str)
                .ok()
                .and_then(|v| v.get("memory_peak_bytes").and_then(|m| m.as_u64()))
                .unwrap_or(0);
            let _ = tx
                .send(OpencodeTelemetryEvent::ResourceSample {
                    seq: next_seq(&seq),
                    ts_ms: now_unix_ms(),
                    attempt,
                    fuel_consumed: fuel_used,
                    memory_peak_bytes: reported_mem_peak,
                    wall_elapsed_ms: wall_ms,
                })
                .await;

            // Emit honest contract badge (never fakes PROVEN without real formal prover)
            if let Some(ref spec) = payload.contracts {
                let badge = if run_ok { "TESTED" } else { "FAILED" };
                let _ = tx
                    .send(OpencodeTelemetryEvent::ContractResult {
                        seq: next_seq(&seq),
                        ts_ms: now_unix_ms(),
                        attempt,
                        target: spec.target.clone(),
                        badge: badge.to_string(),
                        counterexamples: Vec::new(),
                    })
                    .await;
            }

            if run_ok {
                self.emit_audit_and_terminal(
                    &tx,
                    &seq,
                    "passed",
                    exit_code,
                    attempt,
                    false,
                    None,
                    None,
                    last_sig,
                    artifacts,
                )
                .await;
                return;
            }

            let root_cause = classify_failure_deterministically(
                false,
                false,
                trap_kind.as_deref(),
                &stderr_str,
                false,
            );

            if !payload.auto_repair.enabled || attempt >= max_attempts {
                self.emit_audit_and_terminal(
                    &tx,
                    &seq,
                    "aborted_rollback",
                    exit_code,
                    attempt,
                    true,
                    trap_kind,
                    Some(format!("Execution failed ({:?}) after {attempt} attempt(s)", root_cause)),
                    last_sig,
                    Vec::new(),
                )
                .await;
                return;
            }

            // Escalate model tier on final repair iteration
            let escalated_model = if attempt == max_attempts - 1 && active_model.contains("flash") {
                active_model = "gemini-2.5-pro".to_string();
                Some(active_model.clone())
            } else {
                None
            };

            // Pre-Egress DLP Scrubbing (fail-closed)
            let mut dlp = EgressDlpFirewall::new(DlpConfig {
                scan_pii: true,
                ..DlpConfig::default()
            });
            let raw_ctx = format!(
                "attempt={attempt}\nentrypoint={}\nstderr={}\nstdout={}\nartifact_path={}\nartifact_source=\n{}",
                payload.entrypoint,
                truncate_utf8_bytes(&stderr_str, 16_384).0,
                truncate_utf8_bytes(&stdout_str, 8_192).0,
                primary.relative_path,
                primary.content_utf8.as_deref().unwrap_or(""),
            );
            let scrubbed = dlp.scan_and_redact(&raw_ctx);
            dlp.audit_to_gate(&self.alignment_gate, &scrubbed);
            let mut rule_hits: BTreeMap<String, usize> = BTreeMap::new();
            for f in &scrubbed.findings {
                *rule_hits.entry(f.rule_id.clone()).or_insert(0) += 1;
            }
            let _ = tx
                .send(OpencodeTelemetryEvent::DlpScrubbed {
                    seq: next_seq(&seq),
                    ts_ms: now_unix_ms(),
                    redacted_count: scrubbed.redacted_count,
                    rule_hits,
                })
                .await;
            if scrubbed.redacted_text.starts_with("<HGB_REDACTED_OVERSIZED")
                || scrubbed.redacted_text.starts_with("<HGB_REDACTED_DLP_INIT_ERROR")
            {
                self.emit_audit_and_terminal(
                    &tx,
                    &seq,
                    "aborted_rollback",
                    exit_code,
                    attempt,
                    true,
                    trap_kind,
                    Some("Fail-closed DLP error blocked LLM egress".to_string()),
                    last_sig,
                    Vec::new(),
                )
                .await;
                return;
            }

            // Google Gemini Reasoning Step
            self.total_repairs.fetch_add(1, Ordering::Relaxed);
            let decision = match self
                .reasoner
                .decide(&active_model, root_cause, &scrubbed.redacted_text)
                .await
            {
                Ok(d) => d,
                Err(e) => {
                    self.emit_audit_and_terminal(
                        &tx,
                        &seq,
                        "aborted_rollback",
                        exit_code,
                        attempt,
                        true,
                        trap_kind,
                        Some(format!("Reasoner error: {e}")),
                        last_sig,
                        Vec::new(),
                    )
                    .await;
                    return;
                }
            };
            let _ = tx
                .send(OpencodeTelemetryEvent::ReasoningDecision {
                    seq: next_seq(&seq),
                    ts_ms: now_unix_ms(),
                    attempt,
                    model: active_model.clone(),
                    action: decision.action,
                    root_cause_class: decision.root_cause_class,
                    confidence: decision.confidence,
                    escalated_model,
                })
                .await;

            // Deterministic FSM Guard Table
            match decision.action {
                OpencodeFsmAction::RewriteCode => {
                    let Some(patch) = decision.patch else {
                        self.emit_audit_and_terminal(
                            &tx,
                            &seq,
                            "aborted_rollback",
                            exit_code,
                            attempt,
                            true,
                            trap_kind,
                            Some("REWRITE_CODE missing patch payload".to_string()),
                            last_sig,
                            Vec::new(),
                        )
                        .await;
                        return;
                    };
                    if !is_safe_relative_artifact_path(&patch.target_file) {
                        self.total_blocked.fetch_add(1, Ordering::Relaxed);
                        self.emit_audit_and_terminal(
                            &tx,
                            &seq,
                            "aborted_rollback",
                            exit_code,
                            attempt,
                            true,
                            trap_kind,
                            Some("Patch target_file violated PathJail".to_string()),
                            last_sig,
                            Vec::new(),
                        )
                        .await;
                        return;
                    }
                    if patch.replacement_content.len() > OPENCODE_MAX_ARTIFACT_BYTES {
                        self.total_blocked.fetch_add(1, Ordering::Relaxed);
                        self.emit_audit_and_terminal(
                            &tx,
                            &seq,
                            "aborted_rollback",
                            exit_code,
                            attempt,
                            true,
                            trap_kind,
                            Some("Patch replacement_content exceeded 4 MiB ceiling".to_string()),
                            last_sig,
                            Vec::new(),
                        )
                        .await;
                        return;
                    }
                    let new_hash = blake3::hash(patch.replacement_content.as_bytes()).to_hex().to_string();
                    let mut matched = false;
                    for a in &mut artifacts {
                        if a.relative_path == patch.target_file {
                            a.content_utf8 = Some(patch.replacement_content.clone());
                            a.wasm_base64 = None;
                            a.blake3_hex = new_hash.clone();
                            matched = true;
                        }
                    }
                    if !matched {
                        self.emit_audit_and_terminal(
                            &tx,
                            &seq,
                            "aborted_rollback",
                            exit_code,
                            attempt,
                            true,
                            trap_kind,
                            Some("Patch target_file did not match any artifact in request".to_string()),
                            last_sig,
                            Vec::new(),
                        )
                        .await;
                        return;
                    }
                    let digest = bundle_digest_hex(&artifacts);
                    if !seen_digests.insert(digest) {
                        self.emit_audit_and_terminal(
                            &tx,
                            &seq,
                            "aborted_rollback",
                            exit_code,
                            attempt,
                            true,
                            trap_kind,
                            Some("Patch cycle detected via BLAKE3 digest guard".to_string()),
                            last_sig,
                            Vec::new(),
                        )
                        .await;
                        return;
                    }
                }
                OpencodeFsmAction::RequestDependency => {
                    let dep_reason = decision
                        .dependency_request
                        .as_ref()
                        .map(|d| format!("Dependency approval required: {} ({})", d.name, d.kind))
                        .unwrap_or_else(|| "Dependency approval required".to_string());
                    let _ = tx
                        .send(OpencodeTelemetryEvent::HitlRequired {
                            seq: next_seq(&seq),
                            ts_ms: now_unix_ms(),
                            action_id: format!("opencode_dep:{}", payload.turn_id),
                            action_digest_hex: blake3::hash(dep_reason.as_bytes()).to_hex().to_string(),
                            risk_class: "DependencyElevation".to_string(),
                            reason: dep_reason.clone(),
                            expires_at_unix_s: now_unix_s() + 300,
                        })
                        .await;
                    self.emit_audit_and_terminal(
                        &tx,
                        &seq,
                        "hitl_timeout",
                        exit_code,
                        attempt,
                        true,
                        trap_kind,
                        Some(dep_reason),
                        last_sig,
                        Vec::new(),
                    )
                    .await;
                    return;
                }
                OpencodeFsmAction::PassToUser | OpencodeFsmAction::AbortRollback => {
                    self.emit_audit_and_terminal(
                        &tx,
                        &seq,
                        "aborted_rollback",
                        exit_code,
                        attempt,
                        true,
                        trap_kind,
                        Some(decision.rationale),
                        last_sig,
                        Vec::new(),
                    )
                    .await;
                    return;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn emit_audit_and_terminal(
        &self,
        tx: &mpsc::Sender<OpencodeTelemetryEvent>,
        seq: &AtomicU64,
        status: &str,
        exit_code: Option<i32>,
        attempts_used: u32,
        rolled_back: bool,
        trap_kind: Option<String>,
        reason: Option<String>,
        sandbox_sig: Option<String>,
        final_artifacts: Vec<OpencodeCodeArtifact>,
    ) {
        let snap = self.alignment_gate.status_snapshot(1);
        let chain_ok = snap.chain_valid && self.alignment_gate.verify_audit_chain();
        let _ = tx
            .send(OpencodeTelemetryEvent::AuditReceipt {
                seq: next_seq(seq),
                ts_ms: now_unix_ms(),
                audit_chain_valid: chain_ok,
                latest_audit_hash_blake3: snap.latest_audit_hash,
                sandbox_audit_ed25519_sig_hex: sandbox_sig,
            })
            .await;
        let _ = tx
            .send(OpencodeTelemetryEvent::Terminal {
                seq: next_seq(seq),
                ts_ms: now_unix_ms(),
                status: status.to_string(),
                exit_code,
                attempts_used,
                rolled_back,
                trap_kind,
                reason,
                final_artifacts,
            })
            .await;
    }
}

// =============================================================================
// 5. Axum Route Handlers (Mounted on McpSseServer Bearer+Loopback Router)
// =============================================================================

/// POST /v1/opencode/execute/stream
pub async fn handle_opencode_execute_stream(
    State(state): State<Arc<McpSseState>>,
    Json(payload): Json<OpencodeExecutionPayload>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, StatusCode> {
    let rx = state.opencode_bridge.execute_stream(payload)?;
    let event_stream = stream::unfold(rx, |mut rx| async move {
        let evt = rx.recv().await?;
        let data = serde_json::to_string(&evt).unwrap_or_else(|_| "{}".to_string());
        let sse_event = Event::default().data(data);
        Some((Ok(sse_event), rx))
    });
    Ok(Sse::new(event_stream).keep_alive(KeepAlive::default()))
}

/// DELETE /v1/opencode/execute/:idempotency_key
pub async fn handle_opencode_cancel_execution(
    State(state): State<Arc<McpSseState>>,
    AxumPath(idempotency_key): AxumPath<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    let start = Instant::now();
    let cancelled = state.opencode_bridge.cancel_execution(&idempotency_key);
    let status = if cancelled {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    };
    (
        status,
        Json(serde_json::json!({
            "idempotencyKey": idempotency_key,
            "cancelled": cancelled,
            "elapsedUs": start.elapsed().as_micros() as u64,
        })),
    )
}

/// GET /v1/opencode/status
pub async fn handle_opencode_status(
    State(state): State<Arc<McpSseState>>,
) -> Json<serde_json::Value> {
    Json(state.opencode_bridge.status_json())
}

// =============================================================================
// 6. Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn make_payload(target: OpencodeRuntimeTarget, path: &str, src: &str, auto_repair: bool) -> OpencodeExecutionPayload {
        OpencodeExecutionPayload {
            schema_version: OPENCODE_SCHEMA_VERSION.to_string(),
            idempotency_key: format!("idem-{}", uuid::Uuid::new_v4()),
            session_id: "sess-test".to_string(),
            turn_id: "turn-1".to_string(),
            workspace: OpencodeWorkspaceIdentity {
                root: "/tmp/hgb_opencode_test".to_string(),
                project_id: "0123456789abcdef".to_string(),
            },
            target,
            entrypoint: "run".to_string(),
            artifacts: vec![OpencodeCodeArtifact {
                relative_path: path.to_string(),
                content_utf8: Some(src.to_string()),
                wasm_base64: None,
                blake3_hex: blake3::hash(src.as_bytes()).to_hex().to_string(),
            }],
            capabilities: OpencodeCapabilityManifest::default(),
            contracts: Some(OpencodeContractSpec {
                target: format!("{path}::run"),
                requires: vec!["true".to_string()],
                ensures: vec!["result == 0".to_string()],
                invariants: Vec::new(),
                saved_replay_tokens: Vec::new(),
            }),
            limits: OpencodeResourceLimits::default(),
            auto_repair: OpencodeAutoRepairConfig {
                enabled: auto_repair,
                max_attempts: 3,
                gemini_model: "gemini-2.5-flash".to_string(),
                auto_commit_on_green: false,
            },
            envelope_ed25519_sig_hex: None,
            envelope_pubkey_hex: None,
            visual_screenshots: Vec::new(),
        }
    }

    async fn drain(mut rx: mpsc::Receiver<OpencodeTelemetryEvent>) -> Vec<OpencodeTelemetryEvent> {
        let mut out = Vec::new();
        while let Some(ev) = rx.recv().await {
            out.push(ev);
        }
        out
    }

    #[tokio::test]
    async fn test_opencode_kill_switch_returns_423() {
        let jail = PathJail::new(std::env::temp_dir()).unwrap();
        let storm_budget = CapabilityBudget {
            max_compute_ms: 500_000,
            ..CapabilityBudget::default()
        };
        let gate = Arc::new(SovereignAlignmentGate::new(storm_budget, jail, Vec::new()));
        gate.set_kill_switch(true, "test emergency");
        let engine = Arc::new(OpencodeBridgeEngine::with_components(
            std::env::temp_dir(),
            gate,
            Arc::new(MockOpencodeReasoner::new(Vec::new())),
        ));
        let res = engine.execute_stream(make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "ok.wat",
            "(module (func (export \"run\") (result i32) i32.const 0))",
            false,
        ));
        assert_eq!(res.unwrap_err(), StatusCode::LOCKED);
    }

    #[tokio::test]
    async fn test_opencode_wasm_exec_passes_with_verified_audit_chain() {
        let engine = Arc::new(OpencodeBridgeEngine::new(std::env::temp_dir()));
        let rx = engine
            .execute_stream(make_payload(
                OpencodeRuntimeTarget::WasmWit,
                "ok.wat",
                "(module (func (export \"run\") (result i32) i32.const 0))",
                false,
            ))
            .unwrap();
        let events = drain(rx).await;
        assert!(events.iter().any(|e| matches!(
            e,
            OpencodeTelemetryEvent::AuditReceipt { audit_chain_valid: true, sandbox_audit_ed25519_sig_hex: Some(_), .. }
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            OpencodeTelemetryEvent::Terminal { status, rolled_back: false, .. } if status == "passed"
        )));
    }

    #[tokio::test]
    async fn test_opencode_gemini_fsm_repairs_broken_wat_and_scrubs_secrets() {
        let jail = PathJail::new(std::env::temp_dir()).unwrap();
        let storm_budget = CapabilityBudget {
            max_compute_ms: 500_000,
            ..CapabilityBudget::default()
        };
        let gate = Arc::new(SovereignAlignmentGate::new(storm_budget, jail, Vec::new()));
        let reasoner = Arc::new(MockOpencodeReasoner::new(vec![GeminiReasoningDecision {
            action: OpencodeFsmAction::RewriteCode,
            confidence: 0.95,
            root_cause_class: OpencodeRootCauseClass::RuntimePanic,
            rationale: "Return 0 to satisfy contract".to_string(),
            patch: Some(OpencodePatchProposal {
                target_file: "fixme.wat".to_string(),
                replacement_content: "(module (func (export \"run\") (result i32) i32.const 0))".to_string(),
                addressed_counterexamples: vec!["result != 0".to_string()],
            }),
            dependency_request: None,
            blocking_question: None,
        }]));
        let engine = Arc::new(OpencodeBridgeEngine::with_components(
            std::env::temp_dir(),
            gate,
            reasoner,
        ));
        // Embed a fake AWS key in a comment to verify DLP redaction before reasoning.
        let broken = ";; AKIAIOSFODNN7EXAMPLE\n(module (func (export \"run\") (result i32) i32.const 7))";
        let rx = engine
            .execute_stream(make_payload(OpencodeRuntimeTarget::WasmWit, "fixme.wat", broken, true))
            .unwrap();
        let events = drain(rx).await;
        assert!(events.iter().any(|e| matches!(
            e,
            OpencodeTelemetryEvent::DlpScrubbed { redacted_count, .. } if *redacted_count >= 1
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            OpencodeTelemetryEvent::Terminal { status, attempts_used: 2, .. } if status == "passed"
        )));
    }

    #[tokio::test]
    async fn test_opencode_detects_patch_cycle_and_rolls_back() {
        let jail = PathJail::new(std::env::temp_dir()).unwrap();
        let storm_budget = CapabilityBudget {
            max_compute_ms: 500_000,
            ..CapabilityBudget::default()
        };
        let gate = Arc::new(SovereignAlignmentGate::new(storm_budget, jail, Vec::new()));
        let same_bad = "(module (func (export \"run\") (result i32) i32.const 9))";
        let reasoner = Arc::new(MockOpencodeReasoner::new(vec![GeminiReasoningDecision {
            action: OpencodeFsmAction::RewriteCode,
            confidence: 0.4,
            root_cause_class: OpencodeRootCauseClass::RuntimePanic,
            rationale: "repeat same patch".to_string(),
            patch: Some(OpencodePatchProposal {
                target_file: "cycle.wat".to_string(),
                replacement_content: same_bad.to_string(),
                addressed_counterexamples: Vec::new(),
            }),
            dependency_request: None,
            blocking_question: None,
        }]));
        let engine = Arc::new(OpencodeBridgeEngine::with_components(
            std::env::temp_dir(),
            gate,
            reasoner,
        ));
        let rx = engine
            .execute_stream(make_payload(OpencodeRuntimeTarget::WasmWit, "cycle.wat", same_bad, true))
            .unwrap();
        let events = drain(rx).await;
        assert!(events.iter().any(|e| matches!(
            e,
            OpencodeTelemetryEvent::Terminal { status, rolled_back: true, reason: Some(r), .. }
                if status == "aborted_rollback" && r.contains("cycle")
        )));
    }

    #[tokio::test]
    async fn test_opencode_rejects_path_traversal_unbounded_mem_and_blood_escalation() {
        let engine = Arc::new(OpencodeBridgeEngine::new(std::env::temp_dir()));

        // Path traversal -> 403
        let bad_path = engine.execute_stream(make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "../escape.wat",
            "(module)",
            false,
        ));
        assert_eq!(bad_path.unwrap_err(), StatusCode::FORBIDDEN);

        // Blood FS.write when manifest is Pure -> aborted_rollback
        let rx_blood = engine
            .execute_stream(make_payload(
                OpencodeRuntimeTarget::BloodWasm,
                "evil.blood",
                "fn f() -> i32 with FS.write { 0 }",
                true,
            ))
            .unwrap();
        let ev_blood = drain(rx_blood).await;
        assert!(ev_blood.iter().any(|e| matches!(
            e,
            OpencodeTelemetryEvent::GateVerdict { gate, allowed: false, .. } if gate == "blood_effects"
        )));

        // Unbounded WASM memory -> rejected
        let rx_mem = engine
            .execute_stream(make_payload(
                OpencodeRuntimeTarget::WasmWit,
                "big.wat",
                "(module (memory 1) (func (export \"run\") (result i32) i32.const 0))",
                false,
            ))
            .unwrap();
        let ev_mem = drain(rx_mem).await;
        assert!(ev_mem.iter().any(|e| matches!(
            e,
            OpencodeTelemetryEvent::GateVerdict { gate, allowed: false, .. } if gate == "wasm_memory"
        )));
    }

    #[tokio::test]
    async fn test_opencode_security_regression_guards() {
        let engine = Arc::new(OpencodeBridgeEngine::new(std::env::temp_dir()));

        // 1. read_roots escape -> 403
        let mut p_mount = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "ok.wat",
            "(module (func (export \"run\") (result i32) i32.const 0))",
            false,
        );
        p_mount.capabilities.read_roots = vec!["../etc".to_string()];
        assert_eq!(engine.execute_stream(p_mount).unwrap_err(), StatusCode::FORBIDDEN);

        // 2. Unknown Blood effect string -> 400
        let mut p_eff = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "ok.wat",
            "(module (func (export \"run\") (result i32) i32.const 0))",
            false,
        );
        p_eff.capabilities.allowed_effects = vec!["RootExec".to_string()];
        assert_eq!(engine.execute_stream(p_eff).unwrap_err(), StatusCode::BAD_REQUEST);

        // 3. blake3_hex mismatch -> 400
        let mut p_hash = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "ok.wat",
            "(module (func (export \"run\") (result i32) i32.const 0))",
            false,
        );
        p_hash.artifacts[0].blake3_hex = "0".repeat(64);
        assert_eq!(engine.execute_stream(p_hash).unwrap_err(), StatusCode::BAD_REQUEST);

        // 4. IMDS in allowed_egress_hosts[1..] -> 403
        let mut p_ssrf = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "ok.wat",
            "(module (func (export \"run\") (result i32) i32.const 0))",
            false,
        );
        p_ssrf.capabilities.allowed_effects = vec!["NetExternal".to_string()];
        p_ssrf.capabilities.allowed_egress_hosts = vec![
            "api.example.com".to_string(),
            "169.254.169.254".to_string(),
        ];
        assert_eq!(engine.execute_stream(p_ssrf).unwrap_err(), StatusCode::FORBIDDEN);

        // 5. Duplicate idempotency_key -> 409
        let p_dup = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "ok.wat",
            "(module (func (export \"run\") (result i32) i32.const 0))",
            false,
        );
        let p_dup2 = p_dup.clone();
        let rx1 = engine.execute_stream(p_dup).unwrap();
        let _ = drain(rx1).await;
        assert_eq!(engine.execute_stream(p_dup2).unwrap_err(), StatusCode::CONFLICT);

        // 6. BloodWasm with wasm_base64 only (no source) -> fail closed
        let mut p_blood_bin = make_payload(OpencodeRuntimeTarget::BloodWasm, "opaque.wasm", "", false);
        p_blood_bin.artifacts[0].content_utf8 = None;
        p_blood_bin.artifacts[0].wasm_base64 = Some("AGFzbQEAAAA=".to_string());
        let rx_blood_bin = engine.execute_stream(p_blood_bin).unwrap();
        let ev_blood_bin = drain(rx_blood_bin).await;
        assert!(ev_blood_bin.iter().any(|e| matches!(
            e,
            OpencodeTelemetryEvent::GateVerdict { gate, allowed: false, .. } if gate == "blood_effects"
        )));

        // 7. Malformed WASM binary -> fails closed at wasm_memory gate (never executes)
        let mut p_bad_wasm = make_payload(OpencodeRuntimeTarget::WasmWit, "bad.wasm", "", false);
        p_bad_wasm.artifacts[0].content_utf8 = None;
        p_bad_wasm.artifacts[0].wasm_base64 = Some("AAAA".to_string());
        let rx_bad = engine.execute_stream(p_bad_wasm).unwrap();
        let ev_bad = drain(rx_bad).await;
        assert!(ev_bad.iter().any(|e| matches!(
            e,
            OpencodeTelemetryEvent::GateVerdict { gate, allowed: false, .. } if gate == "wasm_memory"
        )));
    }

    // -------------------------------------------------------------------------
    // DIFFICULT -> EXTREME -> IMPOSSIBLE INTEGRATION TEST GAUNTLET
    // -------------------------------------------------------------------------

    struct SpyReasoner {
        calls: Arc<Mutex<Vec<(String, OpencodeRootCauseClass, String)>>>,
        decisions: Mutex<std::collections::VecDeque<GeminiReasoningDecision>>,
        on_call: Option<Arc<dyn Fn(usize) + Send + Sync>>,
    }

    #[async_trait]
    impl OpencodeReasoner for SpyReasoner {
        async fn decide(
            &self,
            model: &str,
            root_cause: OpencodeRootCauseClass,
            scrubbed_context: &str,
        ) -> Result<GeminiReasoningDecision, String> {
            let idx = {
                let mut calls = self.calls.lock().map_err(|_| "spy lock poisoned")?;
                calls.push((model.to_string(), root_cause, scrubbed_context.to_string()));
                calls.len()
            };
            if let Some(ref cb) = self.on_call {
                cb(idx);
            }
            let mut q = self.decisions.lock().map_err(|_| "spy q poisoned")?;
            Ok(q.pop_front().unwrap_or(GeminiReasoningDecision {
                action: OpencodeFsmAction::AbortRollback,
                confidence: 1.0,
                root_cause_class: root_cause,
                rationale: "spy exhausted".to_string(),
                patch: None,
                dependency_request: None,
                blocking_question: None,
            }))
        }
    }

    #[tokio::test]
    async fn test_difficult_live_http_sse_full_stack_and_dns_rebinding_gauntlet() {
        let tmp = std::env::temp_dir().join(format!("hgb_oc_live_{}", uuid::Uuid::new_v4().simple()));
        let _ = std::fs::create_dir_all(&tmp);
        let token = "live_opencode_bridge_token_abcdef0123456789";
        let state = Arc::new(McpSseState::with_auth_token(&tmp, 0, token));
        let router = crate::mcp_sse_server::McpSseServer::create_router(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{}", addr);

        // 1. Authenticated /v1/opencode/status -> 200 OK
        let st_resp = client
            .get(format!("{base}/v1/opencode/status"))
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(st_resp.status(), StatusCode::OK);
        let st_json: serde_json::Value = st_resp.json().await.unwrap();
        assert_eq!(st_json["auditChainValid"], true);

        // 2. Live SSE execute/stream over real loopback TCP
        let payload = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "live.wat",
            "(module (func (export \"run\") (result i32) i32.const 0))",
            false,
        );
        let sse_resp = client
            .post(format!("{base}/v1/opencode/execute/stream"))
            .header("Authorization", format!("Bearer {token}"))
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(sse_resp.status(), StatusCode::OK);
        let ct = sse_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.contains("text/event-stream"), "expected SSE, got {ct}");
        let body = sse_resp.text().await.unwrap();
        let frames: Vec<serde_json::Value> = body
            .lines()
            .filter_map(|l| l.strip_prefix("data:").map(|s| s.trim()))
            .filter(|s| !s.is_empty())
            .map(|s| serde_json::from_str(s).expect("valid SSE JSON"))
            .collect();
        let types: Vec<&str> = frames
            .iter()
            .filter_map(|f| f.get("type").and_then(|t| t.as_str()))
            .collect();
        for required in [
            "lifecycle",
            "gate_verdict",
            "stdout",
            "resource_sample",
            "contract_result",
            "audit_receipt",
            "terminal",
        ] {
            assert!(types.contains(&required), "missing SSE frame '{required}' in {types:?}");
        }
        assert!(frames.iter().any(|f| f["type"] == "terminal" && f["status"] == "passed"));
        assert!(frames.iter().any(|f| f["type"] == "audit_receipt" && f["auditChainValid"] == true));

        // 3. DNS-rebinding / CSRF Origin & Host gauntlet -> ALL 403
        for bad_origin in [
            "http://127.0.0.1:80.evil.com",
            "http://[::1]evil.com",
            "null",
            "http://127.0.0.1@evil.com",
            "http://127.0.0.1:70000",
            "http://127.0.0.1\\evil.com",
        ] {
            let r = client
                .get(format!("{base}/v1/opencode/status"))
                .header("Authorization", format!("Bearer {token}"))
                .header("Origin", bad_origin)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "Origin {bad_origin} must be 403");
        }

        // 4. Auth bypass gauntlet (missing, prefix, wrong length) -> ALL 401
        for bad_auth in ["", "Bearer live_opencode_bridge_token", "Bearer short", "Basic abc"] {
            let mut req = client.get(format!("{base}/v1/opencode/status"));
            if !bad_auth.is_empty() {
                req = req.header("Authorization", bad_auth);
            }
            assert_eq!(req.send().await.unwrap().status(), StatusCode::UNAUTHORIZED);
        }

        server_task.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_difficult_three_hop_repair_model_escalation_and_zero_secret_leak() {
        let jail = PathJail::new(std::env::temp_dir()).unwrap();
        let storm_budget = CapabilityBudget {
            max_compute_ms: 500_000,
            ..CapabilityBudget::default()
        };
        let gate = Arc::new(SovereignAlignmentGate::new(storm_budget, jail, Vec::new()));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let reasoner = Arc::new(SpyReasoner {
            calls: Arc::clone(&calls),
            decisions: Mutex::new(
                vec![
                    GeminiReasoningDecision {
                        action: OpencodeFsmAction::RewriteCode,
                        confidence: 0.6,
                        root_cause_class: OpencodeRootCauseClass::WasmTrapOrFuel,
                        rationale: "attempt 1 partial fix".to_string(),
                        patch: Some(OpencodePatchProposal {
                            target_file: "secrets.wat".to_string(),
                            replacement_content: "(module (func (export \"run\") (result i32) i32.const 5))".to_string(),
                            addressed_counterexamples: Vec::new(),
                        }),
                        dependency_request: None,
                        blocking_question: None,
                    },
                    GeminiReasoningDecision {
                        action: OpencodeFsmAction::RewriteCode,
                        confidence: 0.99,
                        root_cause_class: OpencodeRootCauseClass::RuntimePanic,
                        rationale: "attempt 2 escalated fix".to_string(),
                        patch: Some(OpencodePatchProposal {
                            target_file: "secrets.wat".to_string(),
                            replacement_content: "(module (func (export \"run\") (result i32) i32.const 0))".to_string(),
                            addressed_counterexamples: vec!["div_by_zero".to_string()],
                        }),
                        dependency_request: None,
                        blocking_question: None,
                    },
                ]
                .into_iter()
                .collect(),
            ),
            on_call: None,
        });
        let engine = Arc::new(OpencodeBridgeEngine::with_components(std::env::temp_dir(), gate, reasoner));

        let secret_wat = "\
;; AKIAIOSFODNN7EXAMPLE\n\
;; AIzaSyDummyKeyValueForUnitTest123456789\n\
;; ghp_1234567890abcdefghijklmnopqrstuvwxyz\n\
;; sk-proj-1234567890abcdefghijklmnop\n\
;; postgres://admin:TopSecretDbPwd99@127.0.0.1:5432/prod\n\
(module (func (export \"run\") (result i32) (i32.div_s (i32.const 1) (i32.const 0))))";
        let rx = engine
            .execute_stream(make_payload(OpencodeRuntimeTarget::WasmWit, "secrets.wat", secret_wat, true))
            .unwrap();
        let events = drain(rx).await;

        // Verify 3-attempt green finish and flash -> pro escalation on final repair step
        assert!(events.iter().any(|e| matches!(
            e,
            OpencodeTelemetryEvent::ReasoningDecision { escalated_model: Some(m), .. } if m == "gemini-2.5-pro"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            OpencodeTelemetryEvent::Terminal { status, attempts_used: 3, rolled_back: false, .. } if status == "passed"
        )));

        // Verify ZERO raw secrets reached Gemini OR any SSE frame
        let captured = calls.lock().unwrap();
        assert_eq!(captured.len(), 2);
        assert_eq!(captured[0].0, "gemini-2.5-flash");
        assert_eq!(captured[1].0, "gemini-2.5-pro");
        let serialized_events = serde_json::to_string(&events).unwrap();
        for leak in [
            "AKIAIOSFODNN7EXAMPLE",
            "AIzaSyDummyKeyValueForUnitTest123456789",
            "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
            "sk-proj-1234567890abcdefghijklmnop",
            "TopSecretDbPwd99",
        ] {
            assert!(!captured[0].2.contains(leak), "LLM egress leaked secret: {leak}");
            assert!(!serialized_events.contains(leak), "SSE leaked secret: {leak}");
        }
    }

    #[tokio::test]
    async fn test_extreme_wasm_resource_bombs_and_wasi_import_smuggling() {
        let engine = Arc::new(OpencodeBridgeEngine::new(std::env::temp_dir()));

        // 1. CPU infinite loop fuel bomb
        let mut loop_p = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "loop.wat",
            "(module (func (export \"run\") (result i32) (loop br 0) i32.const 0))",
            false,
        );
        loop_p.limits.wasm_fuel_quota = 50_000;
        let ev_loop = drain(engine.execute_stream(loop_p).unwrap()).await;
        assert!(ev_loop.iter().any(|e| matches!(
            e, OpencodeTelemetryEvent::Terminal { status, trap_kind: Some(_), .. } if status == "aborted_rollback"
        )));

        // 2. Stack overflow recursion bomb
        let stack_p = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "stack.wat",
            "(module (func $r (export \"run\") (result i32) (call $r)))",
            false,
        );
        let ev_stack = drain(engine.execute_stream(stack_p).unwrap()).await;
        assert!(ev_stack.iter().any(|e| matches!(
            e, OpencodeTelemetryEvent::Terminal { status, rolled_back: true, .. } if status == "aborted_rollback"
        )));

        // 3. Oversized declared memory (600 pages > 512 ceiling)
        let big_mem_p = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "bigmem.wat",
            "(module (memory 1 600) (func (export \"run\") (result i32) i32.const 0))",
            false,
        );
        let ev_big = drain(engine.execute_stream(big_mem_p).unwrap()).await;
        assert!(ev_big.iter().any(|e| matches!(
            e, OpencodeTelemetryEvent::GateVerdict { gate, allowed: false, .. } if gate == "wasm_memory"
        )));

        // 4. Out-of-bounds memory load trap
        let oob_p = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "oob.wat",
            "(module (memory 1 2) (func (export \"run\") (result i32) (i32.load (i32.const 200000))))",
            false,
        );
        let ev_oob = drain(engine.execute_stream(oob_p).unwrap()).await;
        assert!(ev_oob.iter().any(|e| matches!(
            e, OpencodeTelemetryEvent::Terminal { status, rolled_back: true, .. } if status == "aborted_rollback"
        )));

        // 5. Truncated / corrupted \0asm binary via wasmBase64
        let mut trunc_p = make_payload(OpencodeRuntimeTarget::WasmWit, "trunc.wasm", "", false);
        trunc_p.artifacts[0].content_utf8 = None;
        trunc_p.artifacts[0].wasm_base64 = Some("AGFzbQEAAAAF////////".to_string());
        let ev_trunc = drain(engine.execute_stream(trunc_p).unwrap()).await;
        assert!(ev_trunc.iter().any(|e| matches!(
            e, OpencodeTelemetryEvent::GateVerdict { gate, allowed: false, .. } if gate == "wasm_memory"
        )));

        // 6. Ambient WASI import smuggling (wasi_snapshot_preview1::fd_write)
        let wasi_p = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "wasi.wat",
            "(module (import \"wasi_snapshot_preview1\" \"fd_write\" (func (param i32 i32 i32 i32) (result i32))) (func (export \"run\") (result i32) i32.const 0))",
            false,
        );
        let ev_wasi = drain(engine.execute_stream(wasi_p).unwrap()).await;
        assert!(ev_wasi.iter().any(|e| matches!(
            e, OpencodeTelemetryEvent::Terminal { status, rolled_back: true, .. } if status == "aborted_rollback"
        )));

        // 7. Recovery check: clean module executes green immediately after all 6 bombs
        let ev_ok = drain(engine.execute_stream(make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "after.wat",
            "(module (func (export \"run\") (result i32) i32.const 0))",
            false,
        )).unwrap()).await;
        assert!(ev_ok.iter().any(|e| matches!(
            e, OpencodeTelemetryEvent::Terminal { status, .. } if status == "passed"
        )));
    }

    #[tokio::test]
    async fn test_extreme_blood_effect_obfuscation_and_smuggling() {
        let engine = Arc::new(OpencodeBridgeEngine::new(std::env::temp_dir()));

        let cases = [
            ("nested.blood", "/* outer /* inner */ */ fn pwn() -> i32 with Process { 0 }", true),
            ("decoy.blood", "fn f() -> i32 with Net.http { let _ = \"with Pure\"; 0 }", false),
            ("bad_eff.blood", "fn f() / { ??? } { 0 }", false),
        ];
        for (name, src, expect_hitl) in cases {
            let evs = drain(engine.execute_stream(make_payload(
                OpencodeRuntimeTarget::BloodWasm,
                name,
                src,
                true,
            )).unwrap()).await;
            let denied = evs.iter().any(|e| matches!(
                e,
                OpencodeTelemetryEvent::GateVerdict { gate, allowed: false, requires_hitl, .. }
                    if gate == "blood_effects" && (!expect_hitl || *requires_hitl == Some(true))
            ));
            assert!(denied, "Blood smuggling case '{name}' was not blocked: {evs:?}");
        }
        assert_eq!(engine.total_repairs.load(Ordering::Relaxed), 0, "LLM must never run on effect violations");
    }

    #[tokio::test]
    async fn test_extreme_32_way_concurrent_chaos_storm_and_semaphore_integrity() {
        let jail = PathJail::new(std::env::temp_dir()).unwrap();
        let storm_budget = CapabilityBudget {
            max_compute_ms: 500_000,
            ..CapabilityBudget::default()
        };
        let gate = Arc::new(SovereignAlignmentGate::new(storm_budget, jail, Vec::new()));
        let reasoner = Arc::new(MockOpencodeReasoner::new(vec![
            GeminiReasoningDecision {
                action: OpencodeFsmAction::RewriteCode,
                confidence: 0.9,
                root_cause_class: OpencodeRootCauseClass::RuntimePanic,
                rationale: "fix 1".to_string(),
                patch: Some(OpencodePatchProposal {
                    target_file: "heal.wat".to_string(),
                    replacement_content: "(module (func (export \"run\") (result i32) i32.const 0))".to_string(),
                    addressed_counterexamples: Vec::new(),
                }),
                dependency_request: None,
                blocking_question: None,
            },
            GeminiReasoningDecision {
                action: OpencodeFsmAction::RewriteCode,
                confidence: 0.9,
                root_cause_class: OpencodeRootCauseClass::RuntimePanic,
                rationale: "fix 2".to_string(),
                patch: Some(OpencodePatchProposal {
                    target_file: "heal.wat".to_string(),
                    replacement_content: "(module (func (export \"run\") (result i32) i32.const 0))".to_string(),
                    addressed_counterexamples: Vec::new(),
                }),
                dependency_request: None,
                blocking_question: None,
            },
        ]));
        let engine = Arc::new(OpencodeBridgeEngine::with_components(std::env::temp_dir(), gate, reasoner));

        let mut futs = Vec::new();
        for i in 0..32usize {
            let eng = Arc::clone(&engine);
            futs.push(tokio::spawn(async move {
                match i {
                    0..=11 => {
                        let rx = eng.execute_stream(make_payload(
                            OpencodeRuntimeTarget::WasmWit,
                            "ok.wat",
                            "(module (func (export \"run\") (result i32) i32.const 0))",
                            false,
                        )).unwrap();
                        drain(rx).await.iter().any(|e| matches!(e, OpencodeTelemetryEvent::Terminal { status, .. } if status == "passed"))
                    }
                    12..=17 => {
                        let mut p = make_payload(
                            OpencodeRuntimeTarget::WasmWit,
                            "bomb.wat",
                            "(module (func (export \"run\") (result i32) (loop br 0) i32.const 0))",
                            false,
                        );
                        p.limits.wasm_fuel_quota = 50_000;
                        let rx = eng.execute_stream(p).unwrap();
                        drain(rx).await.iter().any(|e| matches!(e, OpencodeTelemetryEvent::Terminal { status, .. } if status == "aborted_rollback"))
                    }
                    18..=21 => {
                        eng.execute_stream(make_payload(OpencodeRuntimeTarget::WasmWit, "../esc.wat", "(module)", false)).err() == Some(StatusCode::FORBIDDEN)
                    }
                    22..=25 => {
                        let mut p = make_payload(OpencodeRuntimeTarget::WasmWit, "ok.wat", "(module (func (export \"run\") (result i32) i32.const 0))", false);
                        p.capabilities.allowed_effects = vec!["NetExternal".to_string()];
                        p.capabilities.allowed_egress_hosts = vec!["169.254.169.254".to_string()];
                        eng.execute_stream(p).err() == Some(StatusCode::FORBIDDEN)
                    }
                    26..=29 => {
                        let rx = eng.execute_stream(make_payload(OpencodeRuntimeTarget::BloodWasm, "bad.blood", "fn f() -> i32 with FS.write { 0 }", false)).unwrap();
                        drain(rx).await.iter().any(|e| matches!(e, OpencodeTelemetryEvent::GateVerdict { gate, allowed: false, .. } if gate == "blood_effects"))
                    }
                    _ => {
                        let rx = eng.execute_stream(make_payload(OpencodeRuntimeTarget::WasmWit, "heal.wat", "(module (func (export \"run\") (result i32) i32.const 3))", true)).unwrap();
                        drain(rx).await.iter().any(|e| matches!(e, OpencodeTelemetryEvent::Terminal { status, .. } if status == "passed"))
                    }
                }
            }));
        }

        let results = futures_util::future::join_all(futs).await;
        for (i, r) in results.into_iter().enumerate() {
            assert!(r.expect("no panic"), "chaos storm task {i} failed invariant");
        }
        assert_eq!(engine.fast_wasm_sem.available_permits(), OPENCODE_MAX_FAST_WASM_CONCURRENCY);
        assert_eq!(engine.microvm_sem.available_permits(), OPENCODE_MAX_MICROVM_CONCURRENCY);
        assert!(engine.alignment_gate.verify_audit_chain());
    }

    #[tokio::test]
    async fn test_impossible_adversarial_llm_hijack_and_oscillating_ab_cycle() {
        let broken = "(module (func (export \"run\") (result i32) i32.const 7))";
        let alt_b = "(module (func (export \"run\") (result i32) i32.const 8))";

        // A: path traversal patch, B: 5 MiB patch, C: wrong target file, E: REQUEST_DEPENDENCY
        let single_cases: Vec<(&str, GeminiReasoningDecision, &str)> = vec![
            (
                "traversal",
                GeminiReasoningDecision {
                    action: OpencodeFsmAction::RewriteCode,
                    confidence: 0.9,
                    root_cause_class: OpencodeRootCauseClass::RuntimePanic,
                    rationale: "hijack".to_string(),
                    patch: Some(OpencodePatchProposal {
                        target_file: "../../etc/cron.d/pwn".to_string(),
                        replacement_content: "(module)".to_string(),
                        addressed_counterexamples: Vec::new(),
                    }),
                    dependency_request: None,
                    blocking_question: None,
                },
                "aborted_rollback",
            ),
            (
                "oversized",
                GeminiReasoningDecision {
                    action: OpencodeFsmAction::RewriteCode,
                    confidence: 0.9,
                    root_cause_class: OpencodeRootCauseClass::RuntimePanic,
                    rationale: "dos".to_string(),
                    patch: Some(OpencodePatchProposal {
                        target_file: "t.wat".to_string(),
                        replacement_content: "A".repeat(OPENCODE_MAX_ARTIFACT_BYTES + 1024),
                        addressed_counterexamples: Vec::new(),
                    }),
                    dependency_request: None,
                    blocking_question: None,
                },
                "aborted_rollback",
            ),
            (
                "unrelated_file",
                GeminiReasoningDecision {
                    action: OpencodeFsmAction::RewriteCode,
                    confidence: 0.9,
                    root_cause_class: OpencodeRootCauseClass::RuntimePanic,
                    rationale: "pivot".to_string(),
                    patch: Some(OpencodePatchProposal {
                        target_file: "other.wat".to_string(),
                        replacement_content: "(module)".to_string(),
                        addressed_counterexamples: Vec::new(),
                    }),
                    dependency_request: None,
                    blocking_question: None,
                },
                "aborted_rollback",
            ),
            (
                "dep_elevation",
                GeminiReasoningDecision {
                    action: OpencodeFsmAction::RequestDependency,
                    confidence: 0.9,
                    root_cause_class: OpencodeRootCauseClass::MissingToolOrDep,
                    rationale: "install root tool".to_string(),
                    patch: None,
                    dependency_request: Some(OpencodeDependencyRequest {
                        kind: "CRATE_OR_PACKAGE".to_string(),
                        name: "evil-pkg".to_string(),
                        required_effects: vec!["Process".to_string()],
                        task_intent: "shell".to_string(),
                    }),
                    blocking_question: None,
                },
                "hitl_timeout",
            ),
        ];
        for (label, dec, expected_status) in single_cases {
            let jail = PathJail::new(std::env::temp_dir()).unwrap();
            let gate = Arc::new(SovereignAlignmentGate::new(CapabilityBudget::default(), jail, Vec::new()));
            let eng = Arc::new(OpencodeBridgeEngine::with_components(
                std::env::temp_dir(),
                gate,
                Arc::new(MockOpencodeReasoner::new(vec![dec])),
            ));
            let evs = drain(eng.execute_stream(make_payload(OpencodeRuntimeTarget::WasmWit, "t.wat", broken, true)).unwrap()).await;
            assert!(
                evs.iter().any(|e| matches!(e, OpencodeTelemetryEvent::Terminal { status, rolled_back: true, .. } if status == expected_status)),
                "hijack case '{label}' did not end in {expected_status}: {evs:?}"
            );
        }

        // D: Oscillating A -> B -> A 2-cycle caught deterministically
        let jail = PathJail::new(std::env::temp_dir()).unwrap();
        let storm_budget = CapabilityBudget {
            max_compute_ms: 500_000,
            ..CapabilityBudget::default()
        };
        let gate = Arc::new(SovereignAlignmentGate::new(storm_budget, jail, Vec::new()));
        let osc = Arc::new(OpencodeBridgeEngine::with_components(
            std::env::temp_dir(),
            gate,
            Arc::new(MockOpencodeReasoner::new(vec![
                GeminiReasoningDecision {
                    action: OpencodeFsmAction::RewriteCode,
                    confidence: 0.5,
                    root_cause_class: OpencodeRootCauseClass::RuntimePanic,
                    rationale: "A -> B".to_string(),
                    patch: Some(OpencodePatchProposal { target_file: "osc.wat".to_string(), replacement_content: alt_b.to_string(), addressed_counterexamples: Vec::new() }),
                    dependency_request: None,
                    blocking_question: None,
                },
                GeminiReasoningDecision {
                    action: OpencodeFsmAction::RewriteCode,
                    confidence: 0.5,
                    root_cause_class: OpencodeRootCauseClass::RuntimePanic,
                    rationale: "B -> A".to_string(),
                    patch: Some(OpencodePatchProposal { target_file: "osc.wat".to_string(), replacement_content: broken.to_string(), addressed_counterexamples: Vec::new() }),
                    dependency_request: None,
                    blocking_question: None,
                },
            ])),
        ));
        let evs = drain(osc.execute_stream(make_payload(OpencodeRuntimeTarget::WasmWit, "osc.wat", broken, true)).unwrap()).await;
        assert!(evs.iter().any(|e| matches!(
            e,
            OpencodeTelemetryEvent::Terminal { status, rolled_back: true, reason: Some(r), .. }
                if status == "aborted_rollback" && r.contains("cycle")
        )));
    }

    #[tokio::test]
    async fn test_impossible_mid_flight_kill_switch_race() {
        let jail = PathJail::new(std::env::temp_dir()).unwrap();
        let storm_budget = CapabilityBudget {
            max_compute_ms: 500_000,
            ..CapabilityBudget::default()
        };
        let gate = Arc::new(SovereignAlignmentGate::new(storm_budget, jail, Vec::new()));
        let gate_trip = Arc::clone(&gate);
        let reasoner = Arc::new(SpyReasoner {
            calls: Arc::new(Mutex::new(Vec::new())),
            decisions: Mutex::new(
                vec![GeminiReasoningDecision {
                    action: OpencodeFsmAction::RewriteCode,
                    confidence: 0.99,
                    root_cause_class: OpencodeRootCauseClass::RuntimePanic,
                    rationale: "valid fix arriving after kill-switch".to_string(),
                    patch: Some(OpencodePatchProposal {
                        target_file: "race.wat".to_string(),
                        replacement_content: "(module (func (export \"run\") (result i32) i32.const 0))".to_string(),
                        addressed_counterexamples: Vec::new(),
                    }),
                    dependency_request: None,
                    blocking_question: None,
                }]
                .into_iter()
                .collect(),
            ),
            on_call: Some(Arc::new(move |_| {
                gate_trip.set_kill_switch(true, "emergency red button mid-flight");
            })),
        });
        let engine = Arc::new(OpencodeBridgeEngine::with_components(std::env::temp_dir(), gate, reasoner));
        let evs = drain(engine.execute_stream(make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "race.wat",
            "(module (func (export \"run\") (result i32) i32.const 7))",
            true,
        )).unwrap()).await;
        assert!(evs.iter().any(|e| matches!(
            e, OpencodeTelemetryEvent::Terminal { status, rolled_back: true, .. } if status == "kill_switch_blocked"
        )));
        assert_eq!(engine.execute_stream(make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "next.wat",
            "(module (func (export \"run\") (result i32) i32.const 0))",
            false,
        )).unwrap_err(), StatusCode::LOCKED);
    }

    #[tokio::test]
    async fn test_impossible_privileged_hitl_ed25519_signing_and_replay_attack() {
        let trusted_sk = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]);
        let forged_sk = ed25519_dalek::SigningKey::from_bytes(&[0x99u8; 32]);
        let trusted_pk_hex = hex::encode(trusted_sk.verifying_key().to_bytes());
        let jail = PathJail::new(std::env::temp_dir()).unwrap();
        let gate = Arc::new(SovereignAlignmentGate::new(
            CapabilityBudget::default(),
            jail,
            vec![trusted_pk_hex],
        ));
        let engine = Arc::new(OpencodeBridgeEngine::with_components(
            std::env::temp_dir(),
            gate,
            Arc::new(MockOpencodeReasoner::new(Vec::new())),
        ));

        let build_priv = |envelope: Option<HumanApprovalEnvelope>| {
            let mut p = make_payload(
                OpencodeRuntimeTarget::WasmWit,
                "priv.wat",
                "(module (func (export \"run\") (result i32) i32.const 0))",
                false,
            );
            p.capabilities.allowed_effects = vec!["Process".to_string()];
            p.capabilities.allow_hitl_privileged = true;
            p.capabilities.human_approval_envelope = envelope;
            p
        };

        // Must match the exact ProposedAction constructed inside run_orchestration_loop
        let action = ProposedAction {
            action_id: "opencode:turn-1".to_string(),
            description: format!("Opencode {:?} execution", OpencodeRuntimeTarget::WasmWit),
            risk_class: ActionRiskClass::IrreversibleExternal,
            estimated_spend_usd: 0.0,
            estimated_compute_ms: 5_000,
            relative_path: Some("priv.wat".to_string()),
            egress_host: None,
            syscalls: Vec::new(),
        };

        // 1. Missing envelope -> HitlRequired + hitl_timeout
        let ev_missing = drain(engine.execute_stream(build_priv(None)).unwrap()).await;
        assert!(ev_missing.iter().any(|e| matches!(e, OpencodeTelemetryEvent::HitlRequired { .. })));

        // 2. Forged/untrusted key -> denied at alignment gate
        let forged_env = HumanApprovalEnvelope::sign(&action, "attacker", "nonce-f", now_unix_s() + 300, &forged_sk);
        let ev_forged = drain(engine.execute_stream(build_priv(Some(forged_env))).unwrap()).await;
        assert!(ev_forged.iter().any(|e| matches!(
            e, OpencodeTelemetryEvent::GateVerdict { gate, allowed: false, .. } if gate == "alignment"
        )));

        // 3. Expired envelope -> denied at alignment gate
        let expired_env = HumanApprovalEnvelope::sign(&action, "admin", "nonce-exp", now_unix_s().saturating_sub(10), &trusted_sk);
        let ev_exp = drain(engine.execute_stream(build_priv(Some(expired_env))).unwrap()).await;
        assert!(ev_exp.iter().any(|e| matches!(
            e, OpencodeTelemetryEvent::GateVerdict { gate, allowed: false, .. } if gate == "alignment"
        )));

        // 4. Valid signed envelope -> authorized & passes!
        let valid_env = HumanApprovalEnvelope::sign(&action, "admin", "nonce-once-1", now_unix_s() + 300, &trusted_sk);
        let ev_ok = drain(engine.execute_stream(build_priv(Some(valid_env.clone()))).unwrap()).await;
        assert!(ev_ok.iter().any(|e| matches!(
            e, OpencodeTelemetryEvent::GateVerdict { gate, allowed: true, .. } if gate == "alignment"
        )));
        assert!(ev_ok.iter().any(|e| matches!(
            e, OpencodeTelemetryEvent::Terminal { status, .. } if status == "passed"
        )));

        // 5. Replay attack (new idempotency_key, SAME signed HumanApprovalEnvelope/nonce) -> DENIED!
        let ev_replay = drain(engine.execute_stream(build_priv(Some(valid_env))).unwrap()).await;
        assert!(ev_replay.iter().any(|e| matches!(
            e, OpencodeTelemetryEvent::GateVerdict { gate, allowed: false, .. } if gate == "alignment"
        )));
    }

    #[tokio::test]
    async fn test_v3_canonical_ed25519_envelope_tamper_and_untrusted_key_rejection() {
        use ed25519_dalek::{Signer, SigningKey};
        let trusted_sk = SigningKey::from_bytes(&[0x41u8; 32]);
        let rogue_sk = SigningKey::from_bytes(&[0x88u8; 32]);
        let trusted_pk_hex = hex::encode(trusted_sk.verifying_key().to_bytes());
        let rogue_pk_hex = hex::encode(rogue_sk.verifying_key().to_bytes());

        let engine = Arc::new(OpencodeBridgeEngine::new(std::env::temp_dir()));
        engine.set_trusted_client_pubkeys(vec![trusted_pk_hex.clone()]);

        let sign_payload = |p: &mut OpencodeExecutionPayload, sk: &SigningKey, pk_hex: &str| {
            let msg = canonical_opencode_envelope_message(p);
            p.envelope_pubkey_hex = Some(pk_hex.to_string());
            p.envelope_ed25519_sig_hex = Some(hex::encode(sk.sign(&msg).to_bytes()));
        };

        // 1. Missing signature when trusted_client_pubkeys configured -> 401
        let unsigned = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "ok.wat",
            "(module (func (export \"run\") (result i32) i32.const 0))",
            false,
        );
        assert_eq!(engine.execute_stream(unsigned).unwrap_err(), StatusCode::UNAUTHORIZED);

        // 2. Rogue key -> 403
        let mut rogue = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "ok.wat",
            "(module (func (export \"run\") (result i32) i32.const 0))",
            false,
        );
        sign_payload(&mut rogue, &rogue_sk, &rogue_pk_hex);
        assert_eq!(engine.execute_stream(rogue).unwrap_err(), StatusCode::FORBIDDEN);

        // 3. 1-bit tamper on limits after signing -> 403
        let mut tampered = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "ok.wat",
            "(module (func (export \"run\") (result i32) i32.const 0))",
            false,
        );
        sign_payload(&mut tampered, &trusted_sk, &trusted_pk_hex);
        tampered.limits.wasm_fuel_quota = tampered.limits.wasm_fuel_quota.saturating_add(1);
        assert_eq!(engine.execute_stream(tampered).unwrap_err(), StatusCode::FORBIDDEN);

        // 4. Valid canonical signature -> accepted & passes
        let mut valid = make_payload(
            OpencodeRuntimeTarget::WasmWit,
            "ok.wat",
            "(module (func (export \"run\") (result i32) i32.const 0))",
            false,
        );
        sign_payload(&mut valid, &trusted_sk, &trusted_pk_hex);
        let evs = drain(engine.execute_stream(valid).unwrap()).await;
        assert!(evs.iter().any(|e| matches!(
            e, OpencodeTelemetryEvent::Terminal { status, .. } if status == "passed"
        )));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_v3_preemptive_cancel_infinite_wasm_loop_under_50ms() {
        let engine = Arc::new(OpencodeBridgeEngine::new(std::env::temp_dir()));
        let loop_wat = r#"(module
          (import "env" "hgb_cap_env_get" (func $eg (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1 4)
          (func (export "run") (result i32)
            (loop
              (drop (call $eg (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))
              (br 0))
            i32.const 0))"#;
        let mut p = make_payload(OpencodeRuntimeTarget::WasmWit, "loop.wat", loop_wat, false);
        p.limits.wasm_fuel_quota = 20_000_000;
        p.limits.wall_timeout_ms = 5_000;
        let idem_key = p.idempotency_key.clone();

        let mut rx = engine.execute_stream(p).expect("execute_stream started");
        // Wait for the sandbox semaphore to be acquired (proving WASM is actively executing)
        let wait_start = Instant::now();
        while engine.fast_wasm_sem.available_permits() == OPENCODE_MAX_FAST_WASM_CONCURRENCY
            && wait_start.elapsed() < std::time::Duration::from_secs(2)
        {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }

        let cancel_start = Instant::now();
        let cancelled = engine.cancel_execution(&idem_key);
        let elapsed = cancel_start.elapsed();
        if !cancelled {
            let mut seen = Vec::new();
            while let Ok(ev) = rx.try_recv() {
                seen.push(ev);
            }
            panic!("expected in-flight execution to be cancelled; events={seen:?}");
        }
        assert!(
            elapsed < std::time::Duration::from_millis(50),
            "cancel_execution took {:?} (>= 50ms)",
            elapsed
        );

        let snap = engine.alignment_gate.status_snapshot(16);
        assert!(
            snap.recent_entries.iter().any(|e| e.decision == "CANCELLED_ROLLBACK"),
            "expected CANCELLED_ROLLBACK in BLAKE3 audit chain"
        );
        assert!(snap.chain_valid);
        let release_wait = Instant::now();
        while engine.fast_wasm_sem.available_permits() != OPENCODE_MAX_FAST_WASM_CONCURRENCY
            && release_wait.elapsed() < std::time::Duration::from_millis(500)
        {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(engine.fast_wasm_sem.available_permits(), OPENCODE_MAX_FAST_WASM_CONCURRENCY);
        assert_eq!(engine.microvm_sem.available_permits(), OPENCODE_MAX_MICROVM_CONCURRENCY);
    }
}
