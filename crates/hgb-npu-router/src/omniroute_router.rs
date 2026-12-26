//! # Omniroute Universal Cost / Latency / Privacy LLM + NPU Router
//!
//! Multi-objective Pareto router and live HTTP/NPU dispatcher uniting:
//! - Local Silicon NPU (`LocalSiliconNpu`, ultra-low ~4.5W TDP, sub-millisecond deterministic compute)
//! - Local Ollama (`LocalOllama`, zero-dollar local inference via HTTP/1.1 `/v1/chat/completions` or `/api/chat`)
//! - Cloud & Edge Providers (`OpenAi`, `Anthropic`, `DeepSeek`, `CloudflareEdgeWasm`)
//!
//! ## Core Guarantees
//! 1. **Hard Zero-Leak Airgap Privacy Firewall**: Automatically scans outbound prompts for
//!    AWS access keys, JWTs, PEM private key blocks, internal passwords/connection strings,
//!    API tokens, email addresses, and SSNs. Any detected secret or `ConfidentialPii` override
//!    hard-blocks all external cloud/edge providers and restricts routing strictly to airgapped
//!    local endpoints (`LocalSiliconNpu` / `LocalOllama`).
//! 2. **Live EWMA Latency & Circuit Breaker Telemetry**: Tracks exponentially weighted moving
//!    average (EWMA) latencies, consecutive failure counts, and cumulative USD token spend per
//!    provider and model, dynamically shifting traffic away from degraded endpoints.
//! 3. **Thermal Degradation Offload**: Queries `GovernorBridge` (`sysfs` thermal zones or an
//!    injected thermal sample) to detect thermal pressure (`>= 80°C`) and offloads heavy local
//!    CPU/GPU workloads either to cloud/edge APIs (when privacy permits) or to low-TDP
//!    `LocalSiliconNpu` (when airgap is active).
//! 4. **Multi-Objective Pareto Frontier Scoring + Optional Mojo C-ABI**: Computes non-dominated
//!    Pareto optimality across latency SLA, token cost, quality, context fit, and thermal headroom,
//!    optionally invoking `hgb_mojo_npu_omniroute_pareto_score` if exported by `libhgb_mojo_npu.so`.
//! 5. **Real HTTP/1.1 Dispatch over `tokio::net::TcpStream`**: Constructs provider-native JSON
//!    request frames and dispatches real HTTP/1.1 POST calls when `http://` endpoints are configured,
//!    falling back deterministically to `MojoNpuAcceleratorBridge` / local compute when offline or
//!    cloud API keys are absent.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::error::{NpuRouterError, Result};
use crate::governor_bridge::GovernorBridge;
use crate::mojo_accelerator_bridge::MojoNpuAcceleratorBridge;
use crate::shm_spsc_mojo_ffi::{
    global_shm_mojo_ffi_bridge, OmnirouteCandidateInput, ShmMojoFfiBridge,
};

/// Supported LLM and NPU execution providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OmniProviderKind {
    LocalSiliconNpu,
    LocalOllama,
    OpenAi,
    Anthropic,
    DeepSeek,
    CloudflareEdgeWasm,
}

impl OmniProviderKind {
    /// Returns true only for providers executing strictly on the local workstation without
    /// outbound network egress.
    pub fn is_local_airgapped(&self) -> bool {
        matches!(self, Self::LocalSiliconNpu | Self::LocalOllama)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LocalSiliconNpu => "local_silicon_npu",
            Self::LocalOllama => "local_ollama",
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::DeepSeek => "deepseek",
            Self::CloudflareEdgeWasm => "cloudflare_edge_wasm",
        }
    }

    /// Relative local thermal footprint in watts when executing heavy inference.
    pub fn local_thermal_tdp_watts(&self) -> f64 {
        match self {
            Self::LocalSiliconNpu => 4.5,
            Self::LocalOllama => 38.0,
            Self::OpenAi | Self::Anthropic | Self::DeepSeek | Self::CloudflareEdgeWasm => 0.0,
        }
    }
}

impl std::fmt::Display for OmniProviderKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Prompt privacy sensitivity level enforced by the Omniroute airgap firewall.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PrivacySensitivity {
    Public = 0,
    Internal = 1,
    ConfidentialPii = 2,
}

impl PrivacySensitivity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::ConfidentialPii => "confidential_pii",
        }
    }
}

/// Classification of sensitive entities detected by the zero-leak PII/secret scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PiiFindingKind {
    AwsAccessKey,
    JwtToken,
    PemPrivateKey,
    InternalPassword,
    EmailAddress,
    Ssn,
    ApiKeySecret,
    ConnectionCredential,
}

/// Redacted finding produced by `scan_prompt_privacy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiiScanFinding {
    pub kind: PiiFindingKind,
    pub snippet_redacted: String,
    pub offset: usize,
}

/// Full privacy audit report for an incoming routing request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiiScanReport {
    pub detected_sensitivity: PrivacySensitivity,
    pub effective_sensitivity: PrivacySensitivity,
    pub findings: Vec<PiiScanFinding>,
    pub airgap_enforced: bool,
}

/// Complexity classification driving quality vs. latency/cost Pareto weights.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TaskComplexity {
    SimpleClassify,
    CodePatch,
    DeepArchitecture,
    Embeddings,
}

impl TaskComplexity {
    pub fn as_code(&self) -> i32 {
        match self {
            Self::SimpleClassify => 0,
            Self::CodePatch => 1,
            Self::DeepArchitecture => 2,
            Self::Embeddings => 3,
        }
    }

    pub fn desired_min_quality(&self) -> f64 {
        match self {
            Self::SimpleClassify => 0.35,
            Self::Embeddings => 0.30,
            Self::CodePatch => 0.62,
            Self::DeepArchitecture => 0.82,
        }
    }
}

/// Candidate model endpoint registered in OmnirouteRouter's catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OmniModelEndpoint {
    pub model_id: String,
    pub provider: OmniProviderKind,
    pub cost_per_1m_input_usd: f64,
    pub cost_per_1m_output_usd: f64,
    pub max_context_tokens: usize,
    pub baseline_latency_ms: f64,
    pub quality_score: f64,
    pub supports_tools: bool,
    pub is_airgapped: bool,
    pub endpoint_url: Option<String>,
    pub api_key_env: Option<String>,
}

impl OmniModelEndpoint {
    /// Estimates request USD cost from input/output token counts.
    pub fn estimate_cost_usd(&self, input_tokens: usize, output_tokens: usize) -> f64 {
        let in_cost = (input_tokens as f64 / 1_000_000.0) * self.cost_per_1m_input_usd.max(0.0);
        let out_cost = (output_tokens as f64 / 1_000_000.0) * self.cost_per_1m_output_usd.max(0.0);
        in_cost + out_cost
    }

    /// True if endpoint satisfies strict airgap guarantees.
    pub fn is_strictly_airgapped(&self) -> bool {
        self.is_airgapped && self.provider.is_local_airgapped()
    }

    /// Production baseline catalog spanning Silicon NPU, Local Ollama, Edge WASM, DeepSeek,
    /// OpenAI, and Anthropic endpoints.
    pub fn default_catalog() -> Vec<Self> {
        vec![
            Self {
                model_id: "hgb-npu-embed-int8".to_string(),
                provider: OmniProviderKind::LocalSiliconNpu,
                cost_per_1m_input_usd: 0.0,
                cost_per_1m_output_usd: 0.0,
                max_context_tokens: 8_192,
                baseline_latency_ms: 1.8,
                quality_score: 0.56,
                supports_tools: false,
                is_airgapped: true,
                endpoint_url: None,
                api_key_env: None,
            },
            Self {
                model_id: "qwen2.5-coder:7b".to_string(),
                provider: OmniProviderKind::LocalOllama,
                cost_per_1m_input_usd: 0.0,
                cost_per_1m_output_usd: 0.0,
                max_context_tokens: 32_768,
                baseline_latency_ms: 42.0,
                quality_score: 0.74,
                supports_tools: true,
                is_airgapped: true,
                endpoint_url: Some("http://127.0.0.1:11434/v1/chat/completions".to_string()),
                api_key_env: None,
            },
            Self {
                model_id: "cf-workers-ai-llama3.2-3b".to_string(),
                provider: OmniProviderKind::CloudflareEdgeWasm,
                cost_per_1m_input_usd: 0.05,
                cost_per_1m_output_usd: 0.12,
                max_context_tokens: 32_768,
                baseline_latency_ms: 55.0,
                quality_score: 0.70,
                supports_tools: true,
                is_airgapped: false,
                endpoint_url: None,
                api_key_env: Some("CF_API_TOKEN".to_string()),
            },
            Self {
                model_id: "deepseek-chat".to_string(),
                provider: OmniProviderKind::DeepSeek,
                cost_per_1m_input_usd: 0.27,
                cost_per_1m_output_usd: 1.10,
                max_context_tokens: 65_536,
                baseline_latency_ms: 160.0,
                quality_score: 0.88,
                supports_tools: true,
                is_airgapped: false,
                endpoint_url: Some("https://api.deepseek.com/chat/completions".to_string()),
                api_key_env: Some("DEEPSEEK_API_KEY".to_string()),
            },
            Self {
                model_id: "gpt-4o-mini".to_string(),
                provider: OmniProviderKind::OpenAi,
                cost_per_1m_input_usd: 0.15,
                cost_per_1m_output_usd: 0.60,
                max_context_tokens: 128_000,
                baseline_latency_ms: 135.0,
                quality_score: 0.85,
                supports_tools: true,
                is_airgapped: false,
                endpoint_url: Some("https://api.openai.com/v1/chat/completions".to_string()),
                api_key_env: Some("OPENAI_API_KEY".to_string()),
            },
            Self {
                model_id: "claude-3-7-sonnet".to_string(),
                provider: OmniProviderKind::Anthropic,
                cost_per_1m_input_usd: 3.00,
                cost_per_1m_output_usd: 15.00,
                max_context_tokens: 200_000,
                baseline_latency_ms: 290.0,
                quality_score: 0.96,
                supports_tools: true,
                is_airgapped: false,
                endpoint_url: Some("https://api.anthropic.com/v1/messages".to_string()),
                api_key_env: Some("ANTHROPIC_API_KEY".to_string()),
            },
        ]
    }
}

/// Outbound inference/routing request evaluated by `OmnirouteRouter`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OmnirouteRequest {
    pub task_id: String,
    pub prompt: String,
    pub complexity: TaskComplexity,
    pub max_budget_usd: f64,
    pub max_latency_ms: f64,
    pub privacy_override: Option<PrivacySensitivity>,
    pub estimated_input_tokens: usize,
    pub estimated_output_tokens: usize,
}

impl OmnirouteRequest {
    pub fn new(
        task_id: impl Into<String>,
        prompt: impl Into<String>,
        complexity: TaskComplexity,
    ) -> Self {
        let prompt_str = prompt.into();
        let est_in = (prompt_str.len() / 4).max(1);
        let est_out = match complexity {
            TaskComplexity::SimpleClassify => 64,
            TaskComplexity::Embeddings => 0,
            TaskComplexity::CodePatch => 512,
            TaskComplexity::DeepArchitecture => 1_536,
        };
        Self {
            task_id: task_id.into(),
            prompt: prompt_str,
            complexity,
            max_budget_usd: 0.10,
            max_latency_ms: 2_000.0,
            privacy_override: None,
            estimated_input_tokens: est_in,
            estimated_output_tokens: est_out,
        }
    }

    pub fn with_budget_usd(mut self, max_budget_usd: f64) -> Self {
        self.max_budget_usd = max_budget_usd;
        self
    }

    pub fn with_max_latency_ms(mut self, max_latency_ms: f64) -> Self {
        self.max_latency_ms = max_latency_ms;
        self
    }

    pub fn with_privacy_override(mut self, privacy: PrivacySensitivity) -> Self {
        self.privacy_override = Some(privacy);
        self
    }

    pub fn with_token_estimates(mut self, input_tokens: usize, output_tokens: usize) -> Self {
        self.estimated_input_tokens = input_tokens;
        self.estimated_output_tokens = output_tokens;
        self
    }
}

/// Hard-filter rejection reason for non-selected candidate endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CandidateRejectionReason {
    AirgapFirewallBlocked,
    CircuitBreakerOpen,
    ContextWindowExceeded,
    BudgetExceeded,
    LatencySlaExceeded,
}

/// Detailed Pareto evaluation record for a single candidate endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParetoCandidateScore {
    pub model_id: String,
    pub provider: OmniProviderKind,
    pub effective_latency_ms: f64,
    pub estimated_cost_usd: f64,
    pub quality_score: f64,
    pub thermal_penalty: f64,
    pub utility_score: f64,
    pub is_pareto_optimal: bool,
    pub eligible: bool,
    pub rejection_reason: Option<CandidateRejectionReason>,
    pub used_mojo_ffi: bool,
}

/// Result of routing decision before or alongside execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OmnirouteDecision {
    pub decision_id: String,
    pub task_id: String,
    pub selected_model: String,
    pub selected_provider: OmniProviderKind,
    pub estimated_cost_usd: f64,
    pub expected_latency_ms: f64,
    pub privacy_report: PiiScanReport,
    pub thermal_temp_c: f32,
    pub thermal_offload_active: bool,
    pub utility_score: f64,
    pub used_mojo_ffi: bool,
    pub rationale: String,
    pub candidate_scores: Vec<ParetoCandidateScore>,
    pub decided_at: DateTime<Utc>,
}

/// How an Omniroute request was physically executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OmniDispatchMode {
    LiveHttpEndpoint,
    LocalNpuDeterministic,
    OfflineFallbackDeterministic,
}

/// End-to-end dispatch response including provider text, latency, and cost tracking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OmnirouteResponse {
    pub decision: OmnirouteDecision,
    pub dispatch_mode: OmniDispatchMode,
    pub executed_model: String,
    pub executed_provider: OmniProviderKind,
    pub response_text: String,
    pub live_http_dispatched: bool,
    pub http_status: Option<u16>,
    pub observed_latency_ms: f64,
    pub actual_cost_usd: f64,
    pub mojo_telemetry_vector_norm_score: f32,
}

/// Per-provider live EWMA and failure circuit-breaker state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderTelemetryState {
    pub provider: OmniProviderKind,
    pub ewma_latency_ms: Option<f64>,
    pub consecutive_failures: u32,
    pub total_requests: u64,
    pub total_failures: u64,
    pub total_spend_usd: f64,
    pub last_updated: Option<DateTime<Utc>>,
}

/// Snapshot of cumulative router economics, privacy blocks, and telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OmnirouteMetricsSnapshot {
    pub total_routed: u64,
    pub airgap_firewall_triggers: u64,
    pub thermal_offloads: u64,
    pub cumulative_spend_usd: f64,
    pub current_temp_c: f32,
    pub mojo_pareto_ffi_active: bool,
    pub providers: Vec<ProviderTelemetryState>,
}

/// Tunable configuration for `OmnirouteRouter`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OmnirouteRouterConfig {
    /// EWMA smoothing factor alpha in `(0.0, 1.0]`.
    pub ewma_alpha: f64,
    /// Consecutive failures before opening a provider's circuit breaker.
    pub circuit_breaker_threshold: u32,
    /// Temperature (°C) above which warm thermal penalty starts.
    pub warm_thermal_threshold_c: f32,
    /// Temperature (°C) above which critical thermal degradation offload activates.
    pub critical_thermal_threshold_c: f32,
    /// Network timeout for live HTTP/1.1 provider POST dispatch.
    pub http_timeout_ms: u64,
    /// Global session spend cap in USD (`None` for unlimited).
    pub session_spend_cap_usd: Option<f64>,
}

impl Default for OmnirouteRouterConfig {
    fn default() -> Self {
        Self {
            ewma_alpha: 0.35,
            circuit_breaker_threshold: 3,
            warm_thermal_threshold_c: 75.0,
            critical_thermal_threshold_c: 82.0,
            http_timeout_ms: 4_000,
            session_spend_cap_usd: None,
        }
    }
}

#[derive(Default)]
struct RouterRuntimeState {
    provider_ewma_ms: HashMap<OmniProviderKind, f64>,
    model_ewma_ms: HashMap<String, f64>,
    provider_failures: HashMap<OmniProviderKind, u32>,
    provider_total_requests: HashMap<OmniProviderKind, u64>,
    provider_total_failures: HashMap<OmniProviderKind, u64>,
    provider_spend_usd: HashMap<OmniProviderKind, f64>,
    cumulative_spend_usd: f64,
    total_routed: u64,
    airgap_firewall_triggers: u64,
    thermal_offloads: u64,
    thermal_override_c: Option<f32>,
}

/// Multi-objective Universal LLM + Silicon NPU Router with Airgap Privacy Firewall,
/// EWMA latency adaptation, thermal degradation offload, and live HTTP/1.1 dispatch.
pub struct OmnirouteRouter {
    endpoints: Arc<RwLock<Vec<OmniModelEndpoint>>>,
    config: OmnirouteRouterConfig,
    governor: GovernorBridge,
    mojo_bridge: MojoNpuAcceleratorBridge,
    mojo_shm_ffi: &'static ShmMojoFfiBridge,
    state: Arc<RwLock<RouterRuntimeState>>,
}

impl OmnirouteRouter {
    pub fn new(endpoints: Vec<OmniModelEndpoint>, config: OmnirouteRouterConfig) -> Self {
        Self::with_governor(endpoints, config, GovernorBridge::default())
    }

    pub fn with_default_catalog() -> Self {
        Self::new(
            OmniModelEndpoint::default_catalog(),
            OmnirouteRouterConfig::default(),
        )
    }

    pub fn with_governor(
        endpoints: Vec<OmniModelEndpoint>,
        config: OmnirouteRouterConfig,
        governor: GovernorBridge,
    ) -> Self {
        Self {
            endpoints: Arc::new(RwLock::new(endpoints)),
            config,
            governor,
            mojo_bridge: MojoNpuAcceleratorBridge::discover(),
            mojo_shm_ffi: global_shm_mojo_ffi_bridge(),
            state: Arc::new(RwLock::new(RouterRuntimeState::default())),
        }
    }

    /// Registers or replaces an endpoint by `model_id`.
    pub fn register_endpoint(&self, endpoint: OmniModelEndpoint) {
        let mut guard = self.endpoints.write().unwrap();
        if let Some(existing) = guard.iter_mut().find(|e| e.model_id == endpoint.model_id) {
            *existing = endpoint;
        } else {
            guard.push(endpoint);
        }
    }

    /// Explicitly overrides thermal sensor temperature (useful for deterministic testing or
    /// external telemetry injection). Pass `None` to resume reading `GovernorBridge` sysfs.
    pub fn set_thermal_override_c(&self, temp_c: Option<f32>) {
        let mut state = self.state.write().unwrap();
        state.thermal_override_c = temp_c;
    }

    /// Returns the active thermal temperature in Celsius (override or live sysfs poll).
    pub fn current_temperature_c(&self) -> f32 {
        let override_temp = self.state.read().unwrap().thermal_override_c;
        match override_temp {
            Some(t) => t,
            None => self.governor.poll_telemetry().peak_temp_c,
        }
    }

    /// Resets failure circuit-breaker counter for a provider.
    pub fn reset_circuit_breaker(&self, provider: OmniProviderKind) {
        let mut state = self.state.write().unwrap();
        state.provider_failures.insert(provider, 0);
    }

    /// Records observed execution telemetry, updating EWMA latency, failure circuit counts,
    /// and cumulative token spend.
    pub fn record_observation(
        &self,
        model_id: &str,
        provider: OmniProviderKind,
        observed_latency_ms: f64,
        success: bool,
        actual_cost_usd: f64,
    ) {
        let mut state = self.state.write().unwrap();
        let alpha = self.config.ewma_alpha.clamp(0.05, 1.0);
        let clamped_latency = observed_latency_ms.max(0.01);

        let next_provider_ewma = match state.provider_ewma_ms.get(&provider).copied() {
            Some(prev) => alpha * clamped_latency + (1.0 - alpha) * prev,
            None => clamped_latency,
        };
        state.provider_ewma_ms.insert(provider, next_provider_ewma);

        let next_model_ewma = match state.model_ewma_ms.get(model_id).copied() {
            Some(prev) => alpha * clamped_latency + (1.0 - alpha) * prev,
            None => clamped_latency,
        };
        state
            .model_ewma_ms
            .insert(model_id.to_string(), next_model_ewma);

        *state.provider_total_requests.entry(provider).or_insert(0) += 1;
        if success {
            state.provider_failures.insert(provider, 0);
        } else {
            *state.provider_failures.entry(provider).or_insert(0) += 1;
            *state.provider_total_failures.entry(provider).or_insert(0) += 1;
        }

        let cost = actual_cost_usd.max(0.0);
        *state.provider_spend_usd.entry(provider).or_insert(0.0) += cost;
        state.cumulative_spend_usd += cost;
    }

    /// Returns effective latency estimate in milliseconds for an endpoint, blending baseline
    /// with live observed EWMA telemetry when available.
    pub fn effective_latency_ms(&self, endpoint: &OmniModelEndpoint) -> f64 {
        let state = self.state.read().unwrap();
        if let Some(&model_ewma) = state.model_ewma_ms.get(&endpoint.model_id) {
            return model_ewma;
        }
        if let Some(&prov_ewma) = state.provider_ewma_ms.get(&endpoint.provider) {
            return prov_ewma;
        }
        endpoint.baseline_latency_ms.max(0.1)
    }

    /// Evaluates the multi-objective Pareto frontier and returns the optimal routing decision.
    pub fn route(&self, req: &OmnirouteRequest) -> Result<OmnirouteDecision> {
        let endpoints = self.endpoints.read().unwrap().clone();
        if endpoints.is_empty() {
            return Err(NpuRouterError::DeviceNotFound(
                "OmnirouteRouter has no registered endpoints".to_string(),
            ));
        }

        let privacy_report = scan_prompt_privacy(&req.prompt, req.privacy_override);
        let temp_c = self.current_temperature_c();
        let thermal_critical = temp_c >= self.config.critical_thermal_threshold_c;
        let thermal_warm = temp_c >= self.config.warm_thermal_threshold_c;

        let total_tokens = req
            .estimated_input_tokens
            .saturating_add(req.estimated_output_tokens);

        let (failures_map, cumulative_spend, model_ewma, provider_ewma) = {
            let s = self.state.read().unwrap();
            (
                s.provider_failures.clone(),
                s.cumulative_spend_usd,
                s.model_ewma_ms.clone(),
                s.provider_ewma_ms.clone(),
            )
        };

        let remaining_session_budget = self
            .config
            .session_spend_cap_usd
            .map(|cap| (cap - cumulative_spend).max(0.0));

        // First pass: evaluate hard constraints (Airgap firewall, Circuit breaker, Context fit, Budget, Latency SLA).
        let mut evaluations: Vec<ParetoCandidateScore> = Vec::with_capacity(endpoints.len());
        let mut eligible_indices: Vec<usize> = Vec::new();

        for ep in &endpoints {
            let eff_latency = model_ewma
                .get(&ep.model_id)
                .copied()
                .or_else(|| provider_ewma.get(&ep.provider).copied())
                .unwrap_or_else(|| ep.baseline_latency_ms.max(0.1));

            let est_cost =
                ep.estimate_cost_usd(req.estimated_input_tokens, req.estimated_output_tokens);

            let failure_count = failures_map.get(&ep.provider).copied().unwrap_or(0);
            let circuit_open = failure_count >= self.config.circuit_breaker_threshold;

            // 1. Hard Airgap Firewall Check (NON-NEGOTIABLE)
            if privacy_report.airgap_enforced && !ep.is_strictly_airgapped() {
                evaluations.push(ParetoCandidateScore {
                    model_id: ep.model_id.clone(),
                    provider: ep.provider,
                    effective_latency_ms: eff_latency,
                    estimated_cost_usd: est_cost,
                    quality_score: ep.quality_score,
                    thermal_penalty: 0.0,
                    utility_score: f64::NEG_INFINITY,
                    is_pareto_optimal: false,
                    eligible: false,
                    rejection_reason: Some(CandidateRejectionReason::AirgapFirewallBlocked),
                    used_mojo_ffi: false,
                });
                continue;
            }

            // 2. Hard Circuit Breaker Check
            if circuit_open {
                evaluations.push(ParetoCandidateScore {
                    model_id: ep.model_id.clone(),
                    provider: ep.provider,
                    effective_latency_ms: eff_latency,
                    estimated_cost_usd: est_cost,
                    quality_score: ep.quality_score,
                    thermal_penalty: 0.0,
                    utility_score: f64::NEG_INFINITY,
                    is_pareto_optimal: false,
                    eligible: false,
                    rejection_reason: Some(CandidateRejectionReason::CircuitBreakerOpen),
                    used_mojo_ffi: false,
                });
                continue;
            }

            // 3. Hard Context Window Fit Check
            if total_tokens > ep.max_context_tokens {
                evaluations.push(ParetoCandidateScore {
                    model_id: ep.model_id.clone(),
                    provider: ep.provider,
                    effective_latency_ms: eff_latency,
                    estimated_cost_usd: est_cost,
                    quality_score: ep.quality_score,
                    thermal_penalty: 0.0,
                    utility_score: f64::NEG_INFINITY,
                    is_pareto_optimal: false,
                    eligible: false,
                    rejection_reason: Some(CandidateRejectionReason::ContextWindowExceeded),
                    used_mojo_ffi: false,
                });
                continue;
            }

            // 4. Hard Budget Check (per-request and session cap)
            let exceeds_req_budget = if req.max_budget_usd <= 0.0 {
                est_cost > 0.0
            } else {
                est_cost > req.max_budget_usd + 1e-9
            };
            let exceeds_session_cap = remaining_session_budget
                .map(|rem| est_cost > rem + 1e-9)
                .unwrap_or(false);
            if exceeds_req_budget || exceeds_session_cap {
                evaluations.push(ParetoCandidateScore {
                    model_id: ep.model_id.clone(),
                    provider: ep.provider,
                    effective_latency_ms: eff_latency,
                    estimated_cost_usd: est_cost,
                    quality_score: ep.quality_score,
                    thermal_penalty: 0.0,
                    utility_score: f64::NEG_INFINITY,
                    is_pareto_optimal: false,
                    eligible: false,
                    rejection_reason: Some(CandidateRejectionReason::BudgetExceeded),
                    used_mojo_ffi: false,
                });
                continue;
            }

            // 5. Latency SLA Check (hard filter first; fallback pass relaxes only latency if needed)
            if req.max_latency_ms > 0.0 && eff_latency > req.max_latency_ms {
                evaluations.push(ParetoCandidateScore {
                    model_id: ep.model_id.clone(),
                    provider: ep.provider,
                    effective_latency_ms: eff_latency,
                    estimated_cost_usd: est_cost,
                    quality_score: ep.quality_score,
                    thermal_penalty: 0.0,
                    utility_score: f64::NEG_INFINITY,
                    is_pareto_optimal: false,
                    eligible: false,
                    rejection_reason: Some(CandidateRejectionReason::LatencySlaExceeded),
                    used_mojo_ffi: false,
                });
                continue;
            }

            let context_ratio =
                (total_tokens as f64 / ep.max_context_tokens.max(1) as f64).clamp(0.0, 1.0);
            let (utility, thermal_penalty, used_mojo) = self.score_candidate(
                ep,
                req,
                eff_latency,
                est_cost,
                temp_c,
                context_ratio,
                privacy_report.airgap_enforced,
            );

            let idx = evaluations.len();
            evaluations.push(ParetoCandidateScore {
                model_id: ep.model_id.clone(),
                provider: ep.provider,
                effective_latency_ms: eff_latency,
                estimated_cost_usd: est_cost,
                quality_score: ep.quality_score,
                thermal_penalty,
                utility_score: utility,
                is_pareto_optimal: false,
                eligible: true,
                rejection_reason: None,
                used_mojo_ffi: used_mojo,
            });
            eligible_indices.push(idx);
        }

        // Graceful Latency-SLA relaxation pass ONLY when zero candidates met strict latency SLA
        // (Airgap firewall, context window, and budget remain strictly enforced!).
        if eligible_indices.is_empty() {
            for (idx, eval) in evaluations.iter_mut().enumerate() {
                if eval.rejection_reason == Some(CandidateRejectionReason::LatencySlaExceeded) {
                    let ep = &endpoints[idx];
                    let context_ratio =
                        (total_tokens as f64 / ep.max_context_tokens.max(1) as f64).clamp(0.0, 1.0);
                    let (mut utility, thermal_penalty, used_mojo) = self.score_candidate(
                        ep,
                        req,
                        eval.effective_latency_ms,
                        eval.estimated_cost_usd,
                        temp_c,
                        context_ratio,
                        privacy_report.airgap_enforced,
                    );
                    let sla_overage = (eval.effective_latency_ms / req.max_latency_ms.max(1.0)) - 1.0;
                    utility -= 0.35 * sla_overage.clamp(0.0, 2.0);
                    eval.eligible = true;
                    eval.rejection_reason = None;
                    eval.thermal_penalty = thermal_penalty;
                    eval.utility_score = utility;
                    eval.used_mojo_ffi = used_mojo;
                    eligible_indices.push(idx);
                }
            }
        }

        if eligible_indices.is_empty() {
            let reason = if privacy_report.airgap_enforced {
                "Airgap firewall enforced and no eligible local NPU/Ollama endpoint satisfies context/budget constraints"
            } else {
                "No registered endpoint satisfies context, budget, and circuit-breaker constraints"
            };
            return Err(NpuRouterError::ExecutionFailed(reason.to_string()));
        }

        // Mark non-dominated Pareto-optimal points across (latency [min], cost [min], quality [max], -thermal_penalty [max])
        for &i in &eligible_indices {
            let mut dominated = false;
            let cand_i = &evaluations[i];
            for &j in &eligible_indices {
                if i == j {
                    continue;
                }
                let cand_j = &evaluations[j];
                let leq_lat = cand_j.effective_latency_ms <= cand_i.effective_latency_ms + 1e-6;
                let leq_cost = cand_j.estimated_cost_usd <= cand_i.estimated_cost_usd + 1e-9;
                let geq_qual = cand_j.quality_score >= cand_i.quality_score - 1e-6;
                let leq_therm = cand_j.thermal_penalty <= cand_i.thermal_penalty + 1e-6;

                let strictly_better =
                    (cand_j.effective_latency_ms < cand_i.effective_latency_ms - 1e-6)
                        || (cand_j.estimated_cost_usd < cand_i.estimated_cost_usd - 1e-9)
                        || (cand_j.quality_score > cand_i.quality_score + 1e-6)
                        || (cand_j.thermal_penalty < cand_i.thermal_penalty - 1e-6);

                if leq_lat && leq_cost && geq_qual && leq_therm && strictly_better {
                    dominated = true;
                    break;
                }
            }
            evaluations[i].is_pareto_optimal = !dominated;
        }

        // Prefer Pareto-optimal candidates when selecting highest utility score.
        let best_idx = eligible_indices
            .iter()
            .copied()
            .max_by(|&a, &b| {
                let ca = &evaluations[a];
                let cb = &evaluations[b];
                let score_cmp = ca
                    .utility_score
                    .partial_cmp(&cb.utility_score)
                    .unwrap_or(std::cmp::Ordering::Equal);
                if score_cmp != std::cmp::Ordering::Equal {
                    score_cmp
                } else {
                    cb.model_id.cmp(&ca.model_id)
                }
            })
            .expect("eligible_indices is non-empty");

        let chosen = &evaluations[best_idx];
        let thermal_offload_active = (thermal_critical || thermal_warm)
            && chosen.provider != OmniProviderKind::LocalOllama;

        {
            let mut s = self.state.write().unwrap();
            s.total_routed += 1;
            if privacy_report.airgap_enforced {
                s.airgap_firewall_triggers += 1;
            }
            if thermal_offload_active && temp_c >= self.config.critical_thermal_threshold_c {
                s.thermal_offloads += 1;
            }
        }

        let rationale = build_routing_rationale(
            chosen,
            &privacy_report,
            temp_c,
            self.config.critical_thermal_threshold_c,
            req.complexity,
        );

        info!(
            task_id = %req.task_id,
            model = %chosen.model_id,
            provider = %chosen.provider,
            utility = chosen.utility_score,
            airgap = privacy_report.airgap_enforced,
            temp_c = temp_c,
            "Omniroute decision computed"
        );

        Ok(OmnirouteDecision {
            decision_id: Uuid::new_v4().to_string(),
            task_id: req.task_id.clone(),
            selected_model: chosen.model_id.clone(),
            selected_provider: chosen.provider,
            estimated_cost_usd: chosen.estimated_cost_usd,
            expected_latency_ms: chosen.effective_latency_ms,
            privacy_report,
            thermal_temp_c: temp_c,
            thermal_offload_active,
            utility_score: chosen.utility_score,
            used_mojo_ffi: chosen.used_mojo_ffi,
            rationale,
            candidate_scores: evaluations,
            decided_at: Utc::now(),
        })
    }

    /// Routes the request AND executes it against a live HTTP/1.1 provider endpoint when configured
    /// and reachable, with automatic fallback chain and deterministic local NPU telemetry execution
    /// when offline or cloud credentials are absent.
    pub async fn dispatch(&self, req: &OmnirouteRequest) -> Result<OmnirouteResponse> {
        let decision = self.route(req)?;
        let endpoints = self.endpoints.read().unwrap().clone();

        // Build ordered fallback execution list: chosen candidate first, then other eligible
        // candidates sorted by utility_score descending. Note that every candidate in `eligible`
        // ALREADY passed the hard Airgap Firewall check!
        let mut ordered_candidates: Vec<&ParetoCandidateScore> = decision
            .candidate_scores
            .iter()
            .filter(|c| c.eligible)
            .collect();
        ordered_candidates.sort_by(|a, b| {
            b.utility_score
                .partial_cmp(&a.utility_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        for cand in ordered_candidates {
            let Some(ep) = endpoints.iter().find(|e| e.model_id == cand.model_id) else {
                continue;
            };

            if ep.provider == OmniProviderKind::LocalSiliconNpu && ep.endpoint_url.is_none() {
                let start = Instant::now();
                let (resp_text, norm_score) = self.execute_local_npu_deterministic(req, ep);
                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                self.record_observation(&ep.model_id, ep.provider, elapsed_ms.max(0.2), true, 0.0);
                return Ok(OmnirouteResponse {
                    decision,
                    dispatch_mode: OmniDispatchMode::LocalNpuDeterministic,
                    executed_model: ep.model_id.clone(),
                    executed_provider: ep.provider,
                    response_text: resp_text,
                    live_http_dispatched: false,
                    http_status: None,
                    observed_latency_ms: elapsed_ms,
                    actual_cost_usd: 0.0,
                    mojo_telemetry_vector_norm_score: norm_score,
                });
            }

            if let Some(ref url) = ep.endpoint_url {
                if url.starts_with("http://") {
                    let api_key = ep
                        .api_key_env
                        .as_deref()
                        .and_then(|env_name| std::env::var(env_name).ok())
                        .filter(|k| !k.trim().is_empty());

                    // For cloud providers, require API key unless URL targets loopback test/gateway
                    let is_loopback = url.starts_with("http://127.0.0.1")
                        || url.starts_with("http://localhost")
                        || url.starts_with("http://[::1]");

                    if ep.api_key_env.is_none() || api_key.is_some() || is_loopback {
                        let start = Instant::now();
                        match self
                            .dispatch_http_json_post(url, ep, req, api_key.as_deref())
                            .await
                        {
                            Ok((status, text, actual_cost)) => {
                                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                                self.record_observation(
                                    &ep.model_id,
                                    ep.provider,
                                    elapsed_ms.max(0.1),
                                    true,
                                    actual_cost,
                                );
                                let norm_score = self.compute_mojo_telemetry_score(req);
                                return Ok(OmnirouteResponse {
                                    decision,
                                    dispatch_mode: OmniDispatchMode::LiveHttpEndpoint,
                                    executed_model: ep.model_id.clone(),
                                    executed_provider: ep.provider,
                                    response_text: text,
                                    live_http_dispatched: true,
                                    http_status: Some(status),
                                    observed_latency_ms: elapsed_ms,
                                    actual_cost_usd: actual_cost,
                                    mojo_telemetry_vector_norm_score: norm_score,
                                });
                            }
                            Err(err) => {
                                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                                warn!(
                                    model = %ep.model_id,
                                    provider = %ep.provider,
                                    error = %err,
                                    "Live HTTP dispatch failed; updating EWMA/circuit and trying fallback"
                                );
                                self.record_observation(
                                    &ep.model_id,
                                    ep.provider,
                                    elapsed_ms.max(500.0),
                                    false,
                                    0.0,
                                );
                                continue;
                            }
                        }
                    }
                } else {
                    debug!(
                        model = %ep.model_id,
                        url = %url,
                        "Skipping direct TcpStream POST for HTTPS endpoint without proxy; trying local fallback"
                    );
                }
            }
        }

        // Deterministic offline fallback (e.g., when cloud keys are absent or local Ollama daemon
        // is not running). Strict privacy invariance: execute locally with zero egress.
        let start = Instant::now();
        let fallback_ep = endpoints
            .iter()
            .find(|e| e.model_id == decision.selected_model)
            .unwrap_or(&endpoints[0]);
        let (resp_text, norm_score) = self.execute_local_npu_deterministic(req, fallback_ep);
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        self.record_observation(
            &fallback_ep.model_id,
            fallback_ep.provider,
            elapsed_ms.max(0.5),
            true,
            0.0,
        );

        Ok(OmnirouteResponse {
            decision,
            dispatch_mode: OmniDispatchMode::OfflineFallbackDeterministic,
            executed_model: fallback_ep.model_id.clone(),
            executed_provider: fallback_ep.provider,
            response_text: resp_text,
            live_http_dispatched: false,
            http_status: None,
            observed_latency_ms: elapsed_ms,
            actual_cost_usd: 0.0,
            mojo_telemetry_vector_norm_score: norm_score,
        })
    }

    /// Returns a thread-safe metrics snapshot for telemetry dashboards and audits.
    pub fn telemetry_snapshot(&self) -> OmnirouteMetricsSnapshot {
        let state = self.state.read().unwrap();
        let all_providers = [
            OmniProviderKind::LocalSiliconNpu,
            OmniProviderKind::LocalOllama,
            OmniProviderKind::OpenAi,
            OmniProviderKind::Anthropic,
            OmniProviderKind::DeepSeek,
            OmniProviderKind::CloudflareEdgeWasm,
        ];

        let providers = all_providers
            .iter()
            .map(|&p| ProviderTelemetryState {
                provider: p,
                ewma_latency_ms: state.provider_ewma_ms.get(&p).copied(),
                consecutive_failures: state.provider_failures.get(&p).copied().unwrap_or(0),
                total_requests: state.provider_total_requests.get(&p).copied().unwrap_or(0),
                total_failures: state.provider_total_failures.get(&p).copied().unwrap_or(0),
                total_spend_usd: state.provider_spend_usd.get(&p).copied().unwrap_or(0.0),
                last_updated: Some(Utc::now()),
            })
            .collect();

        let temp_c = match state.thermal_override_c {
            Some(t) => t,
            None => self.governor.poll_telemetry().peak_temp_c,
        };

        OmnirouteMetricsSnapshot {
            total_routed: state.total_routed,
            airgap_firewall_triggers: state.airgap_firewall_triggers,
            thermal_offloads: state.thermal_offloads,
            cumulative_spend_usd: state.cumulative_spend_usd,
            current_temp_c: temp_c,
            mojo_pareto_ffi_active: self.mojo_shm_ffi.has_omniroute_pareto_mojo(),
            providers,
        }
    }

    fn score_candidate(
        &self,
        ep: &OmniModelEndpoint,
        req: &OmnirouteRequest,
        effective_latency_ms: f64,
        estimated_cost_usd: f64,
        temp_c: f32,
        context_ratio: f64,
        airgap_enforced: bool,
    ) -> (f64, f64, bool) {
        let thermal_penalty = compute_thermal_penalty(
            ep.provider,
            temp_c,
            self.config.warm_thermal_threshold_c,
            self.config.critical_thermal_threshold_c,
            airgap_enforced,
        );

        let base_utility = compute_pareto_utility_score(
            ep,
            req,
            effective_latency_ms,
            estimated_cost_usd,
            temp_c,
            thermal_penalty,
            context_ratio,
        );

        if self.mojo_shm_ffi.has_omniroute_pareto_mojo() {
            let candidate = OmnirouteCandidateInput {
                cost_per_1m: ((ep.cost_per_1m_input_usd + ep.cost_per_1m_output_usd) * 0.5).max(0.0),
                p95_ms: effective_latency_ms.max(0.01),
                is_local: ep.provider.is_local_airgapped(),
                privacy_tier: if ep.is_strictly_airgapped() { 1.0 } else { 0.25 },
                ctx_fit: (1.0 - context_ratio).clamp(0.0, 1.0),
                reliability: ep.quality_score.clamp(0.0, 1.0),
            };
            let weights = match req.complexity {
                TaskComplexity::SimpleClassify | TaskComplexity::Embeddings => {
                    [0.35, 0.40, 0.15, 0.10]
                }
                TaskComplexity::CodePatch => [0.22, 0.28, 0.15, 0.35],
                TaskComplexity::DeepArchitecture => [0.02, 0.08, 0.05, 0.85],
            };
            if let Ok(mojo_res) = self.mojo_shm_ffi.score_omniroute_candidates(
                &[candidate],
                weights,
                airgap_enforced,
                temp_c as f64,
            ) {
                if let Some(&mojo_score) = mojo_res.scores.first() {
                    if mojo_score.is_finite() {
                        let blended = 0.80 * base_utility + 0.20 * mojo_score;
                        return (blended, thermal_penalty, mojo_res.executed_with_mojo);
                    }
                }
            }
        }

        (base_utility, thermal_penalty, false)
    }

    fn execute_local_npu_deterministic(
        &self,
        req: &OmnirouteRequest,
        ep: &OmniModelEndpoint,
    ) -> (String, f32) {
        let norm_score = self.compute_mojo_telemetry_score(req);
        let summary = format!(
            "[omniroute:{}|{}] task={} complexity={:?} mojo_sim={:.4} airgap={}",
            ep.provider,
            ep.model_id,
            req.task_id,
            req.complexity,
            norm_score,
            ep.is_strictly_airgapped()
        );
        (summary, norm_score)
    }

    fn compute_mojo_telemetry_score(&self, req: &OmnirouteRequest) -> f32 {
        let bytes = req.prompt.as_bytes();
        let mut a = [0.0f32; 16];
        let mut b = [0.0f32; 16];
        for (i, &byte) in bytes.iter().take(64).enumerate() {
            a[i % 16] += (byte as f32) / 255.0;
        }
        for i in 0..16 {
            b[i] = 1.0 / 16.0f32.sqrt();
        }
        let _ = self.mojo_bridge.compact_ast_vectors_simd(&mut a);
        self.mojo_bridge
            .cosine_similarity_simd(&a, &b)
            .unwrap_or(0.0)
    }

    async fn dispatch_http_json_post(
        &self,
        url: &str,
        ep: &OmniModelEndpoint,
        req: &OmnirouteRequest,
        api_key: Option<&str>,
    ) -> Result<(u16, String, f64)> {
        let parsed = parse_http_url(url)?;
        let io_timeout = Duration::from_millis(self.config.http_timeout_ms.max(50));

        let body_json = build_provider_request_json(ep, req, &parsed.path);
        let body_bytes = body_json.into_bytes();

        let mut raw_req = String::with_capacity(256 + body_bytes.len());
        raw_req.push_str(&format!("POST {} HTTP/1.1\r\n", parsed.path));
        raw_req.push_str(&format!("Host: {}\r\n", parsed.host_header));
        raw_req.push_str("Content-Type: application/json\r\n");
        raw_req.push_str("Accept: application/json\r\n");
        raw_req.push_str("User-Agent: hagibis-omniroute/1.0\r\n");
        raw_req.push_str("Connection: close\r\n");
        if let Some(key) = api_key {
            match ep.provider {
                OmniProviderKind::Anthropic => {
                    raw_req.push_str(&format!("x-api-key: {}\r\n", key));
                    raw_req.push_str("anthropic-version: 2023-06-01\r\n");
                }
                _ => {
                    raw_req.push_str(&format!("Authorization: Bearer {}\r\n", key));
                }
            }
        }
        raw_req.push_str(&format!("Content-Length: {}\r\n\r\n", body_bytes.len()));

        let mut stream = timeout(io_timeout, TcpStream::connect(&parsed.connect_addr))
            .await
            .map_err(|_| NpuRouterError::ExecutionFailed("HTTP connect timeout".to_string()))?
            .map_err(NpuRouterError::Io)?;

        timeout(io_timeout, async {
            stream.write_all(raw_req.as_bytes()).await?;
            stream.write_all(&body_bytes).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| NpuRouterError::ExecutionFailed("HTTP write timeout".to_string()))?
        .map_err(NpuRouterError::Io)?;

        let mut resp_buf = Vec::with_capacity(4096);
        timeout(io_timeout, stream.read_to_end(&mut resp_buf))
            .await
            .map_err(|_| NpuRouterError::ExecutionFailed("HTTP read timeout".to_string()))?
            .map_err(NpuRouterError::Io)?;

        let (status, resp_body) = parse_http_response(&resp_buf)?;
        if !(200..300).contains(&status) {
            return Err(NpuRouterError::ExecutionFailed(format!(
                "Provider {} returned HTTP {}: {}",
                ep.provider,
                status,
                String::from_utf8_lossy(&resp_body)
            )));
        }

        let body_str = String::from_utf8_lossy(&resp_body);
        let (text, actual_cost) = extract_provider_response_text(&body_str, ep, req);
        Ok((status, text, actual_cost))
    }
}

/// Computes pure-Rust Pareto utility score in `[0.0, 1.0+]` (exact parity with Mojo kernel).
pub fn compute_pareto_utility_score(
    ep: &OmniModelEndpoint,
    req: &OmnirouteRequest,
    effective_latency_ms: f64,
    estimated_cost_usd: f64,
    _temp_c: f32,
    thermal_penalty: f64,
    context_ratio: f64,
) -> f64 {
    let latency_budget = req.max_latency_ms.max(1.0);
    let latency_score = (1.0 - (effective_latency_ms / (latency_budget * 1.25))).clamp(0.0, 1.0);

    let cost_score = if estimated_cost_usd <= 1e-12 {
        1.0
    } else {
        let budget = req.max_budget_usd.max(1e-6);
        (1.0 - (estimated_cost_usd / budget)).clamp(0.0, 1.0)
    };

    let quality_raw = ep.quality_score.clamp(0.0, 1.0);
    let desired_q = req.complexity.desired_min_quality();
    let quality_gap_penalty = if quality_raw < desired_q {
        (desired_q - quality_raw) * 0.65
    } else {
        0.0
    };

    let context_fit_score = (1.0 - context_ratio).clamp(0.0, 1.0) * 0.4 + 0.6;

    let (w_quality, w_latency, w_cost, w_context) = match req.complexity {
        TaskComplexity::SimpleClassify => (0.18, 0.40, 0.34, 0.08),
        TaskComplexity::Embeddings => (0.20, 0.42, 0.30, 0.08),
        TaskComplexity::CodePatch => (0.42, 0.28, 0.22, 0.08),
        TaskComplexity::DeepArchitecture => (0.62, 0.16, 0.14, 0.08),
    };

    let base_utility = w_quality * quality_raw
        + w_latency * latency_score
        + w_cost * cost_score
        + w_context * context_fit_score
        - quality_gap_penalty
        - thermal_penalty;

    // Slight tie-break bonus for zero-dollar local execution when quality & latency are tied
    let zero_cost_bonus = if estimated_cost_usd <= 1e-12 { 0.02 } else { 0.0 };
    base_utility + zero_cost_bonus
}

fn compute_thermal_penalty(
    provider: OmniProviderKind,
    temp_c: f32,
    warm_threshold_c: f32,
    critical_threshold_c: f32,
    airgap_enforced: bool,
) -> f64 {
    match provider {
        OmniProviderKind::OpenAi
        | OmniProviderKind::Anthropic
        | OmniProviderKind::DeepSeek
        | OmniProviderKind::CloudflareEdgeWasm => {
            // Remote cloud/edge compute adds 0W local CPU/GPU heat; gains mild boost under thermal load
            if temp_c >= critical_threshold_c {
                -0.12
            } else {
                0.0
            }
        }
        OmniProviderKind::LocalSiliconNpu => {
            // Low-TDP (~4.5W) NPU stays cool; only tiny penalty at extreme temperatures
            if temp_c >= critical_threshold_c {
                if airgap_enforced {
                    0.04
                } else {
                    0.08
                }
            } else if temp_c >= warm_threshold_c {
                0.02
            } else {
                0.0
            }
        }
        OmniProviderKind::LocalOllama => {
            // Heavy local CPU/GPU inference (~38W) incurs steep penalty when laptop heats up
            if temp_c >= critical_threshold_c {
                0.72
            } else if temp_c >= warm_threshold_c {
                0.28
            } else {
                0.0
            }
        }
    }
}

fn build_routing_rationale(
    chosen: &ParetoCandidateScore,
    privacy: &PiiScanReport,
    temp_c: f32,
    critical_temp_c: f32,
    complexity: TaskComplexity,
) -> String {
    let mut parts = Vec::new();
    parts.push(format!(
        "Selected {} ({}) for {:?} with Pareto utility {:.3} (est. {:.1}ms, ${:.5})",
        chosen.model_id,
        chosen.provider,
        complexity,
        chosen.utility_score,
        chosen.effective_latency_ms,
        chosen.estimated_cost_usd
    ));

    if privacy.airgap_enforced {
        parts.push(format!(
            "Airgap privacy firewall ACTIVE ({} findings; external cloud providers blocked)",
            privacy.findings.len()
        ));
    }

    if temp_c >= critical_temp_c {
        if chosen.provider == OmniProviderKind::LocalSiliconNpu {
            parts.push(format!(
                "Thermal safeguard ({:.1}°C >= {:.1}°C): offloaded from heavy local LLM to low-TDP Silicon NPU",
                temp_c, critical_temp_c
            ));
        } else if !chosen.provider.is_local_airgapped() {
            parts.push(format!(
                "Thermal safeguard ({:.1}°C >= {:.1}°C): offloaded local CPU/GPU compute to remote cloud/edge",
                temp_c, critical_temp_c
            ));
        }
    }

    parts.join(" | ")
}

/// Zero-dependency deterministic secret and PII scanner enforcing hard airgap elevation.
///
/// Any detected secret/PII automatically sets `detected_sensitivity = ConfidentialPii`.
/// `effective_sensitivity = max(detected_sensitivity, override_level.unwrap_or(Public))`
/// so callers may escalate sensitivity (`Public` -> `ConfidentialPii`) but can never
/// downgrade a prompt containing real detected secrets/PII.
pub fn scan_prompt_privacy(
    prompt: &str,
    override_level: Option<PrivacySensitivity>,
) -> PiiScanReport {
    let mut findings = Vec::new();

    detect_pem_blocks(prompt, &mut findings);
    detect_aws_keys(prompt, &mut findings);
    detect_jwt_tokens(prompt, &mut findings);
    detect_internal_passwords_and_secrets(prompt, &mut findings);
    detect_extended_api_prefixes(prompt, &mut findings);
    detect_emails(prompt, &mut findings);
    detect_ssns(prompt, &mut findings);

    let detected_sensitivity = if !findings.is_empty() {
        PrivacySensitivity::ConfidentialPii
    } else {
        PrivacySensitivity::Public
    };

    let effective_sensitivity =
        detected_sensitivity.max(override_level.unwrap_or(PrivacySensitivity::Public));
    let airgap_enforced = effective_sensitivity == PrivacySensitivity::ConfidentialPii;

    PiiScanReport {
        detected_sensitivity,
        effective_sensitivity,
        findings,
        airgap_enforced,
    }
}

fn detect_pem_blocks(text: &str, out: &mut Vec<PiiScanFinding>) {
    let markers = [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN DSA PRIVATE KEY-----",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    ];
    for marker in markers {
        if let Some(pos) = text.find(marker) {
            out.push(PiiScanFinding {
                kind: PiiFindingKind::PemPrivateKey,
                snippet_redacted: "[REDACTED_PEM_PRIVATE_KEY]".to_string(),
                offset: pos,
            });
            break;
        }
    }
}

fn detect_extended_api_prefixes(text: &str, out: &mut Vec<PiiScanFinding>) {
    for prefix in [
        "gsk_", "xai-", "nvapi-", "ghs_", "ghu_", "hf_", "cfut_", "glpat-", "Bearer ",
    ] {
        let mut search_from = 0usize;
        while let Some(rel) = text[search_from..].find(prefix) {
            let pos = search_from + rel;
            let tail = &text[pos + prefix.len()..];
            let token_len = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                .count();
            if token_len >= 12 {
                out.push(PiiScanFinding {
                    kind: PiiFindingKind::ApiKeySecret,
                    snippet_redacted: format!("[REDACTED_{}]", prefix.trim().trim_end_matches(&['_', '-'][..])),
                    offset: pos,
                });
            }
            search_from = pos + prefix.len() + token_len.max(1);
            if out.len() >= 64 {
                return;
            }
        }
    }
}

fn detect_aws_keys(text: &str, out: &mut Vec<PiiScanFinding>) {
    let bytes = text.as_bytes();
    let prefixes = [
        b"AKIA", b"ASIA", b"AGPA", b"AIDA", b"AROA", b"AIPA", b"ANPA", b"ANVA",
    ];
    let mut i = 0;
    while i + 20 <= bytes.len() {
        let prefix_match = prefixes.iter().any(|p| &bytes[i..i + 4] == *p);
        if prefix_match {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let rest_ok = bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
            let next_ok = i + 20 == bytes.len() || !bytes[i + 20].is_ascii_alphanumeric();
            if prev_ok && rest_ok && next_ok {
                let prefix = &text[i..i + 4];
                let suffix = &text[i + 16..i + 20];
                out.push(PiiScanFinding {
                    kind: PiiFindingKind::AwsAccessKey,
                    snippet_redacted: format!("{}************{}", prefix, suffix),
                    offset: i,
                });
                i += 20;
                continue;
            }
        }
        i += 1;
    }

    let lower = text.to_ascii_lowercase();
    for key_kw in ["aws_secret_access_key", "aws_session_token"] {
        if let Some(pos) = lower.find(key_kw) {
            out.push(PiiScanFinding {
                kind: PiiFindingKind::AwsAccessKey,
                snippet_redacted: format!("[REDACTED_{}]", key_kw.to_ascii_uppercase()),
                offset: pos,
            });
        }
    }
}

fn detect_jwt_tokens(text: &str, out: &mut Vec<PiiScanFinding>) {
    let is_b64url = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 20 <= bytes.len() {
        if &bytes[i..i + 3] == b"eyJ" {
            let prev_ok = i == 0 || !is_b64url(bytes[i - 1]);
            if prev_ok {
                let mut end = i;
                while end < bytes.len() && (is_b64url(bytes[end]) || bytes[end] == b'.') {
                    end += 1;
                }
                let candidate = &text[i..end];
                let segs: Vec<&str> = candidate.split('.').collect();
                if segs.len() == 3
                    && segs[0].len() >= 8
                    && segs[1].len() >= 8
                    && segs[2].len() >= 4
                    && segs.iter().all(|s| !s.is_empty())
                {
                    out.push(PiiScanFinding {
                        kind: PiiFindingKind::JwtToken,
                        snippet_redacted: "eyJ***.***.***".to_string(),
                        offset: i,
                    });
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn detect_internal_passwords_and_secrets(text: &str, out: &mut Vec<PiiScanFinding>) {
    let lower = text.to_ascii_lowercase();
    let password_keys = [
        "password=",
        "password:",
        "\"password\":",
        "passwd=",
        "passwd:",
        "db_password=",
        "db_password:",
        "internal_password=",
        "internal_password:",
        "admin_password=",
        "secret_key=",
        "secret_key:",
        "api_secret=",
        "client_secret=",
        "private_token=",
    ];

    for kw in password_keys {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(kw) {
            let pos = search_from + rel;
            let val_slice = text[pos + kw.len()..].trim_start();
            let val_token = val_slice
                .trim_start_matches(['"', '\''])
                .split([' ', '\n', '\r', '\t', '"', '\'', ',', ';'])
                .next()
                .unwrap_or("");
            if val_token.len() >= 3
                && !matches!(
                    val_token.to_ascii_lowercase().as_str(),
                    "null" | "none" | "false" | "true" | "redacted" | "<redacted>"
                )
            {
                out.push(PiiScanFinding {
                    kind: PiiFindingKind::InternalPassword,
                    snippet_redacted: format!("{}[REDACTED]", kw),
                    offset: pos,
                });
                break;
            }
            search_from = pos + kw.len();
        }
    }

    // URI credentials e.g. postgres://user:pass@host/db
    for scheme in ["postgres://", "postgresql://", "mysql://", "redis://", "mongodb://"] {
        if let Some(pos) = lower.find(scheme) {
            let after = &text[pos + scheme.len()..];
            let authority = after.split('/').next().unwrap_or("");
            if let Some(at_idx) = authority.find('@') {
                if authority[..at_idx].contains(':') {
                    out.push(PiiScanFinding {
                        kind: PiiFindingKind::ConnectionCredential,
                        snippet_redacted: format!("{}[REDACTED_CREDENTIALS]@...", scheme),
                        offset: pos,
                    });
                }
            }
        }
    }

    // Known API key prefixes (scan ALL occurrences so a short decoy prefix never masks a real key)
    let bytes = text.as_bytes();
    for (prefix, min_len) in [
        ("sk_live_", 16usize),
        ("sk_test_", 16),
        ("sk-", 24),
        ("ghp_", 24),
        ("gho_", 24),
        ("github_pat_", 24),
        ("xoxb-", 20),
        ("xoxp-", 20),
        ("AIza", 28),
        ("AKIA", 20),
    ] {
        let mut search_from = 0usize;
        while let Some(rel) = text[search_from..].find(prefix) {
            let pos = search_from + rel;
            let prev_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
            let mut end = pos + prefix.len();
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric()
                    || bytes[end] == b'_'
                    || bytes[end] == b'-')
            {
                end += 1;
            }
            if prev_ok && (end - pos) >= min_len {
                out.push(PiiScanFinding {
                    kind: PiiFindingKind::ApiKeySecret,
                    snippet_redacted: format!("{}***", prefix),
                    offset: pos,
                });
            }
            search_from = pos + prefix.len();
        }
    }
}

fn detect_emails(text: &str, out: &mut Vec<PiiScanFinding>) {
    let bytes = text.as_bytes();
    let is_local = |b: u8| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
    };
    let is_domain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-');

    for (idx, &b) in bytes.iter().enumerate() {
        if b != b'@' || idx == 0 || idx + 3 >= bytes.len() {
            continue;
        }
        let mut l = idx;
        while l > 0 && is_local(bytes[l - 1]) {
            l -= 1;
        }
        let mut r = idx + 1;
        while r < bytes.len() && is_domain(bytes[r]) {
            r += 1;
        }
        if l == idx || r <= idx + 1 {
            continue;
        }
        let local = &text[l..idx];
        let domain = &text[idx + 1..r];
        if local.starts_with('.') || local.ends_with('.') || domain.starts_with('.') || domain.ends_with('.') {
            continue;
        }
        if let Some(dot_pos) = domain.rfind('.') {
            let tld = &domain[dot_pos + 1..];
            if tld.len() >= 2 && tld.bytes().all(|c| c.is_ascii_alphabetic()) {
                out.push(PiiScanFinding {
                    kind: PiiFindingKind::EmailAddress,
                    snippet_redacted: format!("***@{}", domain),
                    offset: l,
                });
            }
        }
    }
}

fn detect_ssns(text: &str, out: &mut Vec<PiiScanFinding>) {
    let bytes = text.as_bytes();
    if bytes.len() < 11 {
        return;
    }
    let mut i = 0;
    while i + 11 <= bytes.len() {
        let matches_shape = bytes[i].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3] == b'-'
            && bytes[i + 4].is_ascii_digit()
            && bytes[i + 5].is_ascii_digit()
            && bytes[i + 6] == b'-'
            && bytes[i + 7].is_ascii_digit()
            && bytes[i + 8].is_ascii_digit()
            && bytes[i + 9].is_ascii_digit()
            && bytes[i + 10].is_ascii_digit();

        if matches_shape {
            let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'-');
            let next_ok = i + 11 == bytes.len()
                || (!bytes[i + 11].is_ascii_alphanumeric() && bytes[i + 11] != b'-');
            if prev_ok && next_ok {
                let area = &text[i..i + 3];
                let group = &text[i + 4..i + 6];
                let serial = &text[i + 7..i + 11];
                if area != "000" && group != "00" && serial != "0000" {
                    out.push(PiiScanFinding {
                        kind: PiiFindingKind::Ssn,
                        snippet_redacted: format!("***-**-{}", serial),
                        offset: i,
                    });
                    i += 11;
                    continue;
                }
            }
        }
        i += 1;
    }
}

struct ParsedHttpUrl {
    connect_addr: String,
    host_header: String,
    path: String,
}

fn parse_http_url(url: &str) -> Result<ParsedHttpUrl> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        NpuRouterError::InvalidPayload(format!("Only plain http:// URLs supported: {}", url))
    })?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/v1/chat/completions"),
    };
    if authority.is_empty() {
        return Err(NpuRouterError::InvalidPayload(format!(
            "Missing host in URL: {}",
            url
        )));
    }

    let connect_addr = if authority.starts_with('[') {
        if authority.contains("]:") {
            authority.to_string()
        } else {
            format!("{}:80", authority)
        }
    } else if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{}:80", authority)
    };

    Ok(ParsedHttpUrl {
        connect_addr,
        host_header: authority.to_string(),
        path: path.to_string(),
    })
}

fn build_provider_request_json(
    ep: &OmniModelEndpoint,
    req: &OmnirouteRequest,
    path: &str,
) -> String {
    let max_tokens = req.estimated_output_tokens.max(16);
    match ep.provider {
        OmniProviderKind::Anthropic => serde_json::json!({
            "model": ep.model_id,
            "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": req.prompt}],
        })
        .to_string(),
        OmniProviderKind::LocalOllama if path.contains("/api/generate") => serde_json::json!({
            "model": ep.model_id,
            "prompt": req.prompt,
            "stream": false,
        })
        .to_string(),
        OmniProviderKind::LocalOllama if path.contains("/api/chat") => serde_json::json!({
            "model": ep.model_id,
            "messages": [{"role": "user", "content": req.prompt}],
            "stream": false,
        })
        .to_string(),
        _ => serde_json::json!({
            "model": ep.model_id,
            "messages": [{"role": "user", "content": req.prompt}],
            "max_tokens": max_tokens,
            "temperature": 0.2,
            "stream": false,
        })
        .to_string(),
    }
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024; // 8 MiB hard cap for 8GB laptop safety
    let (header_bytes, body_bytes) = if let Some(pos) = find_subsequence(raw, b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = find_subsequence(raw, b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        return Err(NpuRouterError::ExecutionFailed(
            "Malformed HTTP response: missing header terminator".to_string(),
        ));
    };

    let header_str = String::from_utf8_lossy(header_bytes);
    let mut lines = header_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            NpuRouterError::ExecutionFailed(format!("Invalid HTTP status line: {}", status_line))
        })?;

    let mut is_chunked = false;
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.trim().eq_ignore_ascii_case("content-length") {
                content_len = value.trim().parse::<usize>().ok();
            }
        }
    }

    if let Some(cl) = content_len {
        if cl > MAX_HTTP_BODY_BYTES {
            return Err(NpuRouterError::ExecutionFailed(format!(
                "HTTP Content-Length {} exceeds safe ceiling {} bytes",
                cl, MAX_HTTP_BODY_BYTES
            )));
        }
    }

    let decoded = if is_chunked {
        decode_chunked_body(body_bytes, MAX_HTTP_BODY_BYTES)?
    } else if let Some(cl) = content_len {
        body_bytes[..body_bytes.len().min(cl)].to_vec()
    } else {
        body_bytes[..body_bytes.len().min(MAX_HTTP_BODY_BYTES)].to_vec()
    };
    if decoded.len() > MAX_HTTP_BODY_BYTES {
        return Err(NpuRouterError::ExecutionFailed(format!(
            "HTTP decoded body {} exceeds safe ceiling {} bytes",
            decoded.len(),
            MAX_HTTP_BODY_BYTES
        )));
    }

    Ok((status, decoded))
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let Some(crlf) = find_subsequence(&raw[cursor..], b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&raw[cursor..cursor + crlf]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16).map_err(|_| {
            NpuRouterError::ExecutionFailed(format!("Invalid HTTP chunk size: {}", hex_part))
        })?;
        cursor += crlf + 2;
        if chunk_size == 0 {
            break;
        }
        let end = (cursor + chunk_size).min(raw.len());
        let chunk_len = end - cursor;
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(NpuRouterError::ExecutionFailed(format!(
                "HTTP chunked body exceeds safe ceiling {} bytes",
                max_bytes
            )));
        }
        out.extend_from_slice(&raw[cursor..end]);
        cursor = end;
        if raw.get(cursor..cursor + 2) == Some(b"\r\n") {
            cursor += 2;
        }
    }
    Ok(out)
}

fn extract_provider_response_text(
    body_str: &str,
    ep: &OmniModelEndpoint,
    req: &OmnirouteRequest,
) -> (String, f64) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body_str) else {
        return (
            body_str.trim().to_string(),
            ep.estimate_cost_usd(req.estimated_input_tokens, req.estimated_output_tokens),
        );
    };

    let prompt_tokens = val
        .pointer("/usage/prompt_tokens")
        .or_else(|| val.pointer("/usage/input_tokens"))
        .and_then(|v| v.as_u64())
        .map(|v| v as usize)
        .unwrap_or(req.estimated_input_tokens);
    let completion_tokens = val
        .pointer("/usage/completion_tokens")
        .or_else(|| val.pointer("/usage/output_tokens"))
        .and_then(|v| v.as_u64())
        .map(|v| v as usize)
        .unwrap_or(req.estimated_output_tokens);

    let actual_cost = ep.estimate_cost_usd(prompt_tokens, completion_tokens);

    let text = val
        .pointer("/choices/0/message/content")
        .and_then(|v| v.as_str())
        .or_else(|| val.pointer("/choices/0/text").and_then(|v| v.as_str()))
        .or_else(|| val.pointer("/content/0/text").and_then(|v| v.as_str()))
        .or_else(|| val.pointer("/message/content").and_then(|v| v.as_str()))
        .or_else(|| val.get("response").and_then(|v| v.as_str()))
        .or_else(|| val.get("text").and_then(|v| v.as_str()))
        .map(|s| s.to_string())
        .unwrap_or_else(|| body_str.trim().to_string());

    (text, actual_cost)
}
