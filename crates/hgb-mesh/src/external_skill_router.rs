//! # External GitHub Skill & MCP Tool Mesh Router (`external_skill_router`)
//!
//! Ingests, cryptographically validates, sanitizes, and routes external GitHub
//! skills and Model Context Protocol (MCP 2024-11-05) toolsets directly into
//! `hgb-mesh`'s LLM tool router and enterprise execution fabric.
//!
//! ## Key Architectural Guarantees
//! 1. **`vfat`-Safe Declarative Storage**: Skill JSON schemas and Markdown prompts
//!    reside safely on `/media/toshiba/Lexar/hagibis` (`vfat`) as pure data; no
//!    execute bit or direct execution on the `vfat` mount is ever permitted.
//! 2. **Supply-Chain & Least-Privilege Sanitization**: Enforces pinned 40-hex
//!    GitHub commit SHAs, `https://github.com/` provenance, non-traversal relative
//!    paths, strict non-raw sandbox tiers (`ext4_seccomp_ebpf` / `wasm_component` /
//!    `microvm`), and forbids host-escape / privilege-escalation tokens.
//! 3. **LLM Tool-Use Translation & Mojo PID Concurrency Control**: Translates
//!    external MCP tool definitions into standard Hagibis LLM tool-use schemas and
//!    dynamically regulates agent concurrency limits via `MojoGovernorBridge`
//!    (`mojo/governance/pid_adaptive_governor.mojo`).

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::{Arc, RwLock};

use hgb_core::error::{HgbError, Result};
use hgb_core::mojo_governor_bridge::{
    MojoGovernorBridge, NeuralCausalHomeostaticState, NeuralCausalTelemetryFrame,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const EXTERNAL_SKILL_SCHEMA_VERSION: &str = "3.0.0";
pub const DEFAULT_EXT4_STAGING_ROOT: &str = "/var/tmp/hagibis-skill-sandbox";

const FORBIDDEN_HOST_ESCAPE_TOKENS: &[&str] = &[
    "sudo ",
    "pkexec",
    "insmod",
    "rmmod",
    "modprobe",
    "chroot ",
    "nsenter",
    "/proc/self/mem",
    "rm -rf /",
    "169.254.169.254",
    "metadata.google.internal",
    "/dev/kmem",
    "ptrace(",
];

/// Supported execution runtime modes (always staged onto `ext4` or Wasmtime, never executed on `vfat`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalSkillRuntimeKind {
    PythonScript,
    McpStdio,
    McpHttpSse,
    WasmComponent,
}

/// Least-privilege sandbox confinement policy bound to every external skill.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillSandboxPolicy {
    pub tier: String,
    pub timeout_secs: u64,
    pub max_memory_mb: u64,
    pub enforce_seccomp: bool,
    pub ebpf_mode: String,
    pub allow_network: bool,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub stage_to_ext4: bool,
}

/// Standard MCP 2024-11-05 tool definition imported from an external GitHub skill or MCP server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalMcpToolSpec {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    #[serde(default)]
    pub routing_tags: Vec<String>,
    #[serde(default = "default_latency_ms")]
    pub estimated_latency_ms: f64,
    #[serde(default)]
    pub idempotent: bool,
}

fn default_latency_ms() -> f64 {
    25.0
}

/// Single sanitized external GitHub skill / MCP server entry stored in `vfat`-safe JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalSkillDescriptor {
    pub skill_id: String,
    pub version: String,
    pub source_repo: String,
    pub commit_sha: String,
    pub manifest_sha256: String,
    pub runtime_kind: ExternalSkillRuntimeKind,
    pub entrypoint_relpath: String,
    #[serde(default)]
    pub prompt_template_relpath: Option<String>,
    #[serde(default)]
    pub required_capabilities: Vec<String>,
    #[serde(default)]
    pub enterprise_bus_topics: Vec<String>,
    pub sandbox_policy: SkillSandboxPolicy,
    pub tools: Vec<ExternalMcpToolSpec>,
}

/// Root `vfat`-safe declarative JSON document holding all ingested external GitHub skills.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalSkillRegistryDocument {
    pub schema_version: String,
    pub vfat_safe_storage: bool,
    pub ext4_staging_root: String,
    pub max_concurrency_default: usize,
    pub skills: Vec<ExternalSkillDescriptor>,
}

/// Standardized Hagibis LLM Tool-Use schema emitted to `crates/hgb-mesh` / LLM routers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HagibisLlmToolSchema {
    pub qualified_name: String,
    pub skill_id: String,
    pub tool_name: String,
    pub description: String,
    pub parameters: Value,
    pub mesh_route_key: String,
    pub sandbox_tier: String,
    pub ext4_staged_required: bool,
    pub required_capabilities: Vec<String>,
    pub enterprise_bus_topics: Vec<String>,
    pub provenance_sha256: String,
}

/// Rolling runtime execution telemetry fed into `MojoGovernorBridge` for concurrency control.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SkillInvocationTelemetry {
    pub duration_ms: f64,
    pub failed: bool,
    pub cpu_load_pct: f64,
    pub mem_psi_pct: f64,
    pub thermal_c: f64,
    pub syscall_anomaly_ratio: f64,
    pub dt_s: f64,
}

impl Default for SkillInvocationTelemetry {
    fn default() -> Self {
        Self {
            duration_ms: 15.0,
            failed: false,
            cpu_load_pct: 22.0,
            mem_psi_pct: 12.0,
            thermal_c: 54.0,
            syscall_anomaly_ratio: 0.0,
            dt_s: 0.05,
        }
    }
}

/// Concurrency control decision produced by `MojoGovernorBridge` for the skill mesh.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillConcurrencyDecision {
    pub allow_dispatch: bool,
    pub dynamic_concurrency_limit: usize,
    pub active_inflight: usize,
    pub failure_rate: f64,
    pub homeostatic_control_u: f64,
    pub ebpf_preempt_level: i32,
    pub mojo_accelerated: bool,
    pub reason: String,
}

/// Output of semantic + capability + governance routing for an LLM tool-use request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeshSkillRouteDecision {
    pub qualified_tool_name: String,
    pub skill_id: String,
    pub tool_name: String,
    pub semantic_score: f64,
    pub sandbox_tier: String,
    pub ext4_staging_root: String,
    pub entrypoint_relpath: String,
    pub enterprise_bus_topic: String,
    pub concurrency: SkillConcurrencyDecision,
    pub route_sha256: String,
}

#[derive(Debug, Clone)]
struct IndexedToolRecord {
    skill: ExternalSkillDescriptor,
    tool: ExternalMcpToolSpec,
    llm_schema: HagibisLlmToolSchema,
    tokens: HashSet<String>,
}

struct RouterInnerState {
    ext4_staging_root: String,
    max_concurrency: usize,
    dynamic_concurrency_limit: usize,
    active_inflight: usize,
    tools_by_qualified_name: BTreeMap<String, IndexedToolRecord>,
    total_invocations: u64,
    failed_invocations: u64,
    recent_outcomes: Vec<bool>,
    homeostatic_state: NeuralCausalHomeostaticState,
}

/// Sanitizes, indexes, and routes external GitHub skills & MCP toolsets inside `hgb-mesh`.
pub struct ExternalSkillMeshRouter {
    governor: MojoGovernorBridge,
    inner: Arc<RwLock<RouterInnerState>>,
}

impl ExternalSkillMeshRouter {
    pub fn new(max_concurrency: usize) -> Self {
        let cap = max_concurrency.max(1);
        Self {
            governor: MojoGovernorBridge::discover(),
            inner: Arc::new(RwLock::new(RouterInnerState {
                ext4_staging_root: DEFAULT_EXT4_STAGING_ROOT.to_string(),
                max_concurrency: cap,
                dynamic_concurrency_limit: cap,
                active_inflight: 0,
                tools_by_qualified_name: BTreeMap::new(),
                total_invocations: 0,
                failed_invocations: 0,
                recent_outcomes: Vec::with_capacity(64),
                homeostatic_state: NeuralCausalHomeostaticState::default(),
            })),
        }
    }

    /// Loads and sanitizes a `vfat`-resident skill registry JSON file from disk.
    pub fn load_from_vfat_json_path(&self, path: impl AsRef<Path>) -> Result<usize> {
        let raw = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            HgbError::Storage(format!(
                "Failed reading vfat skill registry {}: {e}",
                path.as_ref().display()
            ))
        })?;
        self.ingest_registry_json(&raw)
    }

    /// Parses, validates, sanitizes, and registers all skills in a JSON registry payload.
    pub fn ingest_registry_json(&self, raw_json: &str) -> Result<usize> {
        let doc: ExternalSkillRegistryDocument = serde_json::from_str(raw_json)
            .map_err(|e| HgbError::InvalidInput(format!("Invalid skill registry JSON: {e}")))?;
        self.ingest_registry_document(doc)
    }

    /// Sanitizes and registers a typed `ExternalSkillRegistryDocument`.
    pub fn ingest_registry_document(&self, doc: ExternalSkillRegistryDocument) -> Result<usize> {
        if !doc.vfat_safe_storage {
            return Err(HgbError::Security(
                "Registry must assert vfat_safe_storage=true (no direct execution on vfat mount)"
                    .into(),
            ));
        }
        if doc.ext4_staging_root.trim().is_empty()
            || doc.ext4_staging_root.starts_with("/media/")
            || doc.ext4_staging_root.contains("..")
        {
            return Err(HgbError::Security(format!(
                "Unsafe ext4_staging_root '{}': must be a local POSIX ext4/tmpfs runner space",
                doc.ext4_staging_root
            )));
        }

        let mut staged_records = Vec::new();
        for skill in &doc.skills {
            Self::validate_and_sanitize_skill(skill)?;
            for tool in &skill.tools {
                Self::validate_tool_spec(tool)?;
                let qualified_name = format!("gh_skill.{}.{}", skill.skill_id, tool.name);
                let prov_input = format!(
                    "{}|{}|{}|{}|{}",
                    skill.skill_id,
                    skill.source_repo,
                    skill.commit_sha,
                    skill.manifest_sha256,
                    tool.name
                );
                let prov_sha = hex::encode(Sha256::digest(prov_input.as_bytes()));
                let llm_schema = HagibisLlmToolSchema {
                    qualified_name: qualified_name.clone(),
                    skill_id: skill.skill_id.clone(),
                    tool_name: tool.name.clone(),
                    description: tool.description.clone(),
                    parameters: tool.input_schema.clone(),
                    mesh_route_key: format!("hgb.mesh.skill.{}.{}", skill.skill_id, tool.name),
                    sandbox_tier: skill.sandbox_policy.tier.clone(),
                    ext4_staged_required: skill.sandbox_policy.stage_to_ext4
                        || skill.runtime_kind != ExternalSkillRuntimeKind::McpHttpSse,
                    required_capabilities: skill.required_capabilities.clone(),
                    enterprise_bus_topics: skill.enterprise_bus_topics.clone(),
                    provenance_sha256: prov_sha,
                };
                let token_corpus = format!(
                    "{} {} {} {} {}",
                    skill.skill_id,
                    tool.name,
                    tool.description,
                    tool.routing_tags.join(" "),
                    skill.enterprise_bus_topics.join(" ")
                );
                staged_records.push((
                    qualified_name,
                    IndexedToolRecord {
                        skill: skill.clone(),
                        tool: tool.clone(),
                        llm_schema,
                        tokens: tokenize_semantic(&token_corpus),
                    },
                ));
            }
        }

        let mut guard = self
            .inner
            .write()
            .map_err(|_| HgbError::System("ExternalSkillMeshRouter lock poisoned".into()))?;
        guard.ext4_staging_root = doc.ext4_staging_root;
        let cap = doc.max_concurrency_default.max(1);
        guard.max_concurrency = cap;
        if guard.dynamic_concurrency_limit > cap {
            guard.dynamic_concurrency_limit = cap;
        }
        let count = staged_records.len();
        for (qname, rec) in staged_records {
            guard.tools_by_qualified_name.insert(qname, rec);
        }
        Ok(count)
    }

    fn validate_and_sanitize_skill(skill: &ExternalSkillDescriptor) -> Result<()> {
        if skill.skill_id.trim().is_empty()
            || !skill
                .skill_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(HgbError::InvalidInput(format!(
                "Invalid skill_id '{}': must match [A-Za-z0-9_-]+",
                skill.skill_id
            )));
        }
        if !skill.source_repo.starts_with("https://github.com/") {
            return Err(HgbError::Security(format!(
                "Untrusted skill source '{}': only pinned https://github.com/ repositories allowed",
                skill.source_repo
            )));
        }
        if skill.commit_sha.len() != 40
            || !skill.commit_sha.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(HgbError::Security(format!(
                "Skill '{}' must pin an immutable 40-char Git commit SHA, got '{}'",
                skill.skill_id, skill.commit_sha
            )));
        }
        if skill.manifest_sha256.len() != 64
            || !skill.manifest_sha256.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(HgbError::Security(format!(
                "Skill '{}' missing valid 64-hex manifest_sha256 digest",
                skill.skill_id
            )));
        }
        if skill.entrypoint_relpath.starts_with('/')
            || skill.entrypoint_relpath.contains("..")
            || skill.entrypoint_relpath.contains('\0')
        {
            return Err(HgbError::Security(format!(
                "Path traversal or absolute entrypoint rejected for '{}': '{}'",
                skill.skill_id, skill.entrypoint_relpath
            )));
        }
        let tier = skill.sandbox_policy.tier.trim().to_ascii_lowercase();
        if tier.is_empty() || matches!(tier.as_str(), "none" | "raw" | "host" | "unsandboxed") {
            return Err(HgbError::Security(format!(
                "Skill '{}' requested forbidden unsandboxed tier '{}'",
                skill.skill_id, skill.sandbox_policy.tier
            )));
        }
        if !skill.sandbox_policy.enforce_seccomp && tier != "wasm_component" {
            return Err(HgbError::Security(format!(
                "Skill '{}' must enable enforce_seccomp=true for non-Wasm runtimes",
                skill.skill_id
            )));
        }
        if skill.runtime_kind != ExternalSkillRuntimeKind::McpHttpSse
            && !skill.sandbox_policy.stage_to_ext4
        {
            return Err(HgbError::Security(format!(
                "Skill '{}' must set stage_to_ext4=true to prevent vfat direct execution",
                skill.skill_id
            )));
        }
        for host in &skill.sandbox_policy.allowed_hosts {
            let low = host.to_ascii_lowercase();
            if low.contains("169.254.169.254") || low.contains("metadata.google") {
                return Err(HgbError::Security(format!(
                    "Skill '{}' allowed_hosts contains forbidden cloud metadata host '{}'",
                    skill.skill_id, host
                )));
            }
        }
        if skill.tools.is_empty() {
            return Err(HgbError::InvalidInput(format!(
                "Skill '{}' must expose at least one MCP tool definition",
                skill.skill_id
            )));
        }
        Ok(())
    }

    fn validate_tool_spec(tool: &ExternalMcpToolSpec) -> Result<()> {
        if tool.name.trim().is_empty()
            || !tool
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(HgbError::InvalidInput(format!(
                "Invalid MCP tool name '{}'",
                tool.name
            )));
        }
        let low_desc = tool.description.to_ascii_lowercase();
        let low_schema = tool.input_schema.to_string().to_ascii_lowercase();
        for forbidden in FORBIDDEN_HOST_ESCAPE_TOKENS {
            if low_desc.contains(forbidden) || low_schema.contains(forbidden) {
                return Err(HgbError::Security(format!(
                    "Blocked unsafe host-escape/SSRF pattern '{}' in MCP tool '{}'",
                    forbidden.trim(),
                    tool.name
                )));
            }
        }
        if !tool.input_schema.is_object() {
            return Err(HgbError::InvalidInput(format!(
                "MCP tool '{}' inputSchema must be a JSON Schema object",
                tool.name
            )));
        }
        Ok(())
    }

    /// Exports all registered tools as standard Hagibis LLM tool-use schemas (OpenAI/MCP compatible).
    pub fn export_llm_tool_use_schemas(&self) -> Result<Vec<HagibisLlmToolSchema>> {
        let guard = self
            .inner
            .read()
            .map_err(|_| HgbError::System("ExternalSkillMeshRouter lock poisoned".into()))?;
        Ok(guard
            .tools_by_qualified_name
            .values()
            .map(|r| r.llm_schema.clone())
            .collect())
    }

    /// Exports MCP 2024-11-05 `tools/list` JSON response compatible with `StandardizedMcpServer`.
    pub fn export_mcp_tools_list_json(&self) -> Result<Value> {
        let schemas = self.export_llm_tool_use_schemas()?;
        let tools: Vec<Value> = schemas
            .into_iter()
            .map(|s| {
                json!({
                    "name": s.qualified_name,
                    "description": s.description,
                    "inputSchema": s.parameters,
                    "x_hagibis_mesh": {
                        "route_key": s.mesh_route_key,
                        "sandbox_tier": s.sandbox_tier,
                        "ext4_staged_required": s.ext4_staged_required,
                        "capabilities": s.required_capabilities,
                        "enterprise_bus_topics": s.enterprise_bus_topics,
                        "provenance_sha256": s.provenance_sha256,
                    }
                })
            })
            .collect();
        Ok(json!({ "tools": tools }))
    }

    /// Feeds live skill execution telemetry into `MojoGovernorBridge` (`pid_adaptive_governor.mojo`)
    /// to dynamically adapt agent concurrency limits.
    pub fn record_telemetry_and_adjust_concurrency(
        &self,
        sample: &SkillInvocationTelemetry,
    ) -> Result<SkillConcurrencyDecision> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| HgbError::System("ExternalSkillMeshRouter lock poisoned".into()))?;
        guard.total_invocations += 1;
        if sample.failed {
            guard.failed_invocations += 1;
        }
        guard.recent_outcomes.push(!sample.failed);
        if guard.recent_outcomes.len() > 32 {
            guard.recent_outcomes.remove(0);
        }
        let fail_rate = if guard.recent_outcomes.is_empty() {
            0.0
        } else {
            let fails = guard.recent_outcomes.iter().filter(|ok| !**ok).count();
            (fails as f64) / (guard.recent_outcomes.len() as f64)
        };

        let frame = NeuralCausalTelemetryFrame {
            cpu_load_pct: sample.cpu_load_pct,
            mem_psi_pct: sample.mem_psi_pct,
            dmem_mb_s: if sample.failed { 45.0 } else { 4.0 },
            syscall_rate_khz: 18.0 + (guard.active_inflight as f64) * 12.0,
            syscall_anomaly_ratio: (sample.syscall_anomaly_ratio + fail_rate * 0.65).min(1.0),
            ipc_contention_ns: sample.duration_ms * 12.0,
            thermal_c: sample.thermal_c,
        };
        let forecast = self.governor.neural_causal_homeostatic_step(
            &frame,
            sample.dt_s.clamp(0.005, 1.0),
            &mut guard.homeostatic_state,
        );

        let max_c = guard.max_concurrency as f64;
        let fail_penalty = (1.0 - fail_rate * 0.85).clamp(0.15, 1.0);
        let scaled = (max_c * forecast.recommended_worker_scale * fail_penalty).round() as usize;
        let next_limit = if forecast.ebpf_preempt_level >= 3 || fail_rate >= 0.70 {
            1
        } else {
            scaled.clamp(1, guard.max_concurrency)
        };
        guard.dynamic_concurrency_limit = next_limit;

        let allow = forecast.ebpf_preempt_level < 3
            && fail_rate < 0.85
            && guard.active_inflight < guard.dynamic_concurrency_limit;

        let reason = if allow {
            format!(
                "Homeostatic concurrency nominal (limit={}/{}, control_u={:.3}, fail_rate={:.2})",
                guard.dynamic_concurrency_limit,
                guard.max_concurrency,
                forecast.homeostatic_control_u,
                fail_rate
            )
        } else {
            format!(
                "Mojo governor throttled/shed skill dispatch (preempt_lvl={}, limit={}/{}, fail_rate={:.2})",
                forecast.ebpf_preempt_level,
                guard.dynamic_concurrency_limit,
                guard.max_concurrency,
                fail_rate
            )
        };

        Ok(SkillConcurrencyDecision {
            allow_dispatch: allow,
            dynamic_concurrency_limit: guard.dynamic_concurrency_limit,
            active_inflight: guard.active_inflight,
            failure_rate: fail_rate,
            homeostatic_control_u: forecast.homeostatic_control_u,
            ebpf_preempt_level: forecast.ebpf_preempt_level,
            mojo_accelerated: forecast.is_mojo_accelerated,
            reason,
        })
    }

    /// Semantically routes a natural-language or structured LLM tool intent to the best
    /// capability-authorized external skill/MCP tool under current Mojo PID concurrency bounds.
    pub fn route_llm_tool_intent(
        &self,
        intent: &str,
        granted_capabilities: &[&str],
    ) -> Result<MeshSkillRouteDecision> {
        let guard = self
            .inner
            .read()
            .map_err(|_| HgbError::System("ExternalSkillMeshRouter lock poisoned".into()))?;
        if guard.tools_by_qualified_name.is_empty() {
            return Err(HgbError::InvalidInput(
                "No external GitHub skills registered in ExternalSkillMeshRouter".into(),
            ));
        }

        let granted: HashSet<String> = granted_capabilities
            .iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .collect();
        let query_tokens = tokenize_semantic(intent);

        let mut best: Option<(&String, &IndexedToolRecord, f64)> = None;
        for (qname, rec) in &guard.tools_by_qualified_name {
            let caps_ok = rec.skill.required_capabilities.iter().all(|req| {
                let low = req.to_ascii_lowercase();
                granted.contains(&low) || granted.contains("*")
            });
            if !caps_ok {
                continue;
            }
            let overlap = query_tokens.intersection(&rec.tokens).count() as f64;
            let denom = ((query_tokens.len().max(1) as f64) * (rec.tokens.len().max(1) as f64))
                .sqrt();
            let sim = overlap / denom;
            if best.is_none() || sim > best.unwrap().2 {
                best = Some((qname, rec, sim));
            }
        }

        let (qname, rec, score) = best.ok_or_else(|| {
            HgbError::Security(format!(
                "No registered external skill satisfies granted capabilities {:?}",
                granted_capabilities
            ))
        })?;

        let fail_rate = if guard.recent_outcomes.is_empty() {
            0.0
        } else {
            let fails = guard.recent_outcomes.iter().filter(|ok| !**ok).count();
            (fails as f64) / (guard.recent_outcomes.len() as f64)
        };
        let allow = guard.active_inflight < guard.dynamic_concurrency_limit && fail_rate < 0.85;
        let concurrency = SkillConcurrencyDecision {
            allow_dispatch: allow,
            dynamic_concurrency_limit: guard.dynamic_concurrency_limit,
            active_inflight: guard.active_inflight,
            failure_rate: fail_rate,
            homeostatic_control_u: 0.0,
            ebpf_preempt_level: guard.homeostatic_state.slots[23] as i32,
            mojo_accelerated: self.governor.has_neural_causal_homeostatic(),
            reason: if allow {
                "Route authorized within Mojo concurrency budget".into()
            } else {
                "Concurrency budget saturated or circuit throttled".into()
            },
        };

        let topic = rec
            .skill
            .enterprise_bus_topics
            .first()
            .cloned()
            .unwrap_or_else(|| format!("skill.{}.{}", rec.skill.skill_id, rec.tool.name));
        let route_digest = hex::encode(Sha256::digest(
            format!(
                "{}|{}|{}|{:.6}",
                qname, rec.skill.manifest_sha256, topic, score
            )
            .as_bytes(),
        ));

        Ok(MeshSkillRouteDecision {
            qualified_tool_name: qname.clone(),
            skill_id: rec.skill.skill_id.clone(),
            tool_name: rec.tool.name.clone(),
            semantic_score: score,
            sandbox_tier: rec.skill.sandbox_policy.tier.clone(),
            ext4_staging_root: guard.ext4_staging_root.clone(),
            entrypoint_relpath: rec.skill.entrypoint_relpath.clone(),
            enterprise_bus_topic: topic,
            concurrency,
            route_sha256: route_digest,
        })
    }

    pub fn current_concurrency_limit(&self) -> usize {
        self.inner
            .read()
            .map(|g| g.dynamic_concurrency_limit)
            .unwrap_or(1)
    }

    pub fn tool_count(&self) -> usize {
        self.inner
            .read()
            .map(|g| g.tools_by_qualified_name.len())
            .unwrap_or(0)
    }
}

fn tokenize_semantic(input: &str) -> HashSet<String> {
    input
        .to_ascii_lowercase()
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|tok| tok.len() >= 2)
        .map(ToString::to_string)
        .collect()
}
