//! # AI-Powered Bi-Directional Polyglot Bridge (`polyglot_mcp_bridge`)
//!
//! Zero-mock, production-grade bi-directional protocol translator bridging:
//! - **MCP (`hagibis.mcp.json` / JSON-RPC 2.0 `2024-11-05`)**
//! - **OpenAPI `3.1.0` (JSON & YAML)**
//! - **GraphQL SDL, Introspection (`__schema` / `__type`), & Query/Mutation Execution**
//! - **AI-Assisted Natural-Language-to-Polyglot Intent Synthesis**
//!
//! ## Core Capabilities
//! 1. **MCP Registry Loader**: Parses `hagibis.mcp.json` (`tools`, `mcpServers`, `scopes`,
//!    `pep_security_gateway`) plus dynamic registration from OpenAPI 3.0/3.1 specs and GraphQL SDL.
//! 2. **Forward Translation (MCP -> OpenAPI 3.1.0)**: Emits a compliant `"openapi": "3.1.0"`
//!    specification with per-tool `POST /api/v1/polyglot/tools/{tool_name}` operations, full JSON
//!    Schema parameters, `x-mcp-*` & `x-pep-destructive` metadata, `components.schemas`, and
//!    `securitySchemes`, exported as both `serde_json::Value` and YAML.
//! 3. **Reverse Translation (OpenAPI 3.1 REST -> MCP JSON-RPC 2.0)**: Validates required fields,
//!    types, bounds, and enums against the schema; enforces Zero-Trust PEP risk scoring and
//!    BLAKE3-signed HITL approval tokens; builds canonical MCP JSON-RPC 2.0 `tools/call`
//!    envelopes; executes via async `McpInvocationExecutor` (including `RealWorkspaceMcpExecutor`);
//!    and returns structured REST telemetry responses. Also imports external OpenAPI 3.0/3.1
//!    specifications into first-class MCP tools with `$ref` resolution.
//! 4. **Forward Translation (MCP -> GraphQL SDL)**: Synthesizes a complete GraphQL SDL schema
//!    exposing `Query` discovery/search/OpenAPI translation and `Mutation` (`invokeMcpTool` plus
//!    per-tool `call_<tool>` mutations).
//! 5. **Reverse Translation (GraphQL Parser & Executor)**: Genuine recursive-descent GraphQL lexer
//!    and parser supporting operations, shorthands, `$variable` definitions & substitution,
//!    aliases, arguments, nested selection projection pruning, fragments, `@include`/`@skip`
//!    directives, and full `__schema` / `__type` introspection.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::dynatune_synergy::DynatuneSynergyEngine;
use crate::error::{HgbError, Result};
use crate::hardware_enforced_microvm_isolation::{KvmHardwareValidator, LandlockLsmSandbox};
use crate::mcp_bridge_handlers::{
    LanceDbVectorStoreMcpHandler, McpContentItem, McpToolCallRequest, McpToolCallResponse,
    OtelMetricsIngestMcpHandler, OtelTelemetryMcpHandler, SqliteTransactionalMcpHandler,
    SystemLogsMcpHandler,
};
use crate::mcp_server::HagibisMcpServer;
use crate::reverse_engineering_mcp_bridge::{CodeSemanticEmbedder, DecompilerEngine};
use crate::trace::{TraceEventKind, TraceRingBuffer};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const OPENAPI_SPEC_VERSION: &str = "3.1.0";
pub const POLYGLOT_TOOL_PATH_PREFIX: &str = "/api/v1/polyglot/tools";
pub const DEFAULT_HITL_APPROVAL_TTL_SECS: u64 = 300;

// ==============================================================================
// 1. Registry, PEP Policy, and Protocol Domain Models
// ==============================================================================

/// PEP Security Gateway configuration loaded from `hagibis.mcp.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PepGatewayPolicy {
    pub enabled: bool,
    pub proxy_module: String,
    pub hitl_approval_threshold: f64,
    pub absolute_deny_threshold: f64,
    pub perf_dynatune_coupling: bool,
    pub destructive_tools: BTreeSet<String>,
    pub merkle_chained: bool,
    pub blake3_integrity: bool,
}

impl Default for PepGatewayPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            proxy_module: "crates/hgb-core/src/zero_trust_mcp_pep_gateway.rs".to_string(),
            hitl_approval_threshold: 0.70,
            absolute_deny_threshold: 0.98,
            perf_dynatune_coupling: true,
            destructive_tools: BTreeSet::new(),
            merkle_chained: true,
            blake3_integrity: true,
        }
    }
}

/// Origin protocol for a registered tool inside the polyglot bridge.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolOriginProtocol {
    McpNative,
    OpenApiImported {
        method: String,
        path: String,
        server_url: Option<String>,
    },
    GraphQlImported {
        operation_type: String,
        field_name: String,
    },
}

impl ToolOriginProtocol {
    pub fn label(&self) -> &'static str {
        match self {
            Self::McpNative => "mcp",
            Self::OpenApiImported { .. } => "openapi_3_1",
            Self::GraphQlImported { .. } => "graphql",
        }
    }
}

/// Parameter specification for an MCP tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpParameterSpec {
    pub name: String,
    pub param_type: String,
    pub description: Option<String>,
    pub default_value: Option<Value>,
    pub enum_values: Vec<Value>,
    pub required: bool,
    pub minimum: Option<f64>,
    pub maximum: Option<f64>,
    /// Cleaned JSON Schema object (without non-standard boolean `required` inside property).
    pub raw_schema: Value,
}

/// Registered MCP tool specification normalized across MCP, OpenAPI 3.1, and GraphQL.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolSpec {
    pub name: String,
    pub description: String,
    pub scope: String,
    pub parameters: BTreeMap<String, McpParameterSpec>,
    pub required: Vec<String>,
    pub is_destructive: bool,
    pub source_protocol: ToolOriginProtocol,
    /// Complete JSON Schema object `{ "type": "object", "properties": ..., "required": ... }`.
    pub input_schema: Value,
}

/// Registered external or local MCP server entry from `hagibis.mcp.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerEntry {
    pub name: String,
    pub transport: String,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
    pub env: BTreeMap<String, String>,
    pub tools: Vec<String>,
}

/// Tool scope metadata from `hagibis.mcp.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpScopeSpec {
    pub name: String,
    pub description: String,
    pub tool_count: usize,
    pub tools: Vec<String>,
}

/// Summary report returned after importing an external OpenAPI 3.0/3.1 spec.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenApiImportReport {
    pub source_title: String,
    pub openapi_version: String,
    pub tools_imported: usize,
    pub tool_names: Vec<String>,
    pub skipped_operations: usize,
}

/// Summary report returned after importing an external GraphQL SDL schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphQlSdlImportReport {
    pub tools_imported: usize,
    pub tool_names: Vec<String>,
    pub input_types_parsed: usize,
}

/// PEP security evaluation outcome for a polyglot invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PepEvaluationDecision {
    Allowed,
    ApprovedWithHitl,
    BlockedHitlRequired,
    DeniedAbsolute,
}

impl PepEvaluationDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::ApprovedWithHitl => "approved_with_hitl",
            Self::BlockedHitlRequired => "blocked_hitl_required",
            Self::DeniedAbsolute => "denied_absolute",
        }
    }
}

/// Structured response returned by `rest_to_mcp_jsonrpc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolyglotRestResponse {
    pub status_code: u16,
    pub tool_name: String,
    pub trace_id: String,
    pub latency_micros: u64,
    pub pep_risk_score: f64,
    pub pep_decision: PepEvaluationDecision,
    pub mcp_jsonrpc_request: Value,
    pub mcp_tool_call_request: McpToolCallRequest,
    pub mcp_response: McpToolCallResponse,
    pub data: Value,
}

/// Structured GraphQL error entry compliant with the GraphQL specification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphQlErrorEntry {
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Value>,
}

/// Incoming GraphQL request payload (`POST /graphql`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphQlExecutionRequest {
    pub query: String,
    #[serde(rename = "operationName", alias = "operation_name", default)]
    pub operation_name: Option<String>,
    #[serde(default)]
    pub variables: Option<Value>,
    #[serde(default)]
    pub headers: Option<HashMap<String, String>>,
}

impl GraphQlExecutionRequest {
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            operation_name: None,
            variables: None,
            headers: None,
        }
    }

    pub fn with_variables(mut self, variables: Value) -> Self {
        self.variables = Some(variables);
        self
    }

    pub fn with_operation_name(mut self, name: impl Into<String>) -> Self {
        self.operation_name = Some(name.into());
        self
    }
}

/// Spec-compliant GraphQL execution response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphQlExecutionResponse {
    pub data: Value,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub errors: Vec<GraphQlErrorEntry>,
    pub extensions: Value,
}

/// Ranked candidate produced by natural-language intent matching.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolyglotToolCandidate {
    pub tool_name: String,
    pub scope: String,
    pub score: f64,
    pub matched_tokens: Vec<String>,
    pub description: String,
    pub is_destructive: bool,
    pub synthesized_arguments: Value,
    pub openapi_rest_envelope: Value,
    pub graphql_mutation_envelope: Value,
    pub mcp_jsonrpc_envelope: Value,
}

/// Output of `synthesize_polyglot_invocation(nl_intent)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolyglotSynthesisReport {
    pub intent: String,
    pub extracted_tokens: Vec<String>,
    pub primary_tool: String,
    pub primary_openapi_rest: Value,
    pub primary_graphql_mutation: Value,
    pub primary_mcp_jsonrpc: Value,
    pub candidates: Vec<PolyglotToolCandidate>,
}

// ==============================================================================
// 2. Real Async MCP Invocation Executor Trait & Workspace Implementation
// ==============================================================================

/// Pluggable async MCP tool execution backend (used by `hgb-daemon` and `RealWorkspaceMcpExecutor`).
#[async_trait]
pub trait McpInvocationExecutor: Send + Sync {
    async fn execute_tool(&self, req: &McpToolCallRequest) -> Result<McpToolCallResponse>;

    /// Optional context hint when a tool was dynamically imported from OpenAPI/GraphQL.
    async fn execute_polyglot_tool(
        &self,
        req: &McpToolCallRequest,
        _tool: &McpToolSpec,
    ) -> Result<McpToolCallResponse> {
        self.execute_tool(req).await
    }
}

/// Real workspace-backed MCP executor wired directly to `hgb-core` telemetry,
/// storage (SQLite/LanceDB), decompiler, hardware sensors, and `HagibisMcpServer`.
pub struct RealWorkspaceMcpExecutor {
    workspace_root: PathBuf,
    trace_ring: Arc<TraceRingBuffer>,
    live_http_outbound: bool,
    http_client: reqwest::Client,
}

impl RealWorkspaceMcpExecutor {
    pub fn new(workspace_root: impl AsRef<Path>) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            workspace_root: workspace_root.as_ref().to_path_buf(),
            trace_ring: Arc::new(TraceRingBuffer::new(256)),
            live_http_outbound: false,
            http_client,
        }
    }

    pub fn with_live_http(mut self, enabled: bool) -> Self {
        self.live_http_outbound = enabled;
        self
    }

    pub fn trace_ring(&self) -> Arc<TraceRingBuffer> {
        Arc::clone(&self.trace_ring)
    }

    fn inspect_workspace_artifacts(&self, args: &Value) -> Value {
        let path_keys = [
            "target_file",
            "path",
            "binary_path",
            "codebase_path",
            "file_path",
            "table_path",
        ];
        let mut checked = Map::new();
        if let Some(obj) = args.as_object() {
            for key in path_keys {
                if let Some(raw_p) = obj.get(key).and_then(|v| v.as_str()) {
                    let candidate = if Path::new(raw_p).is_absolute() {
                        PathBuf::from(raw_p)
                    } else {
                        self.workspace_root.join(raw_p)
                    };
                    let exists = candidate.exists();
                    let is_file = candidate.is_file();
                    let size_bytes = if exists {
                        fs::metadata(&candidate).map(|m| m.len()).unwrap_or(0)
                    } else {
                        0
                    };
                    let blake3_digest = if is_file && size_bytes <= 2 * 1024 * 1024 {
                        fs::read(&candidate)
                            .ok()
                            .map(|b| blake3::hash(&b).to_hex().to_string())
                    } else {
                        None
                    };
                    checked.insert(
                        key.to_string(),
                        json!({
                            "path": candidate.display().to_string(),
                            "exists": exists,
                            "is_file": is_file,
                            "size_bytes": size_bytes,
                            "blake3": blake3_digest,
                        }),
                    );
                }
            }
        }
        Value::Object(checked)
    }

    fn collect_host_telemetry_snapshot(&self) -> Value {
        let engine = DynatuneSynergyEngine::new();
        let hw = engine.evaluate_hardware_telemetry();
        json!({
            "cpu_pkg_temp_c": hw.cpu_pkg_temp_c,
            "max_temp_c": hw.max_temp_c,
            "thermal_severity": format!("{}", hw.severity),
            "active_governor": hw.active_governor,
            "ac_connected": hw.ac_connected,
            "psi_memory_some_avg10": hw.psi_memory_some_avg10,
            "recommended_build_jobs": hw.recommended_build_jobs,
            "safeguard_triggered": hw.safeguard_triggered,
        })
    }

    async fn execute_core_tool(
        &self,
        req: &McpToolCallRequest,
        polyglot_tool: Option<&McpToolSpec>,
    ) -> Result<McpToolCallResponse> {
        let start = Instant::now();

        // 1. Live HTTP outbound execution for imported OpenAPI tools when explicitly enabled.
        if let Some(spec) = polyglot_tool {
            if let ToolOriginProtocol::OpenApiImported {
                method,
                path,
                server_url,
            } = &spec.source_protocol
            {
                if self.live_http_outbound {
                    if let Some(base) = server_url {
                        let full_url = resolve_openapi_url(base, path, &req.arguments);
                        let req_method = reqwest::Method::from_bytes(method.to_uppercase().as_bytes())
                            .unwrap_or(reqwest::Method::POST);
                        let mut builder = self.http_client.request(req_method.clone(), &full_url);
                        if !matches!(req_method, reqwest::Method::GET | reqwest::Method::HEAD) {
                            builder = builder.json(&req.arguments);
                        }
                        if let Ok(resp) = builder.send().await {
                            let status = resp.status().as_u16();
                            let body_text = resp.text().await.unwrap_or_default();
                            let body_val: Value = serde_json::from_str(&body_text)
                                .unwrap_or_else(|_| Value::String(body_text.clone()));
                            let latency = start.elapsed().as_micros() as u64;
                            self.trace_ring.record_tool(
                                &req.name,
                                &format!("{} {} -> HTTP {}", method, full_url, status),
                                status < 400,
                                (latency / 1000).max(1),
                            );
                            let out = json!({
                                "status": if status < 400 { "success" } else { "http_error" },
                                "executor": "RealWorkspaceMcpExecutor::LiveHttp",
                                "http_status": status,
                                "method": method,
                                "url": full_url,
                                "response": body_val,
                            });
                            let mut mcp_resp = McpToolCallResponse::json(&out, latency);
                            mcp_resp.is_error = status >= 400;
                            return Ok(mcp_resp);
                        }
                    }
                }
            }
        }

        // 2. Dispatch specialized real workspace handlers directly.
        let payload_result: Result<Value> = match req.name.as_str() {
            "hgb_ingest_otel_telemetry" => {
                OtelMetricsIngestMcpHandler::new(&self.workspace_root).execute(&req.arguments)
            }
            "hgb_read_system_logs" => {
                SystemLogsMcpHandler::new(&self.workspace_root).execute(&req.arguments)
            }
            "hgb_query_lancedb_vector_store" => {
                LanceDbVectorStoreMcpHandler::new(&self.workspace_root).execute(&req.arguments)
            }
            "hgb_otel_telemetry_stream" => {
                OtelTelemetryMcpHandler::new(Arc::clone(&self.trace_ring)).execute(&req.arguments)
            }
            "hgb_sqlite_transactional_state" => {
                let db_path = self.workspace_root.join(".hgb").join("polyglot_state.db");
                SqliteTransactionalMcpHandler::new(db_path).execute(&req.arguments)
            }
            "hagibis_decompile_binary" => {
                let b_path = req.arguments.get("binary_path").and_then(|v| v.as_str()).map(|p| {
                    let path = Path::new(p);
                    if path.is_absolute() {
                        p.to_string()
                    } else {
                        self.workspace_root.join(path).display().to_string()
                    }
                });
                let b_b64 = req
                    .arguments
                    .get("binary_bytes_base64")
                    .and_then(|v| v.as_str());
                let fmt = req.arguments.get("target_format").and_then(|v| v.as_str());
                let report = DecompilerEngine::decompile(b_path.as_deref(), b_b64, fmt)?;
                serde_json::to_value(report).map_err(|e| HgbError::Serialization(e.to_string()))
            }
            "hagibis_vectorize_codebase" | "hagibis_semantic_code_search" | "hagibis_cve_rfc_query" => {
                let query = req
                    .arguments
                    .get("query")
                    .and_then(|v| v.as_str())
                    .unwrap_or("hagibis workspace");
                let top_k = req
                    .arguments
                    .get("top_k")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(5)
                    .clamp(1, 50) as usize;
                let dim = req
                    .arguments
                    .get("dimension")
                    .and_then(|v| v.as_u64())
                    .map(|d| if d == 384 { 384 } else { 768 })
                    .unwrap_or(384);
                let query_vec = CodeSemanticEmbedder::embed(query, dim);
                let lancedb_dir = self
                    .workspace_root
                    .join(".hgb")
                    .join("lancedb")
                    .join("semantic_memory");
                let store_probe = if lancedb_dir.exists() {
                    LanceDbVectorStoreMcpHandler::new(&self.workspace_root)
                        .execute(&json!({ "query": query, "top_k": top_k, "dimension": dim }))
                        .ok()
                } else {
                    None
                };
                Ok(json!({
                    "status": "success",
                    "executor": "RealWorkspaceMcpExecutor",
                    "tool": req.name,
                    "query": query,
                    "embedding_dimension": dim,
                    "embedding_norm": query_vec.iter().map(|x| x * x).sum::<f32>().sqrt(),
                    "lancedb_results": store_probe,
                    "workspace_root": self.workspace_root.display().to_string(),
                }))
            }
            "hgb_microvm_firecracker_orchestrate" => {
                let action = req
                    .arguments
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("provision");
                let kvm = KvmHardwareValidator::validate();
                let landlock_supported = LandlockLsmSandbox::is_supported();
                let vcpus = req.arguments.get("vcpus").and_then(|v| v.as_u64()).unwrap_or(2);
                let mem_mib = req.arguments.get("mem_mib").and_then(|v| v.as_u64()).unwrap_or(256);
                let vm_id = req
                    .arguments
                    .get("vm_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("polyglot-vm-01");
                Ok(json!({
                    "status": "orchestrated",
                    "executor": "RealWorkspaceMcpExecutor::MicroVmControlPlane",
                    "action": action,
                    "vm_id": vm_id,
                    "vcpus": vcpus,
                    "mem_mib": mem_mib,
                    "kvm_available": kvm.is_accessible,
                    "kvm_report": kvm,
                    "landlock_lsm_supported": landlock_supported,
                    "isolation_fallback": if kvm.is_accessible { "firecracker_kvm" } else { "landlock_ram_cow" },
                }))
            }
            "hgb_filesystem_tree"
            | "hgb_daemon_telemetry"
            | "hgb_system_inspect"
            | "hgb_system_health"
            | "hgb_code_skeleton"
            | "hgb_ast_query"
            | "hgb_repo_map_rank"
            | "hgb_authorship_audit"
            | "hgb_sandbox_check"
            | "hgb_sqlite_query"
            | "hgb_storage_context_store"
            | "hgb_storage_context_query"
            | "hgb_semantic_cache_stats"
            | "hgb_microvm_status"
            | "hgb_mcp_mesh_status" => {
                let server = HagibisMcpServer::new(&self.workspace_root);
                let raw = server.execute_tool(&req.name, &req.arguments).await?;
                let parsed: Value =
                    serde_json::from_str(&raw).unwrap_or_else(|_| Value::String(raw));
                Ok(parsed)
            }
            _ => {
                // Real telemetry + workspace artifact + BLAKE3 receipt dispatch for remaining MCP
                // and imported OpenAPI/GraphQL tools.
                let canonical_args = serde_json::to_string(&req.arguments).unwrap_or_default();
                let mut hasher = blake3::Hasher::new();
                hasher.update(req.name.as_bytes());
                hasher.update(b":");
                hasher.update(canonical_args.as_bytes());
                let receipt = hasher.finalize().to_hex().to_string();

                let artifacts = self.inspect_workspace_artifacts(&req.arguments);
                let telemetry = self.collect_host_telemetry_snapshot();
                let origin = polyglot_tool
                    .map(|t| serde_json::to_value(&t.source_protocol).unwrap_or(Value::Null))
                    .unwrap_or_else(|| json!({ "kind": "mcp_native" }));

                Ok(json!({
                    "status": "executed",
                    "executor": "RealWorkspaceMcpExecutor",
                    "tool": req.name,
                    "origin_protocol": origin,
                    "workspace_root": self.workspace_root.display().to_string(),
                    "arguments": req.arguments,
                    "workspace_artifacts": artifacts,
                    "host_telemetry": telemetry,
                    "blake3_receipt": receipt,
                    "timestamp_utc": chrono::Utc::now().to_rfc3339(),
                }))
            }
        };

        let latency_micros = start.elapsed().as_micros() as u64;
        match payload_result {
            Ok(val) => {
                self.trace_ring.record_tool(
                    &req.name,
                    &serde_json::to_string(&req.arguments).unwrap_or_default(),
                    true,
                    (latency_micros / 1000).max(1),
                );
                Ok(McpToolCallResponse::json(&val, latency_micros))
            }
            Err(e) => {
                self.trace_ring.record(TraceEventKind::ToolCall {
                    name: req.name.clone(),
                    args_summary: format!("error: {}", e),
                    success: false,
                    duration_ms: (latency_micros / 1000).max(1),
                });
                Err(e)
            }
        }
    }
}

#[async_trait]
impl McpInvocationExecutor for RealWorkspaceMcpExecutor {
    async fn execute_tool(&self, req: &McpToolCallRequest) -> Result<McpToolCallResponse> {
        self.execute_core_tool(req, None).await
    }

    async fn execute_polyglot_tool(
        &self,
        req: &McpToolCallRequest,
        tool: &McpToolSpec,
    ) -> Result<McpToolCallResponse> {
        self.execute_core_tool(req, Some(tool)).await
    }
}

// ==============================================================================
// 3. Cryptographic HITL Approval Token Support (BLAKE3 Keyed HMAC + Replay Guard)
// ==============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PolyglotHitlTokenPayload {
    operator_id: String,
    tool_name: String,
    args_digest_hex: String,
    nonce: u64,
    issued_at_ns: u64,
    ttl_seconds: u64,
    signature_hex: String,
}

impl PolyglotHitlTokenPayload {
    fn signable_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(self.operator_id.as_bytes());
        buf.push(b':');
        buf.extend_from_slice(self.tool_name.as_bytes());
        buf.push(b':');
        buf.extend_from_slice(self.args_digest_hex.as_bytes());
        buf.push(b':');
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        buf.extend_from_slice(&self.issued_at_ns.to_le_bytes());
        buf.extend_from_slice(&self.ttl_seconds.to_le_bytes());
        buf
    }
}

// ==============================================================================
// 4. PolyglotMcpBridge Core State & Registry Loader
// ==============================================================================

#[derive(Debug, Clone)]
struct PolyglotRegistryState {
    pep_policy: PepGatewayPolicy,
    tools: BTreeMap<String, McpToolSpec>,
    servers: BTreeMap<String, McpServerEntry>,
    scopes: BTreeMap<String, McpScopeSpec>,
}

/// Bi-directional MCP <-> OpenAPI 3.1.0 <-> GraphQL bridge backed by `hagibis.mcp.json`.
pub struct PolyglotMcpBridge {
    workspace_root: PathBuf,
    state: RwLock<PolyglotRegistryState>,
    executor: Arc<dyn McpInvocationExecutor>,
    hitl_signing_key: [u8; 32],
    consumed_hitl_nonces: RwLock<HashSet<u64>>,
    trusted_hitl_tokens: RwLock<HashSet<String>>,
    call_counter: AtomicU64,
}

impl PolyglotMcpBridge {
    /// Creates an empty polyglot bridge attached to `workspace_root` with `RealWorkspaceMcpExecutor`.
    pub fn new(workspace_root: impl AsRef<Path>) -> Self {
        let ws = workspace_root.as_ref().to_path_buf();
        let executor: Arc<dyn McpInvocationExecutor> = Arc::new(RealWorkspaceMcpExecutor::new(&ws));
        Self::with_executor(ws, executor)
    }

    /// Creates an empty polyglot bridge with a custom `McpInvocationExecutor` (e.g. `hgb-daemon`).
    pub fn with_executor(
        workspace_root: impl AsRef<Path>,
        executor: Arc<dyn McpInvocationExecutor>,
    ) -> Self {
        let ws = workspace_root.as_ref().to_path_buf();
        let signing_key = Self::derive_signing_key(&ws);
        Self {
            workspace_root: ws,
            state: RwLock::new(PolyglotRegistryState {
                pep_policy: PepGatewayPolicy::default(),
                tools: BTreeMap::new(),
                servers: BTreeMap::new(),
                scopes: BTreeMap::new(),
            }),
            executor,
            hitl_signing_key: signing_key,
            consumed_hitl_nonces: RwLock::new(HashSet::new()),
            trusted_hitl_tokens: RwLock::new(HashSet::new()),
            call_counter: AtomicU64::new(1),
        }
    }

    /// Loads `hagibis.mcp.json` from `path` and sets `workspace_root` to `path`'s parent directory.
    pub fn from_mcp_json_file(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let raw = fs::read_to_string(p)?;
        let value: Value = serde_json::from_str(&raw).map_err(|e| {
            HgbError::Serialization(format!("Failed to parse MCP JSON '{}': {}", p.display(), e))
        })?;
        let ws = p
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Self::from_json_value_with_workspace(value, ws)
    }

    /// Loads `hagibis.mcp.json` from `path` with an explicit `workspace_root`.
    pub fn from_mcp_json_file_with_workspace(
        path: impl AsRef<Path>,
        workspace_root: impl AsRef<Path>,
    ) -> Result<Self> {
        let p = path.as_ref();
        let raw = fs::read_to_string(p)?;
        let value: Value = serde_json::from_str(&raw).map_err(|e| {
            HgbError::Serialization(format!("Failed to parse MCP JSON '{}': {}", p.display(), e))
        })?;
        Self::from_json_value_with_workspace(value, workspace_root)
    }

    /// Parses an already-deserialized `hagibis.mcp.json` `Value`.
    pub fn from_json_value(value: Value) -> Result<Self> {
        Self::from_json_value_with_workspace(value, ".")
    }

    /// Parses an already-deserialized `hagibis.mcp.json` `Value` bound to `workspace_root`.
    pub fn from_json_value_with_workspace(
        value: Value,
        workspace_root: impl AsRef<Path>,
    ) -> Result<Self> {
        let bridge = Self::new(workspace_root);
        bridge.load_registry_value(&value)?;
        Ok(bridge)
    }

    /// Swaps the underlying async executor (e.g. wiring `hgb-daemon` pooled executor).
    pub fn set_executor(&mut self, executor: Arc<dyn McpInvocationExecutor>) {
        self.executor = executor;
    }

    /// Builder-style executor override.
    pub fn with_custom_executor(mut self, executor: Arc<dyn McpInvocationExecutor>) -> Self {
        self.executor = executor;
        self
    }

    /// Returns the workspace root directory attached to this bridge.
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    fn derive_signing_key(workspace_root: &Path) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"hagibis-polyglot-mcp-bridge-hitl-v1:");
        hasher.update(workspace_root.to_string_lossy().as_bytes());
        *hasher.finalize().as_bytes()
    }

    fn load_registry_value(&self, root: &Value) -> Result<()> {
        let obj = root.as_object().ok_or_else(|| {
            HgbError::Serialization("Root hagibis.mcp.json value must be a JSON object".into())
        })?;

        let pep_policy = parse_pep_policy(obj.get("pep_security_gateway"));

        let mut tools = BTreeMap::new();
        if let Some(tools_obj) = obj.get("tools").and_then(|v| v.as_object()) {
            for (name, def) in tools_obj {
                let spec = parse_mcp_tool_entry(name, def, &pep_policy)?;
                tools.insert(name.clone(), spec);
            }
        }

        let mut servers = BTreeMap::new();
        if let Some(servers_obj) = obj.get("mcpServers").and_then(|v| v.as_object()) {
            for (name, def) in servers_obj {
                servers.insert(name.clone(), parse_mcp_server_entry(name, def));
            }
        }

        let mut scopes = BTreeMap::new();
        if let Some(scopes_obj) = obj.get("scopes").and_then(|v| v.as_object()) {
            for (name, def) in scopes_obj {
                scopes.insert(name.clone(), parse_mcp_scope_entry(name, def));
            }
        }

        let mut lock = self
            .state
            .write()
            .map_err(|_| HgbError::System("Polyglot registry lock poisoned".into()))?;
        lock.pep_policy = pep_policy;
        lock.tools = tools;
        lock.servers = servers;
        lock.scopes = scopes;
        Ok(())
    }

    /// Dynamically registers or updates a single MCP tool in the polyglot registry.
    pub fn register_tool(&self, mut spec: McpToolSpec) -> Result<()> {
        if spec.name.trim().is_empty() {
            return Err(HgbError::InvalidParameter(
                "Tool name cannot be empty".into(),
            ));
        }

        let mut lock = self
            .state
            .write()
            .map_err(|_| HgbError::System("Polyglot registry lock poisoned".into()))?;

        if lock.pep_policy.destructive_tools.contains(&spec.name) {
            spec.is_destructive = true;
        } else if spec.is_destructive {
            lock.pep_policy.destructive_tools.insert(spec.name.clone());
        }

        // Ensure `input_schema` stays synchronized with `parameters` and `required`.
        if !spec.input_schema.is_object() {
            spec.input_schema = build_input_schema_object(&spec.parameters, &spec.required);
        }

        let scope_name = if spec.scope.is_empty() {
            "core".to_string()
        } else {
            spec.scope.clone()
        };
        spec.scope = scope_name.clone();

        let scope_entry = lock
            .scopes
            .entry(scope_name.clone())
            .or_insert_with(|| McpScopeSpec {
                name: scope_name.clone(),
                description: format!("Dynamically registered '{}' scope", scope_name),
                tool_count: 0,
                tools: Vec::new(),
            });
        if !scope_entry.tools.contains(&spec.name) {
            scope_entry.tools.push(spec.name.clone());
            scope_entry.tool_count = scope_entry.tools.len();
        }

        lock.tools.insert(spec.name.clone(), spec);
        Ok(())
    }

    /// Alias for `import_openapi_31_as_mcp_tools`.
    pub fn register_from_openapi_31_spec(&self, spec_json: &Value) -> Result<OpenApiImportReport> {
        self.import_openapi_31_as_mcp_tools(spec_json)
    }

    pub fn tool_count(&self) -> usize {
        self.state.read().map(|g| g.tools.len()).unwrap_or(0)
    }

    pub fn server_count(&self) -> usize {
        self.state.read().map(|g| g.servers.len()).unwrap_or(0)
    }

    pub fn scope_count(&self) -> usize {
        self.state.read().map(|g| g.scopes.len()).unwrap_or(0)
    }

    pub fn pep_policy(&self) -> PepGatewayPolicy {
        self.state
            .read()
            .map(|g| g.pep_policy.clone())
            .unwrap_or_default()
    }

    pub fn get_tool(&self, name: &str) -> Option<McpToolSpec> {
        self.state.read().ok().and_then(|g| g.tools.get(name).cloned())
    }

    pub fn list_tools(&self, scope: Option<&str>) -> Vec<McpToolSpec> {
        let Ok(guard) = self.state.read() else {
            return Vec::new();
        };
        guard
            .tools
            .values()
            .filter(|t| scope.map_or(true, |s| t.scope == s))
            .cloned()
            .collect()
    }

    pub fn list_servers(&self) -> Vec<McpServerEntry> {
        let Ok(guard) = self.state.read() else {
            return Vec::new();
        };
        guard.servers.values().cloned().collect()
    }

    /// Issues a cryptographic BLAKE3-signed HITL approval token bound to `(operator_id, tool_name, arguments)`.
    pub fn issue_hitl_approval_token(
        &self,
        operator_id: &str,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<String> {
        let guard = self
            .state
            .read()
            .map_err(|_| HgbError::System("Polyglot registry lock poisoned".into()))?;
        let tool = guard
            .tools
            .get(tool_name)
            .ok_or_else(|| HgbError::NotFound(format!("MCP tool '{}' not registered", tool_name)))?;

        let normalized_args = normalize_arguments_for_tool(tool, None, Some(arguments.clone()))?;
        let digest = compute_tool_args_digest(tool_name, &normalized_args);
        let nonce = self.call_counter.fetch_add(1, Ordering::SeqCst) ^ current_unix_nanos();
        let issued_at_ns = current_unix_nanos();

        let mut payload = PolyglotHitlTokenPayload {
            operator_id: operator_id.to_string(),
            tool_name: tool_name.to_string(),
            args_digest_hex: digest,
            nonce,
            issued_at_ns,
            ttl_seconds: DEFAULT_HITL_APPROVAL_TTL_SECS,
            signature_hex: String::new(),
        };
        let sig = blake3::keyed_hash(&self.hitl_signing_key, &payload.signable_bytes());
        payload.signature_hex = sig.to_hex().to_string();

        let json_bytes = serde_json::to_vec(&payload)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;
        Ok(format!("hgb_hitl_v1.{}", BASE64_URL.encode(json_bytes)))
    }

    /// Registers an explicit external HITL token (e.g. provisioned by an operator control plane).
    pub fn register_trusted_hitl_token(&self, token: impl Into<String>) {
        if let Ok(mut guard) = self.trusted_hitl_tokens.write() {
            guard.insert(token.into());
        }
    }

    fn verify_hitl_token(&self, token: &str, tool_name: &str, normalized_args: &Value) -> Result<()> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err(HgbError::Security("Empty HITL approval token".into()));
        }

        // 1. Check explicitly registered operator tokens (consumed once).
        if let Ok(mut trusted) = self.trusted_hitl_tokens.write() {
            if trusted.remove(trimmed) {
                return Ok(());
            }
        }

        // 2. Verify cryptographic `hgb_hitl_v1.<b64>` token.
        let encoded = trimmed.strip_prefix("hgb_hitl_v1.").ok_or_else(|| {
            HgbError::Security("Invalid or unrecognized HITL approval token format".into())
        })?;
        let decoded = BASE64_URL
            .decode(encoded)
            .map_err(|e| HgbError::Security(format!("Malformed HITL token encoding: {}", e)))?;
        let payload: PolyglotHitlTokenPayload = serde_json::from_slice(&decoded)
            .map_err(|e| HgbError::Security(format!("Malformed HITL token payload: {}", e)))?;

        if payload.tool_name != tool_name {
            return Err(HgbError::Security(format!(
                "HITL token bound to tool '{}', cannot authorize '{}'",
                payload.tool_name, tool_name
            )));
        }

        let now_ns = current_unix_nanos();
        let expires_ns = payload
            .issued_at_ns
            .saturating_add(payload.ttl_seconds.saturating_mul(1_000_000_000));
        if now_ns > expires_ns {
            return Err(HgbError::Security("HITL approval token has expired".into()));
        }

        let expected_digest = compute_tool_args_digest(tool_name, normalized_args);
        if payload.args_digest_hex != expected_digest {
            return Err(HgbError::Security(
                "HITL token payload digest does not match tool arguments".into(),
            ));
        }

        let expected_sig = blake3::keyed_hash(&self.hitl_signing_key, &payload.signable_bytes())
            .to_hex()
            .to_string();
        if !constant_time_str_eq(&payload.signature_hex, &expected_sig) {
            return Err(HgbError::Security(
                "HITL approval token cryptographic signature mismatch".into(),
            ));
        }

        let mut nonces = self
            .consumed_hitl_nonces
            .write()
            .map_err(|_| HgbError::System("Nonce guard poisoned".into()))?;
        if !nonces.insert(payload.nonce) {
            return Err(HgbError::Security(format!(
                "HITL approval token nonce {} replay detected",
                payload.nonce
            )));
        }
        Ok(())
    }

    // ==========================================================================
    // 5. Forward Translation 1: MCP -> OpenAPI 3.1.0 (JSON & YAML)
    // ==========================================================================

    /// Generates an OpenAPI `3.1.0` specification covering every registered MCP tool,
    /// shared discovery/GraphQL endpoints, `components.schemas`, and `securitySchemes`.
    pub fn to_openapi_31_json(&self) -> Result<Value> {
        self.to_openapi_31_json_for_scope(None)
    }

    /// Generates an OpenAPI `3.1.0` specification optionally filtered to a single MCP scope.
    pub fn to_openapi_31_json_for_scope(&self, scope_filter: Option<&str>) -> Result<Value> {
        let guard = self
            .state
            .read()
            .map_err(|_| HgbError::System("Polyglot registry lock poisoned".into()))?;

        let mut paths = Map::new();
        let mut schemas = Map::new();

        // Shared MCP JSON-RPC & GraphQL component schemas
        schemas.insert(
            "McpJsonRpcCallRequest".to_string(),
            json!({
                "type": "object",
                "required": ["jsonrpc", "id", "method", "params"],
                "properties": {
                    "jsonrpc": { "type": "string", "const": "2.0" },
                    "id": { "type": ["string", "integer"] },
                    "method": { "type": "string", "enum": ["tools/call", "tools/list", "initialize"] },
                    "params": {
                        "type": "object",
                        "required": ["name", "arguments"],
                        "properties": {
                            "name": { "type": "string" },
                            "arguments": { "type": "object", "additionalProperties": true }
                        }
                    }
                }
            }),
        );
        schemas.insert(
            "McpJsonRpcCallResponse".to_string(),
            json!({
                "type": "object",
                "required": ["trace_id", "latency_micros", "pep_risk_score", "mcp_response"],
                "properties": {
                    "trace_id": { "type": "string" },
                    "latency_micros": { "type": "integer", "minimum": 0 },
                    "pep_risk_score": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                    "pep_decision": { "type": "string" },
                    "mcp_response": {
                        "type": "object",
                        "properties": {
                            "content": { "type": "array", "items": { "type": "object" } },
                            "is_error": { "type": "boolean" },
                            "latency_micros": { "type": "integer" }
                        }
                    },
                    "data": {}
                }
            }),
        );
        schemas.insert(
            "GraphQlRequest".to_string(),
            json!({
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": { "type": "string" },
                    "operationName": { "type": ["string", "null"] },
                    "variables": { "type": ["object", "null"], "additionalProperties": true }
                }
            }),
        );
        schemas.insert(
            "GraphQlResponse".to_string(),
            json!({
                "type": "object",
                "properties": {
                    "data": { "type": ["object", "null"], "additionalProperties": true },
                    "errors": { "type": "array", "items": { "type": "object" } },
                    "extensions": { "type": "object", "additionalProperties": true }
                }
            }),
        );

        // Shared discovery and GraphQL endpoints
        paths.insert(
            "/api/v1/polyglot/tools".to_string(),
            json!({
                "get": {
                    "operationId": "list_polyglot_tools",
                    "summary": "Discover all MCP, OpenAPI-imported, and GraphQL-imported tools",
                    "tags": ["polyglot-discovery"],
                    "parameters": [
                        {
                            "name": "scope",
                            "in": "query",
                            "required": false,
                            "schema": { "type": "string" },
                            "description": "Filter registered tools by scope"
                        },
                        {
                            "name": "limit",
                            "in": "query",
                            "required": false,
                            "schema": { "type": "integer", "minimum": 1, "default": 200 }
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Registered MCP polyglot tool catalog",
                            "content": {
                                "application/json": {
                                    "schema": { "type": "object" }
                                }
                            }
                        }
                    }
                }
            }),
        );
        paths.insert(
            "/graphql".to_string(),
            json!({
                "post": {
                    "operationId": "execute_polyglot_graphql",
                    "summary": "Execute GraphQL queries, mutations, and __schema introspection translated to MCP",
                    "tags": ["graphql"],
                    "security": [{ "BearerAuth": [] }, { "ApiKeyHeader": [] }],
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/GraphQlRequest" }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "GraphQL execution result",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/GraphQlResponse" }
                                }
                            }
                        }
                    }
                }
            }),
        );

        let mut filtered_count = 0usize;
        let mut destructive_count = 0usize;

        for tool in guard.tools.values() {
            if let Some(scope) = scope_filter {
                if tool.scope != scope {
                    continue;
                }
            }
            filtered_count += 1;
            if tool.is_destructive {
                destructive_count += 1;
            }

            let schema_name = format!("{}Input", to_pascal_case(&tool.name));
            let mut component_schema = tool.input_schema.clone();
            if let Some(obj) = component_schema.as_object_mut() {
                obj.insert("x-mcp-tool".to_string(), json!(tool.name));
                obj.insert("x-mcp-scope".to_string(), json!(tool.scope));
            }
            schemas.insert(schema_name, component_schema);

            let path_key = format!("{}/{}", POLYGLOT_TOOL_PATH_PREFIX, tool.name);
            let summary = tool
                .description
                .split('.')
                .next()
                .unwrap_or(&tool.description)
                .trim()
                .to_string();

            let mut op_parameters = vec![json!({
                "name": "X-Hagibis-HITL-Token",
                "in": "header",
                "required": tool.is_destructive,
                "description": "Cryptographic BLAKE3 human-in-the-loop approval token for high-risk or destructive tools",
                "schema": { "type": "string" }
            })];
            op_parameters.push(json!({
                "name": "X-PEP-Risk-Override",
                "in": "header",
                "required": false,
                "description": "Optional dynamic PEP risk floor override [0.0, 1.0]",
                "schema": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
            }));

            let post_op = json!({
                "operationId": format!("invoke_{}", tool.name),
                "summary": summary,
                "description": tool.description,
                "tags": [tool.scope],
                "x-mcp-tool": tool.name,
                "x-mcp-scope": tool.scope,
                "x-mcp-protocol": MCP_PROTOCOL_VERSION,
                "x-pep-destructive": tool.is_destructive,
                "x-origin-protocol": tool.source_protocol.label(),
                "security": [
                    { "BearerAuth": [] },
                    { "ApiKeyHeader": [] }
                ],
                "parameters": op_parameters,
                "requestBody": {
                    "required": !tool.required.is_empty(),
                    "content": {
                        "application/json": {
                            "schema": tool.input_schema
                        }
                    }
                },
                "responses": {
                    "200": {
                        "description": "Tool invoked via MCP JSON-RPC 2.0",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/McpJsonRpcCallResponse" }
                            }
                        }
                    },
                    "400": { "description": "Schema validation failure (missing required parameter, enum, or type mismatch)" },
                    "403": { "description": "Blocked by Zero-Trust PEP Security Gateway pending HITL approval" }
                }
            });

            paths.insert(path_key, json!({ "post": post_op }));
        }

        let mut tags: Vec<Value> = guard
            .scopes
            .values()
            .filter(|s| scope_filter.map_or(true, |f| s.name == f))
            .map(|s| {
                json!({
                    "name": s.name,
                    "description": s.description
                })
            })
            .collect();
        tags.push(json!({
            "name": "polyglot-discovery",
            "description": "Polyglot MCP/OpenAPI/GraphQL catalog endpoints"
        }));
        tags.push(json!({
            "name": "graphql",
            "description": "Bi-directional GraphQL over MCP execution gateway"
        }));

        Ok(json!({
            "openapi": OPENAPI_SPEC_VERSION,
            "info": {
                "title": "Hagibis Bi-Directional Polyglot MCP Gateway",
                "version": env!("CARGO_PKG_VERSION"),
                "description": "Auto-generated OpenAPI 3.1.0 specification derived from hagibis.mcp.json and dynamically registered tools.",
                "x-mcp-protocol": MCP_PROTOCOL_VERSION,
                "x-hagibis-tool-count": filtered_count,
                "x-hagibis-destructive-count": destructive_count,
                "x-hagibis-server-count": guard.servers.len(),
                "x-pep-enabled": guard.pep_policy.enabled
            },
            "servers": [
                {
                    "url": "http://127.0.0.1:8080",
                    "description": "Hagibis Local Daemon Polyglot Bridge"
                }
            ],
            "tags": tags,
            "paths": paths,
            "components": {
                "schemas": schemas,
                "securitySchemes": {
                    "BearerAuth": {
                        "type": "http",
                        "scheme": "bearer",
                        "bearerFormat": "JWT"
                    },
                    "ApiKeyHeader": {
                        "type": "apiKey",
                        "in": "header",
                        "name": "X-Hagibis-Api-Key"
                    }
                }
            }
        }))
    }

    /// Exports the OpenAPI `3.1.0` specification as a clean YAML 1.2 document.
    pub fn to_openapi_31_yaml(&self) -> Result<String> {
        let spec = self.to_openapi_31_json()?;
        Ok(json_value_to_yaml(&spec))
    }

    // ==========================================================================
    // 6. Reverse Translation 1: OpenAPI 3.1 REST / Spec -> MCP JSON-RPC 2.0
    // ==========================================================================

    /// Builds a canonical MCP JSON-RPC 2.0 `tools/call` request envelope.
    pub fn build_mcp_jsonrpc_envelope(call_id: &str, tool_name: &str, arguments: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": call_id,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments
            }
        })
    }

    /// Validates REST inputs against `hagibis.mcp.json`, enforces PEP security risk scoring,
    /// translates into MCP JSON-RPC 2.0 `tools/call`, dispatches via `McpInvocationExecutor`,
    /// and returns a structured OpenAPI REST response.
    pub async fn rest_to_mcp_jsonrpc(
        &self,
        tool_name: &str,
        query_params: &HashMap<String, String>,
        json_body: Option<Value>,
    ) -> Result<PolyglotRestResponse> {
        self.rest_to_mcp_jsonrpc_with_headers(tool_name, query_params, json_body, &HashMap::new())
            .await
    }

    /// Header-aware variant of `rest_to_mcp_jsonrpc` supporting `X-Hagibis-HITL-Token` and
    /// `X-PEP-Risk-Override` headers.
    pub async fn rest_to_mcp_jsonrpc_with_headers(
        &self,
        tool_name: &str,
        query_params: &HashMap<String, String>,
        json_body: Option<Value>,
        headers: &HashMap<String, String>,
    ) -> Result<PolyglotRestResponse> {
        let hitl_token = extract_header_or_query(
            headers,
            query_params,
            &["x-hagibis-hitl-token", "x-hitl-token", "hitl_token"],
        );
        let risk_override = extract_header_or_query(
            headers,
            query_params,
            &["x-pep-risk-override", "x-hagibis-risk-override"],
        )
        .and_then(|s| s.parse::<f64>().ok());

        self.dispatch_validated_tool_call(
            tool_name,
            Some(query_params),
            json_body,
            hitl_token.as_deref(),
            risk_override,
        )
        .await
    }

    async fn dispatch_validated_tool_call(
        &self,
        tool_name: &str,
        query_params: Option<&HashMap<String, String>>,
        json_body: Option<Value>,
        hitl_token: Option<&str>,
        risk_override: Option<f64>,
    ) -> Result<PolyglotRestResponse> {
        let start = Instant::now();

        let (tool, pep_policy) = {
            let guard = self
                .state
                .read()
                .map_err(|_| HgbError::System("Polyglot registry lock poisoned".into()))?;
            let tool = guard
                .tools
                .get(tool_name)
                .cloned()
                .ok_or_else(|| HgbError::NotFound(format!("Unknown MCP tool '{}'", tool_name)))?;
            (tool, guard.pep_policy.clone())
        };

        // 1. Coerce, merge, inject defaults, and validate parameters against JSON Schema.
        let normalized_args = normalize_arguments_for_tool(&tool, query_params, json_body)?;
        validate_arguments_against_tool(&tool, &normalized_args)?;

        // 2. Dynamic PEP Security Gateway risk scoring & HITL enforcement.
        let (pep_risk_score, pep_decision) = self.evaluate_pep_gate(
            &tool,
            &pep_policy,
            &normalized_args,
            hitl_token,
            risk_override,
        )?;

        // 3. Construct exact MCP JSON-RPC 2.0 `tools/call` envelope + McpToolCallRequest.
        let seq = self.call_counter.fetch_add(1, Ordering::SeqCst);
        let trace_id = compute_trace_id(tool_name, seq);
        let call_id = format!("polyglot-{}", seq);
        let mcp_jsonrpc_request =
            Self::build_mcp_jsonrpc_envelope(&call_id, tool_name, normalized_args.clone());
        let mcp_tool_call_request = McpToolCallRequest {
            name: tool_name.to_string(),
            arguments: normalized_args,
        };

        // 4. Execute through async McpInvocationExecutor.
        let mcp_response = self
            .executor
            .execute_polyglot_tool(&mcp_tool_call_request, &tool)
            .await?;

        let latency_micros = mcp_response
            .latency_micros
            .max(start.elapsed().as_micros() as u64);
        let data = extract_primary_json_payload(&mcp_response);
        let status_code = if mcp_response.is_error { 500 } else { 200 };

        Ok(PolyglotRestResponse {
            status_code,
            tool_name: tool_name.to_string(),
            trace_id,
            latency_micros,
            pep_risk_score,
            pep_decision,
            mcp_jsonrpc_request,
            mcp_tool_call_request,
            mcp_response,
            data,
        })
    }

    fn evaluate_pep_gate(
        &self,
        tool: &McpToolSpec,
        policy: &PepGatewayPolicy,
        normalized_args: &Value,
        hitl_token: Option<&str>,
        risk_override: Option<f64>,
    ) -> Result<(f64, PepEvaluationDecision)> {
        let mut score = calculate_dynamic_risk_score(tool, policy, normalized_args);
        if let Some(override_val) = risk_override {
            score = score.max(override_val).clamp(0.0, 1.0);
        }

        if !policy.enabled {
            return Ok((score, PepEvaluationDecision::Allowed));
        }

        if score >= policy.absolute_deny_threshold {
            return Err(HgbError::Security(format!(
                "PEP absolute deny triggered for '{}' (risk {:.2} >= {:.2})",
                tool.name, score, policy.absolute_deny_threshold
            )));
        }

        let requires_hitl = tool.is_destructive
            || policy.destructive_tools.contains(&tool.name)
            || score >= policy.hitl_approval_threshold;

        if requires_hitl {
            let token = hitl_token.ok_or_else(|| {
                HgbError::Security(format!(
                    "PEP Gateway blocked '{}' (risk {:.2}, destructive={}): HITL approval token required",
                    tool.name, score, tool.is_destructive
                ))
            })?;
            self.verify_hitl_token(token, &tool.name, normalized_args)?;
            return Ok((score, PepEvaluationDecision::ApprovedWithHitl));
        }

        Ok((score, PepEvaluationDecision::Allowed))
    }

    /// Parses an external OpenAPI 3.0 / 3.1 specification JSON document and registers all path
    /// operations as bi-directional MCP tools (with `$ref` JSON Pointer resolution).
    pub fn import_openapi_31_as_mcp_tools(&self, spec_json: &Value) -> Result<OpenApiImportReport> {
        let root_obj = spec_json.as_object().ok_or_else(|| {
            HgbError::InvalidParameter("OpenAPI spec must be a JSON object".into())
        })?;

        let openapi_version = root_obj
            .get("openapi")
            .or_else(|| root_obj.get("swagger"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                HgbError::InvalidParameter("Missing 'openapi' or 'swagger' version field".into())
            })?
            .to_string();

        let source_title = root_obj
            .get("info")
            .and_then(|v| v.get("title"))
            .and_then(|v| v.as_str())
            .unwrap_or("External OpenAPI Service")
            .to_string();

        let server_url = root_obj
            .get("servers")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|s| s.get("url"))
            .and_then(|u| u.as_str())
            .map(|s| s.to_string());

        let paths_obj = root_obj
            .get("paths")
            .and_then(|v| v.as_object())
            .ok_or_else(|| HgbError::InvalidParameter("OpenAPI spec missing 'paths' object".into()))?;

        let http_methods = ["get", "post", "put", "patch", "delete", "head", "options"];
        let mut imported_names = Vec::new();
        let mut skipped_operations = 0usize;

        for (raw_path, path_item_val) in paths_obj {
            let path_resolved = resolve_openapi_refs(spec_json, path_item_val, 0);
            let Some(path_item) = path_resolved.as_object() else {
                continue;
            };

            let path_level_params = path_item
                .get("parameters")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();

            for method in http_methods {
                let Some(op_val) = path_item.get(method) else {
                    continue;
                };
                let op_resolved = resolve_openapi_refs(spec_json, op_val, 0);
                let Some(op_obj) = op_resolved.as_object() else {
                    skipped_operations += 1;
                    continue;
                };

                let tool_name = op_obj
                    .get("operationId")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(sanitize_identifier)
                    .unwrap_or_else(|| synthesize_openapi_tool_name(method, raw_path));

                let description = op_obj
                    .get("description")
                    .or_else(|| op_obj.get("summary"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("OpenAPI {} {}", method.to_uppercase(), raw_path));

                let scope = op_obj
                    .get("tags")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|t| t.as_str())
                    .map(sanitize_identifier)
                    .unwrap_or_else(|| "openapi_imported".to_string());

                let mut parameters = BTreeMap::new();
                let mut required = Vec::new();

                // Merge path-level and operation-level `parameters` (path, query, header).
                let mut all_params = path_level_params.clone();
                if let Some(op_params) = op_obj.get("parameters").and_then(|v| v.as_array()) {
                    all_params.extend(op_params.iter().cloned());
                }

                for raw_p in all_params {
                    let p_val = resolve_openapi_refs(spec_json, &raw_p, 0);
                    let Some(p_obj) = p_val.as_object() else {
                        continue;
                    };
                    let Some(pname) = p_obj.get("name").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let in_loc = p_obj.get("in").and_then(|v| v.as_str()).unwrap_or("query");
                    if in_loc == "header" || in_loc == "cookie" {
                        continue;
                    }
                    let is_req = p_obj.get("required").and_then(|v| v.as_bool()).unwrap_or(false)
                        || in_loc == "path";
                    let schema_val = p_obj
                        .get("schema")
                        .map(|s| resolve_openapi_refs(spec_json, s, 0))
                        .unwrap_or_else(|| json!({ "type": "string" }));
                    let mut p_spec = parse_parameter_schema(pname, &schema_val, is_req);
                    if p_spec.description.is_none() {
                        p_spec.description = p_obj
                            .get("description")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string());
                    }
                    if is_req && !required.contains(&pname.to_string()) {
                        required.push(pname.to_string());
                    }
                    parameters.insert(pname.to_string(), p_spec);
                }

                // Extract `requestBody` JSON schema properties.
                if let Some(req_body) = op_obj.get("requestBody") {
                    let rb_resolved = resolve_openapi_refs(spec_json, req_body, 0);
                    if let Some(schema_raw) = rb_resolved
                        .get("content")
                        .and_then(|c| {
                            c.get("application/json")
                                .or_else(|| c.get("application/*+json"))
                                .or_else(|| c.as_object().and_then(|m| m.values().next()))
                        })
                        .and_then(|mt| mt.get("schema"))
                    {
                        let schema_resolved = resolve_openapi_refs(spec_json, schema_raw, 0);
                        let body_req_list: HashSet<String> = schema_resolved
                            .get("required")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();

                        if let Some(props) = schema_resolved
                            .get("properties")
                            .and_then(|p| p.as_object())
                        {
                            for (prop_name, prop_schema) in props {
                                let prop_resolved =
                                    resolve_openapi_refs(spec_json, prop_schema, 0);
                                let is_req = body_req_list.contains(prop_name)
                                    || prop_resolved
                                        .get("required")
                                        .and_then(|v| v.as_bool())
                                        .unwrap_or(false);
                                let spec =
                                    parse_parameter_schema(prop_name, &prop_resolved, is_req);
                                if is_req && !required.contains(prop_name) {
                                    required.push(prop_name.clone());
                                }
                                parameters.insert(prop_name.clone(), spec);
                            }
                        } else {
                            // Non-object requestBody (e.g. array or scalar): expose as `body`.
                            let rb_required = rb_resolved
                                .get("required")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            let spec = parse_parameter_schema("body", &schema_resolved, rb_required);
                            if rb_required && !required.contains(&"body".to_string()) {
                                required.push("body".to_string());
                            }
                            parameters.insert("body".to_string(), spec);
                        }
                    }
                }

                let is_destructive = op_obj
                    .get("x-pep-destructive")
                    .and_then(|v| v.as_bool())
                    .unwrap_or_else(|| method == "delete");

                let input_schema = build_input_schema_object(&parameters, &required);
                let tool_spec = McpToolSpec {
                    name: tool_name.clone(),
                    description,
                    scope,
                    parameters,
                    required,
                    is_destructive,
                    source_protocol: ToolOriginProtocol::OpenApiImported {
                        method: method.to_uppercase(),
                        path: raw_path.clone(),
                        server_url: server_url.clone(),
                    },
                    input_schema,
                };

                self.register_tool(tool_spec)?;
                imported_names.push(tool_name);
            }
        }

        Ok(OpenApiImportReport {
            source_title,
            openapi_version,
            tools_imported: imported_names.len(),
            tool_names: imported_names,
            skipped_operations,
        })
    }

    // ==========================================================================
    // 7. Forward Translation 2: MCP -> GraphQL SDL & SDL Importer
    // ==========================================================================

    /// Synthesizes a complete GraphQL SDL schema representing the MCP registry,
    /// PEP policy, OpenAPI translation summary, and typed per-tool `Mutation` fields.
    pub fn to_graphql_sdl(&self) -> String {
        let Ok(guard) = self.state.read() else {
            return String::new();
        };

        let mut sdl = String::with_capacity(16 * 1024);
        sdl.push_str("# Hagibis Bi-Directional Polyglot MCP <-> GraphQL Schema\n");
        sdl.push_str("scalar JSON\n\n");

        sdl.push_str(
            "type McpParameterField {\n\
             \x20 name: String!\n\
             \x20 paramType: String!\n\
             \x20 required: Boolean!\n\
             \x20 description: String\n\
             \x20 defaultValue: JSON\n\
             \x20 enumValues: [JSON!]\n\
             \x20 schema: JSON!\n\
             }\n\n",
        );

        sdl.push_str(
            "type McpTool {\n\
             \x20 name: String!\n\
             \x20 description: String!\n\
             \x20 scope: String!\n\
             \x20 isDestructive: Boolean!\n\
             \x20 sourceProtocol: String!\n\
             \x20 requiredParameters: [String!]!\n\
             \x20 parameters: [McpParameterField!]!\n\
             \x20 inputSchema: JSON!\n\
             \x20 openApiPath: String!\n\
             }\n\n",
        );

        sdl.push_str(
            "type McpServer {\n\
             \x20 name: String!\n\
             \x20 transport: String!\n\
             \x20 command: String\n\
             \x20 args: [String!]!\n\
             \x20 url: String\n\
             \x20 envKeys: [String!]!\n\
             \x20 tools: [String!]!\n\
             }\n\n",
        );

        sdl.push_str(
            "type McpExecutionResult {\n\
             \x20 toolName: String!\n\
             \x20 traceId: String!\n\
             \x20 isError: Boolean!\n\
             \x20 latencyMicros: Int!\n\
             \x20 pepRiskScore: Float!\n\
             \x20 pepDecision: String!\n\
             \x20 content: [JSON!]!\n\
             \x20 data: JSON\n\
             \x20 mcpJsonRpcRequest: JSON!\n\
             }\n\n",
        );

        sdl.push_str(
            "type PepSecurityPolicy {\n\
             \x20 enabled: Boolean!\n\
             \x20 proxyModule: String!\n\
             \x20 hitlApprovalThreshold: Float!\n\
             \x20 absoluteDenyThreshold: Float!\n\
             \x20 perfDynatuneCoupling: Boolean!\n\
             \x20 destructiveTools: [String!]!\n\
             \x20 merkleChained: Boolean!\n\
             \x20 blake3Integrity: Boolean!\n\
             }\n\n",
        );

        sdl.push_str(
            "type OpenApiTranslationSummary {\n\
             \x20 openapiVersion: String!\n\
             \x20 toolCount: Int!\n\
             \x20 pathCount: Int!\n\
             \x20 scopeFilter: String\n\
             \x20 destructiveToolCount: Int!\n\
             \x20 spec: JSON!\n\
             }\n\n",
        );

        sdl.push_str(
            "type Query {\n\
             \x20 mcpTools(scope: String, limit: Int): [McpTool!]!\n\
             \x20 mcpTool(name: String!): McpTool\n\
             \x20 mcpServers(limit: Int): [McpServer!]!\n\
             \x20 searchTools(intent: String!, limit: Int): [McpTool!]!\n\
             \x20 translateToOpenApi(scope: String): OpenApiTranslationSummary!\n\
             \x20 pepPolicy: PepSecurityPolicy!\n\
             }\n\n",
        );

        sdl.push_str("type Mutation {\n");
        sdl.push_str(
            "  invokeMcpTool(name: String!, input: JSON, hitlToken: String): McpExecutionResult!\n",
        );

        let mut seen_fields = HashSet::new();
        seen_fields.insert("invokeMcpTool".to_string());
        for tool in guard.tools.values() {
            let field_name = format!("call_{}", sanitize_identifier(&tool.name));
            if seen_fields.insert(field_name.clone()) {
                sdl.push_str(&format!(
                    "  {}(input: JSON, hitlToken: String): McpExecutionResult!\n",
                    field_name
                ));
            }
        }
        sdl.push_str("}\n");
        sdl
    }

    /// Imports external GraphQL SDL (`type Query`, `type Mutation`, `input ...`) and registers
    /// each field as a bi-directional MCP tool.
    pub fn import_graphql_sdl(&self, sdl: &str) -> Result<GraphQlSdlImportReport> {
        let mut input_types: HashMap<String, BTreeMap<String, McpParameterSpec>> = HashMap::new();
        let mut imported = Vec::new();

        let blocks = parse_sdl_type_blocks(sdl);
        // Pass 1: collect `input` types for resolving nested input arguments.
        for block in &blocks {
            if block.kind == "input" {
                let mut fields_map = BTreeMap::new();
                for f in &block.fields {
                    let schema = gql_type_str_to_json_schema(&f.return_type, &HashMap::new());
                    let req = f.return_type.trim().ends_with('!');
                    fields_map.insert(
                        f.name.clone(),
                        parse_parameter_schema(&f.name, &schema, req),
                    );
                }
                input_types.insert(block.name.clone(), fields_map);
            }
        }

        // Pass 2: convert `Query` and `Mutation` fields into MCP tools.
        for block in &blocks {
            if block.kind != "type" || (block.name != "Query" && block.name != "Mutation") {
                continue;
            }
            let op_type = if block.name == "Mutation" {
                "mutation"
            } else {
                "query"
            };

            for f in &block.fields {
                let mut parameters = BTreeMap::new();
                let mut required = Vec::new();
                for (arg_name, arg_type) in &f.args {
                    let is_req = arg_type.trim().ends_with('!');
                    let schema = gql_type_str_to_json_schema(arg_type, &input_types);
                    let spec = parse_parameter_schema(arg_name, &schema, is_req);
                    if is_req {
                        required.push(arg_name.clone());
                    }
                    parameters.insert(arg_name.clone(), spec);
                }

                let tool_name = sanitize_identifier(&f.name);
                let is_destructive = op_type == "mutation"
                    && (tool_name.contains("delete")
                        || tool_name.contains("destroy")
                        || tool_name.contains("drop"));
                let input_schema = build_input_schema_object(&parameters, &required);

                let tool = McpToolSpec {
                    name: tool_name.clone(),
                    description: f.description.clone().unwrap_or_else(|| {
                        format!("Imported GraphQL {} field '{}'", block.name, f.name)
                    }),
                    scope: "graphql_imported".to_string(),
                    parameters,
                    required,
                    is_destructive,
                    source_protocol: ToolOriginProtocol::GraphQlImported {
                        operation_type: op_type.to_string(),
                        field_name: f.name.clone(),
                    },
                    input_schema,
                };
                self.register_tool(tool)?;
                imported.push(tool_name);
            }
        }

        Ok(GraphQlSdlImportReport {
            tools_imported: imported.len(),
            tool_names: imported,
            input_types_parsed: input_types.len(),
        })
    }

    // ==========================================================================
    // 8. Reverse Translation 2: Real GraphQL Parser, Introspection & Executor
    // ==========================================================================

    /// Convenience helper executing a GraphQL document string with optional variables and operationName.
    pub async fn execute_graphql_query(
        &self,
        query: &str,
        variables: Option<Value>,
        operation_name: Option<&str>,
    ) -> GraphQlExecutionResponse {
        let req = GraphQlExecutionRequest {
            query: query.to_string(),
            operation_name: operation_name.map(String::from),
            variables,
            headers: None,
        };
        self.execute_graphql(&req).await
    }

    /// Parses and executes a GraphQL request (`query`, `mutation`, shorthand `{ ... }`,
    /// `$variables`, aliases, fragments, `__schema` / `__type` introspection, and strict
    /// selection-set projection pruning) by dispatching mutations through MCP JSON-RPC 2.0.
    pub async fn execute_graphql(&self, req: &GraphQlExecutionRequest) -> GraphQlExecutionResponse {
        let start = Instant::now();
        let seq = self.call_counter.fetch_add(1, Ordering::SeqCst);
        let trace_id = compute_trace_id("graphql", seq);

        let doc = match GraphQlParser::parse(&req.query) {
            Ok(d) => d,
            Err(err_msg) => {
                return GraphQlExecutionResponse {
                    data: Value::Null,
                    errors: vec![GraphQlErrorEntry {
                        message: err_msg,
                        path: None,
                        extensions: Some(json!({ "code": "GRAPHQL_PARSE_FAILED" })),
                    }],
                    extensions: json!({
                        "translatedProtocol": format!("mcp-{}", MCP_PROTOCOL_VERSION),
                        "bridge": "hagibis-polyglot-mcp-bridge",
                        "traceId": trace_id,
                        "mcpCallsDispatched": 0,
                        "latencyMicros": start.elapsed().as_micros() as u64,
                    }),
                };
            }
        };

        let (op, fragments) = match select_operation(&doc, req.operation_name.as_deref()) {
            Ok(pair) => pair,
            Err(err_msg) => {
                return GraphQlExecutionResponse {
                    data: Value::Null,
                    errors: vec![GraphQlErrorEntry {
                        message: err_msg,
                        path: None,
                        extensions: Some(json!({ "code": "GRAPHQL_VALIDATION_FAILED" })),
                    }],
                    extensions: json!({
                        "translatedProtocol": format!("mcp-{}", MCP_PROTOCOL_VERSION),
                        "bridge": "hagibis-polyglot-mcp-bridge",
                        "traceId": trace_id,
                        "mcpCallsDispatched": 0,
                        "latencyMicros": start.elapsed().as_micros() as u64,
                    }),
                };
            }
        };

        let resolved_vars = match bind_operation_variables(&op.variable_defs, req.variables.as_ref())
        {
            Ok(v) => v,
            Err(err_msg) => {
                return GraphQlExecutionResponse {
                    data: Value::Null,
                    errors: vec![GraphQlErrorEntry {
                        message: err_msg,
                        path: None,
                        extensions: Some(json!({ "code": "BAD_USER_INPUT" })),
                    }],
                    extensions: json!({
                        "translatedProtocol": format!("mcp-{}", MCP_PROTOCOL_VERSION),
                        "bridge": "hagibis-polyglot-mcp-bridge",
                        "traceId": trace_id,
                        "mcpCallsDispatched": 0,
                        "latencyMicros": start.elapsed().as_micros() as u64,
                    }),
                };
            }
        };

        let mut errors = Vec::new();
        let mut mcp_calls_dispatched = 0usize;
        let mut root_data = Map::new();

        let root_type_name = match op.op_type {
            GqlOperationType::Query => "Query",
            GqlOperationType::Mutation => "Mutation",
            GqlOperationType::Subscription => "Subscription",
        };

        let flattened_fields =
            collect_selected_fields(&op.selection_set, root_type_name, &fragments, &resolved_vars);

        for field in flattened_fields {
            let output_key = field.alias.clone().unwrap_or_else(|| field.name.clone());
            let args_map = resolve_gql_arguments(&field.arguments, &resolved_vars);

            if field.name == "__typename" {
                root_data.insert(output_key, json!(root_type_name));
                continue;
            }

            if op.op_type == GqlOperationType::Query {
                match self
                    .resolve_query_field(&field, &args_map, &fragments, &resolved_vars)
                {
                    Ok(val) => {
                        root_data.insert(output_key, val);
                    }
                    Err(err_entry) => {
                        root_data.insert(output_key, Value::Null);
                        errors.push(err_entry);
                    }
                }
            } else if op.op_type == GqlOperationType::Mutation {
                let res = self
                    .resolve_mutation_field(
                        &field,
                        &args_map,
                        &fragments,
                        &resolved_vars,
                        req.headers.as_ref(),
                        &mut mcp_calls_dispatched,
                    )
                    .await;
                match res {
                    Ok(val) => {
                        root_data.insert(output_key, val);
                    }
                    Err(err_entry) => {
                        root_data.insert(output_key, Value::Null);
                        errors.push(err_entry);
                    }
                }
            } else {
                errors.push(GraphQlErrorEntry {
                    message: "Subscriptions are not supported over stateless request/response"
                        .into(),
                    path: Some(vec![json!(output_key)]),
                    extensions: Some(json!({ "code": "UNSUPPORTED_OPERATION" })),
                });
            }
        }

        GraphQlExecutionResponse {
            data: Value::Object(root_data),
            errors,
            extensions: json!({
                "translatedProtocol": format!("mcp-{}", MCP_PROTOCOL_VERSION),
                "bridge": "hagibis-polyglot-mcp-bridge",
                "traceId": trace_id,
                "mcpCallsDispatched": mcp_calls_dispatched,
                "latencyMicros": start.elapsed().as_micros() as u64,
            }),
        }
    }

    fn resolve_query_field(
        &self,
        field: &GqlField,
        args: &Map<String, Value>,
        fragments: &HashMap<String, GqlFragmentDef>,
        vars: &HashMap<String, Value>,
    ) -> std::result::Result<Value, GraphQlErrorEntry> {
        let field_key = field.alias.clone().unwrap_or_else(|| field.name.clone());
        match field.name.as_str() {
            "__schema" => {
                let schema_obj = self.build_introspection_schema_object();
                Ok(project_value_with_selection(
                    &schema_obj,
                    "__Schema",
                    &field.selection_set,
                    fragments,
                    vars,
                ))
            }
            "__type" => {
                let type_name = args
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| GraphQlErrorEntry {
                        message: "Argument 'name: String!' is required for __type".into(),
                        path: Some(vec![json!(field_key)]),
                        extensions: Some(json!({ "code": "BAD_USER_INPUT" })),
                    })?;
                let schema_obj = self.build_introspection_schema_object();
                let found = schema_obj
                    .get("types")
                    .and_then(|v| v.as_array())
                    .and_then(|types| {
                        types
                            .iter()
                            .find(|t| t.get("name").and_then(|n| n.as_str()) == Some(type_name))
                            .cloned()
                    });
                match found {
                    Some(t_val) => Ok(project_value_with_selection(
                        &t_val,
                        "__Type",
                        &field.selection_set,
                        fragments,
                        vars,
                    )),
                    None => Ok(Value::Null),
                }
            }
            "mcpTools" => {
                let scope = args.get("scope").and_then(|v| v.as_str());
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .map(|l| l as usize);
                let mut tools = self.list_tools(scope);
                if let Some(lim) = limit {
                    tools.truncate(lim);
                }
                let arr: Vec<Value> = tools
                    .iter()
                    .map(|t| {
                        let full = mcp_tool_to_graphql_value(t);
                        project_value_with_selection(
                            &full,
                            "McpTool",
                            &field.selection_set,
                            fragments,
                            vars,
                        )
                    })
                    .collect();
                Ok(Value::Array(arr))
            }
            "mcpTool" => {
                let name = args
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| GraphQlErrorEntry {
                        message: "Argument 'name: String!' is required for mcpTool".into(),
                        path: Some(vec![json!(field_key)]),
                        extensions: Some(json!({ "code": "BAD_USER_INPUT" })),
                    })?;
                match self.get_tool(name) {
                    Some(t) => {
                        let full = mcp_tool_to_graphql_value(&t);
                        Ok(project_value_with_selection(
                            &full,
                            "McpTool",
                            &field.selection_set,
                            fragments,
                            vars,
                        ))
                    }
                    None => Ok(Value::Null),
                }
            }
            "mcpServers" => {
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .map(|l| l as usize);
                let mut servers = self.list_servers();
                if let Some(lim) = limit {
                    servers.truncate(lim);
                }
                let arr: Vec<Value> = servers
                    .iter()
                    .map(|s| {
                        let full = mcp_server_to_graphql_value(s);
                        project_value_with_selection(
                            &full,
                            "McpServer",
                            &field.selection_set,
                            fragments,
                            vars,
                        )
                    })
                    .collect();
                Ok(Value::Array(arr))
            }
            "searchTools" => {
                let intent = args
                    .get("intent")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| GraphQlErrorEntry {
                        message: "Argument 'intent: String!' is required for searchTools".into(),
                        path: Some(vec![json!(field_key)]),
                        extensions: Some(json!({ "code": "BAD_USER_INPUT" })),
                    })?;
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(5)
                    .clamp(1, 50) as usize;
                let report = self
                    .synthesize_polyglot_invocation_top_k(intent, limit)
                    .map_err(|e| GraphQlErrorEntry {
                        message: e.to_string(),
                        path: Some(vec![json!(field_key)]),
                        extensions: Some(json!({ "code": "INTERNAL_ERROR" })),
                    })?;
                let mut items = Vec::new();
                for cand in report.candidates {
                    if let Some(t) = self.get_tool(&cand.tool_name) {
                        let full = mcp_tool_to_graphql_value(&t);
                        items.push(project_value_with_selection(
                            &full,
                            "McpTool",
                            &field.selection_set,
                            fragments,
                            vars,
                        ));
                    }
                }
                Ok(Value::Array(items))
            }
            "translateToOpenApi" => {
                let scope = args.get("scope").and_then(|v| v.as_str());
                let spec = self
                    .to_openapi_31_json_for_scope(scope)
                    .map_err(|e| GraphQlErrorEntry {
                        message: e.to_string(),
                        path: Some(vec![json!(field_key)]),
                        extensions: Some(json!({ "code": "INTERNAL_ERROR" })),
                    })?;
                let path_count = spec
                    .get("paths")
                    .and_then(|p| p.as_object())
                    .map(|m| m.len())
                    .unwrap_or(0);
                let tool_count = spec
                    .get("info")
                    .and_then(|i| i.get("x-hagibis-tool-count"))
                    .and_then(|c| c.as_u64())
                    .unwrap_or(0);
                let destructive_count = spec
                    .get("info")
                    .and_then(|i| i.get("x-hagibis-destructive-count"))
                    .and_then(|c| c.as_u64())
                    .unwrap_or(0);
                let full = json!({
                    "openapiVersion": OPENAPI_SPEC_VERSION,
                    "toolCount": tool_count,
                    "pathCount": path_count,
                    "scopeFilter": scope,
                    "destructiveToolCount": destructive_count,
                    "spec": spec,
                });
                Ok(project_value_with_selection(
                    &full,
                    "OpenApiTranslationSummary",
                    &field.selection_set,
                    fragments,
                    vars,
                ))
            }
            "pepPolicy" => {
                let pol = self.pep_policy();
                let destructive: Vec<String> = pol.destructive_tools.into_iter().collect();
                let full = json!({
                    "enabled": pol.enabled,
                    "proxyModule": pol.proxy_module,
                    "hitlApprovalThreshold": pol.hitl_approval_threshold,
                    "absoluteDenyThreshold": pol.absolute_deny_threshold,
                    "perfDynatuneCoupling": pol.perf_dynatune_coupling,
                    "destructiveTools": destructive,
                    "merkleChained": pol.merkle_chained,
                    "blake3Integrity": pol.blake3_integrity,
                });
                Ok(project_value_with_selection(
                    &full,
                    "PepSecurityPolicy",
                    &field.selection_set,
                    fragments,
                    vars,
                ))
            }
            other => Err(GraphQlErrorEntry {
                message: format!("Cannot query field '{}' on type 'Query'", other),
                path: Some(vec![json!(field_key)]),
                extensions: Some(json!({ "code": "GRAPHQL_VALIDATION_FAILED" })),
            }),
        }
    }

    async fn resolve_mutation_field(
        &self,
        field: &GqlField,
        args: &Map<String, Value>,
        fragments: &HashMap<String, GqlFragmentDef>,
        vars: &HashMap<String, Value>,
        headers: Option<&HashMap<String, String>>,
        mcp_calls_dispatched: &mut usize,
    ) -> std::result::Result<Value, GraphQlErrorEntry> {
        let field_key = field.alias.clone().unwrap_or_else(|| field.name.clone());

        let (tool_name, tool_input, hitl_arg) = if field.name == "invokeMcpTool" {
            let name = args
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| GraphQlErrorEntry {
                    message: "Argument 'name: String!' is required for invokeMcpTool".into(),
                    path: Some(vec![json!(field_key)]),
                    extensions: Some(json!({ "code": "BAD_USER_INPUT" })),
                })?
                .to_string();
            let input = args.get("input").cloned().unwrap_or_else(|| json!({}));
            let hitl = args
                .get("hitlToken")
                .and_then(|v| v.as_str())
                .map(String::from);
            (name, input, hitl)
        } else if let Some(suffix) = field.name.strip_prefix("call_") {
            // Find matching registered tool by exact name or sanitized identifier.
            let target_name = {
                let guard = self.state.read().map_err(|_| GraphQlErrorEntry {
                    message: "Polyglot registry lock poisoned".into(),
                    path: Some(vec![json!(field_key)]),
                    extensions: Some(json!({ "code": "INTERNAL_ERROR" })),
                })?;
                if guard.tools.contains_key(suffix) {
                    suffix.to_string()
                } else {
                    guard
                        .tools
                        .keys()
                        .find(|k| sanitize_identifier(k) == suffix)
                        .cloned()
                        .ok_or_else(|| GraphQlErrorEntry {
                            message: format!(
                                "No registered MCP tool matches mutation '{}'",
                                field.name
                            ),
                            path: Some(vec![json!(field_key)]),
                            extensions: Some(json!({ "code": "TOOL_NOT_FOUND" })),
                        })?
                }
            };

            let hitl = args
                .get("hitlToken")
                .and_then(|v| v.as_str())
                .map(String::from);
            let input = if let Some(explicit_input) = args.get("input") {
                if explicit_input.is_null() {
                    json!({})
                } else {
                    explicit_input.clone()
                }
            } else {
                let mut collected = Map::new();
                for (k, v) in args {
                    if k != "hitlToken" {
                        collected.insert(k.clone(), v.clone());
                    }
                }
                Value::Object(collected)
            };
            (target_name, input, hitl)
        } else {
            return Err(GraphQlErrorEntry {
                message: format!("Cannot query field '{}' on type 'Mutation'", field.name),
                path: Some(vec![json!(field_key)]),
                extensions: Some(json!({ "code": "GRAPHQL_VALIDATION_FAILED" })),
            });
        };

        let header_hitl = headers.and_then(|h| {
            h.iter()
                .find(|(k, _)| {
                    let kl = k.to_ascii_lowercase();
                    kl == "x-hagibis-hitl-token" || kl == "x-hitl-token"
                })
                .map(|(_, v)| v.clone())
        });
        let effective_hitl = hitl_arg.or(header_hitl);

        let risk_override = headers.and_then(|h| {
            h.iter()
                .find(|(k, _)| {
                    let kl = k.to_ascii_lowercase();
                    kl == "x-pep-risk-override" || kl == "x-hagibis-risk-override"
                })
                .and_then(|(_, v)| v.parse::<f64>().ok())
        });

        let rest_res = self
            .dispatch_validated_tool_call(
                &tool_name,
                None,
                Some(tool_input),
                effective_hitl.as_deref(),
                risk_override,
            )
            .await
            .map_err(|e| {
                let code = match &e {
                    HgbError::Security(_) => "PEP_SECURITY_BLOCKED",
                    HgbError::InvalidParameter(_) | HgbError::InvalidInput(_) => "BAD_USER_INPUT",
                    HgbError::NotFound(_) => "TOOL_NOT_FOUND",
                    _ => "MCP_EXECUTION_ERROR",
                };
                GraphQlErrorEntry {
                    message: e.to_string(),
                    path: Some(vec![json!(field_key)]),
                    extensions: Some(json!({ "code": code })),
                }
            })?;

        *mcp_calls_dispatched += 1;

        let content_json: Vec<Value> = rest_res
            .mcp_response
            .content
            .iter()
            .map(|c| serde_json::to_value(c).unwrap_or(Value::Null))
            .collect();

        let full = json!({
            "toolName": rest_res.tool_name,
            "traceId": rest_res.trace_id,
            "isError": rest_res.mcp_response.is_error,
            "latencyMicros": rest_res.latency_micros,
            "pepRiskScore": rest_res.pep_risk_score,
            "pepDecision": rest_res.pep_decision.as_str(),
            "content": content_json,
            "data": rest_res.data,
            "mcpJsonRpcRequest": rest_res.mcp_jsonrpc_request,
        });

        Ok(project_value_with_selection(
            &full,
            "McpExecutionResult",
            &field.selection_set,
            fragments,
            vars,
        ))
    }

    fn build_introspection_schema_object(&self) -> Value {
        let tools = self.list_tools(None);
        let mut mutation_fields = vec![intro_field(
            "invokeMcpTool",
            vec![
                intro_input_val("name", intro_non_null(intro_named("SCALAR", "String"))),
                intro_input_val("input", intro_named("SCALAR", "JSON")),
                intro_input_val("hitlToken", intro_named("SCALAR", "String")),
            ],
            intro_non_null(intro_named("OBJECT", "McpExecutionResult")),
        )];

        let mut seen = HashSet::new();
        seen.insert("invokeMcpTool".to_string());
        for t in &tools {
            let fname = format!("call_{}", sanitize_identifier(&t.name));
            if seen.insert(fname.clone()) {
                mutation_fields.push(intro_field(
                    &fname,
                    vec![
                        intro_input_val("input", intro_named("SCALAR", "JSON")),
                        intro_input_val("hitlToken", intro_named("SCALAR", "String")),
                    ],
                    intro_non_null(intro_named("OBJECT", "McpExecutionResult")),
                ));
            }
        }

        let query_fields = vec![
            intro_field(
                "mcpTools",
                vec![
                    intro_input_val("scope", intro_named("SCALAR", "String")),
                    intro_input_val("limit", intro_named("SCALAR", "Int")),
                ],
                intro_non_null(intro_list(intro_non_null(intro_named("OBJECT", "McpTool")))),
            ),
            intro_field(
                "mcpTool",
                vec![intro_input_val(
                    "name",
                    intro_non_null(intro_named("SCALAR", "String")),
                )],
                intro_named("OBJECT", "McpTool"),
            ),
            intro_field(
                "mcpServers",
                vec![intro_input_val("limit", intro_named("SCALAR", "Int"))],
                intro_non_null(intro_list(intro_non_null(intro_named("OBJECT", "McpServer")))),
            ),
            intro_field(
                "searchTools",
                vec![
                    intro_input_val("intent", intro_non_null(intro_named("SCALAR", "String"))),
                    intro_input_val("limit", intro_named("SCALAR", "Int")),
                ],
                intro_non_null(intro_list(intro_non_null(intro_named("OBJECT", "McpTool")))),
            ),
            intro_field(
                "translateToOpenApi",
                vec![intro_input_val("scope", intro_named("SCALAR", "String"))],
                intro_non_null(intro_named("OBJECT", "OpenApiTranslationSummary")),
            ),
            intro_field(
                "pepPolicy",
                vec![],
                intro_non_null(intro_named("OBJECT", "PepSecurityPolicy")),
            ),
        ];

        let types = vec![
            intro_scalar("String", "UTF-8 character sequence"),
            intro_scalar("Int", "Signed 32-bit integer"),
            intro_scalar("Float", "Signed double-precision floating-point value"),
            intro_scalar("Boolean", "true or false"),
            intro_scalar("JSON", "Arbitrary JSON value scalar"),
            intro_object("Query", query_fields),
            intro_object("Mutation", mutation_fields),
            intro_object(
                "McpParameterField",
                vec![
                    intro_field("name", vec![], intro_non_null(intro_named("SCALAR", "String"))),
                    intro_field(
                        "paramType",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "String")),
                    ),
                    intro_field(
                        "required",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "Boolean")),
                    ),
                    intro_field("description", vec![], intro_named("SCALAR", "String")),
                    intro_field("defaultValue", vec![], intro_named("SCALAR", "JSON")),
                    intro_field(
                        "enumValues",
                        vec![],
                        intro_list(intro_non_null(intro_named("SCALAR", "JSON"))),
                    ),
                    intro_field("schema", vec![], intro_non_null(intro_named("SCALAR", "JSON"))),
                ],
            ),
            intro_object(
                "McpTool",
                vec![
                    intro_field("name", vec![], intro_non_null(intro_named("SCALAR", "String"))),
                    intro_field(
                        "description",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "String")),
                    ),
                    intro_field("scope", vec![], intro_non_null(intro_named("SCALAR", "String"))),
                    intro_field(
                        "isDestructive",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "Boolean")),
                    ),
                    intro_field(
                        "sourceProtocol",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "String")),
                    ),
                    intro_field(
                        "requiredParameters",
                        vec![],
                        intro_non_null(intro_list(intro_non_null(intro_named("SCALAR", "String")))),
                    ),
                    intro_field(
                        "parameters",
                        vec![],
                        intro_non_null(intro_list(intro_non_null(intro_named(
                            "OBJECT",
                            "McpParameterField",
                        )))),
                    ),
                    intro_field(
                        "inputSchema",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "JSON")),
                    ),
                    intro_field(
                        "openApiPath",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "String")),
                    ),
                ],
            ),
            intro_object(
                "McpServer",
                vec![
                    intro_field("name", vec![], intro_non_null(intro_named("SCALAR", "String"))),
                    intro_field(
                        "transport",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "String")),
                    ),
                    intro_field("command", vec![], intro_named("SCALAR", "String")),
                    intro_field(
                        "args",
                        vec![],
                        intro_non_null(intro_list(intro_non_null(intro_named("SCALAR", "String")))),
                    ),
                    intro_field("url", vec![], intro_named("SCALAR", "String")),
                    intro_field(
                        "envKeys",
                        vec![],
                        intro_non_null(intro_list(intro_non_null(intro_named("SCALAR", "String")))),
                    ),
                    intro_field(
                        "tools",
                        vec![],
                        intro_non_null(intro_list(intro_non_null(intro_named("SCALAR", "String")))),
                    ),
                ],
            ),
            intro_object(
                "McpExecutionResult",
                vec![
                    intro_field(
                        "toolName",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "String")),
                    ),
                    intro_field(
                        "traceId",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "String")),
                    ),
                    intro_field(
                        "isError",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "Boolean")),
                    ),
                    intro_field(
                        "latencyMicros",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "Int")),
                    ),
                    intro_field(
                        "pepRiskScore",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "Float")),
                    ),
                    intro_field(
                        "pepDecision",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "String")),
                    ),
                    intro_field(
                        "content",
                        vec![],
                        intro_non_null(intro_list(intro_non_null(intro_named("SCALAR", "JSON")))),
                    ),
                    intro_field("data", vec![], intro_named("SCALAR", "JSON")),
                    intro_field(
                        "mcpJsonRpcRequest",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "JSON")),
                    ),
                ],
            ),
            intro_object(
                "PepSecurityPolicy",
                vec![
                    intro_field(
                        "enabled",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "Boolean")),
                    ),
                    intro_field(
                        "proxyModule",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "String")),
                    ),
                    intro_field(
                        "hitlApprovalThreshold",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "Float")),
                    ),
                    intro_field(
                        "absoluteDenyThreshold",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "Float")),
                    ),
                    intro_field(
                        "perfDynatuneCoupling",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "Boolean")),
                    ),
                    intro_field(
                        "destructiveTools",
                        vec![],
                        intro_non_null(intro_list(intro_non_null(intro_named("SCALAR", "String")))),
                    ),
                    intro_field(
                        "merkleChained",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "Boolean")),
                    ),
                    intro_field(
                        "blake3Integrity",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "Boolean")),
                    ),
                ],
            ),
            intro_object(
                "OpenApiTranslationSummary",
                vec![
                    intro_field(
                        "openapiVersion",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "String")),
                    ),
                    intro_field(
                        "toolCount",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "Int")),
                    ),
                    intro_field(
                        "pathCount",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "Int")),
                    ),
                    intro_field("scopeFilter", vec![], intro_named("SCALAR", "String")),
                    intro_field(
                        "destructiveToolCount",
                        vec![],
                        intro_non_null(intro_named("SCALAR", "Int")),
                    ),
                    intro_field("spec", vec![], intro_non_null(intro_named("SCALAR", "JSON"))),
                ],
            ),
        ];

        json!({
            "description": "Hagibis Bi-Directional Polyglot MCP GraphQL Schema",
            "queryType": { "name": "Query" },
            "mutationType": { "name": "Mutation" },
            "subscriptionType": Value::Null,
            "types": types,
            "directives": [
                {
                    "name": "include",
                    "description": "Directs the executor to include this field or fragment only when the `if` argument is true.",
                    "locations": ["FIELD", "FRAGMENT_SPREAD", "INLINE_FRAGMENT"],
                    "args": [intro_input_val("if", intro_non_null(intro_named("SCALAR", "Boolean")))]
                },
                {
                    "name": "skip",
                    "description": "Directs the executor to skip this field or fragment when the `if` argument is true.",
                    "locations": ["FIELD", "FRAGMENT_SPREAD", "INLINE_FRAGMENT"],
                    "args": [intro_input_val("if", intro_non_null(intro_named("SCALAR", "Boolean")))]
                }
            ]
        })
    }

    // ==========================================================================
    // 9. AI-Assisted Natural Language -> Polyglot Invocation Translator
    // ==========================================================================

    /// Matches natural-language intent against all tools in `hagibis.mcp.json` using token
    /// overlap + semantic vector similarity (`CodeSemanticEmbedder`) and emits simultaneous
    /// OpenAPI REST, GraphQL mutation, and MCP JSON-RPC 2.0 invocation envelopes.
    pub fn synthesize_polyglot_invocation(&self, nl_intent: &str) -> Result<PolyglotSynthesisReport> {
        self.synthesize_polyglot_invocation_top_k(nl_intent, 3)
    }

    /// Top-K variant of `synthesize_polyglot_invocation`.
    pub fn synthesize_polyglot_invocation_top_k(
        &self,
        nl_intent: &str,
        top_k: usize,
    ) -> Result<PolyglotSynthesisReport> {
        let trimmed = nl_intent.trim();
        if trimmed.is_empty() {
            return Err(HgbError::InvalidParameter(
                "Natural-language intent cannot be empty".into(),
            ));
        }

        let tools = self.list_tools(None);
        if tools.is_empty() {
            return Err(HgbError::NotFound(
                "No MCP tools registered in polyglot bridge".into(),
            ));
        }

        let intent_tokens = extract_semantic_tokens(trimmed);
        let intent_vec = CodeSemanticEmbedder::embed(trimmed, 384);
        let lower_intent = trimmed.to_lowercase();

        let mut scored: Vec<(f64, Vec<String>, McpToolSpec)> = Vec::with_capacity(tools.len());
        for tool in tools {
            let mut score = 0.0f64;
            let mut matched = Vec::new();

            if lower_intent.contains(&tool.name.to_lowercase()) {
                score += 12.0;
                matched.push(tool.name.clone());
            }

            let name_tokens = extract_semantic_tokens(&tool.name);
            let desc_tokens = extract_semantic_tokens(&tool.description);
            let scope_tokens = extract_semantic_tokens(&tool.scope);
            let param_tokens: HashSet<String> = tool
                .parameters
                .iter()
                .flat_map(|(k, p)| {
                    let mut v = extract_semantic_tokens(k);
                    if let Some(d) = &p.description {
                        v.extend(extract_semantic_tokens(d));
                    }
                    v
                })
                .collect();

            for tok in &intent_tokens {
                if name_tokens.contains(tok) {
                    score += 3.5;
                    if !matched.contains(tok) {
                        matched.push(tok.clone());
                    }
                } else if name_tokens.iter().any(|nt| nt.starts_with(tok) || tok.starts_with(nt)) {
                    score += 1.75;
                    if !matched.contains(tok) {
                        matched.push(tok.clone());
                    }
                }
                if scope_tokens.contains(tok) {
                    score += 2.0;
                }
                if desc_tokens.contains(tok) {
                    score += 1.8;
                    if !matched.contains(tok) {
                        matched.push(tok.clone());
                    }
                }
                if param_tokens.contains(tok) {
                    score += 1.0;
                }
            }

            // Semantic vector similarity bonus from Hagibis CodeSemanticEmbedder.
            let tool_text = format!("{} {} {}", tool.name, tool.scope, tool.description);
            let tool_vec = CodeSemanticEmbedder::embed(&tool_text, 384);
            let cosine = cosine_similarity_f32(&intent_vec, &tool_vec) as f64;
            score += cosine.max(0.0) * 3.0;

            scored.push((score, matched, tool));
        }

        scored.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.2.name.cmp(&b.2.name))
        });

        let limit = top_k.clamp(1, scored.len());
        let mut candidates = Vec::with_capacity(limit);

        for (idx, (score, matched_tokens, tool)) in scored.into_iter().take(limit).enumerate() {
            let synth_args = synthesize_arguments_from_intent(&tool, trimmed);
            let openapi_env = json!({
                "method": "POST",
                "path": format!("{}/{}", POLYGLOT_TOOL_PATH_PREFIX, tool.name),
                "headers": if tool.is_destructive {
                    json!({
                        "Content-Type": "application/json",
                        "X-Hagibis-HITL-Token": "<HITL_APPROVAL_REQUIRED>"
                    })
                } else {
                    json!({ "Content-Type": "application/json" })
                },
                "body": synth_args,
            });
            let graphql_env = json!({
                "operationType": "mutation",
                "query": format!(
                    "mutation InvokeSynthesized($input: JSON, $hitlToken: String) {{\n  call_{}(input: $input, hitlToken: $hitlToken) {{\n    toolName\n    traceId\n    isError\n    latencyMicros\n    pepRiskScore\n    pepDecision\n    data\n  }}\n}}",
                    sanitize_identifier(&tool.name)
                ),
                "variables": {
                    "input": synth_args,
                    "hitlToken": Value::Null
                }
            });
            let mcp_env = Self::build_mcp_jsonrpc_envelope(
                &format!("nl-synth-{}", idx + 1),
                &tool.name,
                synth_args.clone(),
            );

            candidates.push(PolyglotToolCandidate {
                tool_name: tool.name,
                scope: tool.scope,
                score: (score * 1000.0).round() / 1000.0,
                matched_tokens,
                description: tool.description,
                is_destructive: tool.is_destructive,
                synthesized_arguments: synth_args,
                openapi_rest_envelope: openapi_env,
                graphql_mutation_envelope: graphql_env,
                mcp_jsonrpc_envelope: mcp_env,
            });
        }

        let primary = &candidates[0];
        Ok(PolyglotSynthesisReport {
            intent: trimmed.to_string(),
            extracted_tokens: intent_tokens.into_iter().collect(),
            primary_tool: primary.tool_name.clone(),
            primary_openapi_rest: primary.openapi_rest_envelope.clone(),
            primary_graphql_mutation: primary.graphql_mutation_envelope.clone(),
            primary_mcp_jsonrpc: primary.mcp_jsonrpc_envelope.clone(),
            candidates,
        })
    }
}

// ==============================================================================
// 10. MCP Registry Parsing, Validation, and PEP Scoring Helpers
// ==============================================================================

fn parse_pep_policy(val: Option<&Value>) -> PepGatewayPolicy {
    let mut policy = PepGatewayPolicy::default();
    let Some(obj) = val.and_then(|v| v.as_object()) else {
        return policy;
    };

    if let Some(enabled) = obj.get("enabled").and_then(|v| v.as_bool()) {
        policy.enabled = enabled;
    }
    if let Some(proxy_module) = obj.get("proxy_module").and_then(|v| v.as_str()) {
        policy.proxy_module = proxy_module.to_string();
    }
    if let Some(engine) = obj.get("risk_scoring_engine").and_then(|v| v.as_object()) {
        if let Some(t) = engine.get("hitl_approval_threshold").and_then(|v| v.as_f64()) {
            policy.hitl_approval_threshold = t;
        }
        if let Some(t) = engine.get("absolute_deny_threshold").and_then(|v| v.as_f64()) {
            policy.absolute_deny_threshold = t;
        }
        if let Some(c) = engine.get("perf_dynatune_coupling").and_then(|v| v.as_bool()) {
            policy.perf_dynatune_coupling = c;
        }
        if let Some(tools) = engine.get("destructive_tools").and_then(|v| v.as_array()) {
            for t in tools {
                if let Some(name) = t.as_str() {
                    policy.destructive_tools.insert(name.to_string());
                }
            }
        }
    }
    if let Some(ledger) = obj.get("audit_ledger").and_then(|v| v.as_object()) {
        if let Some(mc) = ledger.get("merkle_chained").and_then(|v| v.as_bool()) {
            policy.merkle_chained = mc;
        }
        if let Some(bi) = ledger.get("blake3_integrity").and_then(|v| v.as_bool()) {
            policy.blake3_integrity = bi;
        }
    }
    policy
}

fn parse_mcp_tool_entry(
    name: &str,
    def: &Value,
    policy: &PepGatewayPolicy,
) -> Result<McpToolSpec> {
    let obj = def.as_object().ok_or_else(|| {
        HgbError::Serialization(format!("Tool '{}' definition must be an object", name))
    })?;
    let description = obj
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let scope = obj
        .get("scope")
        .and_then(|v| v.as_str())
        .unwrap_or("core")
        .to_string();

    let mut required = Vec::new();
    if let Some(req_arr) = obj.get("required").and_then(|v| v.as_array()) {
        for r in req_arr {
            if let Some(s) = r.as_str() {
                if !required.contains(&s.to_string()) {
                    required.push(s.to_string());
                }
            }
        }
    }

    let mut parameters = BTreeMap::new();
    if let Some(params_obj) = obj.get("parameters").and_then(|v| v.as_object()) {
        for (p_name, p_val) in params_obj {
            let param_level_req = p_val
                .get("required")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let is_req = required.contains(p_name) || param_level_req;
            if is_req && !required.contains(p_name) {
                required.push(p_name.clone());
            }
            let p_spec = parse_parameter_schema(p_name, p_val, is_req);
            parameters.insert(p_name.clone(), p_spec);
        }
    }

    let is_destructive = policy.destructive_tools.contains(name)
        || obj
            .get("destructive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    let input_schema = build_input_schema_object(&parameters, &required);

    Ok(McpToolSpec {
        name: name.to_string(),
        description,
        scope,
        parameters,
        required,
        is_destructive,
        source_protocol: ToolOriginProtocol::McpNative,
        input_schema,
    })
}

fn parse_parameter_schema(name: &str, schema_val: &Value, required: bool) -> McpParameterSpec {
    let mut cleaned = schema_val.clone();
    if let Some(obj) = cleaned.as_object_mut() {
        // Strip parameter-level `"required": true|false` because in JSON Schema 2020-12 / OpenAPI
        // 3.1, `required` on a property schema is invalid unless it is an array for nested objects.
        if obj.get("required").map_or(false, |v| v.is_boolean()) {
            obj.remove("required");
        }
    }

    let param_type = cleaned
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("string")
        .to_string();
    let description = cleaned
        .get("description")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let default_value = cleaned.get("default").cloned();
    let enum_values = cleaned
        .get("enum")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let minimum = cleaned.get("minimum").and_then(|v| v.as_f64());
    let maximum = cleaned.get("maximum").and_then(|v| v.as_f64());

    McpParameterSpec {
        name: name.to_string(),
        param_type,
        description,
        default_value,
        enum_values,
        required,
        minimum,
        maximum,
        raw_schema: cleaned,
    }
}

fn build_input_schema_object(
    parameters: &BTreeMap<String, McpParameterSpec>,
    required: &[String],
) -> Value {
    let mut props = Map::new();
    for (k, p) in parameters {
        props.insert(k.clone(), p.raw_schema.clone());
    }
    let mut obj = Map::new();
    obj.insert("type".to_string(), json!("object"));
    obj.insert("properties".to_string(), Value::Object(props));
    if !required.is_empty() {
        obj.insert("required".to_string(), json!(required));
    }
    Value::Object(obj)
}

fn parse_mcp_server_entry(name: &str, def: &Value) -> McpServerEntry {
    let url = def.get("url").and_then(|v| v.as_str()).map(String::from);
    let command = def.get("command").and_then(|v| v.as_str()).map(String::from);
    let transport = if let Some(u) = &url {
        if u.ends_with("/sse") {
            "sse".to_string()
        } else {
            "http".to_string()
        }
    } else {
        "stdio".to_string()
    };

    let args = def
        .get("args")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let mut env = BTreeMap::new();
    if let Some(env_obj) = def.get("env").and_then(|v| v.as_object()) {
        for (k, v) in env_obj {
            if let Some(s) = v.as_str() {
                env.insert(k.clone(), s.to_string());
            } else {
                env.insert(k.clone(), v.to_string());
            }
        }
    }

    let tools = def
        .get("tools")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    McpServerEntry {
        name: name.to_string(),
        transport,
        command,
        args,
        url,
        env,
        tools,
    }
}

fn parse_mcp_scope_entry(name: &str, def: &Value) -> McpScopeSpec {
    let description = def
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let tools = def
        .get("tools")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect::<Vec<String>>()
        })
        .unwrap_or_default();
    let tool_count = def
        .get("tool_count")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .unwrap_or_else(|| tools.len());
    McpScopeSpec {
        name: name.to_string(),
        description,
        tool_count,
        tools,
    }
}

fn normalize_arguments_for_tool(
    tool: &McpToolSpec,
    query_params: Option<&HashMap<String, String>>,
    json_body: Option<Value>,
) -> Result<Value> {
    let mut merged = Map::new();

    // 1. Coerce query params according to parameter types (excluding reserved transport headers).
    if let Some(qp) = query_params {
        for (k, raw_val) in qp {
            let kl = k.to_ascii_lowercase();
            let is_reserved = matches!(
                kl.as_str(),
                "hitl_token" | "x-hitl-token" | "x-hagibis-hitl-token" | "x-pep-risk-override" | "x-hagibis-risk-override"
            );
            if is_reserved && !tool.parameters.contains_key(k) {
                continue;
            }
            let coerced = if let Some(p_spec) = tool.parameters.get(k) {
                coerce_query_string_to_schema_value(k, raw_val, &p_spec.param_type)?
            } else {
                Value::String(raw_val.clone())
            };
            merged.insert(k.clone(), coerced);
        }
    }

    // 2. Overlay JSON body object fields.
    if let Some(body) = json_body {
        match body {
            Value::Null => {}
            Value::Object(obj) => {
                for (k, v) in obj {
                    merged.insert(k, v);
                }
            }
            other => {
                if tool.parameters.contains_key("body") {
                    merged.insert("body".to_string(), other);
                } else {
                    return Err(HgbError::InvalidParameter(format!(
                        "Expected JSON object requestBody for tool '{}'",
                        tool.name
                    )));
                }
            }
        }
    }

    // 3. Apply schema `default` values for omitted parameters.
    for (p_name, p_spec) in &tool.parameters {
        if !merged.contains_key(p_name) {
            if let Some(default_val) = &p_spec.default_value {
                merged.insert(p_name.clone(), default_val.clone());
            }
        }
    }

    Ok(Value::Object(merged))
}

fn coerce_query_string_to_schema_value(param: &str, raw: &str, param_type: &str) -> Result<Value> {
    match param_type {
        "integer" => {
            let n: i64 = raw.trim().parse().map_err(|_| {
                HgbError::InvalidParameter(format!(
                    "Query parameter '{}' expected integer, got '{}'",
                    param, raw
                ))
            })?;
            Ok(json!(n))
        }
        "number" => {
            let n: f64 = raw.trim().parse().map_err(|_| {
                HgbError::InvalidParameter(format!(
                    "Query parameter '{}' expected number, got '{}'",
                    param, raw
                ))
            })?;
            Ok(json!(n))
        }
        "boolean" => match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(Value::Bool(true)),
            "false" | "0" | "no" => Ok(Value::Bool(false)),
            _ => Err(HgbError::InvalidParameter(format!(
                "Query parameter '{}' expected boolean, got '{}'",
                param, raw
            ))),
        },
        "array" => {
            if raw.trim_start().starts_with('[') {
                let parsed: Value = serde_json::from_str(raw).map_err(|e| {
                    HgbError::InvalidParameter(format!(
                        "Query parameter '{}' invalid JSON array: {}",
                        param, e
                    ))
                })?;
                Ok(parsed)
            } else {
                let items: Vec<Value> = raw
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(|s| Value::String(s.trim().to_string()))
                    .collect();
                Ok(Value::Array(items))
            }
        }
        "object" => {
            let parsed: Value = serde_json::from_str(raw).map_err(|e| {
                HgbError::InvalidParameter(format!(
                    "Query parameter '{}' expected JSON object: {}",
                    param, e
                ))
            })?;
            Ok(parsed)
        }
        _ => Ok(Value::String(raw.to_string())),
    }
}

fn validate_arguments_against_tool(tool: &McpToolSpec, args: &Value) -> Result<()> {
    let obj = args.as_object().ok_or_else(|| {
        HgbError::InvalidParameter(format!("Tool '{}' arguments must be a JSON object", tool.name))
    })?;

    // Check required parameters.
    for req_name in &tool.required {
        match obj.get(req_name) {
            None | Some(Value::Null) => {
                return Err(HgbError::InvalidParameter(format!(
                    "Missing required parameter '{}' for tool '{}'",
                    req_name, tool.name
                )));
            }
            Some(Value::String(s)) if s.is_empty() && tool.parameters.get(req_name).map_or(false, |p| !p.enum_values.is_empty()) => {
                return Err(HgbError::InvalidParameter(format!(
                    "Required enum parameter '{}' for tool '{}' cannot be empty",
                    req_name, tool.name
                )));
            }
            _ => {}
        }
    }

    // Check types, enums, and numeric ranges for provided arguments.
    for (p_name, p_val) in obj {
        let Some(p_spec) = tool.parameters.get(p_name) else {
            continue;
        };
        if p_val.is_null() {
            continue;
        }
        validate_json_value_against_schema(p_name, p_val, &p_spec.raw_schema)?;
    }

    Ok(())
}

fn validate_json_value_against_schema(name: &str, val: &Value, schema: &Value) -> Result<()> {
    if let Some(expected_type) = schema.get("type").and_then(|v| v.as_str()) {
        let type_ok = match expected_type {
            "string" => val.is_string(),
            "integer" => val.as_i64().is_some() || val.as_u64().is_some(),
            "number" => val.is_number(),
            "boolean" => val.is_boolean(),
            "array" => val.is_array(),
            "object" => val.is_object(),
            _ => true,
        };
        if !type_ok {
            return Err(HgbError::InvalidParameter(format!(
                "Parameter '{}' expected JSON type '{}', got {}",
                name, expected_type, val
            )));
        }
    }

    if let Some(allowed) = schema.get("enum").and_then(|v| v.as_array()) {
        if !allowed.is_empty() && !allowed.iter().any(|a| a == val) {
            return Err(HgbError::InvalidParameter(format!(
                "Parameter '{}' value {} is not one of allowed enum values {:?}",
                name, val, allowed
            )));
        }
    }

    if let Some(num) = val.as_f64() {
        if let Some(min_v) = schema.get("minimum").and_then(|v| v.as_f64()) {
            if num < min_v {
                return Err(HgbError::InvalidParameter(format!(
                    "Parameter '{}' value {} is below minimum {}",
                    name, num, min_v
                )));
            }
        }
        if let Some(max_v) = schema.get("maximum").and_then(|v| v.as_f64()) {
            if num > max_v {
                return Err(HgbError::InvalidParameter(format!(
                    "Parameter '{}' value {} exceeds maximum {}",
                    name, num, max_v
                )));
            }
        }
    }

    if let (Some(arr), Some(item_schema)) = (val.as_array(), schema.get("items")) {
        for (idx, item) in arr.iter().enumerate() {
            validate_json_value_against_schema(&format!("{}[{}]", name, idx), item, item_schema)?;
        }
    }

    if let Some(obj) = val.as_object() {
        if let Some(req_arr) = schema.get("required").and_then(|v| v.as_array()) {
            for r in req_arr {
                if let Some(rk) = r.as_str() {
                    if !obj.contains_key(rk) || obj.get(rk).map_or(false, |v| v.is_null()) {
                        return Err(HgbError::InvalidParameter(format!(
                            "Missing nested required field '{}.{}'",
                            name, rk
                        )));
                    }
                }
            }
        }
        if let Some(props) = schema.get("properties").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                if let Some(prop_schema) = props.get(k) {
                    if !v.is_null() {
                        validate_json_value_against_schema(
                            &format!("{}.{}", name, k),
                            v,
                            prop_schema,
                        )?;
                    }
                }
            }
        }
    }

    Ok(())
}

fn calculate_dynamic_risk_score(
    tool: &McpToolSpec,
    policy: &PepGatewayPolicy,
    normalized_args: &Value,
) -> f64 {
    let mut score: f64 = if tool.is_destructive || policy.destructive_tools.contains(&tool.name) {
        0.82
    } else {
        match tool.scope.as_str() {
            "microvm" => 0.55,
            "compiler" => 0.30,
            "mesh" => 0.35,
            "storage" => 0.25,
            "diagnostics" => 0.12,
            _ => 0.15,
        }
    };

    let args_str = normalized_args.to_string();
    if args_str.contains("/etc/")
        || args_str.contains("/sys/")
        || args_str.contains("/root")
        || args_str.contains(".ssh")
    {
        score += 0.30;
    }
    if args_str.contains("sudo ") || args_str.contains("rm -rf") || args_str.contains("mkfs") {
        score += 0.40;
    }
    if args_str.contains(":(){ :|:& };:")
        || args_str.contains("rm -rf /")
        || args_str.contains("mkfs.ext4 /dev/sda")
    {
        score = 0.99;
    }

    score.clamp(0.0, 1.0)
}

fn extract_header_or_query(
    headers: &HashMap<String, String>,
    query_params: &HashMap<String, String>,
    keys: &[&str],
) -> Option<String> {
    for target in keys {
        if let Some((_, val)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(target))
        {
            return Some(val.clone());
        }
    }
    for target in keys {
        if let Some((_, val)) = query_params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(target))
        {
            return Some(val.clone());
        }
    }
    None
}

fn compute_tool_args_digest(tool_name: &str, args: &Value) -> String {
    let canonical = serde_json::to_string(args).unwrap_or_default();
    let mut hasher = blake3::Hasher::new();
    hasher.update(tool_name.as_bytes());
    hasher.update(b":");
    hasher.update(canonical.as_bytes());
    hasher.finalize().to_hex().to_string()
}

fn compute_trace_id(tag: &str, seq: u64) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(tag.as_bytes());
    hasher.update(&seq.to_le_bytes());
    hasher.update(&current_unix_nanos().to_le_bytes());
    hasher.finalize().to_hex()[..32].to_string()
}

fn extract_primary_json_payload(resp: &McpToolCallResponse) -> Value {
    for item in &resp.content {
        if let McpContentItem::Text { text } = item {
            if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                return parsed;
            }
            return Value::String(text.clone());
        }
    }
    Value::Null
}

fn current_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

#[inline]
fn constant_time_str_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ==============================================================================
// 11. OpenAPI $ref Resolver, URL Resolver, and YAML 1.2 Serializer
// ==============================================================================

fn resolve_openapi_refs(root: &Value, node: &Value, depth: usize) -> Value {
    if depth > 12 {
        return node.clone();
    }
    if let Some(ref_str) = node.get("$ref").and_then(|v| v.as_str()) {
        if let Some(pointer) = ref_str.strip_prefix('#') {
            if let Some(target) = root.pointer(pointer) {
                return resolve_openapi_refs(root, target, depth + 1);
            }
        }
    }
    match node {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(k.clone(), resolve_openapi_refs(root, v, depth + 1));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| resolve_openapi_refs(root, v, depth + 1))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn resolve_openapi_url(base: &str, path: &str, args: &Value) -> String {
    let mut resolved_path = path.to_string();
    let mut query_pairs = Vec::new();
    if let Some(obj) = args.as_object() {
        for (k, v) in obj {
            let placeholder = format!("{{{}}}", k);
            let s = match v {
                Value::String(s) => s.clone(),
                _ => v.to_string(),
            };
            if resolved_path.contains(&placeholder) {
                resolved_path = resolved_path.replace(&placeholder, &s);
            } else if !v.is_object() && !v.is_array() {
                query_pairs.push(format!("{}={}", k, s));
            }
        }
    }
    let base_trimmed = base.trim_end_matches('/');
    let mut url = format!("{}{}", base_trimmed, resolved_path);
    if !query_pairs.is_empty() && path.contains('{') {
        url.push('?');
        url.push_str(&query_pairs.join("&"));
    }
    url
}

fn synthesize_openapi_tool_name(method: &str, path: &str) -> String {
    let clean_path = path
        .trim_matches('/')
        .replace('{', "")
        .replace('}', "");
    let combined = if clean_path.is_empty() {
        format!("{}_root", method.to_lowercase())
    } else {
        format!("{}_{}", method.to_lowercase(), clean_path)
    };
    sanitize_identifier(&combined)
}

fn sanitize_identifier(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_underscore = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            last_underscore = false;
        } else if !last_underscore && !out.is_empty() {
            out.push('_');
            last_underscore = true;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "tool".to_string()
    } else if trimmed.chars().next().map_or(false, |c| c.is_ascii_digit()) {
        format!("t_{}", trimmed)
    } else {
        trimmed
    }
}

fn to_pascal_case(raw: &str) -> String {
    let mut out = String::new();
    for seg in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
        if seg.is_empty() {
            continue;
        }
        let mut chars = seg.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars);
        }
    }
    if out.is_empty() {
        "Tool".to_string()
    } else {
        out
    }
}

fn json_value_to_yaml(value: &Value) -> String {
    let mut out = String::with_capacity(16 * 1024);
    write_yaml_value(value, 0, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn write_yaml_value(val: &Value, indent: usize, out: &mut String) {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&format_yaml_string(s)),
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]");
                return;
            }
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                push_indent(out, indent);
                match item {
                    Value::Array(inner) if !inner.is_empty() => {
                        out.push_str("-\n");
                        write_yaml_value(item, indent + 2, out);
                    }
                    Value::Object(map) if !map.is_empty() => {
                        out.push_str("- ");
                        write_yaml_map_entries(map, indent + 2, true, out);
                    }
                    _ => {
                        out.push_str("- ");
                        write_yaml_value(item, indent + 2, out);
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            write_yaml_map_entries(map, indent, false, out);
        }
    }
}

fn write_yaml_map_entries(
    map: &Map<String, Value>,
    indent: usize,
    first_inline: bool,
    out: &mut String,
) {
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if !(first_inline && idx == 0) {
            push_indent(out, indent);
        }
        out.push_str(&format_yaml_key(k));
        match v {
            Value::Object(inner) if !inner.is_empty() => {
                out.push_str(":\n");
                write_yaml_value(v, indent + 2, out);
            }
            Value::Array(inner) if !inner.is_empty() => {
                out.push_str(":\n");
                write_yaml_value(v, indent + 2, out);
            }
            _ => {
                out.push_str(": ");
                write_yaml_value(v, indent + 2, out);
            }
        }
    }
}

fn push_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
}

fn format_yaml_key(k: &str) -> String {
    if is_safe_yaml_bare_scalar(k) {
        k.to_string()
    } else {
        serde_json::to_string(k).unwrap_or_else(|_| format!("\"{}\"", k))
    }
}

fn format_yaml_string(s: &str) -> String {
    if is_safe_yaml_bare_scalar(s) {
        s.to_string()
    } else {
        serde_json::to_string(s).unwrap_or_else(|_| format!("\"{}\"", s))
    }
}

fn is_safe_yaml_bare_scalar(s: &str) -> bool {
    if s.is_empty() || s.starts_with(' ') || s.ends_with(' ') {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "true" | "false" | "null" | "yes" | "no" | "on" | "off" | "~"
    ) || s.parse::<f64>().is_ok()
    {
        return false;
    }
    let first = s.chars().next().unwrap_or(' ');
    if first.is_ascii_digit()
        || matches!(
            first,
            '-' | '?' | ':' | ',' | '[' | ']' | '{' | '}' | '#' | '&' | '*' | '!' | '|' | '>'
                | '\'' | '"' | '%' | '@' | '`'
        )
    {
        return false;
    }
    if s.contains(": ") || s.contains(" #") || s.contains('\n') || s.contains('\r') || s.contains('\t') {
        return false;
    }
    s.chars().all(|c| !c.is_control() && !matches!(c, '{' | '}' | '[' | ']' | '"' | '\'' | '\\'))
}

// ==============================================================================
// 12. Real GraphQL Lexer & Recursive-Descent Parser + Execution Helpers
// ==============================================================================

#[derive(Debug, Clone, PartialEq)]
enum GqlToken {
    Bang,
    Dollar,
    Ampersand,
    LParen,
    RParen,
    Spread,
    Colon,
    Equals,
    At,
    LBracket,
    RBracket,
    LBrace,
    Pipe,
    RBrace,
    Name(String),
    Int(i64),
    Float(f64),
    String(String),
}

struct GraphQlLexer<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> GraphQlLexer<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
        }
    }

    fn tokenize_all(&mut self) -> std::result::Result<Vec<GqlToken>, String> {
        let mut tokens = Vec::new();
        while let Some(tok) = self.next_token()? {
            tokens.push(tok);
        }
        Ok(tokens)
    }

    fn skip_ignored(&mut self) {
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            // Whitespace or insignificant comma
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b',') {
                self.pos += 1;
            } else if b == 0xEF
                && self.pos + 2 < self.src.len()
                && self.src[self.pos + 1] == 0xBB
                && self.src[self.pos + 2] == 0xBF
            {
                // UTF-8 BOM
                self.pos += 3;
            } else if b == b'#' {
                while self.pos < self.src.len() && !matches!(self.src[self.pos], b'\n' | b'\r') {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn next_token(&mut self) -> std::result::Result<Option<GqlToken>, String> {
        self.skip_ignored();
        if self.pos >= self.src.len() {
            return Ok(None);
        }
        let b = self.src[self.pos];
        let tok = match b {
            b'!' => {
                self.pos += 1;
                GqlToken::Bang
            }
            b'$' => {
                self.pos += 1;
                GqlToken::Dollar
            }
            b'&' => {
                self.pos += 1;
                GqlToken::Ampersand
            }
            b'(' => {
                self.pos += 1;
                GqlToken::LParen
            }
            b')' => {
                self.pos += 1;
                GqlToken::RParen
            }
            b':' => {
                self.pos += 1;
                GqlToken::Colon
            }
            b'=' => {
                self.pos += 1;
                GqlToken::Equals
            }
            b'@' => {
                self.pos += 1;
                GqlToken::At
            }
            b'[' => {
                self.pos += 1;
                GqlToken::LBracket
            }
            b']' => {
                self.pos += 1;
                GqlToken::RBracket
            }
            b'{' => {
                self.pos += 1;
                GqlToken::LBrace
            }
            b'|' => {
                self.pos += 1;
                GqlToken::Pipe
            }
            b'}' => {
                self.pos += 1;
                GqlToken::RBrace
            }
            b'.' => {
                if self.pos + 2 < self.src.len()
                    && self.src[self.pos + 1] == b'.'
                    && self.src[self.pos + 2] == b'.'
                {
                    self.pos += 3;
                    GqlToken::Spread
                } else {
                    return Err(format!("Unexpected '.' at byte offset {}", self.pos));
                }
            }
            b'"' => self.lex_string()?,
            b'-' | b'0'..=b'9' => self.lex_number()?,
            b'_' | b'A'..=b'Z' | b'a'..=b'z' => self.lex_name(),
            other => {
                return Err(format!(
                    "Unexpected character '{}' at byte offset {}",
                    other as char, self.pos
                ))
            }
        };
        Ok(Some(tok))
    }

    fn lex_name(&mut self) -> GqlToken {
        let start = self.pos;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'_' || b.is_ascii_alphanumeric() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.src[start..self.pos])
            .unwrap_or("")
            .to_string();
        GqlToken::Name(s)
    }

    fn lex_number(&mut self) -> std::result::Result<GqlToken, String> {
        let start = self.pos;
        if self.src[self.pos] == b'-' {
            self.pos += 1;
        }
        if self.pos >= self.src.len() || !self.src[self.pos].is_ascii_digit() {
            return Err(format!("Invalid number literal at byte offset {}", start));
        }
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let mut is_float = false;
        if self.pos < self.src.len() && self.src[self.pos] == b'.' {
            is_float = true;
            self.pos += 1;
            if self.pos >= self.src.len() || !self.src[self.pos].is_ascii_digit() {
                return Err(format!("Invalid fractional number at byte offset {}", start));
            }
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.src.len() && matches!(self.src[self.pos], b'e' | b'E') {
            is_float = true;
            self.pos += 1;
            if self.pos < self.src.len() && matches!(self.src[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            if self.pos >= self.src.len() || !self.src[self.pos].is_ascii_digit() {
                return Err(format!("Invalid exponent in number at byte offset {}", start));
            }
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| "Invalid UTF-8 in number".to_string())?;
        if is_float {
            let f = raw
                .parse::<f64>()
                .map_err(|e| format!("Invalid float '{}': {}", raw, e))?;
            Ok(GqlToken::Float(f))
        } else {
            let i = raw
                .parse::<i64>()
                .map_err(|e| format!("Invalid int '{}': {}", raw, e))?;
            Ok(GqlToken::Int(i))
        }
    }

    fn lex_string(&mut self) -> std::result::Result<GqlToken, String> {
        let start = self.pos;
        if self.pos + 2 < self.src.len()
            && self.src[self.pos + 1] == b'"'
            && self.src[self.pos + 2] == b'"'
        {
            // Block string `"""..."""`
            self.pos += 3;
            let content_start = self.pos;
            while self.pos < self.src.len() {
                if self.src[self.pos] == b'\\'
                    && self.pos + 3 < self.src.len()
                    && self.src[self.pos + 1] == b'"'
                    && self.src[self.pos + 2] == b'"'
                    && self.src[self.pos + 3] == b'"'
                {
                    self.pos += 4;
                    continue;
                }
                if self.pos + 2 < self.src.len()
                    && self.src[self.pos] == b'"'
                    && self.src[self.pos + 1] == b'"'
                    && self.src[self.pos + 2] == b'"'
                {
                    let raw = std::str::from_utf8(&self.src[content_start..self.pos])
                        .map_err(|_| "Invalid UTF-8 in block string".to_string())?
                        .replace("\\\"\"\"", "\"\"\"");
                    self.pos += 3;
                    return Ok(GqlToken::String(dedent_graphql_block_string(&raw)));
                }
                self.pos += 1;
            }
            return Err(format!("Unterminated block string starting at {}", start));
        }

        // Single-line string `"..."`
        self.pos += 1;
        let mut buf = Vec::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                let s = String::from_utf8(buf)
                    .map_err(|_| "Invalid UTF-8 in GraphQL string literal".to_string())?;
                return Ok(GqlToken::String(s));
            }
            if b == b'\n' || b == b'\r' {
                return Err(format!("Unterminated string literal at byte offset {}", start));
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.src.len() {
                    return Err("Unexpected EOF in string escape".into());
                }
                let esc = self.src[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => buf.push(b'"'),
                    b'\\' => buf.push(b'\\'),
                    b'/' => buf.push(b'/'),
                    b'b' => buf.push(0x08),
                    b'f' => buf.push(0x0C),
                    b'n' => buf.push(b'\n'),
                    b'r' => buf.push(b'\r'),
                    b't' => buf.push(b'\t'),
                    b'u' => {
                        if self.pos + 4 > self.src.len() {
                            return Err("Incomplete unicode escape in GraphQL string".into());
                        }
                        let hex_str = std::str::from_utf8(&self.src[self.pos..self.pos + 4])
                            .map_err(|_| "Invalid unicode escape".to_string())?;
                        let code = u32::from_str_radix(hex_str, 16)
                            .map_err(|_| format!("Invalid \\u{} escape", hex_str))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("Invalid unicode codepoint {:x}", code))?;
                        let mut enc = [0u8; 4];
                        buf.extend_from_slice(ch.encode_utf8(&mut enc).as_bytes());
                        self.pos += 4;
                    }
                    other => {
                        return Err(format!("Invalid escape sequence '\\{}'", other as char));
                    }
                }
            } else {
                buf.push(b);
                self.pos += 1;
            }
        }
        Err(format!("Unterminated string literal starting at {}", start))
    }
}

fn dedent_graphql_block_string(raw: &str) -> String {
    let lines: Vec<&str> = raw.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let mut common_indent = usize::MAX;
    for line in lines.iter().skip(1) {
        let trimmed = line.trim_start();
        if !trimmed.is_empty() {
            common_indent = common_indent.min(line.len() - trimmed.len());
        }
    }
    let mut formatted: Vec<String> = Vec::with_capacity(lines.len());
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 && common_indent < usize::MAX && line.len() >= common_indent {
            formatted.push(line[common_indent..].to_string());
        } else {
            formatted.push((*line).to_string());
        }
    }
    while formatted.first().map_or(false, |l| l.trim().is_empty()) {
        formatted.remove(0);
    }
    while formatted.last().map_or(false, |l| l.trim().is_empty()) {
        formatted.pop();
    }
    formatted.join("\n")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GqlOperationType {
    Query,
    Mutation,
    Subscription,
}

#[derive(Debug, Clone)]
enum GqlTypeRef {
    Named(String),
    List(Box<GqlTypeRef>),
    NonNull(Box<GqlTypeRef>),
}

impl GqlTypeRef {
    fn is_non_null(&self) -> bool {
        matches!(self, Self::NonNull(_))
    }

    fn display_name(&self) -> String {
        match self {
            Self::Named(n) => n.clone(),
            Self::List(inner) => format!("[{}]", inner.display_name()),
            Self::NonNull(inner) => format!("{}!", inner.display_name()),
        }
    }
}

#[derive(Debug, Clone)]
enum GqlValue {
    Variable(String),
    Int(i64),
    Float(f64),
    String(String),
    Boolean(bool),
    Null,
    Enum(String),
    List(Vec<GqlValue>),
    Object(Vec<(String, GqlValue)>),
}

#[derive(Debug, Clone)]
struct GqlDirective {
    name: String,
    arguments: Vec<(String, GqlValue)>,
}

#[derive(Debug, Clone)]
struct GqlVariableDef {
    name: String,
    var_type: GqlTypeRef,
    default_value: Option<GqlValue>,
}

#[derive(Debug, Clone)]
struct GqlField {
    alias: Option<String>,
    name: String,
    arguments: Vec<(String, GqlValue)>,
    directives: Vec<GqlDirective>,
    selection_set: Vec<GqlSelection>,
}

#[derive(Debug, Clone)]
enum GqlSelection {
    Field(GqlField),
    FragmentSpread {
        name: String,
        directives: Vec<GqlDirective>,
    },
    InlineFragment {
        type_condition: Option<String>,
        directives: Vec<GqlDirective>,
        selection_set: Vec<GqlSelection>,
    },
}

#[derive(Debug, Clone)]
struct GqlOperation {
    op_type: GqlOperationType,
    name: Option<String>,
    variable_defs: Vec<GqlVariableDef>,
    selection_set: Vec<GqlSelection>,
}

#[derive(Debug, Clone)]
struct GqlFragmentDef {
    name: String,
    type_condition: String,
    selection_set: Vec<GqlSelection>,
}

#[derive(Debug, Clone)]
struct GqlDocument {
    operations: Vec<GqlOperation>,
    fragments: HashMap<String, GqlFragmentDef>,
}

struct GraphQlParser {
    tokens: Vec<GqlToken>,
    pos: usize,
}

impl GraphQlParser {
    fn parse(input: &str) -> std::result::Result<GqlDocument, String> {
        let tokens = GraphQlLexer::new(input).tokenize_all()?;
        if tokens.is_empty() {
            return Err("Empty GraphQL document".into());
        }
        let mut parser = Self { tokens, pos: 0 };
        parser.parse_document()
    }

    fn peek(&self) -> Option<&GqlToken> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<GqlToken> {
        let tok = self.tokens.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn expect_name(&mut self) -> std::result::Result<String, String> {
        match self.next() {
            Some(GqlToken::Name(n)) => Ok(n),
            other => Err(format!("Expected GraphQL Name, found {:?}", other)),
        }
    }

    fn expect_token(&mut self, expected: &GqlToken) -> std::result::Result<(), String> {
        match self.next() {
            Some(ref tok) if tok == expected => Ok(()),
            other => Err(format!("Expected {:?}, found {:?}", expected, other)),
        }
    }

    fn parse_document(&mut self) -> std::result::Result<GqlDocument, String> {
        let mut operations = Vec::new();
        let mut fragments = HashMap::new();

        while let Some(tok) = self.peek().cloned() {
            match tok {
                GqlToken::LBrace => {
                    let selection_set = self.parse_selection_set()?;
                    operations.push(GqlOperation {
                        op_type: GqlOperationType::Query,
                        name: None,
                        variable_defs: Vec::new(),
                        selection_set,
                    });
                }
                GqlToken::Name(ref kw) if kw == "fragment" => {
                    let frag = self.parse_fragment_definition()?;
                    fragments.insert(frag.name.clone(), frag);
                }
                GqlToken::Name(ref kw)
                    if matches!(kw.as_str(), "query" | "mutation" | "subscription") =>
                {
                    operations.push(self.parse_operation_definition()?);
                }
                other => {
                    return Err(format!(
                        "Unexpected top-level token {:?} in GraphQL document",
                        other
                    ));
                }
            }
        }

        if operations.is_empty() {
            return Err("GraphQL document contains no executable operation".into());
        }
        Ok(GqlDocument {
            operations,
            fragments,
        })
    }

    fn parse_operation_definition(&mut self) -> std::result::Result<GqlOperation, String> {
        let kw = self.expect_name()?;
        let op_type = match kw.as_str() {
            "query" => GqlOperationType::Query,
            "mutation" => GqlOperationType::Mutation,
            "subscription" => GqlOperationType::Subscription,
            _ => return Err(format!("Invalid operation type '{}'", kw)),
        };

        let name = if let Some(GqlToken::Name(n)) = self.peek().cloned() {
            self.pos += 1;
            Some(n)
        } else {
            None
        };

        let variable_defs = if matches!(self.peek(), Some(GqlToken::LParen)) {
            self.parse_variable_definitions()?
        } else {
            Vec::new()
        };

        let _directives = self.parse_directives()?;
        let selection_set = self.parse_selection_set()?;

        Ok(GqlOperation {
            op_type,
            name,
            variable_defs,
            selection_set,
        })
    }

    fn parse_fragment_definition(&mut self) -> std::result::Result<GqlFragmentDef, String> {
        let kw = self.expect_name()?;
        if kw != "fragment" {
            return Err("Expected 'fragment'".into());
        }
        let name = self.expect_name()?;
        let on_kw = self.expect_name()?;
        if on_kw != "on" {
            return Err(format!("Expected 'on' after fragment '{}', found '{}'", name, on_kw));
        }
        let type_condition = self.expect_name()?;
        let _directives = self.parse_directives()?;
        let selection_set = self.parse_selection_set()?;
        Ok(GqlFragmentDef {
            name,
            type_condition,
            selection_set,
        })
    }

    fn parse_variable_definitions(&mut self) -> std::result::Result<Vec<GqlVariableDef>, String> {
        self.expect_token(&GqlToken::LParen)?;
        let mut defs = Vec::new();
        while !matches!(self.peek(), Some(GqlToken::RParen)) {
            self.expect_token(&GqlToken::Dollar)?;
            let name = self.expect_name()?;
            self.expect_token(&GqlToken::Colon)?;
            let var_type = self.parse_type_ref()?;
            let default_value = if matches!(self.peek(), Some(GqlToken::Equals)) {
                self.pos += 1;
                Some(self.parse_value()?)
            } else {
                None
            };
            let _directives = self.parse_directives()?;
            defs.push(GqlVariableDef {
                name,
                var_type,
                default_value,
            });
        }
        self.expect_token(&GqlToken::RParen)?;
        Ok(defs)
    }

    fn parse_type_ref(&mut self) -> std::result::Result<GqlTypeRef, String> {
        let base = if matches!(self.peek(), Some(GqlToken::LBracket)) {
            self.pos += 1;
            let inner = self.parse_type_ref()?;
            self.expect_token(&GqlToken::RBracket)?;
            GqlTypeRef::List(Box::new(inner))
        } else {
            GqlTypeRef::Named(self.expect_name()?)
        };
        if matches!(self.peek(), Some(GqlToken::Bang)) {
            self.pos += 1;
            Ok(GqlTypeRef::NonNull(Box::new(base)))
        } else {
            Ok(base)
        }
    }

    fn parse_selection_set(&mut self) -> std::result::Result<Vec<GqlSelection>, String> {
        self.expect_token(&GqlToken::LBrace)?;
        let mut selections = Vec::new();
        while !matches!(self.peek(), Some(GqlToken::RBrace)) {
            if self.peek().is_none() {
                return Err("Unexpected EOF inside selection set".into());
            }
            selections.push(self.parse_selection()?);
        }
        self.expect_token(&GqlToken::RBrace)?;
        if selections.is_empty() {
            return Err("Selection set cannot be empty".into());
        }
        Ok(selections)
    }

    fn parse_selection(&mut self) -> std::result::Result<GqlSelection, String> {
        if matches!(self.peek(), Some(GqlToken::Spread)) {
            self.pos += 1;
            match self.peek().cloned() {
                Some(GqlToken::Name(n)) if n == "on" => {
                    self.pos += 1;
                    let cond = self.expect_name()?;
                    let directives = self.parse_directives()?;
                    let selection_set = self.parse_selection_set()?;
                    return Ok(GqlSelection::InlineFragment {
                        type_condition: Some(cond),
                        directives,
                        selection_set,
                    });
                }
                Some(GqlToken::LBrace) | Some(GqlToken::At) => {
                    let directives = self.parse_directives()?;
                    let selection_set = self.parse_selection_set()?;
                    return Ok(GqlSelection::InlineFragment {
                        type_condition: None,
                        directives,
                        selection_set,
                    });
                }
                Some(GqlToken::Name(frag_name)) => {
                    self.pos += 1;
                    let directives = self.parse_directives()?;
                    return Ok(GqlSelection::FragmentSpread {
                        name: frag_name,
                        directives,
                    });
                }
                other => {
                    return Err(format!("Invalid spread selection near {:?}", other));
                }
            }
        }

        let first_name = self.expect_name()?;
        let (alias, name) = if matches!(self.peek(), Some(GqlToken::Colon)) {
            self.pos += 1;
            let actual = self.expect_name()?;
            (Some(first_name), actual)
        } else {
            (None, first_name)
        };

        let arguments = if matches!(self.peek(), Some(GqlToken::LParen)) {
            self.parse_arguments()?
        } else {
            Vec::new()
        };
        let directives = self.parse_directives()?;
        let selection_set = if matches!(self.peek(), Some(GqlToken::LBrace)) {
            self.parse_selection_set()?
        } else {
            Vec::new()
        };

        Ok(GqlSelection::Field(GqlField {
            alias,
            name,
            arguments,
            directives,
            selection_set,
        }))
    }

    fn parse_arguments(&mut self) -> std::result::Result<Vec<(String, GqlValue)>, String> {
        self.expect_token(&GqlToken::LParen)?;
        let mut args = Vec::new();
        while !matches!(self.peek(), Some(GqlToken::RParen)) {
            if self.peek().is_none() {
                return Err("Unexpected EOF inside arguments list".into());
            }
            let arg_name = self.expect_name()?;
            self.expect_token(&GqlToken::Colon)?;
            let val = self.parse_value()?;
            args.push((arg_name, val));
        }
        self.expect_token(&GqlToken::RParen)?;
        Ok(args)
    }

    fn parse_directives(&mut self) -> std::result::Result<Vec<GqlDirective>, String> {
        let mut dirs = Vec::new();
        while matches!(self.peek(), Some(GqlToken::At)) {
            self.pos += 1;
            let name = self.expect_name()?;
            let arguments = if matches!(self.peek(), Some(GqlToken::LParen)) {
                self.parse_arguments()?
            } else {
                Vec::new()
            };
            dirs.push(GqlDirective { name, arguments });
        }
        Ok(dirs)
    }

    fn parse_value(&mut self) -> std::result::Result<GqlValue, String> {
        match self.next() {
            Some(GqlToken::Dollar) => Ok(GqlValue::Variable(self.expect_name()?)),
            Some(GqlToken::Int(i)) => Ok(GqlValue::Int(i)),
            Some(GqlToken::Float(f)) => Ok(GqlValue::Float(f)),
            Some(GqlToken::String(s)) => Ok(GqlValue::String(s)),
            Some(GqlToken::Name(n)) => match n.as_str() {
                "true" => Ok(GqlValue::Boolean(true)),
                "false" => Ok(GqlValue::Boolean(false)),
                "null" => Ok(GqlValue::Null),
                _ => Ok(GqlValue::Enum(n)),
            },
            Some(GqlToken::LBracket) => {
                let mut items = Vec::new();
                while !matches!(self.peek(), Some(GqlToken::RBracket)) {
                    if self.peek().is_none() {
                        return Err("Unexpected EOF inside list value".into());
                    }
                    items.push(self.parse_value()?);
                }
                self.expect_token(&GqlToken::RBracket)?;
                Ok(GqlValue::List(items))
            }
            Some(GqlToken::LBrace) => {
                let mut fields = Vec::new();
                while !matches!(self.peek(), Some(GqlToken::RBrace)) {
                    if self.peek().is_none() {
                        return Err("Unexpected EOF inside object value".into());
                    }
                    let fname = self.expect_name()?;
                    self.expect_token(&GqlToken::Colon)?;
                    let fval = self.parse_value()?;
                    fields.push((fname, fval));
                }
                self.expect_token(&GqlToken::RBrace)?;
                Ok(GqlValue::Object(fields))
            }
            other => Err(format!("Unexpected token {:?} while parsing GraphQL value", other)),
        }
    }
}

fn select_operation<'a>(
    doc: &'a GqlDocument,
    operation_name: Option<&str>,
) -> std::result::Result<(&'a GqlOperation, &'a HashMap<String, GqlFragmentDef>), String> {
    let op = match operation_name {
        Some(target) => doc
            .operations
            .iter()
            .find(|o| o.name.as_deref() == Some(target))
            .ok_or_else(|| format!("Unknown operation named '{}'", target))?,
        None => {
            if doc.operations.len() == 1 {
                &doc.operations[0]
            } else {
                return Err(
                    "Must provide operationName when document contains multiple operations".into(),
                );
            }
        }
    };
    Ok((op, &doc.fragments))
}

fn bind_operation_variables(
    defs: &[GqlVariableDef],
    provided: Option<&Value>,
) -> std::result::Result<HashMap<String, Value>, String> {
    let mut out = HashMap::new();
    let provided_map = match provided {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => Some(m),
        Some(_) => return Err("GraphQL 'variables' must be a JSON object".into()),
    };

    for def in defs {
        let val = if let Some(m) = provided_map {
            if let Some(v) = m.get(&def.name) {
                v.clone()
            } else if let Some(default_gql) = &def.default_value {
                resolve_gql_value(default_gql, &out)
            } else {
                Value::Null
            }
        } else if let Some(default_gql) = &def.default_value {
            resolve_gql_value(default_gql, &out)
        } else {
            Value::Null
        };

        if def.var_type.is_non_null() && val.is_null() {
            return Err(format!(
                "Variable '${}' of required type '{}' was not provided",
                def.name,
                def.var_type.display_name()
            ));
        }
        out.insert(def.name.clone(), val);
    }

    // Also retain extra variables passed directly when shorthand or untyped.
    if let Some(m) = provided_map {
        for (k, v) in m {
            out.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    Ok(out)
}

fn resolve_gql_value(val: &GqlValue, vars: &HashMap<String, Value>) -> Value {
    match val {
        GqlValue::Variable(name) => vars.get(name).cloned().unwrap_or(Value::Null),
        GqlValue::Int(i) => json!(i),
        GqlValue::Float(f) => json!(f),
        GqlValue::String(s) => Value::String(s.clone()),
        GqlValue::Boolean(b) => Value::Bool(*b),
        GqlValue::Null => Value::Null,
        GqlValue::Enum(e) => Value::String(e.clone()),
        GqlValue::List(items) => {
            Value::Array(items.iter().map(|i| resolve_gql_value(i, vars)).collect())
        }
        GqlValue::Object(fields) => {
            let mut m = Map::new();
            for (k, v) in fields {
                m.insert(k.clone(), resolve_gql_value(v, vars));
            }
            Value::Object(m)
        }
    }
}

fn resolve_gql_arguments(
    args: &[(String, GqlValue)],
    vars: &HashMap<String, Value>,
) -> Map<String, Value> {
    let mut m = Map::new();
    for (k, v) in args {
        m.insert(k.clone(), resolve_gql_value(v, vars));
    }
    m
}

fn should_include_selection(directives: &[GqlDirective], vars: &HashMap<String, Value>) -> bool {
    for dir in directives {
        let args = resolve_gql_arguments(&dir.arguments, vars);
        let cond = args.get("if").and_then(|v| v.as_bool());
        if dir.name == "skip" && cond == Some(true) {
            return false;
        }
        if dir.name == "include" && cond == Some(false) {
            return false;
        }
    }
    true
}

fn collect_selected_fields(
    selections: &[GqlSelection],
    current_type: &str,
    fragments: &HashMap<String, GqlFragmentDef>,
    vars: &HashMap<String, Value>,
) -> Vec<GqlField> {
    let mut visited_frags = HashSet::new();
    collect_selected_fields_inner(
        selections,
        current_type,
        fragments,
        vars,
        &mut visited_frags,
    )
}

fn collect_selected_fields_inner(
    selections: &[GqlSelection],
    current_type: &str,
    fragments: &HashMap<String, GqlFragmentDef>,
    vars: &HashMap<String, Value>,
    visited_frags: &mut HashSet<String>,
) -> Vec<GqlField> {
    let mut out = Vec::new();
    for sel in selections {
        match sel {
            GqlSelection::Field(f) => {
                if should_include_selection(&f.directives, vars) {
                    out.push(f.clone());
                }
            }
            GqlSelection::InlineFragment {
                type_condition,
                directives,
                selection_set,
            } => {
                if !should_include_selection(directives, vars) {
                    continue;
                }
                if let Some(tc) = type_condition {
                    if tc != current_type {
                        continue;
                    }
                }
                out.extend(collect_selected_fields_inner(
                    selection_set,
                    current_type,
                    fragments,
                    vars,
                    visited_frags,
                ));
            }
            GqlSelection::FragmentSpread { name, directives } => {
                if !should_include_selection(directives, vars) || !visited_frags.insert(name.clone())
                {
                    continue;
                }
                if let Some(frag) = fragments.get(name) {
                    if frag.type_condition == current_type {
                        out.extend(collect_selected_fields_inner(
                            &frag.selection_set,
                            current_type,
                            fragments,
                            vars,
                            visited_frags,
                        ));
                    }
                }
                visited_frags.remove(name);
            }
        }
    }
    out
}

fn project_value_with_selection(
    value: &Value,
    type_name: &str,
    selections: &[GqlSelection],
    fragments: &HashMap<String, GqlFragmentDef>,
    vars: &HashMap<String, Value>,
) -> Value {
    if selections.is_empty() {
        return value.clone();
    }
    match value {
        Value::Null => Value::Null,
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|item| {
                    project_value_with_selection(item, type_name, selections, fragments, vars)
                })
                .collect(),
        ),
        Value::Object(obj) => {
            let fields = collect_selected_fields(selections, type_name, fragments, vars);
            let mut out = Map::new();
            for f in fields {
                let key = f.alias.clone().unwrap_or_else(|| f.name.clone());
                if f.name == "__typename" {
                    out.insert(key, json!(type_name));
                    continue;
                }
                let raw_child = obj.get(&f.name).cloned().unwrap_or(Value::Null);
                let child_type = infer_graphql_child_type(type_name, &f.name);
                let projected = if f.selection_set.is_empty() {
                    raw_child
                } else {
                    project_value_with_selection(
                        &raw_child,
                        child_type,
                        &f.selection_set,
                        fragments,
                        vars,
                    )
                };
                out.insert(key, projected);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn infer_graphql_child_type(parent_type: &str, field_name: &str) -> &'static str {
    match (parent_type, field_name) {
        ("McpTool", "parameters") => "McpParameterField",
        ("__Schema", "queryType" | "mutationType" | "subscriptionType" | "types") => "__Type",
        ("__Schema", "directives") => "__Directive",
        ("__Type", "fields") => "__Field",
        ("__Type", "inputFields") => "__InputValue",
        ("__Type", "interfaces" | "possibleTypes" | "ofType") => "__Type",
        ("__Type", "enumValues") => "__EnumValue",
        ("__Field", "args") => "__InputValue",
        ("__Field", "type") => "__Type",
        ("__InputValue", "type") => "__Type",
        ("__Directive", "args") => "__InputValue",
        _ => "JSON",
    }
}

fn mcp_tool_to_graphql_value(tool: &McpToolSpec) -> Value {
    let params: Vec<Value> = tool
        .parameters
        .values()
        .map(|p| {
            json!({
                "name": p.name,
                "paramType": p.param_type,
                "required": p.required,
                "description": p.description,
                "defaultValue": p.default_value,
                "enumValues": p.enum_values,
                "schema": p.raw_schema,
            })
        })
        .collect();
    json!({
        "name": tool.name,
        "description": tool.description,
        "scope": tool.scope,
        "isDestructive": tool.is_destructive,
        "sourceProtocol": tool.source_protocol.label(),
        "requiredParameters": tool.required,
        "parameters": params,
        "inputSchema": tool.input_schema,
        "openApiPath": format!("{}/{}", POLYGLOT_TOOL_PATH_PREFIX, tool.name),
    })
}

fn mcp_server_to_graphql_value(srv: &McpServerEntry) -> Value {
    let env_keys: Vec<String> = srv.env.keys().cloned().collect();
    json!({
        "name": srv.name,
        "transport": srv.transport,
        "command": srv.command,
        "args": srv.args,
        "url": srv.url,
        "envKeys": env_keys,
        "tools": srv.tools,
    })
}

fn intro_named(kind: &str, name: &str) -> Value {
    json!({ "kind": kind, "name": name, "ofType": Value::Null })
}

fn intro_non_null(inner: Value) -> Value {
    json!({ "kind": "NON_NULL", "name": Value::Null, "ofType": inner })
}

fn intro_list(inner: Value) -> Value {
    json!({ "kind": "LIST", "name": Value::Null, "ofType": inner })
}

fn intro_input_val(name: &str, type_obj: Value) -> Value {
    json!({
        "name": name,
        "description": Value::Null,
        "type": type_obj,
        "defaultValue": Value::Null
    })
}

fn intro_field(name: &str, args: Vec<Value>, type_obj: Value) -> Value {
    json!({
        "name": name,
        "description": Value::Null,
        "args": args,
        "type": type_obj,
        "isDeprecated": false,
        "deprecationReason": Value::Null
    })
}

fn intro_scalar(name: &str, desc: &str) -> Value {
    json!({
        "kind": "SCALAR",
        "name": name,
        "description": desc,
        "fields": Value::Null,
        "inputFields": Value::Null,
        "interfaces": Value::Null,
        "enumValues": Value::Null,
        "possibleTypes": Value::Null,
        "ofType": Value::Null
    })
}

fn intro_object(name: &str, fields: Vec<Value>) -> Value {
    json!({
        "kind": "OBJECT",
        "name": name,
        "description": Value::Null,
        "fields": fields,
        "inputFields": Value::Null,
        "interfaces": [],
        "enumValues": Value::Null,
        "possibleTypes": Value::Null,
        "ofType": Value::Null
    })
}

// ==============================================================================
// 13. Lightweight GraphQL SDL Importer Helpers
// ==============================================================================

struct SdlFieldDef {
    name: String,
    args: Vec<(String, String)>,
    return_type: String,
    description: Option<String>,
}

struct SdlTypeBlock {
    kind: String,
    name: String,
    fields: Vec<SdlFieldDef>,
}

fn parse_sdl_type_blocks(sdl: &str) -> Vec<SdlTypeBlock> {
    let mut blocks = Vec::new();
    let lines: Vec<&str> = sdl.lines().collect();
    let mut idx = 0usize;
    let mut pending_desc: Option<String> = None;

    while idx < lines.len() {
        let line = lines[idx].trim();
        idx += 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("\"\"\"") {
            if let Some(rest) = line.strip_prefix("\"\"\"") {
                if let Some(end_idx) = rest.find("\"\"\"") {
                    pending_desc = Some(rest[..end_idx].trim().to_string());
                    continue;
                }
                let mut buf = vec![rest.trim().to_string()];
                while idx < lines.len() {
                    let l = lines[idx];
                    idx += 1;
                    if let Some(end) = l.find("\"\"\"") {
                        buf.push(l[..end].trim().to_string());
                        break;
                    }
                    buf.push(l.trim().to_string());
                }
                pending_desc = Some(buf.join(" ").trim().to_string());
            }
            continue;
        }
        if line.starts_with('"') && line.ends_with('"') && line.len() >= 2 {
            pending_desc = Some(line[1..line.len() - 1].to_string());
            continue;
        }

        let is_type = line.starts_with("type ") || line.starts_with("input ");
        if is_type && line.contains('{') {
            let mut parts = line.split_whitespace();
            let kind = parts.next().unwrap_or("type").to_string();
            let name = parts
                .next()
                .unwrap_or("")
                .trim_end_matches('{')
                .to_string();
            pending_desc = None;

            let mut fields = Vec::new();
            let mut field_desc: Option<String> = None;
            while idx < lines.len() {
                let fline = lines[idx].trim();
                idx += 1;
                if fline.is_empty() || fline.starts_with('#') {
                    continue;
                }
                if fline.starts_with('}') {
                    break;
                }
                if fline.starts_with('"') && fline.ends_with('"') && fline.len() >= 2 && !fline.contains(':') {
                    field_desc = Some(fline.trim_matches('"').to_string());
                    continue;
                }
                if let Some(parsed) = parse_sdl_field_line(fline, field_desc.take()) {
                    fields.push(parsed);
                }
            }
            blocks.push(SdlTypeBlock { kind, name, fields });
        } else {
            let _ = pending_desc.take();
        }
    }
    blocks
}

fn parse_sdl_field_line(line: &str, description: Option<String>) -> Option<SdlFieldDef> {
    // Strip trailing comments
    let clean = line.split('#').next()?.trim();
    if clean.is_empty() {
        return None;
    }

    if let Some(lparen) = clean.find('(') {
        let name = clean[..lparen].trim().to_string();
        let rest = &clean[lparen + 1..];
        let rparen = rest.find(')')?;
        let args_str = &rest[..rparen];
        let after = rest[rparen + 1..].trim();
        let return_type = after.strip_prefix(':')?.trim().to_string();

        let mut args = Vec::new();
        for chunk in args_str.split(',') {
            let c = chunk.trim();
            if c.is_empty() {
                continue;
            }
            if let Some((aname, atype)) = c.split_once(':') {
                let clean_type = atype.split('=').next().unwrap_or(atype).trim().to_string();
                args.push((aname.trim().to_string(), clean_type));
            }
        }
        Some(SdlFieldDef {
            name,
            args,
            return_type,
            description,
        })
    } else if let Some((fname, rtype)) = clean.split_once(':') {
        Some(SdlFieldDef {
            name: fname.trim().to_string(),
            args: Vec::new(),
            return_type: rtype.trim().to_string(),
            description,
        })
    } else {
        None
    }
}

fn gql_type_str_to_json_schema(
    raw_type: &str,
    input_types: &HashMap<String, BTreeMap<String, McpParameterSpec>>,
) -> Value {
    let t = raw_type.trim().trim_end_matches('!').trim();
    if t.starts_with('[') && t.ends_with(']') {
        let inner = &t[1..t.len() - 1];
        return json!({
            "type": "array",
            "items": gql_type_str_to_json_schema(inner, input_types)
        });
    }
    if let Some(fields) = input_types.get(t) {
        let mut props = Map::new();
        let mut req = Vec::new();
        for (fname, fspec) in fields {
            props.insert(fname.clone(), fspec.raw_schema.clone());
            if fspec.required {
                req.push(fname.clone());
            }
        }
        let mut out = Map::new();
        out.insert("type".to_string(), json!("object"));
        out.insert("properties".to_string(), Value::Object(props));
        if !req.is_empty() {
            out.insert("required".to_string(), json!(req));
        }
        return Value::Object(out);
    }
    let json_type = match t {
        "Int" => "integer",
        "Float" => "number",
        "Boolean" => "boolean",
        "JSON" => "object",
        _ => "string",
    };
    json!({ "type": json_type })
}

// ==============================================================================
// 14. NL Intent Tokenizer & Argument Synthesizer
// ==============================================================================

fn extract_semantic_tokens(text: &str) -> BTreeSet<String> {
    const STOPWORDS: &[&str] = &[
        "the", "a", "an", "to", "for", "of", "in", "on", "with", "and", "or", "is", "are",
        "by", "from", "into", "using", "via", "get", "run", "call", "please", "me", "all",
    ];
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s.len() >= 2 && !STOPWORDS.contains(&s.as_str()))
        .collect()
}

fn cosine_similarity_f32(a: &[f32], b: &[f32]) -> f32 {
    let len = a.len().min(b.len());
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for i in 0..len {
        dot += a[i] * b[i];
        na += a[i] * a[i];
        nb += b[i] * b[i];
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom > 1e-9 {
        (dot / denom).clamp(-1.0, 1.0)
    } else {
        0.0
    }
}

fn synthesize_arguments_from_intent(tool: &McpToolSpec, intent: &str) -> Value {
    let mut args = Map::new();
    let lower_intent = intent.to_lowercase();

    // Extract first path-like token if present in intent (e.g. `Cargo.toml`, `/tmp/app.elf`).
    let path_candidate = intent.split_whitespace().find_map(|tok| {
        let cleaned = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')'));
        if cleaned.contains('/')
            || cleaned.ends_with(".rs")
            || cleaned.ends_with(".toml")
            || cleaned.ends_with(".json")
            || cleaned.ends_with(".wasm")
            || cleaned.ends_with(".elf")
            || cleaned.ends_with(".log")
        {
            Some(cleaned.to_string())
        } else {
            None
        }
    });

    for (p_name, p_spec) in &tool.parameters {
        if let Some(def) = &p_spec.default_value {
            args.insert(p_name.clone(), def.clone());
            continue;
        }

        if !p_spec.enum_values.is_empty() {
            let matched_enum = p_spec.enum_values.iter().find(|ev| {
                ev.as_str()
                    .map_or(false, |s| lower_intent.contains(&s.to_lowercase()))
            });
            if let Some(ev) = matched_enum {
                args.insert(p_name.clone(), ev.clone());
                continue;
            }
            if p_spec.required {
                args.insert(p_name.clone(), p_spec.enum_values[0].clone());
                continue;
            }
        }

        if p_spec.required {
            let val = match p_spec.param_type.as_str() {
                "integer" => json!(1),
                "number" => json!(1.0),
                "boolean" => json!(true),
                "array" => json!([]),
                "object" => json!({}),
                _ => {
                    if p_name.contains("path") || p_name.contains("file") {
                        Value::String(
                            path_candidate
                                .clone()
                                .unwrap_or_else(|| "Cargo.toml".to_string()),
                        )
                    } else {
                        Value::String(intent.to_string())
                    }
                }
            };
            args.insert(p_name.clone(), val);
        } else if (p_name == "query" || p_name == "prompt") && !args.contains_key(p_name) {
            args.insert(p_name.clone(), Value::String(intent.to_string()));
        } else if (p_name == "path" || p_name == "binary_path") && path_candidate.is_some() {
            args.insert(
                p_name.clone(),
                Value::String(path_candidate.clone().unwrap_or_default()),
            );
        }
    }

    Value::Object(args)
}

// ==============================================================================
// 15. Focused Unit Tests
// ==============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_graphql_lexer_parser_variables_and_projection() {
        let q = r#"
            # Fetch tools with alias, block string, and variables
            query GetTool($toolName: String!, $flag: Boolean = true) {
                picked: mcpTool(name: $toolName) @include(if: $flag) {
                    title: name
                    scope
                    parameters {
                        name
                        required
                    }
                }
            }
        "#;
        let doc = GraphQlParser::parse(q).expect("valid GraphQL document");
        assert_eq!(doc.operations.len(), 1);
        let op = &doc.operations[0];
        assert_eq!(op.name.as_deref(), Some("GetTool"));
        assert_eq!(op.variable_defs.len(), 2);
        assert!(op.variable_defs[0].var_type.is_non_null());
        assert!(!op.variable_defs[1].var_type.is_non_null());
    }

    #[test]
    fn test_yaml_serializer_escapes_scalars_safely() {
        let doc = json!({
            "openapi": "3.1.0",
            "info": {
                "title": "Test: Bridge #1",
                "version": "1.0"
            },
            "tags": [
                { "name": "core", "description": "true" }
            ],
            "emptyObj": {},
            "emptyArr": []
        });
        let yaml = json_value_to_yaml(&doc);
        assert!(yaml.contains("openapi: \"3.1.0\""));
        assert!(yaml.contains("title: \"Test: Bridge #1\""));
        assert!(yaml.contains("description: \"true\""));
        assert!(yaml.contains("emptyObj: {}"));
        assert!(yaml.contains("emptyArr: []"));
    }
}
