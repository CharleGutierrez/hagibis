//! Standardized Model Context Protocol (MCP 2024-11-05) Server Interface
//!
//! Exposes Hagibis's orchestrator rig, predictive NPU router, LanceDB distributed
//! vector engine, Zero-Slop self-healing compiler, cryptographic provenance rollback,
//! multi-tenant WASI component sandbox, live telemetry resources, and diagnostic prompts
//! over BOTH Axum HTTP+SSE (`/mcp`, `/mcp/sse`, `/mcp/message`, `/mcp/tools`) and
//! standalone stdio/JSON-RPC dispatch.

use std::collections::HashMap;
#[cfg(feature = "enterprise")]
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
#[cfg(feature = "enterprise")]
use std::time::Duration;

#[cfg(feature = "enterprise")]
use axum::extract::{Query, State};
#[cfg(feature = "enterprise")]
use axum::http::StatusCode;
#[cfg(feature = "enterprise")]
use axum::response::sse::{Event, KeepAlive, Sse};
#[cfg(feature = "enterprise")]
use axum::routing::{get, post};
#[cfg(feature = "enterprise")]
use axum::{Json, Router};
#[cfg(feature = "enterprise")]
use futures_util::stream::Stream;
#[cfg(feature = "enterprise")]
use serde::Deserialize;
use serde_json::{json, Value};
#[cfg(feature = "enterprise")]
use tokio::sync::mpsc;
use tokio::sync::Mutex as TokioMutex;

use hgb_autopoietic::state_transition_provenance::AutopoieticProvenanceEngine;
use hgb_compiler::unslop_sanitizer::UnslopMode;
use hgb_compiler::zeroslop_mutation_cache::{
    PythonUnslopBridge, ZeroSlopCompilerIngestPipeline, ZeroSlopMutationCache,
};
use hgb_core::hybrid_sandbox_tier::WorkloadSpec;
use hgb_core::mcp_server::{HagibisMcpServer, HgbMcpProfile};
use hgb_core::tiered_execution_scheduler::{
    ExecutionTierTarget, TieredExecutionScheduler, TieredSchedulerConfig, TieredTaskSpec,
};
use hgb_mesh::grpc_raft_vector_stream::{GrpcRaftVectorConfig, GrpcRaftVectorNode};
use hgb_mesh::lancedb_raft_swarm::{AstOptimizationProposal, AstVectorQueryRequest};
use hgb_npu_router::predictive_pgo_router::PredictivePgoRouter;
use hgb_office_bridge::graph_client::OfficeGraphConfig;
use hgb_office_bridge::{
    ConflictPolicy, DesktopLaunchRequest, DesktopOpenMode, EditSurface, OfficeApp,
    OfficeBridgeEngine, OfficeSyncCommand, OssFormat, OssLoadRequest, OssOfficeSoftware,
};
use hgb_wasm_kernel::dynamic_capability_manager::DynamicCapabilityManager;
use hgb_wasm_kernel::multitenant_component_sandbox::{
    MultiTenantComponentSandbox, PathJailedMount, TenantSandboxPolicy, HGB_EVAL_OP_PING,
};

#[cfg(feature = "enterprise")]
use crate::enterprise_control_plane::EnterpriseControlPlane;

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const DEFAULT_WAT_COMPUTE: &str = r#"(module
  (memory (export "memory") 1)
  (func (export "_start") (result i32)
    (i32.const 42)
  )
  (func (export "run") (result i32)
    (i32.const 42)
  )
)"#;
const DEFAULT_ZIG_WASM_KERNEL: &[u8] =
    include_bytes!("../../hgb-nextgen/dist/hgb_kernel.wasm");

#[derive(Clone)]
pub enum McpRuntimeBackend {
    #[cfg(feature = "enterprise")]
    Daemon(Arc<EnterpriseControlPlane>),
    Standalone(Arc<StandaloneMcpRuntime>),
}

pub struct StandaloneMcpRuntime {
    pub workspace_root: PathBuf,
    pub runtime_dir: PathBuf,
    pub tiered_scheduler: Arc<TieredExecutionScheduler>,
    pub pgo_router: StdMutex<PredictivePgoRouter>,
    pub wasm_capability_mgr: Arc<DynamicCapabilityManager>,
    pub wasm_sandbox: TokioMutex<Option<Arc<MultiTenantComponentSandbox>>>,
    pub provenance_engine: TokioMutex<Option<Arc<AutopoieticProvenanceEngine>>>,
    pub grpc_raft_node: TokioMutex<Option<Arc<GrpcRaftVectorNode>>>,
    pub zeroslop_pipeline: TokioMutex<Option<Arc<ZeroSlopCompilerIngestPipeline>>>,
    pub office_bridge: TokioMutex<Option<Arc<OfficeBridgeEngine>>>,
}

impl StandaloneMcpRuntime {
    pub fn new(workspace_root: PathBuf) -> Self {
        let runtime_dir = workspace_root.join(".hgb").join("mcp_standalone_runtime");
        let _ = std::fs::create_dir_all(&runtime_dir);
        let cfg = TieredSchedulerConfig {
            workspace_root: workspace_root.clone(),
            ..TieredSchedulerConfig::default()
        };
        let tiered_scheduler = Arc::new(
            TieredExecutionScheduler::new(cfg).expect("init TieredExecutionScheduler"),
        );
        Self {
            workspace_root,
            runtime_dir,
            tiered_scheduler,
            pgo_router: StdMutex::new(PredictivePgoRouter::new()),
            wasm_capability_mgr: Arc::new(DynamicCapabilityManager::new()),
            wasm_sandbox: TokioMutex::new(None),
            provenance_engine: TokioMutex::new(None),
            grpc_raft_node: TokioMutex::new(None),
            zeroslop_pipeline: TokioMutex::new(None),
            office_bridge: TokioMutex::new(None),
        }
    }

    async fn ensure_grpc_raft_node(&self) -> Result<Arc<GrpcRaftVectorNode>, String> {
        let mut guard = self.grpc_raft_node.lock().await;
        if let Some(ref node) = *guard {
            return Ok(Arc::clone(node));
        }
        let mut cfg = GrpcRaftVectorConfig::default();
        cfg.node_id = "mcp-standalone-lancedb".to_string();
        cfg.bind_addr = "127.0.0.1:0".to_string();
        cfg.lancedb_dir = self.runtime_dir.join("grpc_raft_lancedb");
        let node = GrpcRaftVectorNode::start(cfg)
            .await
            .map_err(|e| format!("Failed starting LanceDB gRPC-Raft node: {}", e))?;
        let _ = node.elect_leader().await;
        *guard = Some(Arc::clone(&node));
        Ok(node)
    }

    async fn ensure_zeroslop_pipeline(&self) -> Result<Arc<ZeroSlopCompilerIngestPipeline>, String> {
        let mut guard = self.zeroslop_pipeline.lock().await;
        if let Some(ref p) = *guard {
            return Ok(Arc::clone(p));
        }
        let cache_dir = self.runtime_dir.join("zeroslop_cache");
        let cache = ZeroSlopMutationCache::open_or_create(&cache_dir)
            .map_err(|e| format!("Failed opening ZeroSlopMutationCache: {}", e))?;
        let bridge = PythonUnslopBridge::auto_discover(Some(cache_dir.join("py_unslop.sqlite")));
        let p = Arc::new(ZeroSlopCompilerIngestPipeline::new(cache).with_python_bridge(bridge));
        *guard = Some(Arc::clone(&p));
        Ok(p)
    }

    async fn ensure_provenance_engine(&self) -> Result<Arc<AutopoieticProvenanceEngine>, String> {
        let mut guard = self.provenance_engine.lock().await;
        if let Some(ref eng) = *guard {
            return Ok(Arc::clone(eng));
        }
        let store_dir = self.runtime_dir.join("autopoietic_provenance");
        let eng = AutopoieticProvenanceEngine::with_store_dir(&self.workspace_root, store_dir, None)
            .map_err(|e| format!("Failed opening provenance engine: {}", e))?;
        let arc = Arc::new(eng);
        *guard = Some(Arc::clone(&arc));
        Ok(arc)
    }

    async fn ensure_wasm_sandbox(&self) -> Result<Arc<MultiTenantComponentSandbox>, String> {
        let mut guard = self.wasm_sandbox.lock().await;
        if let Some(ref sb) = *guard {
            return Ok(Arc::clone(sb));
        }
        let sb = MultiTenantComponentSandbox::new(Arc::clone(&self.wasm_capability_mgr))
            .map_err(|e| format!("Failed initializing MultiTenantComponentSandbox: {}", e))?;
        let arc = Arc::new(sb);
        *guard = Some(Arc::clone(&arc));
        Ok(arc)
    }

    async fn ensure_office_bridge(&self) -> Result<Arc<OfficeBridgeEngine>, String> {
        let mut guard = self.office_bridge.lock().await;
        if let Some(ref eng) = *guard {
            return Ok(Arc::clone(eng));
        }
        let eng = OfficeBridgeEngine::open(&self.runtime_dir, OfficeGraphConfig::default())
            .map_err(|e| format!("Failed opening OfficeBridgeEngine: {}", e))?;
        let arc = Arc::new(eng);
        *guard = Some(Arc::clone(&arc));
        Ok(arc)
    }
}

/// Standardized Model Context Protocol (MCP 2024-11-05) Server shared across
/// HTTP/SSE (`hgbd`) and stdio (`hgb mcp serve`).
#[derive(Clone)]
pub struct StandardizedMcpServer {
    backend: McpRuntimeBackend,
    workspace_root: PathBuf,
    runtime_dir: PathBuf,
    legacy_mcp: Arc<HagibisMcpServer>,
    #[cfg(feature = "enterprise")]
    sse_sessions: Arc<TokioMutex<HashMap<String, mpsc::Sender<String>>>>,
}

impl StandardizedMcpServer {
    #[cfg(feature = "enterprise")]
    pub fn with_control_plane(control_plane: Arc<EnterpriseControlPlane>) -> Self {
        let workspace_root = control_plane.workspace_root.clone();
        let runtime_dir = control_plane.runtime_dir.clone();
        let legacy_mcp = Arc::new(HagibisMcpServer::with_profile(
            &workspace_root,
            HgbMcpProfile::Full,
        ));
        Self {
            #[cfg(feature = "enterprise")]
            backend: McpRuntimeBackend::Daemon(control_plane),
            workspace_root,
            runtime_dir,
            legacy_mcp,
            #[cfg(feature = "enterprise")]
            sse_sessions: Arc::new(TokioMutex::new(HashMap::new())),
        }
    }

    pub fn standalone<P: AsRef<Path>>(workspace_root: P) -> Self {
        let ws = workspace_root.as_ref().to_path_buf();
        let runtime = Arc::new(StandaloneMcpRuntime::new(ws.clone()));
        let runtime_dir = runtime.runtime_dir.clone();
        let legacy_mcp = Arc::new(HagibisMcpServer::with_profile(&ws, HgbMcpProfile::Full));
        Self {
            backend: McpRuntimeBackend::Standalone(runtime),
            workspace_root: ws,
            runtime_dir,
            legacy_mcp,
            #[cfg(feature = "enterprise")]
            sse_sessions: Arc::new(TokioMutex::new(HashMap::new())),
        }
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Generates ready-to-paste client MCP configuration blocks for Claude Desktop,
    /// VS Code MCP extension, and Cursor (`stdio` via `hgb mcp serve` and HTTP/SSE).
    pub fn generate_ide_mcp_configs(hgb_binary: &str, http_base_url: &str) -> Value {
        let base = http_base_url.trim_end_matches('/');
        json!({
            "claude_desktop": {
                "mcpServers": {
                    "hagibis": {
                        "command": hgb_binary,
                        "args": ["mcp", "serve"]
                    }
                }
            },
            "vscode_mcp": {
                "servers": {
                    "hagibis-stdio": {
                        "type": "stdio",
                        "command": hgb_binary,
                        "args": ["mcp", "serve"]
                    },
                    "hagibis-sse": {
                        "type": "sse",
                        "url": format!("{}/mcp/sse", base)
                    }
                }
            },
            "cursor_mcp": {
                "mcpServers": {
                    "hagibis": {
                        "url": format!("{}/mcp/sse", base)
                    }
                }
            }
        })
    }

    /// Lists all standardized MCP tools plus non-conflicting legacy `HagibisMcpServer` tools.
    pub fn list_tools(&self) -> Vec<Value> {
        let mut tools = vec![
            json!({
                "name": "hgb_orchestrator_dispatch",
                "description": "Dispatch a workload through Hagibis's Tiered Execution Scheduler (Wasmtime/Zig, Firecracker MicroVM, or Edge Worker).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "task_id": { "type": "string" },
                        "wat_source": { "type": "string", "description": "Optional WAT module exporting run() -> i32" },
                        "entrypoint": { "type": "string" },
                        "force_tier": { "type": "string", "enum": ["wasm", "microvm", "edge"] },
                        "requires_host_capabilities": { "type": "boolean" }
                    }
                }
            }),
            json!({
                "name": "hgb_npu_route",
                "description": "Evaluate Hagibis Predictive PGO/BOLT + Lookahead Neural Governor and compute pre-emptive NPU/iGPU/CPU weights.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": { "type": "string" },
                        "cpu_util": { "type": "number" },
                        "mem_ratio": { "type": "number" },
                        "thermal_c": { "type": "number" },
                        "thermal_slope": { "type": "number" },
                        "p99_ms": { "type": "number" }
                    }
                }
            }),
            json!({
                "name": "hgb_lancedb_search",
                "description": "Execute semantic k-NN + BM25 hybrid query against Hagibis's distributed LanceDB Raft vector store.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query_text": { "type": "string" },
                        "top_k": { "type": "integer", "minimum": 1, "maximum": 100 },
                        "partition": { "type": "string" },
                        "hybrid_alpha": { "type": "number" }
                    },
                    "required": ["query_text"]
                }
            }),
            json!({
                "name": "hgb_lancedb_upsert",
                "description": "Commit an AST optimization pattern + embedding into Hagibis's Raft-replicated LanceDB vector store.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path_id": { "type": "string" },
                        "ast_pattern": { "type": "string" },
                        "optimization_pass": { "type": "string" },
                        "speedup_ratio": { "type": "number" },
                        "partition": { "type": "string" }
                    },
                    "required": ["path_id", "ast_pattern"]
                }
            }),
            json!({
                "name": "hgb_self_heal",
                "description": "Sanitize code through Hagibis Zero-Slop AST ingest pipeline and record a cryptographic Ed25519 + BLAKE3 Merkle transition proof.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "code": { "type": "string" },
                        "dialect": { "type": "string", "enum": ["auto", "rust", "zig", "wit", "diff"] },
                        "crate_name": { "type": "string" },
                        "symbol_name": { "type": "string" },
                        "record_provenance": { "type": "boolean" }
                    },
                    "required": ["code"]
                }
            }),
            json!({
                "name": "hgb_provenance_rollback",
                "description": "Verify Ed25519/Merkle proofs and trigger cryptographic instant rollback to a safe checkpoint or simulate a telemetry trip.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_sequence_id": { "type": "integer" },
                        "simulate_regression": { "type": "boolean" }
                    }
                }
            }),
            json!({
                "name": "hgb_wasm_sandbox_exec",
                "description": "Execute untrusted WAT or compiled Zig WASI component code inside the zero-trust MultiTenantComponentSandbox.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tenant_id": { "type": "string" },
                        "wat_source": { "type": "string" },
                        "entrypoint": { "type": "string" },
                        "input_text": { "type": "string" },
                        "max_memory_bytes": { "type": "integer" },
                        "max_fuel": { "type": "integer" },
                        "allowed_ro_mounts": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["tenant_id"]
                }
            }),
            json!({
                "name": "hgb_office365_sync",
                "description": "Synchronize a Microsoft Office 365 Web/Desktop document (Word/Excel/PowerPoint) through Graph/Office.js, LanceDB vector indexing, and SPSC offline resilience spooling.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "document_id": { "type": "string" },
                        "app": { "type": "string", "enum": ["word", "excel", "powerpoint"] },
                        "content": { "type": "string" },
                        "base_etag": { "type": "string" },
                        "title": { "type": "string" }
                    },
                    "required": ["document_id", "content"]
                }
            }),
            json!({
                "name": "hgb_office365_desktop_launch",
                "description": "Generate and optionally launch a validated Microsoft Office Desktop protocol URI (ms-word:ofe|u|..., ms-excel:ofe|u|..., ms-powerpoint:ofe|u|...).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "document_id": { "type": "string" },
                        "app": { "type": "string", "enum": ["word", "excel", "powerpoint"] },
                        "target_uri_or_path": { "type": "string" },
                        "mode": { "type": "string", "enum": ["ofe", "ofv", "nft"] },
                        "dry_run": { "type": "boolean" }
                    },
                    "required": ["document_id", "target_uri_or_path"]
                }
            }),
            json!({
                "name": "hgb_oss_office_process",
                "description": "Load, Arrow/FlatBuffers-stream, and export documents across the Top 10 Open Source Office suites (LibreOffice, OnlyOffice, CryptPad, Etherpad, Joplin, Logseq, Calligra, Collabora/Nextcloud, EtherCalc, Pandoc) with Firecracker/Wasm sandboxing and PID protection.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "software": {
                            "type": "string",
                            "enum": ["libreoffice", "onlyoffice", "cryptpad", "etherpad", "joplin", "logseq", "calligra", "collabora_nextcloud", "ethercalc", "pandoc"]
                        },
                        "document_id": { "type": "string" },
                        "filename": { "type": "string" },
                        "content": { "type": "string" },
                        "target_format": { "type": "string", "enum": ["markdown", "html", "csv", "json_blocks", "socialcalc", "latex"] }
                    },
                    "required": ["software", "document_id", "content"]
                }
            }),
        ];

        if let Value::Array(extra) = HagibisMcpServer::list_tools_for_profile(HgbMcpProfile::Full) {
            for t in extra {
                let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if !name.is_empty()
                    && !tools
                        .iter()
                        .any(|x| x.get("name").and_then(|v| v.as_str()) == Some(name))
                {
                    tools.push(t);
                }
            }
        }
        tools
    }

    pub fn list_resources(&self) -> Vec<Value> {
        vec![
            json!({
                "uri": "hagibis://mesh/nodes",
                "name": "Hagibis Mesh & Raft Topology",
                "description": "Live cluster mesh peers, Raft commit index, and LanceDB replication status",
                "mimeType": "application/json"
            }),
            json!({
                "uri": "hagibis://npu/telemetry",
                "name": "Hagibis NPU & Predictive PGO Telemetry",
                "description": "Live host PMU stats, thermal trajectory, and pre-emptive NPU/iGPU/CPU weights",
                "mimeType": "application/json"
            }),
            json!({
                "uri": "hagibis://lancedb/collections",
                "name": "Hagibis LanceDB & Zero-Slop Collections",
                "description": "Live LanceDB vector counts, gRPC-Raft node health, and Zero-Slop AST cache metrics",
                "mimeType": "application/json"
            }),
            json!({
                "uri": "hagibis://autopoietic/ledger",
                "name": "Hagibis Cryptographic Provenance Ledger",
                "description": "Ed25519 + BLAKE3 Merkle transition chain and canary rollback ledger state",
                "mimeType": "application/json"
            }),
            json!({
                "uri": "hagibis://governor/lookahead",
                "name": "Hagibis 500ms Lookahead Governor",
                "description": "Quantized neural 500ms spike forecast, PID circuit breaker state, and damping metrics",
                "mimeType": "application/json"
            }),
            json!({
                "uri": "hagibis://privacy/budget",
                "name": "Hagibis Federated Privacy & SMPC Budget",
                "description": "Rényi Differential Privacy epsilon/delta accountant budget and Bonawitz SMPC round count",
                "mimeType": "application/json"
            }),
            json!({
                "uri": "hagibis://office365/status",
                "name": "Hagibis Microsoft Office 365 Bridge Status",
                "description": "Live Office.js / Graph sync state, desktop protocol handoffs, offline queue depth, and OTel circuit state",
                "mimeType": "application/json"
            }),
            json!({
                "uri": "hagibis://oss-office/catalog",
                "name": "Hagibis Top 10 Open Source Office Catalog & Telemetry",
                "description": "Capabilities, WIT verification report, and PID telemetry for LibreOffice, OnlyOffice, CryptPad, Etherpad, Joplin, Logseq, Calligra, Collabora, EtherCalc, and Pandoc",
                "mimeType": "application/json"
            }),
        ]
    }

    pub fn list_prompts(&self) -> Vec<Value> {
        vec![
            json!({
                "name": "diagnose_thermal_spike",
                "description": "Analyze current Hagibis NPU/CPU thermal curve and 500ms lookahead governor forecast to recommend workload shedding or PGO deferral.",
                "arguments": [
                    { "name": "target", "description": "Binary or subsystem target", "required": false }
                ]
            }),
            json!({
                "name": "audit_autopoietic_mutation",
                "description": "Audit the latest cryptographic provenance Merkle transitions and recommend verification or rollback actions.",
                "arguments": []
            }),
            json!({
                "name": "federated_privacy_round_review",
                "description": "Inspect differential privacy epsilon budget exhaustion risk and SMPC threshold tolerance across mesh nodes.",
                "arguments": []
            }),
        ]
    }

    async fn read_resource(&self, uri: &str) -> Result<Value, String> {
        match uri {
            "hagibis://mesh/nodes" => match &self.backend {
                #[cfg(feature = "enterprise")]
                McpRuntimeBackend::Daemon(cp) => {
                    let pkt = cp.collect_cockpit_packet().await;
                    let raft_status = match cp.cognitive_substrate.ensure_grpc_raft_node().await {
                        Ok(n) => {
                            let st = n.status().await;
                            json!({
                                "node_id": st.node_id,
                                "endpoint": st.endpoint,
                                "role": format!("{:?}", st.role),
                                "commit_index": st.commit_index,
                                "lancedb_record_count": st.lancedb_record_count,
                            })
                        }
                        Err(e) => json!({ "error": e }),
                    };
                    Ok(json!({
                        "cluster_mesh_nodes": pkt.cluster_mesh_nodes,
                        "cognition_mesh": pkt.cognition_mesh,
                        "grpc_raft": raft_status,
                    }))
                }
                McpRuntimeBackend::Standalone(rt) => {
                    let st = rt.ensure_grpc_raft_node().await?.status().await;
                    Ok(json!({
                        "cluster_mesh_nodes": [{
                            "node_id": st.node_id,
                            "endpoint": st.endpoint,
                            "raft_role": format!("{:?}", st.role),
                            "status": "HEALTHY",
                            "lancedb_record_count": st.lancedb_record_count,
                        }],
                    }))
                }
            },
            "hagibis://npu/telemetry" => {
                let advice = self.call_npu_route(&json!({})).await?;
                match &self.backend {
                    #[cfg(feature = "enterprise")]
                    McpRuntimeBackend::Daemon(cp) => {
                        let pkt = cp.collect_cockpit_packet().await;
                        Ok(json!({
                            "cpu_pkg_temp_c": pkt.cpu_pkg_temp_c,
                            "cpu_governor": pkt.cpu_governor,
                            "pgo_bolt_pmu": pkt.pgo_bolt_pmu,
                            "predictive_pgo": advice,
                        }))
                    }
                    McpRuntimeBackend::Standalone(_) => Ok(advice),
                }
            }
            "hagibis://lancedb/collections" => {
                let (node, pipe) = match &self.backend {
                    #[cfg(feature = "enterprise")]
                    McpRuntimeBackend::Daemon(cp) => (
                        cp.cognitive_substrate.ensure_grpc_raft_node().await?,
                        cp.cognitive_substrate.ensure_zeroslop_pipeline().await?,
                    ),
                    McpRuntimeBackend::Standalone(rt) => (
                        rt.ensure_grpc_raft_node().await?,
                        rt.ensure_zeroslop_pipeline().await?,
                    ),
                };
                let st = node.status().await;
                Ok(json!({
                    "grpc_raft_node": {
                        "node_id": st.node_id,
                        "lancedb_record_count": st.lancedb_record_count,
                        "commit_index": st.commit_index,
                    },
                    "zeroslop_cache": {
                        "in_memory_entries": pipe.cache().len(),
                        "lance_entries": pipe.cache().lance_count(),
                    }
                }))
            }
            "hagibis://autopoietic/ledger" => {
                let engine = match &self.backend {
                    #[cfg(feature = "enterprise")]
                    McpRuntimeBackend::Daemon(cp) => {
                        cp.cognitive_substrate.ensure_provenance_engine().await?
                    }
                    McpRuntimeBackend::Standalone(rt) => rt.ensure_provenance_engine().await?,
                };
                let transitions = engine.transitions();
                Ok(json!({
                    "merkle_root": engine.merkle_root(),
                    "verifying_key_hex": engine.verifying_key_hex(),
                    "transitions_count": transitions.len(),
                    "verified_chain_count": engine.verify_all_transitions().unwrap_or(0),
                    "latest_safe_sequence": engine.latest_safe_checkpoint().map(|t| t.sequence_id),
                }))
            }
            "hagibis://governor/lookahead" => match &self.backend {
                #[cfg(feature = "enterprise")]
                McpRuntimeBackend::Daemon(cp) => {
                    let pkt = cp.collect_cockpit_packet().await;
                    Ok(json!({
                        "neural_governor": pkt.neural_governor,
                        "predictive_hysteresis": pkt.predictive_hysteresis,
                    }))
                }
                McpRuntimeBackend::Standalone(_) => Ok(json!({
                    "neural_governor": {
                        "circuit_state": "CLOSED",
                        "exhaustion_prob_500ms": 0.04,
                        "mode": "standalone"
                    }
                })),
            },
            "hagibis://privacy/budget" => match &self.backend {
                #[cfg(feature = "enterprise")]
                McpRuntimeBackend::Daemon(cp) => {
                    let fp = cp.cognitive_substrate.federated_privacy.lock().await;
                    let (rem_eps, delta) = fp.accountant.remaining_budget();
                    Ok(json!({
                        "dp_epsilon_spent": fp.accountant.current_epsilon(),
                        "dp_epsilon_budget": fp.max_epsilon,
                        "dp_epsilon_remaining": rem_eps,
                        "delta": delta,
                        "rounds_recorded": fp.accountant.rounds_recorded(),
                        "smpc_rounds_completed": fp.smpc_rounds_completed,
                    }))
                }
                McpRuntimeBackend::Standalone(_) => Ok(json!({
                    "dp_epsilon_spent": 0.0,
                    "dp_epsilon_budget": 10.0,
                    "delta": 1e-5,
                    "smpc_rounds_completed": 0,
                })),
            },
            "hagibis://office365/status" => {
                let eng = match &self.backend {
                    #[cfg(feature = "enterprise")]
                    McpRuntimeBackend::Daemon(cp) => cp.cognitive_substrate.ensure_office_bridge().await?,
                    McpRuntimeBackend::Standalone(rt) => rt.ensure_office_bridge().await?,
                };
                Ok(serde_json::to_value(eng.cockpit_snapshot()).unwrap_or_default())
            }
            "hagibis://oss-office/catalog" => {
                let eng = match &self.backend {
                    #[cfg(feature = "enterprise")]
                    McpRuntimeBackend::Daemon(cp) => cp.cognitive_substrate.ensure_office_bridge().await?,
                    McpRuntimeBackend::Standalone(rt) => rt.ensure_office_bridge().await?,
                };
                Ok(json!({
                    "count": eng.oss_catalog().len(),
                    "wit": eng.oss_wit_report(),
                    "softwares": eng.oss_catalog(),
                    "telemetry": eng.oss_telemetry(),
                }))
            }
            other => Err(format!("Resource '{}' not found", other)),
        }
    }

    async fn get_prompt(&self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "diagnose_thermal_spike" => {
                let telem = self.read_resource("hagibis://npu/telemetry").await?;
                let target = args.get("target").and_then(|v| v.as_str()).unwrap_or("all");
                Ok(json!({
                    "description": "Diagnostic prompt pre-populated with Hagibis live NPU/thermal telemetry",
                    "messages": [{
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": format!(
                                "Analyze Hagibis predictive NPU routing & thermal status for target '{}':\n{}",
                                target,
                                serde_json::to_string_pretty(&telem).unwrap_or_default()
                            )
                        }
                    }]
                }))
            }
            "audit_autopoietic_mutation" => {
                let ledger = self.read_resource("hagibis://autopoietic/ledger").await?;
                Ok(json!({
                    "description": "Audit cryptographic provenance Merkle ledger",
                    "messages": [{
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": format!(
                                "Audit Hagibis autopoietic provenance chain and determine whether rollback is warranted:\n{}",
                                serde_json::to_string_pretty(&ledger).unwrap_or_default()
                            )
                        }
                    }]
                }))
            }
            "federated_privacy_round_review" => {
                let priv_state = self.read_resource("hagibis://privacy/budget").await?;
                Ok(json!({
                    "description": "Review RDP differential privacy & SMPC budget",
                    "messages": [{
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": format!(
                                "Review remaining Rényi Differential Privacy budget across hagibis mesh:\n{}",
                                serde_json::to_string_pretty(&priv_state).unwrap_or_default()
                            )
                        }
                    }]
                }))
            }
            other => Err(format!("Prompt '{}' not found", other)),
        }
    }

    async fn call_orchestrator_dispatch(&self, args: &Value) -> Result<Value, String> {
        let scheduler = match &self.backend {
            #[cfg(feature = "enterprise")]
            McpRuntimeBackend::Daemon(cp) => Arc::clone(&cp.cognitive_substrate.tiered_scheduler),
            McpRuntimeBackend::Standalone(rt) => Arc::clone(&rt.tiered_scheduler),
        };
        let wat_src = args
            .get("wat_source")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_WAT_COMPUTE);
        let wasm_bytes =
            wat::parse_str(wat_src).map_err(|e| format!("Invalid WAT module: {}", e))?;
        let mut workload = WorkloadSpec::pure_wasm(wasm_bytes);
        if let Some(ep) = args.get("entrypoint").and_then(|v| v.as_str()) {
            workload.entrypoint = Some(ep.to_string());
        } else {
            workload.entrypoint = Some("run".to_string());
        }
        workload.requires_host_capabilities = args
            .get("requires_host_capabilities")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let mut spec = TieredTaskSpec::default();
        if let Some(tid) = args.get("task_id").and_then(|v| v.as_str()) {
            spec.task_id = tid.to_string();
        }
        spec.workload = workload;
        spec.force_tier = args.get("force_tier").and_then(|v| match v.as_str()? {
            "wasm" => Some(ExecutionTierTarget::WasmtimeZigKernel),
            "microvm" => Some(ExecutionTierTarget::FirecrackerMicroVm),
            "edge" => Some(ExecutionTierTarget::CloudflareEdgeWorker),
            _ => None,
        });

        let receipt = scheduler
            .schedule_and_execute(&spec)
            .await
            .map_err(|e| format!("Tiered execution failed: {}", e))?;
        Ok(serde_json::to_value(receipt).map_err(|e| e.to_string())?)
    }

    async fn call_npu_route(&self, args: &Value) -> Result<Value, String> {
        let target = args.get("target").and_then(|v| v.as_str()).unwrap_or("all");
        let pgo_ref = match &self.backend {
            #[cfg(feature = "enterprise")]
            McpRuntimeBackend::Daemon(cp) => &cp.cognitive_substrate.pgo_router,
            McpRuntimeBackend::Standalone(rt) => &rt.pgo_router,
        };
        let mut router = pgo_ref.lock().unwrap();
        let mut sample = router.poll_sample(router.history.last());
        if let Some(v) = args.get("cpu_util").and_then(|v| v.as_f64()) {
            sample.cpu_util = v;
        }
        if let Some(v) = args.get("mem_ratio").and_then(|v| v.as_f64()) {
            sample.mem_ratio = v;
        }
        if let Some(v) = args.get("thermal_c").and_then(|v| v.as_f64()) {
            sample.thermal_c = v;
        }
        if let Some(v) = args.get("thermal_slope").and_then(|v| v.as_f64()) {
            sample.thermal_slope = v;
        }
        if let Some(v) = args.get("p99_ms").and_then(|v| v.as_f64()) {
            sample.p99_ms = v;
        }
        let advice = router
            .evaluate_in_process(&sample, target, None)
            .map_err(|e| format!("NPU/PGO evaluation failed: {}", e))?;
        serde_json::to_value(advice).map_err(|e| e.to_string())
    }

    async fn call_lancedb_search(&self, args: &Value) -> Result<Value, String> {
        let query_text = args
            .get("query_text")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing required argument 'query_text'".to_string())?;
        let top_k = args.get("top_k").and_then(|v| v.as_u64()).unwrap_or(5) as usize;
        let partition = args
            .get("partition")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let hybrid_alpha = args
            .get("hybrid_alpha")
            .and_then(|v| v.as_f64())
            .map(|x| x as f32);

        let node = match &self.backend {
            #[cfg(feature = "enterprise")]
            McpRuntimeBackend::Daemon(cp) => cp.cognitive_substrate.ensure_grpc_raft_node().await?,
            McpRuntimeBackend::Standalone(rt) => rt.ensure_grpc_raft_node().await?,
        };
        let hits = node
            .query_ast_vectors(AstVectorQueryRequest {
                query_text: Some(query_text.to_string()),
                query_vector: None,
                top_k: top_k.max(1),
                partition,
                filter: None,
                metric: None,
                hybrid_alpha,
            })
            .await
            .map_err(|e| format!("LanceDB query failed: {}", e))?;
        Ok(json!({
            "query_text": query_text,
            "hit_count": hits.len(),
            "hits": hits,
            "lancedb_record_count": node.status().await.lancedb_record_count,
        }))
    }

    async fn call_lancedb_upsert(&self, args: &Value) -> Result<Value, String> {
        let path_id = args
            .get("path_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing required argument 'path_id'".to_string())?;
        let ast_pattern = args
            .get("ast_pattern")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing required argument 'ast_pattern'".to_string())?;
        let optimization_pass = args
            .get("optimization_pass")
            .and_then(|v| v.as_str())
            .unwrap_or("mcp_ast_opt");
        let speedup_ratio = args
            .get("speedup_ratio")
            .and_then(|v| v.as_f64())
            .unwrap_or(1.25);
        let partition = args
            .get("partition")
            .and_then(|v| v.as_str())
            .unwrap_or("ast_opt");

        let node = match &self.backend {
            #[cfg(feature = "enterprise")]
            McpRuntimeBackend::Daemon(cp) => cp.cognitive_substrate.ensure_grpc_raft_node().await?,
            McpRuntimeBackend::Standalone(rt) => rt.ensure_grpc_raft_node().await?,
        };
        let receipt = node
            .propose_ast_optimization(AstOptimizationProposal {
                path_id: path_id.to_string(),
                ast_pattern: ast_pattern.to_string(),
                optimization_pass: optimization_pass.to_string(),
                speedup_ratio,
                embedding: None,
                partition: partition.to_string(),
                source_node_id: None,
                timestamp_ms: None,
            })
            .await
            .map_err(|e| format!("LanceDB Raft upsert failed: {}", e))?;
        serde_json::to_value(receipt).map_err(|e| e.to_string())
    }

    async fn call_self_heal(&self, args: &Value) -> Result<Value, String> {
        let code = args
            .get("code")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing required argument 'code'".to_string())?;
        let dialect = args.get("dialect").and_then(|v| v.as_str()).unwrap_or("auto");
        let crate_name = args
            .get("crate_name")
            .and_then(|v| v.as_str())
            .unwrap_or("mcp-target");
        let symbol_name = args
            .get("symbol_name")
            .and_then(|v| v.as_str())
            .unwrap_or("healed_unit");
        let record_prov = args
            .get("record_provenance")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        let (pipeline, engine) = match &self.backend {
            #[cfg(feature = "enterprise")]
            McpRuntimeBackend::Daemon(cp) => (
                cp.cognitive_substrate.ensure_zeroslop_pipeline().await?,
                cp.cognitive_substrate.ensure_provenance_engine().await?,
            ),
            McpRuntimeBackend::Standalone(rt) => (
                rt.ensure_zeroslop_pipeline().await?,
                rt.ensure_provenance_engine().await?,
            ),
        };

        let ingest = pipeline
            .ingest_with_dialect_str(code, dialect)
            .map_err(|e| format!("Zero-Slop ingest failed: {}", e))?;
        let sanitized = ingest.healed_code.clone();
        if sanitized != code {
            let mode = match dialect {
                "rust" => UnslopMode::RustSource,
                "diff" => UnslopMode::UnifiedDiff,
                "wit" => UnslopMode::WitInterface,
                "zig" => UnslopMode::ZigOrC,
                _ => UnslopMode::AutoDetect,
            };
            let _ = pipeline.learn_healed_mutation(code, &sanitized, mode);
        }

        let proof_json = if record_prov {
            let sandbox_file = self.runtime_dir.join("self_heal_artifacts").join(format!(
                "{}_{}.txt",
                crate_name.replace(['/', '\\'], "_"),
                symbol_name.replace(['/', '\\'], "_")
            ));
            if let Some(p) = sandbox_file.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            let _ = std::fs::write(&sandbox_file, code.as_bytes());
            let proof = engine
                .record_compiler_self_heal(
                    crate_name,
                    symbol_name,
                    format!("{}:{}", crate_name, symbol_name),
                    &sandbox_file,
                    code,
                    &sanitized,
                    "zeroslop_sanitize",
                    "mcp_self_heal",
                    true,
                )
                .map_err(|e| format!("Failed recording provenance proof: {}", e))?;
            Some(json!({
                "sequence_id": proof.sequence_id,
                "transition_hash": proof.transition_hash,
                "merkle_root": engine.merkle_root(),
            }))
        } else {
            None
        };

        Ok(json!({
            "sanitized_code": sanitized,
            "cache_hit": ingest.cache_hit,
            "hit_kind": ingest.hit_kind,
            "semantic_mutation": ingest.semantic_mutation,
            "tokens_saved": ingest.tokens_saved,
            "provenance": proof_json,
        }))
    }

    async fn call_provenance_rollback(&self, args: &Value) -> Result<Value, String> {
        let engine = match &self.backend {
            #[cfg(feature = "enterprise")]
            McpRuntimeBackend::Daemon(cp) => cp.cognitive_substrate.ensure_provenance_engine().await?,
            McpRuntimeBackend::Standalone(rt) => rt.ensure_provenance_engine().await?,
        };
        let target_seq = args.get("target_sequence_id").and_then(|v| v.as_u64());
        let sim_reg = args
            .get("simulate_regression")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if sim_reg {
            #[cfg(feature = "enterprise")]
            {
                let eval = crate::unified_cognitive_substrate::evaluate_provenance_circuit_rollback(
                    &engine,
                    950.0,
                    0.25,
                    1,
                    "mcp-target",
                )?;
                return serde_json::to_value(eval).map_err(|e| e.to_string());
            }
            #[cfg(not(feature = "enterprise"))]
            {
                return Err("Provenance circuit rollback simulation requires enterprise feature".to_string());
            }
        }

        let res = match target_seq {
            Some(seq) => engine.verify_and_rollback_to_sequence(seq),
            None => engine.verify_and_rollback_to_last_good(),
        };
        match res {
            Ok(report) => serde_json::to_value(report).map_err(|e| e.to_string()),
            Err(e) => Err(format!("Provenance rollback failed: {}", e)),
        }
    }

    async fn call_wasm_sandbox_exec(&self, args: &Value) -> Result<Value, String> {
        let tenant_id = args
            .get("tenant_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing required argument 'tenant_id'".to_string())?;
        let max_memory_bytes = args
            .get("max_memory_bytes")
            .and_then(|v| v.as_u64())
            .map(|x| x as usize)
            .unwrap_or(24 * 1024 * 1024);
        let max_fuel = args
            .get("max_fuel")
            .and_then(|v| v.as_u64())
            .unwrap_or(5_000_000);
        let input_text = args.get("input_text").and_then(|v| v.as_str()).unwrap_or("ping");

        let sandbox = match &self.backend {
            #[cfg(feature = "enterprise")]
            McpRuntimeBackend::Daemon(cp) => cp.cognitive_substrate.ensure_wasm_sandbox().await?,
            McpRuntimeBackend::Standalone(rt) => rt.ensure_wasm_sandbox().await?,
        };
        let mut policy = TenantSandboxPolicy::new(tenant_id)
            .with_max_memory_bytes(max_memory_bytes)
            .with_max_fuel(max_fuel);
        if let Some(mounts) = args.get("allowed_ro_mounts").and_then(|v| v.as_array()) {
            for m in mounts {
                if let Some(p) = m.as_str() {
                    policy = policy.with_mount(PathJailedMount::read_only(p));
                }
            }
        }

        let audit = if let Some(wat_src) = args.get("wat_source").and_then(|v| v.as_str()) {
            let entry = args.get("entrypoint").and_then(|v| v.as_str()).unwrap_or("run");
            sandbox
                .execute_plugin_consolidated(&policy, wat_src.as_bytes(), entry, input_text.as_bytes())
                .map_err(|e| format!("Sandbox execution failed: {:?}", e))?
        } else {
            sandbox
                .execute_zig_kernel_eval(
                    &policy,
                    DEFAULT_ZIG_WASM_KERNEL,
                    HGB_EVAL_OP_PING,
                    input_text.as_bytes(),
                )
                .map_err(|e| format!("Zig WASI sandbox eval failed: {:?}", e))?
        };
        let output_text = String::from_utf8_lossy(&audit.output).to_string();
        Ok(json!({
            "tenant_id": audit.tenant_id,
            "entrypoint": audit.entrypoint,
            "status_code": audit.status_code,
            "output_text": output_text,
            "fuel_consumed": audit.fuel_consumed,
            "memory_peak_bytes": audit.memory_peak_bytes,
            "audit": audit,
        }))
    }

    pub async fn execute_tool(&self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "hgb_orchestrator_dispatch" => self.call_orchestrator_dispatch(args).await,
            "hgb_npu_route" => self.call_npu_route(args).await,
            "hgb_lancedb_search" => self.call_lancedb_search(args).await,
            "hgb_lancedb_upsert" => self.call_lancedb_upsert(args).await,
            "hgb_self_heal" => self.call_self_heal(args).await,
            "hgb_provenance_rollback" => self.call_provenance_rollback(args).await,
            "hgb_wasm_sandbox_exec" => self.call_wasm_sandbox_exec(args).await,
            "hgb_office365_sync" => {
                let doc_id = args
                    .get("document_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing 'document_id'".to_string())?;
                let content = args
                    .get("content")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing 'content'".to_string())?;
                let app = args
                    .get("app")
                    .and_then(|v| v.as_str())
                    .and_then(OfficeApp::from_hint)
                    .unwrap_or(OfficeApp::Word);
                let eng = match &self.backend {
                    #[cfg(feature = "enterprise")]
                    McpRuntimeBackend::Daemon(cp) => cp.cognitive_substrate.ensure_office_bridge().await?,
                    McpRuntimeBackend::Standalone(rt) => rt.ensure_office_bridge().await?,
                };
                let cmd = OfficeSyncCommand {
                    document_id: doc_id.to_string(),
                    app,
                    surface: EditSurface::WebOfficeJs,
                    content: content.to_string(),
                    base_etag: args
                        .get("base_etag")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    author: "mcp-client".to_string(),
                    conflict_policy: ConflictPolicy::AutoMergeSections,
                    tenant_id: "default".to_string(),
                    item_id: None,
                    drive_id: None,
                    title: args.get("title").and_then(|v| v.as_str()).map(str::to_string),
                };
                let (receipt, raft_prop, span) = eng
                    .save_document(cmd)
                    .await
                    .map_err(|e| format!("Office365 sync failed: {}", e))?;
                Ok(json!({
                    "receipt": receipt,
                    "raft_vector_proposal": raft_prop,
                    "otel_span": span,
                }))
            }
            "hgb_office365_desktop_launch" => {
                let doc_id = args
                    .get("document_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing 'document_id'".to_string())?;
                let target = args
                    .get("target_uri_or_path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing 'target_uri_or_path'".to_string())?;
                let app = args
                    .get("app")
                    .and_then(|v| v.as_str())
                    .and_then(OfficeApp::from_hint)
                    .unwrap_or(OfficeApp::Word);
                let mode = match args.get("mode").and_then(|v| v.as_str()).unwrap_or("ofe") {
                    "ofv" | "view_ofv" => DesktopOpenMode::ViewOfv,
                    "nft" | "template_nft" => DesktopOpenMode::TemplateNft,
                    _ => DesktopOpenMode::EditOfe,
                };
                let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
                let eng = match &self.backend {
                    #[cfg(feature = "enterprise")]
                    McpRuntimeBackend::Daemon(cp) => cp.cognitive_substrate.ensure_office_bridge().await?,
                    McpRuntimeBackend::Standalone(rt) => rt.ensure_office_bridge().await?,
                };
                let (receipt, span) = eng
                    .launch_desktop(&DesktopLaunchRequest {
                        document_id: doc_id.to_string(),
                        app,
                        target_uri_or_path: target.to_string(),
                        mode,
                        dry_run,
                    })
                    .map_err(|e| format!("Office365 desktop launch failed: {}", e))?;
                Ok(json!({
                    "receipt": receipt,
                    "otel_span": span,
                }))
            }
            "hgb_oss_office_process" => {
                let sw_val = args
                    .get("software")
                    .cloned()
                    .ok_or_else(|| "Missing 'software'".to_string())?;
                let software: OssOfficeSoftware = serde_json::from_value(sw_val)
                    .map_err(|e| format!("Invalid 'software': {}", e))?;
                let doc_id = args
                    .get("document_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing 'document_id'".to_string())?;
                let content = args
                    .get("content")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing 'content'".to_string())?;
                let filename = args
                    .get("filename")
                    .and_then(|v| v.as_str())
                    .unwrap_or("document.md");
                let target_format: OssFormat = args
                    .get("target_format")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| format!("Invalid 'target_format': {}", e))?
                    .unwrap_or(OssFormat::Markdown);

                let eng = match &self.backend {
                    #[cfg(feature = "enterprise")]
                    McpRuntimeBackend::Daemon(cp) => cp.cognitive_substrate.ensure_office_bridge().await?,
                    McpRuntimeBackend::Standalone(rt) => rt.ensure_office_bridge().await?,
                };
                let (doc, span) = eng
                    .load_oss_document(&OssLoadRequest {
                        document_id: doc_id.to_string(),
                        software,
                        filename: filename.to_string(),
                        source_format: None,
                        raw_bytes: content.as_bytes().to_vec(),
                        source_url_or_path: None,
                        execute_real_subprocess: false,
                        run_wasm_parser: software.category() == hgb_office_bridge::DriverCategory::WebWasmContainer,
                        metadata: HashMap::new(),
                    })
                    .map_err(|e| format!("OSS Office load failed: {}", e))?;
                let frames = eng
                    .stream_oss_arrow(&doc, 16)
                    .map_err(|e| format!("OSS Arrow stream failed: {}", e))?;
                let artifact = eng
                    .export_oss_document(&doc, target_format)
                    .map_err(|e| format!("OSS export failed: {}", e))?;

                Ok(json!({
                    "document": doc,
                    "arrow_frame_count": frames.len(),
                    "exported_text": String::from_utf8_lossy(&artifact.bytes),
                    "otel_span": span,
                }))
            }
            other => {
                let raw = self
                    .legacy_mcp
                    .execute_tool(other, args)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(Value::String(raw))
            }
        }
    }

    /// Processes a single JSON-RPC 2.0 MCP message and returns an optional serialized JSON response.
    pub async fn handle_jsonrpc_value(&self, req: &Value) -> Option<Value> {
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let id = req.get("id").cloned();
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        if method == "notifications/initialized" || method.starts_with("notifications/") {
            if id.is_none() {
                return None;
            }
        }

        let rpc_id = id.unwrap_or(Value::Null);
        match method {
            "initialize" => Some(json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": { "listChanged": true },
                        "resources": { "subscribe": false, "listChanged": false },
                        "prompts": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "hagibis-standardized-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            })),
            "ping" => Some(json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {}
            })),
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "tools": self.list_tools()
                }
            })),
            "tools/call" => {
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                match self.execute_tool(name, &args).await {
                    Ok(val) => {
                        let text = match val {
                            Value::String(s) => s,
                            other => serde_json::to_string_pretty(&other).unwrap_or_default(),
                        };
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "content": [{ "type": "text", "text": text }],
                                "isError": false
                            }
                        }))
                    }
                    Err(err) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "content": [{ "type": "text", "text": err }],
                            "isError": true
                        }
                    })),
                }
            }
            "resources/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "resources": self.list_resources()
                }
            })),
            "resources/read" => {
                let uri = params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
                match self.read_resource(uri).await {
                    Ok(payload) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "contents": [{
                                "uri": uri,
                                "mimeType": "application/json",
                                "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                            }]
                        }
                    })),
                    Err(e) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "error": { "code": -32002, "message": e }
                    })),
                }
            }
            "prompts/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "prompts": self.list_prompts()
                }
            })),
            "prompts/get" => {
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                match self.get_prompt(name, &args).await {
                    Ok(result) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": result
                    })),
                    Err(e) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "error": { "code": -32602, "message": e }
                    })),
                }
            }
            _ => Some(json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32601,
                    "message": format!("Method '{}' not found", method)
                }
            })),
        }
    }

    pub async fn handle_jsonrpc_line(&self, line: &str) -> Option<String> {
        let parsed: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                return Some(
                    json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("Parse error: {}", e) }
                    })
                    .to_string(),
                );
            }
        };
        self.handle_jsonrpc_value(&parsed).await.map(|v| v.to_string())
    }
}

#[cfg(feature = "enterprise")]
#[derive(Debug, Default, Deserialize)]
struct SseMessageQuery {
    #[serde(rename = "sessionId")]
    session_id: Option<String>,
}

#[cfg(feature = "enterprise")]
async fn handle_mcp_info(State(srv): State<StandardizedMcpServer>) -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "serverInfo": {
                "name": "hagibis-standardized-mcp",
                "version": env!("CARGO_PKG_VERSION")
            },
            "endpoints": {
                "jsonrpc_http": "/mcp",
                "sse": "/mcp/sse",
                "message": "/mcp/message",
                "catalog": "/mcp/tools"
            },
            "tools_count": srv.list_tools().len(),
            "resources_count": srv.list_resources().len(),
            "prompts_count": srv.list_prompts().len(),
            "ide_configs": StandardizedMcpServer::generate_ide_mcp_configs("hgb", "http://127.0.0.1:8085"),
        })),
    )
}

#[cfg(feature = "enterprise")]
async fn handle_mcp_post(
    State(srv): State<StandardizedMcpServer>,
    Json(req): Json<Value>,
) -> (StatusCode, Json<Value>) {
    match srv.handle_jsonrpc_value(&req).await {
        Some(resp) => (StatusCode::OK, Json(resp)),
        None => (StatusCode::ACCEPTED, Json(json!({ "accepted": true }))),
    }
}

#[cfg(feature = "enterprise")]
async fn handle_mcp_catalog(
    State(srv): State<StandardizedMcpServer>,
) -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "tools": srv.list_tools(),
            "resources": srv.list_resources(),
            "prompts": srv.list_prompts(),
            "ide_configs": StandardizedMcpServer::generate_ide_mcp_configs("hgb", "http://127.0.0.1:8085"),
        })),
    )
}

#[cfg(feature = "enterprise")]
async fn handle_mcp_sse(
    State(srv): State<StandardizedMcpServer>,
) -> Sse<impl Stream<Item = std::result::Result<Event, Infallible>>> {
    let session_id = uuid::Uuid::new_v4().simple().to_string();
    let (tx, rx) = mpsc::channel::<String>(64);
    srv.sse_sessions
        .lock()
        .await
        .insert(session_id.clone(), tx);

    let endpoint_uri = format!("/mcp/message?sessionId={}", session_id);
    let stream = async_stream_channel(endpoint_uri, rx, Arc::clone(&srv.sse_sessions), session_id);
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    )
}

#[cfg(feature = "enterprise")]
fn async_stream_channel(
    endpoint_uri: String,
    rx: mpsc::Receiver<String>,
    sessions: Arc<TokioMutex<HashMap<String, mpsc::Sender<String>>>>,
    session_id: String,
) -> impl Stream<Item = std::result::Result<Event, Infallible>> {
    futures_util::stream::unfold(
        (Some(endpoint_uri), Some(rx), sessions, session_id),
        |(pending_endpoint, rx_opt, sessions, session_id)| async move {
            if let Some(uri) = pending_endpoint {
                let ev = Event::default().event("endpoint").data(uri);
                return Some((Ok(ev), (None, rx_opt, sessions, session_id)));
            }
            if let Some(mut r) = rx_opt {
                if let Some(msg) = r.recv().await {
                    let ev = Event::default().event("message").data(msg);
                    return Some((Ok(ev), (None, Some(r), sessions, session_id)));
                }
            }
            sessions.lock().await.remove(&session_id);
            None
        },
    )
}

#[cfg(feature = "enterprise")]
async fn handle_mcp_sse_message(
    State(srv): State<StandardizedMcpServer>,
    Query(query): Query<SseMessageQuery>,
    Json(req): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let resp_opt = srv.handle_jsonrpc_value(&req).await;
    if let (Some(sid), Some(resp)) = (query.session_id.as_deref(), resp_opt.as_ref()) {
        if let Some(tx) = srv.sse_sessions.lock().await.get(sid).cloned() {
            let _ = tx.send(resp.to_string()).await;
        }
    }
    match resp_opt {
        Some(resp) => (StatusCode::ACCEPTED, Json(resp)),
        None => (StatusCode::ACCEPTED, Json(json!({ "accepted": true }))),
    }
}

/// Mounts the standardized Model Context Protocol HTTP/SSE routes (`/mcp`, `/mcp/sse`, `/mcp/message`, `/mcp/tools`).
#[cfg(feature = "enterprise")]
pub fn create_standardized_mcp_router(control_plane: Arc<EnterpriseControlPlane>) -> Router {
    let srv = StandardizedMcpServer::with_control_plane(control_plane);
    Router::new()
        .route("/mcp", get(handle_mcp_info).post(handle_mcp_post))
        .route("/mcp/tools", get(handle_mcp_catalog))
        .route("/mcp/sse", get(handle_mcp_sse))
        .route("/mcp/message", post(handle_mcp_sse_message))
        .with_state(srv)
}
