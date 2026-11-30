//! # Enterprise Control Plane Gateway (`enterprise_control_plane`)
//!
//! Unified live HTTP/REST Control Plane inside `hgb-daemon` bridging:
//! 1. **Microsoft Power Platform** (`/api/v1/power-platform/*`):
//!    - Power Apps War Room natural-language MCP queries & D3 telemetry time-series
//!    - Power Automate HTTP webhook remediation flows & Teams Adaptive Card v1.5 HITL approvals
//!    - Microsoft Copilot Studio grounded SRE RAG (`BLUEPRINT.md`, Masterclass docs, AST snapshots)
//! 2. **Oracle APEX & Oracle Autonomous Database 23ai** (`/api/v1/apex/*`):
//!    - `PKG_HGB_AUTONOMOUS_CTRL` latency-spike callback triggering Firecracker MicroVM scaling
//!    - Oracle 23ai `VECTOR(128, FLOAT32)` `VECTOR_DISTANCE` cosine similarity search + SQL synthesis
//!    - Multi-stage AI + AST + security patch compliance evaluation (`EnterpriseComplianceGovernor`)
//!      with Ed25519 + BLAKE3 `ProvenanceMerkleLedger` sign-off and ORDS outbox persistence
//! 3. **eBPF / AF_XDP Mesh & Mojo Neural Compaction Telemetry** (`/api/v1/mesh/*`, `/api/v1/mojo/*`)

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Mutex as TokioMutex;
use uuid::Uuid;

use hgb_autopoietic::enterprise_compliance_governor::{
    ComplianceGovernorConfig, EnterpriseComplianceGovernor, OracleAuditLedgerRecord,
    PatchGovernanceSubmission,
};
use hgb_core::error::{HgbError, Result};
use hgb_core::polyglot_mcp_bridge::{GraphQlExecutionRequest, PolyglotMcpBridge};
use hgb_core::power_platform_bridge::{
    ApprovalCallbackRequest, CircuitBreakerRecordInput, NlWarRoomQueryRequest,
    PowerPlatformConfig, PowerPlatformControlPlane,
};
use hgb_mesh::ebpf_af_xdp_transport::{MicroVmXdpMeshRouter, UmemConfig};
use hgb_mesh::raft_persistent_log::{
    SelfHealingCoordinationRequest, SwarmSelfHealingCluster,
};
use hgb_npu_router::mojo_accelerator_bridge::{
    global_mojo_accelerator, MojoNpuAcceleratorBridge,
};
use hgb_npu_router::speculative_thermal_router::ThermalPowerTelemetryProvider;
use hgb_storage::oracle_autonomous_bridge::{
    synthesize_ast_error_embedding_128, OracleAutonomousBridge, OracleAuditLedgerMirrorRecord,
    OracleBridgeJobRequest, OracleMicroVmStateRecord, OracleTelemetryEvent, OrdsBatchTarget,
    OrdsSyncConfig, DEFAULT_LATENCY_SPIKE_THRESHOLD_MS, ORACLE_23AI_VECTOR_DIM,
    ORACLE_MIRROR_DB_FILENAME,
};
use hgb_storage::tiered_storage_eviction::{
    TieredEvictionConfig, TieredStorageEvictionDaemon, DEFAULT_COLD_TIER_ROOT,
};

use crate::firecracker_microvm_runner::FirecrackerMicroVmRunner;

/// Dedicated default HTTP port for Enterprise Power Platform & Oracle APEX REST Control Plane
pub const DEFAULT_ENTERPRISE_CONTROL_PORT: u16 = 8085;

// ==============================================================================
// 1. Unified Enterprise State Container
// ==============================================================================

/// Unified live state powering Power Platform, Oracle APEX, eBPF/XDP Mesh, Mojo NPU,
/// Tiered Storage Eviction, Persistent Raft Swarm Consensus, and Polyglot MCP Bridge.
pub struct EnterpriseControlPlane {
    pub workspace_root: PathBuf,
    pub runtime_dir: PathBuf,
    pub power_platform: Arc<PowerPlatformControlPlane>,
    pub oracle_bridge: Arc<OracleAutonomousBridge>,
    pub compliance_governor: Arc<EnterpriseComplianceGovernor>,
    pub xdp_mesh_router: Arc<MicroVmXdpMeshRouter>,
    pub mojo_npu: Arc<MojoNpuAcceleratorBridge>,
    pub eviction_daemon: Arc<TieredStorageEvictionDaemon>,
    pub raft_cluster: Arc<TokioMutex<SwarmSelfHealingCluster>>,
    pub polyglot_bridge: Arc<PolyglotMcpBridge>,
    pub firecracker_runner: Option<Arc<FirecrackerMicroVmRunner>>,
    consumed_incident_nonces: StdMutex<HashSet<String>>,
}

fn init_raft_swarm_cluster(rt: &Path) -> Result<SwarmSelfHealingCluster> {
    let raft_dir = rt.join("raft_swarm_state");
    let mut cluster = SwarmSelfHealingCluster::bootstrap(&raft_dir, &["node-1", "node-2", "node-3"])
        .map_err(|e| HgbError::System(format!("Raft swarm bootstrap failed: {}", e)))?;
    if cluster.current_leader_id().is_none() {
        cluster
            .elect_leader("node-1")
            .map_err(|e| HgbError::System(format!("Raft leader election failed: {}", e)))?;
    }
    Ok(cluster)
}

fn init_polyglot_bridge(ws: &Path) -> Arc<PolyglotMcpBridge> {
    let mcp_path = ws.join("hagibis.mcp.json");
    if mcp_path.exists() {
        if let Ok(bridge) = PolyglotMcpBridge::from_mcp_json_file_with_workspace(&mcp_path, ws) {
            return Arc::new(bridge);
        }
    }
    Arc::new(PolyglotMcpBridge::new(ws))
}

fn resolve_cold_tier_root(rt: &Path) -> PathBuf {
    if let Ok(custom) = std::env::var("HGB_COLD_TIER_ROOT") {
        let p = PathBuf::from(custom);
        if std::fs::create_dir_all(&p).is_ok() {
            return p;
        }
    }
    let default_cold = PathBuf::from(DEFAULT_COLD_TIER_ROOT);
    if Path::new("/media/toshiba/Lexar").exists() && std::fs::create_dir_all(&default_cold).is_ok() {
        return default_cold;
    }
    rt.join("cold_tier_archive")
}

impl EnterpriseControlPlane {
    /// Initializes all Enterprise Control Plane subsystems with durable storage under `runtime_dir`
    /// and fallback safety so initialization never panics on readonly filesystems.
    pub fn new(
        workspace_root: impl AsRef<Path>,
        runtime_dir: impl AsRef<Path>,
        firecracker_runner: Option<Arc<FirecrackerMicroVmRunner>>,
    ) -> Result<Self> {
        let ws = workspace_root.as_ref().to_path_buf();
        let rt = runtime_dir.as_ref().to_path_buf();
        let _ = std::fs::create_dir_all(&rt);

        let pp_cfg = PowerPlatformConfig::from_workspace(&ws);
        let power_platform = Arc::new(PowerPlatformControlPlane::with_config(&ws, pp_cfg));

        let mirror_db_path = rt.join(ORACLE_MIRROR_DB_FILENAME);
        let oracle_bridge = Arc::new(
            OracleAutonomousBridge::new(&mirror_db_path).or_else(|_| {
                OracleAutonomousBridge::new(
                    std::env::temp_dir().join(format!("hgb_oracle_fallback_{}.db", std::process::id())),
                )
            })?,
        );

        let compliance_cfg = ComplianceGovernorConfig::from_env();
        let compliance_governor = Arc::new(EnterpriseComplianceGovernor::new(&rt, compliance_cfg));

        let xdp_mesh_router = Arc::new(
            MicroVmXdpMeshRouter::new(UmemConfig::default(), 9443, 0x88B5)
                .map_err(|e| HgbError::Network(format!("XDP mesh router init failed: {}", e)))?,
        );

        let mojo_npu = Arc::new(global_mojo_accelerator().clone());

        let eviction_cfg = TieredEvictionConfig {
            runtime_dir: rt.clone(),
            cold_tier_root: resolve_cold_tier_root(&rt),
            scan_roots: vec![
                ws.join("skills").join("vector-lancedb"),
                ws.join(".hgb"),
                PathBuf::from("/var/tmp/hagibis-target/pgo-profiles"),
            ],
            ..TieredEvictionConfig::default()
        };
        let eviction_daemon = Arc::new(
            TieredStorageEvictionDaemon::new(eviction_cfg)
                .map_err(|e| HgbError::System(format!("Tiered eviction init failed: {}", e)))?,
        );

        let raft_cluster = Arc::new(TokioMutex::new(init_raft_swarm_cluster(&rt)?));
        let polyglot_bridge = init_polyglot_bridge(&ws);

        Ok(Self {
            workspace_root: ws,
            runtime_dir: rt,
            power_platform,
            oracle_bridge,
            compliance_governor,
            xdp_mesh_router,
            mojo_npu,
            eviction_daemon,
            raft_cluster,
            polyglot_bridge,
            firecracker_runner,
            consumed_incident_nonces: StdMutex::new(HashSet::new()),
        })
    }

    /// Initializes with explicit custom bridges (ideal for isolated hermetic tests).
    pub fn with_components(
        workspace_root: impl AsRef<Path>,
        runtime_dir: impl AsRef<Path>,
        power_platform: Arc<PowerPlatformControlPlane>,
        oracle_bridge: Arc<OracleAutonomousBridge>,
        compliance_governor: Arc<EnterpriseComplianceGovernor>,
        xdp_mesh_router: Arc<MicroVmXdpMeshRouter>,
        mojo_npu: Arc<MojoNpuAcceleratorBridge>,
        firecracker_runner: Option<Arc<FirecrackerMicroVmRunner>>,
    ) -> Self {
        let ws = workspace_root.as_ref().to_path_buf();
        let rt = runtime_dir.as_ref().to_path_buf();

        let eviction_cfg = TieredEvictionConfig {
            runtime_dir: rt.clone(),
            cold_tier_root: rt.join("cold_tier_archive"),
            scan_roots: vec![rt.join("eviction_scans"), ws.join("skills").join("vector-lancedb")],
            ..TieredEvictionConfig::default()
        };
        let eviction_daemon = Arc::new(
            TieredStorageEvictionDaemon::new(eviction_cfg).expect("init tiered eviction daemon"),
        );
        let raft_cluster = Arc::new(TokioMutex::new(
            init_raft_swarm_cluster(&rt).expect("init raft swarm cluster"),
        ));
        let polyglot_bridge = init_polyglot_bridge(&ws);

        Self {
            workspace_root: ws,
            runtime_dir: rt,
            power_platform,
            oracle_bridge,
            compliance_governor,
            xdp_mesh_router,
            mojo_npu,
            eviction_daemon,
            raft_cluster,
            polyglot_bridge,
            firecracker_runner,
            consumed_incident_nonces: StdMutex::new(HashSet::new()),
        }
    }

    /// Replaces the tiered eviction daemon configuration (useful for test scan roots & thresholds).
    pub fn with_eviction_daemon(mut self, eviction_daemon: Arc<TieredStorageEvictionDaemon>) -> Self {
        self.eviction_daemon = eviction_daemon;
        self
    }
}

// ==============================================================================
// 2. HTTP Request & Query DTOs
// ==============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct WarRoomTelemetryQuery {
    #[serde(default = "default_window_minutes")]
    pub window_minutes: u64,
    #[serde(default)]
    pub target_id: Option<String>,
}

fn default_window_minutes() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopilotSreRequest {
    pub query: String,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
}

fn default_top_k() -> usize {
    5
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggerHealerRequest {
    pub target_id: String,
    #[serde(default)]
    pub vm_id: Option<String>,
    #[serde(default)]
    pub entity_kind: Option<String>,
    #[serde(default)]
    pub error_trace: Option<String>,
    #[serde(default)]
    pub proposed_patch: Option<String>,
    #[serde(default)]
    pub auto_deploy_patch: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApexScaleMicroVmsRequest {
    #[serde(default = "default_tenant_id")]
    pub tenant_id: String,
    #[serde(default = "default_node_id")]
    pub node_id: String,
    #[serde(default)]
    pub vm_id: Option<String>,
    #[serde(default)]
    pub p95_db_latency_ms: f64,
    #[serde(default)]
    pub p99_db_latency_ms: f64,
    #[serde(default)]
    pub cpu_temp_c: Option<f64>,
    #[serde(default)]
    pub threshold_ms: Option<f64>,
    #[serde(default)]
    pub reason: Option<String>,
}

fn default_tenant_id() -> String {
    "default".to_string()
}

fn default_node_id() -> String {
    "oracle-apex-primary".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApexTelemetryIngestRequest {
    #[serde(default = "default_tenant_id")]
    pub tenant_id: String,
    #[serde(default = "default_node_id")]
    pub node_id: String,
    #[serde(default = "default_event_type")]
    pub event_type: String,
    pub db_latency_ms: f64,
    #[serde(default = "default_cpu_temp")]
    pub cpu_temp_c: f64,
    #[serde(default)]
    pub p99_exec_us: f64,
    #[serde(default)]
    pub threshold_ms: Option<f64>,
    #[serde(default)]
    pub payload: Value,
}

fn default_event_type() -> String {
    "ORACLE_DB_METRIC".to_string()
}

fn default_cpu_temp() -> f64 {
    62.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApexVectorSearchRequest {
    #[serde(default)]
    pub query_embedding: Option<Vec<f32>>,
    #[serde(default)]
    pub query_text: Option<String>,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApexComplianceEvaluateRequest {
    pub submission: PatchGovernanceSubmission,
    #[serde(default)]
    pub approved_by: Option<String>,
    #[serde(default = "default_true")]
    pub queue_ords_sync: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SectionAHealingTriggerRequest {
    #[serde(default = "default_repo_uri")]
    pub repository_uri: String,
    pub target_crate: String,
    #[serde(default = "default_severity_level")]
    pub severity_level: String,
    #[serde(default)]
    pub error_signature: Option<String>,
    #[serde(default)]
    pub operator_directive: Option<String>,
    #[serde(default = "default_raft_node_id")]
    pub requesting_node_id: String,
    #[serde(default = "default_true")]
    pub auto_commit: bool,
}

fn default_repo_uri() -> String {
    "file:///home/toshiba/hagibis".to_string()
}

fn default_severity_level() -> String {
    "MEDIUM".to_string()
}

fn default_raft_node_id() -> String {
    "node-1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SectionANpuRouteRequest {
    pub prompt: String,
    #[serde(default)]
    pub tensor_context: Option<String>,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentCardActionRequest {
    pub action: String,
    #[serde(default, alias = "crate")]
    pub crate_name: String,
    #[serde(default)]
    pub error_sig: Option<String>,
    #[serde(default)]
    pub governor_state: Option<String>,
    #[serde(default)]
    pub operator_directive: Option<String>,
    #[serde(default)]
    pub operator_id: Option<String>,
    #[serde(default)]
    pub patch_id: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub timestamp: Option<u64>,
    #[serde(default)]
    pub hmac_signature: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StorageEvictionRunRequest {
    #[serde(default)]
    pub force_evict: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StorageEvictionHydrateRequest {
    pub original_path: String,
    #[serde(default)]
    pub target_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RaftProposeHealRequest {
    #[serde(default = "default_raft_node_id")]
    pub requesting_node_id: String,
    pub target_crate_or_file: String,
    #[serde(default)]
    pub patch_id: Option<String>,
    pub error_signature: String,
    #[serde(default)]
    pub patch_checksum: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default = "default_lease_ttl_ms")]
    pub lease_ttl_ms: u64,
    #[serde(default)]
    pub auto_commit_patch: bool,
    #[serde(default)]
    pub now_ms: Option<u64>,
}

fn default_lease_ttl_ms() -> u64 {
    60_000
}

#[derive(Debug, Clone, Deserialize)]
pub struct RaftVectorSearchRequest {
    pub query_text: String,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RaftSnapshotRequest {
    #[serde(default = "default_raft_node_id")]
    pub node_id: String,
    #[serde(default)]
    pub up_to_index: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolyglotNlSynthesizeRequest {
    pub intent: String,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OpenApiSpecQuery {
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OracleBridgeListQuery {
    #[serde(default = "default_oracle_list_limit")]
    pub limit: usize,
}

fn default_oracle_list_limit() -> usize {
    50
}

// ==============================================================================
// 3. Axum Router & HTTP Handlers
// ==============================================================================

/// Constructs the Axum router mounting all Enterprise Power Platform, Oracle APEX,
/// Tiered Storage Eviction, Distributed Raft SQLite/LanceDB Consensus, Polyglot
/// MCP (OpenAPI 3.1 / GraphQL), eBPF/AF_XDP Mesh, and Mojo Neural Compaction endpoints.
pub fn create_enterprise_control_plane_router(enterprise: Arc<EnterpriseControlPlane>) -> Router {
    Router::new()
        // MS Power Platform Control Plane endpoints (Legacy + Section A)
        .route("/api/v1/power-platform/nl-query", post(handle_power_platform_nl_query))
        .route(
            "/api/v1/power-platform/war-room/telemetry",
            get(handle_power_platform_telemetry),
        )
        .route(
            "/api/v1/power-platform/approve-patch",
            post(handle_power_platform_approve_patch),
        )
        .route(
            "/api/v1/power-platform/copilot-query",
            post(handle_power_platform_copilot_query),
        )
        .route(
            "/api/v1/power-platform/trigger-healer",
            post(handle_power_platform_trigger_healer),
        )
        .route("/api/v1/healing/trigger", post(handle_section_a_healing_trigger))
        .route("/api/v1/ai/npu-route", post(handle_section_a_npu_route))
        .route(
            "/api/v1/incident-card/action",
            post(handle_incident_card_action),
        )
        // Oracle APEX, ORDS & 23ai AI Vector Enterprise Governance endpoints (Legacy + Section B)
        .route(
            "/api/v1/oracle-bridge",
            get(handle_oracle_bridge_get).post(handle_oracle_bridge_post),
        )
        .route("/api/v1/apex/health", get(handle_apex_health))
        .route("/api/v1/apex/telemetry/ingest", post(handle_apex_telemetry_ingest))
        .route("/api/v1/apex/scale-microvms", post(handle_apex_scale_microvms))
        .route("/api/v1/apex/ast-vectors/search", post(handle_apex_ast_vectors_search))
        .route("/api/v1/apex/compliance/evaluate", post(handle_apex_compliance_evaluate))
        .route("/api/v1/apex/audit-ledger", get(handle_apex_audit_ledger))
        // Tiered Storage Eviction & Partition Offloading endpoints (Upgrade 1)
        .route(
            "/api/v1/storage/eviction/status",
            get(handle_storage_eviction_status),
        )
        .route("/api/v1/storage/eviction/run", post(handle_storage_eviction_run))
        .route(
            "/api/v1/storage/eviction/hydrate",
            post(handle_storage_eviction_hydrate),
        )
        // Kernel-Bypass AF_XDP Mesh, Persistent Raft SQLite/LanceDB Consensus & Mojo NPU (Upgrade 2)
        .route("/api/v1/mesh/xdp-stats", get(handle_mesh_xdp_stats))
        .route("/api/v1/mesh/raft/status", get(handle_mesh_raft_status))
        .route(
            "/api/v1/mesh/raft/propose-heal",
            post(handle_mesh_raft_propose_heal),
        )
        .route(
            "/api/v1/mesh/raft/vector-search",
            post(handle_mesh_raft_vector_search),
        )
        .route(
            "/api/v1/mesh/raft/snapshot-lancedb",
            post(handle_mesh_raft_snapshot_lancedb),
        )
        .route(
            "/api/v1/mojo/weight-tensors/status",
            get(handle_mojo_weight_tensors_status),
        )
        // AI-Powered Polyglot MCP <-> OpenAPI 3.1.0 & GraphQL Bridge (Upgrade 3)
        .route("/openapi-3.1.json", get(handle_polyglot_openapi_spec))
        .route(
            "/api/v1/polyglot/tools/:tool_name",
            post(handle_polyglot_rest_to_mcp),
        )
        .route(
            "/api/v1/polyglot/import-openapi",
            post(handle_polyglot_import_openapi),
        )
        .route(
            "/api/v1/polyglot/nl-synthesize",
            post(handle_polyglot_nl_synthesize),
        )
        .route("/graphql/sdl", get(handle_polyglot_graphql_sdl))
        .route("/graphql", post(handle_polyglot_graphql_execute))
        .with_state(enterprise)
}

/// Spawns a dedicated standalone HTTP server for the Enterprise Control Plane.
pub async fn spawn_enterprise_control_plane_server(
    enterprise: Arc<EnterpriseControlPlane>,
    port: u16,
) -> tokio::task::JoinHandle<()> {
    let router = create_enterprise_control_plane_router(enterprise);
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    tokio::spawn(async move {
        if let Ok(listener) = tokio::net::TcpListener::bind(addr).await {
            let _ = axum::serve(listener, router).await;
        }
    })
}

// ------------------------------------------------------------------------------
// Power Platform Handlers
// ------------------------------------------------------------------------------

async fn handle_power_platform_nl_query(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<NlWarRoomQueryRequest>,
) -> (StatusCode, Json<Value>) {
    let resp = state.power_platform.process_nl_war_room_query(req);
    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap_or_default()))
}

async fn handle_power_platform_telemetry(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Query(q): Query<WarRoomTelemetryQuery>,
) -> (StatusCode, Json<Value>) {
    let resp = state
        .power_platform
        .get_war_room_telemetry(q.window_minutes, q.target_id.as_deref());
    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap_or_default()))
}

async fn handle_power_platform_approve_patch(
    State(state): State<Arc<EnterpriseControlPlane>>,
    headers: HeaderMap,
    Json(mut req): Json<ApprovalCallbackRequest>,
) -> (StatusCode, Json<Value>) {
    if req
        .hmac_signature
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        if let Some(sig) = headers
            .get("x-powerautomate-signature")
            .or_else(|| headers.get("x-hgb-signature"))
            .and_then(|v| v.to_str().ok())
        {
            req.hmac_signature = Some(sig.to_string());
        }
    }

    match state.power_platform.process_approval_callback(req.clone()) {
        Ok(receipt) => {
            // Also feed approved patches through Oracle 23ai Audit & Compliance Ledger
            let mut governance_audit: Option<OracleAuditLedgerMirrorRecord> = None;
            if receipt.patch_dispatched {
                if let Some(ref job) = receipt.patch_job {
                    let sub = PatchGovernanceSubmission::new(
                        "power-platform-hitl",
                        job.target_file
                            .as_deref()
                            .unwrap_or("crates/hgb-daemon/src/autonomous_healer.rs"),
                        &job.proposed_patch,
                    );
                    if let Ok(outcome) = state.compliance_governor.evaluate_and_govern(sub).await {
                        let mirror_rec = to_oracle_mirror_record(
                            &outcome.oracle_audit_record,
                            req.approver_email.as_deref().or(req.operator_id.as_deref()),
                        );
                        let _ = state.oracle_bridge.record_audit_ledger_entry(&mirror_rec);
                        governance_audit = Some(mirror_rec);
                    }
                }
            }
            (
                StatusCode::OK,
                Json(json!({
                    "approval_receipt": receipt,
                    "oracle_governance_audit": governance_audit,
                })),
            )
        }
        Err(HgbError::Security(msg)) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": msg,
                "code": "APPROVAL_AUTH_OR_REPLAY_REJECTED",
            })),
        ),
        Err(HgbError::InvalidInput(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": msg,
                "code": "INVALID_APPROVAL_PAYLOAD",
            })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "error": err.to_string(),
                "code": "APPROVAL_PROCESSING_FAILED",
            })),
        ),
    }
}

async fn handle_power_platform_copilot_query(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<CopilotSreRequest>,
) -> (StatusCode, Json<Value>) {
    let resp = state
        .power_platform
        .query_copilot_sre_knowledge(&req.query, req.top_k);
    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap_or_default()))
}

async fn handle_power_platform_trigger_healer(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<TriggerHealerRequest>,
) -> (StatusCode, Json<Value>) {
    let vm_id = req
        .vm_id
        .clone()
        .unwrap_or_else(|| format!("fc-{}", req.target_id.replace(':', "_")));
    let now_secs = chrono::Utc::now().timestamp() as f64;
    let err_trace = req
        .error_trace
        .clone()
        .unwrap_or_else(|| "circuit_breaker_tripped: anomalous latency spike".to_string());
    let proposed_diff = req.proposed_patch.clone().unwrap_or_else(|| {
        format!(
            "--- a/{t}.rs\n+++ b/{t}.rs\n@@ -1,2 +1,4 @@\n+// Autonomic healing remediation\n+pub fn {t}_health_guard() -> bool {{ true }}\n",
            t = req.target_id.replace(|c: char| !c.is_ascii_alphanumeric(), "_")
        )
    });

    state
        .power_platform
        .inject_circuit_breaker_record(CircuitBreakerRecordInput {
            target_id: req.target_id.clone(),
            vm_id: vm_id.clone(),
            entity_kind: req
                .entity_kind
                .clone()
                .unwrap_or_else(|| "self_healing_microvm".to_string()),
            state: "OPEN".to_string(),
            is_quarantined: true,
            consecutive_failures: 3,
            failure_rate: 0.75,
            anomaly_score: 0.91,
            blake3_fingerprint: blake3::hash(err_trace.as_bytes()).to_hex().to_string(),
            lockout_id: format!("lock-{}", Uuid::new_v4().simple()),
            quarantine_reason: err_trace.clone(),
            last_mutation_timestamp: now_secs,
            error_trace: err_trace,
            proposed_patch_diff: proposed_diff,
        });

    let query_resp = state.power_platform.process_nl_war_room_query(NlWarRoomQueryRequest {
        prompt: format!(
            "Show tripped microVM {} and deploy a patch",
            req.target_id
        ),
        auto_deploy_patch: req.auto_deploy_patch,
        time_window_minutes: Some(60),
        target_filter: Some(req.target_id),
        operator_id: Some("power-automate-trigger".to_string()),
        reference_unix_secs: Some(now_secs + 1.0),
    });

    (
        StatusCode::OK,
        Json(serde_json::to_value(query_resp).unwrap_or_default()),
    )
}

// ------------------------------------------------------------------------------
// Oracle APEX & 23ai Vector Governance Handlers
// ------------------------------------------------------------------------------

async fn handle_apex_health(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    match state.oracle_bridge.stats() {
        Ok(stats) => {
            let merkle_root = state.compliance_governor.provenance_ledger().merkle_root();
            let ledger_len = state.compliance_governor.provenance_ledger().total_records();
            (
                StatusCode::OK,
                Json(json!({
                    "status": "HEALTHY",
                    "oracle_23ai_mirror": stats,
                    "provenance_merkle_root": merkle_root,
                    "provenance_ledger_entries": ledger_len,
                })),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "status": "ERROR", "error": e.to_string() })),
        ),
    }
}

async fn handle_apex_telemetry_ingest(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<ApexTelemetryIngestRequest>,
) -> (StatusCode, Json<Value>) {
    let event = OracleTelemetryEvent::new(
        &req.tenant_id,
        &req.node_id,
        &req.event_type,
        req.db_latency_ms,
        req.cpu_temp_c,
        req.p99_exec_us,
        req.payload,
    );
    if let Err(e) = state.oracle_bridge.record_telemetry_event(&event) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        );
    }

    let threshold = req.threshold_ms.unwrap_or(DEFAULT_LATENCY_SPIKE_THRESHOLD_MS);
    match state
        .oracle_bridge
        .evaluate_db_latency_and_scale_signal(&req.tenant_id, threshold, 300_000)
    {
        Ok(eval) => {
            let ords_receipt = state
                .oracle_bridge
                .sync_to_ords_endpoint(
                    &OrdsSyncConfig::from_env(),
                    OrdsBatchTarget::Telemetry,
                    &serde_json::to_value(&event).unwrap_or_default(),
                )
                .await
                .ok();
            (
                StatusCode::OK,
                Json(json!({
                    "recorded_event_id": event.event_id,
                    "latency_evaluation": eval,
                    "ords_sync": ords_receipt,
                })),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_apex_scale_microvms(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<ApexScaleMicroVmsRequest>,
) -> (StatusCode, Json<Value>) {
    let vm_id = req
        .vm_id
        .clone()
        .unwrap_or_else(|| format!("fc-apex-worker-{}", req.tenant_id));
    let cpu_temp = req.cpu_temp_c.unwrap_or(65.0);
    let threshold = req.threshold_ms.unwrap_or(DEFAULT_LATENCY_SPIKE_THRESHOLD_MS);

    // Ensure tracked MicroVM exists in HGB_MICROVM_RESOURCE_STATE before scaling evaluation
    let now_iso = chrono::Utc::now().to_rfc3339();
    let base_vm = OracleMicroVmStateRecord {
        vm_id: vm_id.clone(),
        tenant_id: req.tenant_id.clone(),
        node_id: req.node_id.clone(),
        isolation_backend: "FirecrackerKvm".to_string(),
        status: "RUNNING".to_string(),
        vcpu_count: 2,
        mem_size_mib: 512,
        target_vcpu_count: None,
        target_mem_size_mib: None,
        p95_db_latency_ms: req.p95_db_latency_ms,
        p99_db_latency_ms: req.p99_db_latency_ms,
        cpu_utilization_pct: 68.0,
        scale_action: "HOLD".to_string(),
        last_scaled_at: None,
        heartbeat_at: now_iso,
        metadata: json!({
            "source": "oracle_apex_plsql",
            "reason": req.reason.as_deref().unwrap_or("DB_LATENCY_SIGNAL"),
        }),
    };
    let _ = state.oracle_bridge.upsert_microvm_state(&base_vm);

    // Record DB latency telemetry event so percentile detector captures spike
    let latency_event = OracleTelemetryEvent::new(
        &req.tenant_id,
        &req.node_id,
        "ORACLE_APEX_LATENCY_SIGNAL",
        req.p99_db_latency_ms.max(req.p95_db_latency_ms),
        cpu_temp,
        req.p99_db_latency_ms * 1000.0,
        json!({
            "vm_id": vm_id,
            "p95_db_latency_ms": req.p95_db_latency_ms,
            "p99_db_latency_ms": req.p99_db_latency_ms,
            "reason": req.reason,
        }),
    );
    if let Err(e) = state.oracle_bridge.record_telemetry_event(&latency_event) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        );
    }

    match state
        .oracle_bridge
        .evaluate_db_latency_and_scale_signal(&req.tenant_id, threshold, 300_000)
    {
        Ok(eval) => {
            let active_runner_jails = match state.firecracker_runner {
                Some(ref runner) => runner.list_jails().await.len(),
                None => 0,
            };
            (
                StatusCode::OK,
                Json(json!({
                    "status": "SCALING_EVALUATED",
                    "tenant_id": req.tenant_id,
                    "active_runner_jails": active_runner_jails,
                    "latency_evaluation": eval,
                })),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_apex_ast_vectors_search(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<ApexVectorSearchRequest>,
) -> (StatusCode, Json<Value>) {
    let query_vec = match req.query_embedding {
        Some(v) if !v.is_empty() => v,
        _ => synthesize_ast_error_embedding_128(
            req.query_text
                .as_deref()
                .unwrap_or("mismatched types E0308 borrow checker"),
        ),
    };

    match state
        .oracle_bridge
        .vector_similarity_search_oracle_mode(&query_vec, req.top_k.max(1))
    {
        Ok(res) => (StatusCode::OK, Json(serde_json::to_value(res).unwrap_or_default())),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_apex_compliance_evaluate(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<ApexComplianceEvaluateRequest>,
) -> (StatusCode, Json<Value>) {
    match state
        .compliance_governor
        .evaluate_and_govern(req.submission)
        .await
    {
        Ok(outcome) => {
            let mirror_rec = to_oracle_mirror_record(
                &outcome.oracle_audit_record,
                req.approved_by.as_deref(),
            );
            if let Err(e) = state.oracle_bridge.record_audit_ledger_entry(&mirror_rec) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": format!("Audit mirror write failed: {}", e) })),
                );
            }

            let ords_receipt = if req.queue_ords_sync {
                state
                    .oracle_bridge
                    .sync_to_ords_endpoint(
                        &OrdsSyncConfig::from_env(),
                        OrdsBatchTarget::AuditLedger,
                        &serde_json::to_value(&mirror_rec).unwrap_or_default(),
                    )
                    .await
                    .ok()
            } else {
                None
            };

            (
                StatusCode::OK,
                Json(json!({
                    "governed_outcome": outcome,
                    "oracle_mirror_recorded": true,
                    "ords_sync_receipt": ords_receipt,
                })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_apex_audit_ledger(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let batch = state
        .oracle_bridge
        .build_mirror_sync_batch(OrdsBatchTarget::AuditLedger, 50);
    let stats = state.oracle_bridge.stats();
    match (batch, stats) {
        (Ok(b), Ok(s)) => (
            StatusCode::OK,
            Json(json!({
                "stats": s,
                "latest_entry": b,
                "provenance_merkle_root": state.compliance_governor.provenance_ledger().merkle_root(),
            })),
        ),
        (Err(e), _) | (_, Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

// ------------------------------------------------------------------------------
// eBPF / AF_XDP Mesh & Mojo Telemetry Handlers
// ------------------------------------------------------------------------------

async fn handle_mesh_xdp_stats(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let stats = state.xdp_mesh_router.telemetry();
    let probe = state.xdp_mesh_router.probe_report();
    let mode = state.xdp_mesh_router.transport_mode();
    let bpf_insns = state.xdp_mesh_router.xdp_program().insns.len();
    (
        StatusCode::OK,
        Json(json!({
            "transport_mode": format!("{:?}", mode),
            "kernel_probe": probe,
            "ebpf_xdp_program": {
                "name": state.xdp_mesh_router.xdp_program().name,
                "instruction_count": bpf_insns,
            },
            "telemetry": stats,
        })),
    )
}

async fn handle_mojo_weight_tensors_status(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "mojo_accelerated": state.mojo_npu.is_accelerated(),
            "weight_tensor_kernels_bound": state.mojo_npu.has_weight_tensor_acceleration(),
            "version": state.mojo_npu.version(),
            "loaded_library_path": state.mojo_npu.loaded_path().map(|p| p.display().to_string()),
        })),
    )
}

// ==============================================================================
// 4. Helper Conversions
// ==============================================================================

fn to_oracle_mirror_record(
    rec: &OracleAuditLedgerRecord,
    approved_by_override: Option<&str>,
) -> OracleAuditLedgerMirrorRecord {
    let approver = approved_by_override
        .map(str::to_string)
        .or_else(|| rec.approved_by.clone());
    let approved_at = if rec.policy_verdict == "APPROVED" {
        Some(chrono::Utc::now().to_rfc3339())
    } else {
        None
    };

    OracleAuditLedgerMirrorRecord {
        patch_id: rec.patch_id.clone(),
        tenant_id: rec.tenant_id.clone(),
        target_crate: rec.target_crate.clone(),
        target_file: rec.target_file.clone(),
        agent_id: rec.agent_id.clone(),
        model_name: Some(rec.model_name.clone()),
        pre_hash: rec.pre_hash.clone(),
        post_hash: rec.post_hash.clone(),
        patch_diff: Some(rec.patch_diff.clone()),
        ed25519_sig: rec.ed25519_sig.clone(),
        public_key_hex: Some(rec.public_key_hex.clone()),
        merkle_root: rec.merkle_root.clone(),
        merkle_leaf_hash: Some(rec.merkle_leaf_hash.clone()),
        compliance_score: rec.compliance_score,
        policy_verdict: rec.policy_verdict.clone(),
        policy_violations_json: rec.policy_violations_json.clone(),
        llm_rationale: Some(rec.llm_rationale.clone()),
        approved_by: approver,
        approved_at,
        created_at: rec.created_at.clone(),
    }
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ==============================================================================
// 5. Section A, Section B & Enterprise Upgrades Handlers
// ==============================================================================

async fn handle_section_a_healing_trigger(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<SectionAHealingTriggerRequest>,
) -> (StatusCode, Json<Value>) {
    let start = Instant::now();
    let severity = req.severity_level.trim().to_uppercase();
    if !matches!(severity.as_str(), "LOW" | "MEDIUM" | "CRITICAL") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("Unsupported severityLevel '{}'; expected LOW, MEDIUM, or CRITICAL", req.severity_level),
            })),
        );
    }

    let job_id = format!("heal-{}", Uuid::new_v4().simple());
    let err_sig = req
        .error_signature
        .clone()
        .unwrap_or_else(|| format!("{}::{}::autonomous_heal", req.target_crate, severity));

    let query_vec = synthesize_ast_error_embedding_128(&format!(
        "{} {} {}",
        req.target_crate,
        err_sig,
        req.operator_directive.as_deref().unwrap_or("")
    ));
    let similar_matches = state
        .oracle_bridge
        .vector_similarity_search_oracle_mode(&query_vec, 3)
        .map(|r| r.matches)
        .unwrap_or_default();

    let raft_receipt = {
        let mut cluster = state.raft_cluster.lock().await;
        cluster.coordinate_self_healing(SelfHealingCoordinationRequest {
            requesting_node_id: req.requesting_node_id.clone(),
            target_crate_or_file: req.target_crate.clone(),
            patch_id: job_id.clone(),
            error_signature: err_sig.clone(),
            patch_checksum: None,
            summary: req.operator_directive.clone().or_else(|| {
                Some(format!(
                    "Power Platform TriggerCompilerHealing [{}] on {}",
                    severity, req.repository_uri
                ))
            }),
            lease_ttl_ms: 120_000,
            auto_commit_patch: req.auto_commit,
            now_ms: None,
        })
    };

    let (term, log_index, lance_path, wal_ok, raft_error) = match raft_receipt {
        Ok(r) => (
            r.term,
            r.log_index,
            r.lance_segment_path.display().to_string(),
            r.sqlite_wal_verified,
            None,
        ),
        Err(e) => (0, 0, String::new(), false, Some(e.to_string())),
    };

    let oracle_receipt = state
        .oracle_bridge
        .dispatch_oracle_bridge_job(&OracleBridgeJobRequest {
            job_type: "HEAL".to_string(),
            payload: json!({
                "job_id": job_id,
                "repository_uri": req.repository_uri,
                "target_crate": req.target_crate,
                "severity_level": severity,
                "error_signature": err_sig,
                "operator_directive": req.operator_directive,
                "raft_term": term,
                "raft_log_index": log_index,
            }),
            operator_id: Some("power-platform-connector".to_string()),
            trace_id: Some(job_id.clone()),
        })
        .ok();

    let base_est_ms = match severity.as_str() {
        "CRITICAL" => 250u64,
        "MEDIUM" => 900u64,
        _ => 1800u64,
    };

    (
        StatusCode::OK,
        Json(json!({
            "jobId": job_id,
            "status": if req.auto_commit && raft_error.is_none() { "COMMITTED_VIA_RAFT_QUORUM" } else if raft_error.is_none() { "LEASED_FOR_HEALING" } else { "QUEUED_WITH_WARNING" },
            "targetCrate": req.target_crate,
            "severityLevel": severity,
            "estimatedResolutionMs": base_est_ms,
            "elapsedUs": start.elapsed().as_micros() as u64,
            "raftConsensusTerm": term,
            "raftLogIndex": log_index,
            "lanceSegmentPath": lance_path,
            "sqliteWalVerified": wal_ok,
            "raftWarning": raft_error,
            "mojoAccelerated": state.mojo_npu.is_accelerated(),
            "oracleBridgeJob": oracle_receipt,
            "similarAstMatches": similar_matches,
        })),
    )
}

async fn handle_section_a_npu_route(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<SectionANpuRouteRequest>,
) -> (StatusCode, Json<Value>) {
    let start = Instant::now();
    let combined = format!(
        "{} {}",
        req.prompt,
        req.tensor_context.as_deref().unwrap_or("")
    );
    let emb = synthesize_ast_error_embedding_128(&combined);

    let pattern_ids = vec!["live_prompt_tensor".to_string()];
    let weight_compile = state
        .mojo_npu
        .compile_ast_weight_tensors(&pattern_ids, &emb, ORACLE_23AI_VECTOR_DIM);

    let (checksum_hex, compiled_with_mojo, top_score) = match weight_compile {
        Ok(slab) => {
            let eval = state
                .mojo_npu
                .eval_precompiled_healing_weights(&slab, &emb, 1)
                .ok()
                .and_then(|v| v.into_iter().next().map(|(_, s)| s))
                .unwrap_or(1.0);
            (
                format!("0x{:016x}", slab.canonical_checksum),
                slab.compiled_with_mojo,
                eval,
            )
        }
        Err(_) => ("0x0000000000000000".to_string(), false, 0.0),
    };

    let telemetry = ThermalPowerTelemetryProvider::new().poll();
    let oracle_hits = state
        .oracle_bridge
        .vector_similarity_search_oracle_mode(&emb, req.top_k.max(1))
        .map(|r| r.matches)
        .unwrap_or_default();
    let raft_hits = {
        let cluster = state.raft_cluster.lock().await;
        cluster
            .search_similar_healing_consensus("node-1", &emb, req.top_k.max(1))
            .unwrap_or_default()
    };

    let int8_tensor_latency_us = start.elapsed().as_micros() as u64;
    let tier = if compiled_with_mojo {
        "MOJO_INT8_NPU_SIMD"
    } else {
        telemetry.local_profile.as_str()
    };

    (
        StatusCode::OK,
        Json(json!({
            "routedHardwareTier": tier,
            "mojoAccelerated": state.mojo_npu.is_accelerated(),
            "compiledWithMojo": compiled_with_mojo,
            "mojoVersion": state.mojo_npu.version(),
            "int8TensorChecksum": checksum_hex,
            "int8TensorLatencyUs": int8_tensor_latency_us,
            "selfCosineScore": top_score,
            "embeddingDimensions": ORACLE_23AI_VECTOR_DIM,
            "thermalTelemetry": {
                "peakTempC": telemetry.peak_temp_c,
                "thermalStatus": format!("{:?}", telemetry.thermal_status),
                "currentWattage": telemetry.current_wattage,
                "activeGovernor": telemetry.active_governor,
            },
            "oracleVectorMatches": oracle_hits,
            "raftLanceConsensusMatches": raft_hits,
        })),
    )
}

async fn handle_incident_card_action(
    State(state): State<Arc<EnterpriseControlPlane>>,
    headers: HeaderMap,
    Json(req): Json<IncidentCardActionRequest>,
) -> (StatusCode, Json<Value>) {
    let action_norm = req.action.trim().to_lowercase();
    if !matches!(action_norm.as_str(), "heal" | "rollback") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("Unsupported incident card action '{}'; expected 'heal' or 'rollback'", req.action),
            })),
        );
    }
    if req.crate_name.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Missing required crateName" })),
        );
    }

    let provided_sig = headers
        .get("x-hagibis-signature-256")
        .or_else(|| headers.get("x-powerautomate-signature"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.hmac_signature.clone());

    let mut hmac_verified = false;
    if let Some(raw_sig) = provided_sig {
        let stripped = raw_sig
            .trim()
            .strip_prefix("sha256=")
            .unwrap_or(raw_sig.trim());
        let nonce_part = req.nonce.as_deref().unwrap_or("");
        let ts_part = req.timestamp.map(|t| t.to_string()).unwrap_or_default();
        let canonical = format!(
            "{}:{}:{}:{}",
            action_norm, req.crate_name, nonce_part, ts_part
        );
        match state.power_platform.compute_approval_hmac(canonical.as_bytes()) {
            Ok(expected) => {
                let expected_stripped = expected.strip_prefix("sha256=").unwrap_or(&expected);
                if !constant_time_eq_str(stripped, expected_stripped) {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({
                            "error": "HMAC-SHA256 verification failed for Adaptive Card action",
                            "code": "INCIDENT_CARD_HMAC_INVALID",
                        })),
                    );
                }
                hmac_verified = true;
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                );
            }
        }
    }

    if let Some(ref nonce) = req.nonce {
        if !nonce.trim().is_empty() {
            let mut seen = state
                .consumed_incident_nonces
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if !seen.insert(nonce.clone()) {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": format!("Replay rejected: nonce '{}' already consumed", nonce),
                        "code": "INCIDENT_CARD_NONCE_REPLAY",
                    })),
                );
            }
        }
    }

    let patch_id = req
        .patch_id
        .clone()
        .unwrap_or_else(|| format!("card-{}-{}", action_norm, Uuid::new_v4().simple()));
    let error_sig = req
        .error_sig
        .clone()
        .unwrap_or_else(|| format!("{}::sentinel_alert", req.crate_name));
    let operator = req
        .operator_id
        .clone()
        .unwrap_or_else(|| "teams-adaptive-card-operator".to_string());

    let (raft_status, oracle_job_type) = if action_norm == "heal" {
        let mut cluster = state.raft_cluster.lock().await;
        let res = cluster.coordinate_self_healing(SelfHealingCoordinationRequest {
            requesting_node_id: "node-1".to_string(),
            target_crate_or_file: req.crate_name.clone(),
            patch_id: patch_id.clone(),
            error_signature: error_sig.clone(),
            patch_checksum: None,
            summary: req.operator_directive.clone(),
            lease_ttl_ms: 90_000,
            auto_commit_patch: true,
            now_ms: None,
        });
        let label = match res {
            Ok(r) => format!("COMMITTED_TERM_{}_IDX_{}", r.term, r.log_index),
            Err(e) => format!("RAFT_NOTICE:{}", e),
        };
        (label, "HEAL")
    } else {
        let mut cluster = state.raft_cluster.lock().await;
        let res = cluster.rollback_healing_lease(
            &req.crate_name,
            &patch_id,
            "node-1",
            &error_sig,
            req.operator_directive
                .as_deref()
                .unwrap_or("Adaptive Card operator override rollback"),
        );
        let label = match res {
            Ok(r) => format!("ROLLED_BACK_TERM_{}_IDX_{}", r.term, r.log_index),
            Err(e) => format!("ROLLBACK_RECORDED:{}", e),
        };
        (label, "ROLLBACK")
    };

    let oracle_receipt = state
        .oracle_bridge
        .dispatch_oracle_bridge_job(&OracleBridgeJobRequest {
            job_type: oracle_job_type.to_string(),
            payload: json!({
                "crate_name": req.crate_name,
                "error_sig": error_sig,
                "governor_state": req.governor_state,
                "operator_directive": req.operator_directive,
                "raft_status": raft_status,
                "patch_id": patch_id,
            }),
            operator_id: Some(operator),
            trace_id: Some(patch_id.clone()),
        })
        .ok();

    (
        StatusCode::OK,
        Json(json!({
            "status": "PROCESSED",
            "action": action_norm,
            "crateName": req.crate_name,
            "patchId": patch_id,
            "hmacVerified": hmac_verified,
            "raftConsensusStatus": raft_status,
            "oracleBridgeReceipt": oracle_receipt,
            "adaptiveCardVersion": "1.5",
        })),
    )
}

async fn handle_oracle_bridge_post(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<OracleBridgeJobRequest>,
) -> (StatusCode, Json<Value>) {
    match state.oracle_bridge.dispatch_oracle_bridge_job(&req) {
        Ok(receipt) => (
            StatusCode::OK,
            Json(json!({
                "receipt": receipt,
                "provenance_merkle_root": state.compliance_governor.provenance_ledger().merkle_root(),
            })),
        ),
        Err(HgbError::InvalidParameter(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": msg })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_oracle_bridge_get(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Query(q): Query<OracleBridgeListQuery>,
) -> (StatusCode, Json<Value>) {
    match state.oracle_bridge.list_oracle_bridge_jobs(q.limit.max(1)) {
        Ok(jobs) => (
            StatusCode::OK,
            Json(json!({
                "count": jobs.len(),
                "jobs": jobs,
            })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

// ------------------------------------------------------------------------------
// Tiered Storage Eviction Handlers (Upgrade 1)
// ------------------------------------------------------------------------------

async fn handle_storage_eviction_status(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let usage = state.eviction_daemon.monitor().probe();
    let stats = state.eviction_daemon.stats();
    let offloaded = state.eviction_daemon.list_offloaded_assets();

    match (usage, stats, offloaded) {
        (Ok(u), Ok(s), Ok(assets)) => (
            StatusCode::OK,
            Json(json!({
                "partition_usage": u,
                "stats": s,
                "offloaded_assets": assets,
            })),
        ),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_storage_eviction_run(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<StorageEvictionRunRequest>,
) -> (StatusCode, Json<Value>) {
    let daemon = Arc::clone(&state.eviction_daemon);
    let res = tokio::task::spawn_blocking(move || {
        if req.force_evict {
            daemon.offload_stale_assets()
        } else {
            daemon.evaluate_and_evict_once()
        }
    })
    .await;

    match res {
        Ok(Ok(report)) => (StatusCode::OK, Json(serde_json::to_value(report).unwrap_or_default())),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Eviction task join error: {}", e) })),
        ),
    }
}

async fn handle_storage_eviction_hydrate(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<StorageEvictionHydrateRequest>,
) -> (StatusCode, Json<Value>) {
    let daemon = Arc::clone(&state.eviction_daemon);
    let res = tokio::task::spawn_blocking(move || {
        let target = req.target_path.as_deref().map(PathBuf::from);
        daemon.hydrate_by_original_path(&req.original_path, target.as_deref())
    })
    .await;

    match res {
        Ok(Ok(report)) => (StatusCode::OK, Json(serde_json::to_value(report).unwrap_or_default())),
        Ok(Err(e)) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": e.to_string() })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Hydration task join error: {}", e) })),
        ),
    }
}

// ------------------------------------------------------------------------------
// Persistent Raft Swarm Consensus (SQLite WAL + LanceDB) Handlers (Upgrade 2)
// ------------------------------------------------------------------------------

async fn handle_mesh_raft_status(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let cluster = state.raft_cluster.lock().await;
    let leader_id = cluster.current_leader_id();
    let probe_id = leader_id.as_deref().unwrap_or("node-1");

    match cluster.node(probe_id) {
        Some(node) => {
            let wal_verified = node.sqlite_store().verify_wal_mode().unwrap_or(false);
            let segments = node
                .lance_mirror()
                .list_segment_files()
                .unwrap_or_default()
                .into_iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>();
            let leases: Vec<_> = node.all_healing_leases().values().cloned().collect();
            (
                StatusCode::OK,
                Json(json!({
                    "leader_id": leader_id,
                    "node_id": node.node_id,
                    "role": format!("{:?}", node.role),
                    "current_term": node.current_term,
                    "commit_index": node.commit_index,
                    "last_applied": node.last_applied,
                    "log_entries_in_memory": node.log_entries().len(),
                    "sqlite_wal_verified": wal_verified,
                    "lance_segment_files": segments,
                    "active_healing_leases": leases,
                })),
            )
        }
        None => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Raft node-1 missing from swarm" })),
        ),
    }
}

async fn handle_mesh_raft_propose_heal(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<RaftProposeHealRequest>,
) -> (StatusCode, Json<Value>) {
    let patch_id = req
        .patch_id
        .unwrap_or_else(|| format!("raft-patch-{}", Uuid::new_v4().simple()));
    let mut cluster = state.raft_cluster.lock().await;
    match cluster.coordinate_self_healing(SelfHealingCoordinationRequest {
        requesting_node_id: req.requesting_node_id,
        target_crate_or_file: req.target_crate_or_file,
        patch_id,
        error_signature: req.error_signature,
        patch_checksum: req.patch_checksum,
        summary: req.summary,
        lease_ttl_ms: req.lease_ttl_ms,
        auto_commit_patch: req.auto_commit_patch,
        now_ms: req.now_ms,
    }) {
        Ok(receipt) => (StatusCode::OK, Json(serde_json::to_value(receipt).unwrap_or_default())),
        Err(hgb_mesh::error::MeshError::LockError(msg)) => (
            StatusCode::CONFLICT,
            Json(json!({
                "error": msg,
                "code": "RAFT_HEALING_LEASE_CONFLICT",
            })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_mesh_raft_vector_search(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<RaftVectorSearchRequest>,
) -> (StatusCode, Json<Value>) {
    let query_vec = synthesize_ast_error_embedding_128(&req.query_text);
    let cluster = state.raft_cluster.lock().await;
    match cluster.search_similar_healing_consensus("node-1", &query_vec, req.top_k.max(1)) {
        Ok(hits) => (
            StatusCode::OK,
            Json(json!({
                "query_text": req.query_text,
                "hits_count": hits.len(),
                "hits": hits,
            })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_mesh_raft_snapshot_lancedb(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<RaftSnapshotRequest>,
) -> (StatusCode, Json<Value>) {
    let mut cluster = state.raft_cluster.lock().await;
    match cluster.compact_node_log(&req.node_id, req.up_to_index) {
        Ok(Some(snap)) => (
            StatusCode::OK,
            Json(json!({
                "compacted": true,
                "snapshot": snap,
            })),
        ),
        Ok(None) => (
            StatusCode::OK,
            Json(json!({
                "compacted": false,
                "reason": "No committed log entries eligible for LanceDB compaction",
            })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

// ------------------------------------------------------------------------------
// Bi-Directional Polyglot MCP <-> OpenAPI 3.1.0 & GraphQL Handlers (Upgrade 3)
// ------------------------------------------------------------------------------

async fn handle_polyglot_openapi_spec(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Query(q): Query<OpenApiSpecQuery>,
) -> (StatusCode, Json<Value>) {
    match state
        .polyglot_bridge
        .to_openapi_31_json_for_scope(q.scope.as_deref())
    {
        Ok(spec) => (StatusCode::OK, Json(spec)),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_polyglot_rest_to_mcp(
    State(state): State<Arc<EnterpriseControlPlane>>,
    AxumPath(tool_name): AxumPath<String>,
    Query(query_params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut hdr_map = HashMap::new();
    for (k, v) in headers.iter() {
        if let Ok(val) = v.to_str() {
            hdr_map.insert(k.as_str().to_lowercase(), val.to_string());
        }
    }

    match state
        .polyglot_bridge
        .rest_to_mcp_jsonrpc_with_headers(&tool_name, &query_params, Some(body), &hdr_map)
        .await
    {
        Ok(resp) => {
            let status = StatusCode::from_u16(resp.status_code).unwrap_or(StatusCode::OK);
            (status, Json(serde_json::to_value(resp).unwrap_or_default()))
        }
        Err(HgbError::Security(msg)) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": msg, "code": "PEP_POLICY_DENIED" })),
        ),
        Err(HgbError::InvalidParameter(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": msg })),
        ),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_polyglot_import_openapi(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(spec_json): Json<Value>,
) -> (StatusCode, Json<Value>) {
    match state.polyglot_bridge.import_openapi_31_as_mcp_tools(&spec_json) {
        Ok(report) => (StatusCode::OK, Json(serde_json::to_value(report).unwrap_or_default())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_polyglot_nl_synthesize(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<PolyglotNlSynthesizeRequest>,
) -> (StatusCode, Json<Value>) {
    match state
        .polyglot_bridge
        .synthesize_polyglot_invocation_top_k(&req.intent, req.top_k.max(1))
    {
        Ok(report) => (StatusCode::OK, Json(serde_json::to_value(report).unwrap_or_default())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_polyglot_graphql_sdl(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> impl IntoResponse {
    let sdl = state.polyglot_bridge.to_graphql_sdl();
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        sdl,
    )
}

async fn handle_polyglot_graphql_execute(
    State(state): State<Arc<EnterpriseControlPlane>>,
    headers: HeaderMap,
    Json(mut req): Json<GraphQlExecutionRequest>,
) -> (StatusCode, Json<Value>) {
    let mut hdr_map = req.headers.take().unwrap_or_default();
    for (k, v) in headers.iter() {
        if let Ok(val) = v.to_str() {
            hdr_map.insert(k.as_str().to_lowercase(), val.to_string());
        }
    }
    req.headers = Some(hdr_map);

    let resp = state.polyglot_bridge.execute_graphql(&req).await;
    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap_or_default()))
}
