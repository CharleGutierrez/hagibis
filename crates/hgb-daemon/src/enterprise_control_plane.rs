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

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use hgb_autopoietic::enterprise_compliance_governor::{
    ComplianceGovernorConfig, EnterpriseComplianceGovernor, OracleAuditLedgerRecord,
    PatchGovernanceSubmission,
};
use hgb_core::error::{HgbError, Result};
use hgb_core::power_platform_bridge::{
    ApprovalCallbackRequest, CircuitBreakerRecordInput, NlWarRoomQueryRequest,
    PowerPlatformConfig, PowerPlatformControlPlane,
};
use hgb_mesh::ebpf_af_xdp_transport::{MicroVmXdpMeshRouter, UmemConfig};
use hgb_npu_router::mojo_accelerator_bridge::{
    global_mojo_accelerator, MojoNpuAcceleratorBridge,
};
use hgb_storage::oracle_autonomous_bridge::{
    synthesize_ast_error_embedding_128, OracleAutonomousBridge, OracleAuditLedgerMirrorRecord,
    OracleMicroVmStateRecord, OracleTelemetryEvent, OrdsBatchTarget, OrdsSyncConfig,
    DEFAULT_LATENCY_SPIKE_THRESHOLD_MS, ORACLE_MIRROR_DB_FILENAME,
};

use crate::firecracker_microvm_runner::FirecrackerMicroVmRunner;

/// Dedicated default HTTP port for Enterprise Power Platform & Oracle APEX REST Control Plane
pub const DEFAULT_ENTERPRISE_CONTROL_PORT: u16 = 8085;

// ==============================================================================
// 1. Unified Enterprise State Container
// ==============================================================================

/// Unified live state powering Power Platform, Oracle APEX, eBPF/XDP Mesh, and Mojo endpoints.
pub struct EnterpriseControlPlane {
    pub workspace_root: PathBuf,
    pub runtime_dir: PathBuf,
    pub power_platform: Arc<PowerPlatformControlPlane>,
    pub oracle_bridge: Arc<OracleAutonomousBridge>,
    pub compliance_governor: Arc<EnterpriseComplianceGovernor>,
    pub xdp_mesh_router: Arc<MicroVmXdpMeshRouter>,
    pub mojo_npu: Arc<MojoNpuAcceleratorBridge>,
    pub firecracker_runner: Option<Arc<FirecrackerMicroVmRunner>>,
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

        Ok(Self {
            workspace_root: ws,
            runtime_dir: rt,
            power_platform,
            oracle_bridge,
            compliance_governor,
            xdp_mesh_router,
            mojo_npu,
            firecracker_runner,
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
        Self {
            workspace_root: workspace_root.as_ref().to_path_buf(),
            runtime_dir: runtime_dir.as_ref().to_path_buf(),
            power_platform,
            oracle_bridge,
            compliance_governor,
            xdp_mesh_router,
            mojo_npu,
            firecracker_runner,
        }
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

// ==============================================================================
// 3. Axum Router & HTTP Handlers
// ==============================================================================

/// Constructs the Axum router mounting all Enterprise Power Platform, Oracle APEX,
/// eBPF/AF_XDP Mesh, and Mojo Neural Compaction endpoints.
pub fn create_enterprise_control_plane_router(enterprise: Arc<EnterpriseControlPlane>) -> Router {
    Router::new()
        // MS Power Platform Control Plane endpoints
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
        // Oracle APEX & 23ai AI Vector Enterprise Governance endpoints
        .route("/api/v1/apex/health", get(handle_apex_health))
        .route("/api/v1/apex/telemetry/ingest", post(handle_apex_telemetry_ingest))
        .route("/api/v1/apex/scale-microvms", post(handle_apex_scale_microvms))
        .route("/api/v1/apex/ast-vectors/search", post(handle_apex_ast_vectors_search))
        .route("/api/v1/apex/compliance/evaluate", post(handle_apex_compliance_evaluate))
        .route("/api/v1/apex/audit-ledger", get(handle_apex_audit_ledger))
        // Kernel-Bypass AF_XDP Mesh & Mojo Tensor Weight Accelerator Status
        .route("/api/v1/mesh/xdp-stats", get(handle_mesh_xdp_stats))
        .route(
            "/api/v1/mojo/weight-tensors/status",
            get(handle_mojo_weight_tensors_status),
        )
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
