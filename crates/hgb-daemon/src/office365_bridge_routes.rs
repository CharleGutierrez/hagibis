//! Axum HTTP Control-Plane Routes for Hagibis Microsoft Office 365 Integration.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use hgb_office_bridge::{
    ConflictPolicy, DesktopLaunchRequest, DesktopOpenMode, EditSurface, OfficeApp,
    OfficeDocumentRef, OfficeOtelSpan, OfficeSyncCommand, OssDocument, OssFormat, OssLoadRequest,
    OssOfficeSoftware,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::enterprise_control_plane::EnterpriseControlPlane;
use crate::enterprise_otel_sink_bridge::OtelSinkEvent;

#[derive(Debug, Clone, Deserialize)]
pub struct OfficeOpenHttpRequest {
    pub document_id: String,
    #[serde(default = "default_word_app")]
    pub app: OfficeApp,
    #[serde(default)]
    pub surface: EditSurface,
    #[serde(default)]
    pub title: String,
    #[serde(default = "default_drive")]
    pub drive_id: String,
    #[serde(default)]
    pub item_id: String,
    #[serde(default)]
    pub web_url: String,
    #[serde(default)]
    pub local_path: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OfficeSaveHttpRequest {
    pub document_id: String,
    #[serde(default = "default_word_app")]
    pub app: OfficeApp,
    #[serde(default)]
    pub surface: EditSurface,
    pub content: String,
    #[serde(default)]
    pub base_etag: String,
    #[serde(default = "default_author")]
    pub author: String,
    #[serde(default)]
    pub conflict_policy: ConflictPolicy,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub item_id: Option<String>,
    #[serde(default)]
    pub drive_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OfficeConflictHttpRequest {
    pub document_id: String,
    #[serde(default = "default_word_app")]
    pub app: OfficeApp,
    pub local_content: String,
    pub remote_content: String,
    #[serde(default)]
    pub policy: ConflictPolicy,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OfficeDesktopLaunchHttpRequest {
    pub document_id: String,
    #[serde(default = "default_word_app")]
    pub app: OfficeApp,
    pub target_uri_or_path: String,
    #[serde(default)]
    pub mode: DesktopOpenMode,
    #[serde(default = "default_true")]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OfficeReplayHttpRequest {
    #[serde(default = "default_batch")]
    pub max_batch: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OssLoadHttpRequest {
    pub document_id: String,
    pub software: OssOfficeSoftware,
    pub filename: String,
    #[serde(default)]
    pub source_format: Option<OssFormat>,
    pub content: String,
    #[serde(default)]
    pub execute_real_subprocess: bool,
    #[serde(default)]
    pub run_wasm_parser: bool,
    #[serde(default)]
    pub metadata: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OssStreamArrowHttpRequest {
    pub document: OssDocument,
    #[serde(default = "default_chunk_rows")]
    pub chunk_rows: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OssExportHttpRequest {
    pub document: OssDocument,
    pub target_format: OssFormat,
}

fn default_chunk_rows() -> usize {
    16
}

fn default_word_app() -> OfficeApp {
    OfficeApp::Word
}
fn default_drive() -> String {
    "me".to_string()
}
fn default_author() -> String {
    "hgbd-user".to_string()
}
fn default_true() -> bool {
    true
}
fn default_batch() -> usize {
    32
}

/// Mounts `/api/v1/office365/*` routes onto the Enterprise Control Plane router.
pub fn office365_routes(enterprise: Arc<EnterpriseControlPlane>) -> Router {
    Router::new()
        .route("/api/v1/office365/status", get(handle_office_status))
        .route("/api/v1/office365/open", post(handle_office_open))
        .route("/api/v1/office365/save", post(handle_office_save))
        .route(
            "/api/v1/office365/resolve-conflict",
            post(handle_office_resolve_conflict),
        )
        .route(
            "/api/v1/office365/desktop-launch",
            post(handle_office_desktop_launch),
        )
        .route("/api/v1/office365/replay", post(handle_office_replay))
        .route("/api/v1/oss-office/catalog", get(handle_oss_catalog))
        .route("/api/v1/oss-office/telemetry", get(handle_oss_telemetry))
        .route("/api/v1/oss-office/load", post(handle_oss_load))
        .route("/api/v1/oss-office/stream-arrow", post(handle_oss_stream_arrow))
        .route("/api/v1/oss-office/export", post(handle_oss_export))
        .with_state(enterprise)
}

async fn forward_office_span_to_otel(state: &EnterpriseControlPlane, span: &OfficeOtelSpan) {
    if let Ok(mgr) = state.cognitive_substrate.ensure_otel_sink_manager().await {
        let cfg = mgr.config();
        let hw = mgr.collect_hardware_telemetry();
        let evt = OtelSinkEvent::office365_sync(
            cfg.tenant_id.clone(),
            cfg.node_id.clone(),
            span.operation.clone(),
            span.document_id.clone(),
            format!("{:?}", span.app).to_ascii_lowercase(),
            format!("{:?}", span.surface).to_ascii_lowercase(),
            span.sync_latency_ms,
            span.conflict_resolved,
            span.queued_offline,
            span.status_ok,
            format!("{:?}", span.circuit_state).to_ascii_uppercase(),
            Some(hw),
        );
        let _ = mgr.record_and_stream_event(evt).await;
    }
}

async fn handle_office_status(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    match state.cognitive_substrate.ensure_office_bridge().await {
        Ok(engine) => (
            StatusCode::OK,
            Json(serde_json::to_value(engine.cockpit_snapshot()).unwrap_or_default()),
        ),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))),
    }
}

async fn handle_office_open(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<OfficeOpenHttpRequest>,
) -> (StatusCode, Json<Value>) {
    let engine = match state.cognitive_substrate.ensure_office_bridge().await {
        Ok(e) => e,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))),
    };
    let title = if req.title.is_empty() {
        format!("{}.docx", req.document_id)
    } else {
        req.title
    };
    let doc_ref = OfficeDocumentRef {
        document_id: req.document_id,
        drive_id: req.drive_id,
        item_id: req.item_id,
        title,
        app: req.app,
        web_url: req.web_url,
        local_path: req.local_path,
        etag: String::new(),
        version: 1,
        last_content: String::new(),
    };
    match engine.open_document(doc_ref, req.surface).await {
        Ok((doc, span)) => {
            forward_office_span_to_otel(&state, &span).await;
            (
                StatusCode::OK,
                Json(json!({ "document": doc, "otel_span": span })),
            )
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_office_save(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<OfficeSaveHttpRequest>,
) -> (StatusCode, Json<Value>) {
    let engine = match state.cognitive_substrate.ensure_office_bridge().await {
        Ok(e) => e,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))),
    };
    let cmd = OfficeSyncCommand {
        document_id: req.document_id,
        app: req.app,
        surface: req.surface,
        content: req.content,
        base_etag: req.base_etag,
        author: req.author,
        conflict_policy: req.conflict_policy,
        tenant_id: "default".to_string(),
        item_id: req.item_id,
        drive_id: req.drive_id,
        title: req.title,
    };
    match engine.save_document(cmd).await {
        Ok((receipt, raft_proposal, span)) => {
            forward_office_span_to_otel(&state, &span).await;
            (
                StatusCode::OK,
                Json(json!({
                    "receipt": receipt,
                    "raft_vector_proposal": raft_proposal,
                    "otel_span": span,
                    "lance_record_count": engine.storage().lance_record_count(),
                    "pending_offline_queue": engine.queue().pending_count(),
                })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_office_resolve_conflict(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<OfficeConflictHttpRequest>,
) -> (StatusCode, Json<Value>) {
    let engine = match state.cognitive_substrate.ensure_office_bridge().await {
        Ok(e) => e,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))),
    };
    match engine
        .resolve_conflict(
            &req.document_id,
            req.app,
            &req.local_content,
            &req.remote_content,
            req.policy,
        )
        .await
    {
        Ok((receipt, raft_proposal, span)) => {
            forward_office_span_to_otel(&state, &span).await;
            (
                StatusCode::OK,
                Json(json!({
                    "receipt": receipt,
                    "raft_vector_proposal": raft_proposal,
                    "otel_span": span,
                })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_office_desktop_launch(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<OfficeDesktopLaunchHttpRequest>,
) -> (StatusCode, Json<Value>) {
    let engine = match state.cognitive_substrate.ensure_office_bridge().await {
        Ok(e) => e,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))),
    };
    let launch_req = DesktopLaunchRequest {
        document_id: req.document_id,
        app: req.app,
        target_uri_or_path: req.target_uri_or_path,
        mode: req.mode,
        dry_run: req.dry_run,
    };
    match engine.launch_desktop(&launch_req) {
        Ok((receipt, span)) => {
            forward_office_span_to_otel(&state, &span).await;
            (
                StatusCode::OK,
                Json(json!({ "receipt": receipt, "otel_span": span })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_office_replay(
    State(state): State<Arc<EnterpriseControlPlane>>,
    body: Option<Json<OfficeReplayHttpRequest>>,
) -> (StatusCode, Json<Value>) {
    let engine = match state.cognitive_substrate.ensure_office_bridge().await {
        Ok(e) => e,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))),
    };
    let max_batch = body.map(|b| b.max_batch).unwrap_or(32);
    match engine.replay_offline_queue(max_batch).await {
        Ok(report) => (
            StatusCode::OK,
            Json(json!({
                "replay_report": report,
                "snapshot": engine.cockpit_snapshot(),
            })),
        ),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn forward_oss_span_to_otel(
    state: &EnterpriseControlPlane,
    doc: &OssDocument,
    operation: &str,
    span: &OfficeOtelSpan,
) {
    if let Ok(mgr) = state.cognitive_substrate.ensure_otel_sink_manager().await {
        let cfg = mgr.config();
        let hw = mgr.collect_hardware_telemetry();
        let evt = OtelSinkEvent::oss_office(
            cfg.tenant_id.clone(),
            cfg.node_id.clone(),
            doc.software.canonical_id(),
            doc.category.as_str(),
            operation,
            doc.document_id.clone(),
            span.sync_latency_ms,
            doc.sandbox_tier.clone(),
            format!("{:?}", span.circuit_state).to_ascii_uppercase(),
            false,
            span.status_ok,
            Some(hw),
        );
        let _ = mgr.record_and_stream_event(evt).await;
    }
}

async fn handle_oss_catalog(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    match state.cognitive_substrate.ensure_office_bridge().await {
        Ok(engine) => (
            StatusCode::OK,
            Json(json!({
                "count": engine.oss_catalog().len(),
                "wit": engine.oss_wit_report(),
                "softwares": engine.oss_catalog(),
            })),
        ),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))),
    }
}

async fn handle_oss_telemetry(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    match state.cognitive_substrate.ensure_office_bridge().await {
        Ok(engine) => (
            StatusCode::OK,
            Json(json!({
                "mojo_pid_accelerated": engine.oss_registry().governor().is_mojo_accelerated(),
                "telemetry": engine.oss_telemetry(),
            })),
        ),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))),
    }
}

async fn handle_oss_load(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<OssLoadHttpRequest>,
) -> (StatusCode, Json<Value>) {
    let engine = match state.cognitive_substrate.ensure_office_bridge().await {
        Ok(e) => e,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))),
    };
    let load_req = OssLoadRequest {
        document_id: req.document_id,
        software: req.software,
        filename: req.filename,
        source_format: req.source_format,
        raw_bytes: req.content.into_bytes(),
        source_url_or_path: None,
        execute_real_subprocess: req.execute_real_subprocess,
        run_wasm_parser: req.run_wasm_parser,
        metadata: req.metadata,
    };
    match engine.load_oss_document(&load_req) {
        Ok((doc, span)) => {
            forward_oss_span_to_otel(&state, &doc, "load", &span).await;
            (
                StatusCode::OK,
                Json(json!({ "document": doc, "otel_span": span })),
            )
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))),
    }
}

async fn handle_oss_stream_arrow(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<OssStreamArrowHttpRequest>,
) -> (StatusCode, Json<Value>) {
    let engine = match state.cognitive_substrate.ensure_office_bridge().await {
        Ok(e) => e,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))),
    };
    match engine.stream_oss_arrow(&req.document, req.chunk_rows) {
        Ok(frames) => (
            StatusCode::OK,
            Json(json!({ "frame_count": frames.len(), "frames": frames })),
        ),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))),
    }
}

async fn handle_oss_export(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<OssExportHttpRequest>,
) -> (StatusCode, Json<Value>) {
    let engine = match state.cognitive_substrate.ensure_office_bridge().await {
        Ok(e) => e,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))),
    };
    match engine.export_oss_document(&req.document, req.target_format) {
        Ok(artifact) => {
            let text_preview = String::from_utf8_lossy(&artifact.bytes).to_string();
            (
                StatusCode::OK,
                Json(json!({ "artifact": artifact, "text_preview": text_preview })),
            )
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))),
    }
}
