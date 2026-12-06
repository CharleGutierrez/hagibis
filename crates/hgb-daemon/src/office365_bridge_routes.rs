//! Axum HTTP Control-Plane Routes for Hagibis Microsoft Office 365 Integration.

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use hgb_office_bridge::{
    ConflictPolicy, DesktopLaunchRequest, DesktopOpenMode, EditSurface, OfficeApp,
    OfficeDocumentRef, OfficeOtelSpan, OfficeSyncCommand,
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
