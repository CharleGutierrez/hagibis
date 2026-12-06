//! Integration & unit tests for `hgb-office-bridge`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use hgb_office_bridge::graph_client::OfficeGraphConfig;
use hgb_office_bridge::protocol_handler::{build_office_protocol_uri, parse_office_protocol_uri};
use hgb_office_bridge::{
    validate_office_wit_contract, CircuitBreakerState, ConflictPolicy, DesktopLaunchRequest,
    DesktopOpenMode, EditSurface, OfficeApp, OfficeBridgeEngine, OfficeDocumentRef,
    OfficeSyncCommand,
};
use serde_json::{json, Value};
use tempfile::TempDir;

#[derive(Clone, Default)]
struct MockGraphItem {
    id: String,
    name: String,
    etag: String,
    version: u64,
    content: String,
}

#[derive(Clone, Default)]
struct MockGraphState {
    items: Arc<Mutex<HashMap<String, MockGraphItem>>>,
    force_503: Arc<Mutex<bool>>,
}

async fn mock_get_item(
    State(st): State<MockGraphState>,
    Path(item_id): Path<String>,
) -> (StatusCode, Json<Value>) {
    if *st.force_503.lock().unwrap() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "injected outage" })));
    }
    let items = st.items.lock().unwrap();
    match items.get(&item_id) {
        Some(item) => (
            StatusCode::OK,
            Json(json!({
                "id": item.id,
                "name": item.name,
                "eTag": item.etag,
                "version": item.version,
                "webUrl": format!("https://tenant.sharepoint.com/sites/eng/{}", item.name),
                "content": item.content,
            })),
        ),
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))),
    }
}

async fn mock_get_content(
    State(st): State<MockGraphState>,
    Path(item_id): Path<String>,
) -> (StatusCode, String) {
    let items = st.items.lock().unwrap();
    match items.get(&item_id) {
        Some(item) => (StatusCode::OK, item.content.clone()),
        None => (StatusCode::NOT_FOUND, String::new()),
    }
}

async fn mock_put_content(
    State(st): State<MockGraphState>,
    Path(item_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, HeaderMap, Json<Value>) {
    let mut out_headers = HeaderMap::new();
    if *st.force_503.lock().unwrap() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            out_headers,
            Json(json!({ "error": "injected dropout" })),
        );
    }

    let if_match = headers
        .get("if-match")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let mut items = st.items.lock().unwrap();
    let entry = items.entry(item_id.clone()).or_insert_with(|| MockGraphItem {
        id: item_id.clone(),
        name: format!("{}.docx", item_id),
        etag: "\"v0\"".to_string(),
        version: 0,
        content: String::new(),
    });

    if !if_match.is_empty() && if_match != entry.etag {
        out_headers.insert("etag", entry.etag.parse().unwrap());
        return (
            StatusCode::PRECONDITION_FAILED,
            out_headers,
            Json(json!({ "error": "eTag mismatch" })),
        );
    }

    entry.version += 1;
    entry.etag = format!("\"v{}\"", entry.version);
    entry.content = String::from_utf8_lossy(&body).to_string();
    out_headers.insert("etag", entry.etag.parse().unwrap());

    (
        StatusCode::OK,
        out_headers,
        Json(json!({
            "id": entry.id,
            "eTag": entry.etag,
            "version": entry.version,
            "webUrl": format!("https://tenant.sharepoint.com/sites/eng/{}", entry.name),
        })),
    )
}

async fn spawn_mock_graph_server() -> (String, MockGraphState) {
    let state = MockGraphState::default();
    state.items.lock().unwrap().insert(
        "doc-arch-01".to_string(),
        MockGraphItem {
            id: "doc-arch-01".to_string(),
            name: "HagibisArchitecture.docx".to_string(),
            etag: "\"v1\"".to_string(),
            version: 1,
            content: "# Hagibis Office 365 Spec\nBaseline invariant section".to_string(),
        },
    );

    let router = Router::new()
        .route("/v1.0/me/drive/items/:item_id", get(mock_get_item))
        .route(
            "/v1.0/me/drive/items/:item_id/content",
            get(mock_get_content).put(mock_put_content),
        )
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{}/v1.0", addr), state)
}

#[test]
fn test_wit_contract_and_desktop_protocol_uris() {
    let wit = validate_office_wit_contract().expect("WIT schema must validate cleanly");
    assert_eq!(wit.package_name, "hagibis:office365@0.2.0");
    assert!(wit.interfaces.contains(&"office-graph-client".to_string()));
    assert!(wit.interfaces.contains(&"desktop-launcher".to_string()));
    assert!(wit.interfaces.contains(&"resilience-queue".to_string()));
    assert!(wit.interfaces.contains(&"office-telemetry".to_string()));

    let word_uri = build_office_protocol_uri(
        OfficeApp::Word,
        "https://tenant.sharepoint.com/sites/eng/My Spec.docx",
        DesktopOpenMode::EditOfe,
    )
    .unwrap();
    assert_eq!(
        word_uri,
        "ms-word:ofe|u|https://tenant.sharepoint.com/sites/eng/My%20Spec.docx"
    );

    let excel_uri = build_office_protocol_uri(
        OfficeApp::Excel,
        "/tmp/metrics_budget.xlsx",
        DesktopOpenMode::EditOfe,
    )
    .unwrap();
    assert_eq!(excel_uri, "ms-excel:ofe|u|file:///tmp/metrics_budget.xlsx");

    let (app, mode, decoded) = parse_office_protocol_uri(&word_uri).unwrap();
    assert_eq!(app, OfficeApp::Word);
    assert_eq!(mode, DesktopOpenMode::EditOfe);
    assert!(decoded.contains("SharePoint") || decoded.contains("sharepoint"));

    assert!(build_office_protocol_uri(
        OfficeApp::PowerPoint,
        "/tmp/../etc/passwd",
        DesktopOpenMode::ViewOfv
    )
    .is_err());
}

#[tokio::test]
async fn test_graph_handshake_conflict_resolution_offline_replay_and_lancedb_sync() {
    let tmp = TempDir::new().unwrap();
    let (graph_base_url, mock_state) = spawn_mock_graph_server().await;

    let cfg = OfficeGraphConfig {
        graph_base_url,
        drive_id: "me".to_string(),
        bearer_token: Some("test-graph-jwt".to_string()),
        request_timeout_ms: 2_000,
        force_offline: false,
        use_in_memory_fallback_when_unconfigured: false,
    };
    let engine = OfficeBridgeEngine::open(tmp.path(), cfg).expect("init OfficeBridgeEngine");

    // 1. Live HTTP Graph open handshake + OTel traceparent verification
    let (opened, open_span) = engine
        .open_document(
            OfficeDocumentRef {
                document_id: "doc-arch-01".to_string(),
                drive_id: "me".to_string(),
                item_id: "doc-arch-01".to_string(),
                title: "HagibisArchitecture.docx".to_string(),
                app: OfficeApp::Word,
                web_url: String::new(),
                local_path: String::new(),
                etag: String::new(),
                version: 0,
                last_content: String::new(),
            },
            EditSurface::WebOfficeJs,
        )
        .await
        .expect("open handshake succeeds");
    assert_eq!(opened.etag, "\"v1\"");
    assert!(open_span.traceparent.starts_with("00-"));
    assert_eq!(open_span.operation, "document_open");

    // 2. Clean save -> LanceDB indexing + incremental diff snapshot
    let (save_receipt, raft_prop, save_span) = engine
        .save_document(OfficeSyncCommand {
            document_id: "doc-arch-01".to_string(),
            app: OfficeApp::Word,
            surface: EditSurface::WebOfficeJs,
            content: "# Hagibis Office 365 Spec\nBaseline invariant section\nAdded OTel telemetry hook".to_string(),
            base_etag: "\"v1\"".to_string(),
            author: "lead-engineer".to_string(),
            conflict_policy: ConflictPolicy::AutoMergeSections,
            tenant_id: "default".to_string(),
            item_id: Some("doc-arch-01".to_string()),
            drive_id: Some("me".to_string()),
            title: Some("HagibisArchitecture.docx".to_string()),
        })
        .await
        .expect("save commit succeeds");
    assert_eq!(save_receipt.new_etag, "\"v2\"");
    assert!(!save_receipt.queued_offline);
    assert!(!save_receipt.conflict_detected);
    assert!(save_span.status_ok);
    assert_eq!(raft_prop["partition"], "office365_docs");
    assert_eq!(engine.storage().lance_record_count(), 1);

    let hits = engine
        .storage()
        .search_snapshots("OTel telemetry hook", 2)
        .expect("LanceDB semantic search succeeds");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, save_receipt.snapshot_id);

    // 3. Stale ETag triggers HTTP 412 -> AutoMergeSections -> automatic retry succeeds
    let (conflict_receipt, _, conflict_span) = engine
        .save_document(OfficeSyncCommand {
            document_id: "doc-arch-01".to_string(),
            app: OfficeApp::Word,
            surface: EditSurface::WebOfficeJs,
            content: "Offline coauthor clause line".to_string(),
            base_etag: "\"v1\"".to_string(),
            author: "coauthor".to_string(),
            conflict_policy: ConflictPolicy::AutoMergeSections,
            tenant_id: "default".to_string(),
            item_id: Some("doc-arch-01".to_string()),
            drive_id: Some("me".to_string()),
            title: Some("HagibisArchitecture.docx".to_string()),
        })
        .await
        .expect("412 conflict auto-merges cleanly");
    assert!(conflict_receipt.conflict_detected);
    assert_eq!(conflict_receipt.conflict_resolution, "auto_merged_sections");
    assert!(conflict_receipt.resolved_content.contains("Added OTel telemetry hook"));
    assert!(conflict_receipt.resolved_content.contains("Offline coauthor clause line"));
    assert!(conflict_span.conflict_resolved);

    // 4. Desktop dry-run launch produces valid `ms-word:ofe|u|...` URI & OTel span
    let (launch_receipt, launch_span) = engine
        .launch_desktop(&DesktopLaunchRequest {
            document_id: "doc-arch-01".to_string(),
            app: OfficeApp::Word,
            target_uri_or_path: "https://tenant.sharepoint.com/sites/eng/HagibisArchitecture.docx".to_string(),
            mode: DesktopOpenMode::EditOfe,
            dry_run: true,
        })
        .expect("desktop protocol launch dry-run succeeds");
    assert!(launch_receipt.protocol_uri.starts_with("ms-word:ofe|u|https://"));
    assert_eq!(launch_span.operation, "desktop_handoff");

    // 5. Inject 503 network outage (3 consecutive failures trip circuit breaker & spool into SQLite+SHM)
    *mock_state.force_503.lock().unwrap() = true;
    for idx in 1..=3 {
        let (queued_receipt, _, q_span) = engine
            .save_document(OfficeSyncCommand {
                document_id: "doc-arch-01".to_string(),
                app: OfficeApp::Word,
                surface: EditSurface::WebOfficeJs,
                content: format!("Queued edit #{}", idx),
                base_etag: String::new(),
                author: "road-warrior".to_string(),
                conflict_policy: ConflictPolicy::PreferLatest,
                tenant_id: "default".to_string(),
                item_id: Some("doc-arch-01".to_string()),
                drive_id: Some("me".to_string()),
                title: Some("HagibisArchitecture.docx".to_string()),
            })
            .await
            .expect("network dropout degrades gracefully to offline queue");
        assert!(queued_receipt.queued_offline);
        assert!(q_span.queued_offline);
    }
    assert_eq!(engine.queue().pending_count(), 3);
    assert_eq!(engine.telemetry().stats().circuit_state, CircuitBreakerState::Open);

    // 6. Restore network -> drain replay queue -> circuit breaker recovers Open -> HalfOpen -> Closed
    *mock_state.force_503.lock().unwrap() = false;
    let replay = engine.replay_offline_queue(10).await.expect("replay succeeds");
    assert_eq!(replay.replayed_count, 3);
    assert_eq!(replay.failed_count, 0);
    assert_eq!(replay.remaining_depth, 0);
    assert_eq!(engine.telemetry().stats().circuit_state, CircuitBreakerState::Closed);

    let snap = engine.cockpit_snapshot();
    assert!(snap.wit_validated);
    assert!(snap.connected);
    assert_eq!(snap.pending_offline_queue, 0);
    assert_eq!(snap.total_desktop_launches, 1);
    assert!(snap.total_replayed >= 3);
}
