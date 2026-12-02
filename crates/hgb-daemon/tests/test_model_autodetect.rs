//! End-to-End Model Autodetection & Frontier Version Catalog Integration Tests

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

use hgb_core::{
    CodexAuthEngine, GeminiProvider, HgbRequest, HgbResponse, OllamaProvider, TokenShredder,
    UniversalCloudFabric,
};
use hgb_daemon::proxy_server::{build_proxy_router, ProxyMetrics, ProxyServerConfig, ProxyState};
use hgb_daemon::server::{DaemonState, HagibisDaemon};
use hgb_nextgen::CockpitState;

#[tokio::test]
async fn test_daemon_model_list_and_status_autodetection() {
    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("hgb_model_test.sock");
    let state = Arc::new(DaemonState::new(sock));

    let resp = HagibisDaemon::handle_request(&state, HgbRequest::ModelList).await;
    let models = match resp {
        HgbResponse::ModelList(list) => list,
        other => panic!("Expected HgbResponse::ModelList, got {:?}", other),
    };

    assert!(
        models.contains(&"in-process-gguf".to_string()),
        "Always includes embedded GGUF runtime: {:?}",
        models
    );

    if OllamaProvider::is_available() {
        let installed_ollama = OllamaProvider::installed_model_names();
        if !installed_ollama.is_empty() {
            assert!(
                models.iter().any(|m| m.starts_with("ollama/")),
                "Expected autodetected ollama/* models when Ollama is running: {:?}",
                models
            );
        }
    }

    if GeminiProvider::is_available() {
        assert!(models.contains(&"gemini-3.8-flash".to_string()));
        assert!(models.contains(&"gemini-3.1-pro-preview".to_string()));
        assert!(models.contains(&"gemini-2.5-flash".to_string()));
    }

    if CodexAuthEngine::is_available() {
        assert!(models.contains(&"gpt-6.2-astra".to_string()));
        assert!(models.contains(&"gpt-6.1-sol".to_string()));
        assert!(models.contains(&"gpt-5.4".to_string()));
    }

    let status_resp = HagibisDaemon::handle_request(&state, HgbRequest::Status).await;
    match status_resp {
        HgbResponse::Status(s) => {
            assert!(!s.active_models.is_empty());
            assert!(s.active_models.contains(&"in-process-gguf".to_string()));
        }
        other => panic!("Expected HgbResponse::Status, got {:?}", other),
    }

    // Verify frontier model switching (restore previous model afterwards)
    let prev_model = hgb_core::load_active_model();
    for target in ["gemini-3.8-flash", "gpt-6.2-astra"] {
        match HagibisDaemon::handle_request(
            &state,
            HgbRequest::ModelSwitch {
                model: target.to_string(),
            },
        )
        .await
        {
            HgbResponse::ModelSwitched { current, .. } => assert_eq!(current, target),
            other => panic!("Expected ModelSwitched for {}, got {:?}", target, other),
        }
    }
    if let Some(prev) = prev_model {
        let _ = hgb_core::persist_active_model(&prev);
    }
}

#[test]
fn test_cockpit_model_catalog_includes_new_frontier_and_local_models() {
    let items = CockpitState::get_available_models();
    let ids: Vec<&str> = items.iter().map(|(id, _)| id.as_str()).collect();

    for expected in [
        "auto",
        "in-process-gguf",
        "gemini-3.8-flash",
        "gemini-3.6-flash",
        "gemini-3.1-pro-preview",
        "gemini-2.5-pro",
        "gpt-6.2-astra",
        "gpt-6.1-sol",
        "gpt-5.6-sol",
        "gpt-5.4",
        "gpt-5.3-codex",
        "o4-mini",
        "o3-pro",
        "claude-opus-5-5",
        "claude-sonnet-5-5",
        "claude-haiku-5-5",
        "claude-fable-5-2",
        "claude-opus-4-7",
        "claude-sonnet-4-6",
        "deepseek-flash",
        "deepseek-v4-pro",
        "grok-4.7",
        "mistral-large-4-0",
        "devstral-latest",
    ] {
        assert!(
            ids.contains(&expected),
            "Cockpit model catalog missing '{}': {:?}",
            expected,
            ids
        );
    }
}

#[tokio::test]
async fn test_proxy_v1_models_exposes_frontier_and_local_catalog() {
    let state = Arc::new(ProxyState {
        config: ProxyServerConfig::default(),
        fabric: UniversalCloudFabric::new(),
        shredder: TokenShredder::default(),
        metrics: Arc::new(ProxyMetrics::new()),
    });
    let app = build_proxy_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/v1/models")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let payload: Value = serde_json::from_slice(&body_bytes).unwrap();
    let data = payload["data"].as_array().unwrap();
    let ids: Vec<&str> = data.iter().filter_map(|m| m["id"].as_str()).collect();

    for expected in [
        "in-process-gguf",
        "gemini-3.8-flash",
        "gpt-6.2-astra",
        "claude-opus-5-5",
        "deepseek-flash",
        "grok-4.7",
        "mistral-large-4-0",
    ] {
        assert!(
            ids.contains(&expected),
            "/v1/models missing '{}': {:?}",
            expected,
            ids
        );
    }
}
