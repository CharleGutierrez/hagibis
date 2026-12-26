//! Extracted Cognitive OS HTTP handlers & live runtime integration tests
//! (Phase 2 monolith modularization + Phase 3 end-to-end Cognitive OS wiring).

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;

use crate::visual_ide::{get_checkpoint_mgr, read_host_ram_mb, VisualIdeServer};

impl VisualIdeServer {
    pub(crate) async fn handle_cognitive_status(
        State(state): State<Arc<Self>>,
    ) -> impl IntoResponse {
        let hw = state.dynatune.read_complete_hardware_telemetry();
        let (avail_mb, _total_mb) = read_host_ram_mb();
        let thermal_c = if hw.cpu_pkg_temp_c > 0.0 {
            hw.cpu_pkg_temp_c
        } else {
            45.0
        };
        let effective_avail = if hw.memory_available_mb > 0 {
            hw.memory_available_mb
        } else {
            avail_mb
        };
        let budget_decision = hgb_core::system2_planner::TestTimeComputeBudget::default()
            .scale_for_difficulty(0.5, 0.5, thermal_c, effective_avail);
        let align_snap = state.alignment_gate.status_snapshot(12);
        let runtime_tel = state.cognitive_runtime.runtime_telemetry();
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "suite_manifest_blake3": state.cognitive_eval_suite_hash,
                "alignment": align_snap,
                "runtime": runtime_tel,
                "system2_budget": {
                    "allowed": budget_decision.allowed,
                    "reason": budget_decision.reason,
                    "max_nodes": budget_decision.effective_budget.max_nodes,
                    "max_depth": budget_decision.effective_budget.max_depth,
                    "thermal_c": thermal_c,
                    "avail_ram_mb": effective_avail,
                },
            })),
        )
            .into_response()
    }

    pub(crate) async fn handle_cognitive_runtime(
        State(state): State<Arc<Self>>,
    ) -> impl IntoResponse {
        (
            StatusCode::OK,
            Json(state.cognitive_runtime.runtime_telemetry()),
        )
            .into_response()
    }

    pub(crate) async fn handle_cognitive_kill_switch(
        State(state): State<Arc<Self>>,
        Json(payload): Json<serde_json::Value>,
    ) -> impl IntoResponse {
        let engaged = payload
            .get("engaged")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let reason = payload
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("operator toggled kill switch via cockpit");
        let trigger_rollback = payload
            .get("trigger_rollback")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        state.alignment_gate.set_kill_switch(engaged, reason);
        let (latest_checkpoint, rollback_applied, rollback_error) = if trigger_rollback {
            match get_checkpoint_mgr().lock() {
                Ok(mgr) => {
                    let newest_id = mgr
                        .get_checkpoints()
                        .last()
                        .map(|c| c.checkpoint_id.clone());
                    if engaged {
                        match mgr.rollback_latest_files() {
                            Ok(rep) => (Some(rep.checkpoint_id), true, None),
                            Err(e) => (newest_id, false, Some(e.to_string())),
                        }
                    } else {
                        (newest_id, false, None)
                    }
                }
                Err(e) => (
                    None,
                    false,
                    Some(format!("Checkpoint manager lock poisoned: {}", e)),
                ),
            }
        } else {
            (None, false, None)
        };
        let snap = state.alignment_gate.status_snapshot(8);
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "kill_switch_engaged": snap.kill_switch_engaged,
                "chain_valid": snap.chain_valid,
                "latest_audit_hash": snap.latest_audit_hash,
                "rollback_checkpoint_available": latest_checkpoint,
                "rollback_applied": rollback_applied,
                "rollback_error": rollback_error,
            })),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[tokio::test]
    async fn test_cognitive_runtime_endpoint_and_kill_switch_locks_chat() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let server = VisualIdeServer::new(0, tmp.path().to_path_buf())
            .with_auth_token(Some("cog-rt-token".to_string()));
        server
            .cognitive_runtime
            .record_turn_outcome("test goal", "coding", "edit_fn", true, None, 42)
            .unwrap();

        let app = Arc::new(server).router();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        let rt_resp = client
            .get(format!("{base}/api/cognitive/runtime"))
            .header("Authorization", "Bearer cog-rt-token")
            .send()
            .await
            .unwrap();
        assert_eq!(rt_resp.status(), StatusCode::OK);
        let rt_json: serde_json::Value = rt_resp.json().await.unwrap();
        assert!(rt_json["turns_recorded"].as_u64().unwrap() >= 1);
        assert!(rt_json["world_model"]["episodic_count"].as_u64().unwrap() >= 1);
        assert_eq!(rt_json["alignment"]["chain_valid"], true);

        // Engage kill switch -> /api/chat must reject with 423 LOCKED
        let ks_resp = client
            .post(format!("{base}/api/cognitive/kill_switch"))
            .header("Authorization", "Bearer cog-rt-token")
            .json(&serde_json::json!({ "engaged": true, "reason": "phase3 lock test" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ks_resp.status(), StatusCode::OK);

        let chat_resp = client
            .post(format!("{base}/api/chat"))
            .header("Authorization", "Bearer cog-rt-token")
            .json(&serde_json::json!({ "prompt": "hello" }))
            .send()
            .await
            .unwrap();
        assert_eq!(chat_resp.status(), StatusCode::LOCKED);

        task.abort();
    }
}
