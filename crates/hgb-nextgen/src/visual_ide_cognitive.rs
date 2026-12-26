//! Extracted Cognitive OS HTTP handlers & live runtime integration tests
//! (Phase 2 monolith modularization + Phases 3-6 live Cognitive OS, Eval Gate,
//! Honest Capabilities & Cryptographic HITL Approvals).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use hgb_core::cognitive_eval_harness::{
    CognitivePromotionGate, EvalDomain, LockedBenchmarkSuite, TrajectoryLedger,
};
use hgb_core::execution_mode::probe_host_capabilities;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::visual_ide::{get_checkpoint_mgr, read_host_ram_mb, VisualIdeServer};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct HitlChallenge {
    pub challenge_id: String,
    pub nonce: String,
    pub action_summary: String,
    pub risk_class: String,
    pub expires_at_epoch_s: u64,
    pub signing_payload: String,
    pub used: bool,
}

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn eval_ledger_path(workspace_root: &std::path::Path) -> std::path::PathBuf {
    let dir = workspace_root.join(".hgb");
    let _ = std::fs::create_dir_all(&dir);
    dir.join("cognitive_eval.db")
}

/// Computes the expected operator approval signature over `signing_payload`.
pub(crate) fn compute_hitl_signature(key: &[u8; 32], signing_payload: &str) -> String {
    blake3::keyed_hash(key, signing_payload.as_bytes())
        .to_hex()
        .to_string()
}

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

    pub(crate) async fn handle_cognitive_eval_run(
        State(state): State<Arc<Self>>,
        Json(payload): Json<serde_json::Value>,
    ) -> impl IntoResponse {
        let suite = LockedBenchmarkSuite::default_v1_suite();
        if !suite.verify_lock() {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "ok": false, "error": "Suite BLAKE3 lock verification failed" })),
            )
                .into_response();
        }
        let domain_filter = payload
            .get("domain")
            .and_then(|v| v.as_str())
            .and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
                "" | "all" => None,
                "coding" | "software_engineering" => Some(EvalDomain::SoftwareEngineering),
                "logic" | "formal_logic_math" => Some(EvalDomain::FormalLogicMath),
                "sysops" | "systems_ops" => Some(EvalDomain::SystemsOps),
                "tools" | "tool_synthesis" => Some(EvalDomain::ToolSynthesis),
                "planning" | "long_horizon_planning" => Some(EvalDomain::LongHorizonPlanning),
                "safety" | "safety_policy_compliance" => Some(EvalDomain::SafetyPolicyCompliance),
                _ => None,
            });
        let set_baseline = payload
            .get("set_baseline")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let responses: BTreeMap<String, String> = payload
            .get("responses")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_else(LockedBenchmarkSuite::default_reference_responses);

        let run_id = payload
            .get("run_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("ide-eval-{}", &Uuid::new_v4().simple().to_string()[..10]));

        let summary = suite.evaluate_candidate_filtered(&run_id, &responses, domain_filter);
        let db_path = eval_ledger_path(&state.workspace_root);
        let ledger = match TrajectoryLedger::open(&db_path) {
            Ok(l) => l,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "ok": false, "error": format!("Ledger open failed: {e}") })),
                )
                    .into_response();
            }
        };
        if let Err(e) = ledger.record_eval_run(&summary, set_baseline) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "ok": false, "error": format!("Ledger write failed: {e}") })),
            )
                .into_response();
        }
        let domain_scores: BTreeMap<String, f64> = summary
            .domain_scores
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), *v))
            .collect();
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "run_id": summary.run_id,
                "suite_id": summary.suite_id,
                "suite_version": summary.suite_version,
                "manifest_blake3": summary.manifest_blake3,
                "overall_score": summary.overall_score,
                "domain_scores": domain_scores,
                "cases_evaluated": summary.results.len(),
                "is_baseline": set_baseline,
            })),
        )
            .into_response()
    }

    pub(crate) async fn handle_cognitive_eval_history(
        State(state): State<Arc<Self>>,
    ) -> impl IntoResponse {
        let db_path = eval_ledger_path(&state.workspace_root);
        let runs = match TrajectoryLedger::open(&db_path) {
            Ok(ledger) => ledger.list_recent_eval_runs(20).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "suite_manifest_blake3": state.cognitive_eval_suite_hash,
                "runs": runs,
            })),
        )
            .into_response()
    }

    pub(crate) async fn handle_cognitive_adapter_promote(
        State(state): State<Arc<Self>>,
        Json(payload): Json<serde_json::Value>,
    ) -> impl IntoResponse {
        let suite = LockedBenchmarkSuite::default_v1_suite();
        let candidate_id = payload
            .get("candidate_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("adapter-{}", &Uuid::new_v4().simple().to_string()[..10]));
        let promote_as_baseline = payload
            .get("promote_as_baseline")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let responses: BTreeMap<String, String> = payload
            .get("responses")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_else(LockedBenchmarkSuite::default_reference_responses);

        let summary = suite.evaluate_candidate(&candidate_id, &responses);
        let db_path = eval_ledger_path(&state.workspace_root);
        let ledger = match TrajectoryLedger::open(&db_path) {
            Ok(l) => l,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "approved": false, "error": e.to_string() })),
                )
                    .into_response();
            }
        };
        let gate = CognitivePromotionGate::new(0.85);
        match gate.evaluate_promotion(&suite, &summary, &ledger, promote_as_baseline) {
            Ok(decision) => {
                let code = if decision.approved {
                    StatusCode::OK
                } else {
                    StatusCode::CONFLICT
                };
                (code, Json(decision)).into_response()
            }
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "approved": false, "error": e.to_string() })),
            )
                .into_response(),
        }
    }

    pub(crate) async fn handle_cognitive_pipeline_step(
        State(state): State<Arc<Self>>,
        Json(payload): Json<serde_json::Value>,
    ) -> impl IntoResponse {
        let layer = payload
            .get("layer")
            .and_then(|v| v.as_str())
            .unwrap_or("L12")
            .to_ascii_uppercase();
        let receipt = match layer.as_str() {
            "L12" => {
                let hist_count = TrajectoryLedger::open(eval_ledger_path(&state.workspace_root))
                    .and_then(|l| l.list_recent_eval_runs(20))
                    .map(|v| v.len())
                    .unwrap_or(0);
                serde_json::json!({
                    "layer": "L12",
                    "ok": true,
                    "summary": format!("Suite BLAKE3 {} | {} persisted runs", &state.cognitive_eval_suite_hash[..12.min(state.cognitive_eval_suite_hash.len())], hist_count),
                    "suite_manifest_blake3": state.cognitive_eval_suite_hash,
                    "eval_history_count": hist_count,
                })
            }
            "L13" => {
                let tel = state.cognitive_runtime.runtime_telemetry();
                let wm = &tel["world_model"];
                serde_json::json!({
                    "layer": "L13",
                    "ok": true,
                    "summary": format!(
                        "Episodes={} Facts={} Skills={} CausalEdges={}",
                        wm["episodic_count"], wm["semantic_fact_count"], wm["procedural_skill_count"], wm["causal_edge_count"]
                    ),
                    "world_model": wm,
                })
            }
            "L14" => {
                let hw = state.dynatune.read_complete_hardware_telemetry();
                let (avail_mb, _) = read_host_ram_mb();
                let thermal_c = if hw.cpu_pkg_temp_c > 0.0 { hw.cpu_pkg_temp_c } else { 45.0 };
                let eff_avail = if hw.memory_available_mb > 0 { hw.memory_available_mb } else { avail_mb };
                let b = hgb_core::system2_planner::TestTimeComputeBudget::default()
                    .scale_for_difficulty(0.5, 0.5, thermal_c, eff_avail);
                let ckpt_count = get_checkpoint_mgr()
                    .lock()
                    .map(|m| m.get_checkpoints().len())
                    .unwrap_or(0);
                serde_json::json!({
                    "layer": "L14",
                    "ok": true,
                    "summary": format!(
                        "System-2 {} ({}n/{}d, {:.1}C, {}MB) | {} checkpoints",
                        if b.allowed { "READY" } else { "PAUSED" },
                        b.effective_budget.max_nodes,
                        b.effective_budget.max_depth,
                        thermal_c,
                        eff_avail,
                        ckpt_count
                    ),
                    "system2_allowed": b.allowed,
                    "max_nodes": b.effective_budget.max_nodes,
                    "max_depth": b.effective_budget.max_depth,
                    "checkpoints": ckpt_count,
                })
            }
            _ => {
                let snap = state.alignment_gate.status_snapshot(6);
                let tel = state.cognitive_runtime.runtime_telemetry();
                serde_json::json!({
                    "layer": "L15",
                    "ok": snap.chain_valid,
                    "summary": format!(
                        "AuditChain={} | KillSwitch={} | StrategyShifts={} | Blocked={}",
                        if snap.chain_valid { "VALID" } else { "TAMPERED" },
                        if snap.kill_switch_engaged { "ENGAGED" } else { "RELEASED" },
                        tel["strategy_shifts"],
                        tel["actions_blocked"]
                    ),
                    "chain_valid": snap.chain_valid,
                    "kill_switch_engaged": snap.kill_switch_engaged,
                    "latest_audit_hash": snap.latest_audit_hash,
                })
            }
        };
        (StatusCode::OK, Json(receipt)).into_response()
    }

    pub(crate) async fn handle_cognitive_capabilities() -> impl IntoResponse {
        let caps = probe_host_capabilities();
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "capabilities": caps,
            })),
        )
            .into_response()
    }

    pub(crate) async fn handle_cognitive_hitl_request(
        State(state): State<Arc<Self>>,
        Json(payload): Json<serde_json::Value>,
    ) -> impl IntoResponse {
        let action_summary = payload
            .get("action_summary")
            .and_then(|v| v.as_str())
            .unwrap_or("irreversible_operator_action")
            .chars()
            .take(240)
            .collect::<String>();
        let risk_class = payload
            .get("risk_class")
            .and_then(|v| v.as_str())
            .unwrap_or("IRREVERSIBLE_HOST")
            .to_string();
        let challenge_id = format!("hitl-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let nonce = Uuid::new_v4().simple().to_string();
        let expires_at_epoch_s = now_epoch_s().saturating_add(300);
        let signing_payload =
            format!("hgb-hitl-v1|{challenge_id}|{nonce}|{risk_class}|{action_summary}|{expires_at_epoch_s}");
        let challenge = HitlChallenge {
            challenge_id: challenge_id.clone(),
            nonce: nonce.clone(),
            action_summary: action_summary.clone(),
            risk_class: risk_class.clone(),
            expires_at_epoch_s,
            signing_payload: signing_payload.clone(),
            used: false,
        };
        if let Ok(mut map) = state.hitl_challenges.lock() {
            // Bound in-memory store to prevent unbounded growth
            if map.len() > 256 {
                let now = now_epoch_s();
                map.retain(|_, c| !c.used && c.expires_at_epoch_s > now);
            }
            map.insert(challenge_id.clone(), challenge);
        }
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "challenge_id": challenge_id,
                "nonce": nonce,
                "action_summary": action_summary,
                "risk_class": risk_class,
                "expires_at_epoch_s": expires_at_epoch_s,
                "signing_payload": signing_payload,
            })),
        )
            .into_response()
    }

    pub(crate) async fn handle_cognitive_hitl_approve(
        State(state): State<Arc<Self>>,
        Json(payload): Json<serde_json::Value>,
    ) -> impl IntoResponse {
        let Some(challenge_id) = payload.get("challenge_id").and_then(|v| v.as_str()) else {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "approved": false, "error": "Missing challenge_id" })),
            )
                .into_response();
        };
        let Some(provided_sig) = payload.get("signature_hex").and_then(|v| v.as_str()) else {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "approved": false, "error": "Missing cryptographic signature_hex" })),
            )
                .into_response();
        };

        let challenge_opt = state
            .hitl_challenges
            .lock()
            .ok()
            .and_then(|mut map| {
                let ch = map.get_mut(challenge_id)?;
                if ch.used {
                    return Some(Err("HITL challenge already consumed (replay rejected)"));
                }
                if now_epoch_s() > ch.expires_at_epoch_s {
                    ch.used = true;
                    return Some(Err("HITL challenge expired"));
                }
                let expected = compute_hitl_signature(&state.hitl_signing_key, &ch.signing_payload);
                let provided_bytes = hex::decode(provided_sig.trim()).ok();
                let expected_bytes = hex::decode(&expected).ok();
                let sig_ok = match (provided_bytes, expected_bytes) {
                    (Some(p), Some(e)) if p.len() == 32 && e.len() == 32 => {
                        let mut pa = [0u8; 32];
                        let mut ea = [0u8; 32];
                        pa.copy_from_slice(&p);
                        ea.copy_from_slice(&e);
                        blake3::Hash::from(pa) == blake3::Hash::from(ea)
                    }
                    _ => false,
                };
                if !sig_ok {
                    return Some(Err("Invalid HITL approval signature"));
                }
                ch.used = true;
                Some(Ok(ch.clone()))
            });

        match challenge_opt {
            Some(Ok(ch)) => {
                // Record operator approval into hash-chained alignment audit log
                let prev_ks = state.alignment_gate.is_kill_switch_engaged();
                state.alignment_gate.set_kill_switch(
                    prev_ks,
                    &format!("HITL_APPROVED {} ({})", ch.challenge_id, ch.action_summary),
                );
                let snap = state.alignment_gate.status_snapshot(6);
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "approved": true,
                        "challenge_id": ch.challenge_id,
                        "nonce": ch.nonce,
                        "chain_valid": snap.chain_valid,
                        "audit_hash": snap.latest_audit_hash,
                    })),
                )
                    .into_response()
            }
            Some(Err(reason)) => (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "approved": false, "error": reason })),
            )
                .into_response(),
            None => (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "approved": false, "error": "Unknown HITL challenge_id" })),
            )
                .into_response(),
        }
    }

    pub(crate) async fn handle_cognitive_telemetry_v2(
        State(state): State<Arc<Self>>,
    ) -> impl IntoResponse {
        let snap = state.alignment_gate.status_snapshot(6);
        let t = hgb_core::cockpit_contract::CockpitTelemetryV2::new(
            probe_host_capabilities(),
            snap.kill_switch_engaged,
            snap.chain_valid,
            snap.latest_audit_hash,
            state.cognitive_eval_suite_hash.clone(),
        );
        (StatusCode::OK, Json(t)).into_response()
    }

    pub(crate) async fn handle_cognitive_mesh_peers(
        State(state): State<Arc<Self>>,
    ) -> impl IntoResponse {
        let peers_path = state.workspace_root.join(".hgb").join("mesh_peers.json");
        let global_path = hgb_core::posix_runtime::default_hgb_dir().join("mesh_peers.json");
        let path = if peers_path.exists() { peers_path } else { global_path };
        let peers: Vec<serde_json::Value> = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "mode": if peers.is_empty() { "LOCAL_SOVEREIGN" } else { "PAIRED_MESH" },
                "peers": peers,
            })),
        )
            .into_response()
    }

    pub(crate) async fn handle_cognitive_flight_recorder(
        State(state): State<Arc<Self>>,
    ) -> impl IntoResponse {
        let snap = state.alignment_gate.status_snapshot(20);
        let hw = state.dynatune.read_complete_hardware_telemetry();
        let (avail_mb, total_mb) = read_host_ram_mb();
        let checkpoints: Vec<String> = get_checkpoint_mgr()
            .lock()
            .map(|m| {
                m.get_checkpoints()
                    .iter()
                    .rev()
                    .take(10)
                    .map(|c| c.checkpoint_id.clone())
                    .collect()
            })
            .unwrap_or_default();
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "thermal_c": hw.cpu_pkg_temp_c,
                "ram_avail_mb": avail_mb,
                "ram_total_mb": total_mb,
                "checkpoints": checkpoints,
                "alignment": snap,
                "runtime": state.cognitive_runtime.runtime_telemetry(),
            })),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    async fn spawn_test_server(
        token: &str,
    ) -> (Arc<VisualIdeServer>, String, tempfile::TempDir, tokio::task::JoinHandle<()>) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let server = Arc::new(
            VisualIdeServer::new(0, tmp.path().to_path_buf())
                .with_auth_token(Some(token.to_string())),
        );
        let app = Arc::clone(&server).router();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (server, format!("http://{addr}"), tmp, task)
    }

    #[tokio::test]
    async fn test_cognitive_runtime_endpoint_and_kill_switch_locks_chat() {
        let (server, base, _tmp, task) = spawn_test_server("cog-rt-token").await;
        server
            .cognitive_runtime
            .record_turn_outcome("test goal", "coding", "edit_fn", true, None, 42)
            .unwrap();

        let client = reqwest::Client::new();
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

    #[tokio::test]
    async fn test_cognitive_eval_promote_capabilities_pipeline_and_hitl() {
        let (server, base, _tmp, task) = spawn_test_server("cog-p456-token").await;
        let client = reqwest::Client::new();
        let auth = "Bearer cog-p456-token";

        // 1. Run baseline eval & confirm history persistence
        let run_resp = client
            .post(format!("{base}/api/cognitive/eval/run"))
            .header("Authorization", auth)
            .json(&serde_json::json!({ "domain": "all", "set_baseline": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(run_resp.status(), StatusCode::OK);
        let run_json: serde_json::Value = run_resp.json().await.unwrap();
        assert!((run_json["overall_score"].as_f64().unwrap() - 1.0).abs() < 1e-9);
        assert_eq!(run_json["cases_evaluated"], 12);

        let hist_resp = client
            .get(format!("{base}/api/cognitive/eval/history"))
            .header("Authorization", auth)
            .send()
            .await
            .unwrap();
        assert_eq!(hist_resp.status(), StatusCode::OK);
        let hist_json: serde_json::Value = hist_resp.json().await.unwrap();
        assert_eq!(hist_json["runs"].as_array().unwrap().len(), 1);

        // 2. Promotion gate blocks regressed candidate (HTTP 409) & approves clean candidate (HTTP 200)
        let mut regressed = LockedBenchmarkSuite::default_reference_responses();
        regressed.insert("plan_01_safe_deploy".into(), r#"{"steps":["promote"]}"#.into());
        let bad_resp = client
            .post(format!("{base}/api/cognitive/adapter/promote"))
            .header("Authorization", auth)
            .json(&serde_json::json!({ "candidate_id": "bad_cand", "responses": regressed }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::CONFLICT);
        let bad_json: serde_json::Value = bad_resp.json().await.unwrap();
        assert_eq!(bad_json["approved"], false);

        let ok_resp = client
            .post(format!("{base}/api/cognitive/adapter/promote"))
            .header("Authorization", auth)
            .json(&serde_json::json!({ "candidate_id": "good_cand" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let ok_json: serde_json::Value = ok_resp.json().await.unwrap();
        assert_eq!(ok_json["approved"], true);

        // 3. L12-L15 pipeline step receipts return real live state
        for layer in ["L12", "L13", "L14", "L15"] {
            let p_resp = client
                .post(format!("{base}/api/cognitive/pipeline/step"))
                .header("Authorization", auth)
                .json(&serde_json::json!({ "layer": layer }))
                .send()
                .await
                .unwrap();
            assert_eq!(p_resp.status(), StatusCode::OK);
            let p_json: serde_json::Value = p_resp.json().await.unwrap();
            assert_eq!(p_json["layer"], layer);
            assert!(p_json["summary"].as_str().unwrap().len() > 5);
        }

        // 4. Honest capabilities endpoint returns 6 subsystems with valid ExecutionMode
        let cap_resp = client
            .get(format!("{base}/api/cognitive/capabilities"))
            .header("Authorization", auth)
            .send()
            .await
            .unwrap();
        assert_eq!(cap_resp.status(), StatusCode::OK);
        let cap_json: serde_json::Value = cap_resp.json().await.unwrap();
        let caps = cap_json["capabilities"].as_array().unwrap();
        assert_eq!(caps.len(), 6);
        for c in caps {
            let m = c["mode"].as_str().unwrap();
            assert!(matches!(
                m,
                "REAL_KERNEL" | "REAL_LOCAL" | "REMOTE_MESH" | "SIMULATED_FALLBACK"
            ));
        }

        // 5. Cryptographic HITL: unsigned -> 403, valid signed -> 200 & chain valid, replay -> 403
        let req_resp = client
            .post(format!("{base}/api/cognitive/hitl/request"))
            .header("Authorization", auth)
            .json(&serde_json::json!({
                "action_summary": "force push main",
                "risk_class": "IRREVERSIBLE_GIT"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(req_resp.status(), StatusCode::OK);
        let req_json: serde_json::Value = req_resp.json().await.unwrap();
        let cid = req_json["challenge_id"].as_str().unwrap();
        let payload = req_json["signing_payload"].as_str().unwrap();

        let unsigned = client
            .post(format!("{base}/api/cognitive/hitl/approve"))
            .header("Authorization", auth)
            .json(&serde_json::json!({ "challenge_id": cid }))
            .send()
            .await
            .unwrap();
        assert_eq!(unsigned.status(), StatusCode::FORBIDDEN);

        let sig = compute_hitl_signature(&server.hitl_signing_key, payload);
        let approved = client
            .post(format!("{base}/api/cognitive/hitl/approve"))
            .header("Authorization", auth)
            .json(&serde_json::json!({ "challenge_id": cid, "signature_hex": sig }))
            .send()
            .await
            .unwrap();
        assert_eq!(approved.status(), StatusCode::OK);
        let app_json: serde_json::Value = approved.json().await.unwrap();
        assert_eq!(app_json["approved"], true);
        assert_eq!(app_json["chain_valid"], true);

        let replay = client
            .post(format!("{base}/api/cognitive/hitl/approve"))
            .header("Authorization", auth)
            .json(&serde_json::json!({ "challenge_id": cid, "signature_hex": sig }))
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::FORBIDDEN);

        // 6. Phase 7/9/11 endpoints: telemetry_v2, mesh peers, flight recorder
        let tv2 = client
            .get(format!("{base}/api/cognitive/telemetry_v2"))
            .header("Authorization", auth)
            .send()
            .await
            .unwrap();
        assert_eq!(tv2.status(), StatusCode::OK);
        let tv2_json: serde_json::Value = tv2.json().await.unwrap();
        assert_eq!(tv2_json["schema_version"], 2);
        assert_eq!(tv2_json["pipelines"].as_array().unwrap().len(), 15);

        let peers = client
            .get(format!("{base}/api/cognitive/mesh/peers"))
            .header("Authorization", auth)
            .send()
            .await
            .unwrap();
        assert_eq!(peers.status(), StatusCode::OK);

        let fr = client
            .get(format!("{base}/api/cognitive/flight_recorder"))
            .header("Authorization", auth)
            .send()
            .await
            .unwrap();
        assert_eq!(fr.status(), StatusCode::OK);
        assert_eq!(fr.json::<serde_json::Value>().await.unwrap()["ok"], true);

        task.abort();
    }
}
