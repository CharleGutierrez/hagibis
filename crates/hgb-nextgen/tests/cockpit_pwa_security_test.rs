//! # Cockpit PWA Security, WebSocket Telemetry & 3D UX Integration Tests
//!
//! Verifies end-to-end compliance with `docs/HAGIBIS_PWA_DESKTOP_UX_REVIEW_2026-10-25.md`
//! and Feature 4 (Interactive Autonomous 3D Cockpit PWA):
//! 1. Strict localhost Origin CORS enforcement (`403` for untrusted origins)
//! 2. Mandatory Bearer / `X-Hgb-Token` authentication (`401` when omitted)
//! 3. Canonicalized workspace path confinement (`403` on traversal & symlink escape)
//! 4. Live `/ws/telemetry` streaming of Neural PID 500ms predictions, Unified Warm Pool,
//!    `hgb-hot-wasm` adapters, Cognition Mesh, and PGO/BOLT PMU telemetry
//! 5. Pluggable `CockpitControlHandler` execution over both HTTP POST and WebSocket frames
//! 6. PWA manifest `?action=` shortcuts, resilient `sw.js` precaching, mobile drawers & ARIA

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use reqwest::StatusCode;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use hgb_nextgen::playwright_visual_agent::{
    audit_and_heal_pwa_html, BrowserLaunchMode, PlaywrightAgentConfig, PlaywrightVisualAgent,
    ViewportPreset,
};
use hgb_nextgen::telemetry_websocket_hub::{
    AgentThoughtStep, BftConsensusHudState, ClusterNodeHudTelemetry, CockpitControlAck,
    CockpitControlHandler, CockpitControlRequest, CognitionMeshHudState, HotWasmAdapterHudState,
    IntentToWitHudState, MicrovmHudTelemetry, NeuralGovernorHudState, PgoBoltPmuHudState,
    PredictiveHysteresisHudState, SpscMpmcHudState, TelemetryBroadcastPacket,
    TelemetryWebSocketHub, TieredExecHudState, UnifiedWarmPoolHudState, VectorFabricHudState,
    COCKPIT_PWA_HTML,
};
use hgb_nextgen::VisualIdeServer;

struct RecordingCockpitHandler {
    control_calls: AtomicU64,
}

impl RecordingCockpitHandler {
    fn new() -> Self {
        Self {
            control_calls: AtomicU64::new(0),
        }
    }
}

#[async_trait::async_trait]
impl CockpitControlHandler for RecordingCockpitHandler {
    async fn handle_control(
        &self,
        req: CockpitControlRequest,
        hub: &TelemetryWebSocketHub,
    ) -> CockpitControlAck {
        let n = self.control_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let mut packet = hub.get_latest().await;
        let action = req.action.trim().to_ascii_lowercase();
        let message = match action.as_str() {
            "inject_chaos" => {
                let intensity = req.intensity.unwrap_or(0.8);
                packet.neural_governor.predicted_p99_ms_500ms += 95.0 * intensity;
                packet.neural_governor.exhaustion_prob_500ms = 0.88;
                packet.neural_governor.circuit_state = "OPEN".to_string();
                packet.consolidation_status = format!("recording_chaos_call_{}", n);
                format!("Chaos perturbation applied by test handler (#{})", n)
            }
            "trigger_pgo_bolt" => {
                packet.pgo_bolt_pmu.cycles_completed += 1;
                packet.pgo_bolt_pmu.optimization_state = "active_bolt_layout".to_string();
                format!("PGO/BOLT cycle {} triggered by test handler", packet.pgo_bolt_pmu.cycles_completed)
            }
            "hot_swap_adapter" => {
                packet.unified_warm_pool.active_wasm_adapters.push(HotWasmAdapterHudState {
                    id: req.adapter_id.unwrap_or_else(|| "storage-adapter-v2".to_string()),
                    role: req.role.unwrap_or_else(|| "storage-adapter".to_string()),
                    generation: 2,
                    in_flight: 0,
                    swaps_zero_drop: 1,
                });
                "Hot-WASM adapter swapped with zero drops".to_string()
            }
            other => format!("Handled action '{}' (#{})", other, n),
        };
        let _ = hub.broadcast_update(packet.clone()).await;
        CockpitControlAck {
            ok: true,
            action,
            message,
            executed_by: "recording_test_handler".to_string(),
            timestamp_ms: 1_760_000_000_000 + n,
            updated_state: Some(packet),
        }
    }
}

#[tokio::test]
async fn test_visual_ide_security_cors_auth_and_path_jail() {
    let ws_dir = tempfile::tempdir().expect("create workspace tempdir");
    let outside_dir = tempfile::tempdir().expect("create outside tempdir");
    std::fs::write(outside_dir.path().join("secret.txt"), "top-secret-outside").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(
        outside_dir.path().join("secret.txt"),
        ws_dir.path().join("escape_link.txt"),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let token = "hgb-strict-audit-token-999".to_string();

    let server = Arc::new(
        VisualIdeServer::new(port, ws_dir.path().to_path_buf())
            .with_auth_token(Some(token.clone())),
    );
    let app = server.clone().router();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{}", port);

    // 1. Cross-origin request MUST be rejected with 403 Forbidden
    let evil_cors = client
        .get(format!("{}/api/status", base))
        .header("Origin", "https://evil-attacker.example.com")
        .header("X-Hgb-Token", &token)
        .send()
        .await
        .expect("evil cors req");
    assert_eq!(evil_cors.status(), StatusCode::FORBIDDEN);

    // 2. Unauthenticated API & cockpit calls MUST be rejected with 401 Unauthorized
    let no_auth = client
        .get(format!("{}/api/file?path=notes.txt", base))
        .header("Origin", format!("http://127.0.0.1:{}", port))
        .send()
        .await
        .expect("no auth req");
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);

    let cockpit_no_auth = client
        .post(format!("{}/api/cockpit/control", base))
        .json(&serde_json::json!({ "action": "trigger_pgo_bolt" }))
        .send()
        .await
        .expect("cockpit no auth");
    assert_eq!(cockpit_no_auth.status(), StatusCode::UNAUTHORIZED);

    // 3. Authenticated path traversal & symlink escape MUST be rejected with 403 Forbidden
    let traversal_resp = client
        .get(format!("{}/api/file?path=../../etc/passwd", base))
        .header("Authorization", format!("Bearer {}", token))
        .send()
        .await
        .expect("traversal req");
    assert_eq!(traversal_resp.status(), StatusCode::FORBIDDEN);

    #[cfg(unix)]
    {
        let symlink_resp = client
            .get(format!("{}/api/file?path=escape_link.txt", base))
            .header("X-Hgb-Token", &token)
            .send()
            .await
            .expect("symlink escape req");
        assert_eq!(symlink_resp.status(), StatusCode::FORBIDDEN);
    }

    // 4. Authenticated confined workspace write/read MUST succeed
    let save_resp = client
        .post(format!("{}/api/save_file", base))
        .header("Authorization", format!("Bearer {}", token))
        .header("Origin", format!("http://127.0.0.1:{}", port))
        .json(&serde_json::json!({
            "path": "hello.txt",
            "content": "confined workspace ok"
        }))
        .send()
        .await
        .expect("save file");
    assert_eq!(save_resp.status(), StatusCode::OK);
    assert_eq!(
        save_resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some(format!("http://127.0.0.1:{}", port).as_str())
    );

    let read_resp = client
        .get(format!("{}/api/file?path=hello.txt", base))
        .header("X-Hgb-Token", &token)
        .send()
        .await
        .expect("read file");
    assert_eq!(read_resp.status(), StatusCode::OK);
    assert_eq!(read_resp.text().await.unwrap(), "confined workspace ok");

    srv_handle.abort();
}

#[tokio::test]
async fn test_telemetry_hub_live_ws_stream_and_cockpit_controls() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let port = listener.local_addr().unwrap().port();
    let token = "cockpit-ws-token-42".to_string();
    let handler = Arc::new(RecordingCockpitHandler::new());

    let hub = Arc::new(
        TelemetryWebSocketHub::new(port)
            .with_auth_token(Some(token.clone()))
            .with_control_handler(handler.clone()),
    );
    let app = hub.clone().router();
    let hub_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{}", port);

    // Unauthenticated & cross-origin rejection
    assert_eq!(
        client
            .get(format!("{}/api/cockpit/state", base))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{}/api/cockpit/state", base))
            .header("Origin", "https://malicious.site")
            .header("Authorization", format!("Bearer {}", token))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Connect live WebSocket client to /ws/telemetry?token=...
    let ws_url = format!("ws://127.0.0.1:{}/ws/telemetry?token={}", port, token);
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("ws connect");

    // 1. Initial telemetry packet delivered on connect
    let first_msg = ws_stream.next().await.expect("initial msg").expect("ws ok");
    let initial_pkt: TelemetryBroadcastPacket =
        serde_json::from_str(first_msg.to_text().unwrap()).expect("parse initial telemetry");
    assert_eq!(initial_pkt.neural_governor.circuit_state, "CLOSED");

    // 2. Broadcast live packet with all upgraded subsystems
    let rich_packet = TelemetryBroadcastPacket {
        neural_governor: NeuralGovernorHudState {
            exhaustion_prob_500ms: 0.31,
            predicted_mem_mb_500ms: 5120.0,
            predicted_p99_ms_500ms: 42.5,
            token_velocity_tps: 1850.0,
            mem_alloc_trend_mb_s: 18.4,
            circuit_state: "CLOSED".to_string(),
            pid_output: 0.42,
            is_mojo_accelerated: true,
        },
        unified_warm_pool: UnifiedWarmPoolHudState {
            firecracker_warm_slots: 3,
            wasm_warm_slots: 6,
            avg_checkout_us: 185.0,
            hit_ratio: 0.96,
            active_wasm_adapters: vec![HotWasmAdapterHudState {
                id: "router-logic-v1".to_string(),
                role: "router-logic".to_string(),
                generation: 4,
                in_flight: 1,
                swaps_zero_drop: 3,
            }],
        },
        cognition_mesh: CognitionMeshHudState {
            total_peers: 4,
            q8_ast_vectors_shared: 1280,
            routing_cycle_savings_pct: 81.2,
            immunity_signatures_active: 2,
            latest_route_target: Some("peer-node-alpha".to_string()),
        },
        pgo_bolt_pmu: PgoBoltPmuHudState {
            icache_miss_pct: 4.1,
            branch_mispredict_pct: 2.3,
            ipc: 1.75,
            pmu_source: "linux_perf_stat".to_string(),
            optimization_state: "monitoring".to_string(),
            cycles_completed: 2,
        },
        ..TelemetryBroadcastPacket::default()
    };
    let rx_count = hub.broadcast_update(rich_packet).await.expect("broadcast");
    assert_eq!(rx_count, 1);

    let streamed_msg = ws_stream.next().await.expect("streamed msg").expect("ws ok");
    let streamed_pkt: TelemetryBroadcastPacket =
        serde_json::from_str(streamed_msg.to_text().unwrap()).expect("parse streamed");
    assert!(streamed_pkt.neural_governor.is_mojo_accelerated);
    assert_eq!(streamed_pkt.unified_warm_pool.wasm_warm_slots, 6);
    assert_eq!(streamed_pkt.cognition_mesh.total_peers, 4);
    assert_eq!(streamed_pkt.pgo_bolt_pmu.pmu_source, "linux_perf_stat");

    // 3. Send WebSocket control frame -> invokes CockpitControlHandler and replies with Ack
    ws_stream
        .send(WsMessage::Text(
            serde_json::json!({
                "action": "inject_chaos",
                "kind": "latency_spike",
                "intensity": 0.85
            })
            .to_string(),
        ))
        .await
        .expect("send ws control");

    // Read until ACK frame arrives (skipping any telemetry broadcast interleaving)
    let mut got_ack = None;
    for _ in 0..5 {
        let msg = ws_stream.next().await.expect("ws frame").expect("ws ok");
        let txt = msg.to_text().unwrap();
        if let Ok(ack) = serde_json::from_str::<CockpitControlAck>(txt) {
            if ack.action == "inject_chaos" {
                got_ack = Some(ack);
                break;
            }
        }
    }
    let ack = got_ack.expect("must receive CockpitControlAck over WS");
    assert!(ack.ok);
    assert_eq!(ack.executed_by, "recording_test_handler");
    assert_eq!(
        ack.updated_state.unwrap().neural_governor.circuit_state,
        "OPEN"
    );

    // 4. Send HTTP POST /api/cockpit/control for PGO/BOLT & Hot-WASM swap
    let http_ack: CockpitControlAck = client
        .post(format!("{}/api/cockpit/control", base))
        .header("Authorization", format!("Bearer {}", token))
        .json(&serde_json::json!({
            "action": "trigger_pgo_bolt",
            "mode": "bolt"
        }))
        .send()
        .await
        .expect("http control")
        .json()
        .await
        .expect("ack json");
    assert!(http_ack.ok);
    assert_eq!(handler.control_calls.load(Ordering::SeqCst), 2);

    hub_handle.abort();
}

#[test]
fn test_pwa_manifest_shortcuts_resilient_sw_and_3d_cockpit_html() {
    let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("dist/manifest.json");
    let sw_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("dist/sw.js");
    let html_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("dist/index.html");

    let manifest = std::fs::read_to_string(&manifest_path).expect("read manifest.json");
    let sw = std::fs::read_to_string(&sw_path).expect("read sw.js");
    let html = std::fs::read_to_string(&html_path).expect("read index.html");

    // High: ?action= shortcuts declared in manifest AND handled in HTML
    assert!(manifest.contains("/?action=terminal"));
    assert!(manifest.contains("/?action=agent"));
    assert!(manifest.contains("/?action=composer"));
    assert!(html.contains("applyInitialUrlAction"));
    assert!(html.contains("action === 'terminal'"));
    assert!(html.contains("action === 'agent'"));
    assert!(html.contains("action === 'composer'"));
    assert!(html.contains("action === 'cockpit'"));

    // High: Service Worker resilient per-asset precaching & offline CDN fallbacks
    assert!(sw.contains("Promise.allSettled"));
    assert!(sw.contains("buildOfflineCdnFallback"));
    assert!(!sw.contains("cache.addAll("));

    // Medium: Mobile breakpoints, drawers, aria-label, keyboard accessibility & 3D Cockpit
    assert!(html.contains("@media (max-width: 950px)"));
    assert!(html.contains("@media (max-width: 640px)"));
    assert!(html.contains("isCompactViewport"));
    assert!(html.contains("aria-label="));
    assert!(html.contains("cockpit-3d-canvas"));
    assert!(html.contains("cockpit-ts-canvas"));
    assert!(html.contains("initCockpitSubsystem"));
    assert!(html.contains("cockpitSendControl"));
}

#[tokio::test]
async fn test_telemetry_hub_serves_zero_install_pwa_assets_and_enforces_api_auth() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let port = listener.local_addr().unwrap().port();
    let token = "zero-install-pwa-token-99".to_string();

    let hub = Arc::new(TelemetryWebSocketHub::new(port).with_auth_token(Some(token.clone())));
    let app = hub.clone().router();
    let hub_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{}", port);

    // 1. Public zero-install PWA assets served directly without requiring auth
    let root_resp = client.get(format!("{}/", base)).send().await.expect("get /");
    assert_eq!(root_resp.status(), StatusCode::OK);
    let root_ct = root_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(root_ct.contains("text/html"));
    let root_body = root_resp.text().await.unwrap();
    assert!(root_body.contains("consumeAndCleanUrlToken"));
    assert!(root_body.contains("history.replaceState"));

    let cockpit_resp = client
        .get(format!("{}/cockpit", base))
        .send()
        .await
        .expect("get /cockpit");
    assert_eq!(cockpit_resp.status(), StatusCode::OK);
    let cockpit_body = cockpit_resp.text().await.unwrap();
    assert!(cockpit_body.contains("cockpit-3d-canvas"));
    assert!(cockpit_body.contains("cockpit-ts-canvas"));
    assert!(cockpit_body.contains("consumeAndCleanUrlToken"));
    assert!(cockpit_body.contains("history.replaceState"));

    for manifest_route in ["/manifest.json", "/manifest.webmanifest"] {
        let m_resp = client
            .get(format!("{}{}", base, manifest_route))
            .send()
            .await
            .expect("get manifest");
        assert_eq!(m_resp.status(), StatusCode::OK);
        let m_ct = m_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(m_ct, "application/manifest+json");
        let m_json: serde_json::Value = m_resp.json().await.expect("valid manifest json");
        assert_eq!(m_json["start_url"], "/?action=cockpit");
    }

    let sw_resp = client
        .get(format!("{}/sw.js", base))
        .send()
        .await
        .expect("get sw.js");
    assert_eq!(sw_resp.status(), StatusCode::OK);
    assert_eq!(
        sw_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/javascript")
    );
    let sw_body = sw_resp.text().await.unwrap();
    assert!(sw_body.contains("Promise.allSettled"));
    assert!(!sw_body.contains("cache.addAll("));

    let icon_resp = client
        .get(format!("{}/icon.svg", base))
        .send()
        .await
        .expect("get icon.svg");
    assert_eq!(icon_resp.status(), StatusCode::OK);
    assert_eq!(
        icon_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/svg+xml")
    );
    assert!(icon_resp.text().await.unwrap().contains("<svg"));

    // 2. Protected /api/cockpit/* & hostile CORS still strictly enforced
    assert_eq!(
        client
            .get(format!("{}/api/cockpit/state", base))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .post(format!("{}/api/cockpit/control", base))
            .json(&serde_json::json!({ "action": "sync_vector_fabric" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{}/api/cockpit/state", base))
            .header("Origin", "https://evil-attacker.example.com")
            .header("Authorization", format!("Bearer {}", token))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 3. Visual IDE dist/index.html parity: URL token scrubbing + upgraded subsystem HUD bindings
    let index_html_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("dist/index.html");
    let index_html = std::fs::read_to_string(&index_html_path).expect("read dist/index.html");
    assert!(index_html.contains("consumeAndCleanUrlToken"));
    assert!(index_html.contains("history.replaceState"));
    for field_marker in [
        "spsc_mpmc",
        "predictive_hysteresis",
        "tiered_exec",
        "vector_fabric",
        "bft_consensus",
        "intent_to_wit",
        "cpu_governor_override",
        "circuit_override_active",
    ] {
        assert!(
            index_html.contains(field_marker),
            "dist/index.html missing parity telemetry binding '{}'",
            field_marker
        );
    }

    hub_handle.abort();
}

#[tokio::test]
async fn test_telemetry_hub_new_subsystems_stream_and_control_mutations() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let port = listener.local_addr().unwrap().port();
    let token = "subsystem-stream-token-77".to_string();

    let hub = Arc::new(TelemetryWebSocketHub::new(port).with_auth_token(Some(token.clone())));
    let app = hub.clone().router();
    let hub_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let ws_url = format!("ws://127.0.0.1:{}/ws/telemetry?token={}", port, token);
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("ws connect");

    // Consume initial state packet
    let _ = ws_stream.next().await.expect("initial msg").expect("ws ok");

    // Broadcast packet populated with all Step 1/2/3 upgraded subsystems
    let rich = TelemetryBroadcastPacket {
        spsc_mpmc: SpscMpmcHudState {
            spsc_pushed: 4096,
            spsc_popped: 4092,
            mpmc_depth: 4,
            mpmc_pushed: 512,
            zero_copy_latency_us: 0.12,
        },
        predictive_hysteresis: PredictiveHysteresisHudState {
            online_fail_prob: 0.27,
            online_spike_prob: 0.41,
            hyst_upper_deadband: 0.68,
            hyst_lower_deadband: 0.32,
            damping_gain: 1.25,
            lead_time_ms: 500.0,
            oscillations_dampened: 7,
            preemptive_interventions: 2,
            prediction_error_ema: 0.031,
            weight_l2_norm: 1.42,
        },
        tiered_exec: TieredExecHudState {
            wasm_executions: 18,
            microvm_executions: 3,
            edge_worker_dispatches: 2,
            capability_escalations: 1,
            last_tier_used: "wasm".to_string(),
        },
        vector_fabric: VectorFabricHudState {
            local_vectors: 1024,
            replicated_shards: 3,
            merkle_syncs_completed: 5,
            failure_snapshots_synced: 2,
            edge_sync_pending: 4,
        },
        bft_consensus: BftConsensusHudState {
            validators_count: 4,
            fault_tolerance_f: 1,
            current_view: 2,
            committed_seq: 11,
            equivocations_rejected: 1,
            workflows_coexecuted: 9,
        },
        intent_to_wit: IntentToWitHudState {
            compiled_components: 3,
            last_component_name: "zero-copy-sanitizer".to_string(),
            wit_verified: true,
            last_wasm_bytes: 2048,
        },
        cpu_governor_override: Some("performance".to_string()),
        circuit_override_active: true,
        ..TelemetryBroadcastPacket::default()
    };

    assert_eq!(hub.broadcast_update(rich).await.expect("broadcast"), 1);
    let streamed_txt = ws_stream
        .next()
        .await
        .expect("streamed msg")
        .expect("ws ok")
        .into_text()
        .unwrap();
    let streamed: TelemetryBroadcastPacket = serde_json::from_str(&streamed_txt).unwrap();
    assert_eq!(streamed.spsc_mpmc.spsc_pushed, 4096);
    assert_eq!(streamed.predictive_hysteresis.oscillations_dampened, 7);
    assert_eq!(streamed.tiered_exec.wasm_executions, 18);
    assert_eq!(streamed.vector_fabric.local_vectors, 1024);
    assert_eq!(streamed.bft_consensus.validators_count, 4);
    assert_eq!(streamed.intent_to_wit.last_component_name, "zero-copy-sanitizer");
    assert_eq!(streamed.cpu_governor_override.as_deref(), Some("performance"));
    assert!(streamed.circuit_override_active);

    // Exercise default handler control mutations over HTTP POST
    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{}", port);

    let ov_ack: CockpitControlAck = client
        .post(format!("{}/api/cockpit/control", base))
        .header("Authorization", format!("Bearer {}", token))
        .json(&serde_json::json!({
            "action": "governor_override",
            "circuit_state": "HALF_OPEN",
            "cpu_governor": "powersave"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ov_ack.ok);
    let st = ov_ack.updated_state.unwrap();
    assert!(st.circuit_override_active);
    assert_eq!(st.cpu_governor_override.as_deref(), Some("powersave"));
    assert_eq!(st.neural_governor.circuit_state, "HALF_OPEN");

    let rel_ack: CockpitControlAck = client
        .post(format!("{}/api/cockpit/control", base))
        .header("Authorization", format!("Bearer {}", token))
        .json(&serde_json::json!({
            "action": "governor_override",
            "release_override": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(rel_ack.ok);
    let st = rel_ack.updated_state.unwrap();
    assert!(!st.circuit_override_active);
    assert!(st.cpu_governor_override.is_none());
    assert_eq!(st.neural_governor.circuit_state, "CLOSED");

    let tiered_ack: CockpitControlAck = client
        .post(format!("{}/api/cockpit/control", base))
        .header("Authorization", format!("Bearer {}", token))
        .json(&serde_json::json!({
            "action": "execute_tiered_task",
            "tier": "auto",
            "task": "fetch-remote-metrics",
            "capability": "net"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(tiered_ack.ok);
    let st = tiered_ack.updated_state.unwrap();
    assert_eq!(st.tiered_exec.capability_escalations, 2);
    assert_eq!(st.tiered_exec.microvm_executions, 4);
    assert_eq!(st.tiered_exec.last_tier_used, "microvm");

    let vf_ack: CockpitControlAck = client
        .post(format!("{}/api/cockpit/control", base))
        .header("Authorization", format!("Bearer {}", token))
        .json(&serde_json::json!({
            "action": "sync_vector_fabric",
            "shard_id": "shard-ast-01",
            "payload": { "failure_snapshot": true }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(vf_ack.ok);
    let st = vf_ack.updated_state.unwrap();
    assert_eq!(st.vector_fabric.merkle_syncs_completed, 6);
    assert_eq!(st.vector_fabric.failure_snapshots_synced, 3);
    assert_eq!(st.vector_fabric.edge_sync_pending, 0);

    let bft_ack: CockpitControlAck = client
        .post(format!("{}/api/cockpit/control", base))
        .header("Authorization", format!("Bearer {}", token))
        .json(&serde_json::json!({
            "action": "propose_bft_workflow",
            "workflow": "Test Byzantine equivocation",
            "simulate_byzantine": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(bft_ack.ok);
    let st = bft_ack.updated_state.unwrap();
    assert_eq!(st.bft_consensus.equivocations_rejected, 2);

    let wit_ack: CockpitControlAck = client
        .post(format!("{}/api/cockpit/control", base))
        .header("Authorization", format!("Bearer {}", token))
        .json(&serde_json::json!({
            "action": "compile_intent_wit",
            "intent": "Zero-copy telemetry sanitizer"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(wit_ack.ok);
    let st = wit_ack.updated_state.unwrap();
    assert!(st.intent_to_wit.wit_verified);
    assert_eq!(st.intent_to_wit.compiled_components, 4);
    assert!(st.spsc_mpmc.spsc_pushed > 4096);

    hub_handle.abort();
}

#[tokio::test]
async fn test_playwright_cdp_live_cockpit_pwa_visual_verification() {
    // 1. Verify deterministic PWA self-healer on intentionally broken HTML + clean COCKPIT_PWA_HTML
    let broken_html = r#"<!DOCTYPE html>
<html>
<head><title>Broken Cockpit Snippet</title></head>
<body>
  <div style="width: 1400px;">Overflow Container</div>
  <button onclick="trigger()">Trigger Action</button>
  <script>
    const token = new URLSearchParams(window.location.search).get('token');
    window.leaked = token;
  </script>
</body>
</html>"#;
    let heal_res = audit_and_heal_pwa_html(broken_html, "http://127.0.0.1:8998/cockpit?token=abc");
    assert!(heal_res.was_healed);
    assert!(heal_res.passed_after_heal);
    assert!(heal_res.remaining_regressions.is_empty());
    assert!(heal_res.healed_html.contains(r#"name="viewport""#));
    assert!(heal_res.healed_html.contains("@media (max-width: 640px)"));
    assert!(heal_res.healed_html.contains(r#"aria-label="Trigger Action""#));
    assert!(heal_res.healed_html.contains("history.replaceState"));
    assert!(heal_res.healed_html.contains("min(1400px, 100%)"));

    let clean_hub_heal =
        audit_and_heal_pwa_html(COCKPIT_PWA_HTML, "http://127.0.0.1:8998/cockpit");
    assert!(
        !clean_hub_heal.was_healed && clean_hub_heal.regressions_detected.is_empty(),
        "COCKPIT_PWA_HTML must have zero HTML/PWA regressions, got: {:?}",
        clean_hub_heal.regressions_detected
    );

    // 2. Launch real Headless Chrome CDP verification against live TelemetryWebSocketHub
    let Some(chrome_bin) = PlaywrightVisualAgent::discover_browser_binary() else {
        eprintln!(
            "Skipping live Chrome CDP verification: no Chrome/Chromium executable available in this environment"
        );
        return;
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let port = listener.local_addr().unwrap().port();
    let token = "cdp-live-verify-token-777".to_string();

    let hub = Arc::new(TelemetryWebSocketHub::new(port).with_auth_token(Some(token.clone())));
    let mut seed_pkt = TelemetryBroadcastPacket::default();
    seed_pkt.active_microvms.push(MicrovmHudTelemetry {
        vm_id: "fc-warm-01".to_string(),
        allocated_ram_mb: 512,
        cpu_util_pct: 18.5,
        state: "running".to_string(),
        running_tool: Some("ast_verify".to_string()),
    });
    seed_pkt.cluster_mesh_nodes.push(ClusterNodeHudTelemetry {
        node_id: "peer-west-1".to_string(),
        endpoint: "127.0.0.1:9001".to_string(),
        latency_ms: 3.4,
        status: "healthy".to_string(),
        active_microvms: 2,
    });
    seed_pkt.live_agent_thoughts.push(AgentThoughtStep {
        step_index: 1,
        agent_role: "PlaywrightVisualAgent".to_string(),
        thought_summary: "Seeded live telemetry for CDP desktop & mobile verification".to_string(),
        active_tool: Some("cdp".to_string()),
        status: "ok".to_string(),
    });
    seed_pkt.unified_warm_pool.active_wasm_adapters.push(HotWasmAdapterHudState {
        id: "hgb-hot-wasm-core".to_string(),
        role: "router".to_string(),
        generation: 2,
        in_flight: 1,
        swaps_zero_drop: 1,
    });
    seed_pkt.bft_consensus.validators_count = 4;
    seed_pkt.bft_consensus.fault_tolerance_f = 1;
    seed_pkt.bft_consensus.committed_seq = 3;
    seed_pkt.vector_fabric.local_vectors = 256;
    seed_pkt.vector_fabric.replicated_shards = 2;
    seed_pkt.tiered_exec.wasm_executions = 5;
    let _ = hub.broadcast_update(seed_pkt).await;

    let app = hub.clone().router();
    let hub_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let screenshot_dir = tempfile::tempdir().expect("screenshot tempdir");
    let agent = PlaywrightVisualAgent::new(PlaywrightAgentConfig {
        launch_mode: BrowserLaunchMode::DirectHeadlessChrome,
        browser_binary: Some(chrome_bin),
        screenshot_output_dir: Some(screenshot_dir.path().to_path_buf()),
        settle_delay_ms: 450,
        ..Default::default()
    });

    let target_url = format!("http://127.0.0.1:{}/cockpit?token={}", port, token);
    let reports = agent
        .audit_responsive_matrix(
            &target_url,
            &[ViewportPreset::Desktop1280x800, ViewportPreset::Mobile375x812],
        )
        .await
        .expect("real Headless Chrome CDP audit must succeed");

    assert_eq!(reports.len(), 2);
    for (report, expected_vp) in reports
        .iter()
        .zip([ViewportPreset::Desktop1280x800, ViewportPreset::Mobile375x812])
    {
        report
            .assert_cockpit_hud_healthy()
            .expect("Cockpit HUD must render cleanly without UX/JS defects");
        assert_eq!(report.viewport, expected_vp);
        assert_eq!(report.inner_width, expected_vp.width());
        assert_eq!(report.inner_height, expected_vp.height());
        assert!(
            !report.has_horizontal_overflow && report.scroll_width <= report.inner_width,
            "Unexpected horizontal overflow at {}: scroll_width={} > inner_width={} ({:?})",
            expected_vp.label(),
            report.scroll_width,
            report.inner_width,
            report.overflowing_selectors
        );
        assert!(
            report.console_errors.is_empty(),
            "Console errors at {}: {:?}",
            expected_vp.label(),
            report.console_errors
        );
        assert!(
            report.js_exceptions.is_empty(),
            "JS exceptions at {}: {:?}",
            expected_vp.label(),
            report.js_exceptions
        );
        assert!(report.has_viewport_meta);
        assert!(report.has_manifest_link);
        assert!(report.has_cockpit_3d_canvas && report.cockpit_3d_canvas_rendered);
        assert!(report.has_cockpit_ts_canvas && report.cockpit_ts_canvas_rendered);
        assert!(report.accessibility_violations.is_empty());
        assert!(report.explicit_aria_label_count >= 15);
        assert!(
            report.url_token_scrubbed,
            "?token= must be scrubbed from window.location.search"
        );
        assert!(report.screenshot_png_magic_valid);
        assert!(
            report.screenshot_png_len >= 1024,
            "Real PNG screenshot must be >= 1KB, got {} bytes",
            report.screenshot_png_len
        );
        assert!(report
            .screenshot_path
            .as_ref()
            .map(|p| p.exists())
            .unwrap_or(false));
    }

    hub_handle.abort();
}
