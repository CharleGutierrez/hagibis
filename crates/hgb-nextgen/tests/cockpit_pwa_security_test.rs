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

use hgb_nextgen::telemetry_websocket_hub::{
    CockpitControlAck, CockpitControlHandler, CockpitControlRequest, CognitionMeshHudState,
    HotWasmAdapterHudState, NeuralGovernorHudState, PgoBoltPmuHudState, TelemetryBroadcastPacket,
    TelemetryWebSocketHub, UnifiedWarmPoolHudState,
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
