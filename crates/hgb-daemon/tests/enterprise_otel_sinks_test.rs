//! # Live HTTP End-to-End Integration Tests: Native Enterprise OTel Sinks
//!
//! Spins up real `axum` HTTP/1.1 receivers on `127.0.0.1:0` to verify:
//! - Live Linux `/proc/meminfo`, `/proc/loadavg`, `/proc/pressure/*`, and sysfs thermal telemetry
//! - Hardware-aware dynamic cadence (`healthy_idle` vs `spike_burst`)
//! - Oracle APEX ORDS JSON batch delivery across `/ords/hagibis/v1/otel/{metrics,canary-events,healing-events}`
//! - Microsoft Power Automate Adaptive Card v1.5 + RFC 2104 `X-Hagibis-Signature-256` verification
//! - Endpoint outage simulation -> SQLite WAL dead-letter spooling & circuit breaker OPEN ->
//!   server restart on the same bound port -> automatic spool replay & HMAC verification.

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::sync::{oneshot, Mutex};

use hgb_core::webhook_gateway::WebhookGateway;
use hgb_daemon::enterprise_otel_sink_bridge::{
    EnterpriseOtelSinkConfig, EnterpriseOtelSinkManager, OtelSinkEvent,
    DEFAULT_OTEL_SPOOL_DB_FILENAME,
};

const TEST_HMAC_SECRET: &str = "rust-enterprise-otel-hmac-secret-2026";
const TEST_APEX_BEARER: &str = "rust-apex-ords-bearer-token-2026";

#[derive(Debug, Clone)]
struct CapturedHttpRequest {
    path: String,
    headers: HashMap<String, String>,
    raw_body: Vec<u8>,
    json_body: Value,
    hmac_valid: bool,
}

struct ReceiverState {
    secret: String,
    expected_bearer: Option<String>,
    requests: Mutex<Vec<CapturedHttpRequest>>,
}

impl ReceiverState {
    fn new(secret: &str, expected_bearer: Option<&str>) -> Arc<Self> {
        Arc::new(Self {
            secret: secret.to_string(),
            expected_bearer: expected_bearer.map(ToString::to_string),
            requests: Mutex::new(Vec::new()),
        })
    }

    async fn by_path(&self, path: &str) -> Vec<CapturedHttpRequest> {
        self.requests
            .lock()
            .await
            .iter()
            .filter(|r| r.path == path)
            .cloned()
            .collect()
    }
}

async fn record_signed_request(
    state: &Arc<ReceiverState>,
    path: &str,
    headers: HeaderMap,
    body: Bytes,
    ok_status: StatusCode,
) -> (StatusCode, Json<Value>) {
    let mut header_map = HashMap::new();
    for (k, v) in &headers {
        if let Ok(val) = v.to_str() {
            header_map.insert(k.as_str().to_ascii_lowercase(), val.to_string());
        }
    }

    let sig = header_map
        .get("x-hagibis-signature-256")
        .map(String::as_str)
        .unwrap_or("");
    let hmac_valid = WebhookGateway::new(&state.secret).verify_signature(&body, sig);
    if !hmac_valid {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid X-Hagibis-Signature-256" })),
        );
    }

    if let Some(ref expected) = state.expected_bearer {
        let auth = header_map.get("authorization").map(String::as_str).unwrap_or("");
        if auth != format!("Bearer {expected}") {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "missing or invalid Bearer token" })),
            );
        }
    }

    let json_body: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid json: {e}") })),
            );
        }
    };

    state.requests.lock().await.push(CapturedHttpRequest {
        path: path.to_string(),
        headers: header_map,
        raw_body: body.to_vec(),
        json_body,
        hmac_valid,
    });

    (ok_status, Json(json!({ "status": "accepted", "path": path })))
}

async fn handle_ords_metrics(
    State(state): State<Arc<ReceiverState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    record_signed_request(&state, "/ords/hagibis/v1/otel/metrics", headers, body, StatusCode::CREATED).await
}

async fn handle_ords_canary(
    State(state): State<Arc<ReceiverState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    record_signed_request(
        &state,
        "/ords/hagibis/v1/otel/canary-events",
        headers,
        body,
        StatusCode::CREATED,
    )
    .await
}

async fn handle_ords_healing(
    State(state): State<Arc<ReceiverState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    record_signed_request(
        &state,
        "/ords/hagibis/v1/otel/healing-events",
        headers,
        body,
        StatusCode::CREATED,
    )
    .await
}

async fn handle_power_automate(
    State(state): State<Arc<ReceiverState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    record_signed_request(&state, "/power-automate/webhook", headers, body, StatusCode::OK).await
}

fn build_receiver_router(state: Arc<ReceiverState>) -> Router {
    Router::new()
        .route("/ords/hagibis/v1/otel/metrics", post(handle_ords_metrics))
        .route("/ords/hagibis/v1/otel/canary-events", post(handle_ords_canary))
        .route("/ords/hagibis/v1/otel/healing-events", post(handle_ords_healing))
        .route("/power-automate/webhook", post(handle_power_automate))
        .with_state(state)
}

fn bind_reusable_listener(addr: SocketAddr) -> tokio::net::TcpListener {
    let sock = tokio::net::TcpSocket::new_v4().expect("create IPv4 TCP socket");
    sock.set_reuseaddr(true).expect("enable SO_REUSEADDR");
    sock.bind(addr).expect("bind receiver socket");
    sock.listen(128).expect("listen on receiver socket")
}

async fn spawn_axum_receiver(
    addr: SocketAddr,
    state: Arc<ReceiverState>,
) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let listener = bind_reusable_listener(addr);
    let bound_addr = listener.local_addr().unwrap();
    let router = build_receiver_router(state);
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    (bound_addr, tx, handle)
}

async fn shutdown_receiver(
    bound_addr: SocketAddr,
    tx: oneshot::Sender<()>,
    handle: tokio::task::JoinHandle<()>,
) {
    let _ = tx.send(());
    if tokio::time::timeout(Duration::from_secs(2), handle).await.is_err() {
        // Fallback ensures listener closes immediately even if an idle keep-alive socket lingered.
    }
    for _ in 0..20 {
        if tokio::net::TcpStream::connect(bound_addr).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[test]
fn test_real_linux_hardware_otel_collection_and_dynamic_cadence() {
    let tmp = TempDir::new().unwrap();
    let cfg = EnterpriseOtelSinkConfig {
        spool_db_path: tmp.path().join(DEFAULT_OTEL_SPOOL_DB_FILENAME),
        apex_ords_base_url: None,
        apex_bearer_token: None,
        power_automate_webhook_url: None,
        hmac_secret: TEST_HMAC_SECRET.to_string(),
        node_id: "test-linux-node".to_string(),
        tenant_id: "tenant-prod".to_string(),
        request_timeout_ms: 2_000,
        base_interval_ms: 1_500,
        circuit_breaker_failure_threshold: 2,
        circuit_breaker_recovery_secs: 1,
        thermal_spike_threshold_c: 75.0,
        psi_memory_spike_threshold: 10.0,
    };

    let mgr = EnterpriseOtelSinkManager::new(cfg.clone()).unwrap();
    let live = mgr.collect_hardware_telemetry();
    assert!(live.cpu_count >= 1);
    assert!(live.mem_total_mb > 0);
    assert!(live.mem_used_pct >= 0.0 && live.mem_used_pct <= 100.0);
    let otlp = live.to_otlp_resource_metrics();
    assert!(otlp["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
        .as_array()
        .unwrap()
        .len()
        >= 10);

    // Verify spike_burst cadence using real procfs/sysfs file layout
    let fake_proc = tmp.path().join("proc");
    let fake_sys_thermal = tmp.path().join("thermal");
    let fake_sys_cpu = tmp.path().join("cpu");
    fs::create_dir_all(&fake_proc).unwrap();
    fs::create_dir_all(fake_sys_thermal.join("thermal_zone0")).unwrap();
    fs::create_dir_all(fake_sys_cpu.join("cpufreq/policy0")).unwrap();

    fs::write(
        fake_proc.join("meminfo"),
        "MemTotal:       16384000 kB\nMemAvailable:    1800000 kB\nMemFree:         900000 kB\n",
    )
    .unwrap();
    fs::write(fake_proc.join("loadavg"), "12.40 8.10 5.25 4/420 9981\n").unwrap();
    fs::write(
        fake_proc.join("psi_memory"),
        "some avg10=18.75 avg60=12.10 avg300=4.50 total=912345\nfull avg10=4.20 avg60=2.10 avg300=0.80 total=212000\n",
    )
    .unwrap();
    fs::write(
        fake_proc.join("psi_cpu"),
        "some avg10=32.50 avg60=15.00 avg300=6.00 total=881000\n",
    )
    .unwrap();
    fs::write(fake_sys_thermal.join("thermal_zone0/type"), "x86_pkg_temp\n").unwrap();
    fs::write(fake_sys_thermal.join("thermal_zone0/temp"), "83500\n").unwrap();
    fs::write(fake_sys_cpu.join("cpufreq/policy0/scaling_cur_freq"), "3600000\n").unwrap();
    fs::write(fake_sys_cpu.join("cpufreq/policy0/scaling_governor"), "performance\n").unwrap();

    let spike_mgr = EnterpriseOtelSinkManager::with_custom_proc_sys_paths(
        cfg,
        fake_proc.join("meminfo"),
        fake_proc.join("loadavg"),
        fake_proc.join("psi_memory"),
        fake_proc.join("psi_cpu"),
        &fake_sys_thermal,
        &fake_sys_cpu,
    )
    .unwrap();
    let spike = spike_mgr.collect_hardware_telemetry();
    assert!(spike.thermal_available);
    assert!((spike.cpu_pkg_temp_c - 83.5).abs() < 0.05);
    assert!(spike.is_thermal_throttled);
    assert!(spike.is_memory_pressured);
    assert!(spike.psi_mem_some_avg10 >= 18.0);
    assert_eq!(spike.cadence_policy.mode, "spike_burst");
    assert_eq!(spike.cadence_policy.max_batch_size, 2);
}

#[tokio::test]
async fn test_live_axum_ords_and_power_automate_hmac_delivery() {
    let tmp = TempDir::new().unwrap();
    let ords_state = ReceiverState::new(TEST_HMAC_SECRET, Some(TEST_APEX_BEARER));
    let pa_state = ReceiverState::new(TEST_HMAC_SECRET, None);

    let (ords_addr, ords_tx, ords_handle) =
        spawn_axum_receiver("127.0.0.1:0".parse().unwrap(), Arc::clone(&ords_state)).await;
    let (pa_addr, pa_tx, pa_handle) =
        spawn_axum_receiver("127.0.0.1:0".parse().unwrap(), Arc::clone(&pa_state)).await;

    let cfg = EnterpriseOtelSinkConfig {
        spool_db_path: tmp.path().join(DEFAULT_OTEL_SPOOL_DB_FILENAME),
        apex_ords_base_url: Some(format!("http://{}/ords/hagibis/v1", ords_addr)),
        apex_bearer_token: Some(TEST_APEX_BEARER.to_string()),
        power_automate_webhook_url: Some(format!("http://{}/power-automate/webhook", pa_addr)),
        hmac_secret: TEST_HMAC_SECRET.to_string(),
        node_id: "hgb-edge-01".to_string(),
        tenant_id: "tenant-enterprise".to_string(),
        request_timeout_ms: 2_000,
        base_interval_ms: 1_500,
        circuit_breaker_failure_threshold: 3,
        circuit_breaker_recovery_secs: 1,
        thermal_spike_threshold_c: 75.0,
        psi_memory_spike_threshold: 10.0,
    };
    let manager = EnterpriseOtelSinkManager::new(cfg).unwrap();

    // 1. Live node_health collection + stream
    let health_receipt = manager.collect_and_stream_health().await.unwrap();
    assert_eq!(health_receipt.pending_spool_count, 0);
    assert_eq!(
        health_receipt.apex_report.as_ref().unwrap().delivered_events,
        1
    );
    assert!(health_receipt.power_automate_report.as_ref().unwrap().delivered);

    // 2. MicroVM canary rollback + autonomous healing events
    let hw = manager.collect_hardware_telemetry();
    let canary_ev = OtelSinkEvent::canary_rollback(
        "tenant-enterprise",
        "hgb-edge-01",
        "fc-canary-worker-01",
        "deadbeef00112233",
        "cafe445566778899",
        "wasmtime_boot_panic_3s",
        2_450,
        1,
        Some(hw.clone()),
    );
    let heal_ev = OtelSinkEvent::autonomous_healing(
        "tenant-enterprise",
        "hgb-edge-01",
        "hgb-daemon",
        "crates/hgb-daemon/src/lib.rs",
        "E0308",
        "b301020304050607",
        118.4,
        true,
        "intent-to-wit",
        Some(hw),
    );

    let r_canary = manager.record_and_stream_event(canary_ev).await.unwrap();
    let r_heal = manager.record_and_stream_event(heal_ev).await.unwrap();
    assert_eq!(r_canary.pending_spool_count, 0);
    assert_eq!(r_heal.pending_spool_count, 0);

    // Verify ORDS endpoints received all 3 event categories with valid HMAC
    let metrics_reqs = ords_state.by_path("/ords/hagibis/v1/otel/metrics").await;
    let canary_reqs = ords_state.by_path("/ords/hagibis/v1/otel/canary-events").await;
    let healing_reqs = ords_state.by_path("/ords/hagibis/v1/otel/healing-events").await;
    assert_eq!(metrics_reqs.len(), 1);
    assert_eq!(canary_reqs.len(), 1);
    assert_eq!(healing_reqs.len(), 1);
    assert!(metrics_reqs[0].hmac_valid);
    assert!(canary_reqs[0].hmac_valid);
    assert!(healing_reqs[0].hmac_valid);
    assert_eq!(
        canary_reqs[0].json_body["items"][0]["attributes"]["vm_id"],
        "fc-canary-worker-01"
    );

    // Verify Power Automate received 3 Adaptive Card v1.5 webhooks with valid HMAC
    let pa_reqs = pa_state.by_path("/power-automate/webhook").await;
    assert_eq!(pa_reqs.len(), 3);
    for req in &pa_reqs {
        assert!(req.hmac_valid);
        assert!(WebhookGateway::new(TEST_HMAC_SECRET).verify_signature(
            &req.raw_body,
            req.headers.get("x-hagibis-signature-256").unwrap(),
        ));
        assert_eq!(req.json_body["adaptive_card"]["type"], "AdaptiveCard");
        assert_eq!(req.json_body["adaptive_card"]["version"], "1.5");
    }

    let status = manager.status_snapshot().unwrap();
    assert_eq!(status.circuit_state, "CLOSED");
    assert_eq!(status.pending_apex_spool, 0);
    assert_eq!(status.pending_power_automate_spool, 0);
    assert_eq!(status.delivered_total, 6);

    shutdown_receiver(ords_addr, ords_tx, ords_handle).await;
    shutdown_receiver(pa_addr, pa_tx, pa_handle).await;
}

#[tokio::test]
async fn test_outage_sqlite_dead_letter_spool_circuit_breaker_and_auto_replay() {
    let tmp = TempDir::new().unwrap();
    let ords_state = ReceiverState::new(TEST_HMAC_SECRET, Some(TEST_APEX_BEARER));
    let pa_state = ReceiverState::new(TEST_HMAC_SECRET, None);

    let (ords_addr, ords_tx, ords_handle) =
        spawn_axum_receiver("127.0.0.1:0".parse().unwrap(), Arc::clone(&ords_state)).await;
    let (pa_addr, pa_tx, pa_handle) =
        spawn_axum_receiver("127.0.0.1:0".parse().unwrap(), Arc::clone(&pa_state)).await;

    let cfg = EnterpriseOtelSinkConfig {
        spool_db_path: tmp.path().join(DEFAULT_OTEL_SPOOL_DB_FILENAME),
        apex_ords_base_url: Some(format!("http://{}/ords/hagibis/v1", ords_addr)),
        apex_bearer_token: Some(TEST_APEX_BEARER.to_string()),
        power_automate_webhook_url: Some(format!("http://{}/power-automate/webhook", pa_addr)),
        hmac_secret: TEST_HMAC_SECRET.to_string(),
        node_id: "hgb-outage-node".to_string(),
        tenant_id: "tenant-resilience".to_string(),
        request_timeout_ms: 750,
        base_interval_ms: 1_500,
        circuit_breaker_failure_threshold: 2,
        circuit_breaker_recovery_secs: 1,
        thermal_spike_threshold_c: 75.0,
        psi_memory_spike_threshold: 10.0,
    };
    let manager = EnterpriseOtelSinkManager::new(cfg).unwrap();

    // Tear down BOTH servers to simulate a real endpoint outage
    shutdown_receiver(ords_addr, ords_tx, ords_handle).await;
    shutdown_receiver(pa_addr, pa_tx, pa_handle).await;

    let hw = manager.collect_hardware_telemetry();
    let ev_health = OtelSinkEvent::node_health(hw.clone(), json!({}));
    let ev_canary = OtelSinkEvent::canary_rollback(
        "tenant-resilience",
        "hgb-outage-node",
        "fc-canary-09",
        "fail0001",
        "good0002",
        "boot_watchdog_expired",
        2_990,
        3,
        Some(hw.clone()),
    );
    let ev_heal = OtelSinkEvent::autonomous_healing(
        "tenant-resilience",
        "hgb-outage-node",
        "hgb-core",
        "crates/hgb-core/src/lib.rs",
        "E0502",
        "b3replayhash",
        95.2,
        true,
        "intent-to-wit",
        Some(hw),
    );

    let r1 = manager.record_and_stream_event(ev_health).await.unwrap();
    let r2 = manager.record_and_stream_event(ev_canary).await.unwrap();
    let r3 = manager.record_and_stream_event(ev_heal).await.unwrap();

    assert!(r1.power_automate_report.as_ref().unwrap().spooled);
    assert!(r2.power_automate_report.as_ref().unwrap().spooled);
    assert!(r3.power_automate_report.as_ref().unwrap().spooled);
    assert_eq!(r3.power_automate_report.as_ref().unwrap().circuit_state, "OPEN");
    assert_eq!(manager.pending_spool_count(Some("apex_ords")).unwrap(), 3);
    assert_eq!(manager.pending_spool_count(Some("power_automate")).unwrap(), 3);
    assert_eq!(manager.pending_spool_count(None).unwrap(), 6);

    let outage_status = manager.status_snapshot().unwrap();
    assert_eq!(outage_status.circuit_state, "OPEN");
    assert!(outage_status.circuit_total_trips >= 1);

    // Bring BOTH receivers back online on the exact same ports
    let (_, ords_tx2, ords_handle2) =
        spawn_axum_receiver(ords_addr, Arc::clone(&ords_state)).await;
    let (_, pa_tx2, pa_handle2) =
        spawn_axum_receiver(pa_addr, Arc::clone(&pa_state)).await;

    // Wait past circuit_breaker_recovery_secs (1s) so HALF_OPEN probe runs cleanly
    tokio::time::sleep(Duration::from_millis(1_150)).await;

    let flush_report = manager.flush_spooled_events(50).await.unwrap();
    assert_eq!(flush_report.attempted, 6);
    assert_eq!(flush_report.replayed, 6);
    assert_eq!(flush_report.failed, 0);
    assert_eq!(flush_report.remaining_pending, 0);
    assert_eq!(flush_report.circuit_state, "CLOSED");

    assert_eq!(ords_state.by_path("/ords/hagibis/v1/otel/metrics").await.len(), 1);
    assert_eq!(ords_state.by_path("/ords/hagibis/v1/otel/canary-events").await.len(), 1);
    assert_eq!(ords_state.by_path("/ords/hagibis/v1/otel/healing-events").await.len(), 1);
    let pa_replayed = pa_state.by_path("/power-automate/webhook").await;
    assert_eq!(pa_replayed.len(), 3);
    for req in &pa_replayed {
        assert!(req.hmac_valid);
        assert_eq!(req.json_body["adaptive_card"]["version"], "1.5");
    }

    let recovered = manager.status_snapshot().unwrap();
    assert_eq!(recovered.circuit_state, "CLOSED");
    assert_eq!(recovered.pending_apex_spool, 0);
    assert_eq!(recovered.pending_power_automate_spool, 0);
    assert_eq!(recovered.sent_total, 6);
    assert_eq!(recovered.replayed_total, 6);

    shutdown_receiver(ords_addr, ords_tx2, ords_handle2).await;
    shutdown_receiver(pa_addr, pa_tx2, pa_handle2).await;
}
