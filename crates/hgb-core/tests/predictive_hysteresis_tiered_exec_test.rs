use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use hgb_core::adaptive_pid_circuit_breaker::{
    AdaptivePidCircuitBreaker, CircuitBreakerConfig, CircuitState,
};
use hgb_core::hybrid_sandbox_tier::{WorkloadClassification, WorkloadSpec};
use hgb_core::mojo_governor_bridge::global_mojo_governor;
use hgb_core::tiered_execution_scheduler::{
    ExecutionTierTarget, TieredExecutionScheduler, TieredSchedulerConfig, TieredTaskSpec,
};

type HmacSha256 = Hmac<Sha256>;

#[test]
fn test_predictive_hysteresis_suppresses_chatter_and_preempts_spikes() {
    let mut cfg = CircuitBreakerConfig::default();
    cfg.pid.min_trip_dwell_secs = 1.0;
    let breaker = AdaptivePidCircuitBreaker::new(cfg);

    let skill_id = "hgb-predictive-hysteresis-test";
    let gov = global_mojo_governor();
    let expected_accel = std::path::Path::new("/home/toshiba/hagibis/target/release/libhgb_mojo_governor.so").exists()
        || std::path::Path::new("/home/toshiba/lib/libhgb_mojo_governor.so").exists();

    // 1. Measured risk oscillates inside deadband [0.28, 0.58) while predicted risks remain low.
    // Predictive hysteresis should suppress chatter and keep circuit Closed without flapping!
    let oscillating_risks = [0.32, 0.53, 0.30, 0.54, 0.29, 0.52, 0.33, 0.51];
    let mut last_receipt = None;
    for (idx, &risk) in oscillating_risks.iter().enumerate() {
        let receipt = breaker.evaluate_with_mojo_predictive_hysteresis(
            skill_id,
            risk,
            0.12,
            0.14,
            0.72,
            0.28,
            1.6,
            100.0 + (idx as f64) * 0.5,
        );
        assert_eq!(
            receipt.next_state,
            CircuitState::Closed,
            "Deadband oscillation at step {} (risk={:.2}) must NOT chatter-trip",
            idx,
            risk
        );
        if expected_accel {
            assert!(
                receipt.is_mojo_accelerated,
                "Expected compiled libhgb_mojo_governor.so acceleration (bridge={})",
                gov.has_predictive_hysteresis()
            );
        }
        last_receipt = Some(receipt);
    }

    let calm_receipt = last_receipt.unwrap();
    assert!(
        calm_receipt.oscillations_dampened >= 4,
        "Expected deadband oscillations dampened >= 4, got {}",
        calm_receipt.oscillations_dampened
    );
    assert_eq!(calm_receipt.preemptive_interventions, 0);

    // 2. Inject imminent predicted failure + resource spike (pred_fail=0.90, pred_spike=0.88)
    // even while measured_risk (0.48) has NOT yet crossed hyst_upper_deadband (0.72).
    // Predictive governor must intervene preemptively before threshold breach!
    let mut preempt_receipt = None;
    for step_idx in 0..4 {
        let receipt = breaker.evaluate_with_mojo_predictive_hysteresis(
            skill_id,
            0.48,
            0.90,
            0.88,
            0.72,
            0.28,
            1.2,
            106.0 + (step_idx as f64) * 1.25,
        );
        preempt_receipt = Some(receipt);
    }

    let preempt = preempt_receipt.unwrap();
    assert!(
        matches!(preempt.next_state, CircuitState::HalfOpen | CircuitState::Open),
        "High predicted failure/spike must preemptively transition out of Closed, got {:?}",
        preempt.next_state
    );
    assert!(
        preempt.preemptive_interventions >= 1,
        "Expected preemptive_interventions >= 1, got {}",
        preempt.preemptive_interventions
    );

    // 3. Operator override cleanly resets back to Closed
    let overridden = breaker.force_operator_circuit_state(skill_id, CircuitState::Closed, 200.0);
    assert_eq!(overridden, CircuitState::Closed);
}

#[tokio::test]
async fn test_tiered_execution_wasm_escalation_and_authenticated_edge_http() {
    let secret = "test-edge-hmac-secret-0123456789abcdef";

    // Spin up a real TCP HTTP/1.1 test server acting as Cloudflare Edge Worker endpoint
    // that parses HTTP headers + body and cryptographically verifies x-hagibis-signature-256.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind edge mock");
    let edge_addr = listener.local_addr().unwrap();
    let captured_dispatches: Arc<Mutex<Vec<(String, String, bool)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured_dispatches);
    let secret_owned = secret.to_string();

    let server_handle = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        let s = String::from_utf8_lossy(&buf);
                        if let Some(hdr_end) = s.find("\r\n\r\n") {
                            let hdr_str = &s[..hdr_end];
                            let content_len = hdr_str
                                .lines()
                                .find_map(|l| {
                                    let mut parts = l.splitn(2, ':');
                                    let k = parts.next()?.trim().to_ascii_lowercase();
                                    let v = parts.next()?.trim();
                                    if k == "content-length" {
                                        v.parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            if buf.len() >= hdr_end + 4 + content_len {
                                let req_line = hdr_str.lines().next().unwrap_or("").to_string();
                                let sig_hdr = hdr_str
                                    .lines()
                                    .find_map(|l| {
                                        let mut parts = l.splitn(2, ':');
                                        let k = parts.next()?.trim().to_ascii_lowercase();
                                        let v = parts.next()?.trim();
                                        if k == "x-hagibis-signature-256" {
                                            Some(v.to_string())
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or_default();
                                let body_bytes = &buf[hdr_end + 4..hdr_end + 4 + content_len];
                                let body_str = String::from_utf8_lossy(body_bytes).to_string();

                                let hex_sig = sig_hdr.strip_prefix("sha256=").unwrap_or(&sig_hdr);
                                let mut mac =
                                    HmacSha256::new_from_slice(secret_owned.as_bytes()).unwrap();
                                mac.update(body_bytes);
                                let expected_hex = hex::encode(mac.finalize().into_bytes());
                                let sig_ok = !hex_sig.is_empty() && hex_sig == expected_hex;

                                captured_clone
                                    .lock()
                                    .unwrap()
                                    .push((req_line, body_str, sig_ok));

                                let resp_json = r#"{"success":true,"status":"executed_at_edge","wire_protocol":"HGBQ_v1"}"#;
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    resp_json.len(),
                                    resp_json
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                                let _ = stream.shutdown().await;
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    });

    let workspace = TempDir::new().unwrap();
    let cfg = TieredSchedulerConfig {
        workspace_root: PathBuf::from(workspace.path()),
        edge_worker_url: Some(format!("http://{}", edge_addr)),
        edge_hmac_secret: secret.to_string(),
        thermal_offload_threshold_c: 82.0,
        cpu_load_offload_threshold: 0.90,
        edge_http_timeout_ms: 3000,
    };
    let scheduler = TieredExecutionScheduler::new(cfg).expect("scheduler init");

    // 1. Tier 1 NanoWasm execution
    let mut wat_wl = WorkloadSpec::wat(
        r#"(module (func (export "main") (result i32) i32.const 19 i32.const 23 i32.add))"#,
    );
    wat_wl.entrypoint = Some("main".to_string());
    let wat_spec = TieredTaskSpec {
        task_id: "tier1-wat-add".to_string(),
        workload: wat_wl,
        ..Default::default()
    };
    let receipt1 = scheduler
        .schedule_and_execute(&wat_spec)
        .await
        .expect("tier 1 WAT execute");
    assert_eq!(receipt1.planned_tier, ExecutionTierTarget::WasmtimeZigKernel);
    assert_eq!(receipt1.tier_used, ExecutionTierTarget::WasmtimeZigKernel);
    assert_eq!(receipt1.exit_code, 42);
    assert!(receipt1.escalated_from.is_none());

    // 2. Capability fault escalation: planned Tier 1 safe plugin -> capability fault -> Tier 2 MicroVM
    let mut esc_wl = WorkloadSpec::safe_plugin("echo 'Escalated cleanly to Tier 2'", "bash");
    esc_wl.classification = Some(WorkloadClassification::SafePluginEvaluation);
    esc_wl.requires_host_capabilities = true;
    let esc_spec = TieredTaskSpec {
        task_id: "tier1-to-tier2-esc".to_string(),
        workload: esc_wl,
        allow_tier_escalation: true,
        ..Default::default()
    };
    let receipt2 = scheduler
        .schedule_and_execute(&esc_spec)
        .await
        .expect("tier escalation execute");
    assert_eq!(receipt2.planned_tier, ExecutionTierTarget::WasmtimeZigKernel);
    assert_eq!(receipt2.tier_used, ExecutionTierTarget::FirecrackerMicroVm);
    assert_eq!(
        receipt2.escalated_from,
        Some(ExecutionTierTarget::WasmtimeZigKernel)
    );
    assert!(receipt2.stdout.contains("Escalated cleanly"));

    // 3. Direct Tier 2 privileged shell execution
    let vm_spec = TieredTaskSpec {
        task_id: "tier2-shell".to_string(),
        workload: WorkloadSpec::shell("echo 'Direct Firecracker Tier 2 ok'"),
        ..Default::default()
    };
    let receipt3 = scheduler
        .schedule_and_execute(&vm_spec)
        .await
        .expect("tier 2 shell execute");
    assert_eq!(receipt3.tier_used, ExecutionTierTarget::FirecrackerMicroVm);
    assert!(receipt3.stdout.contains("Direct Firecracker Tier 2 ok"));

    // 4. Tier 3 Cloudflare Edge Worker authenticated HTTP POST dispatch
    let edge_spec = TieredTaskSpec {
        task_id: "tier3-edge-offload".to_string(),
        workload: WorkloadSpec::safe_plugin("edge_reason()", "edge-wasm"),
        edge_routable: true,
        host_thermal_c: 88.0,
        allow_edge_local_fallback: false,
        ..Default::default()
    };
    let receipt4 = scheduler
        .schedule_and_execute(&edge_spec)
        .await
        .expect("edge dispatch must succeed");
    assert_eq!(
        receipt4.planned_tier,
        ExecutionTierTarget::CloudflareEdgeWorker
    );
    assert_eq!(receipt4.tier_used, ExecutionTierTarget::CloudflareEdgeWorker);
    assert_eq!(receipt4.edge_http_status, Some(200));
    assert!(receipt4.hgbq_frame_bytes.unwrap_or(0) >= 100);

    let _ = server_handle.await;
    let records = captured_dispatches.lock().unwrap();
    assert_eq!(records.len(), 1, "Expected 1 HTTP dispatch received by edge mock");
    assert!(records[0].0.contains("POST /api/edge/"));
    assert!(records[0].1.contains("tier3-edge-offload"));
    assert!(records[0].2, "Edge server MUST verify valid HMAC-SHA256 header");

    let tel = scheduler.telemetry();
    assert_eq!(tel.wasm_executions, 1);
    assert_eq!(tel.microvm_executions, 2);
    assert_eq!(tel.edge_worker_dispatches, 1);
    assert_eq!(tel.capability_escalations, 1);
}
