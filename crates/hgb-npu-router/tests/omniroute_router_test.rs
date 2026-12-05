//! Integration tests for Omniroute Universal Cost/Latency/Privacy LLM+NPU Router.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use hgb_npu_router::governor_bridge::GovernorBridge;
use hgb_npu_router::omniroute_router::{
    scan_prompt_privacy, CandidateRejectionReason, OmniDispatchMode, OmniModelEndpoint,
    OmniProviderKind, OmnirouteRequest, OmnirouteRouter, OmnirouteRouterConfig,
    PiiFindingKind, PrivacySensitivity, TaskComplexity,
};

fn build_balanced_test_endpoints() -> Vec<OmniModelEndpoint> {
    vec![
        OmniModelEndpoint {
            model_id: "hgb-npu-int8".to_string(),
            provider: OmniProviderKind::LocalSiliconNpu,
            cost_per_1m_input_usd: 0.0,
            cost_per_1m_output_usd: 0.0,
            max_context_tokens: 8_192,
            baseline_latency_ms: 1.8,
            quality_score: 0.56,
            supports_tools: false,
            is_airgapped: true,
            endpoint_url: None,
            api_key_env: None,
        },
        OmniModelEndpoint {
            model_id: "qwen2.5-coder:7b".to_string(),
            provider: OmniProviderKind::LocalOllama,
            cost_per_1m_input_usd: 0.0,
            cost_per_1m_output_usd: 0.0,
            max_context_tokens: 32_768,
            baseline_latency_ms: 42.0,
            quality_score: 0.74,
            supports_tools: true,
            is_airgapped: true,
            endpoint_url: None,
            api_key_env: None,
        },
        OmniModelEndpoint {
            model_id: "gpt-4o-mini".to_string(),
            provider: OmniProviderKind::OpenAi,
            cost_per_1m_input_usd: 0.15,
            cost_per_1m_output_usd: 0.60,
            max_context_tokens: 128_000,
            baseline_latency_ms: 110.0,
            quality_score: 0.85,
            supports_tools: true,
            is_airgapped: false,
            endpoint_url: Some("https://api.openai.com/v1/chat/completions".to_string()),
            api_key_env: Some("OPENAI_API_KEY".to_string()),
        },
        OmniModelEndpoint {
            model_id: "deepseek-chat".to_string(),
            provider: OmniProviderKind::DeepSeek,
            cost_per_1m_input_usd: 0.27,
            cost_per_1m_output_usd: 1.10,
            max_context_tokens: 65_536,
            baseline_latency_ms: 145.0,
            quality_score: 0.89,
            supports_tools: true,
            is_airgapped: false,
            endpoint_url: Some("https://api.deepseek.com/chat/completions".to_string()),
            api_key_env: Some("DEEPSEEK_API_KEY".to_string()),
        },
        OmniModelEndpoint {
            model_id: "claude-3-7-sonnet".to_string(),
            provider: OmniProviderKind::Anthropic,
            cost_per_1m_input_usd: 3.00,
            cost_per_1m_output_usd: 15.00,
            max_context_tokens: 200_000,
            baseline_latency_ms: 260.0,
            quality_score: 0.96,
            supports_tools: true,
            is_airgapped: false,
            endpoint_url: Some("https://api.anthropic.com/v1/messages".to_string()),
            api_key_env: Some("ANTHROPIC_API_KEY".to_string()),
        },
    ]
}

#[test]
fn test_pii_and_secret_scanner_detects_all_sensitive_classes() {
    let aws_scan = scan_prompt_privacy("Deploy using AKIAIOSFODNN7EXAMPLE in us-east-1", None);
    assert_eq!(aws_scan.detected_sensitivity, PrivacySensitivity::ConfidentialPii);
    assert!(aws_scan.airgap_enforced);
    assert!(aws_scan
        .findings
        .iter()
        .any(|f| f.kind == PiiFindingKind::AwsAccessKey));

    let jwt_scan = scan_prompt_privacy(
        "Decode token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        None,
    );
    assert_eq!(jwt_scan.detected_sensitivity, PrivacySensitivity::ConfidentialPii);
    assert!(jwt_scan
        .findings
        .iter()
        .any(|f| f.kind == PiiFindingKind::JwtToken));

    let pem_scan = scan_prompt_privacy(
        "Inspect key:\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQE\n-----END PRIVATE KEY-----",
        None,
    );
    assert_eq!(pem_scan.detected_sensitivity, PrivacySensitivity::ConfidentialPii);
    assert!(pem_scan
        .findings
        .iter()
        .any(|f| f.kind == PiiFindingKind::PemPrivateKey));

    let pwd_scan = scan_prompt_privacy(
        "Connect with db_password=MyInternalProdPass99! and postgres://svc:topsecret@10.1.2.3/app",
        None,
    );
    assert_eq!(pwd_scan.detected_sensitivity, PrivacySensitivity::ConfidentialPii);
    assert!(pwd_scan
        .findings
        .iter()
        .any(|f| f.kind == PiiFindingKind::InternalPassword));
    assert!(pwd_scan
        .findings
        .iter()
        .any(|f| f.kind == PiiFindingKind::ConnectionCredential));

    let email_ssn_scan = scan_prompt_privacy(
        "Notify jane.doe@internal-bank.com regarding SSN 123-45-6789 before Friday.",
        None,
    );
    assert_eq!(
        email_ssn_scan.detected_sensitivity,
        PrivacySensitivity::ConfidentialPii
    );
    assert!(email_ssn_scan
        .findings
        .iter()
        .any(|f| f.kind == PiiFindingKind::EmailAddress));
    assert!(email_ssn_scan
        .findings
        .iter()
        .any(|f| f.kind == PiiFindingKind::Ssn));

    // Clean prompt stays Public unless explicitly overridden
    let clean_scan = scan_prompt_privacy("Summarize binary search complexity in Rust.", None);
    assert_eq!(clean_scan.detected_sensitivity, PrivacySensitivity::Public);
    assert!(!clean_scan.airgap_enforced);

    // Override cannot downgrade real detected secrets
    let downgrade_attempt = scan_prompt_privacy(
        "Inspect AKIAIOSFODNN7EXAMPLE",
        Some(PrivacySensitivity::Public),
    );
    assert_eq!(
        downgrade_attempt.effective_sensitivity,
        PrivacySensitivity::ConfidentialPii
    );
    assert!(downgrade_attempt.airgap_enforced);
}

#[test]
fn test_airgap_privacy_firewall_blocks_all_external_cloud_providers() {
    let router = OmnirouteRouter::new(
        build_balanced_test_endpoints(),
        OmnirouteRouterConfig::default(),
    );
    router.set_thermal_override_c(Some(45.0));

    // DeepArchitecture normally favors Anthropic/DeepSeek, but prompt holds an AWS key + SSN
    let req = OmnirouteRequest::new(
        "task-airgap-1",
        "Audit terraform config with AKIAIOSFODNN7EXAMPLE and customer SSN 123-45-6789",
        TaskComplexity::DeepArchitecture,
    )
    .with_budget_usd(5.0)
    .with_max_latency_ms(5_000.0)
    .with_privacy_override(PrivacySensitivity::Public); // firewall must ignore downgrade!

    let decision = router.route(&req).expect("airgapped local route must succeed");
    assert!(decision.privacy_report.airgap_enforced);
    assert!(
        decision.selected_provider.is_local_airgapped(),
        "ConfidentialPii prompt must NEVER route outside local airgap, got {:?}",
        decision.selected_provider
    );
    assert_eq!(decision.selected_model, "qwen2.5-coder:7b");

    // Verify all external cloud candidates were explicitly blocked by AirgapFirewallBlocked
    for cand in &decision.candidate_scores {
        if !cand.provider.is_local_airgapped() {
            assert!(!cand.eligible);
            assert_eq!(
                cand.rejection_reason,
                Some(CandidateRejectionReason::AirgapFirewallBlocked)
            );
        }
    }

    // Explicit ConfidentialPii override on clean text also enforces airgap
    let override_req = OmnirouteRequest::new(
        "task-airgap-2",
        "Refactor internal proprietary pricing formula",
        TaskComplexity::CodePatch,
    )
    .with_privacy_override(PrivacySensitivity::ConfidentialPii)
    .with_budget_usd(5.0);

    let override_decision = router.route(&override_req).expect("override airgap route");
    assert!(override_decision.selected_provider.is_local_airgapped());
    assert!(override_decision.privacy_report.airgap_enforced);
}

#[test]
fn test_pareto_budget_latency_and_context_switching() {
    let router = OmnirouteRouter::new(
        build_balanced_test_endpoints(),
        OmnirouteRouterConfig::default(),
    );
    router.set_thermal_override_c(Some(42.0));

    // 1. Generous budget + DeepArchitecture -> selects top quality Anthropic model
    let high_q_req = OmnirouteRequest::new(
        "task-pareto-1",
        "Design distributed consensus protocol with formal invariants",
        TaskComplexity::DeepArchitecture,
    )
    .with_token_estimates(2_000, 2_000)
    .with_budget_usd(0.50)
    .with_max_latency_ms(1_000.0);

    let d1 = router.route(&high_q_req).unwrap();
    assert_eq!(d1.selected_provider, OmniProviderKind::Anthropic);
    assert!(d1.candidate_scores.iter().any(|c| c.is_pareto_optimal));

    // 2. Tighter budget ($0.005) excludes Anthropic (~$0.036) and switches to DeepSeek/OpenAI
    let mid_budget_req = high_q_req.clone().with_budget_usd(0.005);
    let d2 = router.route(&mid_budget_req).unwrap();
    assert_ne!(d2.selected_provider, OmniProviderKind::Anthropic);
    let anthropic_eval = d2
        .candidate_scores
        .iter()
        .find(|c| c.provider == OmniProviderKind::Anthropic)
        .unwrap();
    assert_eq!(
        anthropic_eval.rejection_reason,
        Some(CandidateRejectionReason::BudgetExceeded)
    );
    assert!(matches!(
        d2.selected_provider,
        OmniProviderKind::DeepSeek | OmniProviderKind::OpenAi
    ));

    // 3. Zero-cost strict budget ($0.0) forces $0 local execution
    let zero_budget_req = OmnirouteRequest::new(
        "task-pareto-3",
        "Write Rust parser helper",
        TaskComplexity::CodePatch,
    )
    .with_token_estimates(1_000, 500)
    .with_budget_usd(0.0);
    let d3 = router.route(&zero_budget_req).unwrap();
    assert_eq!(d3.estimated_cost_usd, 0.0);
    assert!(d3.selected_provider.is_local_airgapped());

    // 4. Tight 10ms SLA + SimpleClassify switches cleanly to ultra-fast LocalSiliconNpu (1.8ms)
    let low_lat_req = OmnirouteRequest::new(
        "task-pareto-4",
        "Classify sentiment: fast and clean!",
        TaskComplexity::SimpleClassify,
    )
    .with_token_estimates(64, 16)
    .with_max_latency_ms(10.0)
    .with_budget_usd(0.10);
    let d4 = router.route(&low_lat_req).unwrap();
    assert_eq!(d4.selected_provider, OmniProviderKind::LocalSiliconNpu);
    assert!(d4.expected_latency_ms <= 10.0);

    // 5. Large context exceeding NPU 8k window marks NPU ContextWindowExceeded
    let big_ctx_req = OmnirouteRequest::new(
        "task-pareto-5",
        "Analyze entire workspace file",
        TaskComplexity::CodePatch,
    )
    .with_token_estimates(14_000, 1_000)
    .with_budget_usd(0.20)
    .with_max_latency_ms(1_000.0);
    let d5 = router.route(&big_ctx_req).unwrap();
    let npu_eval = d5
        .candidate_scores
        .iter()
        .find(|c| c.provider == OmniProviderKind::LocalSiliconNpu)
        .unwrap();
    assert_eq!(
        npu_eval.rejection_reason,
        Some(CandidateRejectionReason::ContextWindowExceeded)
    );
}

#[test]
fn test_thermal_degradation_offload_with_sysfs_and_airgap() {
    // Use real temporary sysfs thermal directory via GovernorBridge
    let temp_sysfs = tempfile::tempdir().unwrap();
    let tz_dir = temp_sysfs.path().join("class/thermal/thermal_zone0");
    fs::create_dir_all(&tz_dir).unwrap();
    fs::write(tz_dir.join("type"), "x86_pkg_temp\n").unwrap();
    fs::write(tz_dir.join("temp"), "42000\n").unwrap(); // 42.0°C cool

    let governor = GovernorBridge::new(
        PathBuf::from("nonexistent-governor.sh"),
        temp_sysfs.path().join("gov_state.json"),
        temp_sysfs.path().to_path_buf(),
    );

    let router = OmnirouteRouter::with_governor(
        build_balanced_test_endpoints(),
        OmnirouteRouterConfig::default(),
        governor,
    );

    // At 42°C with tight budget favoring local Ollama for CodePatch
    let public_patch = OmnirouteRequest::new(
        "task-thermal-public",
        "Implement checksum helper in Rust",
        TaskComplexity::CodePatch,
    )
    .with_token_estimates(800, 400)
    .with_budget_usd(0.01)
    .with_max_latency_ms(500.0);

    let cool_decision = router.route(&public_patch).unwrap();
    assert!(cool_decision.thermal_temp_c < 50.0);
    assert!(!cool_decision.thermal_offload_active);

    // Spike CPU thermal sensor to 88.0°C (critical throttling)
    fs::write(tz_dir.join("temp"), "88000\n").unwrap();

    let hot_public_decision = router.route(&public_patch).unwrap();
    assert!(hot_public_decision.thermal_temp_c >= 85.0);
    assert!(hot_public_decision.thermal_offload_active);
    assert_ne!(
        hot_public_decision.selected_provider,
        OmniProviderKind::LocalOllama,
        "Hot laptop must offload heavy LocalOllama inference"
    );

    // Under ConfidentialPii + 88°C, cloud is STILL blocked; must offload LocalOllama -> LocalSiliconNpu!
    let secret_patch = OmnirouteRequest::new(
        "task-thermal-airgap",
        "Rotate internal db_password=SuperSecret99! in helper",
        TaskComplexity::CodePatch,
    )
    .with_token_estimates(500, 256)
    .with_budget_usd(1.0)
    .with_max_latency_ms(500.0);

    let hot_airgap_decision = router.route(&secret_patch).unwrap();
    assert!(hot_airgap_decision.privacy_report.airgap_enforced);
    assert!(hot_airgap_decision.thermal_offload_active);
    assert_eq!(
        hot_airgap_decision.selected_provider,
        OmniProviderKind::LocalSiliconNpu
    );
}

#[test]
fn test_ewma_latency_adaptation_and_circuit_breaker() {
    let endpoints = vec![
        OmniModelEndpoint {
            model_id: "fast-openai-a".to_string(),
            provider: OmniProviderKind::OpenAi,
            cost_per_1m_input_usd: 0.15,
            cost_per_1m_output_usd: 0.60,
            max_context_tokens: 128_000,
            baseline_latency_ms: 80.0,
            quality_score: 0.86,
            supports_tools: true,
            is_airgapped: false,
            endpoint_url: None,
            api_key_env: None,
        },
        OmniModelEndpoint {
            model_id: "steady-deepseek-b".to_string(),
            provider: OmniProviderKind::DeepSeek,
            cost_per_1m_input_usd: 0.15,
            cost_per_1m_output_usd: 0.60,
            max_context_tokens: 128_000,
            baseline_latency_ms: 120.0,
            quality_score: 0.86,
            supports_tools: true,
            is_airgapped: false,
            endpoint_url: None,
            api_key_env: None,
        },
    ];

    let router = OmnirouteRouter::new(endpoints, OmnirouteRouterConfig::default());
    router.set_thermal_override_c(Some(40.0));

    let req = OmnirouteRequest::new(
        "task-ewma",
        "Optimize hash map lookup",
        TaskComplexity::CodePatch,
    )
    .with_budget_usd(0.10)
    .with_max_latency_ms(400.0);

    // Initially fast-openai-a (80ms) beats steady-deepseek-b (120ms)
    let initial = router.route(&req).unwrap();
    assert_eq!(initial.selected_model, "fast-openai-a");

    // Feed degraded latency observations to fast-openai-a (950ms spikes)
    for _ in 0..4 {
        router.record_observation("fast-openai-a", OmniProviderKind::OpenAi, 950.0, true, 0.001);
    }

    // EWMA shifts router cleanly to steady-deepseek-b
    let adapted = router.route(&req).unwrap();
    assert_eq!(adapted.selected_model, "steady-deepseek-b");

    let snap = router.telemetry_snapshot();
    assert!(snap.cumulative_spend_usd >= 0.004);
    let openai_stats = snap
        .providers
        .iter()
        .find(|p| p.provider == OmniProviderKind::OpenAi)
        .unwrap();
    assert!(openai_stats.ewma_latency_ms.unwrap() > 400.0);

    // Trip circuit breaker on DeepSeek (3 consecutive failures)
    for _ in 0..3 {
        router.record_observation(
            "steady-deepseek-b",
            OmniProviderKind::DeepSeek,
            150.0,
            false,
            0.0,
        );
    }

    let after_trip = router.route(&req).unwrap();
    let ds_eval = after_trip
        .candidate_scores
        .iter()
        .find(|c| c.provider == OmniProviderKind::DeepSeek)
        .unwrap();
    assert_eq!(
        ds_eval.rejection_reason,
        Some(CandidateRejectionReason::CircuitBreakerOpen)
    );
    assert_eq!(after_trip.selected_model, "fast-openai-a");

    // Resetting restores DeepSeek eligibility
    router.reset_circuit_breaker(OmniProviderKind::DeepSeek);
    let after_reset = router.route(&req).unwrap();
    assert_eq!(after_reset.selected_model, "steady-deepseek-b");
}

#[tokio::test]
async fn test_live_openai_compatible_http_dispatch_via_tcp_listener() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral loopback HTTP server");
    let addr = listener.local_addr().unwrap();

    let captured_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured_requests);

    let server_task = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let mut total = Vec::new();
            loop {
                match socket.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        total.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&total);
                        if let Some(hdr_end) = text.find("\r\n\r\n") {
                            let headers = &text[..hdr_end];
                            let content_len = headers
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            if total.len() >= hdr_end + 4 + content_len {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }

            let raw_req = String::from_utf8_lossy(&total).to_string();
            captured_clone.lock().unwrap().push(raw_req);

            let resp_json = serde_json::json!({
                "id": "chatcmpl-omniroute-live-1",
                "object": "chat.completion",
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "Verified Pareto HTTP response from live OpenAI-compatible server."
                    },
                    "finish_reason": "stop"
                }],
                "usage": {
                    "prompt_tokens": 120,
                    "completion_tokens": 32,
                    "total_tokens": 152
                }
            })
            .to_string();

            let http_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_json.len(),
                resp_json
            );
            let _ = socket.write_all(http_resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    let live_endpoint = OmniModelEndpoint {
        model_id: "live-gpt-4o-mini".to_string(),
        provider: OmniProviderKind::OpenAi,
        cost_per_1m_input_usd: 0.15,
        cost_per_1m_output_usd: 0.60,
        max_context_tokens: 128_000,
        baseline_latency_ms: 15.0,
        quality_score: 0.92,
        supports_tools: true,
        is_airgapped: false,
        endpoint_url: Some(format!("http://{}/v1/chat/completions", addr)),
        api_key_env: None,
    };

    let npu_fallback = OmniModelEndpoint {
        model_id: "hgb-npu-fallback".to_string(),
        provider: OmniProviderKind::LocalSiliconNpu,
        cost_per_1m_input_usd: 0.0,
        cost_per_1m_output_usd: 0.0,
        max_context_tokens: 8_192,
        baseline_latency_ms: 2.0,
        quality_score: 0.50,
        supports_tools: false,
        is_airgapped: true,
        endpoint_url: None,
        api_key_env: None,
    };

    let router = OmnirouteRouter::new(
        vec![live_endpoint, npu_fallback],
        OmnirouteRouterConfig::default(),
    );
    router.set_thermal_override_c(Some(44.0));

    let req = OmnirouteRequest::new(
        "task-live-http",
        "Explain zero-copy ring buffer memory barriers concisely.",
        TaskComplexity::DeepArchitecture,
    )
    .with_budget_usd(0.10)
    .with_max_latency_ms(1_000.0);

    let resp = router.dispatch(&req).await.expect("live HTTP dispatch must succeed");
    assert!(resp.live_http_dispatched);
    assert_eq!(resp.dispatch_mode, OmniDispatchMode::LiveHttpEndpoint);
    assert_eq!(resp.http_status, Some(200));
    assert_eq!(resp.executed_model, "live-gpt-4o-mini");
    assert_eq!(
        resp.response_text,
        "Verified Pareto HTTP response from live OpenAI-compatible server."
    );
    assert!(resp.actual_cost_usd > 0.0);

    server_task.await.unwrap();

    // Assert the live server actually received valid POST /v1/chat/completions JSON
    let received = captured_requests.lock().unwrap();
    assert_eq!(received.len(), 1);
    let raw = &received[0];
    assert!(raw.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"));
    let (_, body) = raw.split_once("\r\n\r\n").unwrap();
    let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(parsed["model"], "live-gpt-4o-mini");
    assert_eq!(parsed["messages"][0]["role"], "user");
    assert!(parsed["messages"][0]["content"]
        .as_str()
        .unwrap()
        .contains("zero-copy ring buffer"));

    // Now test confidential PII request with the SAME router:
    // airgap firewall must block the HTTP endpoint and dispatch locally with zero network egress!
    let secret_req = OmnirouteRequest::new(
        "task-live-airgap-block",
        "Check jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig123456",
        TaskComplexity::CodePatch,
    );
    let secret_resp = router.dispatch(&secret_req).await.unwrap();
    assert!(!secret_resp.live_http_dispatched);
    assert_eq!(secret_resp.dispatch_mode, OmniDispatchMode::LocalNpuDeterministic);
    assert_eq!(secret_resp.executed_provider, OmniProviderKind::LocalSiliconNpu);
}
