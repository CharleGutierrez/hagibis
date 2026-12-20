//! Integration tests for Hermes-style decentralized multi-agent swarm orchestrator.

use hgb_autopoietic::hermes_reflection::{RemediationAction, ToolFailureSignal};
use hgb_daemon::swarm_orchestrator::{
    NpuTelemetryInput, SwarmAgentRole, SwarmOrchestrator, SwarmPeerSpec,
};

#[test]
fn test_swarm_role_negotiation_task_decomposition_and_pid_regulation() {
    let mut orch = SwarmOrchestrator::new("node-alpha", 3, 16_000);
    orch.register_peer(SwarmPeerSpec {
        peer_id: "peer-npu-1".to_string(),
        preferred_roles: vec![SwarmAgentRole::Planner, SwarmAgentRole::ReflectionGuard],
        current_load: 0.15,
        reliability: 0.99,
        max_token_budget: 16_000,
        has_npu: true,
        healthy: true,
    });
    orch.register_peer(SwarmPeerSpec {
        peer_id: "peer-web-1".to_string(),
        preferred_roles: vec![SwarmAgentRole::BrowserAgent, SwarmAgentRole::Executor],
        current_load: 0.25,
        reliability: 0.96,
        max_token_budget: 8_000,
        has_npu: false,
        healthy: true,
    });
    orch.register_peer(SwarmPeerSpec {
        peer_id: "peer-unhealthy".to_string(),
        preferred_roles: vec![SwarmAgentRole::Verifier],
        current_load: 0.0,
        reliability: 1.0,
        max_token_budget: 8_000,
        has_npu: true,
        healthy: false,
    });

    // Nominal NPU telemetry grants high token budget & frequency
    let (tasks_nom, dir_nom) = orch.decompose_goal(
        "Browse ERP portal DOM and extract open invoice summaries",
        NpuTelemetryInput {
            npu_util_pct: 30.0,
            thermal_c: 52.0,
            mem_psi_pct: 1.0,
            latency_ms: 20.0,
            dt_s: 0.05,
        },
    );
    assert!(tasks_nom.iter().any(|t| t.role == SwarmAgentRole::BrowserAgent));
    assert_eq!(tasks_nom.len(), 5);
    assert!(!dir_nom.throttled);
    // Unhealthy peer must never be negotiated
    assert!(tasks_nom
        .iter()
        .all(|t| t.assigned_peer.as_deref() != Some("peer-unhealthy")));

    // Heavy NPU thermal/latency spike MUST throttle token budget & frequency via PID anti-windup
    let (_tasks_hot, dir_hot) = orch.decompose_goal(
        "Compile Wasm plugin",
        NpuTelemetryInput {
            npu_util_pct: 98.0,
            thermal_c: 89.0,
            mem_psi_pct: 35.0,
            latency_ms: 260.0,
            dt_s: 0.05,
        },
    );
    assert!(dir_hot.throttled);
    assert!(dir_hot.token_budget < dir_nom.token_budget);
    assert!(dir_hot.max_freq_hz < dir_nom.max_freq_hz);

    // Self-reflection loop handles failure cleanly
    let sig = ToolFailureSignal::new(
        "swarm_executor",
        "microsoft_graph",
        "fetch_inbox",
        Some(401),
        "OAuth token expired",
        40.0,
        true,
        1,
    );
    let dec = orch.reflect_failure(&sig);
    assert_eq!(dec.action, RemediationAction::RefreshOAuthToken);
    assert_eq!(orch.reflections_triggered, 1);

    // Raft quorum check
    assert!(!orch.quorum.record_ack("node-alpha", 1).unwrap());
    assert!(orch.quorum.record_ack("peer-npu-1", 1).unwrap());
    assert!(orch.quorum.authorize_commit(1).is_ok());
}
