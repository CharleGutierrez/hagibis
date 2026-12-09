use hgb_compiler::agent_graph_compiler::{
    AgentCapabilityClass, AgentDagEdge, AgentDagNodeSpec, AgentGraphCompileRequest,
    AgentGraphCompiler,
};
use hgb_compiler::intent_to_wit_compiler::IntentCompileBackend;
use hgb_core::error::HgbError;

#[test]
fn test_nl_objective_compiles_validated_wasm_dag_and_cockpit_telemetry() {
    let compiler = AgentGraphCompiler::new();
    let req = AgentGraphCompileRequest::new(
        "swarm-pipeline-alpha",
        "1. Clamp thermal envelope below 80C; 2. Route NPU tensor batch using zero-copy Arrow; 3. Enforce rate quota and verify checksum",
    )
    .with_namespace("prod")
    .with_budgets(120_000, 12.0);

    let compiled = compiler
        .compile_request(&req)
        .expect("NL objective graph compilation should succeed");

    assert_eq!(compiled.nodes.len(), 3);
    assert_eq!(compiled.edges.len(), 2);
    assert_eq!(compiled.allocated_token_budget, 120_000);
    assert!((compiled.allocated_cost_budget_usd - 12.0).abs() < 1e-6);

    for node in &compiled.nodes {
        assert!(node.spec.spiffe_id.starts_with("spiffe://hagibis.mesh/ns/prod/sa/"));
        assert!(node.health_check_passed);
        assert!(node.wasm_bytes.starts_with(b"\0asm"));
        assert!(node.wit_source.contains("interface "));
        assert!(node
            .exported_wit_functions
            .iter()
            .any(|f| f == "hgb-health-check"));
    }

    let telemetry = compiled.to_cockpit_swarm_json();
    let swarm = telemetry["agent_swarm"]
        .as_array()
        .expect("cockpit swarm array");
    assert_eq!(swarm.len(), 3);
    assert_eq!(telemetry["swarm_guardrails"]["token_budget"], 120_000);
}

#[test]
fn test_dag_rejects_cycles_and_budget_overflow() {
    let compiler = AgentGraphCompiler::new();
    let nodes = vec![
        AgentDagNodeSpec {
            node_id: "node-a".to_string(),
            spiffe_id: "spiffe://hagibis.mesh/ns/edge/sa/node-a".to_string(),
            component_name: "node-a".to_string(),
            objective_clause: "clamp thermal envelope".to_string(),
            capabilities: vec![AgentCapabilityClass::TelemetryRead],
            npu_alloc_pct: 30.0,
            token_budget: 60_000,
            cost_budget_usd: 4.0,
        },
        AgentDagNodeSpec {
            node_id: "node-b".to_string(),
            spiffe_id: "spiffe://hagibis.mesh/ns/edge/sa/node-b".to_string(),
            component_name: "node-b".to_string(),
            objective_clause: "compute fnv1a checksum".to_string(),
            capabilities: vec![AgentCapabilityClass::NpuTensorRoute],
            npu_alloc_pct: 30.0,
            token_budget: 60_000,
            cost_budget_usd: 4.0,
        },
    ];

    // Cyclic graph must fail verification.
    let cyclic_edges = vec![
        AgentDagEdge {
            from_node: "node-a".to_string(),
            to_node: "node-b".to_string(),
            channel_wit_interface: "a-b".to_string(),
        },
        AgentDagEdge {
            from_node: "node-b".to_string(),
            to_node: "node-a".to_string(),
            channel_wit_interface: "b-a".to_string(),
        },
    ];
    let err = compiler
        .compile_explicit_graph(
            "cyclic-graph",
            "edge",
            nodes.clone(),
            cyclic_edges,
            150_000,
            10.0,
            IntentCompileBackend::WatFallback,
            false,
        )
        .expect_err("cycle must fail DAG validation");
    assert!(matches!(err, HgbError::Verification(_)));

    // Token overflow must fail verification.
    let err_budget = compiler
        .compile_explicit_graph(
            "overflow-graph",
            "edge",
            nodes,
            vec![],
            50_000,
            10.0,
            IntentCompileBackend::WatFallback,
            false,
        )
        .expect_err("token budget overflow must fail");
    assert!(matches!(err_budget, HgbError::Verification(_)));
}
