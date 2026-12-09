//! Natural Language Objective-to-Wasm Agent Graph Compiler (`agent_graph_compiler`).
//!
//! Translates multi-stage natural-language agent objectives into validated Directed
//! Acyclic Graphs (`AgentDagGraph`), enforces Kahn's topological acyclicity and
//! token/cost budget guardrails, synthesizes & formally verifies strict WIT capability
//! interfaces, and compiles each agent node into a verified `.wasm` binary via
//! [`IntentToWitCompiler`].

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use hgb_core::error::{HgbError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::intent_to_wit_compiler::{
    CompiledIntentArtifact, IntentCompileBackend, IntentCompileRequest, IntentToWitCompiler,
    IntentToWitConfig, IntentWasmVal,
};
use crate::unslop_sanitizer::{UnslopMode, UnslopSanitizer};

/// Capability class declared on an agent node's WIT boundary.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AgentCapabilityClass {
    TelemetryRead,
    ArrowZeroCopyIpc,
    NpuTensorRoute,
    ModelRegistryRead,
    WasmPluginInvoke,
    MeshGossipSync,
    SandboxedStorage,
}

impl AgentCapabilityClass {
    pub fn wit_tag(&self) -> &'static str {
        match self {
            Self::TelemetryRead => "cap:telemetry-read",
            Self::ArrowZeroCopyIpc => "cap:arrow-ipc-zerocopy",
            Self::NpuTensorRoute => "cap:npu-tensor-route",
            Self::ModelRegistryRead => "cap:model-registry-read",
            Self::WasmPluginInvoke => "cap:wasm-plugin-invoke",
            Self::MeshGossipSync => "cap:mesh-gossip-sync",
            Self::SandboxedStorage => "cap:sandboxed-storage",
        }
    }
}

/// Request submitted to [`AgentGraphCompiler`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentGraphCompileRequest {
    pub graph_id: String,
    pub objective_text: String,
    pub tenant_namespace: String,
    pub total_token_budget: u64,
    pub total_cost_budget_usd: f64,
    pub backend: IntentCompileBackend,
    /// Optional explicit directed dependencies `(upstream_node_id, downstream_node_id)`.
    #[serde(default)]
    pub explicit_edges: Vec<(String, String)>,
    /// When true, smoke-tests every compiled `.wasm` node (`hgb_health_check`) in Wasmtime.
    #[serde(default = "default_true")]
    pub verify_in_wasmtime: bool,
}

fn default_true() -> bool {
    true
}

impl AgentGraphCompileRequest {
    pub fn new(graph_id: impl Into<String>, objective_text: impl Into<String>) -> Self {
        Self {
            graph_id: graph_id.into(),
            objective_text: objective_text.into(),
            tenant_namespace: "edge".to_string(),
            total_token_budget: 100_000,
            total_cost_budget_usd: 10.0,
            backend: IntentCompileBackend::WatFallback,
            explicit_edges: Vec::new(),
            verify_in_wasmtime: true,
        }
    }

    pub fn with_namespace(mut self, ns: impl Into<String>) -> Self {
        self.tenant_namespace = ns.into();
        self
    }

    pub fn with_budgets(mut self, token_budget: u64, cost_budget_usd: f64) -> Self {
        self.total_token_budget = token_budget.max(1);
        self.total_cost_budget_usd = cost_budget_usd.max(0.01);
        self
    }

    pub fn with_edges(mut self, edges: Vec<(String, String)>) -> Self {
        self.explicit_edges = edges;
        self
    }
}

/// Declarative node specification extracted from natural-language objectives prior to Wasm codegen.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentDagNodeSpec {
    pub node_id: String,
    pub spiffe_id: String,
    pub component_name: String,
    pub objective_clause: String,
    pub capabilities: Vec<AgentCapabilityClass>,
    pub npu_alloc_pct: f64,
    pub token_budget: u64,
    pub cost_budget_usd: f64,
}

/// Directed edge connecting two validated agent graph nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDagEdge {
    pub from_node: String,
    pub to_node: String,
    pub channel_wit_interface: String,
}

/// Verified `.wasm` + WIT artifact produced for a single DAG node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledAgentNodeArtifact {
    pub spec: AgentDagNodeSpec,
    pub wit_source: String,
    pub exported_wit_functions: Vec<String>,
    pub exported_wasm_abi_functions: Vec<String>,
    pub wasm_bytes: Vec<u8>,
    pub wasm_blake3: String,
    pub health_check_passed: bool,
    pub compile_duration_us: u64,
}

/// Complete compiled, acyclic, budget-verified Wasm agent swarm graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledAgentGraph {
    pub graph_id: String,
    pub tenant_namespace: String,
    pub topological_order: Vec<String>,
    pub nodes: Vec<CompiledAgentNodeArtifact>,
    pub edges: Vec<AgentDagEdge>,
    pub total_token_budget: u64,
    pub allocated_token_budget: u64,
    pub total_cost_budget_usd: f64,
    pub allocated_cost_budget_usd: f64,
    pub total_npu_alloc_pct: f64,
    pub manifest_sha256: String,
    pub compile_duration_ms: u64,
}

impl CompiledAgentGraph {
    /// Emits a Cockpit-compatible JSON telemetry object matching Panel 6 (`agent_swarm`).
    pub fn to_cockpit_swarm_json(&self) -> serde_json::Value {
        let swarm_entries: Vec<serde_json::Value> = self
            .nodes
            .iter()
            .map(|n| {
                serde_json::json!({
                    "agent_id": n.spec.node_id,
                    "spiffe_id": n.spec.spiffe_id,
                    "status": if n.health_check_passed { "RUNNING" } else { "WARM_READY" },
                    "npu_alloc_pct": n.spec.npu_alloc_pct,
                    "tokens_used": 0,
                    "token_budget": n.spec.token_budget,
                    "cost_usd": 0.0,
                    "cost_budget_usd": n.spec.cost_budget_usd,
                    "hot_swapped_plugins": 0,
                    "deadlock_score": 0.0
                })
            })
            .collect();

        serde_json::json!({
            "agent_swarm": swarm_entries,
            "swarm_guardrails": {
                "tokens_used": 0,
                "token_budget": self.total_token_budget,
                "cost_usd": 0.0,
                "cost_budget_usd": self.total_cost_budget_usd,
                "npu_allocated_pct": self.total_npu_alloc_pct,
                "npu_reserved_pct": (100.0 - self.total_npu_alloc_pct).max(0.0).min(15.0),
                "guardrail_state": "NOMINAL"
            }
        })
    }
}

/// Natural-language to Wasm agent graph compiler built atop [`IntentToWitCompiler`].
pub struct AgentGraphCompiler {
    intent_compiler: IntentToWitCompiler,
}

impl Default for AgentGraphCompiler {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentGraphCompiler {
    pub fn new() -> Self {
        Self {
            intent_compiler: IntentToWitCompiler::new(),
        }
    }

    pub fn with_intent_config(config: IntentToWitConfig) -> Self {
        Self {
            intent_compiler: IntentToWitCompiler::with_config(config),
        }
    }

    /// Parses natural-language objective clauses into normalized [`AgentDagNodeSpec`]s and edges,
    /// without compiling Wasm yet.
    pub fn plan_graph_from_request(
        &self,
        req: &AgentGraphCompileRequest,
    ) -> Result<(Vec<AgentDagNodeSpec>, Vec<AgentDagEdge>)> {
        let sanitizer = UnslopSanitizer::new();
        let sanitized = sanitizer.sanitize(&req.objective_text);
        let raw_text = sanitized.sanitized_code.trim();
        if raw_text.is_empty() {
            return Err(HgbError::InvalidInput(
                "Agent objective text cannot be empty".to_string(),
            ));
        }

        // Reject forbidden ambient-host escalation directives inside NL prompts.
        let lower = raw_text.to_ascii_lowercase();
        for forbidden in ["rm -rf", "ptrace", "insmod", "disable ebpf", "/dev/kmem"] {
            if lower.contains(forbidden) {
                return Err(HgbError::Security(format!(
                    "Rejected unsafe objective directive '{}' during NL policy check",
                    forbidden
                )));
            }
        }

        let clauses = split_objective_clauses(raw_text);
        if clauses.is_empty() {
            return Err(HgbError::InvalidInput(
                "Could not derive any actionable agent stage from objective text".to_string(),
            ));
        }

        let count = clauses.len() as u64;
        let per_node_tokens = (req.total_token_budget / count.max(1)).max(1);
        let token_remainder = req.total_token_budget % count.max(1);
        let per_node_cost = req.total_cost_budget_usd / count.max(1) as f64;
        let per_node_npu = (85.0 / count.max(1) as f64).clamp(5.0, 85.0);
        let ns = sanitize_kebab_token(&req.tenant_namespace, "edge");

        let mut specs = Vec::with_capacity(clauses.len());
        let mut seen_ids = HashSet::new();

        for (idx, clause) in clauses.iter().enumerate() {
            let base_id = derive_node_id(clause, idx);
            let node_id = if seen_ids.insert(base_id.clone()) {
                base_id
            } else {
                let unique = format!("{}-{}", base_id, idx + 1);
                seen_ids.insert(unique.clone());
                unique
            };
            let spiffe_id = format!("spiffe://hagibis.mesh/ns/{}/sa/{}", ns, node_id);
            let capabilities = infer_capabilities(clause);
            let extra = if idx == 0 { token_remainder } else { 0 };
            specs.push(AgentDagNodeSpec {
                node_id: node_id.clone(),
                spiffe_id,
                component_name: format!("{}-agent", node_id),
                objective_clause: clause.clone(),
                capabilities,
                npu_alloc_pct: per_node_npu,
                token_budget: per_node_tokens.saturating_add(extra),
                cost_budget_usd: per_node_cost,
            });
        }

        let edges = if req.explicit_edges.is_empty() {
            specs
                .windows(2)
                .map(|pair| AgentDagEdge {
                    from_node: pair[0].node_id.clone(),
                    to_node: pair[1].node_id.clone(),
                    channel_wit_interface: format!(
                        "{}-to-{}-arrow-stream",
                        pair[0].component_name, pair[1].component_name
                    ),
                })
                .collect()
        } else {
            req.explicit_edges
                .iter()
                .map(|(from_node, to_node)| AgentDagEdge {
                    from_node: from_node.clone(),
                    to_node: to_node.clone(),
                    channel_wit_interface: format!("{}-to-{}-wit-ipc", from_node, to_node),
                })
                .collect()
        };

        Ok((specs, edges))
    }

    /// Validates DAG acyclicity via Kahn's topological sort and enforces budget guardrails.
    pub fn validate_graph(
        &self,
        nodes: &[AgentDagNodeSpec],
        edges: &[AgentDagEdge],
        total_token_budget: u64,
        total_cost_budget_usd: f64,
    ) -> Result<Vec<String>> {
        if nodes.is_empty() {
            return Err(HgbError::InvalidInput(
                "Agent graph must contain at least one node".to_string(),
            ));
        }

        let mut node_set = HashSet::with_capacity(nodes.len());
        let mut sum_tokens: u64 = 0;
        let mut sum_cost = 0.0_f64;

        for node in nodes {
            if !node_set.insert(node.node_id.clone()) {
                return Err(HgbError::InvalidInput(format!(
                    "Duplicate agent node_id '{}' in graph",
                    node.node_id
                )));
            }
            if node.capabilities.is_empty() {
                return Err(HgbError::Verification(format!(
                    "Node '{}' must declare at least one bounded WIT capability",
                    node.node_id
                )));
            }
            sum_tokens = sum_tokens.saturating_add(node.token_budget);
            sum_cost += node.cost_budget_usd;
        }

        if sum_tokens > total_token_budget {
            return Err(HgbError::Verification(format!(
                "Agent graph token budget overflow: allocated {} > cap {}",
                sum_tokens, total_token_budget
            )));
        }
        if sum_cost > total_cost_budget_usd + 1e-6 {
            return Err(HgbError::Verification(format!(
                "Agent graph cost budget overflow: allocated ${:.4} > cap ${:.4}",
                sum_cost, total_cost_budget_usd
            )));
        }

        validate_dag_acyclic(nodes, edges)
    }

    /// Compiles a natural-language request or pre-validated node/edge set into `.wasm` modules.
    pub fn compile_request(&self, req: &AgentGraphCompileRequest) -> Result<CompiledAgentGraph> {
        let (nodes, edges) = self.plan_graph_from_request(req)?;
        self.compile_explicit_graph(
            &req.graph_id,
            &req.tenant_namespace,
            nodes,
            edges,
            req.total_token_budget,
            req.total_cost_budget_usd,
            req.backend,
            req.verify_in_wasmtime,
        )
    }

    /// Compiles an explicit DAG after running topological acyclicity, capability, and budget checks.
    #[allow(clippy::too_many_arguments)]
    pub fn compile_explicit_graph(
        &self,
        graph_id: &str,
        tenant_namespace: &str,
        nodes: Vec<AgentDagNodeSpec>,
        edges: Vec<AgentDagEdge>,
        total_token_budget: u64,
        total_cost_budget_usd: f64,
        backend: IntentCompileBackend,
        verify_in_wasmtime: bool,
    ) -> Result<CompiledAgentGraph> {
        let started = std::time::Instant::now();
        let topological_order =
            self.validate_graph(&nodes, &edges, total_token_budget, total_cost_budget_usd)?;

        let node_map: HashMap<String, AgentDagNodeSpec> = nodes
            .into_iter()
            .map(|n| (n.node_id.clone(), n))
            .collect();

        let mut compiled_nodes = Vec::with_capacity(topological_order.len());
        let mut allocated_tokens: u64 = 0;
        let mut allocated_cost = 0.0_f64;
        let mut total_npu = 0.0_f64;
        let mut manifest_hasher = Sha256::new();
        manifest_hasher.update(graph_id.as_bytes());

        for node_id in &topological_order {
            let spec = node_map
                .get(node_id)
                .ok_or_else(|| HgbError::InvalidInput(format!("Missing node '{}'", node_id)))?
                .clone();

            let cap_header = spec
                .capabilities
                .iter()
                .map(|c| c.wit_tag())
                .collect::<Vec<_>>()
                .join(", ");
            let augmented_intent = format!(
                "// capabilities: [{}]\n// spiffe: {}\n{}",
                cap_header, spec.spiffe_id, spec.objective_clause
            );

            let intent_req = IntentCompileRequest::new(augmented_intent)
                .with_component_name(&spec.component_name)
                .with_namespace(&sanitize_kebab_token(tenant_namespace, "hagibis"))
                .with_backend(backend);

            let artifact: CompiledIntentArtifact = self.intent_compiler.compile(&intent_req)?;

            let mut health_check_passed = false;
            if verify_in_wasmtime {
                let res = self.intent_compiler.smoke_test_compiled_component(
                    &artifact.wasm_bytes,
                    "hgb_health_check",
                    &[],
                )?;
                if res != IntentWasmVal::I32(0) {
                    return Err(HgbError::Verification(format!(
                        "Node '{}' failed hgb_health_check: expected 0, got {:?}",
                        spec.node_id, res
                    )));
                }
                health_check_passed = true;
            }

            let exported_wit_functions = artifact
                .verification_summary
                .exported_functions
                .iter()
                .map(|f| f.name.clone())
                .collect();

            manifest_hasher.update(spec.node_id.as_bytes());
            manifest_hasher.update(artifact.blake3_hash.as_bytes());
            manifest_hasher.update(artifact.wit_source.as_bytes());

            allocated_tokens = allocated_tokens.saturating_add(spec.token_budget);
            allocated_cost += spec.cost_budget_usd;
            total_npu += spec.npu_alloc_pct;

            compiled_nodes.push(CompiledAgentNodeArtifact {
                spec,
                wit_source: artifact.wit_source,
                exported_wit_functions,
                exported_wasm_abi_functions: artifact.exported_abi_functions,
                wasm_bytes: artifact.wasm_bytes,
                wasm_blake3: artifact.blake3_hash,
                health_check_passed,
                compile_duration_us: artifact.compile_duration_us,
            });
        }

        let manifest_sha256 = hex_encode(&manifest_hasher.finalize());
        Ok(CompiledAgentGraph {
            graph_id: graph_id.to_string(),
            tenant_namespace: tenant_namespace.to_string(),
            topological_order,
            nodes: compiled_nodes,
            edges,
            total_token_budget,
            allocated_token_budget: allocated_tokens,
            total_cost_budget_usd,
            allocated_cost_budget_usd: allocated_cost,
            total_npu_alloc_pct: total_npu.min(100.0),
            manifest_sha256,
            compile_duration_ms: started.elapsed().as_millis() as u64,
        })
    }
}

fn validate_dag_acyclic(
    nodes: &[AgentDagNodeSpec],
    edges: &[AgentDagEdge],
) -> Result<Vec<String>> {
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for n in nodes {
        in_degree.insert(n.node_id.clone(), 0);
        adj.insert(n.node_id.clone(), Vec::new());
    }

    for edge in edges {
        if edge.from_node == edge.to_node {
            return Err(HgbError::Verification(format!(
                "Self-loop detected on agent node '{}'",
                edge.from_node
            )));
        }
        if !in_degree.contains_key(&edge.from_node) {
            return Err(HgbError::InvalidInput(format!(
                "Edge references unknown source node '{}'",
                edge.from_node
            )));
        }
        if !in_degree.contains_key(&edge.to_node) {
            return Err(HgbError::InvalidInput(format!(
                "Edge references unknown target node '{}'",
                edge.to_node
            )));
        }
        adj.get_mut(&edge.from_node).unwrap().push(edge.to_node.clone());
        *in_degree.get_mut(&edge.to_node).unwrap() += 1;
    }

    let mut queue: VecDeque<String> = in_degree
        .iter()
        .filter_map(|(k, &deg)| if deg == 0 { Some(k.clone()) } else { None })
        .collect();

    let mut topo = Vec::with_capacity(nodes.len());
    while let Some(curr) = queue.pop_front() {
        topo.push(curr.clone());
        if let Some(neighbors) = adj.get(&curr) {
            for next in neighbors {
                let deg = in_degree.get_mut(next).unwrap();
                *deg -= 1;
                if *deg == 0 {
                    queue.push_back(next.clone());
                }
            }
        }
    }

    if topo.len() != nodes.len() {
        return Err(HgbError::Verification(
            "Agent graph contains a cyclic dependency (DAG validation failed)".to_string(),
        ));
    }

    Ok(topo)
}

fn split_objective_clauses(raw: &str) -> Vec<String> {
    let mut normalized = raw
        .replace(" -> ", "\n")
        .replace(" then ", "\n")
        .replace(';', "\n");
    for prefix in ["1.", "2.", "3.", "4.", "5.", "6."] {
        normalized = normalized.replace(prefix, "\n");
    }
    normalized
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && line.len() >= 3)
        .map(str::to_string)
        .collect()
}

fn derive_node_id(clause: &str, idx: usize) -> String {
    let lower = clause.to_ascii_lowercase();
    let role = if lower.contains("thermal") || lower.contains("clamp") || lower.contains("temp") {
        "thermal-guard"
    } else if lower.contains("rate") || lower.contains("quota") || lower.contains("throttle") {
        "quota-limiter"
    } else if lower.contains("anomaly") || lower.contains("detect") || lower.contains("outlier") {
        "anomaly-scanner"
    } else if lower.contains("pid") || lower.contains("governor") {
        "pid-governor"
    } else if lower.contains("tensor") || lower.contains("npu") || lower.contains("dot") {
        "npu-router"
    } else if lower.contains("checksum") || lower.contains("hash") || lower.contains("verify") {
        "integrity-verifier"
    } else {
        "stage"
    };
    format!("{}-{}", role, idx + 1)
}

fn infer_capabilities(clause: &str) -> Vec<AgentCapabilityClass> {
    let lower = clause.to_ascii_lowercase();
    let mut caps = vec![AgentCapabilityClass::TelemetryRead];
    if lower.contains("tensor") || lower.contains("npu") || lower.contains("dot") {
        caps.push(AgentCapabilityClass::NpuTensorRoute);
        caps.push(AgentCapabilityClass::ArrowZeroCopyIpc);
    }
    if lower.contains("model") || lower.contains("registry") || lower.contains("swap") {
        caps.push(AgentCapabilityClass::ModelRegistryRead);
    }
    if lower.contains("mesh") || lower.contains("gossip") || lower.contains("sync") {
        caps.push(AgentCapabilityClass::MeshGossipSync);
    }
    if lower.contains("plugin") || lower.contains("wasm") || lower.contains("tool") {
        caps.push(AgentCapabilityClass::WasmPluginInvoke);
    }
    if lower.contains("store") || lower.contains("cache") || lower.contains("ledger") {
        caps.push(AgentCapabilityClass::SandboxedStorage);
    }
    caps
}

fn sanitize_kebab_token(input: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_dash = false;
    for ch in input.trim().chars() {
        let low = ch.to_ascii_lowercase();
        if low.is_ascii_alphanumeric() {
            out.push(low);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
