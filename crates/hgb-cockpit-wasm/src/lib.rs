//! # Hagibis Control Plane Cockpit WebApp (`hgb-cockpit-wasm`)
//!
//! Standalone pure-Rust `wasm32-unknown-unknown` (`cdylib`) + host-testable (`rlib`)
//! telemetry state machine and interactive SVG/HTML Cockpit renderer.
//!
//! Zero external crates and zero WASI host imports: executes cleanly inside native
//! browser `WebAssembly.instantiateStreaming` and `wasmtime` verification harnesses.

pub mod json;

use std::alloc::{alloc as std_alloc, dealloc as std_dealloc, Layout};
use std::fmt::Write as _;
use std::sync::Mutex;

use json::JsonValue;

/// ABI version reported by `cockpit_wasm_version()`.
pub const COCKPIT_WASM_ABI_VERSION: u32 = 2;

const MAX_TRAIL_LEN: usize = 32;

static GLOBAL_STATE: Mutex<Option<CockpitWasmState>> = Mutex::new(None);

#[derive(Debug, Clone, PartialEq)]
pub struct MeshNodeView {
    pub node_id: String,
    pub endpoint: String,
    pub raft_role: String,
    pub latency_ms: f64,
    pub status: String,
    pub active_microvms: usize,
    pub partitioned: bool,
    pub dp_epsilon_spent: f64,
    pub dp_epsilon_budget: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MeshEdgeView {
    pub from_idx: usize,
    pub to_idx: usize,
    pub rtt_ms: f64,
    pub partitioned: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MicrovmView {
    pub vm_id: String,
    pub allocated_ram_mb: u64,
    pub cpu_util_pct: f64,
    pub state: String,
    pub running_tool: String,
}

#[derive(Debug, Clone)]
pub struct CockpitWasmState {
    pub initialized: bool,
    pub ingest_count: u64,
    pub timestamp_iso: String,
    pub epoch_ms: u64,
    pub uptime_secs: u64,
    pub cpu_pkg_temp_c: f64,
    pub cpu_governor: String,
    pub cpu_freq_mhz: u64,
    pub cpu_frequencies_mhz: Vec<u32>,
    pub mglru_pressure: String,
    pub mglru_min_ttl_ms: u64,
    pub memory_psi_avg10: f64,
    pub available_ram_mb: u64,
    pub total_ram_mb: u64,
    pub wasm_memory_mb: f64,
    pub battery_draw_w: f64,
    pub active_task_count: u64,
    pub consolidation_status: String,
    pub active_mcp_tools: Vec<String>,

    // Panel 1: Mesh Topology & Federated Privacy DP Budget
    pub mesh_nodes: Vec<MeshNodeView>,
    pub mesh_edges: Vec<MeshEdgeView>,
    pub bft_validators: u64,
    pub bft_f: u64,
    pub bft_view: u64,
    pub bft_committed_seq: u64,
    pub dp_epsilon_spent: f64,
    pub dp_epsilon_budget: f64,
    pub dp_delta: f64,
    pub q8_ast_vectors_shared: u64,
    pub routing_cycle_savings_pct: f64,
    pub immunity_signatures_active: usize,

    // Panel 2: NPU / iGPU / CPU Router Allocation & Lookahead Decision
    pub npu_weight_pct: f64,
    pub igpu_weight_pct: f64,
    pub cpu_weight_pct: f64,
    pub active_route_target: String,
    pub mojo_accelerated: bool,
    pub npu_clock_gate_pct: f64,
    pub npu_clock_mode: String,
    pub thermal_status: String,
    pub lookahead_action: String,
    pub lookahead_spike_prob_500ms: f64,
    pub lookahead_pred_mem_mb_500ms: f64,
    pub lookahead_pred_p99_ms_500ms: f64,
    pub lookahead_shed_tiers: Vec<String>,
    pub lookahead_reason: String,

    // Panel 3: Active Firecracker MicroVMs & Canary Rollback Ledger
    pub microvms: Vec<MicrovmView>,
    pub firecracker_warm_slots: usize,
    pub wasm_warm_slots: usize,
    pub warm_hit_ratio: f64,
    pub avg_checkout_us: f64,
    pub canary_status: String,
    pub canary_active_sha256: String,
    pub canary_last_healthy_sha256: String,
    pub canary_rollback_count: u64,
    pub canary_symlinks_intact: bool,
    pub canary_boot_duration_ms: u64,

    // Panel 4: PID Hysteresis Loop & 500ms Forecast Curves
    pub pid_circuit_state: String,
    pub pid_output: f64,
    pub exhaustion_prob_500ms: f64,
    pub online_fail_prob: f64,
    pub online_spike_prob: f64,
    pub hyst_upper_deadband: f64,
    pub hyst_lower_deadband: f64,
    pub damping_gain: f64,
    pub oscillations_dampened: u64,
    pub preemptive_interventions: u64,
    pub hysteresis_trail: Vec<(f64, f64)>,
    pub forecast_p99_trail: Vec<f64>,
    pub forecast_risk_trail: Vec<f64>,
    pub thermal_trail: Vec<f64>,

    // PGO/BOLT & Action Control Feedback
    pub pgo_icache_miss_pct: f64,
    pub pgo_branch_mispredict_pct: f64,
    pub pgo_ipc: f64,
    pub pgo_state: String,
    pub last_action_ok: Option<bool>,
    pub last_action_name: String,
    pub last_action_message: String,

    // Panel 5: Microsoft Office 365 Web/Desktop Sync & Resilience
    pub office_connected: bool,
    pub office_active_docs: u64,
    pub office_offline_queue: u64,
    pub office_total_saves: u64,
    pub office_conflicts_resolved: u64,
    pub office_desktop_launches: u64,
    pub office_circuit_state: String,
    pub office_last_protocol_uri: String,
    pub office_wit_validated: bool,
    pub office_last_latency_ms: f64,

    // Panel 6: Agent Swarm, NPU Resource Allocation & Token/Cost Budget Guardrails
    pub agent_swarm: Vec<AgentSwarmEntry>,
    pub swarm_total_tokens_used: u64,
    pub swarm_total_token_budget: u64,
    pub swarm_total_cost_usd: f64,
    pub swarm_total_cost_budget_usd: f64,
    pub swarm_budget_guardrail_state: String,
    pub swarm_npu_allocated_pct: f64,
    pub swarm_npu_reserved_pct: f64,

    // Panel 7: Unified eBPF Syscall Sandbox, PSI/MGLRU Pressure & Rollback Guard
    pub psi_mem_some_avg10: f64,
    pub psi_mem_full_avg10: f64,
    pub psi_cpu_some_avg10: f64,
    pub ebpf_elf_verified: bool,
    pub ebpf_enforce_mode: String,
    pub ebpf_deny_imds_ssrf: bool,
    pub ebpf_deny_ptrace: bool,
    pub ebpf_deny_priv_mounts: bool,
    pub ebpf_total_checks: u64,
    pub ebpf_kill_hits: u64,
    pub ebpf_imds_blocks: u64,
    pub ebpf_homeostatic_preemptions: u64,
    pub ebpf_wasm_mem_violations: u64,
    pub ebpf_last_event_summary: String,
    pub deleted_mojo_libs_count: u64,

    pub last_rendered_html: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AgentSwarmEntry {
    pub agent_id: String,
    pub spiffe_id: String,
    pub status: String,
    pub npu_alloc_pct: f64,
    pub tokens_used: u64,
    pub token_budget: u64,
    pub cost_usd: f64,
    pub cost_budget_usd: f64,
    pub hot_swapped_plugins: u64,
    pub deadlock_score: f64,
}

impl Default for CockpitWasmState {
    fn default() -> Self {
        Self::new()
    }
}

impl CockpitWasmState {
    pub fn new() -> Self {
        Self {
            initialized: true,
            ingest_count: 0,
            timestamp_iso: "boot".to_string(),
            epoch_ms: 0,
            uptime_secs: 0,
            cpu_pkg_temp_c: 48.0,
            cpu_governor: "performance".to_string(),
            cpu_freq_mhz: 3400,
            cpu_frequencies_mhz: vec![3400, 3400, 3200, 3200],
            mglru_pressure: "nominal".to_string(),
            mglru_min_ttl_ms: 1000,
            memory_psi_avg10: 0.05,
            available_ram_mb: 4096,
            total_ram_mb: 8192,
            wasm_memory_mb: 4.2,
            battery_draw_w: 14.5,
            active_task_count: 0,
            consolidation_status: "idle".to_string(),
            active_mcp_tools: vec![
                "hgb_orchestrator_dispatch".to_string(),
                "hgb_npu_route".to_string(),
                "hgb_lancedb_search".to_string(),
                "hgb_self_heal".to_string(),
            ],

            mesh_nodes: vec![
                MeshNodeView {
                    node_id: "hgbd-leader-0".to_string(),
                    endpoint: "127.0.0.1:8085".to_string(),
                    raft_role: "Leader".to_string(),
                    latency_ms: 0.4,
                    status: "HEALTHY".to_string(),
                    active_microvms: 2,
                    partitioned: false,
                    dp_epsilon_spent: 0.42,
                    dp_epsilon_budget: 4.0,
                },
                MeshNodeView {
                    node_id: "npu-worker-1".to_string(),
                    endpoint: "127.0.0.1:9443".to_string(),
                    raft_role: "Follower".to_string(),
                    latency_ms: 1.8,
                    status: "HEALTHY".to_string(),
                    active_microvms: 1,
                    partitioned: false,
                    dp_epsilon_spent: 0.35,
                    dp_epsilon_budget: 4.0,
                },
                MeshNodeView {
                    node_id: "edge-crdt-2".to_string(),
                    endpoint: "127.0.0.1:9444".to_string(),
                    raft_role: "Learner".to_string(),
                    latency_ms: 4.6,
                    status: "HEALTHY".to_string(),
                    active_microvms: 0,
                    partitioned: false,
                    dp_epsilon_spent: 0.28,
                    dp_epsilon_budget: 4.0,
                },
            ],
            mesh_edges: vec![
                MeshEdgeView {
                    from_idx: 0,
                    to_idx: 1,
                    rtt_ms: 1.8,
                    partitioned: false,
                },
                MeshEdgeView {
                    from_idx: 0,
                    to_idx: 2,
                    rtt_ms: 4.6,
                    partitioned: false,
                },
                MeshEdgeView {
                    from_idx: 1,
                    to_idx: 2,
                    rtt_ms: 5.2,
                    partitioned: false,
                },
            ],
            bft_validators: 3,
            bft_f: 0,
            bft_view: 1,
            bft_committed_seq: 0,
            dp_epsilon_spent: 0.42,
            dp_epsilon_budget: 4.0,
            dp_delta: 1e-5,
            q8_ast_vectors_shared: 0,
            routing_cycle_savings_pct: 0.0,
            immunity_signatures_active: 0,

            npu_weight_pct: 62.0,
            igpu_weight_pct: 23.0,
            cpu_weight_pct: 15.0,
            active_route_target: "hgbd-local-npu".to_string(),
            mojo_accelerated: false,
            npu_clock_gate_pct: 0.0,
            npu_clock_mode: "FULL_CLOCK".to_string(),
            thermal_status: "Normal".to_string(),
            lookahead_action: "NOMINAL".to_string(),
            lookahead_spike_prob_500ms: 0.06,
            lookahead_pred_mem_mb_500ms: 4120.0,
            lookahead_pred_p99_ms_500ms: 18.4,
            lookahead_shed_tiers: Vec::new(),
            lookahead_reason: "NOMINAL: 500ms lookahead clear".to_string(),

            microvms: vec![MicrovmView {
                vm_id: "fc-warm-slot-0".to_string(),
                allocated_ram_mb: 128,
                cpu_util_pct: 8.4,
                state: "WARM_READY".to_string(),
                running_tool: "wasmtime_zig_kernel".to_string(),
            }],
            firecracker_warm_slots: 1,
            wasm_warm_slots: 2,
            warm_hit_ratio: 0.94,
            avg_checkout_us: 320.0,
            canary_status: "READY".to_string(),
            canary_active_sha256: "genesis_verified".to_string(),
            canary_last_healthy_sha256: "genesis_verified".to_string(),
            canary_rollback_count: 0,
            canary_symlinks_intact: true,
            canary_boot_duration_ms: 18,

            pid_circuit_state: "CLOSED".to_string(),
            pid_output: 0.12,
            exhaustion_prob_500ms: 0.04,
            online_fail_prob: 0.04,
            online_spike_prob: 0.05,
            hyst_upper_deadband: 0.65,
            hyst_lower_deadband: 0.35,
            damping_gain: 1.0,
            oscillations_dampened: 0,
            preemptive_interventions: 0,
            hysteresis_trail: vec![(0.08, 0.05), (0.12, 0.09), (0.10, 0.12)],
            forecast_p99_trail: vec![16.0, 17.2, 18.4],
            forecast_risk_trail: vec![0.04, 0.05, 0.06],
            thermal_trail: vec![46.0, 47.0, 48.0],

            pgo_icache_miss_pct: 2.1,
            pgo_branch_mispredict_pct: 1.4,
            pgo_ipc: 1.85,
            pgo_state: "Observing".to_string(),
            last_action_ok: None,
            last_action_name: String::new(),
            last_action_message: "WASM Control Plane Cockpit initialized".to_string(),

            office_connected: true,
            office_active_docs: 0,
            office_offline_queue: 0,
            office_total_saves: 0,
            office_conflicts_resolved: 0,
            office_desktop_launches: 0,
            office_circuit_state: "CLOSED".to_string(),
            office_last_protocol_uri: "ms-word:ofe|u|ready".to_string(),
            office_wit_validated: true,
            office_last_latency_ms: 0.0,

            agent_swarm: vec![
                AgentSwarmEntry {
                    agent_id: "planner-root-0".to_string(),
                    spiffe_id: "spiffe://hagibis.mesh/ns/prod/sa/planner-root-0".to_string(),
                    status: "RUNNING".to_string(),
                    npu_alloc_pct: 42.0,
                    tokens_used: 18_400,
                    token_budget: 150_000,
                    cost_usd: 0.92,
                    cost_budget_usd: 15.0,
                    hot_swapped_plugins: 1,
                    deadlock_score: 0.02,
                },
                AgentSwarmEntry {
                    agent_id: "wasm-tool-worker-1".to_string(),
                    spiffe_id: "spiffe://hagibis.mesh/ns/prod/sa/wasm-tool-worker-1".to_string(),
                    status: "RUNNING".to_string(),
                    npu_alloc_pct: 20.0,
                    tokens_used: 9_600,
                    token_budget: 100_000,
                    cost_usd: 0.48,
                    cost_budget_usd: 10.0,
                    hot_swapped_plugins: 2,
                    deadlock_score: 0.04,
                },
            ],
            swarm_total_tokens_used: 28_000,
            swarm_total_token_budget: 250_000,
            swarm_total_cost_usd: 1.40,
            swarm_total_cost_budget_usd: 25.0,
            swarm_budget_guardrail_state: "NOMINAL".to_string(),
            swarm_npu_allocated_pct: 62.0,
            swarm_npu_reserved_pct: 10.0,

            psi_mem_some_avg10: 0.05,
            psi_mem_full_avg10: 0.0,
            psi_cpu_some_avg10: 0.1,
            ebpf_elf_verified: true,
            ebpf_enforce_mode: "EnforceEperm".to_string(),
            ebpf_deny_imds_ssrf: true,
            ebpf_deny_ptrace: true,
            ebpf_deny_priv_mounts: true,
            ebpf_total_checks: 0,
            ebpf_kill_hits: 0,
            ebpf_imds_blocks: 0,
            ebpf_homeostatic_preemptions: 0,
            ebpf_wasm_mem_violations: 0,
            ebpf_last_event_summary: "Standby (ELF verified)".to_string(),
            deleted_mojo_libs_count: 0,

            last_rendered_html: String::new(),
        }
    }

    /// Ingests JSON telemetry from `/ws/cockpit_hud`, `/ws/telemetry`, `/cockpit/snapshot.json`,
    /// `/api/v1/governor/lookahead-500ms`, or `/api/v1/cockpit/action`.
    pub fn ingest_json(&mut self, json_str: &str) -> Result<(), &'static str> {
        let root = JsonValue::parse(json_str)?;
        self.ingest_value(&root);
        self.ingest_count += 1;
        Ok(())
    }

    fn ingest_value(&mut self, val: &JsonValue) {
        if val.as_object().is_none() {
            return;
        }

        // 1. Control action envelope (`/api/v1/cockpit/action` / `CockpitControlAck`)
        if let Some(action) = val.get_str("action") {
            self.last_action_name = action.to_string();
        }
        if let Some(ok) = val.get_bool("ok") {
            self.last_action_ok = Some(ok);
        }
        if let Some(msg) = val.get_str("message") {
            self.last_action_message = msg.to_string();
        }
        if let Some(advice) = val.get_str("pgo_advice") {
            self.last_action_message = advice.to_string();
        }
        if let Some(updated) = val.get("updated_state") {
            if updated.as_object().is_some() {
                self.ingest_value(updated);
            }
        }
        if let Some(snapshot) = val.get("snapshot") {
            if snapshot.as_object().is_some() {
                self.ingest_value(snapshot);
            }
        }

        // 2. `/ws/cockpit_hud` (`CockpitHudTelemetry`)
        if let Some(freqs) = val.get("cpu_frequencies_mhz").and_then(JsonValue::as_array) {
            let parsed: Vec<u32> = freqs
                .iter()
                .filter_map(|v| v.as_u64().map(|n| n as u32))
                .collect();
            if !parsed.is_empty() {
                let sum: u64 = parsed.iter().map(|&f| f as u64).sum();
                self.cpu_freq_mhz = sum / (parsed.len() as u64);
                self.cpu_frequencies_mhz = parsed;
            }
        }
        if let Some(wmem) = val.get_f64("wasm_memory_mb") {
            self.wasm_memory_mb = wmem;
        }
        if let Some(tools) = val.get("active_mcp_tools").and_then(JsonValue::as_array) {
            let parsed: Vec<String> = tools
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            if !parsed.is_empty() {
                self.active_mcp_tools = parsed;
            }
        }
        if let Some(curve) = val.get("thermal_curve").and_then(JsonValue::as_array) {
            let mut last_t = None;
            for pt in curve {
                if let Some(t) = pt.as_f64() {
                    push_capped(&mut self.thermal_trail, t, MAX_TRAIL_LEN);
                    last_t = Some(t);
                }
            }
            if let Some(t) = last_t {
                self.cpu_pkg_temp_c = t;
            }
        }
        if let Some(bat) = val.get_f64("battery_draw_w") {
            self.battery_draw_w = bat;
        }
        if let Some(mglru) = val.get_str("mglru_pressure") {
            self.mglru_pressure = mglru.to_string();
        }
        if let Some(tasks) = val.get_u64("active_task_count") {
            self.active_task_count = tasks;
        }
        if let Some(up) = val.get_u64("uptime_secs") {
            self.uptime_secs = up;
        }

        // 3. `/ws/telemetry` (`TelemetryBroadcastPacket`) & `/cockpit/snapshot.json`
        if let Some(ts) = val.get_str("timestamp_iso") {
            self.timestamp_iso = ts.to_string();
        }
        if let Some(ep) = val.get_u64("epoch_ms") {
            self.epoch_ms = ep;
        }
        if let Some(temp) = val.get_f64("cpu_pkg_temp_c") {
            self.cpu_pkg_temp_c = temp;
            push_capped(&mut self.thermal_trail, temp, MAX_TRAIL_LEN);
        }
        if let Some(gov) = val
            .get_str("cpu_governor_override")
            .or_else(|| val.get_str("cpu_governor"))
        {
            self.cpu_governor = gov.to_string();
        }
        if let Some(freq) = val.get_u64("cpu_freq_mhz") {
            self.cpu_freq_mhz = freq;
        }
        if let Some(ttl) = val.get_u64("mglru_min_ttl_ms") {
            self.mglru_min_ttl_ms = ttl;
        }
        if let Some(psi) = val.get_f64("memory_psi_avg10") {
            self.memory_psi_avg10 = psi;
        }
        if let Some(avail) = val.get_u64("available_ram_mb") {
            self.available_ram_mb = avail;
        }
        if let Some(tot) = val.get_u64("total_ram_mb") {
            self.total_ram_mb = tot;
        }
        if let Some(cs) = val.get_str("consolidation_status") {
            self.consolidation_status = cs.to_string();
        }

        // Mesh nodes (`cluster_mesh_nodes` or `mesh_topology.nodes`)
        if let Some(nodes) = val
            .get("cluster_mesh_nodes")
            .or_else(|| val.get("mesh_topology").and_then(|m| m.get("nodes")))
            .and_then(JsonValue::as_array)
        {
            if !nodes.is_empty() {
                let mut parsed_nodes = Vec::with_capacity(nodes.len());
                for (idx, n) in nodes.iter().enumerate() {
                    let node_id = n
                        .get_str("node_id")
                        .unwrap_or(if idx == 0 { "hgbd-local" } else { "peer-node" })
                        .to_string();
                    let endpoint = n.get_str("endpoint").unwrap_or("127.0.0.1:0").to_string();
                    let status = n.get_str("status").unwrap_or("HEALTHY").to_string();
                    let latency_ms = n.get_f64("latency_ms").unwrap_or(1.2);
                    let active_microvms = n.get_u64("active_microvms").unwrap_or(0) as usize;
                    let raft_role = n
                        .get_str("raft_role")
                        .unwrap_or(if idx == 0 { "Leader" } else { "Follower" })
                        .to_string();
                    let partitioned = n
                        .get_bool("partitioned")
                        .unwrap_or_else(|| status.eq_ignore_ascii_case("PARTITIONED"));
                    let dp_spent = n.get_f64("dp_epsilon_spent").unwrap_or(self.dp_epsilon_spent);
                    let dp_budget = n.get_f64("dp_epsilon_budget").unwrap_or(self.dp_epsilon_budget);
                    parsed_nodes.push(MeshNodeView {
                        node_id,
                        endpoint,
                        raft_role,
                        latency_ms,
                        status,
                        active_microvms,
                        partitioned,
                        dp_epsilon_spent: dp_spent,
                        dp_epsilon_budget: dp_budget,
                    });
                }
                self.mesh_nodes = parsed_nodes;
                self.rebuild_mesh_edges_from_nodes();
            }
        }
        if let Some(edges) = val
            .get("mesh_topology")
            .and_then(|m| m.get("edges"))
            .and_then(JsonValue::as_array)
        {
            if !edges.is_empty() {
                let mut parsed_edges = Vec::new();
                for e in edges {
                    let from_idx = e.get_u64("from_idx").unwrap_or(0) as usize;
                    let to_idx = e.get_u64("to_idx").unwrap_or(0) as usize;
                    let rtt_ms = e.get_f64("rtt_ms").unwrap_or(1.0);
                    let partitioned = e.get_bool("partitioned").unwrap_or(false);
                    if from_idx < self.mesh_nodes.len() && to_idx < self.mesh_nodes.len() {
                        parsed_edges.push(MeshEdgeView {
                            from_idx,
                            to_idx,
                            rtt_ms,
                            partitioned,
                        });
                    }
                }
                if !parsed_edges.is_empty() {
                    self.mesh_edges = parsed_edges;
                }
            }
        }

        // Privacy DP budget
        if let Some(priv_b) = val.get("privacy_budget") {
            if let Some(spent) = priv_b.get_f64("dp_epsilon_spent") {
                self.dp_epsilon_spent = spent;
            }
            if let Some(budget) = priv_b.get_f64("dp_epsilon_budget") {
                self.dp_epsilon_budget = budget.max(0.01);
            }
            if let Some(delta) = priv_b.get_f64("delta") {
                self.dp_delta = delta;
            }
        }

        // BFT consensus & cognition mesh
        if let Some(bft) = val.get("bft_consensus") {
            if let Some(v) = bft.get_u64("validators_count") {
                self.bft_validators = v;
            }
            if let Some(f) = bft.get_u64("fault_tolerance_f") {
                self.bft_f = f;
            }
            if let Some(v) = bft.get_u64("current_view") {
                self.bft_view = v;
            }
            if let Some(s) = bft.get_u64("committed_seq") {
                self.bft_committed_seq = s;
            }
        }
        if let Some(cm) = val.get("cognition_mesh") {
            if let Some(q8) = cm.get_u64("q8_ast_vectors_shared") {
                self.q8_ast_vectors_shared = q8;
            }
            if let Some(sav) = cm.get_f64("routing_cycle_savings_pct") {
                self.routing_cycle_savings_pct = sav;
            }
            if let Some(imm) = cm.get_u64("immunity_signatures_active") {
                self.immunity_signatures_active = imm as usize;
            }
            if let Some(target) = cm.get_str("latest_route_target") {
                self.active_route_target = target.to_string();
            }
        }

        // Active MicroVMs & Warm Pool & Canary Rollback Ledger
        if let Some(vms) = val.get("active_microvms").and_then(JsonValue::as_array) {
            let mut parsed = Vec::with_capacity(vms.len());
            for (idx, vm) in vms.iter().enumerate() {
                parsed.push(MicrovmView {
                    vm_id: vm
                        .get_str("vm_id")
                        .unwrap_or(if idx == 0 { "fc-vm-0" } else { "fc-vm" })
                        .to_string(),
                    allocated_ram_mb: vm.get_u64("allocated_ram_mb").unwrap_or(128),
                    cpu_util_pct: vm.get_f64("cpu_util_pct").unwrap_or(0.0),
                    state: vm.get_str("state").unwrap_or("RUNNING").to_string(),
                    running_tool: vm.get_str("running_tool").unwrap_or("idle").to_string(),
                });
            }
            if !parsed.is_empty() {
                self.microvms = parsed;
            }
        }
        if let Some(wp) = val.get("unified_warm_pool") {
            if let Some(fc) = wp.get_u64("firecracker_warm_slots") {
                self.firecracker_warm_slots = fc as usize;
            }
            if let Some(wm) = wp.get_u64("wasm_warm_slots") {
                self.wasm_warm_slots = wm as usize;
            }
            if let Some(hr) = wp.get_f64("hit_ratio") {
                self.warm_hit_ratio = hr;
            }
            if let Some(us) = wp.get_f64("avg_checkout_us") {
                self.avg_checkout_us = us;
            }
        }
        if let Some(canary) = val.get("canary_ledger") {
            if let Some(st) = canary.get_str("status") {
                self.canary_status = st.to_string();
            }
            if let Some(sha) = canary.get_str("active_sha256") {
                self.canary_active_sha256 = sha.to_string();
            }
            if let Some(lsha) = canary.get_str("last_healthy_sha256") {
                self.canary_last_healthy_sha256 = lsha.to_string();
            }
            if let Some(rc) = canary.get_u64("rollback_count") {
                self.canary_rollback_count = rc;
            }
            if let Some(intact) = canary.get_bool("symlinks_intact") {
                self.canary_symlinks_intact = intact;
            }
            if let Some(boot_ms) = canary.get_u64("last_boot_duration_ms") {
                self.canary_boot_duration_ms = boot_ms;
            }
        }

        // NPU / iGPU / CPU Router Allocation
        if let Some(npu) = val.get("npu_router") {
            if let Some(w) = npu.get_f64("npu_weight_pct") {
                self.npu_weight_pct = w;
            }
            if let Some(w) = npu.get_f64("igpu_weight_pct") {
                self.igpu_weight_pct = w;
            }
            if let Some(w) = npu.get_f64("cpu_weight_pct") {
                self.cpu_weight_pct = w;
            }
            if let Some(tgt) = npu.get_str("active_route_target") {
                self.active_route_target = tgt.to_string();
            }
            if let Some(mojo) = npu.get_bool("mojo_accelerated") {
                self.mojo_accelerated = mojo;
            }
            if let Some(ts) = npu.get_str("thermal_status") {
                self.thermal_status = ts.to_string();
            }
        }

        // Neural Governor & Predictive Hysteresis
        if let Some(ng) = val.get("neural_governor") {
            if let Some(ep) = ng.get_f64("exhaustion_prob_500ms") {
                self.exhaustion_prob_500ms = ep;
                self.lookahead_spike_prob_500ms = ep;
                push_capped(&mut self.forecast_risk_trail, ep, MAX_TRAIL_LEN);
            }
            if let Some(pm) = ng.get_f64("predicted_mem_mb_500ms") {
                self.lookahead_pred_mem_mb_500ms = pm;
            }
            if let Some(p99) = ng.get_f64("predicted_p99_ms_500ms") {
                self.lookahead_pred_p99_ms_500ms = p99;
                push_capped(&mut self.forecast_p99_trail, p99, MAX_TRAIL_LEN);
            }
            if let Some(cs) = ng.get_str("circuit_state") {
                self.pid_circuit_state = cs.to_string();
            }
            if let Some(po) = ng.get_f64("pid_output") {
                self.pid_output = po;
            }
            if let Some(mj) = ng.get_bool("is_mojo_accelerated") {
                self.mojo_accelerated = mj;
            }
            let x_err = self.exhaustion_prob_500ms.clamp(0.0, 1.0);
            let y_out = self.pid_output.clamp(-1.0, 1.0);
            push_pair_capped(&mut self.hysteresis_trail, (x_err, y_out), MAX_TRAIL_LEN);
        }

        if let Some(ph) = val.get("predictive_hysteresis") {
            if let Some(fp) = ph.get_f64("online_fail_prob") {
                self.online_fail_prob = fp;
            }
            if let Some(sp) = ph.get_f64("online_spike_prob") {
                self.online_spike_prob = sp;
            }
            if let Some(up) = ph.get_f64("hyst_upper_deadband") {
                self.hyst_upper_deadband = up;
            }
            if let Some(lo) = ph.get_f64("hyst_lower_deadband") {
                self.hyst_lower_deadband = lo;
            }
            if let Some(dg) = ph.get_f64("damping_gain") {
                self.damping_gain = dg;
            }
            if let Some(od) = ph.get_u64("oscillations_dampened") {
                self.oscillations_dampened = od;
            }
            if let Some(pi) = ph.get_u64("preemptive_interventions") {
                self.preemptive_interventions = pi;
            }
        }

        // `/api/v1/governor/lookahead-500ms` forecast payload
        if let Some(fc) = val
            .get("forecast")
            .or_else(|| val.get("lookahead"))
            .or_else(|| {
                if val.get("spike_prob_500ms").is_some() {
                    Some(val)
                } else {
                    None
                }
            })
        {
            self.ingest_lookahead_forecast(fc);
        }
        if let Some(mj) = val.get_bool("mojo_accelerated") {
            self.mojo_accelerated = mj;
        }

        // PGO/BOLT PMU
        if let Some(pmu) = val.get("pgo_bolt_pmu") {
            if let Some(ic) = pmu.get_f64("icache_miss_pct") {
                self.pgo_icache_miss_pct = ic;
            }
            if let Some(bm) = pmu.get_f64("branch_mispredict_pct") {
                self.pgo_branch_mispredict_pct = bm;
            }
            if let Some(ipc) = pmu.get_f64("ipc") {
                self.pgo_ipc = ipc;
            }
            if let Some(st) = pmu.get_str("optimization_state") {
                self.pgo_state = st.to_string();
            }
        }

        if let Some(o365) = val.get("office365") {
            if let Some(conn) = o365.get_bool("connected") {
                self.office_connected = conn;
            }
            if let Some(docs) = o365.get_u64("active_documents") {
                self.office_active_docs = docs;
            }
            if let Some(q) = o365.get_u64("pending_offline_queue") {
                self.office_offline_queue = q;
            }
            if let Some(s) = o365.get_u64("total_saves") {
                self.office_total_saves = s;
            }
            if let Some(c) = o365.get_u64("total_conflicts_resolved") {
                self.office_conflicts_resolved = c;
            }
            if let Some(d) = o365.get_u64("total_desktop_launches") {
                self.office_desktop_launches = d;
            }
            if let Some(cs) = o365.get_str("circuit_state") {
                self.office_circuit_state = cs.to_string();
            }
            if let Some(uri) = o365.get_str("last_protocol_uri") {
                if !uri.is_empty() {
                    self.office_last_protocol_uri = uri.to_string();
                }
            }
            if let Some(wv) = o365.get_bool("wit_validated") {
                self.office_wit_validated = wv;
            }
            if let Some(lat) = o365.get_f64("last_sync_latency_ms") {
                self.office_last_latency_ms = lat;
            }
        }

        // Agent swarm, NPU allocation & token/cost budget guardrails
        self.ingest_agent_swarm_and_budgets(val);
    }

    fn ingest_lookahead_forecast(&mut self, fc: &JsonValue) {
        if let Some(sp) = fc.get_f64("spike_prob_500ms") {
            self.lookahead_spike_prob_500ms = sp;
            self.exhaustion_prob_500ms = sp;
            push_capped(&mut self.forecast_risk_trail, sp, MAX_TRAIL_LEN);
        }
        if let Some(pm) = fc.get_f64("pred_mem_mb_500ms") {
            self.lookahead_pred_mem_mb_500ms = pm;
        }
        if let Some(p99) = fc.get_f64("pred_p99_ms_500ms") {
            self.lookahead_pred_p99_ms_500ms = p99;
            push_capped(&mut self.forecast_p99_trail, p99, MAX_TRAIL_LEN);
        }
        if let Some(gate) = fc.get_f64("npu_clock_gate_pct") {
            self.npu_clock_gate_pct = gate;
        }
        if let Some(act) = fc.get_str("action_label") {
            self.lookahead_action = act.to_string();
        }
        if let Some(gate_obj) = fc.get("npu_clock_gate") {
            if let Some(gp) = gate_obj.get_f64("gate_pct") {
                self.npu_clock_gate_pct = gp;
            }
            if let Some(ml) = gate_obj.get_str("mode_label") {
                self.npu_clock_mode = ml.to_string();
            }
        }
        if let Some(plan) = fc.get("shedding_plan") {
            if let Some(reason) = plan.get_str("reason") {
                self.lookahead_reason = reason.to_string();
            }
            if let Some(tiers) = plan.get("shed_tiers").and_then(JsonValue::as_array) {
                self.lookahead_shed_tiers = tiers
                    .iter()
                    .filter_map(|t| t.as_str().map(str::to_string))
                    .collect();
            }
        }
        if let Some(mj) = fc.get_bool("mojo_accelerated") {
            self.mojo_accelerated = mj;
        }
        let x_err = self.lookahead_spike_prob_500ms.clamp(0.0, 1.0);
        let y_ctrl = ((self.npu_clock_gate_pct / 100.0) * 0.8 + self.pid_output * 0.2).clamp(-1.0, 1.0);
        push_pair_capped(&mut self.hysteresis_trail, (x_err, y_ctrl), MAX_TRAIL_LEN);
    }

    fn ingest_agent_swarm_and_budgets(&mut self, val: &JsonValue) {
        let swarm_arr = val
            .get("agent_swarm")
            .and_then(JsonValue::as_array)
            .or_else(|| {
                val.get("swarm")
                    .and_then(|s| s.get("agents"))
                    .and_then(JsonValue::as_array)
            });
        if let Some(entries) = swarm_arr {
            self.agent_swarm.clear();
            let mut sum_tokens: u64 = 0;
            let mut sum_token_budget: u64 = 0;
            let mut sum_cost = 0.0;
            let mut sum_cost_budget = 0.0;
            let mut sum_npu = 0.0;
            for item in entries {
                let agent_id = item
                    .get_str("agent_id")
                    .unwrap_or("agent-anon")
                    .to_string();
                let spiffe_id = item
                    .get_str("spiffe_id")
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("spiffe://hagibis.mesh/ns/default/sa/{}", agent_id));
                let status = item.get_str("status").unwrap_or("RUNNING").to_string();
                let npu_alloc_pct = item.get_f64("npu_alloc_pct").unwrap_or(0.0).clamp(0.0, 100.0);
                let tokens_used = item.get_u64("tokens_used").unwrap_or(0);
                let token_budget = item.get_u64("token_budget").unwrap_or(50_000).max(1);
                let cost_usd = item.get_f64("cost_usd").unwrap_or(0.0).max(0.0);
                let cost_budget_usd = item.get_f64("cost_budget_usd").unwrap_or(5.0).max(0.01);
                let hot_swapped_plugins = item.get_u64("hot_swapped_plugins").unwrap_or(0);
                let deadlock_score = item.get_f64("deadlock_score").unwrap_or(0.0).clamp(0.0, 1.0);
                sum_tokens = sum_tokens.saturating_add(tokens_used);
                sum_token_budget = sum_token_budget.saturating_add(token_budget);
                sum_cost += cost_usd;
                sum_cost_budget += cost_budget_usd;
                sum_npu += npu_alloc_pct;
                self.agent_swarm.push(AgentSwarmEntry {
                    agent_id,
                    spiffe_id,
                    status,
                    npu_alloc_pct,
                    tokens_used,
                    token_budget,
                    cost_usd,
                    cost_budget_usd,
                    hot_swapped_plugins,
                    deadlock_score,
                });
            }
            self.swarm_total_tokens_used = sum_tokens;
            self.swarm_total_token_budget = sum_token_budget.max(1);
            self.swarm_total_cost_usd = sum_cost;
            self.swarm_total_cost_budget_usd = sum_cost_budget.max(0.01);
            self.swarm_npu_allocated_pct = sum_npu.clamp(0.0, 100.0);
        }

        let guard = val
            .get("swarm_guardrails")
            .or_else(|| val.get("budget_guardrails"))
            .or_else(|| val.get("token_budget"));
        let mut explicit_guardrail = false;
        if let Some(g) = guard {
            if let Some(t) = g.get_u64("tokens_used").or_else(|| g.get_u64("total_tokens_used")) {
                self.swarm_total_tokens_used = t;
            }
            if let Some(tb) = g.get_u64("token_budget").or_else(|| g.get_u64("total_token_budget")) {
                self.swarm_total_token_budget = tb.max(1);
            }
            if let Some(c) = g.get_f64("cost_usd").or_else(|| g.get_f64("total_cost_usd")) {
                self.swarm_total_cost_usd = c.max(0.0);
            }
            if let Some(cb) = g.get_f64("cost_budget_usd").or_else(|| g.get_f64("total_cost_budget_usd")) {
                self.swarm_total_cost_budget_usd = cb.max(0.01);
            }
            if let Some(na) = g.get_f64("npu_allocated_pct") {
                self.swarm_npu_allocated_pct = na.clamp(0.0, 100.0);
            }
            if let Some(nr) = g.get_f64("npu_reserved_pct") {
                self.swarm_npu_reserved_pct = nr.clamp(0.0, 100.0);
            }
            if let Some(st) = g.get_str("guardrail_state").or_else(|| g.get_str("state")) {
                self.swarm_budget_guardrail_state = st.to_string();
                explicit_guardrail = true;
            }
        }

        if let Some(hp) = val.get("hardware_pressure") {
            if let Some(v) = hp.get_f64("psi_mem_some_avg10") {
                self.psi_mem_some_avg10 = v.max(0.0);
            }
            if let Some(v) = hp.get_f64("psi_mem_full_avg10") {
                self.psi_mem_full_avg10 = v.max(0.0);
            }
            if let Some(v) = hp.get_f64("psi_cpu_some_avg10") {
                self.psi_cpu_some_avg10 = v.max(0.0);
            }
            if let Some(c) = hp.get_u64("deleted_mojo_libs_count") {
                self.deleted_mojo_libs_count = c;
            }
        }
        if let Some(es) = val.get("ebpf_safety") {
            if let Some(v) = es.get_bool("elf_verified") {
                self.ebpf_elf_verified = v;
            }
            if let Some(s) = es.get_str("enforce_mode") {
                self.ebpf_enforce_mode = s.to_string();
            }
            if let Some(v) = es.get_bool("deny_imds_ssrf") {
                self.ebpf_deny_imds_ssrf = v;
            }
            if let Some(v) = es.get_bool("deny_ptrace") {
                self.ebpf_deny_ptrace = v;
            }
            if let Some(v) = es.get_bool("deny_priv_mounts") {
                self.ebpf_deny_priv_mounts = v;
            }
            if let Some(v) = es.get_u64("total_checks") {
                self.ebpf_total_checks = v;
            }
            if let Some(v) = es.get_u64("kill_hits") {
                self.ebpf_kill_hits = v;
            }
            if let Some(v) = es.get_u64("connect4_imds_blocks") {
                self.ebpf_imds_blocks = v;
            }
            if let Some(v) = es.get_u64("homeostatic_100ms_preemptions") {
                self.ebpf_homeostatic_preemptions = v;
            }
            if let Some(v) = es.get_u64("wasm_mem_violations") {
                self.ebpf_wasm_mem_violations = v;
            }
            if let Some(s) = es.get_str("last_event_summary") {
                self.ebpf_last_event_summary = s.to_string();
            }
        }

        if !explicit_guardrail && (swarm_arr.is_some() || guard.is_some()) {
            let tok_ratio = self.swarm_total_tokens_used as f64
                / self.swarm_total_token_budget.max(1) as f64;
            let cost_ratio =
                self.swarm_total_cost_usd / self.swarm_total_cost_budget_usd.max(0.01);
            let max_ratio = tok_ratio.max(cost_ratio);
            self.swarm_budget_guardrail_state = if max_ratio >= 0.95 {
                "HARD_STOP_GUARDED".to_string()
            } else if max_ratio >= 0.80 {
                "THROTTLING".to_string()
            } else {
                "NOMINAL".to_string()
            };
        }
    }

    fn rebuild_mesh_edges_from_nodes(&mut self) {
        self.mesh_edges.clear();
        let n = self.mesh_nodes.len();
        if n <= 1 {
            return;
        }
        for i in 1..n {
            let rtt = (self.mesh_nodes[0].latency_ms + self.mesh_nodes[i].latency_ms).max(0.2);
            let part = self.mesh_nodes[0].partitioned || self.mesh_nodes[i].partitioned;
            self.mesh_edges.push(MeshEdgeView {
                from_idx: 0,
                to_idx: i,
                rtt_ms: rtt,
                partitioned: part,
            });
        }
        if n >= 3 {
            let rtt = (self.mesh_nodes[1].latency_ms + self.mesh_nodes[2].latency_ms).max(0.4);
            let part = self.mesh_nodes[1].partitioned || self.mesh_nodes[2].partitioned;
            self.mesh_edges.push(MeshEdgeView {
                from_idx: 1,
                to_idx: 2,
                rtt_ms: rtt,
                partitioned: part,
            });
        }
    }

    /// Renders the interactive SVG+HTML Cockpit dashboard into a caller-supplied reusable buffer
    /// so WebSocket/WASM telemetry frames avoid repeated heap allocations (< 1ms per frame).
    pub fn render_dashboard_into(&self, out: &mut String) {
        out.clear();
        if out.capacity() < 16_384 {
            out.reserve(16_384 - out.capacity());
        }

        let used_ram_mb = self.total_ram_mb.saturating_sub(self.available_ram_mb);
        let ram_pct = if self.total_ram_mb > 0 {
            (used_ram_mb as f64 / self.total_ram_mb as f64) * 100.0
        } else {
            0.0
        };
        let dp_pct = ((self.dp_epsilon_spent / self.dp_epsilon_budget.max(0.01)) * 100.0).clamp(0.0, 100.0);
        let circuit_cls = match self.pid_circuit_state.as_str() {
            "OPEN" => "badge-crit",
            "HALF_OPEN" => "badge-warn",
            _ => "badge-ok",
        };
        let action_cls = match self.last_action_ok {
            Some(true) => "banner-ok",
            Some(false) => "banner-err",
            None => "banner-info",
        };

        let _ = write!(
            out,
            "<div class=\"hgb-cockpit\" data-wasm-abi=\"{}\" data-ingests=\"{}\">\n",
            COCKPIT_WASM_ABI_VERSION, self.ingest_count
        );

        let _ = write!(
            out,
            "<header class=\"hgb-header\">\
              <div class=\"hgb-title\">\
                <span class=\"hgb-brand\">HAGIBIS WASM COCKPIT</span>\
                <span class=\"badge {circuit_cls}\">PID: {pid_st}</span>\
                <span class=\"badge badge-info\">GOV: {gov}</span>\
                <span class=\"badge badge-info\">TEMP: {temp}°C</span>\
                <span class=\"badge badge-info\">RAM: {used}/{tot} MB ({ram_pct}%)</span>\
                <span class=\"badge badge-info\">MGLRU: {mglru}</span>\
              </div>\
              <div class=\"hgb-actions\">\
                <button class=\"btn\" data-action=\"governor_mode\" data-mode=\"performance\">Gov: Performance</button>\
                <button class=\"btn\" data-action=\"governor_mode\" data-mode=\"powersave\">Gov: Powersave</button>\
                <button class=\"btn btn-warn\" data-action=\"canary_rollback\">Canary Rollback</button>\
                <button class=\"btn\" data-action=\"predictive_pgo_advice\">Predictive PGO Advice</button>\
                <button class=\"btn btn-accent\" data-action=\"lookahead_probe\">500ms Lookahead Probe</button>\
                <button class=\"btn\" data-action=\"office365_sync\">Office 365 Sync</button>\
                <button class=\"btn\" data-action=\"office365_desktop_handoff\">Office 365 Desktop</button>\
              </div>\
            </header>\n",
            circuit_cls = circuit_cls,
            pid_st = escape_html(&self.pid_circuit_state),
            gov = escape_html(&self.cpu_governor),
            temp = f1(self.cpu_pkg_temp_c),
            used = used_ram_mb,
            tot = self.total_ram_mb,
            ram_pct = f0(ram_pct),
            mglru = escape_html(&self.mglru_pressure),
        );

        let _ = write!(
            out,
            "<div class=\"hgb-feedback {cls}\"><strong>{act}:</strong> {msg} <span class=\"meta\">(uptime {up}s • PGO IPC={ipc} • I$ miss={icache}% • WASM={wmem}MB)</span></div>\n",
            cls = action_cls,
            act = if self.last_action_name.is_empty() {
                "TELEMETRY".to_string()
            } else {
                escape_html(&self.last_action_name)
            },
            msg = escape_html(&self.last_action_message),
            up = self.uptime_secs,
            ipc = f2(self.pgo_ipc),
            icache = f2(self.pgo_icache_miss_pct),
            wmem = f1(self.wasm_memory_mb),
        );

        out.push_str("<div class=\"hgb-grid\">\n");
        self.render_mesh_topology_panel(out, dp_pct);
        self.render_npu_router_panel(out);
        self.render_microvm_canary_panel(out);
        self.render_pid_hysteresis_panel(out);
        self.render_office365_panel(out);
        self.render_agent_swarm_panel(out);
        self.render_ebpf_safety_panel(out);
        out.push_str("</div>\n</div>\n");
    }

    /// Renders the interactive SVG+HTML Cockpit dashboard directly in compiled Rust/WASM.
    pub fn render_dashboard(&self) -> String {
        let mut out = String::with_capacity(16_384);
        self.render_dashboard_into(&mut out);
        out
    }

    fn render_mesh_topology_panel(&self, out: &mut String, dp_pct: f64) {
        out.push_str("<section class=\"panel\" id=\"panel-mesh-topology\">\n");
        let _ = write!(
            out,
            "<h2>1. Mesh Network Topology &amp; Federated Privacy <span class=\"sub\">BFT Validators: {} (f={}) • View {} • Seq {}</span></h2>\n",
            self.bft_validators, self.bft_f, self.bft_view, self.bft_committed_seq
        );

        let mut coords: Vec<(f64, f64)> = Vec::with_capacity(self.mesh_nodes.len());
        let count = self.mesh_nodes.len().max(1);
        for i in 0..self.mesh_nodes.len() {
            if count == 1 {
                coords.push((260.0, 115.0));
            } else if i == 0 {
                coords.push((260.0, 62.0));
            } else {
                let frac = (i as f64) / ((count - 1) as f64);
                let x = 90.0 + frac * 340.0;
                let y = if i % 2 == 1 { 172.0 } else { 148.0 };
                coords.push((x, y));
            }
        }

        out.push_str("<svg class=\"svg-canvas\" viewBox=\"0 0 520 230\" width=\"100%\" height=\"230\" role=\"img\" aria-label=\"Mesh Network Topology\">\n");
        out.push_str("<rect x=\"0\" y=\"0\" width=\"520\" height=\"230\" rx=\"10\" fill=\"#0b1220\" stroke=\"#1e293b\"/>\n");

        for edge in &self.mesh_edges {
            if let (Some(&(x1, y1)), Some(&(x2, y2))) = (coords.get(edge.from_idx), coords.get(edge.to_idx)) {
                let (stroke, dash) = if edge.partitioned {
                    ("#ef4444", " stroke-dasharray=\"5,4\"")
                } else {
                    ("#38bdf8", "")
                };
                let mx = (x1 + x2) * 0.5;
                let my = (y1 + y2) * 0.5 - 5.0;
                let _ = write!(
                    out,
                    "<line x1=\"{x1}\" y1=\"{y1}\" x2=\"{x2}\" y2=\"{y2}\" stroke=\"{stroke}\" stroke-width=\"2\"{dash}/>\n",
                    x1 = f1(x1),
                    y1 = f1(y1),
                    x2 = f1(x2),
                    y2 = f1(y2),
                    stroke = stroke,
                    dash = dash,
                );
                let _ = write!(
                    out,
                    "<text x=\"{mx}\" y=\"{my}\" fill=\"#94a3b8\" font-size=\"10\" text-anchor=\"middle\">{rtt}ms{tag}</text>\n",
                    mx = f1(mx),
                    my = f1(my),
                    rtt = f1(edge.rtt_ms),
                    tag = if edge.partitioned { " PART" } else { "" },
                );
            }
        }

        for (i, node) in self.mesh_nodes.iter().enumerate() {
            let (cx, cy) = coords[i];
            let (fill, ring) = if node.partitioned {
                ("#450a0a", "#ef4444")
            } else if node.raft_role.eq_ignore_ascii_case("Leader") {
                ("#0c4a6e", "#22d3ee")
            } else {
                ("#0f172a", "#34d399")
            };
            let _ = write!(
                out,
                "<g class=\"mesh-node\">\
                  <circle cx=\"{cx}\" cy=\"{cy}\" r=\"24\" fill=\"{fill}\" stroke=\"{ring}\" stroke-width=\"2.5\"/>\
                  <text x=\"{cx}\" y=\"{ry}\" fill=\"#f8fafc\" font-size=\"10\" font-weight=\"700\" text-anchor=\"middle\">{role}</text>\
                  <text x=\"{cx}\" y=\"{vy}\" fill=\"#94a3b8\" font-size=\"9\" text-anchor=\"middle\">{vms}vm</text>\
                  <text x=\"{cx}\" y=\"{ny}\" fill=\"#e2e8f0\" font-size=\"11\" font-weight=\"600\" text-anchor=\"middle\">{id}</text>\
                </g>\n",
                cx = f1(cx),
                cy = f1(cy),
                ry = f1(cy - 2.0),
                vy = f1(cy + 10.0),
                ny = f1(cy + 38.0),
                fill = fill,
                ring = ring,
                role = escape_html(&node.raft_role),
                vms = node.active_microvms,
                id = escape_html(&node.node_id),
            );
        }
        out.push_str("</svg>\n");

        let partitioned_cnt = self.mesh_nodes.iter().filter(|n| n.partitioned).count();
        let _ = write!(
            out,
            "<div class=\"dp-budget\">\
              <div class=\"dp-row\"><span>Federated Privacy DP Budget (&epsilon;={spent}/{bud}, &delta;={delta})</span><span>Nodes: {cnt} | Partitions: {part}</span></div>\
              <div class=\"bar-track\"><div class=\"bar-fill bar-dp\" style=\"width:{dp_pct}%\"></div></div>\
            </div>\n",
            spent = f2(self.dp_epsilon_spent),
            bud = f2(self.dp_epsilon_budget),
            delta = f5(self.dp_delta),
            cnt = self.mesh_nodes.len(),
            part = partitioned_cnt,
            dp_pct = f1(dp_pct),
        );
        out.push_str("</section>\n");
    }

    fn render_npu_router_panel(&self, out: &mut String) {
        let total_w = (self.npu_weight_pct + self.igpu_weight_pct + self.cpu_weight_pct).max(1.0);
        let npu_w = (self.npu_weight_pct / total_w) * 440.0;
        let igpu_w = (self.igpu_weight_pct / total_w) * 440.0;
        let cpu_w = (self.cpu_weight_pct / total_w) * 440.0;

        out.push_str("<section class=\"panel\" id=\"panel-npu-router\">\n");
        let _ = write!(
            out,
            "<h2>2. NPU / iGPU / CPU Router &amp; Lookahead Decision <span class=\"sub\">Target: {} | Mojo: {}</span></h2>\n",
            escape_html(&self.active_route_target),
            if self.mojo_accelerated { "INT8 SIMD" } else { "Rust Parity" }
        );

        out.push_str("<svg class=\"svg-canvas\" viewBox=\"0 0 520 132\" width=\"100%\" height=\"132\" role=\"img\" aria-label=\"NPU iGPU CPU Router Allocation\">\n");
        out.push_str("<rect x=\"0\" y=\"0\" width=\"520\" height=\"132\" rx=\"10\" fill=\"#0b1220\" stroke=\"#1e293b\"/>\n");
        let _ = write!(
            out,
            "<text x=\"16\" y=\"24\" fill=\"#cbd5e1\" font-size=\"11\" font-weight=\"600\">Hardware Allocation Matrix (NPU / iGPU / CPU)</text>\n\
             <rect x=\"40\" y=\"36\" width=\"440\" height=\"22\" rx=\"5\" fill=\"#1e293b\"/>\n\
             <rect x=\"40\" y=\"36\" width=\"{npu_w}\" height=\"22\" rx=\"4\" fill=\"#22d3ee\"/>\n\
             <rect x=\"{ix}\" y=\"36\" width=\"{igpu_w}\" height=\"22\" fill=\"#a855f7\"/>\n\
             <rect x=\"{cx}\" y=\"36\" width=\"{cpu_w}\" height=\"22\" rx=\"4\" fill=\"#f59e0b\"/>\n\
             <text x=\"40\" y=\"76\" fill=\"#22d3ee\" font-size=\"11\">NPU {npu}%</text>\n\
             <text x=\"180\" y=\"76\" fill=\"#c084fc\" font-size=\"11\">iGPU {igpu}%</text>\n\
             <text x=\"320\" y=\"76\" fill=\"#fbbf24\" font-size=\"11\">CPU {cpu}%</text>\n\
             <text x=\"16\" y=\"102\" fill=\"#94a3b8\" font-size=\"11\">Clock Gate: {gate}% ({mode}) | Thermal: {therm} | Q8 Vectors: {q8} ({sav}% savings)</text>\n\
             <text x=\"16\" y=\"120\" fill=\"#34d399\" font-size=\"11\" font-weight=\"600\">500ms Lookahead: {act} (spike={sp}, pred_p99={p99}ms, pred_mem={mem}MB)</text>\n",
            npu_w = f1(npu_w),
            ix = f1(40.0 + npu_w),
            igpu_w = f1(igpu_w),
            cx = f1(40.0 + npu_w + igpu_w),
            cpu_w = f1(cpu_w),
            npu = f0(self.npu_weight_pct),
            igpu = f0(self.igpu_weight_pct),
            cpu = f0(self.cpu_weight_pct),
            gate = f1(self.npu_clock_gate_pct),
            mode = escape_html(&self.npu_clock_mode),
            therm = escape_html(&self.thermal_status),
            q8 = self.q8_ast_vectors_shared,
            sav = f0(self.routing_cycle_savings_pct),
            act = escape_html(&self.lookahead_action),
            sp = f2(self.lookahead_spike_prob_500ms),
            p99 = f1(self.lookahead_pred_p99_ms_500ms),
            mem = f0(self.lookahead_pred_mem_mb_500ms),
        );
        out.push_str("</svg>\n");

        let shed_label = if self.lookahead_shed_tiers.is_empty() {
            "none (all tiers retained)".to_string()
        } else {
            self.lookahead_shed_tiers.join(", ")
        };
        let _ = write!(
            out,
            "<div class=\"matrix-grid\">\
              <div class=\"kv\"><span>Lookahead Decision</span><strong>{}</strong></div>\
              <div class=\"kv\"><span>Shed Tiers</span><strong>{}</strong></div>\
              <div class=\"kv\"><span>Immunity Sigs</span><strong>{}</strong></div>\
              <div class=\"kv\"><span>Rationale</span><strong>{}</strong></div>\
            </div>\n",
            escape_html(&self.lookahead_action),
            escape_html(&shed_label),
            self.immunity_signatures_active,
            escape_html(&self.lookahead_reason),
        );
        out.push_str("</section>\n");
    }

    fn render_microvm_canary_panel(&self, out: &mut String) {
        out.push_str("<section class=\"panel\" id=\"panel-microvm-canary\">\n");
        let _ = write!(
            out,
            "<h2>3. Firecracker MicroVMs &amp; Canary Rollback Ledger <span class=\"sub\">Warm Slots: {} FC / {} WASM • Hit {}% • Checkout {}µs</span></h2>\n",
            self.firecracker_warm_slots,
            self.wasm_warm_slots,
            f0(self.warm_hit_ratio * 100.0),
            f0(self.avg_checkout_us)
        );

        out.push_str("<div class=\"cards-row\">\n");
        for vm in self.microvms.iter().take(4) {
            let _ = write!(
                out,
                "<div class=\"vm-card\">\
                  <div class=\"vm-head\"><strong>{id}</strong><span class=\"badge badge-ok\">{st}</span></div>\
                  <div class=\"vm-meta\">RAM: {ram} MB | CPU: {cpu}%</div>\
                  <div class=\"vm-meta\">Workload: <code>{tool}</code></div>\
                </div>\n",
                id = escape_html(&vm.vm_id),
                st = escape_html(&vm.state),
                ram = vm.allocated_ram_mb,
                cpu = f1(vm.cpu_util_pct),
                tool = escape_html(&vm.running_tool),
            );
        }

        let short_active = short_hash(&self.canary_active_sha256);
        let short_healthy = short_hash(&self.canary_last_healthy_sha256);
        let _ = write!(
            out,
            "<div class=\"vm-card canary-card\">\
              <div class=\"vm-head\"><strong>Canary Rollback Ledger</strong><span class=\"badge {cls}\">{st}</span></div>\
              <div class=\"vm-meta\">Active SHA: <code>{asha}</code> | Healthy: <code>{hsha}</code></div>\
              <div class=\"vm-meta\">Rollbacks: <strong>{rb}</strong> | Symlinks: <strong>{sym}</strong> | Boot: {boot}ms</div>\
            </div>\n",
            cls = if self.canary_symlinks_intact { "badge-ok" } else { "badge-warn" },
            st = escape_html(&self.canary_status),
            asha = escape_html(&short_active),
            hsha = escape_html(&short_healthy),
            rb = self.canary_rollback_count,
            sym = if self.canary_symlinks_intact { "INTACT" } else { "RECOVERING" },
            boot = self.canary_boot_duration_ms,
        );
        out.push_str("</div>\n</section>\n");
    }

    fn render_pid_hysteresis_panel(&self, out: &mut String) {
        out.push_str("<section class=\"panel\" id=\"panel-pid-hysteresis\">\n");
        let _ = write!(
            out,
            "<h2>4. PID Hysteresis Phase-Portrait &amp; 500ms Forecast <span class=\"sub\">Deadband [{lo}, {hi}] • Gain {gain} • Dampened {damp}</span></h2>\n",
            lo = f2(self.hyst_lower_deadband),
            hi = f2(self.hyst_upper_deadband),
            gain = f2(self.damping_gain),
            damp = self.oscillations_dampened,
        );

        out.push_str("<div class=\"svg-dual\">\n");

        let plot_x = |x: f64| -> f64 { 34.0 + x.clamp(0.0, 1.0) * 230.0 };
        let plot_y = |y: f64| -> f64 { 95.0 - y.clamp(-1.0, 1.0) * 70.0 };
        let db_x0 = plot_x(self.hyst_lower_deadband);
        let db_x1 = plot_x(self.hyst_upper_deadband);

        let mut phase_pts = String::new();
        for (idx, (x, y)) in self.hysteresis_trail.iter().enumerate() {
            if idx > 0 {
                phase_pts.push(' ');
            }
            let _ = write!(phase_pts, "{},{}", f1(plot_x(*x)), f1(plot_y(*y)));
        }
        let (last_x, last_y) = self
            .hysteresis_trail
            .last()
            .copied()
            .unwrap_or((self.exhaustion_prob_500ms, self.pid_output));

        out.push_str("<svg class=\"svg-canvas\" viewBox=\"0 0 280 190\" width=\"100%\" height=\"190\" role=\"img\" aria-label=\"PID Hysteresis Loop Phase Portrait\">\n");
        out.push_str("<rect x=\"0\" y=\"0\" width=\"280\" height=\"190\" rx=\"10\" fill=\"#0b1220\" stroke=\"#1e293b\"/>\n");
        let _ = write!(
            out,
            "<rect x=\"{db_x0}\" y=\"20\" width=\"{db_w}\" height=\"150\" fill=\"#f59e0b\" fill-opacity=\"0.12\" stroke=\"#f59e0b\" stroke-dasharray=\"3,3\"/>\n\
             <line x1=\"34\" y1=\"95\" x2=\"266\" y2=\"95\" stroke=\"#334155\" stroke-width=\"1\"/>\n\
             <line x1=\"34\" y1=\"20\" x2=\"34\" y2=\"170\" stroke=\"#334155\" stroke-width=\"1\"/>\n\
             <polyline fill=\"none\" stroke=\"#22d3ee\" stroke-width=\"2.2\" points=\"{pts}\"/>\n\
             <circle cx=\"{lx}\" cy=\"{ly}\" r=\"4.5\" fill=\"#f43f5e\" stroke=\"#fff\" stroke-width=\"1.2\"/>\n\
             <text x=\"12\" y=\"14\" fill=\"#cbd5e1\" font-size=\"10\" font-weight=\"600\">Hysteresis Loop (Risk vs PID Output={po})</text>\n\
             <text x=\"150\" y=\"183\" fill=\"#94a3b8\" font-size=\"9\" text-anchor=\"middle\">Exhaustion Risk [0.0 .. 1.0]</text>\n",
            db_x0 = f1(db_x0),
            db_w = f1((db_x1 - db_x0).max(4.0)),
            pts = phase_pts,
            lx = f1(plot_x(last_x)),
            ly = f1(plot_y(last_y)),
            po = f2(self.pid_output),
        );
        out.push_str("</svg>\n");

        let mut p99_pts = String::new();
        let mut risk_pts = String::new();
        let p99_max = self
            .forecast_p99_trail
            .iter()
            .copied()
            .fold(100.0_f64, f64::max)
            .max(50.0);
        let n_p99 = self.forecast_p99_trail.len().max(1);
        for (i, v) in self.forecast_p99_trail.iter().enumerate() {
            let x = if n_p99 == 1 {
                140.0
            } else {
                26.0 + (i as f64 / (n_p99 - 1) as f64) * 236.0
            };
            let y = 162.0 - ((*v / p99_max).clamp(0.0, 1.0) * 130.0);
            if i > 0 {
                p99_pts.push(' ');
            }
            let _ = write!(p99_pts, "{},{}", f1(x), f1(y));
        }
        let n_r = self.forecast_risk_trail.len().max(1);
        for (i, r) in self.forecast_risk_trail.iter().enumerate() {
            let x = if n_r == 1 {
                140.0
            } else {
                26.0 + (i as f64 / (n_r - 1) as f64) * 236.0
            };
            let y = 162.0 - (r.clamp(0.0, 1.0) * 130.0);
            if i > 0 {
                risk_pts.push(' ');
            }
            let _ = write!(risk_pts, "{},{}", f1(x), f1(y));
        }

        out.push_str("<svg class=\"svg-canvas\" viewBox=\"0 0 280 190\" width=\"100%\" height=\"190\" role=\"img\" aria-label=\"500ms Lookahead Forecast\">\n");
        out.push_str("<rect x=\"0\" y=\"0\" width=\"280\" height=\"190\" rx=\"10\" fill=\"#0b1220\" stroke=\"#1e293b\"/>\n");
        let _ = write!(
            out,
            "<line x1=\"26\" y1=\"162\" x2=\"266\" y2=\"162\" stroke=\"#334155\" stroke-width=\"1\"/>\n\
             <line x1=\"26\" y1=\"30\" x2=\"26\" y2=\"162\" stroke=\"#334155\" stroke-width=\"1\"/>\n\
             <polyline fill=\"none\" stroke=\"#34d399\" stroke-width=\"2.2\" points=\"{p99_pts}\"/>\n\
             <polyline fill=\"none\" stroke=\"#f43f5e\" stroke-width=\"2\" stroke-dasharray=\"4,2\" points=\"{risk_pts}\"/>\n\
             <text x=\"12\" y=\"14\" fill=\"#cbd5e1\" font-size=\"10\" font-weight=\"600\">500ms Forecast (p99={p99}ms | risk={rk})</text>\n\
             <text x=\"146\" y=\"183\" fill=\"#94a3b8\" font-size=\"9\" text-anchor=\"middle\">Green: pred p99 ms | Red dashed: spike prob</text>\n",
            p99_pts = p99_pts,
            risk_pts = risk_pts,
            p99 = f1(self.lookahead_pred_p99_ms_500ms),
            rk = f2(self.lookahead_spike_prob_500ms),
        );
        out.push_str("</svg>\n");

        out.push_str("</div>\n</section>\n");
    }

    fn render_office365_panel(&self, out: &mut String) {
        out.push_str("<section class=\"panel\" id=\"panel-office365\">\n");
        let _ = write!(
            out,
            "<h2>5. Microsoft Office 365 Bridge <span class=\"sub\">WIT={} • Circuit {} • Latency {}ms</span></h2>\n",
            if self.office_wit_validated { "VERIFIED" } else { "UNVERIFIED" },
            escape_html(&self.office_circuit_state),
            f2(self.office_last_latency_ms),
        );
        let status_cls = if self.office_connected && self.office_offline_queue == 0 {
            "badge-ok"
        } else {
            "badge-warn"
        };
        let _ = write!(
            out,
            "<div class=\"dp-budget\">\
              <div class=\"dp-row\"><span class=\"badge {cls}\">Link: {link}</span><span>Docs: {docs} • Saves: {saves} • Conflicts: {conf} • Offline Queue: {q} • Desktop Launches: {dl}</span></div>\
              <div class=\"dp-row\"><span>Last Desktop URI:</span><code>{uri}</code></div>\
            </div>\n",
            cls = status_cls,
            link = if self.office_connected { "ONLINE" } else { "QUEUED_SPSC_SQLITE" },
            docs = self.office_active_docs,
            saves = self.office_total_saves,
            conf = self.office_conflicts_resolved,
            q = self.office_offline_queue,
            dl = self.office_desktop_launches,
            uri = escape_html(&self.office_last_protocol_uri),
        );
        out.push_str("</section>\n");
    }

    fn render_agent_swarm_panel(&self, out: &mut String) {
        let state_badge = match self.swarm_budget_guardrail_state.as_str() {
            "HARD_STOP_GUARDED" | "TRIPPED" => "badge-crit",
            "THROTTLING" | "WARN" => "badge-warn",
            _ => "badge-ok",
        };
        let tok_pct = ((self.swarm_total_tokens_used as f64
            / self.swarm_total_token_budget.max(1) as f64)
            * 100.0)
            .clamp(0.0, 100.0);
        let cost_pct = ((self.swarm_total_cost_usd
            / self.swarm_total_cost_budget_usd.max(0.01))
            * 100.0)
            .clamp(0.0, 100.0);
        let alloc_pct = self.swarm_npu_allocated_pct.clamp(0.0, 100.0);
        let reserved_pct = self
            .swarm_npu_reserved_pct
            .clamp(0.0, (100.0 - alloc_pct).max(0.0));
        let headroom_pct = (100.0 - alloc_pct - reserved_pct).clamp(0.0, 100.0);

        let bar_w = 240.0;
        let alloc_w = (alloc_pct / 100.0) * bar_w;
        let reserved_w = (reserved_pct / 100.0) * bar_w;
        let tok_w = (tok_pct / 100.0) * bar_w;
        let cost_w = (cost_pct / 100.0) * bar_w;
        let warn_x = 95.0 + 0.80 * bar_w;
        let hard_x = 95.0 + 0.95 * bar_w;

        let _ = write!(
            out,
            "<section class=\"panel\" id=\"panel-agent-swarm\">\n\
            <div class=\"panel-hd\">\
            <span class=\"panel-title\">6. AGENT SWARM · NPU ALLOC · TOKEN/COST GUARDRAILS</span>\
            <span class=\"badge {sb}\">{st}</span>\
            </div>\n\
            <svg class=\"chart\" viewBox=\"0 0 360 116\">\n\
            <rect x=\"4\" y=\"4\" width=\"352\" height=\"108\" rx=\"4\" fill=\"#070c16\" stroke=\"#1a2538\"/>\n\
            <text x=\"12\" y=\"28\" class=\"svg-lbl\" fill=\"#94a3b8\">NPU ALLOC {npu:.0}%</text>\n\
            <rect x=\"95\" y=\"16\" width=\"{bw:.1}\" height=\"16\" rx=\"3\" fill=\"#111c2d\"/>\n\
            <rect x=\"95\" y=\"16\" width=\"{aw:.1}\" height=\"16\" rx=\"3\" fill=\"#22d3ee\"/>\n\
            <rect x=\"{rx:.1}\" y=\"16\" width=\"{rw:.1}\" height=\"16\" fill=\"#a78bfa\"/>\n\
            <text x=\"12\" y=\"58\" class=\"svg-lbl\" fill=\"#94a3b8\">TOKENS {tp:.1}%</text>\n\
            <rect x=\"95\" y=\"46\" width=\"{bw:.1}\" height=\"16\" rx=\"3\" fill=\"#111c2d\"/>\n\
            <rect x=\"95\" y=\"46\" width=\"{tw:.1}\" height=\"16\" rx=\"3\" fill=\"#34d399\"/>\n\
            <text x=\"12\" y=\"88\" class=\"svg-lbl\" fill=\"#94a3b8\">COST ${cu:.2}</text>\n\
            <rect x=\"95\" y=\"76\" width=\"{bw:.1}\" height=\"16\" rx=\"3\" fill=\"#111c2d\"/>\n\
            <rect x=\"95\" y=\"76\" width=\"{cw:.1}\" height=\"16\" rx=\"3\" fill=\"#fbbf24\"/>\n\
            <line x1=\"{wx:.1}\" y1=\"42\" x2=\"{wx:.1}\" y2=\"96\" stroke=\"#f59e0b\" stroke-width=\"1.2\" stroke-dasharray=\"3,2\"/>\n\
            <line x1=\"{hx:.1}\" y1=\"42\" x2=\"{hx:.1}\" y2=\"96\" stroke=\"#fb7185\" stroke-width=\"1.5\"/>\n\
            <text x=\"344\" y=\"107\" text-anchor=\"end\" class=\"svg-lbl\" fill=\"#94a3b8\">headroom {hr:.0}% · 80%/95% guardrails</text>\n\
            </svg>\n\
            <div class=\"kv-row\">\
            <div class=\"kv\"><span>Agents</span><b>{n}</b></div>\
            <div class=\"kv\"><span>Tokens</span><b>{tu}/{tb}</b></div>\
            <div class=\"kv\"><span>Budget</span><b>${cu:.2}/${cb:.2}</b></div>\
            </div>\n<div class=\"chips\">\n",
            sb = state_badge,
            st = escape_html(&self.swarm_budget_guardrail_state),
            npu = alloc_pct,
            bw = bar_w,
            aw = alloc_w,
            rx = 95.0 + alloc_w,
            rw = reserved_w,
            tp = tok_pct,
            tw = tok_w,
            cu = self.swarm_total_cost_usd,
            cw = cost_w,
            wx = warn_x,
            hx = hard_x,
            hr = headroom_pct,
            n = self.agent_swarm.len(),
            tu = self.swarm_total_tokens_used,
            tb = self.swarm_total_token_budget,
            cb = self.swarm_total_cost_budget_usd,
        );

        for agent in self.agent_swarm.iter().take(6) {
            let short_spiffe = agent
                .spiffe_id
                .rsplit('/')
                .next()
                .unwrap_or(&agent.agent_id);
            let _ = write!(
                out,
                "<span class=\"chip\">{id} ({sp}) · {st} · NPU {npu:.0}% · tok {tu}/{tb} · ${cu:.2} · dl {dl:.2}</span>",
                id = escape_html(&agent.agent_id),
                sp = escape_html(short_spiffe),
                st = escape_html(&agent.status),
                npu = agent.npu_alloc_pct,
                tu = agent.tokens_used,
                tb = agent.token_budget,
                cu = agent.cost_usd,
                dl = agent.deadlock_score,
            );
        }
        out.push_str("</div>\n</section>\n");
    }

    fn render_ebpf_safety_panel(&self, out: &mut String) {
        let mode_badge = if self.ebpf_kill_hits > 0 || self.ebpf_wasm_mem_violations > 0 {
            "badge-crit"
        } else if self.ebpf_enforce_mode.eq_ignore_ascii_case("Audit") {
            "badge-warn"
        } else {
            "badge-ok"
        };
        let psi_bar_w = ((self.psi_mem_some_avg10.clamp(0.0, 100.0) / 100.0) * 230.0).max(4.0);
        let blk_bar_w = (((self.ebpf_imds_blocks + self.ebpf_kill_hits) as f64).min(50.0) / 50.0 * 230.0).max(4.0);
        let _ = write!(
            out,
            "<section class=\"panel\" id=\"panel-ebpf-safety\">\n\
            <div class=\"panel-hd\">\
            <span class=\"panel-title\">7. eBPF SYSCALL GUARD · PSI/MGLRU · ROLLBACK</span>\
            <span class=\"badge {mb}\">{mode}</span>\
            </div>\n\
            <svg class=\"chart\" viewBox=\"0 0 360 92\">\n\
            <rect x=\"4\" y=\"4\" width=\"352\" height=\"84\" rx=\"4\" fill=\"#070c16\" stroke=\"#1a2538\"/>\n\
            <text x=\"12\" y=\"28\" class=\"svg-lbl\" fill=\"#94a3b8\">PSI MEM {ps:.2}%</text>\n\
            <rect x=\"108\" y=\"16\" width=\"230\" height=\"15\" rx=\"3\" fill=\"#111c2d\"/>\n\
            <rect x=\"108\" y=\"16\" width=\"{pw:.1}\" height=\"15\" rx=\"3\" fill=\"#38bdf8\"/>\n\
            <text x=\"12\" y=\"56\" class=\"svg-lbl\" fill=\"#94a3b8\">BPF BLOCKS {bl}</text>\n\
            <rect x=\"108\" y=\"44\" width=\"230\" height=\"15\" rx=\"3\" fill=\"#111c2d\"/>\n\
            <rect x=\"108\" y=\"44\" width=\"{bw:.1}\" height=\"15\" rx=\"3\" fill=\"#f59e0b\"/>\n\
            <text x=\"12\" y=\"78\" class=\"svg-lbl\" fill=\"#94a3b8\">ELF:{ev} · IMDS:{imds} · PTRACE:{pt} · 100ms:{hp} · DEL:{del}</text>\n\
            </svg>\n\
            <div class=\"kv-row\">\
            <div class=\"kv\"><span>Checks/Kills</span><b>{chk}/{kil}</b></div>\
            <div class=\"kv\"><span>PSI Full</span><b>{pf:.2}%</b></div>\
            <div class=\"kv\"><span>MGLRU TTL</span><b>{ttl}ms</b></div>\
            </div>\n\
            <div class=\"hgb-actions\" style=\"margin-top:6px;\">\
            <button class=\"btn\" data-action=\"apply_ebpf_policy\" data-mode=\"audit\">eBPF Audit</button>\
            <button class=\"btn btn-accent\" data-action=\"apply_ebpf_policy\" data-mode=\"enforce_eperm\">eBPF Strict</button>\
            <button class=\"btn btn-warn\" data-action=\"ebpf_quarantine_rollback\">Quarantine Rollback</button>\
            </div>\n\
            <div class=\"meta\" style=\"margin-top:4px;\">{sum}</div>\n\
            </section>\n",
            mb = mode_badge,
            mode = escape_html(&self.ebpf_enforce_mode),
            ps = self.psi_mem_some_avg10,
            pw = psi_bar_w,
            bl = self.ebpf_imds_blocks + self.ebpf_kill_hits,
            bw = blk_bar_w,
            ev = if self.ebpf_elf_verified { "OK" } else { "NO" },
            imds = if self.ebpf_deny_imds_ssrf { "ON" } else { "OFF" },
            pt = if self.ebpf_deny_ptrace { "ON" } else { "OFF" },
            hp = self.ebpf_homeostatic_preemptions,
            del = self.deleted_mojo_libs_count,
            chk = self.ebpf_total_checks,
            kil = self.ebpf_kill_hits,
            pf = self.psi_mem_full_avg10,
            ttl = self.mglru_min_ttl_ms,
            sum = escape_html(&self.ebpf_last_event_summary),
        );
    }
}

#[cfg(test)]
mod agent_swarm_panel_tests {
    use super::*;

    #[test]
    fn test_agent_swarm_npu_and_budget_guardrail_panel_under_10ms() {
        let mut st = CockpitWasmState::new();
        let payload = r#"{
            "agent_swarm": [
                {
                    "agent_id": "orchestrator-alpha",
                    "spiffe_id": "spiffe://hagibis.mesh/ns/edge/sa/orchestrator-alpha",
                    "status": "RUNNING",
                    "npu_alloc_pct": 48.0,
                    "tokens_used": 95000,
                    "token_budget": 100000,
                    "cost_usd": 4.90,
                    "cost_budget_usd": 5.00,
                    "hot_swapped_plugins": 3,
                    "deadlock_score": 0.05
                },
                {
                    "agent_id": "tool-synthesizer-beta",
                    "spiffe_id": "spiffe://hagibis.mesh/ns/edge/sa/tool-synthesizer-beta",
                    "status": "THROTTLED",
                    "npu_alloc_pct": 24.0,
                    "tokens_used": 45000,
                    "token_budget": 50000,
                    "cost_usd": 2.10,
                    "cost_budget_usd": 2.50,
                    "hot_swapped_plugins": 2,
                    "deadlock_score": 0.12
                }
            ],
            "swarm_guardrails": {
                "npu_reserved_pct": 12.0
            }
        }"#;
        st.ingest_json(payload).expect("ingest swarm");
        assert_eq!(st.agent_swarm.len(), 2);
        assert_eq!(st.swarm_total_tokens_used, 140_000);
        assert_eq!(st.swarm_total_token_budget, 150_000);
        assert!((st.swarm_npu_allocated_pct - 72.0).abs() < 1e-6);
        assert_eq!(st.swarm_budget_guardrail_state, "THROTTLING");

        // Escalate to >=95% guardrail breach
        st.ingest_json(r#"{"budget_guardrails":{"cost_usd":7.40,"cost_budget_usd":7.50}}"#)
            .expect("ingest guardrail breach");
        assert_eq!(st.swarm_budget_guardrail_state, "HARD_STOP_GUARDED");

        let mut buf = String::with_capacity(32_768);
        let t0 = std::time::Instant::now();
        for _ in 0..100 {
            st.render_dashboard_into(&mut buf);
        }
        let avg_ms = t0.elapsed().as_secs_f64() * 1000.0 / 100.0;
        assert!(avg_ms < 10.0, "cockpit render exceeded 10ms SLA: {:.3}ms", avg_ms);
        assert!(buf.contains("id=\"panel-agent-swarm\""));
        assert!(buf.contains("HARD_STOP_GUARDED"));
        assert!(buf.contains("orchestrator-alpha"));
        assert!(buf.contains("NPU 48%"));
    }
}

fn push_capped(vec: &mut Vec<f64>, val: f64, cap: usize) {
    if val.is_finite() {
        vec.push(val);
        while vec.len() > cap {
            vec.remove(0);
        }
    }
}

fn push_pair_capped(vec: &mut Vec<(f64, f64)>, val: (f64, f64), cap: usize) {
    if val.0.is_finite() && val.1.is_finite() {
        vec.push(val);
        while vec.len() > cap {
            vec.remove(0);
        }
    }
}

fn fmt_fixed(val: f64, decimals: u8) -> String {
    if !val.is_finite() {
        return "0".to_string();
    }
    let scale = match decimals {
        0 => 1.0,
        1 => 10.0,
        2 => 100.0,
        5 => 100_000.0,
        _ => 100.0,
    };
    let neg = val < 0.0;
    let abs = val.abs();
    let scaled = (abs * scale + 0.5) as u64;
    let iscale = scale as u64;
    let whole = scaled / iscale;
    let frac = scaled % iscale;
    if decimals == 0 {
        if neg && whole > 0 {
            format!("-{}", whole)
        } else {
            format!("{}", whole)
        }
    } else {
        let sign = if neg && scaled > 0 { "-" } else { "" };
        let width = decimals as usize;
        format!("{}{}.{:0width$}", sign, whole, frac, width = width)
    }
}

fn f0(v: f64) -> String {
    fmt_fixed(v, 0)
}
fn f1(v: f64) -> String {
    fmt_fixed(v, 1)
}
fn f2(v: f64) -> String {
    fmt_fixed(v, 2)
}
fn f5(v: f64) -> String {
    fmt_fixed(v, 5)
}

fn short_hash(s: &str) -> String {
    if s.len() <= 14 {
        s.to_string()
    } else {
        format!("{}..", &s[..12])
    }
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

// ============================================================================
// WebAssembly Linear-Memory C-ABI Exports
// ============================================================================

#[no_mangle]
pub extern "C" fn cockpit_wasm_version() -> u32 {
    COCKPIT_WASM_ABI_VERSION
}

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(len, 1) else {
        return std::ptr::null_mut();
    };
    unsafe { std_alloc(layout) }
}

#[no_mangle]
pub extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 1) {
        unsafe { std_dealloc(ptr, layout) };
    }
}

#[no_mangle]
pub extern "C" fn cockpit_wasm_init() -> u32 {
    let mut guard = GLOBAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(CockpitWasmState::new());
    1
}

#[no_mangle]
pub extern "C" fn cockpit_wasm_ingest_json(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 {
        return -1;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    let Ok(json_str) = std::str::from_utf8(bytes) else {
        return -1;
    };
    let mut guard = GLOBAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(CockpitWasmState::new);
    match state.ingest_json(json_str) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

#[no_mangle]
pub extern "C" fn cockpit_wasm_render_dashboard() -> *const u8 {
    let mut guard = GLOBAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(CockpitWasmState::new);
    let mut reusable = std::mem::take(&mut state.last_rendered_html);
    state.render_dashboard_into(&mut reusable);
    state.last_rendered_html = reusable;
    state.last_rendered_html.as_ptr()
}

#[no_mangle]
pub extern "C" fn cockpit_wasm_last_render_len() -> usize {
    let guard = GLOBAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .as_ref()
        .map(|s| s.last_rendered_html.len())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_state_ingest_all_telemetry_sources_and_render_four_svg_panels() {
        let mut st = CockpitWasmState::new();

        let hud_json = r#"{
            "cpu_frequencies_mhz": [3600, 3550, 3400, 3400],
            "wasm_memory_mb": 14.25,
            "active_mcp_tools": ["hgb_npu_route", "hgb_lancedb_search"],
            "thermal_curve": [51.0, 54.5, 58.2],
            "battery_draw_w": 18.4,
            "mglru_pressure": "nominal",
            "active_task_count": 5,
            "uptime_secs": 420
        }"#;
        st.ingest_json(hud_json).expect("ingest hud");
        assert_eq!(st.uptime_secs, 420);
        assert!((st.cpu_pkg_temp_c - 58.2).abs() < 1e-6);

        let telem_json = r#"{
            "timestamp_iso": "2026-12-06T03:30:00Z",
            "cpu_pkg_temp_c": 63.5,
            "cpu_governor": "schedutil",
            "available_ram_mb": 3072,
            "total_ram_mb": 8192,
            "cluster_mesh_nodes": [
                {"node_id": "alpha-leader", "endpoint": "10.0.0.1:8085", "latency_ms": 0.6, "status": "HEALTHY", "active_microvms": 3, "raft_role": "Leader"},
                {"node_id": "beta-worker", "endpoint": "10.0.0.2:8085", "latency_ms": 3.2, "status": "PARTITIONED", "active_microvms": 1, "raft_role": "Follower", "partitioned": true}
            ],
            "active_microvms": [
                {"vm_id": "fc-rust-healer-9", "allocated_ram_mb": 256, "cpu_util_pct": 44.5, "state": "RUNNING", "running_tool": "hgb_self_heal"}
            ],
            "neural_governor": {
                "exhaustion_prob_500ms": 0.58,
                "predicted_mem_mb_500ms": 6200.0,
                "predicted_p99_ms_500ms": 112.0,
                "circuit_state": "HALF_OPEN",
                "pid_output": 0.48,
                "is_mojo_accelerated": true
            },
            "predictive_hysteresis": {
                "hyst_upper_deadband": 0.70,
                "hyst_lower_deadband": 0.30,
                "damping_gain": 1.25,
                "oscillations_dampened": 7
            },
            "npu_router": {
                "npu_weight_pct": 70.0,
                "igpu_weight_pct": 20.0,
                "cpu_weight_pct": 10.0,
                "active_route_target": "intel-npu-vpu",
                "mojo_accelerated": true,
                "thermal_status": "Elevated"
            },
            "canary_ledger": {
                "status": "VERIFIED",
                "active_sha256": "abcdef0123456789abcdef0123456789",
                "last_healthy_sha256": "11223344556677889900aabbccddeeff",
                "rollback_count": 2,
                "symlinks_intact": true,
                "last_boot_duration_ms": 14
            },
            "privacy_budget": {
                "dp_epsilon_spent": 1.25,
                "dp_epsilon_budget": 4.0,
                "delta": 0.00001
            }
        }"#;
        st.ingest_json(telem_json).expect("ingest telemetry");

        let lookahead_json = r#"{
            "forecast": {
                "spike_prob_500ms": 0.74,
                "pred_mem_mb_500ms": 6450.0,
                "pred_p99_ms_500ms": 136.5,
                "npu_clock_gate_pct": 35.0,
                "action_label": "PREEMPTIVE_SHED_MODERATE",
                "shedding_plan": {
                    "shed_tiers": ["speculative_indexing", "doc_harvest"],
                    "reason": "Predicted 500ms memory surge"
                },
                "npu_clock_gate": {
                    "gate_pct": 35.0,
                    "mode_label": "PREEMPTIVE_GATE"
                }
            },
            "mojo_accelerated": true
        }"#;
        st.ingest_json(lookahead_json).expect("ingest lookahead");

        let action_json = r#"{
            "ok": true,
            "action": "canary_rollback",
            "message": "Rolled back safely in 12ms"
        }"#;
        st.ingest_json(action_json).expect("ingest action");

        let html = st.render_dashboard();
        assert!(html.contains("<svg"), "must render inline SVG graphics");
        assert!(html.contains("alpha-leader"));
        assert!(html.contains("beta-worker"));
        assert!(html.contains("PARTITIONED") || html.contains("PART"));
        assert!(html.contains("NPU 70%"));
        assert!(html.contains("PREEMPTIVE_SHED_MODERATE"));
        assert!(html.contains("fc-rust-healer-9"));
        assert!(html.contains("Canary Rollback Ledger"));
        assert!(html.contains("abcdef012345"));
        assert!(html.contains("<polyline"));
        assert!(html.contains("Hysteresis Loop"));
        assert!(html.contains("500ms Forecast"));
        assert!(html.contains("Rolled back safely in 12ms"));
    }

    #[test]
    fn test_office365_cockpit_snapshot_ingestion_and_render() {
        let mut st = CockpitWasmState::new();
        let o365_json = r#"{
            "office365": {
                "connected": true,
                "active_documents": 3,
                "pending_offline_queue": 0,
                "total_saves": 12,
                "total_conflicts_resolved": 2,
                "total_desktop_launches": 4,
                "circuit_state": "CLOSED",
                "last_protocol_uri": "ms-word:ofe|u|https://contoso.sharepoint.com/Spec.docx",
                "wit_validated": true,
                "last_sync_latency_ms": 14.25
            }
        }"#;
        st.ingest_json(o365_json).expect("ingest office365 snapshot");
        let html = st.render_dashboard();
        assert!(html.contains("panel-office365"));
        assert!(html.contains("Microsoft Office 365 Bridge"));
        assert!(html.contains("Saves: 12"));
        assert!(html.contains("ms-word:ofe|u|https://contoso.sharepoint.com/Spec.docx"));
    }

    #[test]
    fn test_c_abi_linear_memory_exports() {
        assert!(cockpit_wasm_version() >= 1);
        assert_eq!(cockpit_wasm_init(), 1);

        let payload = br#"{"cpu_governor":"powersave","cpu_pkg_temp_c":52.0,"neural_governor":{"exhaustion_prob_500ms":0.22,"pid_output":0.18}}"#;
        let ptr = alloc(payload.len());
        assert!(!ptr.is_null());
        unsafe {
            std::ptr::copy_nonoverlapping(payload.as_ptr(), ptr, payload.len());
        }
        let rc = cockpit_wasm_ingest_json(ptr, payload.len());
        assert_eq!(rc, 0);
        dealloc(ptr, payload.len());

        let html_ptr = cockpit_wasm_render_dashboard();
        let html_len = cockpit_wasm_last_render_len();
        assert!(!html_ptr.is_null());
        assert!(html_len > 500);
        let rendered = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(html_ptr, html_len)).unwrap()
        };
        assert!(rendered.contains("GOV: powersave"));
        assert!(rendered.contains("<svg"));

        assert_eq!(cockpit_wasm_ingest_json(std::ptr::null(), 5), -1);
        let bad = b"{not-json";
        assert_eq!(cockpit_wasm_ingest_json(bad.as_ptr(), bad.len()), -2);
    }

    #[test]
    fn test_cockpit_sub_10ms_frame_render_latency() {
        let mut st = CockpitWasmState::new();
        let payload = r#"{
            "cpu_frequencies_mhz": [3800, 3750, 3600, 3500],
            "cpu_pkg_temp_c": 61.0,
            "available_ram_mb": 4096,
            "total_ram_mb": 16384,
            "active_task_count": 4,
            "npu_router": {"npu_weight_pct": 65.0, "igpu_weight_pct": 20.0, "cpu_weight_pct": 15.0}
        }"#;
        let mut scratch = String::with_capacity(16_384);
        let t0 = std::time::Instant::now();
        for _ in 0..100 {
            st.ingest_json(payload).expect("ingest frame");
            st.render_dashboard_into(&mut scratch);
            assert!(scratch.contains("<svg"));
        }
        let avg_ms = t0.elapsed().as_secs_f64() * 1000.0 / 100.0;
        assert!(avg_ms < 10.0, "cockpit frame render avg {}ms exceeds 10ms SLA", avg_ms);
    }

    #[test]
    fn test_ebpf_safety_panel_ingestion_and_under_10ms() {
        let mut st = CockpitWasmState::new();
        let payload = r#"{
            "hardware_pressure": {
                "psi_mem_some_avg10": 3.25,
                "psi_mem_full_avg10": 0.40,
                "deleted_mojo_libs_count": 0
            },
            "ebpf_safety": {
                "elf_verified": true,
                "enforce_mode": "EnforceKill",
                "deny_imds_ssrf": true,
                "deny_ptrace": true,
                "deny_priv_mounts": true,
                "total_checks": 42,
                "kill_hits": 1,
                "connect4_imds_blocks": 3,
                "homeostatic_100ms_preemptions": 2,
                "last_event_summary": "Blocked connect4 IMDS 169.254.169.254"
            }
        }"#;
        let mut scratch = String::with_capacity(24_576);
        let t0 = std::time::Instant::now();
        st.ingest_json(payload).expect("ingest ebpf panel");
        st.render_dashboard_into(&mut scratch);
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(elapsed_ms < 10.0, "panel 7 render exceeded 10ms: {}ms", elapsed_ms);
        assert!(scratch.contains("panel-ebpf-safety"));
        assert!(scratch.contains("EnforceKill"));
        assert!(scratch.contains("Blocked connect4 IMDS"));
    }
}
