//! Hermes-Style Decentralized Multi-Agent Cognitive Swarm Orchestrator (`hgb-daemon`).
//!
//! Combines:
//! - Decentralized peer-to-peer agent role negotiation (`Planner`, `Executor`, `Verifier`,
//!   `BrowserAgent`, `ReflectionGuard`) with deterministic bid scoring.
//! - Dynamic task decomposition with `hgb_mesh::causal_quorum::VectorClock` causal tags.
//! - Self-reflection & error recovery wired to `hgb_autopoietic::hermes_reflection`.
//! - Real-time token budget & execution frequency regulation matching the anti-windup
//!   PID adaptive governor (`mojo/governance/pid_adaptive_governor.mojo`).

use hgb_autopoietic::hermes_reflection::{
    HermesReflectionEngine, ReflectionDecision, ToolFailureSignal,
};
use hgb_mesh::causal_quorum::{RaftQuorumGuard, VectorClock};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Specialized cognitive roles negotiated dynamically across swarm peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SwarmAgentRole {
    Planner,
    Executor,
    Verifier,
    BrowserAgent,
    ReflectionGuard,
}

impl SwarmAgentRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Planner => "planner",
            Self::Executor => "executor",
            Self::Verifier => "verifier",
            Self::BrowserAgent => "browser_agent",
            Self::ReflectionGuard => "reflection_guard",
        }
    }
}

/// Real-time peer node capability & health advertisement used for role negotiation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmPeerSpec {
    pub peer_id: String,
    pub preferred_roles: Vec<SwarmAgentRole>,
    pub current_load: f64,     // 0.0 (idle) .. 1.0 (saturated)
    pub reliability: f64,      // 0.0 .. 1.0
    pub max_token_budget: u64,
    pub has_npu: bool,
    pub healthy: bool,
}

/// Real-time NPU & host telemetry sample feeding the PID token/frequency governor.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct NpuTelemetryInput {
    pub npu_util_pct: f64,
    pub thermal_c: f64,
    pub mem_psi_pct: f64,
    pub latency_ms: f64,
    pub dt_s: f64,
}

/// Regulated swarm execution envelope emitted by the PID governor.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SwarmBudgetDirective {
    pub control_u: f64,
    pub token_budget: u64,
    pub max_freq_hz: f64,
    pub throttled: bool,
    pub hysteresis_state: u8, // 0=CLOSED, 1=HALF_OPEN, 2=OPEN, 3=RECOVERY
}

/// Anti-windup PID regulator matching `mojo/governance/pid_adaptive_governor.mojo`.
#[derive(Debug, Clone)]
pub struct PidSwarmBudgetGovernor {
    pub kp: f64,
    pub ki: f64,
    pub kd: f64,
    pub base_token_budget: u64,
    pub min_token_budget: u64,
    pub base_freq_hz: f64,
    integral: f64,
    prev_err: f64,
    filtered_deriv: f64,
    hyst_state: u8,
}

impl PidSwarmBudgetGovernor {
    pub fn new(base_token_budget: u64, min_token_budget: u64, base_freq_hz: f64) -> Self {
        Self {
            kp: 2.0,
            ki: 0.5,
            kd: 1.0,
            base_token_budget: base_token_budget.max(256),
            min_token_budget: min_token_budget.max(128).min(base_token_budget.max(256)),
            base_freq_hz: base_freq_hz.max(0.5),
            integral: 0.0,
            prev_err: 0.0,
            filtered_deriv: 0.0,
            hyst_state: 0,
        }
    }

    pub fn regulate(&mut self, tel: NpuTelemetryInput) -> SwarmBudgetDirective {
        let dt = if tel.dt_s.is_finite() && tel.dt_s > 0.0001 {
            tel.dt_s.min(60.0)
        } else {
            0.05
        };
        let valid = tel.npu_util_pct.is_finite()
            && tel.thermal_c.is_finite()
            && tel.mem_psi_pct.is_finite()
            && tel.latency_ms.is_finite();
        if !valid {
            self.hyst_state = 2;
            return SwarmBudgetDirective {
                control_u: 2.5,
                token_budget: self.min_token_budget,
                max_freq_hz: 0.5,
                throttled: true,
                hysteresis_state: 2,
            };
        }

        let err = ((tel.npu_util_pct - 60.0) / 40.0).max(0.0)
            + ((tel.thermal_c - 70.0) / 20.0).max(0.0)
            + ((tel.mem_psi_pct - 10.0) / 40.0).max(0.0)
            + ((tel.latency_ms - 80.0) / 200.0).max(0.0);

        let deadband = 0.01;
        let eff_err = if err.abs() <= deadband {
            0.0
        } else {
            err - deadband * err.signum()
        };

        let raw_deriv = ((eff_err - self.prev_err) / dt).clamp(-25.0, 25.0);
        let tau = 0.025;
        let alpha = dt / (tau + dt);
        let deriv = (self.filtered_deriv + alpha * (raw_deriv - self.filtered_deriv)).clamp(-25.0, 25.0);

        if eff_err != 0.0 {
            self.integral = (self.integral + eff_err * dt).clamp(-10.0, 10.0);
        }
        let u_unsat = self.kp * eff_err + self.ki * self.integral + self.kd * deriv;
        let u = u_unsat.clamp(-10.0, 10.0);
        if (u_unsat - u).abs() > f64::EPSILON && self.ki > 0.0 {
            // Dynamic back-calculation anti-windup clamping
            self.integral = (self.integral + (u - u_unsat) * (0.25 / self.ki)).clamp(-10.0, 10.0);
        }
        self.prev_err = eff_err;
        self.filtered_deriv = deriv;

        let mag = u.abs();
        self.hyst_state = match self.hyst_state {
            0 if mag >= 2.5 => 2,
            0 if mag >= 1.0 => 1,
            1 if mag >= 2.5 => 2,
            1 if mag < 0.5 => 0,
            2 if mag < 1.5 => 3,
            3 if mag < 0.5 => 0,
            3 if mag >= 2.5 => 2,
            s => s,
        };

        let scale = (1.0 - (u.max(0.0) / 10.0) * 0.85).clamp(0.15, 1.0);
        let budget = ((self.base_token_budget as f64) * scale)
            .round()
            .max(self.min_token_budget as f64) as u64;
        let freq_hz = (self.base_freq_hz * scale).max(0.5);

        SwarmBudgetDirective {
            control_u: u,
            token_budget: budget,
            max_freq_hz: freq_hz,
            throttled: self.hyst_state >= 1 || scale < 0.9,
            hysteresis_state: self.hyst_state,
        }
    }
}

/// Decomposed subtask assigned to a negotiated peer role.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmSubtask {
    pub task_id: String,
    pub role: SwarmAgentRole,
    pub assigned_peer: Option<String>,
    pub description: String,
    pub token_budget: u64,
    pub depends_on: Vec<String>,
    pub vector_clock: VectorClock,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmTelemetrySnapshot {
    pub active_peers: usize,
    pub negotiated_roles: BTreeMap<String, String>,
    pub decomposed_tasks: usize,
    pub reflections_triggered: usize,
    pub budget_directive: SwarmBudgetDirective,
    pub quorum_ready: bool,
    pub timestamp_ms: u64,
}

/// Decentralized Hermes-style cognitive swarm orchestrator.
pub struct SwarmOrchestrator {
    pub node_id: String,
    pub peers: BTreeMap<String, SwarmPeerSpec>,
    pub governor: PidSwarmBudgetGovernor,
    pub reflection: HermesReflectionEngine,
    pub vector_clock: VectorClock,
    pub quorum: RaftQuorumGuard,
    pub reflections_triggered: usize,
}

impl SwarmOrchestrator {
    pub fn new(node_id: impl Into<String>, total_voters: usize, base_token_budget: u64) -> Self {
        let nid = node_id.into();
        Self {
            quorum: RaftQuorumGuard::new(nid.clone(), total_voters, 1),
            node_id: nid,
            peers: BTreeMap::new(),
            governor: PidSwarmBudgetGovernor::new(base_token_budget, 512, 20.0),
            reflection: HermesReflectionEngine::default(),
            vector_clock: VectorClock::new(),
            reflections_triggered: 0,
        }
    }

    pub fn register_peer(&mut self, spec: SwarmPeerSpec) {
        self.peers.insert(spec.peer_id.clone(), spec);
    }

    /// Decentralized P2P role negotiation selecting the highest-scoring healthy peer per role.
    pub fn negotiate_roles(&mut self) -> BTreeMap<SwarmAgentRole, String> {
        let roles = [
            SwarmAgentRole::Planner,
            SwarmAgentRole::Executor,
            SwarmAgentRole::Verifier,
            SwarmAgentRole::BrowserAgent,
            SwarmAgentRole::ReflectionGuard,
        ];
        let mut assignments = BTreeMap::new();
        let mut usage: BTreeMap<String, usize> = BTreeMap::new();

        for role in roles {
            let mut best: Option<(f64, String)> = None;
            for peer in self.peers.values() {
                if !peer.healthy {
                    continue;
                }
                let role_bonus = if peer.preferred_roles.contains(&role) { 0.45 } else { 0.0 };
                let npu_bonus = if peer.has_npu && matches!(role, SwarmAgentRole::Planner | SwarmAgentRole::ReflectionGuard) {
                    0.20
                } else {
                    0.0
                };
                let penalty = (*usage.get(&peer.peer_id).unwrap_or(&0) as f64) * 0.12;
                let score = role_bonus + npu_bonus + (1.0 - peer.current_load.clamp(0.0, 1.0)) * 0.3 + peer.reliability.clamp(0.0, 1.0) * 0.25 - penalty;
                let replace = match &best {
                    None => true,
                    Some((bs, bp)) => score > *bs || ((score - *bs).abs() < 1e-9 && peer.peer_id < *bp),
                };
                if replace {
                    best = Some((score, peer.peer_id.clone()));
                }
            }
            if let Some((_, winner)) = best {
                *usage.entry(winner.clone()).or_insert(0) += 1;
                assignments.insert(role, winner);
            }
        }
        self.vector_clock.tick(&self.node_id);
        assignments
    }

    /// Dynamically decomposes a high-level goal into ordered subtasks with PID-regulated budgets.
    pub fn decompose_goal(
        &mut self,
        goal: &str,
        telemetry: NpuTelemetryInput,
    ) -> (Vec<SwarmSubtask>, SwarmBudgetDirective) {
        let directive = self.governor.regulate(telemetry);
        let roles = self.negotiate_roles();
        let lower = goal.to_lowercase();
        let needs_browser = lower.contains("browse")
            || lower.contains("scrape")
            || lower.contains("dom")
            || lower.contains("web")
            || lower.contains("url");

        let mut plan_roles = vec![SwarmAgentRole::Planner];
        if needs_browser {
            plan_roles.push(SwarmAgentRole::BrowserAgent);
        }
        plan_roles.push(SwarmAgentRole::Executor);
        plan_roles.push(SwarmAgentRole::Verifier);
        plan_roles.push(SwarmAgentRole::ReflectionGuard);

        let per_task_budget = (directive.token_budget / (plan_roles.len() as u64)).max(128);
        let mut tasks = Vec::with_capacity(plan_roles.len());
        let mut prev_id: Option<String> = None;

        for (idx, role) in plan_roles.into_iter().enumerate() {
            self.vector_clock.tick(&self.node_id);
            let tid = format!("task-{}-{}", idx + 1, role.as_str());
            tasks.push(SwarmSubtask {
                task_id: tid.clone(),
                role,
                assigned_peer: roles.get(&role).cloned(),
                description: format!("[{}] {}", role.as_str(), goal),
                token_budget: per_task_budget,
                depends_on: prev_id.clone().into_iter().collect(),
                vector_clock: self.vector_clock.clone(),
            });
            prev_id = Some(tid);
        }
        (tasks, directive)
    }

    /// Runs the Hermes self-reflection loop on a failed peer subtask.
    pub fn reflect_failure(&mut self, signal: &ToolFailureSignal) -> ReflectionDecision {
        self.reflections_triggered = self.reflections_triggered.saturating_add(1);
        self.vector_clock.tick(&self.node_id);
        self.reflection.reflect(signal)
    }

    pub fn telemetry_snapshot(&mut self, telemetry: NpuTelemetryInput) -> SwarmTelemetrySnapshot {
        let directive = self.governor.regulate(telemetry);
        let roles = self
            .negotiate_roles()
            .into_iter()
            .map(|(k, v)| (k.as_str().to_string(), v))
            .collect();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        SwarmTelemetrySnapshot {
            active_peers: self.peers.values().filter(|p| p.healthy).count(),
            negotiated_roles: roles,
            decomposed_tasks: 0,
            reflections_triggered: self.reflections_triggered,
            budget_directive: directive,
            quorum_ready: self.quorum.has_quorum(),
            timestamp_ms: now_ms,
        }
    }
}
