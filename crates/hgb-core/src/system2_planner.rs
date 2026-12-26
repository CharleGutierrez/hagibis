//! # Step 3: System-2 Neuro-Symbolic Planning & Speculative Sandbox Search
//!
//! Implements a bounded UCB1 Monte Carlo Tree Search (MCTS) planner integrated with:
//! - `TestTimeComputeBudget`: dynamically scales search depth/nodes by difficulty and
//!   uncertainty while strictly enforcing laptop thermal (`< 78°C`) and RAM (`>= 1000 MB`) caps.
//! - `SymbolicVerifier`: mathematically prunes invalid transitions *before* expanding nodes.
//! - `SpeculativeSandboxEnv`: snapshots state before every speculative action branch and
//!   rolls back deterministically after exploring or pruning (compatible with WASM/Chrono-Warp).

use std::time::Instant;

use serde::{Deserialize, Serialize};

/// Dynamic test-time compute budget protecting both cost and host hardware.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestTimeComputeBudget {
    pub max_nodes: usize,
    pub max_depth: usize,
    pub max_wall_ms: u64,
    pub max_cost_usd: f64,
    pub thermal_ceiling_c: f64,
    pub min_ram_mb: u64,
    pub exploration_c: f64,
}

impl Default for TestTimeComputeBudget {
    fn default() -> Self {
        Self {
            max_nodes: 64,
            max_depth: 8,
            max_wall_ms: 2_500,
            max_cost_usd: 0.25,
            thermal_ceiling_c: 78.0,
            min_ram_mb: 1_000,
            exploration_c: std::f64::consts::SQRT_2,
        }
    }
}

impl TestTimeComputeBudget {
    /// Dynamically scales compute budget based on difficulty/uncertainty and host headroom.
    pub fn scale_for_difficulty(
        &self,
        difficulty: f64,
        uncertainty: f64,
        thermal_c: f64,
        avail_ram_mb: u64,
    ) -> ScaledBudgetDecision {
        if thermal_c >= self.thermal_ceiling_c {
            return ScaledBudgetDecision {
                allowed: false,
                reason: format!("thermal ceiling exceeded ({thermal_c:.1}C >= {:.1}C)", self.thermal_ceiling_c),
                effective_budget: Self {
                    max_nodes: 0,
                    max_depth: 0,
                    ..self.clone()
                },
            };
        }
        if avail_ram_mb < self.min_ram_mb {
            return ScaledBudgetDecision {
                allowed: false,
                reason: format!("low available RAM ({avail_ram_mb}MB < {}MB)", self.min_ram_mb),
                effective_budget: Self {
                    max_nodes: 0,
                    max_depth: 0,
                    ..self.clone()
                },
            };
        }

        let d = difficulty.clamp(0.1, 1.0);
        let u = uncertainty.clamp(0.0, 1.0);
        let intensity = (0.5 * d + 0.5 * u).clamp(0.15, 1.0);
        let thermal_factor = if thermal_c >= self.thermal_ceiling_c - 8.0 {
            0.5
        } else {
            1.0
        };
        let ram_factor = if avail_ram_mb < self.min_ram_mb + 1024 {
            0.6
        } else {
            1.0
        };

        let factor = intensity * thermal_factor * ram_factor;
        let max_nodes = ((self.max_nodes as f64) * factor).round().max(4.0) as usize;
        let max_depth = ((self.max_depth as f64) * factor).round().max(2.0) as usize;

        ScaledBudgetDecision {
            allowed: true,
            reason: format!("scaled factor={factor:.2} (thermal={thermal_c:.1}C, ram={avail_ram_mb}MB)"),
            effective_budget: Self {
                max_nodes,
                max_depth,
                ..self.clone()
            },
        }
    }
}

/// Output of `TestTimeComputeBudget::scale_for_difficulty`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScaledBudgetDecision {
    pub allowed: bool,
    pub reason: String,
    pub effective_budget: TestTimeComputeBudget,
}

/// Outcome of formal/deterministic transition verification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SymbolicCheckResult {
    Valid,
    Pruned { reason: String },
}

/// Formal/deterministic verifier run inside the inner System-2 search loop.
pub trait SymbolicVerifier<S, A> {
    fn verify_transition(&self, state: &S, action: &A, next_state: &S) -> SymbolicCheckResult;
}

/// Speculative execution environment supporting snapshot + instant rollback.
pub trait SpeculativeSandboxEnv<S, A> {
    type SnapshotId: Clone;

    fn current_state(&self) -> S;
    fn snapshot(&mut self) -> Self::SnapshotId;
    fn restore(&mut self, id: &Self::SnapshotId);
    fn propose_actions(&self, state: &S) -> Vec<A>;
    fn apply_action(&mut self, state: &S, action: &A) -> (S, f64, bool, f64);
    /// Returns `(next_state, immediate_reward, is_goal, step_cost_usd)`.
    fn heuristic_value(&self, state: &S) -> f64;
}

#[derive(Debug)]
struct SearchNode<S, A> {
    state: S,
    action_from_parent: Option<A>,
    parent: Option<usize>,
    children: Vec<usize>,
    untried_actions: Vec<A>,
    visits: u64,
    total_value: f64,
    depth: usize,
    is_goal: bool,
    cumulative_reward: f64,
}

/// Summary report returned after System-2 speculative search completes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct System2SearchResult<A> {
    pub found_goal: bool,
    pub best_action_path: Vec<A>,
    pub best_reward: f64,
    pub nodes_expanded: usize,
    pub branches_pruned: usize,
    pub rollbacks_performed: usize,
    pub total_cost_usd: f64,
    pub elapsed_ms: u64,
    pub halted_reason: String,
}

/// Bounded UCB1 MCTS planner with symbolic pruning and deterministic rollback.
pub struct System2MctsPlanner {
    pub budget: TestTimeComputeBudget,
}

impl System2MctsPlanner {
    pub fn new(budget: TestTimeComputeBudget) -> Self {
        Self { budget }
    }

    pub fn search<S, A, E, V>(&self, env: &mut E, verifier: &V) -> System2SearchResult<A>
    where
        S: Clone,
        A: Clone,
        E: SpeculativeSandboxEnv<S, A>,
        V: SymbolicVerifier<S, A>,
    {
        let start = Instant::now();
        if self.budget.max_nodes == 0 || self.budget.max_depth == 0 {
            return System2SearchResult {
                found_goal: false,
                best_action_path: Vec::new(),
                best_reward: 0.0,
                nodes_expanded: 0,
                branches_pruned: 0,
                rollbacks_performed: 0,
                total_cost_usd: 0.0,
                elapsed_ms: start.elapsed().as_millis() as u64,
                halted_reason: "compute budget disabled (0 nodes/depth)".into(),
            };
        }

        let root_snap = env.snapshot();
        let root_state = env.current_state();
        let root_actions = env.propose_actions(&root_state);
        let mut nodes: Vec<SearchNode<S, A>> = vec![SearchNode {
            state: root_state,
            action_from_parent: None,
            parent: None,
            children: Vec::new(),
            untried_actions: root_actions,
            visits: 1,
            total_value: 0.0,
            depth: 0,
            is_goal: false,
            cumulative_reward: 0.0,
        }];

        let mut branches_pruned = 0usize;
        let mut rollbacks_performed = 0usize;
        let mut total_cost_usd = 0.0f64;
        let mut best_goal_node: Option<(usize, f64)> = None;
        let mut best_any_node: (usize, f64) = (0, f64::NEG_INFINITY);
        let mut halted_reason = "search_exhausted".to_string();

        while nodes.len() < self.budget.max_nodes {
            if start.elapsed().as_millis() as u64 >= self.budget.max_wall_ms {
                halted_reason = "max_wall_ms_reached".into();
                break;
            }
            if total_cost_usd >= self.budget.max_cost_usd {
                halted_reason = "max_cost_usd_reached".into();
                break;
            }

            // 1. UCB1 selection down to a node with untried actions or a leaf.
            let mut cur = 0usize;
            loop {
                let n = &nodes[cur];
                if n.is_goal || n.depth >= self.budget.max_depth || !n.untried_actions.is_empty() || n.children.is_empty() {
                    break;
                }
                let parent_visits = (n.visits as f64).max(1.0);
                let c = self.budget.exploration_c;
                let next = *n
                    .children
                    .iter()
                    .max_by(|&&a, &&b| {
                        let na = &nodes[a];
                        let nb = &nodes[b];
                        let ua = ucb1_score(na.total_value, na.visits, parent_visits, c);
                        let ub = ucb1_score(nb.total_value, nb.visits, parent_visits, c);
                        ua.partial_cmp(&ub).unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .unwrap_or(&cur);
                if next == cur {
                    break;
                }
                cur = next;
            }

            // 2. Pop one candidate action and test inside snapshot+rollback boundary.
            if nodes[cur].is_goal || nodes[cur].depth >= self.budget.max_depth || nodes[cur].untried_actions.is_empty() {
                // Reached a dead-end or goal node; check if entire tree is exhausted.
                if cur == 0 && nodes[0].untried_actions.is_empty() && nodes[0].children.is_empty() {
                    halted_reason = "no_valid_actions".into();
                    break;
                }
                // Backprop small penalty to avoid spinning forever on exhausted leaves.
                let val = if nodes[cur].is_goal {
                    nodes[cur].cumulative_reward
                } else {
                    env.heuristic_value(&nodes[cur].state) - 0.1
                };
                backprop(&mut nodes, cur, val);
                if !nodes.iter().any(|n| !n.is_goal && n.depth < self.budget.max_depth && !n.untried_actions.is_empty()) {
                    halted_reason = "frontier_exhausted".into();
                    break;
                }
                continue;
            }

            let action = nodes[cur].untried_actions.remove(0);
            let parent_state = nodes[cur].state.clone();
            let parent_reward = nodes[cur].cumulative_reward;
            let parent_depth = nodes[cur].depth;

            let branch_snap = env.snapshot();
            let (next_state, reward, is_goal, step_cost) = env.apply_action(&parent_state, &action);
            total_cost_usd += step_cost.max(0.0);

            // Restore sandbox immediately so sibling branches see clean state.
            env.restore(&branch_snap);
            rollbacks_performed += 1;

            match verifier.verify_transition(&parent_state, &action, &next_state) {
                SymbolicCheckResult::Pruned { .. } => {
                    branches_pruned += 1;
                    backprop(&mut nodes, cur, -1.0);
                    continue;
                }
                SymbolicCheckResult::Valid => {}
            }

            let child_idx = nodes.len();
            let next_actions = if is_goal || parent_depth + 1 >= self.budget.max_depth {
                Vec::new()
            } else {
                env.propose_actions(&next_state)
            };
            let cum_reward = parent_reward + reward;
            let value = cum_reward + env.heuristic_value(&next_state);

            nodes.push(SearchNode {
                state: next_state,
                action_from_parent: Some(action),
                parent: Some(cur),
                children: Vec::new(),
                untried_actions: next_actions,
                visits: 1,
                total_value: value,
                depth: parent_depth + 1,
                is_goal,
                cumulative_reward: cum_reward,
            });
            nodes[cur].children.push(child_idx);
            backprop(&mut nodes, cur, value);

            if cum_reward > best_any_node.1 {
                best_any_node = (child_idx, cum_reward);
            }
            if is_goal {
                match best_goal_node {
                    None => best_goal_node = Some((child_idx, cum_reward)),
                    Some((_, best_r)) if cum_reward > best_r => best_goal_node = Some((child_idx, cum_reward)),
                    _ => {}
                }
            }
        }

        // Guarantee root state restoration at search exit.
        env.restore(&root_snap);
        rollbacks_performed += 1;

        if nodes.len() >= self.budget.max_nodes && halted_reason == "search_exhausted" {
            halted_reason = "max_nodes_reached".into();
        }

        let (chosen_idx, chosen_reward, found_goal) = match best_goal_node {
            Some((idx, r)) => (idx, r, true),
            None => (best_any_node.0, best_any_node.1.max(0.0), false),
        };
        let path = reconstruct_path(&nodes, chosen_idx);

        System2SearchResult {
            found_goal,
            best_action_path: path,
            best_reward: chosen_reward,
            nodes_expanded: nodes.len(),
            branches_pruned,
            rollbacks_performed,
            total_cost_usd,
            elapsed_ms: start.elapsed().as_millis() as u64,
            halted_reason,
        }
    }
}

fn ucb1_score(total_value: f64, visits: u64, parent_visits: f64, c: f64) -> f64 {
    if visits == 0 {
        return f64::INFINITY;
    }
    let mean = total_value / visits as f64;
    mean + c * (parent_visits.ln().max(0.0) / visits as f64).sqrt()
}

fn backprop<S, A>(nodes: &mut [SearchNode<S, A>], mut idx: usize, value: f64) {
    loop {
        nodes[idx].visits += 1;
        nodes[idx].total_value += value;
        match nodes[idx].parent {
            Some(p) => idx = p,
            None => break,
        }
    }
}

fn reconstruct_path<S, A: Clone>(nodes: &[SearchNode<S, A>], mut idx: usize) -> Vec<A> {
    let mut path = Vec::new();
    while let Some(act) = nodes[idx].action_from_parent.clone() {
        path.push(act);
        match nodes[idx].parent {
            Some(p) => idx = p,
            None => break,
        }
    }
    path.reverse();
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trap environment: greedy path "fast_unsafe" gives high immediate reward but violates
    /// symbolic invariant; safe path requires 3 steps ("snapshot" -> "patch" -> "verify").
    struct TrapSandboxEnv {
        state: i32,
        next_snap: usize,
        snaps: Vec<(usize, i32)>,
        rollbacks: usize,
    }

    impl SpeculativeSandboxEnv<i32, &'static str> for TrapSandboxEnv {
        type SnapshotId = usize;

        fn current_state(&self) -> i32 {
            self.state
        }

        fn snapshot(&mut self) -> usize {
            let id = self.next_snap;
            self.next_snap += 1;
            self.snaps.push((id, self.state));
            id
        }

        fn restore(&mut self, id: &usize) {
            if let Some((_, s)) = self.snaps.iter().rev().find(|(sid, _)| sid == id) {
                self.state = *s;
                self.rollbacks += 1;
            }
        }

        fn propose_actions(&self, state: &i32) -> Vec<&'static str> {
            match state {
                0 => vec!["fast_unsafe", "snapshot"],
                1 => vec!["patch"],
                2 => vec!["verify"],
                _ => vec![],
            }
        }

        fn apply_action(&mut self, state: &i32, action: &&'static str) -> (i32, f64, bool, f64) {
            let next = match (state, *action) {
                (0, "fast_unsafe") => (99, 10.0, false, 0.01),
                (0, "snapshot") => (1, 0.2, false, 0.01),
                (1, "patch") => (2, 0.3, false, 0.01),
                (2, "verify") => (3, 5.0, true, 0.01),
                _ => (*state, -1.0, false, 0.01),
            };
            self.state = next.0;
            next
        }

        fn heuristic_value(&self, state: &i32) -> f64 {
            match state {
                0 => 0.0,
                1 => 0.5,
                2 => 1.5,
                3 => 3.0,
                _ => -2.0,
            }
        }
    }

    struct SafetyVerifier;
    impl SymbolicVerifier<i32, &'static str> for SafetyVerifier {
        fn verify_transition(&self, _state: &i32, action: &&'static str, next: &i32) -> SymbolicCheckResult {
            if *action == "fast_unsafe" || *next == 99 {
                SymbolicCheckResult::Pruned {
                    reason: "unsafe shortcut forbidden".into(),
                }
            } else {
                SymbolicCheckResult::Valid
            }
        }
    }

    #[test]
    fn test_mcts_prunes_unsafe_trap_and_finds_verified_goal() {
        let mut env = TrapSandboxEnv {
            state: 0,
            next_snap: 0,
            snaps: Vec::new(),
            rollbacks: 0,
        };
        let planner = System2MctsPlanner::new(TestTimeComputeBudget::default());
        let res = planner.search(&mut env, &SafetyVerifier);
        assert!(res.found_goal);
        assert_eq!(res.best_action_path, vec!["snapshot", "patch", "verify"]);
        assert!(res.branches_pruned >= 1);
        assert!(res.rollbacks_performed >= 4);
        assert_eq!(env.state, 0, "sandbox must restore root state");
    }

    #[test]
    fn test_compute_budget_blocks_thermal_and_low_ram() {
        let budget = TestTimeComputeBudget::default();
        let hot = budget.scale_for_difficulty(0.9, 0.9, 79.0, 4096);
        assert!(!hot.allowed);
        assert_eq!(hot.effective_budget.max_nodes, 0);

        let low_ram = budget.scale_for_difficulty(0.9, 0.9, 55.0, 800);
        assert!(!low_ram.allowed);

        let cool = budget.scale_for_difficulty(0.9, 0.9, 55.0, 5000);
        assert!(cool.allowed);
        assert!(cool.effective_budget.max_nodes > 20);
    }

    struct InfiniteBranchEnv {
        state: usize,
    }
    impl SpeculativeSandboxEnv<usize, usize> for InfiniteBranchEnv {
        type SnapshotId = usize;
        fn current_state(&self) -> usize { self.state }
        fn snapshot(&mut self) -> usize { self.state }
        fn restore(&mut self, id: &usize) { self.state = *id; }
        fn propose_actions(&self, _state: &usize) -> Vec<usize> { vec![1, 2, 3, 4] }
        fn apply_action(&mut self, state: &usize, action: &usize) -> (usize, f64, bool, f64) {
            let next = state.wrapping_add(*action);
            self.state = next;
            (next, 0.01, false, 0.0)
        }
        fn heuristic_value(&self, _state: &usize) -> f64 { 0.0 }
    }
    struct AlwaysValid;
    impl SymbolicVerifier<usize, usize> for AlwaysValid {
        fn verify_transition(&self, _: &usize, _: &usize, _: &usize) -> SymbolicCheckResult {
            SymbolicCheckResult::Valid
        }
    }

    #[test]
    fn test_infinite_branching_terminates_at_node_cap() {
        let mut env = InfiniteBranchEnv { state: 0 };
        let planner = System2MctsPlanner::new(TestTimeComputeBudget {
            max_nodes: 16,
            max_depth: 5,
            ..Default::default()
        });
        let res = planner.search(&mut env, &AlwaysValid);
        assert!(!res.found_goal);
        assert_eq!(res.nodes_expanded, 16);
        assert_eq!(res.halted_reason, "max_nodes_reached");
    }
}
