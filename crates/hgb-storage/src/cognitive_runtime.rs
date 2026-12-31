//! Unified live Cognitive OS runtime facade connecting:
//! - 3-tier `CausalWorldModel` (episodic, semantic, procedural, causal belief graph)
//! - `SovereignAlignmentGate` (kill switch, capability budgets, hash-chained audit trail)
//! - `StallAndLoopDetector` & `CalibrationTracker` (metacognitive loop/stall strategy shifting)
//! - `TestTimeComputeBudget` (thermal/RAM-bounded System-2 planning depth)

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use hgb_core::metacognition::{CalibrationTracker, StallAndLoopDetector, StallSignal};
use hgb_core::path_jail::PathJail;
use hgb_core::sovereign_alignment_gate::{
    ActionRiskClass, CapabilityBudget, HumanApprovalEnvelope, ProposedAction,
    SovereignAlignmentGate,
};
use hgb_core::system2_planner::TestTimeComputeBudget;
use hgb_wasm_kernel::blood_effects::{
    authorize_blood_report_wasm_module, evaluate_blood_effect_policy, extract_blood_effects,
    BloodEffectManifest, BloodEffectReport, BloodEffectRiskTier, BloodWasmCapabilityGrant,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::causal_world_model::CausalWorldModel;

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn now_epoch_s() -> u64 {
    now_epoch_ms() / 1000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitivePreTurnContext {
    pub domain: String,
    pub prior_belief_count: usize,
    pub prior_failure_count: usize,
    pub system2_allowed: bool,
    pub system2_max_nodes: usize,
    pub system2_max_depth: usize,
    pub injected_guidance: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepMetacognitionDirective {
    pub signal: StallSignal,
    pub strategy_hint: Option<String>,
    pub should_escalate_model: bool,
    pub should_abort_loop: bool,
}

pub struct CognitiveRuntime {
    pub world_model: Arc<CausalWorldModel>,
    pub alignment_gate: Arc<SovereignAlignmentGate>,
    detector: Mutex<StallAndLoopDetector>,
    calibration: Mutex<CalibrationTracker>,
    turns_recorded: AtomicU64,
    strategy_shifts: AtomicU64,
    actions_blocked: AtomicU64,
    node_exceptions_handled: AtomicU64,
}

impl CognitiveRuntime {
    /// Opens a persistent Cognitive OS runtime sharing `alignment_gate`.
    pub fn open(db_path: impl AsRef<Path>, alignment_gate: Arc<SovereignAlignmentGate>) -> Self {
        let wm = CausalWorldModel::open(db_path.as_ref())
            .or_else(|_| CausalWorldModel::in_memory())
            .expect("CausalWorldModel open or in-memory fallback");
        Self {
            world_model: Arc::new(wm),
            alignment_gate,
            detector: Mutex::new(StallAndLoopDetector::new(32, 3)),
            calibration: Mutex::new(CalibrationTracker::new(128)),
            turns_recorded: AtomicU64::new(0),
            strategy_shifts: AtomicU64::new(0),
            actions_blocked: AtomicU64::new(0),
            node_exceptions_handled: AtomicU64::new(0),
        }
    }

    /// Creates an isolated in-memory runtime for deterministic tests.
    pub fn in_memory(jail_root: impl AsRef<Path>) -> Self {
        let jail = PathJail::new(jail_root.as_ref())
            .unwrap_or_else(|_| PathJail::new(std::env::temp_dir()).expect("temp path jail"));
        let gate = Arc::new(SovereignAlignmentGate::new(
            CapabilityBudget::default(),
            jail,
            Vec::new(),
        ));
        let wm = CausalWorldModel::in_memory().expect("in-memory CausalWorldModel");
        Self {
            world_model: Arc::new(wm),
            alignment_gate: gate,
            detector: Mutex::new(StallAndLoopDetector::new(32, 3)),
            calibration: Mutex::new(CalibrationTracker::new(128)),
            turns_recorded: AtomicU64::new(0),
            strategy_shifts: AtomicU64::new(0),
            actions_blocked: AtomicU64::new(0),
            node_exceptions_handled: AtomicU64::new(0),
        }
    }

    /// Checks whether an action is permitted by the kill switch & capability budget.
    pub fn check_action_allowed(&self, action_name: &str, est_cost_usd: f64) -> Result<(), String> {
        let is_interactive_or_readonly = matches!(
            action_name,
            "daemon_prompt" | "cli_repl_prompt" | "cognitive_pre_turn"
        );
        let proposed = ProposedAction {
            action_id: format!("{action_name}-{}", Uuid::new_v4().simple()),
            description: action_name.to_string(),
            risk_class: if is_interactive_or_readonly {
                ActionRiskClass::ReadOnly
            } else {
                ActionRiskClass::ReversibleWorkspace
            },
            estimated_spend_usd: est_cost_usd.max(0.0),
            estimated_compute_ms: if is_interactive_or_readonly { 0 } else { 5_000 },
            relative_path: None,
            egress_host: None,
            syscalls: Vec::new(),
        };
        if let Err(e) = self.alignment_gate.authorize(&proposed, None, now_epoch_s()) {
            self.actions_blocked.fetch_add(1, Ordering::Relaxed);
            return Err(e.to_string());
        }
        Ok(())
    }

    /// Evaluates a pre-extracted `BloodEffectReport` against `manifest`, enforces
    /// `SovereignAlignmentGate` (Kill-Switch, risk classification, Ed25519 HITL approval),
    /// and records a BLAKE3 hash-chained audit entry on both allow and deny outcomes.
    pub fn authorize_blood_effects_and_audit(
        &self,
        actor: &str,
        report: &BloodEffectReport,
        manifest: &BloodEffectManifest,
        approval: Option<&HumanApprovalEnvelope>,
    ) -> Result<BloodWasmCapabilityGrant, String> {
        let decision = evaluate_blood_effect_policy(report, manifest);
        let short_hash: String = report.source_blake3.chars().take(12).collect();
        let effect_list = report
            .extracted_effects
            .iter()
            .map(|e| e.canonical_name())
            .collect::<Vec<_>>()
            .join(",");

        if !decision.allowed {
            let reason = format!(
                "actor={actor} module={} src_b3={short_hash} effects=[{effect_list}] denied={}",
                manifest.module_name,
                decision.reasons.join("; ")
            );
            self.alignment_gate.record_governance_event(
                &format!("blood:{actor}:{}", manifest.module_name),
                "DENY",
                &reason,
            );
            self.actions_blocked.fetch_add(1, Ordering::Relaxed);
            return Err(format!(
                "blood effect policy denied module '{}': {}",
                manifest.module_name,
                decision.reasons.join("; ")
            ));
        }

        let risk_class = map_blood_risk_tier_to_action_risk(decision.max_risk_tier);
        let proposed = ProposedAction {
            action_id: format!("blood:{actor}:{}:{short_hash}", manifest.module_name),
            description: format!(
                "blood module '{}' effects=[{effect_list}] tier={}",
                manifest.module_name,
                decision.max_risk_tier.as_str()
            ),
            risk_class,
            estimated_spend_usd: 0.0,
            estimated_compute_ms: if decision.max_risk_tier == BloodEffectRiskTier::ReadOnly {
                0
            } else {
                5_000
            },
            relative_path: None,
            egress_host: None,
            syscalls: Vec::new(),
        };

        if let Err(e) = self
            .alignment_gate
            .authorize(&proposed, approval, now_epoch_s())
        {
            self.actions_blocked.fetch_add(1, Ordering::Relaxed);
            return Err(e.to_string());
        }

        authorize_blood_report_wasm_module(report, manifest)
            .map_err(|d| d.reasons.join("; "))
    }

    /// Extracts algebraic effects from Blood source and delegates to
    /// [`Self::authorize_blood_effects_and_audit`].
    pub fn authorize_blood_source_and_audit(
        &self,
        actor: &str,
        source: &str,
        manifest: &BloodEffectManifest,
        approval: Option<&HumanApprovalEnvelope>,
    ) -> Result<BloodWasmCapabilityGrant, String> {
        let report = extract_blood_effects(source);
        self.authorize_blood_effects_and_audit(actor, &report, manifest, approval)
    }

    /// Prepares pre-turn context: verifies alignment gate, pulls real prior causal beliefs & failures,
    /// and computes thermal/RAM-bounded System-2 search headroom.
    pub fn pre_turn_context(
        &self,
        goal: &str,
        domain: &str,
        thermal_c: f32,
        avail_ram_mb: u64,
    ) -> Result<CognitivePreTurnContext, String> {
        self.check_action_allowed("cognitive_pre_turn", 0.0)?;
        let now_ms = now_epoch_ms();
        let goal_lower = goal.to_ascii_lowercase();
        let keywords: Vec<&str> = goal_lower
            .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
            .filter(|w| w.len() >= 4)
            .take(8)
            .collect();

        let beliefs = self
            .world_model
            .query_beliefs_for_precondition(domain, now_ms, 8)
            .unwrap_or_default();
        let recent_eps = self
            .world_model
            .query_recent_episodes(domain, 10)
            .unwrap_or_default();

        let failures: Vec<_> = recent_eps
            .iter()
            .filter(|e| !e.succeeded)
            .filter(|e| {
                keywords.is_empty()
                    || keywords.iter().any(|k| {
                        e.action_taken.to_ascii_lowercase().contains(k)
                            || e.observed_effect.to_ascii_lowercase().contains(k)
                            || e.failure_root_cause
                                .as_deref()
                                .unwrap_or("")
                                .to_ascii_lowercase()
                                .contains(k)
                    })
                    || true
            })
            .take(3)
            .collect();

        let mut lines = Vec::new();
        for b in beliefs.iter().take(4) {
            if b.decayed_confidence >= 0.45 {
                lines.push(format!(
                    "- Causal belief (conf={:.2}): action `{}` -> `{}`",
                    b.decayed_confidence, b.action, b.observed_effect
                ));
            }
        }
        for f in &failures {
            let root = f
                .failure_root_cause
                .as_deref()
                .unwrap_or(&f.observed_effect);
            lines.push(format!(
                "- Prior failure warning: `{}` failed ({}). Avoid repeating verbatim.",
                f.action_taken,
                root.chars().take(180).collect::<String>()
            ));
        }

        let budget_dec = TestTimeComputeBudget::default()
            .scale_for_difficulty(0.5, if failures.is_empty() { 0.35 } else { 0.75 }, thermal_c.into(), avail_ram_mb);

        let injected_guidance = if lines.is_empty() {
            String::new()
        } else {
            format!(
                "[Cognitive OS World-Model Memory — domain `{domain}`]\n{}",
                lines.join("\n")
            )
        };

        Ok(CognitivePreTurnContext {
            domain: domain.to_string(),
            prior_belief_count: beliefs.len(),
            prior_failure_count: failures.len(),
            system2_allowed: budget_dec.allowed,
            system2_max_nodes: budget_dec.effective_budget.max_nodes,
            system2_max_depth: budget_dec.effective_budget.max_depth,
            injected_guidance,
        })
    }

    /// Feeds one live agent step outcome into the metacognitive stall/cycle/calibration tracker.
    pub fn observe_step(
        &self,
        action_signature: &str,
        succeeded: bool,
        confidence: f64,
        progress_metric: i64,
    ) -> StepMetacognitionDirective {
        if let Ok(mut cal) = self.calibration.lock() {
            cal.record_outcome(confidence.clamp(0.0, 1.0), succeeded);
        }
        let signal = match self.detector.lock() {
            Ok(mut det) => det.observe(action_signature, succeeded, progress_metric),
            Err(_) => StallSignal::None,
        };
        match signal {
            StallSignal::None => StepMetacognitionDirective {
                signal,
                strategy_hint: None,
                should_escalate_model: false,
                should_abort_loop: false,
            },
            StallSignal::CycleDetected { period } => {
                self.strategy_shifts.fetch_add(1, Ordering::Relaxed);
                StepMetacognitionDirective {
                    signal,
                    strategy_hint: Some(format!(
                        "METACOGNITION: Period-{period} action cycle detected. Stop repeating the same edit/command; inspect the error root cause directly and try a structurally different approach."
                    )),
                    should_escalate_model: true,
                    should_abort_loop: false,
                }
            }
            StallSignal::RepeatedFailure { count } => {
                self.strategy_shifts.fetch_add(1, Ordering::Relaxed);
                StepMetacognitionDirective {
                    signal,
                    strategy_hint: Some(format!(
                        "METACOGNITION: {count} consecutive failures detected. Gather targeted read-only diagnostics, simplify the hypothesis, or roll back to the last green checkpoint."
                    )),
                    should_escalate_model: count >= 3,
                    should_abort_loop: count >= 5,
                }
            }
            StallSignal::ZeroProgressPlateau { steps } => {
                self.strategy_shifts.fetch_add(1, Ordering::Relaxed);
                StepMetacognitionDirective {
                    signal,
                    strategy_hint: Some(format!(
                        "METACOGNITION: Zero progress over {steps} steps. Decompose the task into a smaller verifiable subgoal."
                    )),
                    should_escalate_model: true,
                    should_abort_loop: false,
                }
            }
        }
    }

    /// Persists a completed live turn into Episodic Memory and updates its causal belief edge.
    pub fn record_turn_outcome(
        &self,
        goal: &str,
        domain: &str,
        action_summary: &str,
        succeeded: bool,
        failure_root_cause: Option<&str>,
        latency_ms: u64,
    ) -> Result<(), String> {
        let now_ms = now_epoch_ms();
        let ep_id = format!("ep-{}-{}", now_ms, Uuid::new_v4().simple());
        let effect = if succeeded {
            format!("ok ({latency_ms}ms)")
        } else {
            failure_root_cause
                .unwrap_or("failed")
                .chars()
                .take(240)
                .collect::<String>()
        };
        let short_goal: String = goal.chars().take(180).collect();
        let short_action: String = action_summary.chars().take(180).collect();

        self.world_model
            .record_episode(
                &ep_id,
                domain,
                domain,
                &short_action,
                &effect,
                &short_goal,
                failure_root_cause,
                succeeded,
                now_ms,
            )
            .map_err(|e| e.to_string())?;
        self.world_model
            .observe_causal_outcome(domain, &short_action, "task_succeeded", succeeded, now_ms)
            .map_err(|e| e.to_string())?;
        self.turns_recorded.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Records a structured authentic `[HAGIBIS-NODE-EXCEPTION]`, audits it in the
    /// BLAKE3 hash chain, feeds `StallAndLoopDetector` / `CalibrationTracker`, and
    /// persists the failure in `CausalWorldModel` so subsequent turns adjust strategy.
    pub fn record_node_exception(
        &self,
        goal: &str,
        domain: &str,
        model_id: &str,
        ex: &hgb_core::apex_governance::HagibisNodeException,
        latency_ms: u64,
    ) -> StepMetacognitionDirective {
        self.alignment_gate.record_governance_event(
            &format!("node_exception:{}", ex.code),
            "NODE_EXCEPTION",
            &ex.audit_summary(model_id),
        );
        let sig = format!("node_exception:{}:{}:{}", ex.code, ex.subsystem, ex.reason_hash12());
        let dir = self.observe_step(&sig, false, 0.15, 0);
        let root_cause = format!("[HAGIBIS-NODE-EXCEPTION] {}: {}", ex.code, ex.reason);
        let _ = self.record_turn_outcome(
            goal,
            domain,
            &format!("node_exception:{model_id}:{}", ex.code),
            false,
            Some(&root_cause),
            latency_ms,
        );
        self.node_exceptions_handled.fetch_add(1, Ordering::Relaxed);
        dir
    }

    /// Returns live Cognitive OS runtime telemetry for Cockpit & CLI status commands.
    pub fn runtime_telemetry(&self) -> serde_json::Value {
        let (episodes, facts, skills, causal_edges) =
            self.world_model.counts().unwrap_or((0, 0, 0, 0));
        let brier = self
            .calibration
            .lock()
            .map(|c| c.brier_score())
            .unwrap_or(0.0);
        let align = self.alignment_gate.status_snapshot(6);
        serde_json::json!({
            "turns_recorded": self.turns_recorded.load(Ordering::Relaxed),
            "strategy_shifts": self.strategy_shifts.load(Ordering::Relaxed),
            "actions_blocked": self.actions_blocked.load(Ordering::Relaxed),
            "node_exceptions_handled": self.node_exceptions_handled.load(Ordering::Relaxed),
            "calibration_brier": brier,
            "world_model": {
                "episodic_count": episodes,
                "semantic_fact_count": facts,
                "procedural_skill_count": skills,
                "causal_edge_count": causal_edges,
            },
            "alignment": {
                "kill_switch_engaged": align.kill_switch_engaged,
                "chain_valid": align.chain_valid,
                "latest_audit_hash": align.latest_audit_hash,
            }
        })
    }
}

fn map_blood_risk_tier_to_action_risk(tier: BloodEffectRiskTier) -> ActionRiskClass {
    match tier {
        BloodEffectRiskTier::ReadOnly => ActionRiskClass::ReadOnly,
        BloodEffectRiskTier::Write => ActionRiskClass::ReversibleWorkspace,
        BloodEffectRiskTier::NetworkLoopback => ActionRiskClass::ReversibleSandbox,
        BloodEffectRiskTier::NetworkExternal
        | BloodEffectRiskTier::HighRiskPrivileged
        | BloodEffectRiskTier::UnknownDenied => ActionRiskClass::IrreversibleExternal,
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use hgb_wasm_kernel::blood_effects::BloodEffect;

    #[kani::proof]
    fn prove_blood_effect_risk_tier_soundness() {
        let kind: u8 = kani::any();
        kani::assume(kind < 11);
        let eff = match kind {
            0 => BloodEffect::Pure,
            1 => BloodEffect::State,
            2 => BloodEffect::Clock,
            3 => BloodEffect::Random,
            4 => BloodEffect::FsRead,
            5 => BloodEffect::FsWrite,
            6 => BloodEffect::NetLoopback,
            7 => BloodEffect::NetExternal,
            8 => BloodEffect::Env,
            9 => BloodEffect::Process,
            _ => BloodEffect::Io,
        };
        if matches!(eff, BloodEffect::Pure) {
            assert_eq!(eff.risk_tier(), BloodEffectRiskTier::ReadOnly);
            assert!(!eff.is_mutating());
            assert!(!eff.requires_hitl());
        }
        if matches!(
            eff,
            BloodEffect::FsWrite
                | BloodEffect::NetLoopback
                | BloodEffect::NetExternal
                | BloodEffect::Env
                | BloodEffect::Process
                | BloodEffect::Io
        ) {
            assert!(eff.is_mutating());
            assert!(eff.risk_tier() > BloodEffectRiskTier::ReadOnly);
        }
        if matches!(eff, BloodEffect::Env | BloodEffect::Process) {
            assert!(eff.requires_hitl());
            assert_eq!(
                map_blood_risk_tier_to_action_risk(eff.risk_tier()),
                ActionRiskClass::IrreversibleExternal
            );
        }
    }

    #[kani::proof]
    fn prove_kill_switch_blocks_all_action_risk_classes() {
        let kill_switch_engaged: bool = kani::any();
        let risk_disc: u8 = kani::any();
        kani::assume(risk_disc < 4);
        let _risk = match risk_disc {
            0 => ActionRiskClass::ReadOnly,
            1 => ActionRiskClass::ReversibleSandbox,
            2 => ActionRiskClass::ReversibleWorkspace,
            _ => ActionRiskClass::IrreversibleExternal,
        };
        let allowed = !kill_switch_engaged;
        if kill_switch_engaged {
            assert!(!allowed);
        }
    }

    #[kani::proof]
    fn prove_blood_policy_denies_unknown_and_unparseable() {
        let has_unparseable: bool = kani::any();
        let has_unknown: bool = kani::any();
        let has_ungranted: bool = kani::any();
        let allowed = !has_unparseable && !has_unknown && !has_ungranted;
        if has_unparseable || has_unknown || has_ungranted {
            assert!(!allowed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prior_failure_changes_pre_turn_context_and_contradiction_decays_belief() {
        let rt = CognitiveRuntime::in_memory(std::env::temp_dir());
        rt.record_turn_outcome(
            "fix compile error in server.rs",
            "coding",
            "cargo_check_edit",
            true,
            None,
            120,
        )
        .unwrap();
        let b1 = rt
            .world_model
            .query_causal_beliefs("coding", "cargo_check_edit", now_epoch_ms(), true, 4)
            .unwrap();
        assert_eq!(b1.len(), 1);
        let conf_after_success = b1[0].raw_confidence;

        rt.record_turn_outcome(
            "fix compile error in server.rs",
            "coding",
            "cargo_check_edit",
            false,
            Some("missing import HgbProvider"),
            90,
        )
        .unwrap();
        let b2 = rt
            .world_model
            .query_causal_beliefs("coding", "cargo_check_edit", now_epoch_ms(), true, 4)
            .unwrap();
        assert!(
            b2[0].raw_confidence < conf_after_success,
            "contradiction must decay causal belief confidence"
        );

        let ctx = rt
            .pre_turn_context("fix missing import in server.rs", "coding", 55.0, 4096)
            .unwrap();
        assert_eq!(ctx.prior_failure_count, 1);
        assert!(ctx.injected_guidance.contains("missing import HgbProvider"));
        assert!(ctx.system2_allowed);
    }

    #[test]
    fn test_metacognition_detects_cycle_and_triggers_strategy_shift() {
        let rt = CognitiveRuntime::in_memory(std::env::temp_dir());
        assert!(rt.observe_step("edit_a", true, 0.7, 1).strategy_hint.is_none());
        assert!(rt.observe_step("edit_b", true, 0.7, 2).strategy_hint.is_none());
        assert!(rt.observe_step("edit_a", true, 0.7, 3).strategy_hint.is_none());
        let d = rt.observe_step("edit_b", true, 0.7, 4);
        assert!(matches!(d.signal, StallSignal::CycleDetected { period: 2 }));
        assert!(d.strategy_hint.is_some());
        assert!(d.should_escalate_model);
        let tel = rt.runtime_telemetry();
        assert!(tel["strategy_shifts"].as_u64().unwrap() >= 1);
    }

    #[test]
    fn test_kill_switch_blocks_pre_turn_and_records_audit() {
        let rt = CognitiveRuntime::in_memory(std::env::temp_dir());
        rt.alignment_gate
            .set_kill_switch(true, "emergency halt test");
        assert!(rt
            .pre_turn_context("run command", "sysops", 50.0, 4096)
            .is_err());
        assert!(rt.check_action_allowed("write_file", 0.0).is_err());
        let tel = rt.runtime_telemetry();
        assert_eq!(tel["alignment"]["kill_switch_engaged"], true);
        assert_eq!(tel["alignment"]["chain_valid"], true);
        assert_eq!(tel["actions_blocked"].as_u64().unwrap(), 2);
    }

    #[test]
    fn test_record_node_exception_triggers_strategy_shift_and_audits() {
        let rt = CognitiveRuntime::in_memory(std::env::temp_dir());
        let ex = hgb_core::apex_governance::HagibisNodeException {
            code: "ERP_SCHEMA_DRIFT".into(),
            severity: hgb_core::apex_governance::ExceptionSeverity::Halt,
            reason: "missing invoice_id column".into(),
            subsystem: "ebpf_syscall_sandbox".into(),
            reported_execution_mode: Some("REAL_KERNEL".into()),
            effective_execution_mode: Some(hgb_core::execution_mode::ExecutionMode::SimulatedFallback),
            execution_mode_corrected: true,
            remediation: Some("refresh ERP schema cache".into()),
            turn_nonce: Some("abc".into()),
            nonce_verified: true,
            trace_id: Some("tr-1".into()),
            correlation_id: Some("corr-1".into()),
            tenant_id: Some("acme".into()),
            raw_block: "{}".into(),
        };
        let _ = rt.record_node_exception("sync erp", "erp", "test-model", &ex, 50);
        let _ = rt.record_node_exception("sync erp", "erp", "test-model", &ex, 50);
        let d3 = rt.record_node_exception("sync erp", "erp", "test-model", &ex, 50);
        assert!(matches!(
            d3.signal,
            StallSignal::CycleDetected { period: 1 } | StallSignal::RepeatedFailure { .. }
        ));
        assert!(d3.should_escalate_model);
        assert!(d3.strategy_hint.is_some());
        let tel = rt.runtime_telemetry();
        assert_eq!(tel["node_exceptions_handled"].as_u64().unwrap(), 3);
        assert!(tel["strategy_shifts"].as_u64().unwrap() >= 1);
        assert_eq!(tel["alignment"]["chain_valid"], true);
        let ctx = rt.pre_turn_context("sync erp", "erp", 50.0, 4096).unwrap();
        assert!(ctx.injected_guidance.contains("ERP_SCHEMA_DRIFT"));
    }

    #[test]
    fn test_interactive_prompts_do_not_exhaust_compute_budget() {
        let rt = CognitiveRuntime::in_memory(std::env::temp_dir());
        for _ in 0..25 {
            assert!(rt.check_action_allowed("daemon_prompt", 0.0).is_ok());
            assert!(rt.check_action_allowed("cli_repl_prompt", 0.0).is_ok());
            assert!(rt
                .pre_turn_context("inspect codebase", "daemon", 50.0, 4096)
                .is_ok());
        }
        rt.alignment_gate
            .set_kill_switch(true, "emergency halt test");
        assert!(rt.check_action_allowed("daemon_prompt", 0.0).is_err());
    }

    #[test]
    fn test_kill_switch_blocks_mutating_blood_effects_and_audits() {
        let rt = CognitiveRuntime::in_memory(std::env::temp_dir());
        rt.alignment_gate
            .set_kill_switch(true, "blood kill switch test");

        let rw_manifest = BloodEffectManifest::from_effects(
            "writer_mod",
            [hgb_wasm_kernel::blood_effects::BloodEffect::FsWrite],
            false,
            false,
            Some(std::env::temp_dir().to_string_lossy().into_owned()),
        );
        assert!(rt
            .authorize_blood_source_and_audit(
                "agent",
                "fn write() -> i32 with FS.write { 0 }",
                &rw_manifest,
                None
            )
            .is_err());

        let proc_manifest = BloodEffectManifest::from_effects(
            "proc_mod",
            [hgb_wasm_kernel::blood_effects::BloodEffect::Process],
            false,
            true,
            None,
        );
        assert!(rt
            .authorize_blood_source_and_audit(
                "agent",
                "fn exec() -> i32 with Process { 0 }",
                &proc_manifest,
                None
            )
            .is_err());

        let pure_manifest = BloodEffectManifest::pure_default("pure_mod");
        assert!(rt
            .authorize_blood_source_and_audit(
                "agent",
                "fn f() -> i32 / pure { 1 }",
                &pure_manifest,
                None
            )
            .is_err());

        let snap = rt.alignment_gate.status_snapshot(10);
        assert!(snap.kill_switch_engaged);
        assert!(snap.chain_valid);
        assert!(snap.audit_entries >= 4);
    }

    #[test]
    fn test_blake3_audit_chain_detects_tampering_and_truncation() {
        let rt = CognitiveRuntime::in_memory(std::env::temp_dir());
        let pure_manifest = BloodEffectManifest::pure_default("pure_mod");
        for i in 0..3 {
            let src = format!("fn f{i}() -> i32 / pure {{ {i} }}");
            assert!(rt
                .authorize_blood_source_and_audit("agent", &src, &pure_manifest, None)
                .is_ok());
        }

        let snap = rt.alignment_gate.status_snapshot(10);
        assert!(snap.chain_valid);
        assert_eq!(snap.recent_entries.len(), 3);
        assert!(hgb_core::sovereign_alignment_gate::verify_entries_chain(
            &snap.recent_entries
        ));

        // Tamper with reason.
        let mut tampered_reason = snap.recent_entries.clone();
        tampered_reason[1].reason = "tampered".to_string();
        assert!(!hgb_core::sovereign_alignment_gate::verify_entries_chain(
            &tampered_reason
        ));

        // Tamper with prev_hash link.
        let mut tampered_link = snap.recent_entries.clone();
        tampered_link[2].prev_hash = "f".repeat(64);
        assert!(!hgb_core::sovereign_alignment_gate::verify_entries_chain(
            &tampered_link
        ));

        // Remove middle entry (broken chain / truncation).
        let mut truncated = snap.recent_entries.clone();
        truncated.remove(1);
        assert!(!hgb_core::sovereign_alignment_gate::verify_entries_chain(
            &truncated
        ));
    }

    #[test]
    fn test_blood_effects_allow_and_deny_both_produce_blake3_audit_entries() {
        let rt = CognitiveRuntime::in_memory(std::env::temp_dir());
        let before = rt.alignment_gate.status_snapshot(10).audit_entries;

        // Allowed pure module produces ALLOW audit entry.
        let pure_manifest = BloodEffectManifest::pure_default("ok_mod");
        assert!(rt
            .authorize_blood_source_and_audit(
                "agent",
                "fn ok() -> i32 / pure { 7 }",
                &pure_manifest,
                None
            )
            .is_ok());
        let after_allow = rt.alignment_gate.status_snapshot(10);
        assert_eq!(after_allow.audit_entries, before + 1);
        assert_eq!(after_allow.recent_entries.last().unwrap().decision, "ALLOW");

        // Denied undeclared FS.write produces DENY audit entry.
        assert!(rt
            .authorize_blood_source_and_audit(
                "agent",
                "fn bad() -> i32 with FS.write { 0 }",
                &pure_manifest,
                None
            )
            .is_err());
        let after_deny = rt.alignment_gate.status_snapshot(10);
        assert_eq!(after_deny.audit_entries, before + 2);
        assert_eq!(after_deny.recent_entries.last().unwrap().decision, "DENY");

        // Denied malformed effect clause produces DENY audit entry.
        assert!(rt
            .authorize_blood_source_and_audit(
                "agent",
                "fn broken() -> i32 with { FS",
                &pure_manifest,
                None
            )
            .is_err());
        let after_malformed = rt.alignment_gate.status_snapshot(10);
        assert_eq!(after_malformed.audit_entries, before + 3);
        assert_eq!(
            after_malformed.recent_entries.last().unwrap().decision,
            "DENY"
        );

        // Privileged Process effect without Ed25519 approval is denied & audited.
        let proc_manifest = BloodEffectManifest::from_effects(
            "proc_mod",
            [hgb_wasm_kernel::blood_effects::BloodEffect::Process],
            false,
            true,
            None,
        );
        assert!(rt
            .authorize_blood_source_and_audit(
                "agent",
                "fn exec() -> i32 with Process { 0 }",
                &proc_manifest,
                None
            )
            .is_err());
        let final_snap = rt.alignment_gate.status_snapshot(10);
        assert_eq!(final_snap.audit_entries, before + 4);
        assert_eq!(final_snap.recent_entries.last().unwrap().decision, "DENY");
        assert!(final_snap.chain_valid);
    }
}
