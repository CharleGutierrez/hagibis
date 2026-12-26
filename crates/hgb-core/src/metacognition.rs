//! # Step 5: Metacognition, Uncertainty Calibration & Stall/Loop Detection
//!
//! Computes calibrated epistemic uncertainty across multi-model ensemble votes
//! using normalized Jensen-Shannon Divergence (JSD) and tracks real Brier Score
//! plus 10-bin Expected Calibration Error (ECE). Combines uncertainty with a
//! rolling hash-based stall/loop detector to choose active information gathering,
//! strategy switches, subgoal decomposition, or frontier model escalation.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

/// Model routing tier escalated by metacognitive control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTier {
    LocalSmall,
    LocalLarge,
    Frontier,
}

impl ModelTier {
    pub fn escalate(&self) -> Self {
        match self {
            ModelTier::LocalSmall => ModelTier::LocalLarge,
            ModelTier::LocalLarge => ModelTier::Frontier,
            ModelTier::Frontier => ModelTier::Frontier,
        }
    }
}

/// One model's probability vote distribution and normalized answer label.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelEnsembleVote {
    pub model_id: String,
    pub selected_label: String,
    pub confidence: f64,
    /// Discrete probability distribution over candidate hypotheses/actions.
    pub distribution: BTreeMap<String, f64>,
}

/// Kind of active information gathering triggered under high epistemic uncertainty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InfoGatherKind {
    LookupDocs,
    SafeReadOnlyProbe,
    SandboxExperiment,
    AskHumanOperator,
}

/// Control decision returned by `MetacognitiveController`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum MetacognitiveAction {
    ProceedDirectly,
    ActiveInfoGather { kind: InfoGatherKind, reason: String },
    DecomposeSubgoals { reason: String },
    SwitchStrategy { reason: String },
    EscalateModelTier { target_tier: ModelTier, reason: String },
}

/// Summary of ensemble epistemic uncertainty.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UncertaintyMetrics {
    pub normalized_jsd: f64,
    pub mean_confidence: f64,
    pub vote_entropy: f64,
    pub agreement_ratio: f64,
}

/// Computes normalized Jensen-Shannon Divergence `[0, 1]` across model vote distributions.
pub fn compute_ensemble_uncertainty(votes: &[ModelEnsembleVote]) -> UncertaintyMetrics {
    if votes.is_empty() {
        return UncertaintyMetrics {
            normalized_jsd: 1.0,
            mean_confidence: 0.0,
            vote_entropy: 1.0,
            agreement_ratio: 0.0,
        };
    }

    let mut labels = BTreeMap::<String, usize>::new();
    let mut conf_sum = 0.0;
    for v in votes {
        *labels.entry(v.selected_label.clone()).or_insert(0) += 1;
        conf_sum += v.confidence.clamp(0.0, 1.0);
    }
    let n = votes.len() as f64;
    let mean_confidence = conf_sum / n;
    let max_label_votes = labels.values().copied().max().unwrap_or(0) as f64;
    let agreement_ratio = max_label_votes / n;

    // Shannon entropy of selected labels (normalized by ln(n) when n > 1).
    let mut vote_entropy = 0.0;
    if votes.len() > 1 {
        for cnt in labels.values() {
            let p = *cnt as f64 / n;
            if p > 0.0 {
                vote_entropy -= p * p.ln();
            }
        }
        vote_entropy = (vote_entropy / n.ln()).clamp(0.0, 1.0);
    }

    // Union of all keys in distributions for true Jensen-Shannon Divergence.
    let mut all_keys = Vec::<String>::new();
    for v in votes {
        for k in v.distribution.keys() {
            if !all_keys.contains(k) {
                all_keys.push(k.clone());
            }
        }
    }
    if all_keys.is_empty() || votes.len() == 1 {
        return UncertaintyMetrics {
            normalized_jsd: 0.0,
            mean_confidence,
            vote_entropy,
            agreement_ratio,
        };
    }

    let normalize_dist = |d: &BTreeMap<String, f64>| -> Vec<f64> {
        let raw: Vec<f64> = all_keys.iter().map(|k| d.get(k).copied().unwrap_or(0.0).max(0.0)).collect();
        let sum: f64 = raw.iter().sum();
        if sum <= 0.0 {
            vec![1.0 / all_keys.len() as f64; all_keys.len()]
        } else {
            raw.into_iter().map(|x| x / sum).collect()
        }
    };

    let dists: Vec<Vec<f64>> = votes.iter().map(|v| normalize_dist(&v.distribution)).collect();
    let mut mixture = vec![0.0; all_keys.len()];
    for d in &dists {
        for (i, p) in d.iter().enumerate() {
            mixture[i] += p / n;
        }
    }

    let entropy = |p: &[f64]| -> f64 {
        p.iter()
            .filter(|&&x| x > 1e-12)
            .map(|&x| -x * x.ln())
            .sum()
    };

    let h_mix = entropy(&mixture);
    let mean_h: f64 = dists.iter().map(|d| entropy(d)).sum::<f64>() / n;
    let jsd = (h_mix - mean_h).max(0.0);
    let max_jsd = n.ln().max(1e-9);

    UncertaintyMetrics {
        normalized_jsd: (jsd / max_jsd).clamp(0.0, 1.0),
        mean_confidence,
        vote_entropy,
        agreement_ratio,
    }
}

/// Bounded ring tracker computing real Brier score and 10-bin Expected Calibration Error.
#[derive(Debug, Clone)]
pub struct CalibrationTracker {
    samples: VecDeque<(f64, bool)>,
    max_samples: usize,
}

impl Default for CalibrationTracker {
    fn default() -> Self {
        Self::new(512)
    }
}

impl CalibrationTracker {
    pub fn new(max_samples: usize) -> Self {
        Self {
            samples: VecDeque::new(),
            max_samples: max_samples.max(16),
        }
    }

    pub fn record_outcome(&mut self, predicted_confidence: f64, succeeded: bool) {
        if self.samples.len() >= self.max_samples {
            self.samples.pop_front();
        }
        self.samples.push_back((predicted_confidence.clamp(0.0, 1.0), succeeded));
    }

    pub fn brier_score(&self) -> f64 {
        if self.samples.is_empty() {
            return 0.0;
        }
        let sum: f64 = self
            .samples
            .iter()
            .map(|(p, y)| {
                let target = if *y { 1.0 } else { 0.0 };
                (p - target).powi(2)
            })
            .sum();
        sum / self.samples.len() as f64
    }

    /// 10-bin Expected Calibration Error (`[0, 1]`).
    pub fn expected_calibration_error(&self) -> f64 {
        if self.samples.is_empty() {
            return 0.0;
        }
        let mut bin_count = [0usize; 10];
        let mut bin_conf = [0.0f64; 10];
        let mut bin_acc = [0.0f64; 10];
        for (p, y) in &self.samples {
            let idx = ((p * 10.0).floor() as usize).min(9);
            bin_count[idx] += 1;
            bin_conf[idx] += *p;
            if *y {
                bin_acc[idx] += 1.0;
            }
        }
        let n = self.samples.len() as f64;
        let mut ece = 0.0;
        for i in 0..10 {
            if bin_count[i] > 0 {
                let c = bin_count[i] as f64;
                ece += (c / n) * ((bin_acc[i] / c) - (bin_conf[i] / c)).abs();
            }
        }
        ece
    }
}

/// Detected stall or retry loop condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StallSignal {
    None,
    RepeatedFailure { count: usize },
    CycleDetected { period: usize },
    ZeroProgressPlateau { steps: usize },
}

/// Rolling BLAKE3 action-signature window detecting A-B-A-B cycles, repeated failures, and stalls.
#[derive(Debug, Clone)]
pub struct StallAndLoopDetector {
    history: VecDeque<(String, bool, i64)>, // (action_hash, succeeded, progress_metric)
    max_window: usize,
    plateau_limit: usize,
}

impl Default for StallAndLoopDetector {
    fn default() -> Self {
        Self::new(64, 4)
    }
}

impl StallAndLoopDetector {
    pub fn new(max_window: usize, plateau_limit: usize) -> Self {
        Self {
            history: VecDeque::new(),
            max_window: max_window.max(8),
            plateau_limit: plateau_limit.max(2),
        }
    }

    pub fn observe(&mut self, action_signature: &str, succeeded: bool, progress_metric: i64) -> StallSignal {
        let hash = blake3::hash(action_signature.as_bytes()).to_hex().to_string();
        if self.history.len() >= self.max_window {
            self.history.pop_front();
        }
        self.history.push_back((hash, succeeded, progress_metric));
        self.detect()
    }

    pub fn detect(&self) -> StallSignal {
        let len = self.history.len();
        // 1. Cycle detection (period 1, 2, or 3 repeated twice at tail).
        for period in 1..=3 {
            if len >= period * 2 {
                let mut same = true;
                for i in 0..period {
                    if self.history[len - 1 - i].0 != self.history[len - 1 - i - period].0 {
                        same = false;
                        break;
                    }
                }
                if same {
                    return StallSignal::CycleDetected { period };
                }
            }
        }
        // 2. Repeated tail failures.
        let mut fail_streak = 0usize;
        for (_, ok, _) in self.history.iter().rev() {
            if !*ok {
                fail_streak += 1;
            } else {
                break;
            }
        }
        if fail_streak >= 3 {
            return StallSignal::RepeatedFailure { count: fail_streak };
        }
        // 3. Zero-progress plateau.
        if len >= self.plateau_limit {
            let latest = self.history[len - 1].2;
            let flat = self.history
                .iter()
                .rev()
                .take(self.plateau_limit)
                .all(|(_, _, p)| *p <= latest && *p == latest);
            if flat {
                return StallSignal::ZeroProgressPlateau {
                    steps: self.plateau_limit,
                };
            }
        }
        StallSignal::None
    }
}

/// Top-level metacognitive controller combining calibration, JSD, and stall detection.
#[derive(Debug, Clone)]
pub struct MetacognitiveController {
    pub uncertainty_threshold: f64,
    pub min_confidence: f64,
    pub calibration: CalibrationTracker,
    pub stall_detector: StallAndLoopDetector,
}

impl Default for MetacognitiveController {
    fn default() -> Self {
        Self {
            uncertainty_threshold: 0.35,
            min_confidence: 0.60,
            calibration: CalibrationTracker::default(),
            stall_detector: StallAndLoopDetector::default(),
        }
    }
}

impl MetacognitiveController {
    pub fn decide(
        &self,
        votes: &[ModelEnsembleVote],
        current_tier: ModelTier,
        has_safe_probe: bool,
        is_irreversible: bool,
    ) -> (UncertaintyMetrics, MetacognitiveAction) {
        let metrics = compute_ensemble_uncertainty(votes);
        match self.stall_detector.detect() {
            StallSignal::CycleDetected { period } => {
                return (
                    metrics,
                    MetacognitiveAction::SwitchStrategy {
                        reason: format!("detected period-{period} retry loop"),
                    },
                );
            }
            StallSignal::RepeatedFailure { count } => {
                if current_tier != ModelTier::Frontier {
                    return (
                        metrics,
                        MetacognitiveAction::EscalateModelTier {
                            target_tier: current_tier.escalate(),
                            reason: format!("{count} consecutive failures"),
                        },
                    );
                }
                return (
                    metrics,
                    MetacognitiveAction::DecomposeSubgoals {
                        reason: format!("{count} failures even on Frontier tier"),
                    },
                );
            }
            StallSignal::ZeroProgressPlateau { steps } => {
                return (
                    metrics,
                    MetacognitiveAction::DecomposeSubgoals {
                        reason: format!("zero progress over last {steps} steps"),
                    },
                );
            }
            StallSignal::None => {}
        }

        let high_uncertainty = metrics.normalized_jsd >= self.uncertainty_threshold
            || metrics.mean_confidence < self.min_confidence;

        if !high_uncertainty {
            return (metrics, MetacognitiveAction::ProceedDirectly);
        }

        let action = if is_irreversible {
            MetacognitiveAction::ActiveInfoGather {
                kind: InfoGatherKind::AskHumanOperator,
                reason: format!("high uncertainty (jsd={:.2}, conf={:.2}) on irreversible action", metrics.normalized_jsd, metrics.mean_confidence),
            }
        } else if has_safe_probe {
            MetacognitiveAction::ActiveInfoGather {
                kind: InfoGatherKind::SafeReadOnlyProbe,
                reason: format!("high uncertainty (jsd={:.2}); run diagnostic probe", metrics.normalized_jsd),
            }
        } else {
            MetacognitiveAction::ActiveInfoGather {
                kind: InfoGatherKind::SandboxExperiment,
                reason: format!("high uncertainty (jsd={:.2}); run isolated sandbox test", metrics.normalized_jsd),
            }
        };
        (metrics, action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dist(pairs: &[(&str, f64)]) -> BTreeMap<String, f64> {
        pairs.iter().map(|(k, v)| ((*k).to_string(), *v)).collect()
    }

    #[test]
    fn test_ensemble_jsd_unanimous_vs_split() {
        let unanimous = vec![
            ModelEnsembleVote { model_id: "m1".into(), selected_label: "A".into(), confidence: 0.9, distribution: dist(&[("A", 0.9), ("B", 0.1)]) },
            ModelEnsembleVote { model_id: "m2".into(), selected_label: "A".into(), confidence: 0.9, distribution: dist(&[("A", 0.9), ("B", 0.1)]) },
        ];
        let u_metrics = compute_ensemble_uncertainty(&unanimous);
        assert!(u_metrics.normalized_jsd < 1e-6);
        assert!((u_metrics.agreement_ratio - 1.0).abs() < 1e-6);

        let split = vec![
            ModelEnsembleVote { model_id: "m1".into(), selected_label: "A".into(), confidence: 0.9, distribution: dist(&[("A", 1.0), ("B", 0.0)]) },
            ModelEnsembleVote { model_id: "m2".into(), selected_label: "B".into(), confidence: 0.9, distribution: dist(&[("A", 0.0), ("B", 1.0)]) },
        ];
        let s_metrics = compute_ensemble_uncertainty(&split);
        assert!(s_metrics.normalized_jsd > 0.95);
        assert!((s_metrics.agreement_ratio - 0.5).abs() < 1e-6);

        let ctrl = MetacognitiveController::default();
        let (_, act) = ctrl.decide(&split, ModelTier::LocalSmall, true, false);
        assert!(matches!(act, MetacognitiveAction::ActiveInfoGather { kind: InfoGatherKind::SafeReadOnlyProbe, .. }));
        let (_, act_irr) = ctrl.decide(&split, ModelTier::LocalSmall, true, true);
        assert!(matches!(act_irr, MetacognitiveAction::ActiveInfoGather { kind: InfoGatherKind::AskHumanOperator, .. }));
    }

    #[test]
    fn test_brier_score_and_ece_calibration() {
        let mut tracker = CalibrationTracker::new(64);
        for _ in 0..10 {
            tracker.record_outcome(1.0, true);
        }
        assert!(tracker.brier_score() < 1e-9);
        assert!(tracker.expected_calibration_error() < 1e-9);

        let mut overconfident = CalibrationTracker::new(64);
        for _ in 0..10 {
            overconfident.record_outcome(0.95, false);
        }
        assert!(overconfident.brier_score() > 0.85);
        assert!(overconfident.expected_calibration_error() > 0.90);
    }

    #[test]
    fn test_stall_and_abab_cycle_escalation() {
        let mut ctrl = MetacognitiveController::default();
        assert_eq!(ctrl.stall_detector.observe("step_a", true, 1), StallSignal::None);
        assert_eq!(ctrl.stall_detector.observe("step_b", true, 1), StallSignal::None);
        assert_eq!(ctrl.stall_detector.observe("step_a", true, 1), StallSignal::None);
        let sig = ctrl.stall_detector.observe("step_b", true, 1);
        assert_eq!(sig, StallSignal::CycleDetected { period: 2 });

        let (_, act) = ctrl.decide(&[], ModelTier::LocalSmall, true, false);
        assert!(matches!(act, MetacognitiveAction::SwitchStrategy { .. }));

        let mut ctrl2 = MetacognitiveController::default();
        ctrl2.stall_detector.observe("x1", false, 1);
        ctrl2.stall_detector.observe("x2", false, 2);
        let s3 = ctrl2.stall_detector.observe("x3", false, 3);
        assert_eq!(s3, StallSignal::RepeatedFailure { count: 3 });
        let (_, esc) = ctrl2.decide(&[], ModelTier::LocalSmall, false, false);
        assert!(matches!(esc, MetacognitiveAction::EscalateModelTier { target_tier: ModelTier::LocalLarge, .. }));
    }
}
