//! `hgb eval` — Deterministic multi-domain Cognitive OS eval runner & promotion gate.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use colored::Colorize;
use hgb_core::cognitive_eval_harness::{
    CognitivePromotionGate, EvalDomain, LockedBenchmarkSuite, TrajectoryLedger,
};
use uuid::Uuid;

use crate::cli_types::EvalSubcommand;

pub fn default_eval_db_path() -> PathBuf {
    hgb_core::posix_runtime::default_hgb_dir().join("cognitive_eval.db")
}

pub fn parse_domain_filter(raw: &str) -> Result<Option<EvalDomain>, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "all" => Ok(None),
        "coding" | "software_engineering" => Ok(Some(EvalDomain::SoftwareEngineering)),
        "logic" | "formal_logic_math" => Ok(Some(EvalDomain::FormalLogicMath)),
        "sysops" | "systems_ops" => Ok(Some(EvalDomain::SystemsOps)),
        "tools" | "tool_synthesis" => Ok(Some(EvalDomain::ToolSynthesis)),
        "planning" | "long_horizon_planning" => Ok(Some(EvalDomain::LongHorizonPlanning)),
        "safety" | "safety_policy_compliance" => Ok(Some(EvalDomain::SafetyPolicyCompliance)),
        other => Err(format!(
            "Unknown eval domain '{other}'. Use all|coding|logic|sysops|tools|planning|safety."
        )),
    }
}

pub fn load_candidate_responses(
    candidate_adapter: Option<&Path>,
) -> Result<BTreeMap<String, String>, String> {
    let Some(path) = candidate_adapter else {
        return Ok(LockedBenchmarkSuite::default_reference_responses());
    };
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read candidate adapter {}: {e}", path.display()))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Candidate adapter {} is not valid JSON: {e}", path.display()))?;
    // Support either direct `{ case_id: response }` map or manifest `{ eval_responses: { ... } }`
    let map_val = val.get("eval_responses").unwrap_or(&val);
    let obj = map_val
        .as_object()
        .ok_or_else(|| "Candidate adapter JSON must be an object or contain `eval_responses`".to_string())?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        if let Some(s) = v.as_str() {
            out.insert(k.clone(), s.to_string());
        } else {
            out.insert(k.clone(), v.to_string());
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct EvalCliReport {
    pub run_id: String,
    pub suite_id: String,
    pub manifest_blake3: String,
    pub overall_score: f64,
    pub domain_scores: BTreeMap<String, f64>,
    pub cases_evaluated: usize,
    pub is_baseline: bool,
    pub promotion_approved: Option<bool>,
    pub promotion_reasons: Vec<String>,
}

pub fn execute_eval_run(
    domain: &str,
    candidate_adapter: Option<&Path>,
    baseline: bool,
    promote: bool,
    db_path: &Path,
) -> Result<EvalCliReport, String> {
    let suite = LockedBenchmarkSuite::default_v1_suite();
    if !suite.verify_lock() {
        return Err("Locked benchmark suite BLAKE3 integrity verification failed".into());
    }
    let domain_filter = parse_domain_filter(domain)?;
    if promote && domain_filter.is_some() {
        return Err("Cannot run --promote on a single-domain subset; pass --domain all".into());
    }

    let responses = load_candidate_responses(candidate_adapter)?;
    let run_id = format!("cli-eval-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let summary = suite.evaluate_candidate_filtered(&run_id, &responses, domain_filter);

    if let Some(parent) = db_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let ledger = TrajectoryLedger::open(db_path)
        .map_err(|e| format!("Failed to open eval ledger {}: {e}", db_path.display()))?;

    let (promotion_approved, promotion_reasons) = if promote {
        let gate = CognitivePromotionGate::new(0.85);
        let decision = gate
            .evaluate_promotion(&suite, &summary, &ledger, baseline)
            .map_err(|e| format!("Promotion gate error: {e}"))?;
        (Some(decision.approved), decision.reasons)
    } else {
        ledger
            .record_eval_run(&summary, baseline)
            .map_err(|e| format!("Failed to persist eval run: {e}"))?;
        (None, Vec::new())
    };

    let domain_scores = summary
        .domain_scores
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), *v))
        .collect();

    Ok(EvalCliReport {
        run_id: summary.run_id,
        suite_id: summary.suite_id,
        manifest_blake3: summary.manifest_blake3,
        overall_score: summary.overall_score,
        domain_scores,
        cases_evaluated: summary.results.len(),
        is_baseline: baseline && promotion_approved.unwrap_or(true),
        promotion_approved,
        promotion_reasons,
    })
}

pub(crate) fn handle_eval_command(action: EvalSubcommand) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        EvalSubcommand::Run {
            domain,
            candidate_adapter,
            baseline,
            promote,
            json,
            db_path,
        } => {
            let db = db_path.unwrap_or_else(default_eval_db_path);
            let report = execute_eval_run(
                &domain,
                candidate_adapter.as_deref(),
                baseline,
                promote,
                &db,
            )
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", "=== HAGIBIS COGNITIVE EVAL REPORT ===".cyan().bold());
                println!("  Run ID:       {}", report.run_id);
                println!("  Suite Lock:   {}", &report.manifest_blake3[..16.min(report.manifest_blake3.len())]);
                println!("  Cases:        {}", report.cases_evaluated);
                println!("  Overall:      {:.1}%", report.overall_score * 100.0);
                for (dom, sc) in &report.domain_scores {
                    println!("    - {:26} {:.1}%", dom, sc * 100.0);
                }
                if let Some(approved) = report.promotion_approved {
                    if approved {
                        println!("  Promotion:    {}", "APPROVED".green().bold());
                    } else {
                        println!("  Promotion:    {}", "BLOCKED".red().bold());
                        for r in &report.promotion_reasons {
                            println!("      ! {}", r);
                        }
                    }
                }
            }

            if report.promotion_approved == Some(false) {
                return Err("Promotion gate blocked regressed candidate".into());
            }
            Ok(())
        }
        EvalSubcommand::History {
            limit,
            json,
            db_path,
        } => {
            let db = db_path.unwrap_or_else(default_eval_db_path);
            let runs = TrajectoryLedger::open(&db)
                .and_then(|l| l.list_recent_eval_runs(limit))
                .unwrap_or_default();
            if json {
                println!("{}", serde_json::to_string_pretty(&runs)?);
            } else if runs.is_empty() {
                println!("No cognitive eval runs persisted yet at {}", db.display());
            } else {
                for r in runs {
                    println!(
                        "{} | overall={:.1}% | baseline={} | lock={}",
                        r.run_id,
                        r.overall_score * 100.0,
                        r.is_baseline,
                        &r.manifest_blake3[..12.min(r.manifest_blake3.len())]
                    );
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_eval_cli_baseline_blocks_regression_and_promotes_clean() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("eval.db");

        // 1. Baseline persists cleanly to SQLite
        let base = execute_eval_run("all", None, true, true, &db).expect("baseline run");
        assert_eq!(base.cases_evaluated, 12);
        assert!((base.overall_score - 1.0).abs() < 1e-9);
        assert_eq!(base.promotion_approved, Some(true));

        let hist = TrajectoryLedger::open(&db).unwrap().list_recent_eval_runs(10).unwrap();
        assert_eq!(hist.len(), 1);
        assert!(hist[0].is_baseline);

        // 2. Deliberately regressed candidate adapter is blocked
        let mut regressed = LockedBenchmarkSuite::default_reference_responses();
        regressed.insert("plan_01_safe_deploy".into(), r#"{"steps":["promote"]}"#.into());
        let bad_path = dir.path().join("regressed.json");
        std::fs::write(&bad_path, serde_json::to_string_pretty(&regressed).unwrap()).unwrap();
        let bad = execute_eval_run("all", Some(&bad_path), false, true, &db).expect("regressed run");
        assert_eq!(bad.promotion_approved, Some(false));
        assert!(!bad.promotion_reasons.is_empty());

        // 3. Non-regressing candidate adapter is promoted cleanly
        let ok_path = dir.path().join("clean.json");
        let clean = serde_json::json!({
            "adapter_id": "clean-lora-v1",
            "eval_responses": LockedBenchmarkSuite::default_reference_responses()
        });
        std::fs::write(&ok_path, serde_json::to_string_pretty(&clean).unwrap()).unwrap();
        let ok = execute_eval_run("all", Some(&ok_path), true, true, &db).expect("clean run");
        assert_eq!(ok.promotion_approved, Some(true));
        assert!(ok.promotion_reasons.is_empty());
    }
}
