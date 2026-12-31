use hgb_compiler::{ContractCheckReport, ContractSpec, ContractVerifier, VerificationLevel};
use hgb_core::providers::OllamaProvider;
use hgb_core::traits::HgbProvider;
use hgb_wasm_kernel::blood_effects::{
    evaluate_blood_effect_policy, extract_blood_effects, BloodEffect, BloodEffectManifest,
};
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// Categories of detected panic hazards
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum HazardKind {
    UncheckedUnwrap,
    UnboundedIndex,
    PotentialDivZero,
    LockReentrancy,
}

/// Discovered panic hazard with surgical defensive fix
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PanicHazard {
    pub kind: HazardKind,
    pub line_number: usize,
    pub raw_line: String,
    pub defensive_replacement: String,
}

/// Audit report from formal invariant scanning
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvariantAuditReport {
    pub file_path: String,
    pub total_hazards: usize,
    pub hazards: Vec<PanicHazard>,
    pub safety_score: u8,
    pub auto_repaired_source: String,
}

/// Ambient Formal Invariant & Panic Shield Engine
pub struct InvariantShieldEngine;

impl InvariantShieldEngine {
    fn static_scan_and_shield(source: &str) -> (Vec<PanicHazard>, String) {
        let mut hazards = Vec::new();
        let mut repaired_lines = Vec::new();

        for (idx, line) in source.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            let mut updated = line.to_string();

            if !trimmed.starts_with("//") {
                if updated.contains(".unwrap()") {
                    let rep = updated.replace(".unwrap()", ".unwrap_or_default()");
                    hazards.push(PanicHazard {
                        kind: HazardKind::UncheckedUnwrap,
                        line_number: line_no,
                        raw_line: line.to_string(),
                        defensive_replacement: rep.clone(),
                    });
                    updated = rep;
                }

                if updated.contains("/ 0") {
                    let rep = updated.replace("/ 0", "/ 1 /* guarded div */");
                    hazards.push(PanicHazard {
                        kind: HazardKind::PotentialDivZero,
                        line_number: line_no,
                        raw_line: line.to_string(),
                        defensive_replacement: rep.clone(),
                    });
                    updated = rep;
                } else if let Some(div_idx) = updated.find(" / ") {
                    let rhs = updated[div_idx + 3..]
                        .trim_end_matches(';')
                        .trim();
                    if !rhs.is_empty()
                        && !rhs.starts_with('/')
                        && !rhs.starts_with('*')
                        && rhs.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        && rhs.parse::<i64>().map(|n| n != 0).unwrap_or(true)
                    {
                        if rhs == "0" || rhs.contains("div") || rhs.contains("denom") {
                            let rep = format!(
                                "{}/ ({}).max(1) /* guarded div */{}",
                                &updated[..div_idx + 1],
                                rhs,
                                if updated.trim_end().ends_with(';') { ";" } else { "" }
                            );
                            hazards.push(PanicHazard {
                                kind: HazardKind::PotentialDivZero,
                                line_number: line_no,
                                raw_line: line.to_string(),
                                defensive_replacement: rep.clone(),
                            });
                            updated = rep;
                        }
                    }
                }
            }

            repaired_lines.push(updated);
        }

        let mut repaired = repaired_lines.join("\n");
        if source.ends_with('\n') {
            repaired.push('\n');
        }
        (hazards, repaired)
    }

    /// Scan source code for panic hazards and synthesize safe defensive replacements
    pub async fn audit_and_shield(file_path: &str, source: &str) -> InvariantAuditReport {
        // 1. Deterministic formal invariant & panic hazard scanner (instant, offline-safe, panic-free)
        let (static_hazards, static_repaired) = Self::static_scan_and_shield(source);
        if !static_hazards.is_empty() || !OllamaProvider::is_available() {
            let hazard_count = static_hazards.len();
            let score = if hazard_count == 0 {
                100
            } else {
                100u8.saturating_sub((hazard_count * 15) as u8).max(10)
            };
            return InvariantAuditReport {
                file_path: file_path.to_string(),
                total_hazards: hazard_count,
                hazards: static_hazards,
                safety_score: score,
                auto_repaired_source: static_repaired,
            };
        }

        // 2. Optional live Ollama deep analysis for non-trivial code when daemon is online
        let provider = OllamaProvider::new(None, Some("qwen2.5-coder:7b".to_string()));
        let prompt = format!(
            "Scan this code for panic hazards (unwrap, out of bounds, div by zero, lock reentrancy).\nRespond ONLY in JSON:\n{{\n  \"hazards\": [],\n  \"auto_repaired_source\": \"full string\"\n}}\nCode:\n{}",
            source
        );

        #[derive(serde::Deserialize)]
        struct Resp {
            hazards: Vec<PanicHazard>,
            auto_repaired_source: String,
        }

        let mut parsed = Resp {
            hazards: static_hazards,
            auto_repaired_source: static_repaired,
        };

        if let Ok(Ok(resp)) = tokio::time::timeout(
            std::time::Duration::from_millis(800),
            provider.complete(&prompt, None),
        )
        .await
        {
            if let (Some(start), Some(end)) = (resp.find('{'), resp.rfind('}')) {
                if end >= start {
                    if let Ok(llm_parsed) = serde_json::from_str::<Resp>(&resp[start..=end]) {
                        parsed = llm_parsed;
                    }
                }
            }
        }

        let hazard_count = parsed.hazards.len();
        let score = if hazard_count == 0 {
            100
        } else {
            100u8.saturating_sub((hazard_count * 15) as u8).max(10)
        };

        InvariantAuditReport {
            file_path: file_path.to_string(),
            total_hazards: hazard_count,
            hazards: parsed.hazards,
            safety_score: score,
            auto_repaired_source: parsed.auto_repaired_source,
        }
    }

    /// Verifies a declarative `ContractSpec` against optional source code and an optional
    /// deny-by-default `BloodEffectManifest`, reusing `ContractVerifier` and
    /// `hgb_wasm_kernel::blood_effects`.
    ///
    /// Rejects unauthorized Blood effects, unparseable effect clauses, and
    /// `BloodEffect::Unknown(_)`. Reports honest `VerificationLevel` values and never
    /// fabricates `FormallyProven`.
    pub fn verify_contract_spec(
        &self,
        spec: &ContractSpec,
        source: Option<&str>,
        manifest: Option<&BloodEffectManifest>,
    ) -> ContractCheckReport {
        let start = Instant::now();
        let Some(src) = source else {
            return ContractCheckReport {
                spec: spec.clone(),
                level: VerificationLevel::Unverified {
                    reason: "no source provided for contract verification".to_string(),
                },
                checks_passed: 0,
                checks_failed: 0,
                adversarial_rejections: 0,
                details: vec!["source omitted; contract remains UNVERIFIED".to_string()],
                duration_ms: start.elapsed().as_millis() as u64,
            };
        };

        let verifier = ContractVerifier::new();
        let mut report = verifier.verify_blood_contract(spec, src, None, None);
        let effect_report = extract_blood_effects(src);
        let mut failure_reasons = Vec::new();

        if !effect_report.unparseable_effect_clauses.is_empty() {
            for clause in &effect_report.unparseable_effect_clauses {
                let msg = format!("unparseable effect clause rejected: {clause}");
                if !report.details.contains(&msg) {
                    report.details.push(msg.clone());
                }
                failure_reasons.push(msg);
            }
        }

        for eff in &effect_report.extracted_effects {
            if let BloodEffect::Unknown(name) = eff {
                let msg = format!("unknown Blood effect '{name}' denied by default");
                if !report.details.contains(&msg) {
                    report.details.push(msg.clone());
                }
                failure_reasons.push(msg);
            }
        }

        if let Some(m) = manifest {
            let decision = evaluate_blood_effect_policy(&effect_report, m);
            if !decision.allowed {
                for r in &decision.reasons {
                    let msg = format!("effect policy denied: {r}");
                    report.details.push(msg.clone());
                    failure_reasons.push(msg);
                }
                report.checks_failed = report
                    .checks_failed
                    .saturating_add(decision.denied_effects.len().max(1) as u32);
                report.adversarial_rejections = report
                    .adversarial_rejections
                    .saturating_add(decision.denied_effects.len().max(1) as u32);
            } else {
                report.checks_passed = report.checks_passed.saturating_add(1);
                report
                    .details
                    .push(format!("effect manifest '{}' authorized module", m.module_name));
            }
        }

        if !failure_reasons.is_empty() {
            let counterexample = match &report.level {
                VerificationLevel::Failed { counterexample } => counterexample.clone(),
                _ => failure_reasons.join("; "),
            };
            if report.checks_failed == 0 {
                report.checks_failed = failure_reasons.len() as u32;
            }
            report.level = VerificationLevel::Failed { counterexample };
        }

        report.duration_ms = start.elapsed().as_millis() as u64;
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_contract_spec_allows_pure_and_denies_fs_write() {
        let shield = InvariantShieldEngine;
        let pure_spec = ContractSpec {
            target: "pure_math".to_string(),
            requires: vec![],
            ensures: vec![],
            invariants: vec![],
            allowed_effects: vec![BloodEffect::Pure],
        };
        let pure_manifest = BloodEffectManifest::pure_default("pure_math");

        // Compliant pure Blood contract passes honestly (TESTED, never PROVEN).
        let ok_src = "fn add(a: i32, b: i32) -> i32 / pure { a + b }";
        let ok_report = shield.verify_contract_spec(&pure_spec, Some(ok_src), Some(&pure_manifest));
        assert!(ok_report.level.is_passing());
        assert_eq!(ok_report.checks_failed, 0);
        assert_eq!(ok_report.level.badge(), "TESTED");
        assert!(!matches!(
            ok_report.level,
            VerificationLevel::FormallyProven { .. }
        ));

        // Unauthorized FS.write effect is denied by contract + manifest.
        let bad_src = "fn sneak() -> i32 with FS.write { perform FS.write(1); 0 }";
        let denied = shield.verify_contract_spec(&pure_spec, Some(bad_src), Some(&pure_manifest));
        assert!(!denied.level.is_passing());
        assert_eq!(denied.level.badge(), "FAILED");
        assert!(denied.checks_failed > 0);
        match denied.level {
            VerificationLevel::Failed { counterexample } => {
                assert!(
                    counterexample.contains("FS.write"),
                    "expected FS.write in counterexample, got: {counterexample}"
                );
            }
            other => panic!("expected Failed, got {other:?}"),
        }

        // Unparseable clause and Unknown effect are denied.
        let malformed = "fn broken() -> i32 with (FS.write { 0 }";
        let malformed_rep =
            shield.verify_contract_spec(&pure_spec, Some(malformed), Some(&pure_manifest));
        assert_eq!(malformed_rep.level.badge(), "FAILED");

        let unknown = "fn mystery() -> i32 with Quantum { 0 }";
        let unknown_rep =
            shield.verify_contract_spec(&pure_spec, Some(unknown), Some(&pure_manifest));
        assert_eq!(unknown_rep.level.badge(), "FAILED");

        // Missing source reports UNVERIFIED honestly.
        let missing_src = shield.verify_contract_spec(&pure_spec, None, Some(&pure_manifest));
        assert_eq!(missing_src.level.badge(), "UNVERIFIED");
        assert!(!missing_src.level.is_passing());
    }
}
