use serde::{Deserialize, Serialize};
use hgb_core::providers::OllamaProvider;
use hgb_core::traits::HgbProvider;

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
}
