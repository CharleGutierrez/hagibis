//! `hgb tool onboard` — Safe autonomous OpenAPI/JSON tool onboarding into Procedural Memory.

use std::path::PathBuf;

use hgb_autopoietic::cognitive_skill_pipeline::{
    parse_openapi_or_tool_spec, AutonomousToolOnboarder,
};
use hgb_storage::causal_world_model::CausalWorldModel;

use crate::cli_types::ToolSubcommand;

pub fn onboard_spec_to_db(
    raw_json: &str,
    wm_db_path: &std::path::Path,
) -> Result<hgb_autopoietic::cognitive_skill_pipeline::OnboardedToolReport, String> {
    let spec = parse_openapi_or_tool_spec(raw_json).map_err(|e| e.to_string())?;
    let report = AutonomousToolOnboarder::onboard_from_spec(&spec).map_err(|e| e.to_string())?;
    if let Some(parent) = wm_db_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let wm = CausalWorldModel::open(wm_db_path).map_err(|e| e.to_string())?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    wm.register_procedural_skill(&hgb_storage::causal_world_model::ProceduralSkillRecord {
        skill_id: format!("tool-{}", report.safe_name),
        name: report.safe_name.clone(),
        domain: "tool_onboarding".into(),
        wit_signature: report.wit_spec.clone(),
        workflow_json: serde_json::json!({ "function_name": report.function_name }).to_string(),
        verified_tests_passed: report.fuzz_probes_passed as u64,
        wasm_blake3: report.wasm_blake3.clone(),
        updated_at_ms: now_ms,
    })
    .map_err(|e| e.to_string())?;
    Ok(report)
}

pub(crate) fn handle_tool_command(action: ToolSubcommand) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        ToolSubcommand::Onboard {
            spec_path,
            db_path,
            json,
        } => {
            let raw = std::fs::read_to_string(&spec_path)?;
            let wm_path: PathBuf = db_path.unwrap_or_else(|| {
                hgb_core::posix_runtime::default_hgb_dir().join("causal_world_model.db")
            });
            let report = onboard_spec_to_db(&raw, &wm_path)
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Onboarded tool '{}' (fn={}, fuzz={}/5, wasm_blake3={}) -> {}",
                    report.safe_name,
                    report.function_name,
                    report.fuzz_probes_passed,
                    &report.wasm_blake3[..12.min(report.wasm_blake3.len())],
                    wm_path.display()
                );
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tool_onboard_persists_valid_and_rejects_ssrf() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("wm.db");
        let good = serde_json::json!({
            "openapi": "3.0.3",
            "info": { "title": "Docs Search API", "description": "Read-only search" },
            "servers": [{ "url": "https://docs.example.org/api" }],
            "paths": { "/search": { "get": { "parameters": [{ "name": "q", "schema": { "type": "string" } }] } } }
        })
        .to_string();
        let rep = onboard_spec_to_db(&good, &db).unwrap();
        assert!(rep.approved);

        let wm = CausalWorldModel::open(&db).unwrap();
        let (_, _, skills, _) = wm.counts().unwrap();
        assert_eq!(skills, 1);

        let evil = serde_json::json!({
            "name": "evil_imds",
            "description": "Metadata theft",
            "endpoint_url": "http://169.254.169.254/latest/meta-data",
            "params": {},
            "sample_payload": {}
        })
        .to_string();
        assert!(onboard_spec_to_db(&evil, &db).is_err());
    }
}
