//! `hgb apex` — Sovereign Apex Governance policy status, compiler & output validator.

use std::collections::BTreeMap;

use hgb_core::apex_governance::{
    compile_apex_envelope, is_apex_governance_enabled, summarize_telemetry, validate_node_output,
    ApexGovernancePolicy, EnterpriseBusSource, EnterpriseContextHeader,
};
use hgb_core::execution_mode::probe_host_capabilities;

use crate::cli_types::ApexSubcommand;

pub fn build_apex_status_report() -> serde_json::Value {
    let caps = probe_host_capabilities();
    let summary = summarize_telemetry(&caps);
    let policy = ApexGovernancePolicy::default();
    let hdr = EnterpriseContextHeader::local_default("cli-status", "cli-status");
    let directive_blake3 = compile_apex_envelope(&policy, &hdr, "", None)
        .map(|e| e.directive_blake3)
        .unwrap_or_default();
    serde_json::json!({
        "enabled": is_apex_governance_enabled(),
        "directive_blake3": directive_blake3,
        "policy": policy,
        "execution_mode_summary": {
            "real_kernel": summary.real_kernel_count,
            "real_local": summary.real_local_count,
            "remote_mesh": summary.remote_mesh_count,
            "simulated_fallback": summary.simulated_fallback_count,
            "total": summary.subsystems.len(),
        },
        "capabilities": summary.subsystems,
    })
}

pub fn validate_apex_output_json(
    output: &str,
    tenant_id: Option<&str>,
    correlation_id: Option<&str>,
    bus_source: Option<&str>,
    require_wasm_outbox: bool,
) -> Result<(bool, serde_json::Value), String> {
    let mut policy = ApexGovernancePolicy::default();
    policy.require_wasm_json_outbox = require_wasm_outbox;
    let has_ctx = tenant_id.is_some() || correlation_id.is_some();
    policy.require_metadata_preservation = has_ctx;
    let corr = correlation_id.unwrap_or("cli-corr").to_string();
    let header = EnterpriseContextHeader {
        trace_id: corr.clone(),
        correlation_id: corr,
        tenant_id: tenant_id.unwrap_or("local-sovereign").to_string(),
        source_bus: bus_source
            .and_then(EnterpriseBusSource::from_str_key)
            .unwrap_or(EnterpriseBusSource::LocalIde),
        schema_version: "1.0".to_string(),
        extra_metadata: BTreeMap::new(),
    };
    let env = compile_apex_envelope(&policy, &header, "", None).map_err(|e| e.to_string())?;
    let rep = validate_node_output(output, &env, &policy);
    let ok = rep.compliant && !rep.has_node_exception;
    Ok((ok, serde_json::to_value(&rep).map_err(|e| e.to_string())?))
}

pub(crate) fn handle_apex_command(action: ApexSubcommand) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        ApexSubcommand::Status { json } => {
            let report = build_apex_status_report();
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Sovereign Apex Governance: enabled={} directive_blake3={}",
                    report["enabled"],
                    report["directive_blake3"]
                        .as_str()
                        .map(|s| &s[..16.min(s.len())])
                        .unwrap_or("--")
                );
            }
            Ok(())
        }
        ApexSubcommand::Compile {
            task,
            untrusted_input,
            tenant_id,
            correlation_id,
            bus_source,
            schema_id,
            json,
        } => {
            let corr = correlation_id.unwrap_or_else(|| "cli-corr".into());
            let header = EnterpriseContextHeader {
                trace_id: corr.clone(),
                correlation_id: corr,
                tenant_id: tenant_id.unwrap_or_else(|| "local-sovereign".into()),
                source_bus: EnterpriseBusSource::from_str_key(&bus_source)
                    .unwrap_or(EnterpriseBusSource::Office365),
                schema_version: schema_id.unwrap_or_else(|| "1.0".into()),
                extra_metadata: BTreeMap::new(),
            };
            let policy = ApexGovernancePolicy::default();
            let combined = match untrusted_input {
                Some(ref u) if !u.is_empty() => format!("TASK: {task}\nINPUT:\n{u}"),
                _ => task,
            };
            let env = compile_apex_envelope(&policy, &header, &combined, None)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&env)?);
            } else {
                println!(
                    "Compiled Apex envelope: blake3={} nonce={} neutralized={}",
                    &env.envelope_blake3[..16],
                    env.boundary_tag,
                    env.sanitization.neutralized_count
                );
            }
            Ok(())
        }
        ApexSubcommand::Validate {
            output,
            file,
            tenant_id,
            correlation_id,
            bus_source,
            schema_id: _,
            require_wasm_outbox,
            json,
        } => {
            let raw = match (output, file) {
                (Some(s), _) => s,
                (None, Some(p)) => std::fs::read_to_string(p)?,
                (None, None) => return Err("Provide --output <text> or --file <path>".into()),
            };
            let (ok, rep) = validate_apex_output_json(
                &raw,
                tenant_id.as_deref(),
                correlation_id.as_deref(),
                bus_source.as_deref(),
                require_wasm_outbox,
            )
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "Apex validation: {}",
                    if ok { "COMPLIANT" } else { "NON_COMPLIANT" }
                );
            }
            if !ok {
                return Err("Apex governance validation failed".into());
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{CommandFactory, Parser};

    #[test]
    fn test_apex_cli_validate_detects_exception_and_drift() {
        let ok_out = r#"{"status":"ok","trace_id":"c1","correlation_id":"c1","tenant_id":"acme"}"#;
        let (ok, _) = validate_apex_output_json(ok_out, Some("acme"), Some("c1"), Some("erp"), true).unwrap();
        assert!(ok);

        let drift = r#"{"status":"ok","trace_id":"c1","correlation_id":"c1","tenant_id":"evil"}"#;
        let (ok2, _) = validate_apex_output_json(drift, Some("acme"), Some("c1"), Some("erp"), true).unwrap();
        assert!(!ok2);

        let exc = "[HAGIBIS-NODE-EXCEPTION]\n{\"code\":\"BAD\",\"severity\":\"HALT\",\"reason\":\"x\"}\n[/HAGIBIS-NODE-EXCEPTION]";
        let (ok3, rep3) = validate_apex_output_json(exc, None, None, None, true).unwrap();
        assert!(!ok3);
        assert_eq!(rep3["has_node_exception"], true);
    }

    #[test]
    fn test_apex_cli_clap_parse_and_no_alias_conflict() {
        let handle = std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                crate::cli_types::Cli::command().debug_assert();
                let cli = crate::cli_types::Cli::try_parse_from([
                    "hgb", "apex-gov", "compile", "audit erp", "--tenant-id", "acme", "--bus-source", "oracle_apex", "--json",
                ])
                .expect("parse hgb apex-gov");
                assert!(matches!(cli.command, Some(crate::cli_types::Commands::Apex { .. })));
            })
            .expect("spawn stack thread");
        handle.join().expect("apex CLI clap assertions passed");
    }
}
