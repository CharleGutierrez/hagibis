//! CLI handlers for the optional Blood language toolchain, algebraic-effect
//! policy inspection, and Rattle-inspired security kernel contract verification.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use colored::Colorize;
use hgb_compiler::{
    read_bounded_bytes, BloodCheckResult, BloodDiagnostic, BloodDiagnosticSeverity,
    BloodTestResult, BloodToolchain, BloodToolchainStatus, BloodWasmBuildResult,
    CliBloodToolchain, ContractVerifier, SecurityKernelVerificationSuite, VerificationLevel,
};
use hgb_wasm_kernel::blood_effects::{
    evaluate_blood_effect_policy, extract_blood_effects, BloodEffect, BloodEffectManifest,
    BloodEffectPolicyDecision, BloodEffectReport,
};
use serde::{Deserialize, Serialize};

use crate::cli_types::BloodSubcommand;

/// Maximum Blood source file size read by `hgb blood effects` (2 MiB).
const MAX_EFFECT_SOURCE_BYTES: usize = 2 * 1024 * 1024;

/// Structured JSON output payload for `hgb blood effects --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BloodEffectsEvaluation {
    pub(crate) report: BloodEffectReport,
    pub(crate) manifest: BloodEffectManifest,
    pub(crate) decision: BloodEffectPolicyDecision,
}

/// Validates that `path` is non-empty and contains no embedded NUL byte.
pub(crate) fn validate_path_no_nul(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if path.as_os_str().as_bytes().contains(&0) {
            return Err("path rejected: embedded NUL byte detected".to_string());
        }
    }
    #[cfg(not(unix))]
    {
        if path.to_string_lossy().contains('\0') {
            return Err("path rejected: embedded NUL byte detected".to_string());
        }
    }
    if path.as_os_str().is_empty() {
        return Err("path rejected: empty path".to_string());
    }
    Ok(())
}

/// Computes the default `.wasm` output path for `hgb blood build-wasm`.
pub(crate) fn default_wasm_output_path(src: &Path) -> PathBuf {
    src.with_extension("wasm")
}

/// Parses `--manifest-effects` CSV into a conservative `BTreeSet<BloodEffect>`.
///
/// Supports case-insensitive effect names including `pure`, `state`, `clock`,
/// `random`, `fs_read`, `fs_write`, `fs` (conservatively expands to both read
/// and write), `net_loopback`, `net_external`, `net`, `env`, `process`, and `io`.
/// Unknown or empty entries are rejected conservatively.
pub(crate) fn parse_manifest_effects_csv(csv: &str) -> Result<BTreeSet<BloodEffect>, String> {
    if csv.trim().is_empty() {
        return Err("empty --manifest-effects value; omit the flag for pure default".to_string());
    }

    let mut effects = BTreeSet::new();
    for raw_part in csv.split(',') {
        let token = raw_part.trim();
        if token.is_empty() {
            return Err(format!("empty effect entry in --manifest-effects: '{csv}'"));
        }
        match token.to_ascii_lowercase().as_str() {
            "pure" => {
                effects.insert(BloodEffect::Pure);
            }
            "state" => {
                effects.insert(BloodEffect::State);
            }
            "clock" | "time" => {
                effects.insert(BloodEffect::Clock);
            }
            "random" | "rand" | "rng" => {
                effects.insert(BloodEffect::Random);
            }
            "fs_read" | "fs.read" | "fsread" | "fileread" => {
                effects.insert(BloodEffect::FsRead);
            }
            "fs_write" | "fs.write" | "fswrite" | "filewrite" => {
                effects.insert(BloodEffect::FsWrite);
            }
            "fs" | "filesystem" => {
                // Conservative expansion matching hgb_wasm_kernel::blood_effects.
                effects.insert(BloodEffect::FsRead);
                effects.insert(BloodEffect::FsWrite);
            }
            "net_loopback" | "net.loopback" | "netloopback" => {
                effects.insert(BloodEffect::NetLoopback);
            }
            "net_external" | "net.external" | "netexternal" | "net" | "net.http" | "net.tcp"
            | "network" => {
                effects.insert(BloodEffect::NetExternal);
            }
            "env" | "environment" => {
                effects.insert(BloodEffect::Env);
            }
            "process" | "exec" | "shell" | "subprocess" => {
                effects.insert(BloodEffect::Process);
            }
            "io" => {
                effects.insert(BloodEffect::Io);
            }
            other => {
                return Err(format!(
                    "unknown effect '{other}' in --manifest-effects (denied conservatively)"
                ));
            }
        }
    }

    Ok(effects)
}

/// Dispatches `hgb blood <subcommand>`.
pub(crate) fn execute_blood_subcommand(
    action: BloodSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        BloodSubcommand::Status { json } => execute_blood_status(json),
        BloodSubcommand::Check { path, json } => execute_blood_check(path, json),
        BloodSubcommand::Test { path, json } => execute_blood_test(path, json),
        BloodSubcommand::Effects {
            file,
            manifest_effects,
            allow_external_net,
            allow_hitl,
            workspace_root,
            json,
        } => execute_blood_effects(
            file,
            manifest_effects.as_deref(),
            allow_external_net,
            allow_hitl,
            workspace_root.as_deref(),
            json,
        ),
        BloodSubcommand::BuildWasm { file, out, json } => {
            execute_blood_build_wasm(file, out.as_deref(), json)
        }
    }
}

/// Detects optional `blood` toolchain availability via `toolchain`.
pub(crate) fn run_blood_status_with_toolchain(
    toolchain: &dyn BloodToolchain,
) -> BloodToolchainStatus {
    toolchain.detect()
}

/// Runs `blood check` with pre-flight NUL-byte validation.
pub(crate) fn run_blood_check_with_toolchain(
    toolchain: &dyn BloodToolchain,
    path: &Path,
) -> Result<BloodCheckResult, String> {
    validate_path_no_nul(path)?;
    Ok(toolchain.check(path))
}

/// Runs `blood test` with pre-flight NUL-byte validation.
pub(crate) fn run_blood_test_with_toolchain(
    toolchain: &dyn BloodToolchain,
    path: &Path,
) -> Result<BloodTestResult, String> {
    validate_path_no_nul(path)?;
    Ok(toolchain.test(path))
}

/// Runs `blood build --target wasm32-wasip1` with pre-flight NUL-byte validation.
pub(crate) fn run_blood_build_wasm_with_toolchain(
    toolchain: &dyn BloodToolchain,
    file: &Path,
    out: Option<&Path>,
) -> Result<(PathBuf, BloodWasmBuildResult), String> {
    validate_path_no_nul(file)?;
    let out_path = match out {
        Some(p) => {
            validate_path_no_nul(p)?;
            p.to_path_buf()
        }
        None => {
            let derived = default_wasm_output_path(file);
            validate_path_no_nul(&derived)?;
            derived
        }
    };
    let result = toolchain.build_wasm(file, &out_path);
    Ok((out_path, result))
}

/// Reads a Blood source file (bounded, NUL-byte guarded), extracts algebraic
/// effects, and evaluates them against a deny-by-default capability manifest.
pub(crate) fn evaluate_effects_file(
    file: &Path,
    manifest_effects: Option<&str>,
    allow_external_net: bool,
    allow_hitl: bool,
    workspace_root: Option<&Path>,
) -> Result<BloodEffectsEvaluation, String> {
    validate_path_no_nul(file)?;
    let workspace_root_str = match workspace_root {
        Some(root) => {
            validate_path_no_nul(root)?;
            Some(
                root.to_str()
                    .ok_or_else(|| "workspace_root rejected: non-UTF-8 path".to_string())?
                    .to_string(),
            )
        }
        None => None,
    };

    let f = fs::File::open(file)
        .map_err(|e| format!("failed to open '{}': {e}", file.display()))?;
    let (bytes, truncated) = read_bounded_bytes(f, MAX_EFFECT_SOURCE_BYTES);
    if truncated {
        return Err(format!(
            "source file '{}' exceeds maximum analysis limit ({MAX_EFFECT_SOURCE_BYTES} bytes)",
            file.display()
        ));
    }
    let source = String::from_utf8_lossy(&bytes);
    let report = extract_blood_effects(&source);

    let module_name = file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("blood_module");

    let mut manifest = match manifest_effects {
        Some(csv) => {
            let parsed = parse_manifest_effects_csv(csv)?;
            BloodEffectManifest::from_effects(
                module_name,
                parsed,
                allow_external_net,
                allow_hitl,
                workspace_root_str,
            )
        }
        None => {
            let mut m = BloodEffectManifest::pure_default(module_name)
                .with_external_network(allow_external_net)
                .with_hitl_privileged(allow_hitl);
            if let Some(ws) = workspace_root_str {
                m = m.with_workspace_root(ws);
            }
            m
        }
    };
    manifest.module_name = module_name.to_string();

    let decision = evaluate_blood_effect_policy(&report, &manifest);
    Ok(BloodEffectsEvaluation {
        report,
        manifest,
        decision,
    })
}

/// Executes Hagibis's Rattle-inspired security kernel contract suite against `workspace_root`.
pub(crate) fn run_verify_contracts_report(
    workspace_root: &Path,
) -> SecurityKernelVerificationSuite {
    ContractVerifier::new().verify_hagibis_security_contracts(workspace_root)
}

/// `hgb blood status [--json]` (always exits 0).
pub(crate) fn execute_blood_status(json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let status = run_blood_status_with_toolchain(&CliBloodToolchain::default());
    if json {
        println!("{}", serde_json::to_string_pretty(&status)?);
        return Ok(());
    }

    println!("{}", "🩸 Blood Toolchain Status".cyan().bold());
    if status.available {
        println!("  • Status:   {}", "AVAILABLE".green().bold());
    } else {
        println!("  • Status:   {} (optional)", "NOT INSTALLED".yellow().bold());
    }
    if let Some(ref version) = status.version {
        println!("  • Version:  {version}");
    }
    if let Some(ref binary) = status.binary_path {
        println!("  • Binary:   {binary}");
    }
    println!("  • Message:  {}", status.message);
    Ok(())
}

/// `hgb blood check <path> [--json]`.
pub(crate) fn execute_blood_check(
    path: PathBuf,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let result = run_blood_check_with_toolchain(&CliBloodToolchain::default(), &path)
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!("{}", "🩸 Blood Check".cyan().bold());
        println!("  • Target:   {}", path.display());
        if !result.available {
            println!(
                "  • Toolchain: {} — `blood` is optional and not installed on this host.",
                "UNAVAILABLE".yellow().bold()
            );
        } else if result.ok {
            println!(
                "  • Outcome:  {} ({} ms)",
                "PASSED".green().bold(),
                result.duration_ms
            );
        } else {
            println!(
                "  • Outcome:  {} ({} ms)",
                "FAILED".red().bold(),
                result.duration_ms
            );
        }

        if result.raw_output_truncated {
            println!("  • Warning:  compiler output truncated at bounded capture limit");
        }

        if !result.diagnostics.is_empty() {
            println!("  • Diagnostics ({}):", result.diagnostics.len());
            for diag in &result.diagnostics {
                print_diagnostic(diag);
            }
        }

        if let Some(ref report) = result.effect_report {
            print_effect_report_summary(report);
        }
    }

    if !result.available {
        return Ok(());
    }
    let has_error = result
        .diagnostics
        .iter()
        .any(|d| d.severity == BloodDiagnosticSeverity::Error);
    if !result.ok || has_error {
        return Err(format!(
            "blood check failed for '{}' ({} diagnostic(s))",
            path.display(),
            result.diagnostics.len()
        )
        .into());
    }
    Ok(())
}

/// `hgb blood test <path> [--json]`.
pub(crate) fn execute_blood_test(
    path: PathBuf,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let result = run_blood_test_with_toolchain(&CliBloodToolchain::default(), &path)
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!("{}", "🩸 Blood Property Tests".cyan().bold());
        println!("  • Target:   {}", path.display());
        if !result.available {
            println!(
                "  • Toolchain: {} — `blood` is optional and not installed on this host.",
                "UNAVAILABLE".yellow().bold()
            );
        } else {
            let outcome = if result.ok && result.failed == 0 {
                "PASSED".green().bold()
            } else {
                "FAILED".red().bold()
            };
            println!("  • Outcome:  {outcome} ({} ms)", result.duration_ms);
            println!(
                "  • Counts:   passed={}, failed={}",
                result.passed, result.failed
            );
            if result.raw_output_truncated {
                println!("  • Warning:  test output truncated at bounded capture limit");
            }
            if !result.counterexamples.is_empty() {
                println!(
                    "  • Shrunk Counterexamples ({}):",
                    result.counterexamples.len()
                );
                for ce in &result.counterexamples {
                    println!("    - {} [property: {}]", ce.test_name.red().bold(), ce.property);
                    println!("      minimal_input:   {}", ce.minimal_input);
                    println!("      failure_message: {}", ce.failure_message);
                    println!("      shrink_steps:    {}", ce.shrink_steps);
                }
            }
        }
    }

    if !result.available {
        return Ok(());
    }
    if !result.ok || result.failed > 0 {
        return Err(format!(
            "blood test failed for '{}' (passed={}, failed={})",
            path.display(),
            result.passed,
            result.failed
        )
        .into());
    }
    Ok(())
}

/// `hgb blood effects <file> [--manifest-effects <csv>] [--allow-external-net] [--allow-hitl] [--workspace-root <dir>] [--json]`.
pub(crate) fn execute_blood_effects(
    file: PathBuf,
    manifest_effects: Option<&str>,
    allow_external_net: bool,
    allow_hitl: bool,
    workspace_root: Option<&Path>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let eval = evaluate_effects_file(
        &file,
        manifest_effects,
        allow_external_net,
        allow_hitl,
        workspace_root,
    )
    .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

    if json {
        println!("{}", serde_json::to_string_pretty(&eval)?);
    } else {
        println!("{}", "🩸 Blood Effect Policy Evaluation".cyan().bold());
        println!("  • File:     {}", file.display());
        println!(
            "  • Decision: {}",
            if eval.decision.allowed {
                "ALLOWED".green().bold()
            } else {
                "DENIED".red().bold()
            }
        );
        println!(
            "  • Max Risk: {} | alignment_gate={} | hitl_required={}",
            eval.decision.max_risk_tier.as_str(),
            eval.decision.requires_alignment_gate,
            eval.decision.requires_hitl_approval
        );
        print_effect_report_summary(&eval.report);

        let granted: Vec<String> = eval
            .manifest
            .granted_effects
            .iter()
            .map(BloodEffect::canonical_name)
            .collect();
        println!("  • Manifest Grants: [{}]", granted.join(", "));
        if !eval.decision.required_wit_caps.is_empty() {
            let caps: Vec<&str> = eval
                .decision
                .required_wit_caps
                .iter()
                .map(String::as_str)
                .collect();
            println!("  • Required WIT Caps: [{}]", caps.join(", "));
        }
        if !eval.decision.denied_effects.is_empty() {
            let denied: Vec<String> = eval
                .decision
                .denied_effects
                .iter()
                .map(BloodEffect::canonical_name)
                .collect();
            println!("  • Denied Effects:  {}", denied.join(", ").red());
        }
        if !eval.decision.reasons.is_empty() {
            println!("  • Reasons:");
            for reason in &eval.decision.reasons {
                println!("    - {reason}");
            }
        }
    }

    if !eval.decision.allowed {
        return Err(format!(
            "Blood effect policy denied '{}' ({} reason(s))",
            file.display(),
            eval.decision.reasons.len()
        )
        .into());
    }
    Ok(())
}

/// `hgb blood build-wasm <file> [--out <wasm_path>] [--json]`.
pub(crate) fn execute_blood_build_wasm(
    file: PathBuf,
    out: Option<&Path>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let (out_path, result) =
        run_blood_build_wasm_with_toolchain(&CliBloodToolchain::default(), &file, out)
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!("{}", "🩸 Blood WASM Build".cyan().bold());
        println!("  • Source:   {}", file.display());
        println!("  • Target:   {}", out_path.display());
        if !result.available {
            println!(
                "  • Toolchain: {} — `blood` is optional and not installed on this host.",
                "UNAVAILABLE".yellow().bold()
            );
        } else if result.ok {
            println!(
                "  • Outcome:  {} ({} bytes, {} ms)",
                "BUILT".green().bold(),
                result.wasm_bytes_len,
                result.duration_ms
            );
            if let Some(ref output) = result.output_path {
                println!("  • Artifact: {output}");
            }
        } else {
            println!(
                "  • Outcome:  {} ({} ms)",
                "FAILED".red().bold(),
                result.duration_ms
            );
        }

        if !result.diagnostics.is_empty() {
            println!("  • Diagnostics ({}):", result.diagnostics.len());
            for diag in &result.diagnostics {
                print_diagnostic(diag);
            }
        }

        if let Some(ref report) = result.effect_report {
            print_effect_report_summary(report);
        }
    }

    if !result.available {
        return Ok(());
    }
    if !result.ok {
        return Err(format!("blood build-wasm failed for '{}'", file.display()).into());
    }
    Ok(())
}

/// `hgb verify --contracts [--json]`.
pub(crate) fn execute_verify_contracts(json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let suite = run_verify_contracts_report(&cwd);

    if json {
        println!("{}", serde_json::to_string_pretty(&suite)?);
    } else {
        println!(
            "{}",
            "🛡️ Security Kernel Contract Verification Suite".cyan().bold()
        );
        let prover = suite.prover_detected.as_deref().unwrap_or("none");
        println!("  • Prover Detected: {prover}");
        println!(
            "  • Overall:         {}",
            if suite.overall_passed {
                "PASSED".green().bold()
            } else {
                "FAILED".red().bold()
            }
        );

        for kernel in &suite.kernels {
            let badge = kernel.level.badge();
            let colored_badge = match badge {
                "PROVEN" => badge.green().bold(),
                "BOUNDED" => badge.cyan().bold(),
                "TESTED" => badge.green(),
                "FAILED" => badge.red().bold(),
                _ => badge.yellow().bold(),
            };
            println!(
                "  [{colored_badge}] {} — passed={}, failed={}, adversarial_rejections={}, {} ms",
                kernel.spec.target.bold(),
                kernel.checks_passed,
                kernel.checks_failed,
                kernel.adversarial_rejections,
                kernel.duration_ms
            );
            match &kernel.level {
                VerificationLevel::Failed { counterexample } => {
                    println!("      counterexample: {}", counterexample.red());
                }
                VerificationLevel::Unverified { reason } => {
                    println!("      unverified: {}", reason.yellow());
                }
                _ => {}
            }
        }
    }

    if !suite.overall_passed {
        return Err("one or more security kernel contract checks failed".into());
    }
    Ok(())
}

fn print_diagnostic(diag: &BloodDiagnostic) {
    let location = match (diag.file.as_deref(), diag.line, diag.column) {
        (Some(f), Some(l), Some(c)) => format!("{f}:{l}:{c}"),
        (Some(f), Some(l), None) => format!("{f}:{l}"),
        (Some(f), None, _) => f.to_string(),
        (None, Some(l), Some(c)) => format!("<unknown>:{l}:{c}"),
        (None, Some(l), None) => format!("<unknown>:{l}"),
        (None, None, _) => "<diagnostic>".to_string(),
    };
    let sev = match diag.severity {
        BloodDiagnosticSeverity::Error => "error".red().bold(),
        BloodDiagnosticSeverity::Warning => "warning".yellow().bold(),
        BloodDiagnosticSeverity::Note => "note".cyan(),
    };
    println!("    {location}: {sev}: {}", diag.message);
    if let Some(ref eff_err) = diag.effect_error {
        println!("      effect_error: {}", eff_err.red());
    }
}

fn print_effect_report_summary(report: &BloodEffectReport) {
    let effects: Vec<String> = report
        .extracted_effects
        .iter()
        .map(BloodEffect::canonical_name)
        .collect();
    println!(
        "  • Extracted Effects: [{}] (pure={}, fns={}, blake3={}..)",
        effects.join(", "),
        report.is_pure(),
        report.function_signatures.len(),
        &report.source_blake3[..report.source_blake3.len().min(12)]
    );
    if !report.unparseable_effect_clauses.is_empty() {
        println!(
            "  • Unparseable Clauses ({}):",
            report.unparseable_effect_clauses.len()
        );
        for clause in &report.unparseable_effect_clauses {
            println!("    - {}", clause.red());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_types::{Cli, Commands};
    use clap::Parser;
    use hgb_compiler::MockBloodToolchain;

    fn parse_cli(args: &[&str]) -> Cli {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let handle = std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(move || Cli::try_parse_from(owned))
            .expect("spawn 32MB stack parser thread");
        handle
            .join()
            .expect("parser thread join")
            .expect("CLI parse should succeed")
    }

    #[test]
    fn test_cli_parse_blood_and_verify_contracts() {
        let status = parse_cli(&["hgb", "blood", "status", "--json"]);
        assert!(matches!(
            status.command,
            Some(Commands::Blood {
                action: BloodSubcommand::Status { json: true }
            })
        ));

        let check = parse_cli(&["hgb", "blood", "check", "src/plugin.blood"]);
        assert!(matches!(
            check.command,
            Some(Commands::Blood {
                action: BloodSubcommand::Check { ref path, json: false }
            }) if path == Path::new("src/plugin.blood")
        ));

        let test_cmd = parse_cli(&["hgb", "blood", "test", "src/plugin.blood", "--json"]);
        assert!(matches!(
            test_cmd.command,
            Some(Commands::Blood {
                action: BloodSubcommand::Test { ref path, json: true }
            }) if path == Path::new("src/plugin.blood")
        ));

        let effects = parse_cli(&[
            "hgb",
            "blood",
            "effects",
            "src/plugin.blood",
            "--manifest-effects",
            "pure,clock",
            "--json",
        ]);
        assert!(matches!(
            effects.command,
            Some(Commands::Blood {
                action: BloodSubcommand::Effects {
                    ref file,
                    manifest_effects: Some(ref csv),
                    allow_external_net: false,
                    allow_hitl: false,
                    workspace_root: None,
                    json: true,
                }
            }) if file == Path::new("src/plugin.blood") && csv == "pure,clock"
        ));

        let build = parse_cli(&[
            "hgb",
            "blood",
            "build-wasm",
            "src/plugin.blood",
            "--out",
            "out.wasm",
        ]);
        assert!(matches!(
            build.command,
            Some(Commands::Blood {
                action: BloodSubcommand::BuildWasm {
                    ref file,
                    out: Some(ref out),
                    json: false,
                }
            }) if file == Path::new("src/plugin.blood") && out == Path::new("out.wasm")
        ));

        let verify = parse_cli(&["hgb", "verify", "--contracts", "--json"]);
        assert!(matches!(
            verify.command,
            Some(Commands::Verify {
                contracts: true,
                json: true,
                ..
            })
        ));
    }

    #[test]
    fn test_evaluate_effects_file_pure_and_fs_write() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let pure_file = dir.path().join("pure_mod.blood");
        fs::write(&pure_file, "fn add(a: i32, b: i32) -> i32 / pure { a + b }")
            .expect("write pure blood file");

        let pure_eval = evaluate_effects_file(&pure_file, None, false, false, None)
            .expect("evaluate pure file");
        assert!(pure_eval.report.is_pure());
        assert!(pure_eval.decision.allowed);

        let write_file = dir.path().join("write_mod.blood");
        fs::write(&write_file, "fn save() -> i32 with FS.write { 0 }")
            .expect("write FS.write blood file");

        let denied_eval = evaluate_effects_file(&write_file, None, false, false, None)
            .expect("evaluate FS.write under pure manifest");
        assert!(!denied_eval.decision.allowed);
        assert!(denied_eval
            .decision
            .denied_effects
            .contains(&BloodEffect::FsWrite));

        let missing_ws_eval =
            evaluate_effects_file(&write_file, Some("fs_write"), false, false, None)
                .expect("evaluate FS.write without workspace_root");
        assert!(!missing_ws_eval.decision.allowed);

        let allowed_eval = evaluate_effects_file(
            &write_file,
            Some("fs_write"),
            false,
            false,
            Some(dir.path()),
        )
        .expect("evaluate FS.write with grant and workspace_root");
        assert!(allowed_eval.decision.allowed);
        assert!(allowed_eval.decision.requires_alignment_gate);
    }

    #[test]
    fn test_parse_manifest_effects_csv_conservative_and_fs_expansion() {
        assert!(parse_manifest_effects_csv("").is_err());
        assert!(parse_manifest_effects_csv("pure,   ").is_err());
        assert!(parse_manifest_effects_csv("pure,bogus_effect").is_err());

        let fs_expanded = parse_manifest_effects_csv("FS").expect("parse bare FS");
        assert!(fs_expanded.contains(&BloodEffect::FsRead));
        assert!(fs_expanded.contains(&BloodEffect::FsWrite));

        let mixed =
            parse_manifest_effects_csv("Pure, Clock, net_loopback, fs_read").expect("parse mixed");
        assert!(mixed.contains(&BloodEffect::Pure));
        assert!(mixed.contains(&BloodEffect::Clock));
        assert!(mixed.contains(&BloodEffect::NetLoopback));
        assert!(mixed.contains(&BloodEffect::FsRead));
        assert!(!mixed.contains(&BloodEffect::FsWrite));

        let net_bare = parse_manifest_effects_csv("net").expect("parse bare net");
        assert!(net_bare.contains(&BloodEffect::NetExternal));
    }

    #[test]
    fn test_run_verify_contracts_report_honest_badges() {
        let suite = run_verify_contracts_report(Path::new("."));
        assert!(suite.overall_passed);
        assert_eq!(suite.kernels.len(), 4);
        if suite.prover_detected.is_none() {
            for kernel in &suite.kernels {
                assert_ne!(kernel.level.badge(), "PROVEN");
                assert!(!matches!(
                    kernel.level,
                    VerificationLevel::FormallyProven { .. }
                ));
            }
        }
        for kernel in &suite.kernels {
            assert!(kernel.level.is_passing());
            assert_eq!(kernel.checks_failed, 0);
        }
    }

    #[test]
    fn test_run_blood_check_with_toolchain_states() {
        let target = Path::new("plugin.blood");

        let missing = MockBloodToolchain::missing_binary();
        let missing_res =
            run_blood_check_with_toolchain(&missing, target).expect("missing binary check");
        assert!(!missing_res.available);
        assert!(!missing_res.ok);

        let diag = BloodDiagnostic {
            file: Some("plugin.blood".to_string()),
            line: Some(12),
            column: Some(5),
            severity: BloodDiagnosticSeverity::Error,
            message: "unhandled effect FS.write".to_string(),
            effect_error: Some("unhandled effect FS.write".to_string()),
        };
        let failing = MockBloodToolchain::with_check_effect_error(vec![diag], None);
        let fail_res =
            run_blood_check_with_toolchain(&failing, target).expect("diagnostic error check");
        assert!(fail_res.available);
        assert!(!fail_res.ok);
        assert_eq!(fail_res.diagnostics.len(), 1);
        assert_eq!(
            fail_res.diagnostics[0].effect_error.as_deref(),
            Some("unhandled effect FS.write")
        );

        let passing = MockBloodToolchain::passing();
        let pass_res = run_blood_check_with_toolchain(&passing, target).expect("passing check");
        assert!(pass_res.available);
        assert!(pass_res.ok);
        assert!(pass_res.diagnostics.is_empty());

        let nul_path = Path::new("plugin\0.blood");
        assert!(run_blood_check_with_toolchain(&passing, nul_path).is_err());
    }
}
