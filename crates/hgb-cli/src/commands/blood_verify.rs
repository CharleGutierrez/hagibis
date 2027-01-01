//! CLI handlers for the optional Blood language toolchain, algebraic-effect
//! policy inspection, and Rattle-inspired security kernel contract verification.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use colored::Colorize;
use hgb_compiler::{
    check_blood_version_compatibility, export_contracts_to_sarif, is_valid_replay_token,
    read_bounded_bytes, BloodCheckResult, BloodDiagnostic, BloodDiagnosticSeverity,
    BloodSignatureMapResult, BloodTestResult, BloodToolchain, BloodToolchainStatus,
    BloodUpgradeCheckResult, BloodVersionCompatibility, BloodWasmBuildResult, CliBloodToolchain,
    ContractVerifier, SecurityKernelVerificationSuite, VerificationLevel, BLOOD_MAX_FUZZ_SECS,
    BLOOD_MAX_SHRINK_PROBES, BLOOD_MIN_FUZZ_SECS, BLOOD_MIN_SHRINK_PROBES,
};
use hgb_core::autonomous_wasm_plugin_healer::scaffold_blood_wasm_plugin;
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

/// Structured JSON output payload for `hgb blood status --json`.
///
/// Flattens `BloodToolchainStatus` so existing top-level fields remain
/// backwards-compatible while adding `compatibility`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct BloodStatusOutput {
    #[serde(flatten)]
    pub(crate) status: BloodToolchainStatus,
    pub(crate) compatibility: Option<BloodVersionCompatibility>,
}

/// Structured JSON output payload for `hgb blood new-plugin --json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct BloodNewPluginResult {
    pub(crate) name: String,
    pub(crate) directory: String,
    pub(crate) package_blood_path: String,
    pub(crate) main_blood_path: String,
}

/// Validates that `dir` is non-empty, contains no NUL bytes, and has no `..` traversal components.
pub(crate) fn validate_plugin_dir_path(path: &Path) -> Result<(), String> {
    validate_path_no_nul(path)?;
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "target directory '{}' rejected: parent-directory traversal ('..') is disallowed",
            path.display()
        ));
    }
    Ok(())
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
        BloodSubcommand::Lint { path, json } => execute_blood_lint(path, json),
        BloodSubcommand::Fuzz {
            path,
            secs,
            shrink_probes,
            json,
        } => execute_blood_fuzz(path, secs, shrink_probes, json),
        BloodSubcommand::Replay { path, token, json } => execute_blood_replay(path, &token, json),
        BloodSubcommand::Map { path, json } => execute_blood_map(path, json),
        BloodSubcommand::NewPlugin { name, dir, json } => {
            execute_blood_new_plugin(&name, dir.as_deref(), json)
        }
        BloodSubcommand::UpgradeCheck { json } => execute_blood_upgrade_check(json),
    }
}

/// Builds a backwards-compatible status payload enriched with version compatibility.
pub(crate) fn build_blood_status_output(status: BloodToolchainStatus) -> BloodStatusOutput {
    let compatibility = status
        .version
        .as_deref()
        .map(check_blood_version_compatibility);
    BloodStatusOutput {
        status,
        compatibility,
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

/// Runs `blood lint` with pre-flight NUL-byte validation.
pub(crate) fn run_blood_lint_with_toolchain(
    toolchain: &dyn BloodToolchain,
    path: &Path,
) -> Result<BloodCheckResult, String> {
    validate_path_no_nul(path)?;
    Ok(toolchain.lint(path))
}

/// Runs `blood test --fuzz` with pre-flight NUL-byte validation and bounded clamping.
pub(crate) fn run_blood_fuzz_with_toolchain(
    toolchain: &dyn BloodToolchain,
    path: &Path,
    secs: u32,
    shrink_probes: u32,
) -> Result<(u32, u32, BloodTestResult), String> {
    validate_path_no_nul(path)?;
    let clamped_secs = secs.clamp(BLOOD_MIN_FUZZ_SECS, BLOOD_MAX_FUZZ_SECS);
    let clamped_probes = shrink_probes.clamp(BLOOD_MIN_SHRINK_PROBES, BLOOD_MAX_SHRINK_PROBES);
    let result = toolchain.fuzz(path, clamped_secs, clamped_probes);
    Ok((clamped_secs, clamped_probes, result))
}

/// Runs `blood test --replay <token>` with NUL-byte and strict `bt1_` token validation.
pub(crate) fn run_blood_replay_with_toolchain(
    toolchain: &dyn BloodToolchain,
    path: &Path,
    token: &str,
) -> Result<BloodTestResult, String> {
    validate_path_no_nul(path)?;
    if !is_valid_replay_token(token) {
        return Err(format!(
            "rejected invalid replay token '{token}': expected ^bt1_[A-Za-z0-9_-]+$"
        ));
    }
    Ok(toolchain.replay(path, token))
}

/// Runs `blood map --sig --json` with pre-flight NUL-byte validation.
pub(crate) fn run_blood_map_with_toolchain(
    toolchain: &dyn BloodToolchain,
    path: &Path,
) -> Result<BloodSignatureMapResult, String> {
    validate_path_no_nul(path)?;
    Ok(toolchain.inspect_signatures(path))
}

/// Scaffolds a pure Blood `0.0.28` WASM plugin (`package.blood` + `main.blood`)
/// without overwriting any existing files or allowing path traversal/NUL bytes.
pub(crate) fn scaffold_new_blood_plugin_to_disk(
    name: &str,
    dir: Option<&Path>,
) -> Result<BloodNewPluginResult, String> {
    let (package_blood, main_blood) =
        scaffold_blood_wasm_plugin(name, "0").map_err(|e| e.to_string())?;

    let target_dir = match dir {
        Some(custom) => {
            validate_plugin_dir_path(custom)?;
            custom.to_path_buf()
        }
        None => {
            let derived = PathBuf::from(name);
            validate_plugin_dir_path(&derived)?;
            derived
        }
    };

    let package_path = target_dir.join("package.blood");
    let main_path = target_dir.join("main.blood");

    if fs::symlink_metadata(&package_path).is_ok() {
        return Err(format!(
            "refusing to overwrite existing file '{}'",
            package_path.display()
        ));
    }
    if fs::symlink_metadata(&main_path).is_ok() {
        return Err(format!(
            "refusing to overwrite existing file '{}'",
            main_path.display()
        ));
    }

    fs::create_dir_all(&target_dir)
        .map_err(|e| format!("failed to create directory '{}': {e}", target_dir.display()))?;

    let mut pkg_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&package_path)
        .map_err(|e| {
            format!(
                "refusing to overwrite or create '{}': {e}",
                package_path.display()
            )
        })?;
    if let Err(e) = pkg_file.write_all(package_blood.as_bytes()) {
        let _ = fs::remove_file(&package_path);
        return Err(format!("failed to write '{}': {e}", package_path.display()));
    }

    let mut main_file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&main_path)
    {
        Ok(f) => f,
        Err(e) => {
            let _ = fs::remove_file(&package_path);
            return Err(format!(
                "refusing to overwrite or create '{}': {e}",
                main_path.display()
            ));
        }
    };
    if let Err(e) = main_file.write_all(main_blood.as_bytes()) {
        let _ = fs::remove_file(&main_path);
        let _ = fs::remove_file(&package_path);
        return Err(format!("failed to write '{}': {e}", main_path.display()));
    }

    Ok(BloodNewPluginResult {
        name: name.to_string(),
        directory: target_dir.display().to_string(),
        package_blood_path: package_path.display().to_string(),
        main_blood_path: main_path.display().to_string(),
    })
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
    let output = build_blood_status_output(status);
    if json {
        println!("{}", serde_json::to_string_pretty(&output)?);
        return Ok(());
    }

    println!("{}", "🩸 Blood Toolchain Status".cyan().bold());
    if output.status.available {
        println!("  • Status:   {}", "AVAILABLE".green().bold());
    } else {
        println!("  • Status:   {} (optional)", "NOT INSTALLED".yellow().bold());
    }
    if let Some(ref version) = output.status.version {
        println!("  • Version:  {version}");
    }
    if let Some(ref compat) = output.compatibility {
        println!("  • Compat:   {}", format_compatibility(compat));
    }
    if let Some(ref binary) = output.status.binary_path {
        println!("  • Binary:   {binary}");
    }
    println!("  • Message:  {}", output.status.message);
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
        print_test_result("🩸 Blood Property Tests", &path, &result, None);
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

/// `hgb blood lint <path> [--json]`.
pub(crate) fn execute_blood_lint(
    path: PathBuf,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let result = run_blood_lint_with_toolchain(&CliBloodToolchain::default(), &path)
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!("{}", "🩸 Blood Lint".cyan().bold());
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
            println!("  • Warning:  lint output truncated at bounded capture limit");
        }
        if !result.diagnostics.is_empty() {
            println!("  • Findings ({}):", result.diagnostics.len());
            for diag in &result.diagnostics {
                print_diagnostic(diag);
            }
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
            "blood lint failed for '{}' ({} finding(s))",
            path.display(),
            result.diagnostics.len()
        )
        .into());
    }
    Ok(())
}

/// `hgb blood fuzz <path> [--secs 3] [--shrink-probes 50] [--json]`.
pub(crate) fn execute_blood_fuzz(
    path: PathBuf,
    secs: u32,
    shrink_probes: u32,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let (clamped_secs, clamped_probes, result) =
        run_blood_fuzz_with_toolchain(&CliBloodToolchain::default(), &path, secs, shrink_probes)
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        let cfg = format!("secs={clamped_secs}, shrink_probes={clamped_probes}");
        print_test_result("🩸 Blood Property Fuzz", &path, &result, Some(&cfg));
    }

    if !result.available {
        return Ok(());
    }
    if !result.ok || result.failed > 0 {
        return Err(format!(
            "blood fuzz failed for '{}' (passed={}, failed={})",
            path.display(),
            result.passed,
            result.failed
        )
        .into());
    }
    Ok(())
}

/// `hgb blood replay <path> --token <TOKEN> [--json]`.
pub(crate) fn execute_blood_replay(
    path: PathBuf,
    token: &str,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let result = run_blood_replay_with_toolchain(&CliBloodToolchain::default(), &path, token)
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        let cfg = format!("token={token}");
        print_test_result("🩸 Blood Replay", &path, &result, Some(&cfg));
    }

    if !result.available {
        return Ok(());
    }
    if !result.ok || result.failed > 0 {
        return Err(format!(
            "blood replay failed for '{}' with token '{}' (passed={}, failed={})",
            path.display(),
            token,
            result.passed,
            result.failed
        )
        .into());
    }
    Ok(())
}

/// `hgb blood map <path> [--json]`.
pub(crate) fn execute_blood_map(
    path: PathBuf,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let result = run_blood_map_with_toolchain(&CliBloodToolchain::default(), &path)
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!("{}", "🩸 Blood Signature & Effect Map".cyan().bold());
        println!("  • Target:   {}", path.display());
        if !result.available {
            println!(
                "  • Toolchain: {} — `blood` is optional and not installed on this host.",
                "UNAVAILABLE".yellow().bold()
            );
        } else if result.ok {
            println!(
                "  • Outcome:  {} ({} sig(s), {} ms)",
                "OK".green().bold(),
                result.signatures.len(),
                result.duration_ms
            );
        } else {
            println!(
                "  • Outcome:  {} ({} ms)",
                "FAILED".red().bold(),
                result.duration_ms
            );
        }
        if let Some(ref err) = result.error {
            println!("  • Error:    {}", err.red());
        }
        if !result.combined_effects.is_empty() {
            let effs: Vec<String> = result
                .combined_effects
                .iter()
                .map(BloodEffect::canonical_name)
                .collect();
            println!("  • Combined Effects: [{}]", effs.join(", "));
        }
        for sig in &result.signatures {
            let effs: Vec<String> = sig
                .extracted_effects
                .iter()
                .map(BloodEffect::canonical_name)
                .collect();
            println!("    - {} [{}]", sig.name.bold(), effs.join(", "));
            println!("      {}", sig.sig);
        }
    }

    if !result.available {
        return Ok(());
    }
    if !result.ok {
        return Err(format!(
            "blood map failed for '{}': {}",
            path.display(),
            result.error.as_deref().unwrap_or("unknown error")
        )
        .into());
    }
    Ok(())
}

/// `hgb blood new-plugin <name> [--dir <path>] [--json]`.
pub(crate) fn execute_blood_new_plugin(
    name: &str,
    dir: Option<&Path>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let created = scaffold_new_blood_plugin_to_disk(name, dir)
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

    if json {
        println!("{}", serde_json::to_string_pretty(&created)?);
    } else {
        println!("{}", "🩸 Scaffolded Blood WASM Plugin".cyan().bold());
        println!("  • Name:      {}", created.name);
        println!("  • Directory: {}", created.directory);
        println!("  • Created:   {}", created.package_blood_path);
        println!("  • Created:   {}", created.main_blood_path);
    }
    Ok(())
}

/// `hgb blood upgrade-check [--json]`.
pub(crate) fn execute_blood_upgrade_check(json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let result = CliBloodToolchain::default().upgrade_check();
    print_upgrade_check(&result, json)
}

fn print_upgrade_check(
    result: &BloodUpgradeCheckResult,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if json {
        println!("{}", serde_json::to_string_pretty(result)?);
        return Ok(());
    }

    println!("{}", "🩸 Blood Toolchain Upgrade Check".cyan().bold());
    println!(
        "  • Available: {}",
        if result.status.available {
            "YES".green().bold()
        } else {
            "NO".yellow().bold()
        }
    );
    if let Some(ref v) = result.status.version {
        println!("  • Version:   {v}");
    }
    println!(
        "  • Compat:    {}",
        format_compatibility(&result.compatibility)
    );
    println!(
        "  • Rewrite:   {}",
        if result.rewrite_available {
            "available"
        } else {
            "unavailable"
        }
    );
    if let Some(ref list) = result.toolchain_list_output {
        println!("  • Toolchains:\n{list}");
    }
    println!("  • Message:   {}", result.message);
    Ok(())
}

fn format_compatibility(compat: &BloodVersionCompatibility) -> String {
    match compat {
        BloodVersionCompatibility::Compatible => "compatible".to_string(),
        BloodVersionCompatibility::OlderUnsupported { found, minimum } => {
            format!("older_unsupported (found={found}, minimum={minimum})")
        }
        BloodVersionCompatibility::NewerUntested { found, tested } => {
            format!("newer_untested (found={found}, tested={tested})")
        }
        BloodVersionCompatibility::Unknown => "unknown".to_string(),
    }
}

fn print_test_result(title: &str, path: &Path, result: &BloodTestResult, extra: Option<&str>) {
    println!("{}", title.cyan().bold());
    println!("  • Target:   {}", path.display());
    if let Some(info) = extra {
        println!("  • Config:   {info}");
    }
    if !result.available {
        println!(
            "  • Toolchain: {} — `blood` is optional and not installed on this host.",
            "UNAVAILABLE".yellow().bold()
        );
        return;
    }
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
            if let Some(ref token) = ce.replay_token {
                println!("      replay_token:    {token}");
            }
        }
    }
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

/// `hgb verify --contracts [--sarif <out.sarif>] [--json]`.
pub(crate) fn execute_verify_contracts(
    json: bool,
    sarif: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let suite = run_verify_contracts_report(&cwd);

    if let Some(ref sarif_path) = sarif {
        let sarif_log = export_contracts_to_sarif(&suite);
        let sarif_json = serde_json::to_string_pretty(&sarif_log)?;
        crate::commands::v2_next_wave::write_bytes_atomic_no_symlink(
            sarif_path,
            sarif_json.as_bytes(),
        )
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    }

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
        if let Some(ref sarif_path) = sarif {
            println!("  • SARIF Export:    {}", sarif_path.display());
        }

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
    fn test_cli_parse_new_blood_subcommands() {
        let lint = parse_cli(&["hgb", "blood", "lint", "pkg", "--json"]);
        assert!(matches!(
            lint.command,
            Some(Commands::Blood {
                action: BloodSubcommand::Lint { ref path, json: true }
            }) if path == Path::new("pkg")
        ));

        let fuzz_default = parse_cli(&["hgb", "blood", "fuzz", "pkg"]);
        assert!(matches!(
            fuzz_default.command,
            Some(Commands::Blood {
                action: BloodSubcommand::Fuzz {
                    ref path,
                    secs: 3,
                    shrink_probes: 50,
                    json: false,
                }
            }) if path == Path::new("pkg")
        ));

        let fuzz_custom = parse_cli(&[
            "hgb",
            "blood",
            "fuzz",
            "pkg",
            "--secs",
            "9",
            "--shrink-probes",
            "500",
            "--json",
        ]);
        assert!(matches!(
            fuzz_custom.command,
            Some(Commands::Blood {
                action: BloodSubcommand::Fuzz {
                    ref path,
                    secs: 9,
                    shrink_probes: 500,
                    json: true,
                }
            }) if path == Path::new("pkg")
        ));

        let replay = parse_cli(&[
            "hgb",
            "blood",
            "replay",
            "pkg",
            "--token",
            "bt1_seed-42_ok",
            "--json",
        ]);
        assert!(matches!(
            replay.command,
            Some(Commands::Blood {
                action: BloodSubcommand::Replay {
                    ref path,
                    ref token,
                    json: true,
                }
            }) if path == Path::new("pkg") && token == "bt1_seed-42_ok"
        ));

        let map = parse_cli(&["hgb", "blood", "map", "pkg", "--json"]);
        assert!(matches!(
            map.command,
            Some(Commands::Blood {
                action: BloodSubcommand::Map { ref path, json: true }
            }) if path == Path::new("pkg")
        ));

        let new_plugin = parse_cli(&[
            "hgb",
            "blood",
            "new-plugin",
            "fast-hash",
            "--dir",
            "plugins/fast-hash",
            "--json",
        ]);
        assert!(matches!(
            new_plugin.command,
            Some(Commands::Blood {
                action: BloodSubcommand::NewPlugin {
                    ref name,
                    dir: Some(ref d),
                    json: true,
                }
            }) if name == "fast-hash" && d == Path::new("plugins/fast-hash")
        ));

        let upgrade = parse_cli(&["hgb", "blood", "upgrade-check", "--json"]);
        assert!(matches!(
            upgrade.command,
            Some(Commands::Blood {
                action: BloodSubcommand::UpgradeCheck { json: true }
            })
        ));
    }

    #[test]
    fn test_blood_status_output_backwards_compatible_json() {
        let mock = MockBloodToolchain::passing();
        let status = run_blood_status_with_toolchain(&mock);
        let out = build_blood_status_output(status);
        assert_eq!(out.compatibility, Some(BloodVersionCompatibility::Compatible));

        let json_val = serde_json::to_value(&out).expect("serialize status output");
        assert_eq!(json_val.get("available").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            json_val.get("version").and_then(|v| v.as_str()),
            Some("blood 0.0.28-mock")
        );
        assert!(json_val.get("binary_path").is_some());
        assert!(json_val.get("message").is_some());
        assert_eq!(
            json_val.get("compatibility").and_then(|v| v.as_str()),
            Some("compatible")
        );

        let missing_out =
            build_blood_status_output(run_blood_status_with_toolchain(&MockBloodToolchain::missing_binary()));
        assert!(missing_out.compatibility.is_none());
    }

    #[test]
    fn test_run_blood_lint_fuzz_replay_map_with_mock_toolchain() {
        let target = Path::new("plugin.blood");

        let lint_fail = BloodCheckResult {
            ok: false,
            available: true,
            diagnostics: vec![BloodDiagnostic {
                file: Some("plugin.blood".to_string()),
                line: Some(4),
                column: Some(1),
                severity: BloodDiagnosticSeverity::Error,
                message: "unused capability".to_string(),
                effect_error: None,
            }],
            effect_report: None,
            duration_ms: 3,
            raw_output_truncated: false,
        };
        let fuzz_fail = BloodTestResult {
            ok: false,
            available: true,
            passed: 10,
            failed: 1,
            counterexamples: vec![hgb_compiler::ShrunkCounterexample {
                test_name: "prop_id".to_string(),
                property: "monotonic".to_string(),
                minimal_input: "0".to_string(),
                failure_message: "assertion failed".to_string(),
                shrink_steps: 5,
                replay_token: Some("bt1_abc123_ok".to_string()),
            }],
            duration_ms: 12,
            raw_output_truncated: false,
        };
        let replay_ok = BloodTestResult {
            ok: true,
            available: true,
            passed: 1,
            failed: 0,
            counterexamples: Vec::new(),
            duration_ms: 2,
            raw_output_truncated: false,
        };
        let sig_map = hgb_compiler::parse_blood_map_json(
            r#"{"sigs":[{"name":"blood_sample.main","file":"main.blood","kind":"fn","sig":"pub fn blood_sample.main() needs { std.sys.Stdio } fails { std.sys.IoError }"}]}"#,
        );

        let mock = MockBloodToolchain::passing()
            .with_lint_result(lint_fail)
            .with_fuzz_result(fuzz_fail)
            .with_replay_result(replay_ok)
            .with_signature_map_result(sig_map);

        // Lint
        let lint_res = run_blood_lint_with_toolchain(&mock, target).expect("lint ok");
        assert!(lint_res.available);
        assert!(!lint_res.ok);
        assert_eq!(lint_res.diagnostics.len(), 1);
        assert!(run_blood_lint_with_toolchain(&mock, Path::new("bad\0.blood")).is_err());

        // Fuzz clamps secs to 1..=5 and shrink_probes to 1..=200
        let (secs_hi, probes_hi, fuzz_res) =
            run_blood_fuzz_with_toolchain(&mock, target, 99, 999).expect("fuzz high clamp");
        assert_eq!(secs_hi, 5);
        assert_eq!(probes_hi, 200);
        assert_eq!(fuzz_res.failed, 1);

        let (secs_lo, probes_lo, _) =
            run_blood_fuzz_with_toolchain(&mock, target, 0, 0).expect("fuzz low clamp");
        assert_eq!(secs_lo, 1);
        assert_eq!(probes_lo, 1);

        // Replay accepts valid bt1_ tokens and blocks injection
        let rep_res =
            run_blood_replay_with_toolchain(&mock, target, "bt1_abc123_ok").expect("valid token");
        assert!(rep_res.ok);
        assert_eq!(rep_res.passed, 1);
        assert!(run_blood_replay_with_toolchain(&mock, target, "bt1_bad; rm -rf /").is_err());
        assert!(run_blood_replay_with_toolchain(&mock, target, "bt2_wrong_prefix").is_err());
        assert!(run_blood_replay_with_toolchain(&mock, target, "--engine").is_err());
        assert!(run_blood_replay_with_toolchain(&mock, target, "bt1_cmd$(whoami)").is_err());

        // Map
        let map_res = run_blood_map_with_toolchain(&mock, target).expect("map ok");
        assert!(map_res.ok);
        assert_eq!(map_res.signatures.len(), 1);
        assert!(map_res.combined_effects.contains(&BloodEffect::Io));
        assert!(run_blood_map_with_toolchain(&mock, Path::new("bad\0.blood")).is_err());

        // Upgrade-check renders cleanly against missing binary (optional toolchain)
        let upgrade_res = CliBloodToolchain::new("definitely-missing-blood-bin-xyz-999")
            .upgrade_check();
        assert!(!upgrade_res.status.available);
        assert_eq!(upgrade_res.compatibility, BloodVersionCompatibility::Unknown);
        assert!(print_upgrade_check(&upgrade_res, false).is_ok());
        assert!(print_upgrade_check(&upgrade_res, true).is_ok());
    }

    #[test]
    fn test_scaffold_new_blood_plugin_writes_and_guards_overwrite_and_traversal() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let plugin_dir = dir.path().join("my-plugin");

        let created = scaffold_new_blood_plugin_to_disk("my-plugin", Some(&plugin_dir))
            .expect("scaffold plugin");
        assert_eq!(created.name, "my-plugin");
        let pkg_text = fs::read_to_string(plugin_dir.join("package.blood"))
            .expect("read package.blood");
        let main_text = fs::read_to_string(plugin_dir.join("main.blood"))
            .expect("read main.blood");
        assert!(pkg_text.contains("name: \"my-plugin\""));
        assert!(pkg_text.contains("entry: \"my_plugin.main\""));
        assert!(main_text.contains("namespace my_plugin"));
        assert!(main_text.contains("@export(\"run\")"));

        // Refuse to overwrite existing files
        assert!(scaffold_new_blood_plugin_to_disk("my-plugin", Some(&plugin_dir)).is_err());

        // Reject traversal in plugin name and in --dir
        assert!(scaffold_new_blood_plugin_to_disk("../escape", Some(&dir.path().join("a"))).is_err());
        assert!(scaffold_new_blood_plugin_to_disk("ok_name", Some(Path::new("../escape"))).is_err());
        assert!(scaffold_new_blood_plugin_to_disk("ok\0name", Some(&dir.path().join("b"))).is_err());
        assert!(scaffold_new_blood_plugin_to_disk("ok_name", Some(Path::new("dir\0bad"))).is_err());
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
