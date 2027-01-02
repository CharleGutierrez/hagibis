//! Turnkey Hagibis v3.0 Operator CLI (`hgb opencode`, `hgb verify --pcc`, `hgb v3 doctor`).
//!
//! ## Security Invariants
//! - Zero `unsafe`, zero `.unwrap()` / `.expect()` in production paths.
//! - Atomic `0600` (`O_NOFOLLOW` + temp file + `rename`) config writes for `opencode.jsonc`.
//! - Loopback-only (`127.0.0.1`) HTTP requests carrying `Authorization: Bearer <token>`.
//! - Bounded `<= 16 MiB` `.hgbpcc` bundle reads and fail-closed offline Ed25519 verification.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use colored::Colorize;
use hgb_compiler::{ProofCarryingPatchBundle, ProofCarryingPatchVerifier};
use hgb_daemon::laptop_aware_scheduler::{HardwareProbe, LinuxSysfsHardwareProbe};
use serde_json::{json, Value};

use crate::cli_types::{OpencodeSubcommand, V3Subcommand};

const MAX_PCC_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EXEC_ARTIFACT_BYTES: u64 = 4 * 1024 * 1024;

pub(crate) async fn execute_opencode_subcommand(
    action: OpencodeSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        OpencodeSubcommand::Init {
            config,
            port,
            dry_run,
            json,
        } => handle_opencode_init(config, port, dry_run, json).await,
        OpencodeSubcommand::Status { port, json } => handle_opencode_status(port, json).await,
        OpencodeSubcommand::Exec {
            file,
            entrypoint,
            auto_repair,
            port,
            json,
        } => handle_opencode_exec(file, entrypoint, auto_repair, port, json).await,
        OpencodeSubcommand::Cancel {
            idempotency_key,
            port,
            json,
        } => handle_opencode_cancel(idempotency_key, port, json).await,
    }
}

pub(crate) async fn execute_v3_subcommand(
    action: V3Subcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        V3Subcommand::Doctor { json } => handle_v3_doctor(json).await,
    }
}

fn default_opencode_config_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home)
        .join(".config")
        .join("opencode")
        .join("opencode.jsonc")
}

/// Strip `//` line comments and `/* ... */` block comments outside JSON string literals
/// so existing `opencode.jsonc` files can be parsed and preserved cleanly.
pub(crate) fn strip_jsonc_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escape = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            out.push(b);
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push(b);
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push(b'\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing to overwrite symlink '{}'", path.display()).into());
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("Config path '{}' has no parent directory", path.display()))?;
    let tmp_path = parent.join(format!(".hgb-opencode-{}.tmp", uuid::Uuid::new_v4().simple()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp_path)?;
    if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    Ok(())
}

pub(crate) fn merge_opencode_config_json(
    existing_raw: Option<&str>,
    port: u16,
    token: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut root = if let Some(raw) = existing_raw {
        let stripped = strip_jsonc_comments(raw);
        if stripped.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str::<Value>(&stripped)
                .map_err(|e| format!("Failed parsing existing opencode.jsonc: {e}"))?
        }
    } else {
        json!({})
    };

    let obj = root
        .as_object_mut()
        .ok_or("Existing opencode.jsonc top-level value must be a JSON object")?;
    let mcp = obj
        .entry("mcp".to_string())
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("Existing opencode.jsonc 'mcp' field must be a JSON object")?;

    mcp.insert(
        "hagibis".to_string(),
        json!({
            "type": "local",
            "command": ["hgb", "mcp", "serve"],
            "enabled": true
        }),
    );
    mcp.insert(
        "hagibis-sse".to_string(),
        json!({
            "type": "remote",
            "url": format!("http://127.0.0.1:{}/mcp", port),
            "enabled": true,
            "headers": {
                "Authorization": format!("Bearer {}", token)
            }
        }),
    );
    Ok(root)
}

fn build_loopback_client(timeout_secs: u64) -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

async fn handle_opencode_init(
    config_override: Option<PathBuf>,
    port: u16,
    dry_run: bool,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if port == 0 {
        return Err("port must be in 1..=65535".into());
    }
    let cfg_path = config_override.unwrap_or_else(default_opencode_config_path);
    let token = hgb_daemon::mcp_sse_server::get_or_create_auth_token()
        .map_err(|e| format!("Failed loading/creating MCP auth token: {e}"))?;

    let existing = if cfg_path.exists() {
        Some(fs::read_to_string(&cfg_path)?)
    } else {
        None
    };
    let merged = merge_opencode_config_json(existing.as_deref(), port, &token)?;
    let rendered = serde_json::to_string_pretty(&merged)?;

    if !dry_run {
        write_atomic_0600(&cfg_path, format!("{rendered}\n").as_bytes())?;
    }

    // Best-effort live handshake probe against /status (never fails init if daemon stopped)
    let daemon_online = match build_loopback_client(2) {
        Ok(client) => client
            .get(format!("http://127.0.0.1:{port}/status"))
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false),
        Err(_) => false,
    };

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "configPath": cfg_path.display().to_string(),
                "mode": "0600",
                "dryRun": dry_run,
                "mcpUrl": format!("http://127.0.0.1:{port}/mcp"),
                "daemonOnline": daemon_online,
            }))?
        );
    } else {
        println!(
            "{} OpenCode config {} at {} (mode 0600, mcp=http://127.0.0.1:{}/mcp, daemon_online={})",
            "✓".green().bold(),
            if dry_run { "previewed" } else { "updated" },
            cfg_path.display(),
            port,
            daemon_online
        );
    }
    Ok(())
}

async fn handle_opencode_status(port: u16, json_out: bool) -> Result<(), Box<dyn std::error::Error>> {
    let token = hgb_daemon::mcp_sse_server::get_or_create_auth_token()?;
    let client = build_loopback_client(5)?;
    let resp = client
        .get(format!("http://127.0.0.1:{port}/v1/opencode/status"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await?;
    let status = resp.status();
    let body = resp.text().await?;
    if !status.is_success() {
        return Err(format!("Opencode status HTTP {status}: {body}").into());
    }
    if json_out {
        println!("{body}");
    } else {
        let parsed: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!({ "raw": body }));
        println!("{}", serde_json::to_string_pretty(&parsed)?);
    }
    Ok(())
}

async fn handle_opencode_exec(
    file: PathBuf,
    entrypoint: String,
    auto_repair: bool,
    port: u16,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let meta = fs::symlink_metadata(&file)?;
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing symlink artifact '{}'", file.display()).into());
    }
    if meta.len() > MAX_EXEC_ARTIFACT_BYTES {
        return Err(format!("Artifact exceeds {} byte limit", MAX_EXEC_ARTIFACT_BYTES).into());
    }
    let bytes = fs::read(&file)?;
    let ext = file
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let target = match ext.as_str() {
        "blood" => "blood_wasm",
        "py" | "sh" => "landlock_ram_cow",
        _ => "wasm_wit",
    };
    let rel_name = file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact.wat")
        .to_string();
    let ws = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let project_id = blake3::hash(ws.to_string_lossy().as_bytes())
        .to_hex()
        .to_string();
    let blake3_hex = blake3::hash(&bytes).to_hex().to_string();
    let is_binary_wasm = ext == "wasm" || bytes.starts_with(b"\0asm");

    let artifact = if is_binary_wasm {
        use base64::Engine;
        json!({
            "relativePath": rel_name,
            "blake3Hex": blake3_hex,
            "wasmBase64": base64::engine::general_purpose::STANDARD.encode(&bytes),
        })
    } else {
        json!({
            "relativePath": rel_name,
            "blake3Hex": blake3_hex,
            "contentUtf8": String::from_utf8_lossy(&bytes),
        })
    };

    let idem_key = format!("cli-{}", uuid::Uuid::new_v4());
    let payload = json!({
        "schemaVersion": "hgb.opencode.v1",
        "idempotencyKey": idem_key,
        "sessionId": "hgb-cli",
        "turnId": "turn-1",
        "workspace": {
            "root": ws.display().to_string(),
            "projectId": &project_id[..16],
        },
        "target": target,
        "entrypoint": entrypoint,
        "artifacts": [artifact],
        "capabilities": { "allowedEffects": ["Pure"] },
        "limits": { "wallTimeoutMs": 5000, "wasmFuelQuota": 5000000 },
        "autoRepair": { "enabled": auto_repair, "maxAttempts": 3, "geminiModel": "gemini-2.5-flash" },
    });

    let token = hgb_daemon::mcp_sse_server::get_or_create_auth_token()?;
    let client = build_loopback_client(60)?;
    let resp = client
        .post(format!("http://127.0.0.1:{port}/v1/opencode/execute/stream"))
        .header("Authorization", format!("Bearer {token}"))
        .json(&payload)
        .send()
        .await?;
    let status = resp.status();
    let body = resp.text().await?;
    if !status.is_success() {
        return Err(format!("Opencode execute HTTP {status}: {body}").into());
    }
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "idempotencyKey": idem_key,
                "status": status.as_u16(),
                "sseBody": body,
            }))?
        );
    } else {
        println!("idempotencyKey={idem_key}\n{body}");
    }
    Ok(())
}

async fn handle_opencode_cancel(
    idempotency_key: String,
    port: u16,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if idempotency_key.is_empty()
        || idempotency_key.len() > 256
        || !idempotency_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b':')
        || idempotency_key.contains("..")
    {
        return Err("Invalid idempotency_key: only [A-Za-z0-9-_.:] without '..' allowed".into());
    }
    let token = hgb_daemon::mcp_sse_server::get_or_create_auth_token()?;
    let client = build_loopback_client(5)?;
    let resp = client
        .delete(format!(
            "http://127.0.0.1:{port}/v1/opencode/execute/{idempotency_key}"
        ))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await?;
    let status = resp.status();
    let body = resp.text().await?;
    if json_out {
        println!("{body}");
    } else {
        println!("HTTP {status}: {body}");
    }
    if !status.is_success() {
        return Err(format!("Cancel failed (HTTP {status})").into());
    }
    Ok(())
}

/// Offline fail-closed verification for `.hgbpcc` Proof-Carrying Patch Bundles (`hgb verify --pcc`).
pub(crate) fn handle_verify_pcc(
    pcc_path: &Path,
    trusted_pubkey: Option<&str>,
    sarif_out: Option<&Path>,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let meta = fs::symlink_metadata(pcc_path)?;
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing symlink bundle '{}'", pcc_path.display()).into());
    }
    if meta.len() > MAX_PCC_BUNDLE_BYTES {
        return Err(format!("PCC bundle exceeds {} byte limit", MAX_PCC_BUNDLE_BYTES).into());
    }
    let mut raw = String::new();
    File::open(pcc_path)?
        .take(MAX_PCC_BUNDLE_BYTES)
        .read_to_string(&mut raw)?;
    let bundle: ProofCarryingPatchBundle = serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid PCC bundle JSON '{}': {e}", pcc_path.display()))?;

    let trusted_vec: Option<Vec<String>> = trusted_pubkey
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .map(|k| vec![k]);
    let report = ProofCarryingPatchVerifier::verify_bundle(&bundle, trusted_vec.as_deref())
        .map_err(|e| format!("PCC verification FAILED: {e}"))?;

    if let Some(out_path) = sarif_out {
        let sarif_json = serde_json::to_string_pretty(&bundle.sarif_log)?;
        write_atomic_0600(out_path, format!("{sarif_json}\n").as_bytes())?;
    }

    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} PCC bundle {} VERIFIED [{}] (files={}, audit_entries={}, signer={}..)",
            "✓".green().bold(),
            report.bundle_id,
            report.verification_level.badge(),
            report.file_count,
            report.audit_entry_count,
            &report.signer_pubkey_hex[..report.signer_pubkey_hex.len().min(12)]
        );
    }
    Ok(())
}

fn probe_bin_on_path(bin: &str) -> bool {
    Command::new("which")
        .arg(bin)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Live Hagibis v3.0 self-attestation (`hgb v3 doctor [--json]`).
pub(crate) async fn handle_v3_doctor(json_out: bool) -> Result<(), Box<dyn std::error::Error>> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let suite = crate::commands::blood_verify::run_verify_contracts_report(&cwd);
    let sock_path = hgb_core::posix_runtime::default_socket_path();
    let sock_mode = fs::symlink_metadata(&sock_path)
        .ok()
        .map(|m| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                format!("{:04o}", m.permissions().mode() & 0o777)
            }
            #[cfg(not(unix))]
            {
                "n/a".to_string()
            }
        });

    let mcp_status_ok = match build_loopback_client(2) {
        Ok(client) => client
            .get("http://127.0.0.1:8083/status")
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false),
        Err(_) => false,
    };
    let ollama_ok = match build_loopback_client(1) {
        Ok(client) => client
            .get("http://127.0.0.1:11434/api/tags")
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false),
        Err(_) => false,
    };

    let hw = LinuxSysfsHardwareProbe.snapshot();
    let rss_mb = hgb_daemon::get_memory_rss_mb();
    let report = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "securityKernels": {
            "overallPassed": suite.overall_passed,
            "proverDetected": suite.prover_detected,
            "kernels": suite.kernels.iter().map(|k| json!({
                "target": k.spec.target,
                "badge": k.level.badge(),
                "checksPassed": k.checks_passed,
                "checksFailed": k.checks_failed,
                "adversarialRejections": k.adversarial_rejections,
            })).collect::<Vec<_>>(),
        },
        "daemon": {
            "udsSocketPath": sock_path.display().to_string(),
            "udsMode": sock_mode,
            "mcpLoopback8083Online": mcp_status_ok,
            "rssMb": rss_mb,
        },
        "toolchains": {
            "blood": probe_bin_on_path("blood"),
            "bloodBrowser": probe_bin_on_path("blood-browser"),
            "firecracker": probe_bin_on_path("firecracker"),
            "cargoKani": probe_bin_on_path("cargo-kani"),
            "opencode": probe_bin_on_path("opencode"),
            "ollamaOnline": ollama_ok,
            "geminiAuth": hgb_core::GeminiProvider::credential_status(),
        },
        "laptopScheduler": {
            "onAcPower": hw.on_ac_power,
            "batteryPct": hw.battery_pct,
            "cpuTempC": hw.cpu_temp_c,
        }
    });

    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} Hagibis v{} Sovereign Microkernel Doctor",
            "▲".cyan().bold(),
            env!("CARGO_PKG_VERSION")
        );
        println!(
            "  Security Kernels : {} ({}/{} passed)",
            if suite.overall_passed { "PASS".green().bold() } else { "FAIL".red().bold() },
            suite.kernels.iter().filter(|k| k.checks_failed == 0 && k.level.is_passing()).count(),
            suite.kernels.len()
        );
        println!(
            "  Daemon UDS       : {} (mode={})",
            sock_path.display(),
            sock_mode.as_deref().unwrap_or("absent")
        );
        println!("  MCP :8083 Online : {}", mcp_status_ok);
        println!("  Process RSS      : {:.1} MiB", rss_mb);
        println!("  Gemini Auth      : {}", hgb_core::GeminiProvider::credential_status());
    }

    if !suite.overall_passed {
        return Err("One or more v3 security kernel self-attestation checks failed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use ed25519_dalek::SigningKey;
    use hgb_compiler::{
        compute_pcc_audit_entry_hash, export_contracts_to_sarif, PccAuditEntry, PccCapabilityDelta,
        PccFileDelta, SecurityKernelVerificationSuite, VerificationLevel,
    };
    use hgb_wasm_kernel::blood_effects::BloodEffect;

    #[test]
    fn test_opencode_init_preserves_jsonc_keys_and_sets_0600() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("opencode.jsonc");
        let existing = r#"{
  // User comment
  "theme": "dark",
  /* Multi-line comment */
  "mcp": {
    "other-server": { "type": "local", "command": ["echo", "hi"] }
  }
}"#;
        let merged = merge_opencode_config_json(Some(existing), 8083, "tok_abc123").unwrap();
        assert_eq!(merged["theme"], "dark");
        assert!(merged["mcp"]["other-server"].is_object());
        assert_eq!(merged["mcp"]["hagibis-sse"]["url"], "http://127.0.0.1:8083/mcp");
        assert_eq!(
            merged["mcp"]["hagibis-sse"]["headers"]["Authorization"],
            "Bearer tok_abc123"
        );

        let rendered = serde_json::to_string_pretty(&merged).unwrap();
        write_atomic_0600(&cfg, rendered.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn test_verify_pcc_accepts_valid_and_rejects_tampered_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let bundle_path = dir.path().join("patch.hgbpcc");
        let sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let anchor = "0".repeat(64);
        let h = compute_pcc_audit_entry_hash(1, 1000, "tx-1", "ALLOW", "ok", &anchor);
        let suite = SecurityKernelVerificationSuite {
            prover_detected: None,
            overall_passed: true,
            kernels: Vec::new(),
            generated_at_ms: 1000,
        };
        let bundle = ProofCarryingPatchBundle {
            schema_version: hgb_compiler::PCC_SCHEMA_VERSION_V3.to_string(),
            bundle_id: "cli-test-bundle".to_string(),
            created_at_ms: 1000,
            pre_merkle_root_blake3: String::new(),
            post_merkle_root_blake3: String::new(),
            file_deltas: vec![PccFileDelta {
                repo_id: "core".to_string(),
                relative_path: "src/lib.rs".to_string(),
                pre_blake3: Some(blake3::hash(b"old").to_hex().to_string()),
                post_blake3: Some(blake3::hash(b"new").to_hex().to_string()),
                unified_diff: "-old\n+new\n".to_string(),
            }],
            capability_delta: PccCapabilityDelta {
                baseline_effects: vec![BloodEffect::Pure],
                post_effects: vec![BloodEffect::Pure],
                wit_interfaces: Vec::new(),
                privilege_escalated: false,
            },
            verification_level: VerificationLevel::PropertyTested { cases_run: 4 },
            contract_reports: Vec::new(),
            persisted_replay_tokens: Vec::new(),
            sarif_log: export_contracts_to_sarif(&suite),
            sbom_attestations: Vec::new(),
            audit_anchor_prev_hash: anchor.clone(),
            audit_entries: vec![PccAuditEntry {
                seq: 1,
                timestamp_ms: 1000,
                action_id: "tx-1".to_string(),
                decision: "ALLOW".to_string(),
                reason: "ok".to_string(),
                prev_hash: anchor,
                entry_hash: h,
            }],
            sandbox_audit_digest_blake3: None,
            signer_pubkey_hex: String::new(),
            ed25519_signature_hex: String::new(),
        }
        .sign_and_seal(&sk)
        .unwrap();

        fs::write(&bundle_path, serde_json::to_string_pretty(&bundle).unwrap()).unwrap();
        let sarif_out = dir.path().join("out.sarif");
        assert!(handle_verify_pcc(&bundle_path, None, Some(&sarif_out), true).is_ok());
        assert!(sarif_out.exists());

        // Tamper 1 character in unified_diff -> must fail closed!
        let mut tampered = bundle;
        tampered.file_deltas[0].unified_diff = "-old\n+evil\n".to_string();
        fs::write(&bundle_path, serde_json::to_string_pretty(&tampered).unwrap()).unwrap();
        assert!(handle_verify_pcc(&bundle_path, None, None, true).is_err());
    }

    #[test]
    fn test_cli_parses_v3_operator_commands_on_large_stack() {
        let handle = std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                let c1 = crate::Cli::try_parse_from(["hgb", "opencode", "init", "--dry-run", "--json"]);
                assert!(c1.is_ok(), "opencode init parse failed: {:?}", c1.err());
                let c2 = crate::Cli::try_parse_from([
                    "hgb", "verify", "--pcc", "bundle.hgbpcc", "--sarif", "out.sarif", "--json",
                ]);
                assert!(c2.is_ok(), "verify --pcc parse failed: {:?}", c2.err());
                let c3 = crate::Cli::try_parse_from(["hgb", "v3", "doctor", "--json"]);
                assert!(c3.is_ok(), "v3 doctor parse failed: {:?}", c3.err());
                let c4 = crate::Cli::try_parse_from(["hgb", "doctor", "--v3", "--json"]);
                assert!(c4.is_ok(), "doctor --v3 parse failed: {:?}", c4.err());
            })
            .unwrap();
        handle.join().unwrap();
    }
}
