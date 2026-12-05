//! # Pillar 3 / II.B: MicroVM Immutable Cryptographic Snapshots & 3-Second Canary Rollbacks
//!
//! Provides `MicrovmCanaryRollbackController`:
//! - Content-addressed immutable snapshot sealing under
//!   `${CANARY_STORE_DIR:-${RAM_JAIL_BASE}/canary_snapshots}/objects/<sha256>/`
//!   using canonical SHA-256 digests over `(kernel, rootfs)` bundles.
//! - Atomic active `kernel` / `rootfs` symlink switching (`ln -sfn` + `mv -T`)
//!   with `last_healthy.sha256` tracking and append-only `canary_audit.jsonl`.
//! - Live WebAssembly kernel verification via `wasmtime` (`Module::new` + fuel-metered
//!   trap detection) and orchestration of `scripts/microvm-orchestrator.sh`
//!   (`canary-init`, `canary-deploy`, `canary-verify`, `canary-rollback`, `canary-status`)
//!   enforcing immediate rollback within the 3-second boot window on kernel panic.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use wasmtime::{Config, Engine, Linker, Module, Store, Val};

use crate::error::{HgbError, Result};

pub const DEFAULT_CANARY_BOOT_WINDOW_SECS: u64 = 3;

/// Canonical SHA-256 digest summary for a `(kernel, rootfs)` MicroVM snapshot bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryBundleDigest {
    pub bundle_sha256: String,
    pub kernel_sha256: String,
    pub rootfs_sha256: String,
    pub kernel_bytes: u64,
    pub rootfs_bytes: u64,
}

/// Immutable snapshot manifest stored in `objects/<bundle_sha256>/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanarySnapshotManifest {
    pub bundle_sha256: String,
    pub kernel_sha256: String,
    pub rootfs_sha256: String,
    pub kernel_bytes: u64,
    pub rootfs_bytes: u64,
    pub boot_cmd: Option<String>,
    pub created_at: String,
}

/// Configuration for `MicrovmCanaryRollbackController`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryRollbackConfig {
    pub store_dir: PathBuf,
    pub ram_jail_base: PathBuf,
    pub orchestrator_script: PathBuf,
    pub boot_window_secs: u64,
}

impl CanaryRollbackConfig {
    /// Creates an isolated configuration rooted at `store_dir`.
    pub fn with_store_dir(store_dir: impl Into<PathBuf>) -> Self {
        let store = store_dir.into();
        let ram_jail_base = store
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("hgb_fc_jails"));

        Self {
            store_dir: store,
            ram_jail_base,
            orchestrator_script: default_orchestrator_script_path(),
            boot_window_secs: DEFAULT_CANARY_BOOT_WINDOW_SECS,
        }
    }
}

impl Default for CanaryRollbackConfig {
    fn default() -> Self {
        let ram_jail_base = if Path::new("/dev/shm").is_dir() {
            PathBuf::from("/dev/shm/hgb_fc_jails")
        } else {
            std::env::temp_dir().join("hgb_fc_jails")
        };
        let store_dir = ram_jail_base.join("canary_snapshots");
        Self {
            store_dir,
            ram_jail_base,
            orchestrator_script: default_orchestrator_script_path(),
            boot_window_secs: DEFAULT_CANARY_BOOT_WINDOW_SECS,
        }
    }
}

/// Structured outcome returned by `canary-deploy`, `canary-verify`, and `canary-rollback`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanaryDeployOutcome {
    pub status: String,
    pub promoted: bool,
    pub rolled_back: bool,
    pub candidate_sha256: String,
    pub active_sha256: Option<String>,
    pub last_healthy_sha256: Option<String>,
    pub previous_healthy_sha256: Option<String>,
    pub failed_sha256: Option<String>,
    pub symlinks_intact: bool,
    pub rollback_count: u64,
    pub boot_duration_ms: u64,
    pub reason: Option<String>,
    pub active_kernel_target: Option<PathBuf>,
    pub active_rootfs_target: Option<PathBuf>,
    pub raw_json: Value,
}

/// Live status snapshot returned by `canary-status --json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanaryStatusSnapshot {
    pub status: String,
    pub store_dir: PathBuf,
    pub active_sha256: Option<String>,
    pub last_healthy_sha256: Option<String>,
    pub previous_healthy_sha256: Option<String>,
    pub failed_sha256: Option<String>,
    pub active_kernel_symlink: PathBuf,
    pub active_kernel_target: Option<PathBuf>,
    pub active_rootfs_symlink: PathBuf,
    pub active_rootfs_target: Option<PathBuf>,
    pub symlinks_intact: bool,
    pub deploy_count: u64,
    pub rollback_count: u64,
    pub last_rollback_reason: Option<String>,
    pub last_boot_duration_ms: u64,
    pub audit_entries: usize,
}

/// Controller coordinating immutable cryptographic MicroVM snapshots, Wasmtime kernel checks,
/// and 3-second boot canary rollbacks via `scripts/microvm-orchestrator.sh`.
#[derive(Debug, Clone)]
pub struct MicrovmCanaryRollbackController {
    config: CanaryRollbackConfig,
}

impl MicrovmCanaryRollbackController {
    /// Creates a controller targeting `store_dir` and the repository's `microvm-orchestrator.sh`.
    pub fn new(store_dir: impl Into<PathBuf>) -> Self {
        Self {
            config: CanaryRollbackConfig::with_store_dir(store_dir),
        }
    }

    /// Creates a controller from explicit `CanaryRollbackConfig`.
    pub fn with_config(config: CanaryRollbackConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &CanaryRollbackConfig {
        &self.config
    }

    /// Computes the canonical `HGB_CANARY_BUNDLE_V1` SHA-256 digest over `(kernel, rootfs)`,
    /// matching `scripts/microvm-orchestrator.sh` byte-for-byte.
    pub fn compute_bundle_digest(
        kernel_path: &Path,
        rootfs_path: &Path,
    ) -> Result<CanaryBundleDigest> {
        let kernel_bytes = fs::metadata(kernel_path)?.len();
        let rootfs_bytes = fs::metadata(rootfs_path)?.len();

        let mut bundle_hasher = Sha256::new();
        bundle_hasher.update(b"HGB_CANARY_BUNDLE_V1\0");

        bundle_hasher.update(b"kernel\0");
        bundle_hasher.update(kernel_bytes.to_le_bytes());
        let kernel_sha256 = hash_file_into(kernel_path, &mut bundle_hasher)?;

        bundle_hasher.update(b"rootfs\0");
        bundle_hasher.update(rootfs_bytes.to_le_bytes());
        let rootfs_sha256 = hash_file_into(rootfs_path, &mut bundle_hasher)?;

        let bundle_sha256 = hex::encode(bundle_hasher.finalize());

        Ok(CanaryBundleDigest {
            bundle_sha256,
            kernel_sha256,
            rootfs_sha256,
            kernel_bytes,
            rootfs_bytes,
        })
    }

    /// Seals an immutable read-only snapshot directly under `objects/<bundle_sha256>/`.
    pub fn seal_snapshot_local(
        &self,
        kernel_path: &Path,
        rootfs_path: &Path,
        boot_cmd: Option<&str>,
    ) -> Result<CanarySnapshotManifest> {
        let digest = Self::compute_bundle_digest(kernel_path, rootfs_path)?;
        let objects_dir = self.config.store_dir.join("objects");
        fs::create_dir_all(&objects_dir)?;

        let obj_dir = objects_dir.join(&digest.bundle_sha256);
        let manifest_path = obj_dir.join("manifest.json");
        if obj_dir.exists() && manifest_path.exists() {
            self.verify_snapshot_object(&digest.bundle_sha256)?;
            let raw = fs::read_to_string(&manifest_path)?;
            let existing: CanarySnapshotManifest = serde_json::from_str(&raw)
                .map_err(|e| HgbError::Serialization(format!("Invalid manifest JSON: {}", e)))?;
            return Ok(existing);
        }

        let staging = objects_dir.join(format!(
            ".staging_{}_{}",
            &digest.bundle_sha256,
            std::process::id()
        ));
        if staging.exists() {
            let _ = fs::remove_dir_all(&staging);
        }
        fs::create_dir_all(&staging)?;

        let k_dst = staging.join("kernel.img");
        let r_dst = staging.join("rootfs.img");
        let m_dst = staging.join("manifest.json");
        fs::copy(kernel_path, &k_dst)?;
        fs::copy(rootfs_path, &r_dst)?;

        let manifest = CanarySnapshotManifest {
            bundle_sha256: digest.bundle_sha256.clone(),
            kernel_sha256: digest.kernel_sha256,
            rootfs_sha256: digest.rootfs_sha256,
            kernel_bytes: digest.kernel_bytes,
            rootfs_bytes: digest.rootfs_bytes,
            boot_cmd: boot_cmd.map(ToString::to_string),
            created_at: Utc::now().to_rfc3339(),
        };
        let manifest_json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;
        fs::write(&m_dst, manifest_json)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut r_perm = fs::metadata(&r_dst)?.permissions();
            r_perm.set_mode(0o444);
            fs::set_permissions(&r_dst, r_perm)?;

            let mut m_perm = fs::metadata(&m_dst)?.permissions();
            m_perm.set_mode(0o444);
            fs::set_permissions(&m_dst, m_perm)?;
        }

        if let Err(err) = fs::rename(&staging, &obj_dir) {
            let _ = fs::remove_dir_all(&staging);
            if obj_dir.exists() {
                self.verify_snapshot_object(&digest.bundle_sha256)?;
            } else {
                return Err(HgbError::Io(err));
            }
        }

        Ok(manifest)
    }

    /// Re-computes SHA-256 over `objects/<bundle_sha256>/` and rejects any tampering.
    pub fn verify_snapshot_object(&self, bundle_sha256: &str) -> Result<CanarySnapshotManifest> {
        let obj_dir = self.config.store_dir.join("objects").join(bundle_sha256);
        let k_img = obj_dir.join("kernel.img");
        let r_img = obj_dir.join("rootfs.img");
        let m_file = obj_dir.join("manifest.json");

        if !k_img.is_file() || !r_img.is_file() || !m_file.is_file() {
            return Err(HgbError::NotFound(format!(
                "Incomplete immutable snapshot object '{}'",
                bundle_sha256
            )));
        }

        let manifest: CanarySnapshotManifest = serde_json::from_str(&fs::read_to_string(&m_file)?)
            .map_err(|e| HgbError::Serialization(format!("Corrupt snapshot manifest: {}", e)))?;
        let actual = Self::compute_bundle_digest(&k_img, &r_img)?;

        if actual.bundle_sha256 != bundle_sha256 || manifest.bundle_sha256 != bundle_sha256 {
            return Err(HgbError::Verification(format!(
                "Snapshot SHA-256 mismatch: expected {}, computed {}",
                bundle_sha256, actual.bundle_sha256
            )));
        }
        if actual.kernel_sha256 != manifest.kernel_sha256
            || actual.rootfs_sha256 != manifest.rootfs_sha256
        {
            return Err(HgbError::Verification(format!(
                "Component SHA-256 mismatch inside immutable object '{}'",
                bundle_sha256
            )));
        }

        Ok(manifest)
    }

    /// Validates, instantiates, and smoke-executes a WebAssembly canary kernel inside `wasmtime`
    /// with fuel metering, trapping immediately on invalid binaries, panics, or non-zero health codes.
    pub fn verify_wasm_kernel_with_wasmtime(
        wasm_bytes: &[u8],
        entry_func: Option<&str>,
        fuel_limit: u64,
    ) -> Result<()> {
        if !wasm_bytes.starts_with(b"\0asm") {
            return Err(HgbError::Verification(
                "Canary kernel missing \\0asm magic header".to_string(),
            ));
        }

        let mut cfg = Config::new();
        cfg.consume_fuel(true);
        let engine = Engine::new(&cfg)
            .map_err(|e| HgbError::Execution(format!("Wasmtime engine init failed: {}", e)))?;
        let module = Module::new(&engine, wasm_bytes)
            .map_err(|e| HgbError::Verification(format!("WASM module validation failed: {}", e)))?;

        let mut store = Store::new(&engine, ());
        store
            .set_fuel(fuel_limit.max(10_000))
            .map_err(|e| HgbError::Execution(format!("Wasmtime fuel setup failed: {}", e)))?;

        let linker = Linker::new(&engine);
        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|e| HgbError::Execution(format!("WASM kernel instantiation trapped: {}", e)))?;

        let candidate_name = entry_func
            .or_else(|| {
                if instance.get_func(&mut store, "hgb_health_check").is_some() {
                    Some("hgb_health_check")
                } else if instance.get_func(&mut store, "_start").is_some() {
                    Some("_start")
                } else {
                    None
                }
            });

        if let Some(fn_name) = candidate_name {
            let func = instance.get_func(&mut store, fn_name).ok_or_else(|| {
                HgbError::NotFound(format!("WASM entry function '{}' not exported", fn_name))
            })?;
            let func_ty = func.ty(&store);
            let param_count = func_ty.params().count();
            if param_count > 0 {
                return Err(HgbError::InvalidParameter(format!(
                    "Canary probe '{}' expects {} args; 0-arg health probe required",
                    fn_name, param_count
                )));
            }
            let result_count = func_ty.results().count();
            let mut results = vec![Val::I32(0); result_count];
            func.call(&mut store, &[], &mut results).map_err(|e| {
                HgbError::Execution(format!("WASM kernel '{}' panicked/trapped: {}", fn_name, e))
            })?;

            if result_count == 1 {
                if let Some(code) = results[0].i32() {
                    if code != 0 {
                        return Err(HgbError::Execution(format!(
                            "WASM kernel '{}' returned unhealthy exit code {}",
                            fn_name, code
                        )));
                    }
                }
            }
        }

        Ok(())
    }

    /// Initializes the canary snapshot store via `microvm-orchestrator.sh canary-init --json`.
    pub fn init(&self) -> Result<CanaryStatusSnapshot> {
        let (_, json) = self.invoke_orchestrator(&["canary-init", "--json"], true)?;
        Self::parse_status_json(&json)
    }

    /// Atomically deploys `(kernel_path, rootfs_path)`, verifies over `window_secs` (default 3s),
    /// and returns either promoted status or immediate rollback outcome.
    pub fn deploy(
        &self,
        kernel_path: &Path,
        rootfs_path: &Path,
        boot_cmd: Option<&str>,
        window_secs: Option<u64>,
    ) -> Result<CanaryDeployOutcome> {
        let window = window_secs.unwrap_or(self.config.boot_window_secs).to_string();
        let k_str = kernel_path.to_string_lossy().to_string();
        let r_str = rootfs_path.to_string_lossy().to_string();

        let mut args = vec![
            "canary-deploy",
            "--kernel",
            &k_str,
            "--rootfs",
            &r_str,
            "--window-secs",
            &window,
        ];
        if let Some(cmd) = boot_cmd {
            args.push("--boot-cmd");
            args.push(cmd);
        }
        args.push("--json");

        let (code, json) = self.invoke_orchestrator(&args, false)?;
        let outcome = Self::parse_deploy_json(&json)?;
        if code != 0 && !outcome.rolled_back && outcome.status == "ERROR" {
            return Err(HgbError::Execution(format!(
                "Canary deploy error (exit {}): {}",
                code,
                outcome.reason.unwrap_or_else(|| json.to_string())
            )));
        }
        Ok(outcome)
    }

    /// Verifies the currently active canary snapshot over `window_secs`, triggering automatic
    /// rollback to `last_healthy.sha256` if a panic/non-zero exit occurs within the boot window.
    pub fn verify(
        &self,
        boot_cmd: Option<&str>,
        window_secs: Option<u64>,
    ) -> Result<CanaryDeployOutcome> {
        let window = window_secs.unwrap_or(self.config.boot_window_secs).to_string();
        let mut args = vec!["canary-verify", "--window-secs", &window];
        if let Some(cmd) = boot_cmd {
            args.push("--boot-cmd");
            args.push(cmd);
        }
        args.push("--json");

        let (_, json) = self.invoke_orchestrator(&args, false)?;
        Self::parse_deploy_json(&json)
    }

    /// Explicitly rolls back active kernel & rootfs symlinks to `last_healthy.sha256`.
    pub fn rollback(&self, reason: &str) -> Result<CanaryDeployOutcome> {
        let (_, json) =
            self.invoke_orchestrator(&["canary-rollback", "--reason", reason, "--json"], true)?;
        Self::parse_deploy_json(&json)
    }

    /// Queries live canary status and symlink integrity via `canary-status --json`.
    pub fn status(&self) -> Result<CanaryStatusSnapshot> {
        let (_, json) = self.invoke_orchestrator(&["canary-status", "--json"], true)?;
        Self::parse_status_json(&json)
    }

    /// Reads the append-only `canary_audit.jsonl` trail.
    pub fn audit_trail(&self) -> Result<Vec<Value>> {
        let audit_path = self.config.store_dir.join("canary_audit.jsonl");
        if !audit_path.exists() {
            return Ok(Vec::new());
        }
        let file = File::open(&audit_path)?;
        let reader = BufReader::new(file);
        let mut entries = Vec::new();
        for line in reader.lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val: Value = serde_json::from_str(trimmed).map_err(|e| {
                HgbError::Serialization(format!("Invalid audit JSONL entry: {}", e))
            })?;
            entries.push(val);
        }
        Ok(entries)
    }

    fn invoke_orchestrator(&self, args: &[&str], require_zero_exit: bool) -> Result<(i32, Value)> {
        if !self.config.orchestrator_script.exists() {
            return Err(HgbError::NotFound(format!(
                "MicroVM orchestrator script not found at '{}'",
                self.config.orchestrator_script.display()
            )));
        }

        let output = Command::new("bash")
            .arg(&self.config.orchestrator_script)
            .args(args)
            .env("CANARY_STORE_DIR", &self.config.store_dir)
            .env("RAM_JAIL_BASE", &self.config.ram_jail_base)
            .output()?;

        let code = output.status.code().unwrap_or(-1);
        let stdout_str = String::from_utf8_lossy(&output.stdout);
        let stderr_str = String::from_utf8_lossy(&output.stderr);

        if require_zero_exit && !output.status.success() {
            return Err(HgbError::Execution(format!(
                "microvm-orchestrator.sh {:?} failed (exit {}): {}{}",
                args, code, stderr_str, stdout_str
            )));
        }

        let json: Value = serde_json::from_str(stdout_str.trim()).map_err(|e| {
            HgbError::Serialization(format!(
                "Failed parsing orchestrator JSON (exit {}): {} | stdout='{}' stderr='{}'",
                code, e, stdout_str, stderr_str
            ))
        })?;

        Ok((code, json))
    }

    fn parse_deploy_json(v: &Value) -> Result<CanaryDeployOutcome> {
        Ok(CanaryDeployOutcome {
            status: v["status"].as_str().unwrap_or("UNKNOWN").to_string(),
            promoted: v["promoted"].as_bool().unwrap_or(false),
            rolled_back: v["rolled_back"].as_bool().unwrap_or(false),
            candidate_sha256: v["candidate_sha256"]
                .as_str()
                .or_else(|| v["active_sha256"].as_str())
                .unwrap_or("")
                .to_string(),
            active_sha256: v["active_sha256"].as_str().map(ToString::to_string),
            last_healthy_sha256: v["last_healthy_sha256"].as_str().map(ToString::to_string),
            previous_healthy_sha256: v["previous_healthy_sha256"]
                .as_str()
                .map(ToString::to_string),
            failed_sha256: v["failed_sha256"].as_str().map(ToString::to_string),
            symlinks_intact: v["symlinks_intact"].as_bool().unwrap_or(false),
            rollback_count: v["rollback_count"].as_u64().unwrap_or(0),
            boot_duration_ms: v["last_boot_duration_ms"].as_u64().unwrap_or(0),
            reason: v["reason"]
                .as_str()
                .or_else(|| v["error"].as_str())
                .or_else(|| v["last_rollback_reason"].as_str())
                .map(ToString::to_string),
            active_kernel_target: v["active_kernel_target"].as_str().map(PathBuf::from),
            active_rootfs_target: v["active_rootfs_target"].as_str().map(PathBuf::from),
            raw_json: v.clone(),
        })
    }

    fn parse_status_json(v: &Value) -> Result<CanaryStatusSnapshot> {
        Ok(CanaryStatusSnapshot {
            status: v["status"].as_str().unwrap_or("UNKNOWN").to_string(),
            store_dir: PathBuf::from(v["store_dir"].as_str().unwrap_or("")),
            active_sha256: v["active_sha256"].as_str().map(ToString::to_string),
            last_healthy_sha256: v["last_healthy_sha256"].as_str().map(ToString::to_string),
            previous_healthy_sha256: v["previous_healthy_sha256"]
                .as_str()
                .map(ToString::to_string),
            failed_sha256: v["failed_sha256"].as_str().map(ToString::to_string),
            active_kernel_symlink: PathBuf::from(
                v["active_kernel_symlink"].as_str().unwrap_or(""),
            ),
            active_kernel_target: v["active_kernel_target"].as_str().map(PathBuf::from),
            active_rootfs_symlink: PathBuf::from(
                v["active_rootfs_symlink"].as_str().unwrap_or(""),
            ),
            active_rootfs_target: v["active_rootfs_target"].as_str().map(PathBuf::from),
            symlinks_intact: v["symlinks_intact"].as_bool().unwrap_or(false),
            deploy_count: v["deploy_count"].as_u64().unwrap_or(0),
            rollback_count: v["rollback_count"].as_u64().unwrap_or(0),
            last_rollback_reason: v["last_rollback_reason"].as_str().map(ToString::to_string),
            last_boot_duration_ms: v["last_boot_duration_ms"].as_u64().unwrap_or(0),
            audit_entries: v["audit_entries"].as_u64().unwrap_or(0) as usize,
        })
    }
}

fn hash_file_into(path: &Path, bundle_hasher: &mut Sha256) -> Result<String> {
    let mut file = File::open(path)?;
    let mut file_hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        file_hasher.update(&buf[..n]);
        bundle_hasher.update(&buf[..n]);
    }
    Ok(hex::encode(file_hasher.finalize()))
}

fn default_orchestrator_script_path() -> PathBuf {
    let manifest_rel =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/microvm-orchestrator.sh");
    if manifest_rel.exists() {
        manifest_rel
    } else {
        PathBuf::from("scripts/microvm-orchestrator.sh")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tempfile::TempDir;

    #[test]
    fn test_wasmtime_kernel_health_and_trap_detection() {
        let healthy_wasm = wat::parse_str(
            r#"
            (module
                (func (export "hgb_health_check") (result i32)
                    (i32.const 0)
                )
            )
            "#,
        )
        .expect("parse healthy WAT");
        MicrovmCanaryRollbackController::verify_wasm_kernel_with_wasmtime(
            &healthy_wasm,
            Some("hgb_health_check"),
            1_000_000,
        )
        .expect("healthy WASM kernel must pass");

        let panic_wasm = wat::parse_str(
            r#"
            (module
                (func (export "hgb_health_check") (result i32)
                    unreachable
                )
            )
            "#,
        )
        .expect("parse trapping WAT");
        let trap_err = MicrovmCanaryRollbackController::verify_wasm_kernel_with_wasmtime(
            &panic_wasm,
            Some("hgb_health_check"),
            1_000_000,
        )
        .unwrap_err();
        assert!(
            matches!(trap_err, HgbError::Execution(_)),
            "Expected Execution trap error, got {:?}",
            trap_err
        );

        let corrupt_err = MicrovmCanaryRollbackController::verify_wasm_kernel_with_wasmtime(
            b"\x00asm\x01\x00\x00\x00\xff",
            None,
            1_000_000,
        )
        .unwrap_err();
        assert!(matches!(corrupt_err, HgbError::Verification(_)));
    }

    #[test]
    fn test_local_snapshot_sealing_and_orchestrator_canary_rollback_3s_window() {
        let tmp = TempDir::new().expect("tempdir");
        let store_dir = tmp.path().join("canary_snapshots");
        let ctrl = MicrovmCanaryRollbackController::new(&store_dir);

        let k1 = tmp.path().join("kernel_v1.wasm");
        let r1 = tmp.path().join("rootfs_v1.img");
        let healthy_wasm = wat::parse_str(
            r#"(module (func (export "hgb_health_check") (result i32) (i32.const 0)))"#,
        )
        .expect("healthy wat");
        fs::write(&k1, &healthy_wasm).unwrap();
        fs::write(&r1, b"HAGIBIS_ROOTFS_V1_GOOD\n").unwrap();

        let digest_v1 = MicrovmCanaryRollbackController::compute_bundle_digest(&k1, &r1)
            .expect("compute bundle digest v1");
        let sealed_v1 = ctrl
            .seal_snapshot_local(&k1, &r1, None)
            .expect("seal v1 locally");
        assert_eq!(sealed_v1.bundle_sha256, digest_v1.bundle_sha256);
        ctrl.verify_snapshot_object(&digest_v1.bundle_sha256)
            .expect("verify local sealed snapshot");

        // Init & deploy healthy v1 via microvm-orchestrator.sh
        let init_status = ctrl.init().expect("canary-init");
        assert_eq!(init_status.status, "INITIALIZED");

        let deploy_v1 = ctrl
            .deploy(
                &k1,
                &r1,
                Some(r#"grep -q "HAGIBIS_ROOTFS_V1_GOOD" "$HGB_CANARY_ROOTFS""#),
                Some(3),
            )
            .expect("deploy healthy v1");
        assert!(deploy_v1.promoted);
        assert!(!deploy_v1.rolled_back);
        assert_eq!(deploy_v1.status, "HEALTHY");
        assert_eq!(
            deploy_v1.active_sha256.as_deref(),
            Some(digest_v1.bundle_sha256.as_str())
        );
        assert_eq!(
            deploy_v1.last_healthy_sha256.as_deref(),
            Some(digest_v1.bundle_sha256.as_str())
        );
        assert!(deploy_v1.symlinks_intact);

        // Deploy faulty v2 that panics inside the 3-second boot window -> instant rollback to v1
        let k2 = tmp.path().join("kernel_v2_panic.wasm");
        let r2 = tmp.path().join("rootfs_v2_bad.img");
        let panic_wasm = wat::parse_str(
            r#"(module (func (export "hgb_health_check") (result i32) unreachable))"#,
        )
        .expect("panic wat");
        fs::write(&k2, &panic_wasm).unwrap();
        fs::write(&r2, b"HAGIBIS_ROOTFS_V2_BAD\n").unwrap();

        let digest_v2 = MicrovmCanaryRollbackController::compute_bundle_digest(&k2, &r2)
            .expect("compute bundle digest v2");

        let t0 = Instant::now();
        let deploy_v2 = ctrl
            .deploy(
                &k2,
                &r2,
                Some("sleep 0.15; echo 'WASM trap: unreachable' >&2; exit 134"),
                Some(3),
            )
            .expect("faulty deploy returns rollback outcome");
        let elapsed_ms = t0.elapsed().as_millis();

        assert!(
            elapsed_ms <= 3000,
            "Rollback exceeded 3s boot window: {} ms",
            elapsed_ms
        );
        assert!(!deploy_v2.promoted);
        assert!(deploy_v2.rolled_back);
        assert_eq!(deploy_v2.status, "ROLLED_BACK");
        assert_eq!(
            deploy_v2.active_sha256.as_deref(),
            Some(digest_v1.bundle_sha256.as_str())
        );
        assert_eq!(
            deploy_v2.last_healthy_sha256.as_deref(),
            Some(digest_v1.bundle_sha256.as_str())
        );
        assert_eq!(
            deploy_v2.failed_sha256.as_deref(),
            Some(digest_v2.bundle_sha256.as_str())
        );
        assert!(deploy_v2.symlinks_intact);

        // Verify live status & restored active rootfs content match v1
        let st = ctrl.status().expect("canary-status");
        assert_eq!(st.status, "ROLLED_BACK");
        assert_eq!(
            st.active_sha256.as_deref(),
            Some(digest_v1.bundle_sha256.as_str())
        );
        assert_eq!(st.rollback_count, 1);
        let active_rootfs_contents =
            fs::read_to_string(&st.active_rootfs_symlink).expect("read active rootfs symlink");
        assert!(active_rootfs_contents.contains("HAGIBIS_ROOTFS_V1_GOOD"));

        let audit = ctrl.audit_trail().expect("read audit trail");
        assert!(audit.iter().any(|e| e["event"] == "CANARY_PROMOTED"));
        assert!(audit.iter().any(|e| e["event"] == "CANARY_ROLLBACK"));
    }
}
