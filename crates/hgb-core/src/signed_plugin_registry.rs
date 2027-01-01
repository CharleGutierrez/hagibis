//! # Signed Plugin Registry (Ed25519 + BLAKE3 + Blood Effect & WASM Memory Gating)
//!
//! Manages a workspace-local plugin registry under `<root>/.hgb/plugins/`:
//! - `registry.json`: installed plugin records and revocation flags
//! - `trusted_keys.json`: pinned Ed25519 publisher verifying keys
//! - `artifacts/`: verified plugin payloads written atomically without following symlinks
//!
//! ## Security Invariants
//! - **Deny-by-default signing**: unknown publishers, malformed keys/signatures,
//!   or tampered payloads fail strict Ed25519 (`verify_strict`) + BLAKE3 checks.
//! - **Algebraic-effect gating**: any Blood-sourced plugin must satisfy
//!   `authorize_blood_wasm_module` against the caller's `BloodEffectManifest`.
//! - **Memory bounds**: WASM modules must stay within `MAX_PLUGIN_MEMORY_PAGES_32MB`
//!   (512 pages / 32 MiB) for both initial and explicit maximum page counts.
//! - **Containment**: all filesystem operations pass through [`PathJail`] anchored
//!   at `<root>/.hgb/plugins` and refuse symlinks on both artifacts and metadata files.
//! - **Governance & Kill-Switch**: when a [`SovereignAlignmentGate`] is supplied,
//!   installations respect the kill-switch and both allow/deny decisions are recorded
//!   in the BLAKE3 hash-chained audit ledger.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hgb_wasm_kernel::blood_effects::{
    authorize_blood_wasm_module, extract_blood_effects, BloodEffect, BloodEffectManifest,
    BloodEffectReport,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::autonomous_wasm_plugin_healer::{
    inspect_wasm_memory_limits, read_leb128_u32, validate_blood_plugin_name,
    MAX_PLUGIN_MEMORY_PAGES_32MB,
};
use crate::error::{HgbError, Result};
use crate::path_jail::PathJail;
use crate::sovereign_alignment_gate::SovereignAlignmentGate;

const PLUGINS_REL_DIR: &str = ".hgb/plugins";
const REGISTRY_FILE: &str = "registry.json";
const TRUSTED_KEYS_FILE: &str = "trusted_keys.json";
const ARTIFACTS_DIR: &str = "artifacts";
const MAX_PLUGIN_ARTIFACT_BYTES: usize = 32 * 1024 * 1024;

/// Pinned Ed25519 publisher key trusted by [`SignedPluginRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedPublisherKey {
    pub publisher_id: String,
    pub public_key_hex: String,
    pub added_at_ms: u64,
}

/// Persisted metadata record for an installed plugin artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPluginRecord {
    pub name: String,
    pub version: String,
    pub publisher_id: String,
    pub kind: String,
    pub artifact_rel_path: String,
    pub blake3_hash: String,
    pub signature_hex: String,
    pub granted_effects: Vec<BloodEffect>,
    pub wit_caps: Vec<String>,
    pub memory_pages: u32,
    pub installed_at_ms: u64,
    pub revoked: bool,
    #[serde(default)]
    pub blood_source_hash: Option<String>,
}

/// Request to verify and install a signed plugin artifact.
#[derive(Debug, Clone)]
pub struct PluginInstallRequest {
    pub name: String,
    pub version: String,
    pub publisher_id: String,
    pub artifact_bytes: Vec<u8>,
    pub blood_source: Option<String>,
    pub signature_hex: String,
    pub granted_effects: BTreeSet<BloodEffect>,
    pub allow_external_network: bool,
    pub allow_hitl_privileged: bool,
    pub workspace_root: Option<String>,
}

/// Pre-installation inspection summary for a candidate plugin artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginInspectionReport {
    pub name: String,
    pub blake3_hash: String,
    pub is_wasm: bool,
    pub memory_pages: u32,
    pub blood_effects: Option<BloodEffectReport>,
    pub recommended_wit_caps: Vec<String>,
    pub issues: Vec<String>,
}

/// Compute the canonical Blood source digest included in plugin signatures (`"none"` when absent).
pub fn blood_source_digest(blood_source: Option<&str>) -> String {
    match blood_source {
        Some(src) => blake3::hash(src.as_bytes()).to_hex().to_string(),
        None => "none".to_string(),
    }
}

/// Builds the canonical Ed25519 signing message binding plugin identity, payload digest,
/// and Blood source digest (`"none"` when absent).
pub fn canonical_plugin_signing_message(
    name: &str,
    version: &str,
    publisher_id: &str,
    blake3_hex: &str,
    blood_source_hash: &str,
) -> String {
    format!("hgb-plugin-v2:{name}:{version}:{publisher_id}:{blake3_hex}:{blood_source_hash}")
}

/// Signs a plugin payload (and optional Blood source) with `signing_key` over
/// [`canonical_plugin_signing_message`], returning a lowercase hex-encoded 64-byte Ed25519 signature.
pub fn sign_plugin_payload(
    signing_key: &SigningKey,
    name: &str,
    version: &str,
    publisher_id: &str,
    artifact_bytes: &[u8],
    blood_source: Option<&str>,
) -> String {
    let blake3_hex = blake3::hash(artifact_bytes).to_hex().to_string();
    let blood_hash = blood_source_digest(blood_source);
    let msg = canonical_plugin_signing_message(name, version, publisher_id, &blake3_hex, &blood_hash);
    let sig = signing_key.sign(msg.as_bytes());
    hex::encode(sig.to_bytes())
}

/// Workspace-local signed plugin registry enforcing Ed25519 trust, Blood effect
/// gating, WASM memory limits, and symlink-safe atomic persistence.
#[derive(Debug, Clone)]
pub struct SignedPluginRegistry {
    jail: PathJail,
}

impl SignedPluginRegistry {
    /// Open (initializing directories if missing) `<root>/.hgb/plugins`.
    pub fn open(root: &Path) -> Result<Self> {
        let root_jail = PathJail::new(root)?;
        let plugins_dir = root_jail.check_boundary(PLUGINS_REL_DIR)?;
        ensure_dir_no_symlink(&plugins_dir)?;
        let artifacts_dir = plugins_dir.join(ARTIFACTS_DIR);
        ensure_dir_no_symlink(&artifacts_dir)?;
        let jail = PathJail::new(&plugins_dir)?;
        Ok(Self { jail })
    }

    /// Root directory managed by this registry (`<root>/.hgb/plugins`).
    pub fn plugins_dir(&self) -> &Path {
        self.jail.root()
    }

    /// Add or rotate a pinned Ed25519 publisher key in `trusted_keys.json`.
    pub fn add_trusted_publisher(&self, publisher_id: &str, public_key_hex: &str) -> Result<()> {
        validate_safe_identifier("publisher_id", publisher_id)?;
        let _vk = parse_verifying_key(public_key_hex)?;

        let mut keys = self.load_trusted_keys()?;
        let normalized_hex = public_key_hex.trim().to_ascii_lowercase();
        let entry = TrustedPublisherKey {
            publisher_id: publisher_id.to_string(),
            public_key_hex: normalized_hex,
            added_at_ms: now_epoch_ms(),
        };

        if let Some(existing) = keys.iter_mut().find(|k| k.publisher_id == publisher_id) {
            *existing = entry;
        } else {
            keys.push(entry);
        }
        self.save_trusted_keys(&keys)
    }

    /// Inspect an artifact's digest, WASM memory bounds, Blood effects, and recommended WIT caps.
    pub fn inspect_artifact(
        &self,
        name: &str,
        artifact_bytes: &[u8],
        blood_source: Option<&str>,
    ) -> Result<PluginInspectionReport> {
        validate_blood_plugin_name(name)?;
        let blake3_hash = blake3::hash(artifact_bytes).to_hex().to_string();
        let is_wasm = is_wasm_binary(artifact_bytes);
        let mut issues = Vec::new();
        let mut memory_pages = 0u32;

        if artifact_bytes.is_empty() {
            issues.push("artifact payload is empty".to_string());
        } else if artifact_bytes.len() > MAX_PLUGIN_ARTIFACT_BYTES {
            issues.push(format!(
                "artifact payload exceeds max {} bytes",
                MAX_PLUGIN_ARTIFACT_BYTES
            ));
        }

        if is_wasm {
            match inspect_wasm_memory_limits(artifact_bytes) {
                Ok(limits) => {
                    if limits.initial_pages > MAX_PLUGIN_MEMORY_PAGES_32MB {
                        issues.push(format!(
                            "WASM initial memory pages {} exceed limit {}",
                            limits.initial_pages, MAX_PLUGIN_MEMORY_PAGES_32MB
                        ));
                    }
                    match limits.maximum_pages {
                        Some(max) if max <= MAX_PLUGIN_MEMORY_PAGES_32MB => {
                            memory_pages = max;
                        }
                        Some(max) => {
                            memory_pages = max;
                            issues.push(format!(
                                "WASM maximum memory pages {} exceed limit {}",
                                max, MAX_PLUGIN_MEMORY_PAGES_32MB
                            ));
                        }
                        None => {
                            memory_pages = limits.initial_pages;
                            issues.push(format!(
                                "WASM memory must declare explicit maximum <= {} pages",
                                MAX_PLUGIN_MEMORY_PAGES_32MB
                            ));
                        }
                    }
                }
                Err(e) => {
                    issues.push(format!("failed to inspect WASM memory limits: {e}"));
                }
            }
        }

        let effective_blood = resolve_effective_blood_source(blood_source, artifact_bytes, is_wasm);
        let mut recommended_wit_caps_set = BTreeSet::new();
        let blood_effects = effective_blood.map(|src| {
            let report = extract_blood_effects(src);
            for effect in &report.extracted_effects {
                for cap in effect.to_wit_cap_names() {
                    recommended_wit_caps_set.insert(cap.to_string());
                }
                if matches!(effect, BloodEffect::Unknown(_)) {
                    issues.push(format!("unknown Blood effect detected: {}", effect.canonical_name()));
                }
            }
            for clause in &report.unparseable_effect_clauses {
                issues.push(format!("unparseable Blood effect clause: {clause}"));
            }
            report
        });

        Ok(PluginInspectionReport {
            name: name.to_string(),
            blake3_hash,
            is_wasm,
            memory_pages,
            blood_effects,
            recommended_wit_caps: recommended_wit_caps_set.into_iter().collect(),
            issues,
        })
    }

    /// Verify, authorize, persist, and register a signed plugin artifact.
    pub fn install_plugin(
        &self,
        req: &PluginInstallRequest,
        gate: Option<&SovereignAlignmentGate>,
    ) -> Result<InstalledPluginRecord> {
        let audit_deny = |reason: &str| {
            if let Some(g) = gate {
                g.record_governance_event(
                    "plugin:install",
                    "DENY",
                    &format!("name={} reason={}", req.name, reason),
                );
            }
        };

        // 1. Kill-switch and identity validation
        if let Some(g) = gate {
            if g.is_kill_switch_engaged() {
                let msg = "kill switch engaged; plugin installation denied";
                audit_deny(msg);
                return Err(HgbError::Security(msg.to_string()));
            }
        }

        if let Err(e) = validate_blood_plugin_name(&req.name) {
            audit_deny(&e.to_string());
            return Err(e);
        }
        if let Err(e) = validate_safe_identifier("version", &req.version) {
            audit_deny(&e.to_string());
            return Err(e);
        }
        if let Err(e) = validate_safe_identifier("publisher_id", &req.publisher_id) {
            audit_deny(&e.to_string());
            return Err(e);
        }
        if req.artifact_bytes.is_empty() {
            let msg = "plugin artifact payload must not be empty";
            audit_deny(msg);
            return Err(HgbError::InvalidInput(msg.to_string()));
        }
        if req.artifact_bytes.len() > MAX_PLUGIN_ARTIFACT_BYTES {
            let msg = format!(
                "plugin artifact exceeds max {} bytes",
                MAX_PLUGIN_ARTIFACT_BYTES
            );
            audit_deny(&msg);
            return Err(HgbError::Security(msg));
        }

        // 2. BLAKE3 digest & strict Ed25519 signature verification against trusted_keys.json
        let blake3_hash = blake3::hash(&req.artifact_bytes).to_hex().to_string();
        let trusted_keys = self.load_trusted_keys()?;
        let Some(publisher) = trusted_keys
            .iter()
            .find(|k| k.publisher_id == req.publisher_id)
        else {
            let msg = format!("untrusted publisher '{}'", req.publisher_id);
            audit_deny(&msg);
            return Err(HgbError::Security(msg));
        };

        let blood_hash = blood_source_digest(req.blood_source.as_deref());
        if let Err(e) = verify_plugin_signature(
            &publisher.public_key_hex,
            &req.name,
            &req.version,
            &req.publisher_id,
            &blake3_hash,
            &blood_hash,
            &req.signature_hex,
        ) {
            audit_deny(&e.to_string());
            return Err(e);
        }

        // 3. Deny-by-default Blood algebraic-effect authorization
        let is_wasm = is_wasm_binary(&req.artifact_bytes);
        let effective_blood =
            resolve_effective_blood_source(req.blood_source.as_deref(), &req.artifact_bytes, is_wasm);
        let (granted_effects, wit_caps): (Vec<BloodEffect>, Vec<String>) =
            if let Some(src) = effective_blood {
                let manifest = BloodEffectManifest::from_effects(
                    &req.name,
                    req.granted_effects.iter().cloned(),
                    req.allow_external_network,
                    req.allow_hitl_privileged,
                    req.workspace_root.clone(),
                );
                match authorize_blood_wasm_module(src, &manifest) {
                    Ok(grant) => (
                        grant.granted_effects.into_iter().collect(),
                        grant.wit_caps.into_iter().collect(),
                    ),
                    Err(decision) => {
                        let denied: Vec<String> = decision
                            .denied_effects
                            .iter()
                            .map(|e| e.canonical_name())
                            .collect();
                        let msg = format!(
                            "Blood effect policy denied plugin '{}': denied_effects=[{}] unparseable=[{}] reasons=[{}]",
                            req.name,
                            denied.join(", "),
                            decision.unparseable_clauses.join("; "),
                            decision.reasons.join("; ")
                        );
                        audit_deny(&msg);
                        return Err(HgbError::Security(msg));
                    }
                }
            } else {
                let mut sorted_effects: Vec<BloodEffect> =
                    req.granted_effects.iter().cloned().collect();
                if sorted_effects.is_empty() {
                    sorted_effects.push(BloodEffect::Pure);
                }
                let mut caps_set = BTreeSet::new();
                for eff in &sorted_effects {
                    for cap in eff.to_wit_cap_names() {
                        caps_set.insert(cap.to_string());
                    }
                }
                (sorted_effects, caps_set.into_iter().collect())
            };

        // 4. WASM linear memory page limit enforcement (must declare explicit max <= 512)
        //    + host/WASI import check when no Blood source contract was provided.
        let memory_pages = if is_wasm {
            let limits = match inspect_wasm_memory_limits(&req.artifact_bytes) {
                Ok(l) => l,
                Err(e) => {
                    audit_deny(&e.to_string());
                    return Err(e);
                }
            };
            if limits.initial_pages > MAX_PLUGIN_MEMORY_PAGES_32MB {
                let msg = format!(
                    "WASM memory bounds violation: initial pages {} exceed limit {}",
                    limits.initial_pages, MAX_PLUGIN_MEMORY_PAGES_32MB
                );
                audit_deny(&msg);
                return Err(HgbError::Security(msg));
            }
            let Some(max) = limits.maximum_pages else {
                let msg = format!(
                    "WASM memory bounds violation: unbounded memory rejected (must declare explicit maximum <= {} pages)",
                    MAX_PLUGIN_MEMORY_PAGES_32MB
                );
                audit_deny(&msg);
                return Err(HgbError::Security(msg));
            };
            if max > MAX_PLUGIN_MEMORY_PAGES_32MB {
                let msg = format!(
                    "WASM memory bounds violation: maximum pages {} exceed limit {}",
                    max, MAX_PLUGIN_MEMORY_PAGES_32MB
                );
                audit_deny(&msg);
                return Err(HgbError::Security(msg));
            }
            if req.blood_source.is_none() {
                let import_modules = match inspect_wasm_import_modules(&req.artifact_bytes) {
                    Ok(mods) => mods,
                    Err(e) => {
                        audit_deny(&e.to_string());
                        return Err(e);
                    }
                };
                if !import_modules.is_empty() && granted_effects.iter().all(|e| matches!(e, BloodEffect::Pure)) {
                    let msg = format!(
                        "WASM plugin '{}' declares host imports [{}] without Blood source or granted capabilities",
                        req.name,
                        import_modules.join(", ")
                    );
                    audit_deny(&msg);
                    return Err(HgbError::Security(msg));
                }
            }
            max
        } else {
            0
        };

        // 5. Refuse silent un-revocation and persist collision-free symlink-safe artifact
        let mut records = self.load_registry()?;
        if records.iter().any(|r| r.name == req.name && r.revoked) {
            let msg = format!(
                "refusing to reinstall revoked plugin '{}'",
                req.name
            );
            audit_deny(&msg);
            return Err(HgbError::Security(msg));
        }

        let (kind, ext) = if is_wasm {
            ("wasm", "wasm")
        } else if effective_blood.is_some() {
            ("blood", "blood")
        } else {
            ("artifact", "bin")
        };
        let short_hash = &blake3_hash[..12.min(blake3_hash.len())];
        let artifact_rel_path = format!("{ARTIFACTS_DIR}/{}@{}-{}.{}", req.name, req.version, short_hash, ext);
        let artifact_abs = self.jail.check_boundary(&artifact_rel_path)?;
        write_bytes_atomic_no_symlink(&artifact_abs, &req.artifact_bytes)?;

        let record = InstalledPluginRecord {
            name: req.name.clone(),
            version: req.version.clone(),
            publisher_id: req.publisher_id.clone(),
            kind: kind.to_string(),
            artifact_rel_path,
            blake3_hash: blake3_hash.clone(),
            signature_hex: req.signature_hex.trim().to_ascii_lowercase(),
            granted_effects,
            wit_caps,
            memory_pages,
            installed_at_ms: now_epoch_ms(),
            revoked: false,
            blood_source_hash: req.blood_source.as_deref().map(|_| blood_hash.clone()),
        };

        if let Some(existing) = records.iter_mut().find(|r| r.name == record.name) {
            *existing = record.clone();
        } else {
            records.push(record.clone());
        }
        self.save_registry(&records)?;

        if let Some(g) = gate {
            g.record_governance_event(
                "plugin:install",
                "ALLOW",
                &format!(
                    "name={} version={} publisher={} blake3={}",
                    record.name,
                    record.version,
                    record.publisher_id,
                    &blake3_hash[..12.min(blake3_hash.len())]
                ),
            );
        }

        Ok(record)
    }

    /// List all installed plugin records from `registry.json`.
    pub fn list_plugins(&self) -> Result<Vec<InstalledPluginRecord>> {
        self.load_registry()
    }

    /// Re-verify every installed plugin's revocation status, artifact integrity (BLAKE3),
    /// and strict Ed25519 signature against `trusted_keys.json`.
    pub fn verify_all_installed(&self) -> Result<Vec<(String, Result<()>)>> {
        let records = self.load_registry()?;
        let trusted_keys = self.load_trusted_keys()?;
        let mut results = Vec::with_capacity(records.len());

        for rec in records {
            let outcome = self.verify_single_record(&rec, &trusted_keys);
            results.push((rec.name, outcome));
        }
        Ok(results)
    }

    /// Mark an installed plugin as revoked and emit an audit entry if `gate` is provided.
    pub fn revoke_plugin(
        &self,
        name: &str,
        gate: Option<&SovereignAlignmentGate>,
    ) -> Result<()> {
        validate_blood_plugin_name(name)?;
        let mut records = self.load_registry()?;
        let Some(rec) = records.iter_mut().find(|r| r.name == name) else {
            return Err(HgbError::NotFound(format!("plugin '{name}' is not installed")));
        };
        rec.revoked = true;
        self.save_registry(&records)?;

        if let Some(g) = gate {
            g.record_governance_event(
                "plugin:revoke",
                "REVOKED",
                &format!("name={name}"),
            );
        }
        Ok(())
    }

    fn verify_single_record(
        &self,
        rec: &InstalledPluginRecord,
        trusted_keys: &[TrustedPublisherKey],
    ) -> Result<()> {
        if rec.revoked {
            return Err(HgbError::Security(format!(
                "plugin '{}' is revoked",
                rec.name
            )));
        }

        let artifact_abs = self.jail.check_boundary(&rec.artifact_rel_path)?;
        let meta = fs::symlink_metadata(&artifact_abs).map_err(HgbError::Io)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(HgbError::Security(format!(
                "plugin '{}' artifact path is not a regular file",
                rec.name
            )));
        }
        if meta.len() > MAX_PLUGIN_ARTIFACT_BYTES as u64 {
            return Err(HgbError::Security(format!(
                "plugin '{}' artifact exceeds max {} bytes",
                rec.name, MAX_PLUGIN_ARTIFACT_BYTES
            )));
        }
        let file = File::open(&artifact_abs).map_err(HgbError::Io)?;
        let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_PLUGIN_ARTIFACT_BYTES));
        file.take((MAX_PLUGIN_ARTIFACT_BYTES as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(HgbError::Io)?;
        if bytes.len() > MAX_PLUGIN_ARTIFACT_BYTES {
            return Err(HgbError::Security(format!(
                "plugin '{}' artifact exceeded max {} bytes while reading",
                rec.name, MAX_PLUGIN_ARTIFACT_BYTES
            )));
        }
        let actual_hash = blake3::hash(&bytes).to_hex().to_string();
        if actual_hash != rec.blake3_hash {
            return Err(HgbError::Security(format!(
                "plugin '{}' BLAKE3 mismatch: expected {}, got {}",
                rec.name, rec.blake3_hash, actual_hash
            )));
        }

        let Some(publisher) = trusted_keys
            .iter()
            .find(|k| k.publisher_id == rec.publisher_id)
        else {
            return Err(HgbError::Security(format!(
                "plugin '{}' publisher '{}' is no longer trusted",
                rec.name, rec.publisher_id
            )));
        };

        let blood_hash = rec.blood_source_hash.as_deref().unwrap_or("none");
        verify_plugin_signature(
            &publisher.public_key_hex,
            &rec.name,
            &rec.version,
            &rec.publisher_id,
            &actual_hash,
            blood_hash,
            &rec.signature_hex,
        )
    }

    fn load_registry(&self) -> Result<Vec<InstalledPluginRecord>> {
        let path = self.jail.check_boundary(REGISTRY_FILE)?;
        load_json_or_empty(&path)
    }

    fn save_registry(&self, records: &[InstalledPluginRecord]) -> Result<()> {
        let path = self.jail.check_boundary(REGISTRY_FILE)?;
        let json = serde_json::to_vec_pretty(records)
            .map_err(|e| HgbError::Serialization(format!("failed to serialize registry: {e}")))?;
        write_bytes_atomic_no_symlink(&path, &json)
    }

    fn load_trusted_keys(&self) -> Result<Vec<TrustedPublisherKey>> {
        let path = self.jail.check_boundary(TRUSTED_KEYS_FILE)?;
        load_json_or_empty(&path)
    }

    fn save_trusted_keys(&self, keys: &[TrustedPublisherKey]) -> Result<()> {
        let path = self.jail.check_boundary(TRUSTED_KEYS_FILE)?;
        let json = serde_json::to_vec_pretty(keys)
            .map_err(|e| HgbError::Serialization(format!("failed to serialize trusted keys: {e}")))?;
        write_bytes_atomic_no_symlink(&path, &json)
    }
}

fn is_wasm_binary(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && &bytes[..4] == b"\0asm"
}

fn resolve_effective_blood_source<'a>(
    explicit: Option<&'a str>,
    artifact_bytes: &'a [u8],
    is_wasm: bool,
) -> Option<&'a str> {
    if explicit.is_some() {
        return explicit;
    }
    if is_wasm {
        return None;
    }
    // Fail-closed: run Blood effect extraction unconditionally on any non-WASM UTF-8 artifact.
    std::str::from_utf8(artifact_bytes).ok()
}

fn inspect_wasm_import_modules(wasm_bytes: &[u8]) -> Result<Vec<String>> {
    if wasm_bytes.len() < 8 || &wasm_bytes[..4] != b"\0asm" {
        return Err(HgbError::Security("Invalid WASM binary header".to_string()));
    }
    let mut modules = BTreeSet::new();
    let mut offset = 8usize;
    while offset < wasm_bytes.len() {
        let section_id = wasm_bytes[offset];
        offset += 1;
        let section_len = read_leb128_u32(wasm_bytes, &mut offset)? as usize;
        let section_end = offset
            .checked_add(section_len)
            .ok_or_else(|| HgbError::Security("WASM section length overflow".to_string()))?;
        if section_end > wasm_bytes.len() {
            return Err(HgbError::Security("WASM section exceeds binary bounds".to_string()));
        }
        if section_id == 2 {
            let mut sec_off = offset;
            let count = read_leb128_u32(wasm_bytes, &mut sec_off)?;
            for _ in 0..count {
                let mod_len = read_leb128_u32(wasm_bytes, &mut sec_off)? as usize;
                let mod_end = sec_off
                    .checked_add(mod_len)
                    .ok_or_else(|| HgbError::Security("WASM import module length overflow".to_string()))?;
                if mod_end > section_end {
                    return Err(HgbError::Security("WASM import module exceeds bounds".to_string()));
                }
                let mod_name = String::from_utf8_lossy(&wasm_bytes[sec_off..mod_end]).to_string();
                modules.insert(mod_name);
                sec_off = mod_end;

                let field_len = read_leb128_u32(wasm_bytes, &mut sec_off)? as usize;
                sec_off = sec_off
                    .checked_add(field_len)
                    .ok_or_else(|| HgbError::Security("WASM import field length overflow".to_string()))?;
                if sec_off >= section_end {
                    return Err(HgbError::Security("Truncated WASM import entry".to_string()));
                }
                let kind = wasm_bytes[sec_off];
                sec_off += 1;
                match kind {
                    0 => {
                        let _ = read_leb128_u32(wasm_bytes, &mut sec_off)?;
                    }
                    1 => {
                        if sec_off + 1 >= section_end {
                            return Err(HgbError::Security("Truncated WASM table import".to_string()));
                        }
                        sec_off += 1;
                        let flags = wasm_bytes[sec_off];
                        sec_off += 1;
                        let _ = read_leb128_u32(wasm_bytes, &mut sec_off)?;
                        if (flags & 1) != 0 {
                            let _ = read_leb128_u32(wasm_bytes, &mut sec_off)?;
                        }
                    }
                    2 => {
                        if sec_off >= section_end {
                            return Err(HgbError::Security("Truncated WASM memory import".to_string()));
                        }
                        let flags = wasm_bytes[sec_off];
                        sec_off += 1;
                        let _ = read_leb128_u32(wasm_bytes, &mut sec_off)?;
                        if (flags & 1) != 0 {
                            let _ = read_leb128_u32(wasm_bytes, &mut sec_off)?;
                        }
                    }
                    3 => {
                        sec_off = sec_off
                            .checked_add(2)
                            .ok_or_else(|| HgbError::Security("WASM global import overflow".to_string()))?;
                    }
                    4 => {
                        sec_off = sec_off
                            .checked_add(1)
                            .ok_or_else(|| HgbError::Security("WASM tag import overflow".to_string()))?;
                        let _ = read_leb128_u32(wasm_bytes, &mut sec_off)?;
                    }
                    other => {
                        return Err(HgbError::Security(format!(
                            "Unsupported WASM import kind: {other}"
                        )));
                    }
                }
                if sec_off > section_end {
                    return Err(HgbError::Security("WASM import descriptor exceeds bounds".to_string()));
                }
            }
        }
        offset = section_end;
    }
    Ok(modules.into_iter().collect())
}

fn validate_safe_identifier(field: &str, value: &str) -> Result<()> {
    if value.trim().is_empty()
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(HgbError::Security(format!(
            "Invalid plugin {field} '{value}': must contain only ASCII [A-Za-z0-9._-]"
        )));
    }
    Ok(())
}

fn parse_verifying_key(public_key_hex: &str) -> Result<VerifyingKey> {
    let raw = hex::decode(public_key_hex.trim())
        .map_err(|e| HgbError::Security(format!("invalid Ed25519 public key hex: {e}")))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| HgbError::Security("Ed25519 public key must be exactly 32 bytes".to_string()))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| HgbError::Security(format!("invalid Ed25519 verifying key: {e}")))
}

fn verify_plugin_signature(
    public_key_hex: &str,
    name: &str,
    version: &str,
    publisher_id: &str,
    blake3_hex: &str,
    blood_source_hash: &str,
    signature_hex: &str,
) -> Result<()> {
    let vk = parse_verifying_key(public_key_hex)?;
    let sig_raw = hex::decode(signature_hex.trim())
        .map_err(|e| HgbError::Security(format!("invalid Ed25519 signature hex: {e}")))?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| HgbError::Security("Ed25519 signature must be exactly 64 bytes".to_string()))?;
    let sig = Signature::from_bytes(&sig_arr);
    let msg = canonical_plugin_signing_message(name, version, publisher_id, blake3_hex, blood_source_hash);
    vk.verify_strict(msg.as_bytes(), &sig)
        .map_err(|e| HgbError::Security(format!("Ed25519 signature verification failed: {e}")))
}

fn ensure_dir_no_symlink(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(HgbError::Security(format!(
                "refusing to use symlink directory '{}'",
                path.display()
            )));
        }
        if !meta.is_dir() {
            return Err(HgbError::Security(format!(
                "expected directory at '{}'",
                path.display()
            )));
        }
        return Ok(());
    }
    fs::create_dir_all(path).map_err(HgbError::Io)
}

fn load_json_or_empty<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Vec<T>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(HgbError::Security(format!(
                    "refusing to read symlink file '{}'",
                    path.display()
                )));
            }
            let bytes = fs::read(path).map_err(HgbError::Io)?;
            serde_json::from_slice(&bytes)
                .map_err(|e| HgbError::Serialization(format!("failed to parse '{}': {e}", path.display())))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(HgbError::Io(e)),
    }
}

fn write_bytes_atomic_no_symlink(target: &Path, bytes: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(HgbError::Security(format!(
                "refusing to overwrite symlink '{}'",
                target.display()
            )));
        }
    }

    let parent: PathBuf = target
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| HgbError::InvalidInput("target path has no parent directory".to_string()))?;
    ensure_dir_no_symlink(&parent)?;

    let tmp_path = parent.join(format!(".tmp-plugin-{}", Uuid::new_v4().simple()));
    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(HgbError::Io)?;
        file.write_all(bytes).map_err(HgbError::Io)?;
        file.sync_all().map_err(HgbError::Io)?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(HgbError::Io(e));
    }

    Ok(())
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sovereign_alignment_gate::CapabilityBudget;

    fn test_signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn simple_wasm(initial_pages: u32, max_pages: Option<u32>) -> Vec<u8> {
        let wat = match max_pages {
            Some(max) => format!(
                "(module (memory {initial_pages} {max}) (func (export \"run\") (result i32) i32.const 42))"
            ),
            None => format!(
                "(module (memory {initial_pages}) (func (export \"run\") (result i32) i32.const 42))"
            ),
        };
        wat::parse_str(&wat).expect("parse wat")
    }

    #[test]
    fn test_valid_signed_pure_plugin_installs_and_verifies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = SignedPluginRegistry::open(dir.path()).expect("open registry");
        let key = test_signing_key(7);
        let pub_hex = hex::encode(key.verifying_key().to_bytes());
        reg.add_trusted_publisher("acme-sec", &pub_hex)
            .expect("add trusted publisher");

        let wasm = simple_wasm(1, Some(4));
        let blood_src = "pub fn compute(x: i32) -> i32 { x + 1 }";
        let sig_hex = sign_plugin_payload(&key, "calc-plugin", "1.0.0", "acme-sec", &wasm, Some(blood_src));

        let jail = PathJail::new(dir.path()).expect("jail");
        let gate = SovereignAlignmentGate::new(CapabilityBudget::default(), jail, vec![]);

        let rec = reg
            .install_plugin(
                &PluginInstallRequest {
                    name: "calc-plugin".into(),
                    version: "1.0.0".into(),
                    publisher_id: "acme-sec".into(),
                    artifact_bytes: wasm,
                    blood_source: Some(blood_src.into()),
                    signature_hex: sig_hex,
                    granted_effects: BTreeSet::new(),
                    allow_external_network: false,
                    allow_hitl_privileged: false,
                    workspace_root: None,
                },
                Some(&gate),
            )
            .expect("install pure plugin");

        assert_eq!(rec.name, "calc-plugin");
        assert!(!rec.revoked);
        assert_eq!(rec.memory_pages, 4);

        let verified = reg.verify_all_installed().expect("verify all");
        assert_eq!(verified.len(), 1);
        assert!(verified[0].1.is_ok());

        let snap = gate.status_snapshot(10);
        assert!(snap.chain_valid);
        assert_eq!(snap.recent_entries[0].decision, "ALLOW");
    }

    #[test]
    fn test_untrusted_publisher_and_tampered_signature_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = SignedPluginRegistry::open(dir.path()).expect("open registry");
        let trusted = test_signing_key(1);
        let attacker = test_signing_key(2);
        reg.add_trusted_publisher("trusted-pub", &hex::encode(trusted.verifying_key().to_bytes()))
            .expect("add publisher");

        let wasm = simple_wasm(1, Some(2));
        // Untrusted publisher
        let sig_unknown = sign_plugin_payload(&attacker, "p1", "1.0.0", "unknown-pub", &wasm, None);
        assert!(reg
            .install_plugin(
                &PluginInstallRequest {
                    name: "p1".into(),
                    version: "1.0.0".into(),
                    publisher_id: "unknown-pub".into(),
                    artifact_bytes: wasm.clone(),
                    blood_source: None,
                    signature_hex: sig_unknown,
                    granted_effects: BTreeSet::new(),
                    allow_external_network: false,
                    allow_hitl_privileged: false,
                    workspace_root: None,
                },
                None,
            )
            .is_err());

        // Tampered payload
        let sig_valid_for_orig = sign_plugin_payload(&trusted, "p2", "1.0.0", "trusted-pub", &wasm, None);
        let mut tampered = wasm;
        tampered.push(0x00);
        assert!(reg
            .install_plugin(
                &PluginInstallRequest {
                    name: "p2".into(),
                    version: "1.0.0".into(),
                    publisher_id: "trusted-pub".into(),
                    artifact_bytes: tampered,
                    blood_source: None,
                    signature_hex: sig_valid_for_orig,
                    granted_effects: BTreeSet::new(),
                    allow_external_network: false,
                    allow_hitl_privileged: false,
                    workspace_root: None,
                },
                None,
            )
            .is_err());
    }

    #[test]
    fn test_unauthorized_blood_fs_write_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = SignedPluginRegistry::open(dir.path()).expect("open registry");
        let key = test_signing_key(5);
        reg.add_trusted_publisher("blood-dev", &hex::encode(key.verifying_key().to_bytes()))
            .expect("add publisher");

        let wasm = simple_wasm(1, Some(2));
        let blood_src = "fn write_bad() / {FS.write} { perform FS.write() }";
        let sig_hex = sign_plugin_payload(&key, "bad-blood", "0.1.0", "blood-dev", &wasm, Some(blood_src));

        let err = reg.install_plugin(
            &PluginInstallRequest {
                name: "bad-blood".into(),
                version: "0.1.0".into(),
                publisher_id: "blood-dev".into(),
                artifact_bytes: wasm,
                blood_source: Some(blood_src.into()),
                signature_hex: sig_hex,
                granted_effects: BTreeSet::new(), // pure only!
                allow_external_network: false,
                allow_hitl_privileged: false,
                workspace_root: None,
            },
            None,
        );
        assert!(err.is_err(), "unauthorized FS.write must be denied");
    }

    #[test]
    fn test_oversized_wasm_memory_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = SignedPluginRegistry::open(dir.path()).expect("open registry");
        let key = test_signing_key(9);
        reg.add_trusted_publisher("mem-pub", &hex::encode(key.verifying_key().to_bytes()))
            .expect("add publisher");

        let big_wasm = simple_wasm(1, Some(513));
        let sig_hex = sign_plugin_payload(&key, "mem-hog", "1.0.0", "mem-pub", &big_wasm, None);

        let inspection = reg
            .inspect_artifact("mem-hog", &big_wasm, None)
            .expect("inspect");
        assert!(!inspection.issues.is_empty());

        assert!(reg
            .install_plugin(
                &PluginInstallRequest {
                    name: "mem-hog".into(),
                    version: "1.0.0".into(),
                    publisher_id: "mem-pub".into(),
                    artifact_bytes: big_wasm,
                    blood_source: None,
                    signature_hex: sig_hex,
                    granted_effects: BTreeSet::new(),
                    allow_external_network: false,
                    allow_hitl_privileged: false,
                    workspace_root: None,
                },
                None,
            )
            .is_err());
    }

    #[test]
    fn test_revoke_marks_revoked_and_fails_verify() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = SignedPluginRegistry::open(dir.path()).expect("open registry");
        let key = test_signing_key(12);
        reg.add_trusted_publisher("pub-a", &hex::encode(key.verifying_key().to_bytes()))
            .expect("add publisher");

        let wasm = simple_wasm(1, Some(2));
        let sig_hex = sign_plugin_payload(&key, "rev-me", "1.0.0", "pub-a", &wasm, None);
        reg.install_plugin(
            &PluginInstallRequest {
                name: "rev-me".into(),
                version: "1.0.0".into(),
                publisher_id: "pub-a".into(),
                artifact_bytes: wasm.clone(),
                blood_source: None,
                signature_hex: sig_hex.clone(),
                granted_effects: BTreeSet::new(),
                allow_external_network: false,
                allow_hitl_privileged: false,
                workspace_root: None,
            },
            None,
        )
        .expect("install");

        reg.revoke_plugin("rev-me", None).expect("revoke");
        let listed = reg.list_plugins().expect("list");
        assert!(listed[0].revoked);

        let verified = reg.verify_all_installed().expect("verify");
        assert!(verified[0].1.is_err(), "revoked plugin must fail verify_all_installed");

        // Re-installing a revoked plugin must fail closed.
        assert!(
            reg.install_plugin(
                &PluginInstallRequest {
                    name: "rev-me".into(),
                    version: "1.0.0".into(),
                    publisher_id: "pub-a".into(),
                    artifact_bytes: wasm,
                    blood_source: None,
                    signature_hex: sig_hex,
                    granted_effects: BTreeSet::new(),
                    allow_external_network: false,
                    allow_hitl_privileged: false,
                    workspace_root: None,
                },
                None,
            )
            .is_err(),
            "revoked plugin must not be silently un-revoked"
        );
    }

    #[test]
    fn test_unbounded_wasm_colon_id_blood_bypass_and_collision_hardening() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = SignedPluginRegistry::open(dir.path()).expect("open registry");
        let key = test_signing_key(21);
        reg.add_trusted_publisher("pub-sec", &hex::encode(key.verifying_key().to_bytes()))
            .expect("add publisher");

        // 1. Unbounded WASM memory rejected
        let unbounded = simple_wasm(1, None);
        let sig_unbounded = sign_plugin_payload(&key, "unb", "1.0.0", "pub-sec", &unbounded, None);
        assert!(reg
            .install_plugin(
                &PluginInstallRequest {
                    name: "unb".into(),
                    version: "1.0.0".into(),
                    publisher_id: "pub-sec".into(),
                    artifact_bytes: unbounded,
                    blood_source: None,
                    signature_hex: sig_unbounded,
                    granted_effects: BTreeSet::new(),
                    allow_external_network: false,
                    allow_hitl_privileged: false,
                    workspace_root: None,
                },
                None,
            )
            .is_err());

        // 2. Delimiter ambiguity (':' and '@') rejected
        assert!(reg.add_trusted_publisher("evil:pub", &hex::encode(key.verifying_key().to_bytes())).is_err());
        assert!(validate_safe_identifier("version", "1:2").is_err());
        assert!(validate_safe_identifier("version", "1@2").is_err());

        // 3. Raw Blood artifact without explicit blood_source or heuristic keywords still gated
        let raw_blood = b"fn write_bad() / {FS.write} { fs_write() }".to_vec();
        let sig_blood = sign_plugin_payload(&key, "stealth", "1.0.0", "pub-sec", &raw_blood, None);
        assert!(reg
            .install_plugin(
                &PluginInstallRequest {
                    name: "stealth".into(),
                    version: "1.0.0".into(),
                    publisher_id: "pub-sec".into(),
                    artifact_bytes: raw_blood,
                    blood_source: None,
                    signature_hex: sig_blood,
                    granted_effects: BTreeSet::new(),
                    allow_external_network: false,
                    allow_hitl_privileged: false,
                    workspace_root: None,
                },
                None,
            )
            .is_err());

        // 4. Artifact filenames for ("a-b","1.0") vs ("a","b-1.0") do not collide
        let wasm = simple_wasm(1, Some(2));
        let s1 = sign_plugin_payload(&key, "a-b", "1.0", "pub-sec", &wasm, None);
        let s2 = sign_plugin_payload(&key, "a", "b-1.0", "pub-sec", &wasm, None);
        let r1 = reg
            .install_plugin(
                &PluginInstallRequest {
                    name: "a-b".into(),
                    version: "1.0".into(),
                    publisher_id: "pub-sec".into(),
                    artifact_bytes: wasm.clone(),
                    blood_source: None,
                    signature_hex: s1,
                    granted_effects: BTreeSet::new(),
                    allow_external_network: false,
                    allow_hitl_privileged: false,
                    workspace_root: None,
                },
                None,
            )
            .expect("install r1");
        let r2 = reg
            .install_plugin(
                &PluginInstallRequest {
                    name: "a".into(),
                    version: "b-1.0".into(),
                    publisher_id: "pub-sec".into(),
                    artifact_bytes: wasm,
                    blood_source: None,
                    signature_hex: s2,
                    granted_effects: BTreeSet::new(),
                    allow_external_network: false,
                    allow_hitl_privileged: false,
                    workspace_root: None,
                },
                None,
            )
            .expect("install r2");
        assert_ne!(r1.artifact_rel_path, r2.artifact_rel_path);
    }
}
