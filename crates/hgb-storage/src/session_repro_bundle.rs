//! # Portable Encrypted Session & Repro Bundles (`.hgbbundle`)
//!
//! Exports, verifies, loads, and dry-run replays portable Hagibis session bundles
//! containing prompts, Chrono Diff snapshots, Blood replay tokens, contract reports,
//! and BLAKE3-linked audit slices.
//!
//! ## Security Invariants
//! - Strict zip-slip defense via [`validate_bundle_rel_path`] on both export and verify.
//! - Automatic outbound DLP scrubbing via [`EgressDlpFirewall`] when `redact == true`,
//!   executed before serialization or encryption so raw secrets never hit disk.
//! - Encrypt-then-MAC using BLAKE3 keyed hashing (`BUNDLE_KDF_ROUNDS` rounds with
//!   16-byte random salt and domain-separated subkeys) and BLAKE3 XOF keystream.
//! - Constant-time MAC verification (`blake3::Hash::eq`) occurs strictly before
//!   decryption; derived keys are explicitly overwritten with zeros before return.
//! - Bounded reads (`MAX_BUNDLE_BYTES`) and `symlink_metadata` checks prevent DoS
//!   and symlink-following attacks.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path};

use hgb_core::egress_dlp_firewall::EgressDlpFirewall;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Canonical bundle format identifier.
pub const HGB_BUNDLE_FORMAT: &str = "hgbbundle-v1";
/// Maximum accepted serialized bundle size (16 MiB).
pub const MAX_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
/// Number of iterated keyed BLAKE3 KDF rounds used for passphrase derivation.
pub const BUNDLE_KDF_ROUNDS: u32 = 10_000;

/// Single conversation prompt entry stored in a session repro bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundlePromptEntry {
    pub role: String,
    pub content: String,
    pub ts_ms: u64,
    pub model: Option<String>,
}

/// Relative workspace diff snapshot stored in a session repro bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleDiffSnapshot {
    pub rel_path: String,
    pub diff_text: String,
    pub checkpoint_id: Option<String>,
}

/// Entry from a BLAKE3-chained governance audit slice.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleAuditSliceEntry {
    pub index: u64,
    pub prev_hash: String,
    pub entry_hash: String,
    pub action: String,
    pub decision: String,
    pub ts_ms: u64,
}

/// Decrypted/unencrypted inner payload of a `.hgbbundle` archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionBundlePayload {
    pub bundle_version: u32,
    pub created_at_ms: u64,
    pub workspace_label: String,
    pub dlp_scrubbed: bool,
    pub dlp_redactions: usize,
    pub prompts: Vec<BundlePromptEntry>,
    pub chrono_snapshots: Vec<BundleDiffSnapshot>,
    pub blood_replay_tokens: Vec<String>,
    pub contract_reports_json: Vec<serde_json::Value>,
    pub audit_chain_entries: Vec<BundleAuditSliceEntry>,
}

/// Integrity and metadata manifest accompanying a `.hgbbundle` envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleManifest {
    pub format: String,
    pub encrypted: bool,
    pub payload_blake3: String,
    pub audit_chain_valid: bool,
    pub entry_count: usize,
    pub created_at_ms: u64,
    pub salt_hex: Option<String>,
    pub mac_hex: Option<String>,
}

/// On-disk JSON envelope for `.hgbbundle` files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleEnvelope {
    pub manifest: BundleManifest,
    pub payload_json: Option<String>,
    pub ciphertext_hex: Option<String>,
}

/// Outcome of verifying a `.hgbbundle` file on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleVerificationReport {
    pub ok: bool,
    pub encrypted: bool,
    pub payload_blake3_valid: bool,
    pub mac_valid: Option<bool>,
    pub audit_chain_valid: bool,
    pub safe_paths: bool,
    pub entry_count: usize,
    pub issues: Vec<String>,
}

/// Side-effect-free replay plan derived from a validated bundle payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleReplayPlan {
    pub workspace_label: String,
    pub prompt_steps: usize,
    pub snapshot_paths: Vec<String>,
    pub blood_replay_tokens: Vec<String>,
    pub contract_reports_count: usize,
    pub dry_run: bool,
    pub warnings: Vec<String>,
}

/// Strictly validate a bundle-relative path to prevent zip-slip, traversal,
/// NUL-byte injection, absolute paths, Windows prefixes, and symlink indicators.
pub fn validate_bundle_rel_path(raw: &str) -> Result<(), String> {
    if raw.trim().is_empty() {
        return Err("bundle relative path must not be empty".to_string());
    }
    if raw.contains('\0') {
        return Err("bundle relative path contains NUL byte".to_string());
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("bundle relative path contains control character".to_string());
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(format!("bundle relative path must not be absolute: '{raw}'"));
    }
    if raw.contains('\\') {
        return Err(format!(
            "bundle relative path must not contain backslashes: '{raw}'"
        ));
    }
    if raw.contains("->") {
        return Err(format!(
            "bundle relative path contains symlink indicator: '{raw}'"
        ));
    }

    // Reject Windows drive prefixes such as `C:` or `c:/foo`.
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!(
            "bundle relative path must not contain Windows drive prefix: '{raw}'"
        ));
    }

    // Explicit segment check for traversal regardless of host OS separator rules.
    if raw.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "bundle relative path contains parent traversal ('..'): '{raw}'"
        ));
    }

    let mut has_normal = false;
    for comp in Path::new(raw).components() {
        match comp {
            Component::ParentDir => {
                return Err(format!(
                    "bundle relative path contains parent traversal ('..'): '{raw}'"
                ));
            }
            Component::RootDir => {
                return Err(format!(
                    "bundle relative path contains root directory: '{raw}'"
                ));
            }
            Component::Prefix(_) => {
                return Err(format!(
                    "bundle relative path contains path prefix: '{raw}'"
                ));
            }
            Component::CurDir => {}
            Component::Normal(_) => {
                has_normal = true;
            }
        }
    }

    if !has_normal {
        return Err(format!(
            "bundle relative path must contain a normal file component: '{raw}'"
        ));
    }

    Ok(())
}

/// Verify `prev_hash` linkage and 64-hex-character BLAKE3 digests across an audit slice.
pub fn verify_audit_slice(entries: &[BundleAuditSliceEntry]) -> bool {
    let is_hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());

    for (pos, entry) in entries.iter().enumerate() {
        if !is_hex64(&entry.prev_hash) || !is_hex64(&entry.entry_hash) {
            return false;
        }
        if pos > 0 {
            let prev = &entries[pos - 1];
            if entry.index <= prev.index {
                return false;
            }
            if !entry.prev_hash.eq_ignore_ascii_case(&prev.entry_hash) {
                return false;
            }
        }
    }

    true
}

/// Export a session repro bundle to `out_path`, optionally scrubbing secrets via
/// [`EgressDlpFirewall`] and applying Encrypt-then-MAC with a passphrase.
pub fn export_bundle(
    mut payload: SessionBundlePayload,
    out_path: &Path,
    redact: bool,
    passphrase: Option<&str>,
) -> Result<BundleManifest, String> {
    if path_has_nul(out_path) {
        return Err("bundle output path contains NUL byte".to_string());
    }
    ensure_not_symlink(out_path, "output")?;

    // Validate all snapshot paths before redacting, serializing, or writing.
    for snap in &payload.chrono_snapshots {
        validate_bundle_rel_path(&snap.rel_path)?;
    }

    if redact {
        let mut fw = EgressDlpFirewall::default();
        let mut redactions = 0usize;
        for prompt in &mut payload.prompts {
            let res = fw.scan_and_redact(&prompt.content);
            redactions = redactions.saturating_add(res.redacted_count);
            prompt.content = res.redacted_text;
        }
        for snap in &mut payload.chrono_snapshots {
            let res = fw.scan_and_redact(&snap.diff_text);
            redactions = redactions.saturating_add(res.redacted_count);
            snap.diff_text = res.redacted_text;
        }
        payload.dlp_scrubbed = true;
        payload.dlp_redactions = payload.dlp_redactions.saturating_add(redactions);
    }

    let audit_chain_valid = verify_audit_slice(&payload.audit_chain_entries);
    let entry_count = count_payload_entries(&payload);
    let created_at_ms = payload.created_at_ms;

    let mut payload_json = serde_json::to_string(&payload)
        .map_err(|e| format!("failed to serialize bundle payload: {e}"))?;
    let payload_blake3 = blake3::hash(payload_json.as_bytes()).to_hex().to_string();

    let mut envelope = match passphrase {
        None => {
            let json = std::mem::take(&mut payload_json);
            BundleEnvelope {
                manifest: BundleManifest {
                    format: HGB_BUNDLE_FORMAT.to_string(),
                    encrypted: false,
                    payload_blake3,
                    audit_chain_valid,
                    entry_count,
                    created_at_ms,
                    salt_hex: None,
                    mac_hex: None,
                },
                payload_json: Some(json),
                ciphertext_hex: None,
            }
        }
        Some(pw) => {
            if pw.is_empty() {
                zeroize_string(&mut payload_json);
                return Err("bundle encryption passphrase must not be empty".to_string());
            }
            let salt: [u8; 16] = *Uuid::new_v4().as_bytes();
            let mut pw_bytes = pw.as_bytes().to_vec();
            let (mut enc_key, mut mac_key) = derive_bundle_keys_bytes(&pw_bytes, &salt);
            zeroize_bytes(&mut pw_bytes);
            let ciphertext = apply_xof_stream(&enc_key, &salt, payload_json.as_bytes());
            zeroize_string(&mut payload_json);

            let mut manifest = BundleManifest {
                format: HGB_BUNDLE_FORMAT.to_string(),
                encrypted: true,
                payload_blake3,
                audit_chain_valid,
                entry_count,
                created_at_ms,
                salt_hex: Some(hex::encode(salt)),
                mac_hex: None,
            };

            let mac = compute_bundle_mac(&mac_key, &manifest, &salt, &ciphertext);
            zeroize_key(&mut enc_key);
            zeroize_key(&mut mac_key);
            manifest.mac_hex = Some(mac.to_hex().to_string());

            BundleEnvelope {
                manifest,
                payload_json: None,
                ciphertext_hex: Some(hex::encode(ciphertext)),
            }
        }
    };
    zeroize_string(&mut payload_json);

    let encoded_res = serde_json::to_vec(&envelope)
        .map_err(|e| format!("failed to serialize bundle envelope: {e}"));
    if let Some(ref mut pj) = envelope.payload_json {
        zeroize_string(pj);
    }
    let encoded = encoded_res?;
    if encoded.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "bundle exceeds MAX_BUNDLE_BYTES ({} > {})",
            encoded.len(),
            MAX_BUNDLE_BYTES
        ));
    }

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_no_symlink_ancestors(parent, "output parent")?;
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create bundle output directory: {e}"))?;
            ensure_no_symlink_ancestors(parent, "output parent")?;
        }
    }

    write_bundle_safely(out_path, &encoded)?;
    Ok(envelope.manifest)
}

/// Verify integrity, optional Encrypt-then-MAC authentication, audit chain linkage,
/// and snapshot path safety for a `.hgbbundle` file without mutating disk state.
pub fn verify_bundle_file(
    path: &Path,
    passphrase: Option<&str>,
) -> Result<BundleVerificationReport, String> {
    let envelope = read_bundle_bounded(path)?;
    let manifest = &envelope.manifest;
    let mut issues = Vec::new();
    let mut payload_blake3_valid = false;
    let mut mac_valid: Option<bool> = None;
    let mut audit_chain_valid = manifest.audit_chain_valid;
    let mut safe_paths = true;

    if manifest.format != HGB_BUNDLE_FORMAT {
        issues.push(format!(
            "unsupported bundle format '{}', expected '{}'",
            manifest.format, HGB_BUNDLE_FORMAT
        ));
    }

    if manifest.encrypted {
        match verify_and_decrypt_envelope(&envelope, passphrase) {
            DecryptOutcome::MissingPassphrase => {
                issues.push("passphrase required to verify encrypted bundle".to_string());
            }
            DecryptOutcome::Malformed(msg) => {
                mac_valid = Some(false);
                issues.push(msg);
            }
            DecryptOutcome::MacMismatch => {
                mac_valid = Some(false);
                issues.push(
                    "MAC verification failed (wrong passphrase or tampered ciphertext/manifest)"
                        .to_string(),
                );
            }
            DecryptOutcome::Authenticated(mut plaintext) => {
                mac_valid = Some(true);
                let actual_hash = blake3::hash(&plaintext).to_hex().to_string();
                if actual_hash.eq_ignore_ascii_case(&manifest.payload_blake3) {
                    payload_blake3_valid = true;
                } else {
                    issues.push("payload BLAKE3 digest mismatch".to_string());
                }
                inspect_payload_bytes(
                    &plaintext,
                    manifest.audit_chain_valid,
                    manifest.entry_count,
                    &mut audit_chain_valid,
                    &mut safe_paths,
                    &mut issues,
                );
                zeroize_bytes(&mut plaintext);
            }
        }
    } else {
        if envelope.ciphertext_hex.is_some() {
            issues.push("unencrypted bundle must not contain ciphertext_hex".to_string());
        }
        match &envelope.payload_json {
            None => {
                issues.push("unencrypted bundle is missing payload_json".to_string());
            }
            Some(json) => {
                let actual_hash = blake3::hash(json.as_bytes()).to_hex().to_string();
                if actual_hash.eq_ignore_ascii_case(&manifest.payload_blake3) {
                    payload_blake3_valid = true;
                } else {
                    issues.push("payload BLAKE3 digest mismatch".to_string());
                }
                inspect_payload_bytes(
                    json.as_bytes(),
                    manifest.audit_chain_valid,
                    manifest.entry_count,
                    &mut audit_chain_valid,
                    &mut safe_paths,
                    &mut issues,
                );
            }
        }
    }

    let ok = issues.is_empty()
        && payload_blake3_valid
        && mac_valid.unwrap_or(true)
        && audit_chain_valid
        && safe_paths;

    Ok(BundleVerificationReport {
        ok,
        encrypted: manifest.encrypted,
        payload_blake3_valid,
        mac_valid,
        audit_chain_valid,
        safe_paths,
        entry_count: manifest.entry_count,
        issues,
    })
}

/// Verify and load a `.hgbbundle` file, decrypting only after constant-time MAC verification.
/// Rejects unsupported formats, invalid MACs, BLAKE3 mismatches, and traversal paths.
pub fn load_bundle_file(
    path: &Path,
    passphrase: Option<&str>,
) -> Result<(BundleManifest, SessionBundlePayload), String> {
    let envelope = read_bundle_bounded(path)?;
    if envelope.manifest.format != HGB_BUNDLE_FORMAT {
        return Err(format!(
            "unsupported bundle format '{}', expected '{}'",
            envelope.manifest.format, HGB_BUNDLE_FORMAT
        ));
    }

    let mut plaintext = if envelope.manifest.encrypted {
        match verify_and_decrypt_envelope(&envelope, passphrase) {
            DecryptOutcome::MissingPassphrase => {
                return Err("passphrase required to load encrypted bundle".to_string());
            }
            DecryptOutcome::Malformed(msg) => return Err(msg),
            DecryptOutcome::MacMismatch => {
                return Err(
                    "MAC verification failed (wrong passphrase or tampered ciphertext/manifest)"
                        .to_string(),
                );
            }
            DecryptOutcome::Authenticated(bytes) => bytes,
        }
    } else {
        if envelope.ciphertext_hex.is_some() {
            return Err("unencrypted bundle must not contain ciphertext_hex".to_string());
        }
        envelope
            .payload_json
            .as_ref()
            .ok_or_else(|| "unencrypted bundle is missing payload_json".to_string())?
            .as_bytes()
            .to_vec()
    };

    let actual_hash = blake3::hash(&plaintext).to_hex().to_string();
    if !actual_hash.eq_ignore_ascii_case(&envelope.manifest.payload_blake3) {
        zeroize_bytes(&mut plaintext);
        return Err("payload BLAKE3 digest mismatch".to_string());
    }

    let payload_res: Result<SessionBundlePayload, String> = serde_json::from_slice(&plaintext)
        .map_err(|e| format!("failed to deserialize bundle payload: {e}"));
    zeroize_bytes(&mut plaintext);
    let payload = payload_res?;

    let actual_entry_count = count_payload_entries(&payload);
    if actual_entry_count != envelope.manifest.entry_count {
        return Err(format!(
            "manifest entry_count mismatch (manifest={}, actual={})",
            envelope.manifest.entry_count, actual_entry_count
        ));
    }

    for snap in &payload.chrono_snapshots {
        validate_bundle_rel_path(&snap.rel_path)?;
    }

    Ok((envelope.manifest, payload))
}

/// Produce a deterministic, side-effect-free dry-run replay plan for a loaded bundle.
pub fn replay_bundle_dry_run(payload: &SessionBundlePayload) -> BundleReplayPlan {
    let mut warnings = Vec::new();
    let mut snapshot_paths = Vec::with_capacity(payload.chrono_snapshots.len());

    for snap in &payload.chrono_snapshots {
        if let Err(err) = validate_bundle_rel_path(&snap.rel_path) {
            warnings.push(format!("unsafe snapshot path skipped: {err}"));
        } else {
            snapshot_paths.push(snap.rel_path.clone());
        }
    }

    if !payload.dlp_scrubbed {
        warnings.push("bundle payload was not DLP-scrubbed on export".to_string());
    }
    if !verify_audit_slice(&payload.audit_chain_entries) {
        warnings.push("bundle audit chain linkage is invalid".to_string());
    }

    BundleReplayPlan {
        workspace_label: payload.workspace_label.clone(),
        prompt_steps: payload.prompts.len(),
        snapshot_paths,
        blood_replay_tokens: payload.blood_replay_tokens.clone(),
        contract_reports_count: payload.contract_reports_json.len(),
        dry_run: true,
        warnings,
    }
}

enum DecryptOutcome {
    MissingPassphrase,
    Malformed(String),
    MacMismatch,
    Authenticated(Vec<u8>),
}

fn verify_and_decrypt_envelope(
    envelope: &BundleEnvelope,
    passphrase: Option<&str>,
) -> DecryptOutcome {
    let Some(pw) = passphrase else {
        return DecryptOutcome::MissingPassphrase;
    };
    if pw.is_empty() {
        return DecryptOutcome::MissingPassphrase;
    }
    if envelope.payload_json.is_some() {
        return DecryptOutcome::Malformed(
            "encrypted bundle must not contain plaintext payload_json".to_string(),
        );
    }

    let Some(salt_hex) = envelope.manifest.salt_hex.as_deref() else {
        return DecryptOutcome::Malformed("encrypted bundle is missing salt_hex".to_string());
    };
    let Some(mac_hex) = envelope.manifest.mac_hex.as_deref() else {
        return DecryptOutcome::Malformed("encrypted bundle is missing mac_hex".to_string());
    };
    let Some(ct_hex) = envelope.ciphertext_hex.as_deref() else {
        return DecryptOutcome::Malformed(
            "encrypted bundle is missing ciphertext_hex".to_string(),
        );
    };

    let salt_vec = match hex::decode(salt_hex) {
        Ok(v) if v.len() == 16 => v,
        _ => {
            return DecryptOutcome::Malformed(
                "encrypted bundle salt_hex must decode to 16 bytes".to_string(),
            );
        }
    };
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_vec);

    let mac_vec = match hex::decode(mac_hex) {
        Ok(v) if v.len() == 32 => v,
        _ => {
            return DecryptOutcome::Malformed(
                "encrypted bundle mac_hex must decode to 32 bytes".to_string(),
            );
        }
    };
    let mut expected_mac_bytes = [0u8; 32];
    expected_mac_bytes.copy_from_slice(&mac_vec);
    let expected_mac = blake3::Hash::from(expected_mac_bytes);

    let ciphertext = match hex::decode(ct_hex) {
        Ok(v) => v,
        Err(e) => {
            return DecryptOutcome::Malformed(format!(
                "encrypted bundle ciphertext_hex is invalid hex: {e}"
            ));
        }
    };

    let mut pw_bytes = pw.as_bytes().to_vec();
    let (mut enc_key, mut mac_key) = derive_bundle_keys_bytes(&pw_bytes, &salt);
    zeroize_bytes(&mut pw_bytes);
    let actual_mac = compute_bundle_mac(&mac_key, &envelope.manifest, &salt, &ciphertext);

    // Constant-time MAC verification MUST succeed before decrypting.
    if actual_mac != expected_mac {
        zeroize_key(&mut enc_key);
        zeroize_key(&mut mac_key);
        return DecryptOutcome::MacMismatch;
    }

    let plaintext = apply_xof_stream(&enc_key, &salt, &ciphertext);
    zeroize_key(&mut enc_key);
    zeroize_key(&mut mac_key);
    DecryptOutcome::Authenticated(plaintext)
}

fn inspect_payload_bytes(
    bytes: &[u8],
    manifest_audit_valid: bool,
    expected_entry_count: usize,
    audit_chain_valid: &mut bool,
    safe_paths: &mut bool,
    issues: &mut Vec<String>,
) {
    let payload: SessionBundlePayload = match serde_json::from_slice(bytes) {
        Ok(p) => p,
        Err(e) => {
            *safe_paths = false;
            *audit_chain_valid = false;
            issues.push(format!("failed to parse bundle payload JSON: {e}"));
            return;
        }
    };

    let actual_entry_count = count_payload_entries(&payload);
    if actual_entry_count != expected_entry_count {
        issues.push(format!(
            "manifest entry_count mismatch (manifest={expected_entry_count}, actual={actual_entry_count})"
        ));
    }

    for snap in &payload.chrono_snapshots {
        if let Err(err) = validate_bundle_rel_path(&snap.rel_path) {
            *safe_paths = false;
            issues.push(format!("unsafe snapshot path: {err}"));
        }
    }

    let slice_ok = verify_audit_slice(&payload.audit_chain_entries);
    *audit_chain_valid = slice_ok;
    if !slice_ok {
        issues.push("audit chain linkage verification failed".to_string());
    } else if !manifest_audit_valid {
        *audit_chain_valid = false;
        issues.push("manifest marked audit_chain_valid=false".to_string());
    }
}

fn count_payload_entries(payload: &SessionBundlePayload) -> usize {
    payload
        .prompts
        .len()
        .saturating_add(payload.chrono_snapshots.len())
        .saturating_add(payload.blood_replay_tokens.len())
        .saturating_add(payload.contract_reports_json.len())
        .saturating_add(payload.audit_chain_entries.len())
}

fn derive_bundle_keys_bytes(passphrase: &[u8], salt: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let mut initial = Vec::with_capacity(passphrase.len().saturating_add(salt.len()));
    initial.extend_from_slice(passphrase);
    initial.extend_from_slice(salt);

    let mut state = blake3::derive_key("hgbbundle-v1-kdf-master", &initial);
    zeroize_bytes(&mut initial);

    for round in 0..BUNDLE_KDF_ROUNDS {
        let mut hasher = blake3::Hasher::new_keyed(&state);
        hasher.update(salt);
        hasher.update(&round.to_le_bytes());
        hasher.update(b"hgbbundle-v1-kdf-round");
        state = *hasher.finalize().as_bytes();
    }

    let mut enc_hasher = blake3::Hasher::new_keyed(&state);
    enc_hasher.update(salt);
    enc_hasher.update(b"hgbbundle-v1-enc-subkey");
    let enc_key = *enc_hasher.finalize().as_bytes();

    let mut mac_hasher = blake3::Hasher::new_keyed(&state);
    mac_hasher.update(salt);
    mac_hasher.update(b"hgbbundle-v1-mac-subkey");
    let mac_key = *mac_hasher.finalize().as_bytes();

    zeroize_key(&mut state);
    (enc_key, mac_key)
}

fn apply_xof_stream(enc_key: &[u8; 32], salt: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_keyed(enc_key);
    hasher.update(salt);
    hasher.update(b"hgbbundle-v1-enc");
    let mut xof = hasher.finalize_xof();
    let mut out = vec![0u8; data.len()];
    xof.fill(&mut out);
    for (o, d) in out.iter_mut().zip(data.iter()) {
        *o ^= *d;
    }
    out
}

fn canonical_manifest_aad(manifest: &BundleManifest) -> Vec<u8> {
    format!(
        "{}|{}|{}|{}|{}|{}|{}",
        manifest.format,
        manifest.encrypted,
        manifest.payload_blake3,
        manifest.audit_chain_valid,
        manifest.entry_count,
        manifest.created_at_ms,
        manifest.salt_hex.as_deref().unwrap_or(""),
    )
    .into_bytes()
}

fn compute_bundle_mac(
    mac_key: &[u8; 32],
    manifest: &BundleManifest,
    salt: &[u8; 16],
    ciphertext: &[u8],
) -> blake3::Hash {
    let aad = canonical_manifest_aad(manifest);
    let mut hasher = blake3::Hasher::new_keyed(mac_key);
    hasher.update(&(aad.len() as u64).to_le_bytes());
    hasher.update(&aad);
    hasher.update(salt);
    hasher.update(&(ciphertext.len() as u64).to_le_bytes());
    hasher.update(ciphertext);
    hasher.finalize()
}

fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        *byte = 0;
        std::hint::black_box(&*byte);
    }
    std::hint::black_box(&buf);
}

fn zeroize_string(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    zeroize_bytes(&mut bytes);
}

fn zeroize_key(key: &mut [u8; 32]) {
    zeroize_bytes(key);
}

fn ensure_no_symlink_ancestors(dir: &Path, role: &str) -> Result<(), String> {
    if path_has_nul(dir) {
        return Err(format!("bundle {role} path contains NUL byte"));
    }
    for ancestor in dir.ancestors() {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to traverse symlink for bundle {role} path '{}'",
                        ancestor.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "bundle {role} component '{}' is not a directory",
                        ancestor.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "failed to inspect bundle {role} path '{}': {e}",
                    ancestor.display()
                ));
            }
        }
    }
    Ok(())
}

fn ensure_not_symlink(path: &Path, role: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "refusing to follow symlink for bundle {role} path '{}'",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "failed to inspect bundle {role} path '{}': {e}",
            path.display()
        )),
    }
}

fn read_bundle_bounded(path: &Path) -> Result<BundleEnvelope, String> {
    if path_has_nul(path) {
        return Err("bundle input path contains NUL byte".to_string());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect bundle '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to follow symlink for bundle input path '{}'",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!("bundle path '{}' is not a regular file", path.display()));
    }
    if meta.len() > MAX_BUNDLE_BYTES as u64 {
        return Err(format!(
            "bundle exceeds MAX_BUNDLE_BYTES ({} > {})",
            meta.len(),
            MAX_BUNDLE_BYTES
        ));
    }

    let file =
        File::open(path).map_err(|e| format!("failed to open bundle '{}': {e}", path.display()))?;
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_BUNDLE_BYTES));
    file.take((MAX_BUNDLE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read bundle '{}': {e}", path.display()))?;

    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "bundle exceeded MAX_BUNDLE_BYTES ({}) during read",
            MAX_BUNDLE_BYTES
        ));
    }

    serde_json::from_slice(&bytes)
        .map_err(|e| format!("failed to parse bundle envelope JSON: {e}"))
}

fn write_bundle_safely(out_path: &Path, bytes: &[u8]) -> Result<(), String> {
    if path_has_nul(out_path) {
        return Err("bundle output path contains NUL byte".to_string());
    }
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_no_symlink_ancestors(parent, "output parent")?;
        }
    }
    ensure_not_symlink(out_path, "output")?;
    let file_name = out_path
        .file_name()
        .ok_or_else(|| "bundle output path must include a file name".to_string())?
        .to_string_lossy();
    let tmp_path = out_path.with_file_name(format!(".{file_name}.{}.tmp", Uuid::new_v4().simple()));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("failed to create temporary bundle file: {e}"))?;

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write bundle file: {e}"));
    }
    drop(file);

    ensure_not_symlink(out_path, "output")?;
    if let Err(e) = fs::rename(&tmp_path, out_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to commit bundle file: {e}"));
    }
    Ok(())
}

fn path_has_nul(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().contains(&0)
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().contains('\0')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_audit_chain() -> Vec<BundleAuditSliceEntry> {
        let genesis = "0".repeat(64);
        let h1 = blake3::hash(b"entry-1").to_hex().to_string();
        let h2 = blake3::hash(b"entry-2").to_hex().to_string();
        vec![
            BundleAuditSliceEntry {
                index: 1,
                prev_hash: genesis,
                entry_hash: h1.clone(),
                action: "file:write".to_string(),
                decision: "ALLOW".to_string(),
                ts_ms: 1_700_000_001_000,
            },
            BundleAuditSliceEntry {
                index: 2,
                prev_hash: h1,
                entry_hash: h2,
                action: "dlp:egress_redacted".to_string(),
                decision: "REDACTED".to_string(),
                ts_ms: 1_700_000_002_000,
            },
        ]
    }

    fn sample_payload(secret_prompt: &str, rel_path: &str, audit: Vec<BundleAuditSliceEntry>) -> SessionBundlePayload {
        SessionBundlePayload {
            bundle_version: 1,
            created_at_ms: 1_700_000_003_000,
            workspace_label: "hagibis-repro".to_string(),
            dlp_scrubbed: false,
            dlp_redactions: 0,
            prompts: vec![BundlePromptEntry {
                role: "user".to_string(),
                content: secret_prompt.to_string(),
                ts_ms: 1_700_000_001_000,
                model: Some("qwen2.5-coder:3b".to_string()),
            }],
            chrono_snapshots: vec![BundleDiffSnapshot {
                rel_path: rel_path.to_string(),
                diff_text: format!("+const TOKEN = \"{secret_prompt}\";"),
                checkpoint_id: Some("ckpt-01".to_string()),
            }],
            blood_replay_tokens: vec!["blood:replay:abc123".to_string()],
            contract_reports_json: vec![serde_json::json!({"contract": "safe_math", "status": "ok"})],
            audit_chain_entries: audit,
        }
    }

    #[test]
    fn test_unencrypted_export_verify_and_dry_run_with_dlp_scrub() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_path = dir.path().join("session.hgbbundle");
        let raw_secret = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2");
        let payload = sample_payload(
            &format!("deploy with token {raw_secret}"),
            "crates/hgb-storage/src/lib.rs",
            valid_audit_chain(),
        );

        let manifest = export_bundle(payload, &out_path, true, None).expect("export");
        assert_eq!(manifest.format, HGB_BUNDLE_FORMAT);
        assert!(!manifest.encrypted);
        assert!(manifest.audit_chain_valid);
        assert_eq!(manifest.entry_count, 6);

        let disk_text = fs::read_to_string(&out_path).expect("read disk");
        assert!(
            !disk_text.contains(&raw_secret),
            "raw secret must NEVER appear on disk"
        );
        assert!(disk_text.contains("<HGB_REDACTED_GITHUB_TOKEN_01>"));

        let report = verify_bundle_file(&out_path, None).expect("verify");
        assert!(report.ok);
        assert!(report.payload_blake3_valid);
        assert!(report.mac_valid.is_none());
        assert!(report.audit_chain_valid);
        assert!(report.safe_paths);
        assert!(report.issues.is_empty());

        let (_, loaded) = load_bundle_file(&out_path, None).expect("load");
        assert!(loaded.dlp_scrubbed);
        assert!(loaded.dlp_redactions >= 2);
        let plan = replay_bundle_dry_run(&loaded);
        assert!(plan.dry_run);
        assert_eq!(plan.prompt_steps, 1);
        assert_eq!(plan.snapshot_paths, vec!["crates/hgb-storage/src/lib.rs"]);
        assert_eq!(plan.blood_replay_tokens.len(), 1);
        assert_eq!(plan.contract_reports_count, 1);
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn test_encrypted_export_verify_and_decrypt_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_path = dir.path().join("encrypted.hgbbundle");
        let payload = sample_payload("hello secure world", "src/main.rs", valid_audit_chain());

        let manifest = export_bundle(payload.clone(), &out_path, true, Some("correct horse battery"))
            .expect("encrypted export");
        assert!(manifest.encrypted);
        assert!(manifest.salt_hex.is_some());
        assert!(manifest.mac_hex.is_some());

        let raw_on_disk = fs::read_to_string(&out_path).expect("read");
        assert!(!raw_on_disk.contains("hello secure world"));

        let report = verify_bundle_file(&out_path, Some("correct horse battery")).expect("verify");
        assert!(report.ok);
        assert!(report.encrypted);
        assert_eq!(report.mac_valid, Some(true));
        assert!(report.payload_blake3_valid);
        assert!(report.audit_chain_valid);
        assert!(report.safe_paths);

        let (loaded_manifest, loaded_payload) =
            load_bundle_file(&out_path, Some("correct horse battery")).expect("load");
        assert_eq!(loaded_manifest.payload_blake3, manifest.payload_blake3);
        assert_eq!(loaded_payload.workspace_label, payload.workspace_label);
        assert_eq!(loaded_payload.prompts[0].content, "hello secure world");
        assert!(loaded_payload.dlp_scrubbed);
    }

    #[test]
    fn test_wrong_passphrase_rejected_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_path = dir.path().join("pw.hgbbundle");
        let payload = sample_payload("sensitive prompt", "src/lib.rs", valid_audit_chain());

        export_bundle(payload, &out_path, true, Some("right-passphrase")).expect("export");

        let report = verify_bundle_file(&out_path, Some("wrong-passphrase")).expect("verify");
        assert!(!report.ok);
        assert_eq!(report.mac_valid, Some(false));
        assert!(!report.payload_blake3_valid);
        assert!(!report.issues.is_empty());

        assert!(load_bundle_file(&out_path, Some("wrong-passphrase")).is_err());
        assert!(load_bundle_file(&out_path, None).is_err());
    }

    #[test]
    fn test_tampered_ciphertext_or_mac_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_path = dir.path().join("tamper.hgbbundle");
        let payload = sample_payload("integrity test", "src/lib.rs", valid_audit_chain());

        export_bundle(payload, &out_path, true, Some("bundle-secret")).expect("export");

        let mut env: BundleEnvelope =
            serde_json::from_slice(&fs::read(&out_path).expect("read")).expect("parse");
        let ct = env.ciphertext_hex.as_mut().expect("ciphertext");
        let first = ct.as_bytes()[0];
        let flipped = if first == b'0' { b'1' } else { b'0' };
        let mut new_ct = ct.clone().into_bytes();
        new_ct[0] = flipped;
        *ct = String::from_utf8(new_ct).expect("utf8");
        fs::write(&out_path, serde_json::to_vec(&env).expect("ser")).expect("write");

        let report = verify_bundle_file(&out_path, Some("bundle-secret")).expect("verify");
        assert!(!report.ok);
        assert_eq!(report.mac_valid, Some(false));
        assert!(!report.payload_blake3_valid);
        assert!(load_bundle_file(&out_path, Some("bundle-secret")).is_err());
    }

    #[test]
    fn test_traversal_path_rejected_on_export_and_verify() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_path = dir.path().join("traversal.hgbbundle");
        let bad_payload = sample_payload("diff check", "../escape.rs", valid_audit_chain());

        assert!(export_bundle(bad_payload.clone(), &out_path, true, None).is_err());
        assert!(validate_bundle_rel_path("../escape.rs").is_err());
        assert!(validate_bundle_rel_path("C:/windows/system32/cmd.exe").is_err());
        assert!(validate_bundle_rel_path("a\\b\\c.rs").is_err());
        assert!(validate_bundle_rel_path("a\0b.rs").is_err());
        assert!(validate_bundle_rel_path("/etc/passwd").is_err());

        // Craft a raw on-disk envelope with valid BLAKE3 digest but traversal path.
        let json = serde_json::to_string(&bad_payload).expect("ser");
        let env = BundleEnvelope {
            manifest: BundleManifest {
                format: HGB_BUNDLE_FORMAT.to_string(),
                encrypted: false,
                payload_blake3: blake3::hash(json.as_bytes()).to_hex().to_string(),
                audit_chain_valid: true,
                entry_count: count_payload_entries(&bad_payload),
                created_at_ms: bad_payload.created_at_ms,
                salt_hex: None,
                mac_hex: None,
            },
            payload_json: Some(json),
            ciphertext_hex: None,
        };
        fs::write(&out_path, serde_json::to_vec(&env).expect("ser env")).expect("write");

        let report = verify_bundle_file(&out_path, None).expect("verify");
        assert!(!report.ok);
        assert!(!report.safe_paths);
        assert!(report.payload_blake3_valid);
        assert!(load_bundle_file(&out_path, None).is_err());
    }

    #[test]
    fn test_broken_audit_chain_flagged_invalid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_path = dir.path().join("broken_audit.hgbbundle");
        let mut chain = valid_audit_chain();
        chain[1].prev_hash = "f".repeat(64); // Break linkage with entry 1.
        assert!(!verify_audit_slice(&chain));

        let payload = sample_payload("audit test", "src/audit.rs", chain);
        let manifest = export_bundle(payload, &out_path, true, None).expect("export");
        assert!(!manifest.audit_chain_valid);

        let report = verify_bundle_file(&out_path, None).expect("verify");
        assert!(!report.ok);
        assert!(!report.audit_chain_valid);
        assert!(report.payload_blake3_valid);
        assert!(report.safe_paths);
    }

    #[test]
    fn test_manifest_entry_count_mismatch_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_path = dir.path().join("bad_count.hgbbundle");
        let payload = sample_payload("count check", "src/lib.rs", valid_audit_chain());
        let json = serde_json::to_string(&payload).expect("ser");
        let env = BundleEnvelope {
            manifest: BundleManifest {
                format: HGB_BUNDLE_FORMAT.to_string(),
                encrypted: false,
                payload_blake3: blake3::hash(json.as_bytes()).to_hex().to_string(),
                audit_chain_valid: true,
                entry_count: count_payload_entries(&payload) + 99,
                created_at_ms: payload.created_at_ms,
                salt_hex: None,
                mac_hex: None,
            },
            payload_json: Some(json),
            ciphertext_hex: None,
        };
        fs::write(&out_path, serde_json::to_vec(&env).expect("ser env")).expect("write");

        let report = verify_bundle_file(&out_path, None).expect("verify");
        assert!(!report.ok);
        assert!(
            report.issues.iter().any(|i| i.contains("entry_count")),
            "expected entry_count issue, got: {:?}",
            report.issues
        );
        let err = load_bundle_file(&out_path, None).expect_err("must reject mismatched entry_count");
        assert!(err.contains("entry_count"), "unexpected error: {err}");
    }

    #[cfg(unix)]
    #[test]
    fn test_export_rejects_symlink_parent_directory() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().expect("tempdir");
        let real_sub = dir.path().join("real");
        fs::create_dir_all(&real_sub).expect("mkdir real");
        let link_sub = dir.path().join("link_parent");
        symlink(&real_sub, &link_sub).expect("create symlink dir");
        let out_path = link_sub.join("out.hgbbundle");
        let payload = sample_payload("symlink check", "src/lib.rs", valid_audit_chain());

        let err = export_bundle(payload, &out_path, true, None)
            .expect_err("must reject symlink parent");
        assert!(err.contains("symlink"), "unexpected error: {err}");
    }
}
