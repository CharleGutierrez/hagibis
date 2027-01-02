//! # Proof-Carrying Patch Bundle (`.hgbpcc`, schema `hgb.pcc.v3`)
//!
//! Cryptographically sealed, independently verifiable patch artifact bundling:
//! - Multi-repo file deltas with sorted BLAKE3 Merkle-style root commitments
//! - Blood algebraic-effect capability deltas (fail-closed privilege escalation check)
//! - Honest [`VerificationLevel`] assurance & [`ContractCheckReport`] evidence
//! - Persisted replay tokens, [`SarifLog`] findings, and CycloneDX [`WasmPluginAttestationInput`]s
//! - Anchored BLAKE3 hash-chained audit slice matching `hgb-align-audit-v1|...`
//! - Strict Ed25519 signature (`VerifyingKey::verify_strict`) over a canonical
//!   domain-separated length-prefixed preimage covering every bundle field
//!
//! ## Security Invariants
//! - Zero `unsafe`, zero `.unwrap()` / `.expect()` in production paths.
//! - Constant-time comparison (`subtle::ConstantTimeEq`) for Merkle roots, audit
//!   hashes, and trusted Ed25519 public key matching.
//! - Rejects path traversal (`..`), leading `/`, `\`, NUL bytes, drive prefixes,
//!   and unsafe `repo_id` values.
//! - Rejects fake `"PROVEN"` badges, unknown provers, failing contract checks,
//!   and privilege escalation (`post_effects` not a subset of `baseline_effects`).

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hgb_core::sovereign_alignment_gate::AlignmentAuditEntry;
use hgb_wasm_kernel::blood_effects::BloodEffect;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::formal_verification::{ContractCheckReport, VerificationLevel};
use crate::sarif_sbom_exporter::{SarifLog, WasmPluginAttestationInput};

/// Canonical schema version identifier for Hagibis v3 Proof-Carrying Patch Bundles.
pub const PCC_SCHEMA_VERSION_V3: &str = "hgb.pcc.v3";

const PCC_MERKLE_DOMAIN_TAG: &[u8] = b"hgb-pcc-merkle-v3|";
const PCC_SIGNING_DOMAIN_TAG: &[u8] = b"hgb-pcc-bundle-v3|";

/// Allowlist of recognized formal prover identifiers for [`VerificationLevel::FormallyProven`].
const KNOWN_FORMAL_PROVERS: &[&str] = &["kani", "verus", "z3", "blood-proof"];

/// Per-file delta entry included in a [`ProofCarryingPatchBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PccFileDelta {
    pub repo_id: String,
    pub relative_path: String,
    pub pre_blake3: Option<String>,
    pub post_blake3: Option<String>,
    pub unified_diff: String,
}

/// Capability delta capturing Blood algebraic effects and WIT interfaces before and after the patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PccCapabilityDelta {
    pub baseline_effects: Vec<BloodEffect>,
    pub post_effects: Vec<BloodEffect>,
    pub wit_interfaces: Vec<String>,
    pub privilege_escalated: bool,
}

/// Anchored BLAKE3 hash-chained audit entry matching `sovereign_alignment_gate::AlignmentAuditEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PccAuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub action_id: String,
    pub decision: String,
    pub reason: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Verified summary emitted by [`ProofCarryingPatchVerifier::verify_bundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PccVerificationReport {
    pub bundle_id: String,
    pub verification_level: VerificationLevel,
    pub file_count: usize,
    pub audit_entry_count: usize,
    pub signer_pubkey_hex: String,
    pub pre_merkle_root_blake3: String,
    pub post_merkle_root_blake3: String,
}

/// Self-contained Ed25519-sealed Proof-Carrying Patch Bundle (`.hgbpcc`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProofCarryingPatchBundle {
    pub schema_version: String,
    pub bundle_id: String,
    pub created_at_ms: u64,
    pub pre_merkle_root_blake3: String,
    pub post_merkle_root_blake3: String,
    pub file_deltas: Vec<PccFileDelta>,
    pub capability_delta: PccCapabilityDelta,
    pub verification_level: VerificationLevel,
    pub contract_reports: Vec<ContractCheckReport>,
    pub persisted_replay_tokens: Vec<String>,
    pub sarif_log: SarifLog,
    pub sbom_attestations: Vec<WasmPluginAttestationInput>,
    pub audit_anchor_prev_hash: String,
    pub audit_entries: Vec<PccAuditEntry>,
    pub sandbox_audit_digest_blake3: Option<String>,
    pub signer_pubkey_hex: String,
    pub ed25519_signature_hex: String,
}

/// Computes a deterministic, order-independent BLAKE3 root commitment over
/// `(repo_id, relative_path, optional_blake3_hex)` tuples using domain separation
/// and explicit length prefixes.
pub fn compute_merkle_root_blake3(entries: &[(&str, &str, Option<&str>)]) -> String {
    let mut sorted: Vec<(&str, &str, Option<&str>)> = entries.to_vec();
    sorted.sort_unstable_by(|a, b| (a.0, a.1, a.2).cmp(&(b.0, b.1, b.2)));

    let mut hasher = blake3::Hasher::new();
    hasher.update(PCC_MERKLE_DOMAIN_TAG);
    hasher.update(&(sorted.len() as u64).to_le_bytes());

    for (repo_id, relative_path, hash_opt) in sorted {
        push_hash_lp_bytes(&mut hasher, repo_id.as_bytes());
        push_hash_lp_bytes(&mut hasher, relative_path.as_bytes());
        match hash_opt {
            Some(digest) => {
                hasher.update(&[1u8]);
                push_hash_lp_bytes(&mut hasher, digest.as_bytes());
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
    }

    hasher.finalize().to_hex().to_string()
}

/// Computes the canonical `hgb-align-audit-v1|...` BLAKE3 digest for a [`PccAuditEntry`],
/// delegating directly to [`AlignmentAuditEntry::compute_hash`] for 100% parity.
pub fn compute_pcc_audit_entry_hash(
    seq: u64,
    timestamp_ms: u64,
    action_id: &str,
    decision: &str,
    reason: &str,
    prev_hash: &str,
) -> String {
    AlignmentAuditEntry::compute_hash(seq, timestamp_ms, action_id, decision, reason, prev_hash)
}

impl ProofCarryingPatchBundle {
    /// Computes `(pre_merkle_root_blake3, post_merkle_root_blake3)` over `file_deltas`.
    pub fn compute_merkle_roots(file_deltas: &[PccFileDelta]) -> (String, String) {
        let pre_entries: Vec<(&str, &str, Option<&str>)> = file_deltas
            .iter()
            .map(|d| (d.repo_id.as_str(), d.relative_path.as_str(), d.pre_blake3.as_deref()))
            .collect();
        let post_entries: Vec<(&str, &str, Option<&str>)> = file_deltas
            .iter()
            .map(|d| (d.repo_id.as_str(), d.relative_path.as_str(), d.post_blake3.as_deref()))
            .collect();
        (
            compute_merkle_root_blake3(&pre_entries),
            compute_merkle_root_blake3(&post_entries),
        )
    }

    /// Recomputes Merkle roots, sets `schema_version` and `signer_pubkey_hex`,
    /// builds the canonical domain-separated length-prefixed signing preimage
    /// covering every bundle field, and seals the bundle with Ed25519.
    pub fn sign_and_seal(mut self, signing_key: &SigningKey) -> Result<Self, String> {
        self.schema_version = PCC_SCHEMA_VERSION_V3.to_string();
        let (pre_root, post_root) = Self::compute_merkle_roots(&self.file_deltas);
        self.pre_merkle_root_blake3 = pre_root;
        self.post_merkle_root_blake3 = post_root;
        self.signer_pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

        let preimage = self.canonical_signing_preimage()?;
        let sig: Signature = signing_key.sign(&preimage);
        self.ed25519_signature_hex = hex::encode(sig.to_bytes());
        Ok(self)
    }

    /// Builds the canonical domain-separated length-prefixed byte preimage
    /// covering every bundle field except `ed25519_signature_hex`.
    pub fn canonical_signing_preimage(&self) -> Result<Vec<u8>, String> {
        let mut buf = Vec::with_capacity(1024);
        buf.extend_from_slice(PCC_SIGNING_DOMAIN_TAG);

        push_vec_lp_str(&mut buf, &self.schema_version);
        push_vec_lp_str(&mut buf, &self.bundle_id);
        buf.extend_from_slice(&self.created_at_ms.to_le_bytes());
        push_vec_lp_str(&mut buf, &self.pre_merkle_root_blake3);
        push_vec_lp_str(&mut buf, &self.post_merkle_root_blake3);

        // File deltas (including unified_diff)
        buf.extend_from_slice(&(self.file_deltas.len() as u64).to_le_bytes());
        for d in &self.file_deltas {
            push_vec_lp_str(&mut buf, &d.repo_id);
            push_vec_lp_str(&mut buf, &d.relative_path);
            push_vec_opt_str(&mut buf, d.pre_blake3.as_deref());
            push_vec_opt_str(&mut buf, d.post_blake3.as_deref());
            push_vec_lp_str(&mut buf, &d.unified_diff);
        }

        // Capability delta
        let cap_bytes = serde_json::to_vec(&self.capability_delta)
            .map_err(|e| format!("failed to serialize capability_delta: {e}"))?;
        push_vec_lp_bytes(&mut buf, &cap_bytes);

        // Honest verification level
        let level_bytes = serde_json::to_vec(&self.verification_level)
            .map_err(|e| format!("failed to serialize verification_level: {e}"))?;
        push_vec_lp_bytes(&mut buf, &level_bytes);

        // Contract reports
        buf.extend_from_slice(&(self.contract_reports.len() as u64).to_le_bytes());
        for report in &self.contract_reports {
            let report_bytes = serde_json::to_vec(report)
                .map_err(|e| format!("failed to serialize contract_report: {e}"))?;
            push_vec_lp_bytes(&mut buf, &report_bytes);
        }

        // Persisted replay tokens
        buf.extend_from_slice(&(self.persisted_replay_tokens.len() as u64).to_le_bytes());
        for token in &self.persisted_replay_tokens {
            push_vec_lp_str(&mut buf, token);
        }

        // SARIF log (BTreeMap properties serialize deterministically)
        let sarif_bytes = serde_json::to_vec(&self.sarif_log)
            .map_err(|e| format!("failed to serialize sarif_log: {e}"))?;
        push_vec_lp_bytes(&mut buf, &sarif_bytes);

        // SBOM plugin attestations
        buf.extend_from_slice(&(self.sbom_attestations.len() as u64).to_le_bytes());
        for att in &self.sbom_attestations {
            let att_bytes = serde_json::to_vec(att)
                .map_err(|e| format!("failed to serialize sbom_attestation: {e}"))?;
            push_vec_lp_bytes(&mut buf, &att_bytes);
        }

        // Anchored audit chain
        push_vec_lp_str(&mut buf, &self.audit_anchor_prev_hash);
        buf.extend_from_slice(&(self.audit_entries.len() as u64).to_le_bytes());
        for entry in &self.audit_entries {
            buf.extend_from_slice(&entry.seq.to_le_bytes());
            buf.extend_from_slice(&entry.timestamp_ms.to_le_bytes());
            push_vec_lp_str(&mut buf, &entry.action_id);
            push_vec_lp_str(&mut buf, &entry.decision);
            push_vec_lp_str(&mut buf, &entry.reason);
            push_vec_lp_str(&mut buf, &entry.prev_hash);
            push_vec_lp_str(&mut buf, &entry.entry_hash);
        }

        // Optional sandbox audit digest + signer pubkey
        push_vec_opt_str(&mut buf, self.sandbox_audit_digest_blake3.as_deref());
        push_vec_lp_str(&mut buf, &self.signer_pubkey_hex);

        Ok(buf)
    }
}

/// Independent fail-closed verifier for [`ProofCarryingPatchBundle`] artifacts.
#[derive(Debug, Default, Clone)]
pub struct ProofCarryingPatchVerifier;

impl ProofCarryingPatchVerifier {
    /// Verifies schema, path safety, capability monotonicity, honest assurance
    /// levels, BLAKE3 Merkle commitments, anchored audit chain integrity,
    /// optional trusted publisher allowlist (constant-time), and strict Ed25519
    /// signature (`VerifyingKey::verify_strict`).
    pub fn verify_bundle(
        bundle: &ProofCarryingPatchBundle,
        trusted_pubkeys_hex: Option<&[String]>,
    ) -> Result<PccVerificationReport, String> {
        if bundle.schema_version != PCC_SCHEMA_VERSION_V3 {
            return Err(format!(
                "unsupported PCC schema_version '{}': expected '{}'",
                bundle.schema_version, PCC_SCHEMA_VERSION_V3
            ));
        }

        if bundle.bundle_id.trim().is_empty()
            || bundle.bundle_id.chars().any(|c| c.is_control() || c == '\0')
        {
            return Err("bundle_id rejected: empty or contains control/NUL characters".to_string());
        }

        if bundle.file_deltas.is_empty() {
            return Err("bundle rejected: file_deltas must not be empty".to_string());
        }

        for delta in &bundle.file_deltas {
            validate_safe_repo_id(&delta.repo_id)?;
            validate_safe_relative_path(&delta.relative_path)?;
            if let Some(ref pre) = delta.pre_blake3 {
                validate_blake3_hex("pre_blake3", pre)?;
            }
            if let Some(ref post) = delta.post_blake3 {
                validate_blake3_hex("post_blake3", post)?;
            }
        }

        verify_capability_delta(
            &bundle.capability_delta.baseline_effects,
            &bundle.capability_delta.post_effects,
            bundle.capability_delta.privilege_escalated,
        )?;

        verify_honest_assurance(&bundle.verification_level, &bundle.contract_reports)?;

        // Recompute and compare pre/post BLAKE3 Merkle roots in constant time.
        validate_blake3_hex("pre_merkle_root_blake3", &bundle.pre_merkle_root_blake3)?;
        validate_blake3_hex("post_merkle_root_blake3", &bundle.post_merkle_root_blake3)?;
        let (recomputed_pre, recomputed_post) =
            ProofCarryingPatchBundle::compute_merkle_roots(&bundle.file_deltas);
        if !ct_eq_hex_lower(&bundle.pre_merkle_root_blake3, &recomputed_pre) {
            return Err("pre_merkle_root_blake3 mismatch against file_deltas".to_string());
        }
        if !ct_eq_hex_lower(&bundle.post_merkle_root_blake3, &recomputed_post) {
            return Err("post_merkle_root_blake3 mismatch against file_deltas".to_string());
        }

        if let Some(ref sandbox_digest) = bundle.sandbox_audit_digest_blake3 {
            validate_blake3_hex("sandbox_audit_digest_blake3", sandbox_digest)?;
        }

        // Verify anchored BLAKE3 audit chain (seq monotonicity + linkage + recomputed digest).
        validate_blake3_hex("audit_anchor_prev_hash", &bundle.audit_anchor_prev_hash)?;
        verify_anchored_audit_chain(&bundle.audit_anchor_prev_hash, &bundle.audit_entries)?;

        // Parse signer verifying key and enforce constant-time trust allowlist when provided.
        let signer_pk_bytes = decode_fixed_hex::<32>("signer_pubkey_hex", &bundle.signer_pubkey_hex)?;
        let verifying_key = VerifyingKey::from_bytes(&signer_pk_bytes)
            .map_err(|e| format!("invalid Ed25519 signer_pubkey_hex: {e}"))?;

        if let Some(trusted_list) = trusted_pubkeys_hex {
            if trusted_list.is_empty() {
                return Err("trusted_pubkeys_hex allowlist is empty".to_string());
            }
            let mut matched = 0u8;
            for candidate_hex in trusted_list {
                if let Ok(candidate_bytes) = decode_fixed_hex::<32>("trusted_pubkey", candidate_hex)
                {
                    let eq_bit: u8 = signer_pk_bytes.ct_eq(&candidate_bytes).unwrap_u8();
                    matched |= eq_bit;
                }
            }
            if matched != 1 {
                return Err("signer_pubkey_hex is not in trusted_pubkeys_hex allowlist".to_string());
            }
        }

        // Strict Ed25519 signature verification over canonical preimage.
        let sig_bytes = decode_fixed_hex::<64>("ed25519_signature_hex", &bundle.ed25519_signature_hex)?;
        let signature = Signature::from_bytes(&sig_bytes);
        let preimage = bundle.canonical_signing_preimage()?;
        verifying_key
            .verify_strict(&preimage, &signature)
            .map_err(|e| format!("Ed25519 verify_strict failed: {e}"))?;

        Ok(PccVerificationReport {
            bundle_id: bundle.bundle_id.clone(),
            verification_level: bundle.verification_level.clone(),
            file_count: bundle.file_deltas.len(),
            audit_entry_count: bundle.audit_entries.len(),
            signer_pubkey_hex: hex::encode(signer_pk_bytes),
            pre_merkle_root_blake3: recomputed_pre,
            post_merkle_root_blake3: recomputed_post,
        })
    }
}

fn push_hash_lp_bytes(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn push_vec_lp_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn push_vec_lp_str(buf: &mut Vec<u8>, s: &str) {
    push_vec_lp_bytes(buf, s.as_bytes());
}

fn push_vec_opt_str(buf: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => {
            buf.push(1u8);
            push_vec_lp_str(buf, s);
        }
        None => buf.push(0u8),
    }
}

fn is_valid_blake3_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_blake3_hex(field: &str, value: &str) -> Result<(), String> {
    if !is_valid_blake3_hex(value) {
        return Err(format!("{field} must be exactly 64 hex characters"));
    }
    Ok(())
}

fn ct_eq_hex_lower(a: &str, b: &str) -> bool {
    let a_lower = a.to_ascii_lowercase();
    let b_lower = b.to_ascii_lowercase();
    if a_lower.len() != b_lower.len() {
        return false;
    }
    a_lower.as_bytes().ct_eq(b_lower.as_bytes()).into()
}

fn decode_fixed_hex<const N: usize>(field: &str, hex_str: &str) -> Result<[u8; N], String> {
    let trimmed = hex_str.trim();
    let raw = hex::decode(trimmed).map_err(|e| format!("invalid hex in {field}: {e}"))?;
    raw.try_into()
        .map_err(|_| format!("{field} must decode to exactly {N} bytes"))
}

fn validate_safe_repo_id(repo_id: &str) -> Result<(), String> {
    if repo_id.is_empty() || repo_id.len() > 128 {
        return Err(format!("unsafe repo_id '{repo_id}': must be 1..=128 bytes"));
    }
    if repo_id == "." || repo_id == ".." || repo_id.starts_with('.') {
        return Err(format!("unsafe repo_id '{repo_id}': dot-prefix or traversal rejected"));
    }
    if !repo_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "unsafe repo_id '{repo_id}': contains disallowed character"
        ));
    }
    Ok(())
}

fn validate_safe_relative_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.trim().is_empty() {
        return Err("unsafe relative_path: empty".to_string());
    }
    if path.contains('\0') || path.chars().any(|c| c.is_control()) {
        return Err(format!(
            "unsafe relative_path '{}': NUL or control character rejected",
            path.escape_debug()
        ));
    }
    if path.contains('\\') {
        return Err(format!(
            "unsafe relative_path '{path}': backslash rejected"
        ));
    }
    if path.starts_with('/') {
        return Err(format!(
            "unsafe relative_path '{path}': leading '/' absolute path rejected"
        ));
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!(
            "unsafe relative_path '{path}': drive prefix rejected"
        ));
    }
    for segment in path.split('/') {
        if segment == ".." {
            return Err(format!(
                "unsafe relative_path '{path}': parent traversal '..' rejected"
            ));
        }
        if segment.is_empty() {
            return Err(format!(
                "unsafe relative_path '{path}': empty path segment rejected"
            ));
        }
    }
    Ok(())
}

fn verify_capability_delta(
    baseline_effects: &[BloodEffect],
    post_effects: &[BloodEffect],
    privilege_escalated: bool,
) -> Result<(), String> {
    if privilege_escalated {
        return Err("capability_delta rejected: privilege_escalated flag is true".to_string());
    }
    let baseline: BTreeSet<&BloodEffect> = baseline_effects.iter().collect();
    for eff in post_effects {
        if matches!(eff, BloodEffect::Unknown(_)) {
            return Err(format!(
                "capability_delta rejected: unknown post effect '{}'",
                eff.canonical_name()
            ));
        }
        if !baseline.contains(eff) {
            return Err(format!(
                "capability_delta rejected: privilege escalation detected for effect '{}'",
                eff.canonical_name()
            ));
        }
    }
    Ok(())
}

fn is_known_formal_prover(prover: &str) -> bool {
    let normalized = prover.trim().to_ascii_lowercase();
    KNOWN_FORMAL_PROVERS.contains(&normalized.as_str())
}

fn verify_honest_assurance(
    level: &VerificationLevel,
    contract_reports: &[ContractCheckReport],
) -> Result<(), String> {
    if !level.is_passing() {
        return Err(format!(
            "bundle verification_level '{}' is not passing",
            level.badge()
        ));
    }

    match level {
        VerificationLevel::FormallyProven { prover } => {
            if prover.trim().is_empty() || !is_known_formal_prover(prover) {
                return Err(format!(
                    "fake FormallyProven badge rejected: unknown or empty prover '{prover}'"
                ));
            }
        }
        VerificationLevel::BoundedChecked { checker } => {
            if checker.trim().is_empty() {
                return Err("BoundedChecked verification_level rejected: empty checker".to_string());
            }
        }
        VerificationLevel::PropertyTested { cases_run } => {
            if *cases_run == 0 {
                return Err("PropertyTested verification_level rejected: cases_run == 0".to_string());
            }
        }
        VerificationLevel::Failed { .. } | VerificationLevel::Unverified { .. } => {
            return Err(format!(
                "bundle verification_level '{}' is not passing",
                level.badge()
            ));
        }
    }

    let claims_proven = matches!(level, VerificationLevel::FormallyProven { .. });
    for report in contract_reports {
        if report.checks_failed > 0 {
            return Err(format!(
                "contract report '{}' has checks_failed={} (> 0)",
                report.spec.target, report.checks_failed
            ));
        }
        if !report.level.is_passing() {
            return Err(format!(
                "contract report '{}' has non-passing level '{}'",
                report.spec.target,
                report.level.badge()
            ));
        }
        if claims_proven {
            match &report.level {
                VerificationLevel::FormallyProven { prover: rp }
                    if is_known_formal_prover(rp) => {}
                other => {
                    return Err(format!(
                        "bundle claims FormallyProven but contract report '{}' only achieved '{}' ({other:?})",
                        report.spec.target,
                        other.badge()
                    ));
                }
            }
        }
    }

    Ok(())
}

fn verify_anchored_audit_chain(
    anchor_prev_hash: &str,
    entries: &[PccAuditEntry],
) -> Result<(), String> {
    for (idx, entry) in entries.iter().enumerate() {
        validate_blake3_hex("audit_entry.prev_hash", &entry.prev_hash)?;
        validate_blake3_hex("audit_entry.entry_hash", &entry.entry_hash)?;

        let expected_prev = if idx == 0 {
            anchor_prev_hash
        } else {
            entries[idx - 1].entry_hash.as_str()
        };
        if !ct_eq_hex_lower(&entry.prev_hash, expected_prev) {
            return Err(format!(
                "audit chain link broken at index {idx} (seq={})",
                entry.seq
            ));
        }

        if idx > 0 {
            let expected_seq = entries[idx - 1]
                .seq
                .checked_add(1)
                .ok_or_else(|| "audit entry seq overflow".to_string())?;
            if entry.seq != expected_seq {
                return Err(format!(
                    "audit chain seq gap/regression at index {idx}: expected {expected_seq}, got {}",
                    entry.seq
                ));
            }
        }

        let recomputed = compute_pcc_audit_entry_hash(
            entry.seq,
            entry.timestamp_ms,
            &entry.action_id,
            &entry.decision,
            &entry.reason,
            &entry.prev_hash,
        );
        if !ct_eq_hex_lower(&entry.entry_hash, &recomputed) {
            return Err(format!(
                "audit entry digest mismatch at index {idx} (seq={})",
                entry.seq
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formal_verification::ContractSpec;

    fn test_signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn build_audit_chain(anchor: &str, start_seq: u64, count: u64) -> Vec<PccAuditEntry> {
        let mut prev = anchor.to_string();
        let mut out = Vec::with_capacity(count as usize);
        for offset in 0..count {
            let seq = start_seq + offset;
            let ts = 1_700_000_000_000 + offset * 100;
            let action_id = format!("patch_action_{seq}");
            let decision = "ALLOW";
            let reason = "within capability budget";
            let entry_hash =
                compute_pcc_audit_entry_hash(seq, ts, &action_id, decision, reason, &prev);
            out.push(PccAuditEntry {
                seq,
                timestamp_ms: ts,
                action_id,
                decision: decision.to_string(),
                reason: reason.to_string(),
                prev_hash: prev,
                entry_hash: entry_hash.clone(),
            });
            prev = entry_hash;
        }
        out
    }

    fn sample_contract_report(level: VerificationLevel, checks_failed: u32) -> ContractCheckReport {
        ContractCheckReport {
            spec: ContractSpec {
                target: "security_kernel::path_jail".to_string(),
                requires: vec!["relative path".to_string()],
                ensures: vec!["confined under jail root".to_string()],
                invariants: vec!["starts_with(root)".to_string()],
                allowed_effects: vec![BloodEffect::FsRead],
            },
            level,
            checks_passed: 8,
            checks_failed,
            adversarial_rejections: 12,
            details: vec!["ok".to_string()],
            duration_ms: 4,
        }
    }

    fn make_valid_bundle(signing_key: &SigningKey) -> ProofCarryingPatchBundle {
        let anchor = "0".repeat(64);
        let pre_hash = blake3::hash(b"before").to_hex().to_string();
        let post_hash = blake3::hash(b"after").to_hex().to_string();
        let bundle = ProofCarryingPatchBundle {
            schema_version: String::new(),
            bundle_id: "bundle-v3-001".to_string(),
            created_at_ms: 1_700_000_000_000,
            pre_merkle_root_blake3: String::new(),
            post_merkle_root_blake3: String::new(),
            file_deltas: vec![PccFileDelta {
                repo_id: "hagibis-core".to_string(),
                relative_path: "crates/hgb-compiler/src/lib.rs".to_string(),
                pre_blake3: Some(pre_hash),
                post_blake3: Some(post_hash),
                unified_diff: "--- a/lib.rs\n+++ b/lib.rs\n@@ -1 +1 @@\n-before\n+after\n"
                    .to_string(),
            }],
            capability_delta: PccCapabilityDelta {
                baseline_effects: vec![BloodEffect::FsRead, BloodEffect::Pure],
                post_effects: vec![BloodEffect::FsRead],
                wit_interfaces: vec!["hgb:fs/read-only".to_string()],
                privilege_escalated: false,
            },
            verification_level: VerificationLevel::PropertyTested { cases_run: 20 },
            contract_reports: vec![sample_contract_report(
                VerificationLevel::PropertyTested { cases_run: 20 },
                0,
            )],
            persisted_replay_tokens: vec!["replay-tok-abc123".to_string()],
            sarif_log: SarifLog::from_runs(Vec::new()),
            sbom_attestations: vec![WasmPluginAttestationInput {
                name: "guard-plugin".to_string(),
                version: "1.0.0".to_string(),
                blake3_hash: blake3::hash(b"wasm").to_hex().to_string(),
                signature_verified: true,
                granted_effects: vec![BloodEffect::FsRead],
                wit_caps: vec!["fs:ro".to_string()],
                verification_level: VerificationLevel::PropertyTested { cases_run: 20 },
            }],
            audit_anchor_prev_hash: anchor.clone(),
            audit_entries: build_audit_chain(&anchor, 1, 3),
            sandbox_audit_digest_blake3: Some(blake3::hash(b"sandbox").to_hex().to_string()),
            signer_pubkey_hex: String::new(),
            ed25519_signature_hex: String::new(),
        };
        bundle.sign_and_seal(signing_key).expect("sign_and_seal")
    }

    #[test]
    fn test_valid_pcc_bundle_roundtrip_and_audit_parity() {
        let key = test_signing_key(7);
        let pub_hex = hex::encode(key.verifying_key().to_bytes());
        let bundle = make_valid_bundle(&key);

        // Verify JSON serialization round-trip preserves signature verification.
        let json = serde_json::to_string(&bundle).expect("serialize bundle");
        let decoded: ProofCarryingPatchBundle =
            serde_json::from_str(&json).expect("deserialize bundle");

        let report =
            ProofCarryingPatchVerifier::verify_bundle(&decoded, Some(&[pub_hex.clone()]))
                .expect("verify valid bundle");
        assert_eq!(report.bundle_id, "bundle-v3-001");
        assert_eq!(report.file_count, 1);
        assert_eq!(report.audit_entry_count, 3);
        assert_eq!(report.signer_pubkey_hex, pub_hex);
        assert_eq!(report.verification_level.badge(), "TESTED");
    }

    #[test]
    fn test_merkle_root_is_order_independent() {
        let a_hash = blake3::hash(b"a").to_hex().to_string();
        let b_hash = blake3::hash(b"b").to_hex().to_string();
        let root_ab = compute_merkle_root_blake3(&[
            ("repo-a", "src/a.rs", Some(&a_hash)),
            ("repo-b", "src/b.rs", Some(&b_hash)),
        ]);
        let root_ba = compute_merkle_root_blake3(&[
            ("repo-b", "src/b.rs", Some(&b_hash)),
            ("repo-a", "src/a.rs", Some(&a_hash)),
        ]);
        assert_eq!(root_ab, root_ba);
    }

    #[test]
    fn test_rejects_one_bit_diff_tamper() {
        let key = test_signing_key(11);
        let mut bundle = make_valid_bundle(&key);
        let mut bytes = bundle.file_deltas[0].unified_diff.clone().into_bytes();
        bytes[0] ^= 0x01;
        bundle.file_deltas[0].unified_diff =
            String::from_utf8(bytes).expect("still valid ascii");

        let err = ProofCarryingPatchVerifier::verify_bundle(&bundle, None)
            .expect_err("1-bit diff tamper must fail");
        assert!(err.contains("verify_strict"), "unexpected error: {err}");
    }

    #[test]
    fn test_rejects_merkle_root_mismatch() {
        let key = test_signing_key(13);
        let mut bundle = make_valid_bundle(&key);
        bundle.post_merkle_root_blake3 = "f".repeat(64);
        // Re-sign manually with corrupted root so verifier fails on Merkle recomputation.
        let preimage = bundle.canonical_signing_preimage().expect("preimage");
        bundle.ed25519_signature_hex = hex::encode(key.sign(&preimage).to_bytes());

        let err = ProofCarryingPatchVerifier::verify_bundle(&bundle, None)
            .expect_err("merkle mismatch must fail");
        assert!(err.contains("post_merkle_root_blake3"), "unexpected error: {err}");
    }

    #[test]
    fn test_rejects_unsafe_paths_and_repo_ids() {
        let key = test_signing_key(17);
        for bad_path in [
            "../evil.rs",
            "/etc/passwd",
            "src\\evil.rs",
            "src/evil\0.rs",
            "C:/windows/system32",
            "src//double.rs",
        ] {
            let mut bundle = make_valid_bundle(&key);
            bundle.file_deltas[0].relative_path = bad_path.to_string();
            let bundle = bundle.sign_and_seal(&key).expect("seal");
            let err = ProofCarryingPatchVerifier::verify_bundle(&bundle, None)
                .expect_err(&format!("unsafe path '{bad_path}' must fail"));
            assert!(err.contains("unsafe relative_path"), "unexpected error: {err}");
        }

        for bad_repo in ["../escape", "a/b", ".hidden", ""] {
            let mut bundle = make_valid_bundle(&key);
            bundle.file_deltas[0].repo_id = bad_repo.to_string();
            let bundle = bundle.sign_and_seal(&key).expect("seal");
            let err = ProofCarryingPatchVerifier::verify_bundle(&bundle, None)
                .expect_err(&format!("unsafe repo_id '{bad_repo}' must fail"));
            assert!(err.contains("unsafe repo_id"), "unexpected error: {err}");
        }
    }

    #[test]
    fn test_rejects_fake_proven_badge_and_mismatched_contract_reports() {
        let key = test_signing_key(19);

        // 1. Unknown prover
        let mut fake = make_valid_bundle(&key);
        fake.verification_level = VerificationLevel::FormallyProven {
            prover: "trust-me-bro".to_string(),
        };
        let fake = fake.sign_and_seal(&key).expect("seal");
        let err = ProofCarryingPatchVerifier::verify_bundle(&fake, None)
            .expect_err("unknown prover must fail");
        assert!(err.contains("fake FormallyProven"), "unexpected error: {err}");

        // 2. Known prover name, but contract report is only PropertyTested
        let mut downgraded = make_valid_bundle(&key);
        downgraded.verification_level = VerificationLevel::FormallyProven {
            prover: "kani".to_string(),
        };
        downgraded.contract_reports = vec![sample_contract_report(
            VerificationLevel::PropertyTested { cases_run: 5 },
            0,
        )];
        let downgraded = downgraded.sign_and_seal(&key).expect("seal");
        let err = ProofCarryingPatchVerifier::verify_bundle(&downgraded, None)
            .expect_err("mismatched FormallyProven report must fail");
        assert!(err.contains("only achieved"), "unexpected error: {err}");

        // 3. Valid FormallyProven with matching known prover succeeds
        let mut honest_proven = make_valid_bundle(&key);
        honest_proven.verification_level = VerificationLevel::FormallyProven {
            prover: "kani".to_string(),
        };
        honest_proven.contract_reports = vec![sample_contract_report(
            VerificationLevel::FormallyProven {
                prover: "kani".to_string(),
            },
            0,
        )];
        let honest_proven = honest_proven.sign_and_seal(&key).expect("seal");
        let ok = ProofCarryingPatchVerifier::verify_bundle(&honest_proven, None)
            .expect("honest proven bundle should pass");
        assert_eq!(ok.verification_level.badge(), "PROVEN");

        // 4. Failed and Unverified levels are rejected
        let mut unverified = make_valid_bundle(&key);
        unverified.verification_level = VerificationLevel::Unverified {
            reason: "no prover".to_string(),
        };
        let unverified = unverified.sign_and_seal(&key).expect("seal");
        assert!(ProofCarryingPatchVerifier::verify_bundle(&unverified, None).is_err());

        let mut failed_report = make_valid_bundle(&key);
        failed_report.contract_reports = vec![sample_contract_report(
            VerificationLevel::PropertyTested { cases_run: 10 },
            1,
        )];
        let failed_report = failed_report.sign_and_seal(&key).expect("seal");
        assert!(ProofCarryingPatchVerifier::verify_bundle(&failed_report, None).is_err());
    }

    #[test]
    fn test_rejects_privilege_escalation() {
        let key = test_signing_key(23);

        // Flagged privilege_escalated = true
        let mut flagged = make_valid_bundle(&key);
        flagged.capability_delta.privilege_escalated = true;
        let flagged = flagged.sign_and_seal(&key).expect("seal");
        assert!(ProofCarryingPatchVerifier::verify_bundle(&flagged, None).is_err());

        // Silent escalation: post_effects adds NetExternal absent from baseline_effects
        let mut silent = make_valid_bundle(&key);
        silent.capability_delta.post_effects.push(BloodEffect::NetExternal);
        let silent = silent.sign_and_seal(&key).expect("seal");
        let err = ProofCarryingPatchVerifier::verify_bundle(&silent, None)
            .expect_err("silent privilege escalation must fail");
        assert!(err.contains("privilege escalation"), "unexpected error: {err}");
    }

    #[test]
    fn test_rejects_truncated_or_unanchored_audit_slice() {
        let key = test_signing_key(29);

        // Unanchored slice: anchor is zeros, but entries start from real predecessor hash
        let real_prior = blake3::hash(b"prior-entry").to_hex().to_string();
        let mut unanchored = make_valid_bundle(&key);
        unanchored.audit_entries = build_audit_chain(&real_prior, 5, 2);
        let unanchored = unanchored.sign_and_seal(&key).expect("seal");
        let err = ProofCarryingPatchVerifier::verify_bundle(&unanchored, None)
            .expect_err("unanchored audit slice must fail");
        assert!(err.contains("link broken"), "unexpected error: {err}");

        // Interior deletion breaks link and seq monotonicity
        let mut deleted = make_valid_bundle(&key);
        deleted.audit_entries.remove(1);
        let deleted = deleted.sign_and_seal(&key).expect("seal");
        assert!(ProofCarryingPatchVerifier::verify_bundle(&deleted, None).is_err());

        // Valid anchored window (seq 5..=7 starting from real_prior) succeeds
        let mut anchored = make_valid_bundle(&key);
        anchored.audit_anchor_prev_hash = real_prior.clone();
        anchored.audit_entries = build_audit_chain(&real_prior, 5, 3);
        let anchored = anchored.sign_and_seal(&key).expect("seal");
        let report =
            ProofCarryingPatchVerifier::verify_bundle(&anchored, None).expect("anchored window ok");
        assert_eq!(report.audit_entry_count, 3);
    }

    #[test]
    fn test_rejects_forged_signature_and_untrusted_signer() {
        let key = test_signing_key(31);
        let other_key = test_signing_key(37);
        let other_pub_hex = hex::encode(other_key.verifying_key().to_bytes());

        // Forged signature (flipped byte)
        let mut forged = make_valid_bundle(&key);
        let mut sig_bytes = hex::decode(&forged.ed25519_signature_hex).expect("sig hex");
        sig_bytes[10] ^= 0x80;
        forged.ed25519_signature_hex = hex::encode(sig_bytes);
        let err = ProofCarryingPatchVerifier::verify_bundle(&forged, None)
            .expect_err("forged signature must fail");
        assert!(err.contains("verify_strict"), "unexpected error: {err}");

        // Valid signature, but signer not in trusted allowlist
        let valid = make_valid_bundle(&key);
        let err = ProofCarryingPatchVerifier::verify_bundle(&valid, Some(&[other_pub_hex]))
            .expect_err("untrusted signer must fail");
        assert!(err.contains("trusted_pubkeys_hex"), "unexpected error: {err}");
    }
}
