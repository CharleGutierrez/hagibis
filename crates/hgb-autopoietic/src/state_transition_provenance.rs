//! # Cryptographic Autopoietic State-Transition Provenance & Verified Rollback (`state_transition_provenance`)
//!
//! Provides tamper-evident Ed25519 + BLAKE3 Merkle-chained state-transition proofs
//! across all autopoietic mutation classes:
//! 1. `CompilerSelfHeal` (source file / crate / `syn` AST patch + `AstPatcher` hook)
//! 2. `VectorAstCompaction` (LanceDB / compacted AST vector shard + token reduction metadata)
//! 3. `NeuralWeightUpdate` (quantized governor / NPU routing binary weight tensors + loss metrics)
//!
//! Every transition persists immutable pre/post snapshots, appends an Ed25519-signed
//! `PatchProvenanceRecord` into `ProvenanceMerkleLedger` with a `MerkleProof`, and commits
//! a chained `StateTransitionProof` into an atomic WAL under `.hgb/autopoietic_provenance/`.
//!
//! Rollbacks (`verify_and_rollback_to_last_good`, `verify_and_rollback_to_sequence`, and
//! telemetry-driven `evaluate_telemetry_and_rollback_if_tripped`) re-verify every Ed25519
//! signature, chain link, Merkle inclusion proof, and `BLAKE3(snapshot_bytes)` BEFORE
//! writing a single byte back to target artifacts.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use blake3::Hasher as Blake3Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::anomaly_monitor::{AnomalyAlert, AnomalyKind};
use crate::pid_hysteresis_quarantine::{
    HysteresisCircuitState, LoopDecision, OscillationPattern, PidAdaptiveHysteresisLoop,
    QuarantineManifest,
};
use crate::provenance_merkle_ledger::{
    verify_merkle_proof, AuthorIdentity, MerkleProof, PatchProvenanceRecord,
    ProvenanceLedgerError, ProvenanceMerkleLedger,
};

pub const DEFAULT_AUTOPOIETIC_PROVENANCE_DIR: &str = ".hgb/autopoietic_provenance";
pub const GENESIS_TRANSITION_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const PROVENANCE_LEDGER_FILENAME: &str = "provenance_ledger.jsonl";
const TRANSITIONS_WAL_FILENAME: &str = "transitions_wal.jsonl";
const ROLLBACK_AUDIT_FILENAME: &str = "rollback_audit.jsonl";
const SIGNING_KEY_FILENAME: &str = "signing_key.ed25519";
const VERIFYING_KEY_FILENAME: &str = "verifying_key.hex";
const SNAPSHOTS_SUBDIR: &str = "snapshots";

// ==============================================================================
// 1. Error Definitions
// ==============================================================================

#[derive(Debug, thiserror::Error)]
pub enum StateProvenanceError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Hex decoding error: {0}")]
    Hex(#[from] hex::FromHexError),

    #[error("Provenance ledger error: {0}")]
    Ledger(#[from] ProvenanceLedgerError),

    #[error("Invalid Ed25519 signature for sequence {sequence_id}: {reason}")]
    InvalidSignature { sequence_id: u64, reason: String },

    #[error(
        "Merkle inclusion proof mismatch for sequence {sequence_id}: expected root {expected_root}, got {actual_root}"
    )]
    MerkleProofMismatch {
        sequence_id: u64,
        expected_root: String,
        actual_root: String,
    },

    #[error(
        "Tampered snapshot detected for sequence {sequence_id} at {snapshot_path}: expected BLAKE3 {expected_blake3}, actual {actual_blake3}"
    )]
    TamperedSnapshot {
        sequence_id: u64,
        snapshot_path: PathBuf,
        expected_blake3: String,
        actual_blake3: String,
    },

    #[error(
        "Broken transition hash chain at sequence {sequence_id}: expected prev_transition_hash {expected_prev}, got {actual_prev}"
    )]
    ChainLinkMismatch {
        sequence_id: u64,
        expected_prev: String,
        actual_prev: String,
    },

    #[error("Transition sequence {sequence_id} not found")]
    SequenceNotFound { sequence_id: u64 },

    #[error("No safe checkpoint available for rollback")]
    NoSafeCheckpointAvailable,

    #[error("AST patch error: {0}")]
    AstPatchError(String),
}

// ==============================================================================
// 2. Cryptographic & Atomic Filesystem Utilities
// ==============================================================================

/// Computes lowercase hex BLAKE3 digest of arbitrary bytes.
pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn current_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn hash_len_prefixed(hasher: &mut Blake3Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn normalize_parent_dir(target_path: &Path) -> &Path {
    match target_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Atomically writes `bytes` to `target_path` via a same-directory temporary file,
/// `sync_all`, and atomic POSIX `rename`.
pub fn atomic_write_bytes(target_path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = normalize_parent_dir(target_path);
    fs::create_dir_all(parent)?;

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let tmp_path = parent.join(format!(".{}.hgb_tmp.{}", file_name, uuid::Uuid::new_v4()));

    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }

    if let Err(e) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    Ok(())
}

// ==============================================================================
// 3. Autopoietic Mutation Kinds & State-Transition Proofs
// ==============================================================================

/// Concrete classes of autopoietic self-modification tracked by the provenance ledger.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum AutopoieticMutationKind {
    CompilerSelfHeal {
        crate_name: String,
        function_name: String,
        ast_pre_hash: String,
        ast_post_hash: String,
        patch_diff: String,
        strategy: String,
    },
    VectorAstCompaction {
        dataset_name: String,
        fragments_before: usize,
        fragments_after: usize,
        tokens_before: usize,
        tokens_after: usize,
        tokens_reduced: usize,
        bytes_reclaimed: u64,
    },
    NeuralWeightUpdate {
        model_id: String,
        quantization_format: String,
        tensor_layer: String,
        loss_before: f64,
        loss_after: f64,
        parameter_count: usize,
    },
}

impl AutopoieticMutationKind {
    pub fn kind_tag(&self) -> &'static str {
        match self {
            Self::CompilerSelfHeal { .. } => "CompilerSelfHeal",
            Self::VectorAstCompaction { .. } => "VectorAstCompaction",
            Self::NeuralWeightUpdate { .. } => "NeuralWeightUpdate",
        }
    }

    pub fn target_crate_label(&self) -> &str {
        match self {
            Self::CompilerSelfHeal { crate_name, .. } => crate_name,
            Self::VectorAstCompaction { dataset_name, .. } => dataset_name,
            Self::NeuralWeightUpdate { model_id, .. } => model_id,
        }
    }

    pub fn symbol_label(&self) -> &str {
        match self {
            Self::CompilerSelfHeal { function_name, .. } => function_name,
            Self::VectorAstCompaction { dataset_name, .. } => dataset_name,
            Self::NeuralWeightUpdate { tensor_layer, .. } => tensor_layer,
        }
    }

    pub fn summary_diff(&self) -> String {
        match self {
            Self::CompilerSelfHeal {
                function_name,
                strategy,
                patch_diff,
                ..
            } => format!("fn={} strategy={} diff={}", function_name, strategy, patch_diff),
            Self::VectorAstCompaction {
                fragments_before,
                fragments_after,
                tokens_before,
                tokens_after,
                tokens_reduced,
                bytes_reclaimed,
                ..
            } => format!(
                "fragments:{}->{}, tokens:{}->{} (-{}), reclaimed={}B",
                fragments_before,
                fragments_after,
                tokens_before,
                tokens_after,
                tokens_reduced,
                bytes_reclaimed
            ),
            Self::NeuralWeightUpdate {
                quantization_format,
                tensor_layer,
                loss_before,
                loss_after,
                parameter_count,
                ..
            } => format!(
                "fmt={} layer={} params={} loss:{:.6}->{:.6}",
                quantization_format, tensor_layer, parameter_count, loss_before, loss_after
            ),
        }
    }

    pub fn update_canonical_hash(&self, hasher: &mut Blake3Hasher) {
        hash_len_prefixed(hasher, self.kind_tag().as_bytes());
        match self {
            Self::CompilerSelfHeal {
                crate_name,
                function_name,
                ast_pre_hash,
                ast_post_hash,
                patch_diff,
                strategy,
            } => {
                hash_len_prefixed(hasher, crate_name.as_bytes());
                hash_len_prefixed(hasher, function_name.as_bytes());
                hash_len_prefixed(hasher, ast_pre_hash.as_bytes());
                hash_len_prefixed(hasher, ast_post_hash.as_bytes());
                hash_len_prefixed(hasher, patch_diff.as_bytes());
                hash_len_prefixed(hasher, strategy.as_bytes());
            }
            Self::VectorAstCompaction {
                dataset_name,
                fragments_before,
                fragments_after,
                tokens_before,
                tokens_after,
                tokens_reduced,
                bytes_reclaimed,
            } => {
                hash_len_prefixed(hasher, dataset_name.as_bytes());
                hasher.update(&(*fragments_before as u64).to_le_bytes());
                hasher.update(&(*fragments_after as u64).to_le_bytes());
                hasher.update(&(*tokens_before as u64).to_le_bytes());
                hasher.update(&(*tokens_after as u64).to_le_bytes());
                hasher.update(&(*tokens_reduced as u64).to_le_bytes());
                hasher.update(&bytes_reclaimed.to_le_bytes());
            }
            Self::NeuralWeightUpdate {
                model_id,
                quantization_format,
                tensor_layer,
                loss_before,
                loss_after,
                parameter_count,
            } => {
                hash_len_prefixed(hasher, model_id.as_bytes());
                hash_len_prefixed(hasher, quantization_format.as_bytes());
                hash_len_prefixed(hasher, tensor_layer.as_bytes());
                hasher.update(&loss_before.to_bits().to_le_bytes());
                hasher.update(&loss_after.to_bits().to_le_bytes());
                hasher.update(&(*parameter_count as u64).to_le_bytes());
            }
        }
    }
}

/// Cryptographically signed, Merkle-anchored state-transition proof for a single mutation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StateTransitionProof {
    pub sequence_id: u64,
    pub prev_transition_hash: String,
    pub transition_hash: String,
    pub mutation_kind: AutopoieticMutationKind,
    pub artifact_key: String,
    pub artifact_path: PathBuf,
    pub pre_state_blake3: String,
    pub post_state_blake3: String,
    pub pre_snapshot_path: PathBuf,
    pub post_snapshot_path: PathBuf,
    pub merkle_root: String,
    pub merkle_leaf_index: usize,
    pub merkle_proof: MerkleProof,
    pub ed25519_signature_hex: String,
    pub verifying_key_hex: String,
    pub timestamp_ms: u64,
    pub circuit_safe_checkpoint: bool,
    pub rogue_reverted: bool,
    #[serde(default)]
    pub reverted_at_ms: Option<u64>,
    #[serde(default)]
    pub rollback_reason: Option<String>,
}

impl StateTransitionProof {
    /// Deterministic canonical payload hashed for `transition_hash`.
    /// Intentionally excludes mutable rollback status flags (`rogue_reverted`,
    /// `reverted_at_ms`, `rollback_reason`) and `merkle_proof.siblings` (so Merkle path
    /// tampering triggers `MerkleProofMismatch` directly).
    pub fn canonical_chain_payload(&self) -> Vec<u8> {
        let mut hasher = Blake3Hasher::new();
        hasher.update(b"HGB_STATE_TRANSITION_CHAIN_V1\n");
        hasher.update(&self.sequence_id.to_le_bytes());
        hash_len_prefixed(&mut hasher, self.prev_transition_hash.as_bytes());
        self.mutation_kind.update_canonical_hash(&mut hasher);
        hash_len_prefixed(&mut hasher, self.artifact_key.as_bytes());
        hash_len_prefixed(
            &mut hasher,
            self.artifact_path.to_string_lossy().as_bytes(),
        );
        hash_len_prefixed(&mut hasher, self.pre_state_blake3.as_bytes());
        hash_len_prefixed(&mut hasher, self.post_state_blake3.as_bytes());
        hash_len_prefixed(
            &mut hasher,
            self.pre_snapshot_path.to_string_lossy().as_bytes(),
        );
        hash_len_prefixed(
            &mut hasher,
            self.post_snapshot_path.to_string_lossy().as_bytes(),
        );
        hash_len_prefixed(&mut hasher, self.merkle_root.as_bytes());
        hasher.update(&(self.merkle_leaf_index as u64).to_le_bytes());
        hash_len_prefixed(&mut hasher, self.verifying_key_hex.as_bytes());
        hasher.update(&self.timestamp_ms.to_le_bytes());
        hasher.update(&[self.circuit_safe_checkpoint as u8]);
        hasher.finalize().as_bytes().to_vec()
    }

    pub fn compute_transition_hash(&self) -> String {
        blake3::hash(&self.canonical_chain_payload())
            .to_hex()
            .to_string()
    }

    /// Canonical message signed with Ed25519.
    pub fn canonical_signing_payload(&self) -> Vec<u8> {
        let mut hasher = Blake3Hasher::new();
        hasher.update(b"HGB_AUTOPOIETIC_STATE_TRANSITION_SIG_V1\n");
        hash_len_prefixed(&mut hasher, self.transition_hash.as_bytes());
        hasher.update(&self.canonical_chain_payload());
        hasher.finalize().as_bytes().to_vec()
    }

    /// Computes `transition_hash` and populates `ed25519_signature_hex`.
    pub fn finalize_and_sign(&mut self, signing_key: &SigningKey) {
        self.verifying_key_hex = hex::encode(signing_key.verifying_key().as_bytes());
        self.transition_hash = self.compute_transition_hash();
        let payload = self.canonical_signing_payload();
        let sig = signing_key.sign(&payload);
        self.ed25519_signature_hex = hex::encode(sig.to_bytes());
    }

    /// Verifies `transition_hash`, optional trusted `verifying_key_hex`, and Ed25519 signature.
    pub fn verify_signature(
        &self,
        expected_verifying_key_hex: Option<&str>,
    ) -> Result<(), StateProvenanceError> {
        if self.ed25519_signature_hex.is_empty() {
            return Err(StateProvenanceError::InvalidSignature {
                sequence_id: self.sequence_id,
                reason: "Missing Ed25519 signature".to_string(),
            });
        }

        if let Some(expected_vk) = expected_verifying_key_hex {
            if self.verifying_key_hex != expected_vk {
                return Err(StateProvenanceError::InvalidSignature {
                    sequence_id: self.sequence_id,
                    reason: format!(
                        "Untrusted verifying key {} (expected {})",
                        self.verifying_key_hex, expected_vk
                    ),
                });
            }
        }

        let expected_transition_hash = self.compute_transition_hash();
        if self.transition_hash != expected_transition_hash {
            return Err(StateProvenanceError::InvalidSignature {
                sequence_id: self.sequence_id,
                reason: format!(
                    "Transition payload hash mismatch: recorded {}, computed {}",
                    self.transition_hash, expected_transition_hash
                ),
            });
        }

        let pk_bytes =
            hex::decode(&self.verifying_key_hex).map_err(|e| StateProvenanceError::InvalidSignature {
                sequence_id: self.sequence_id,
                reason: format!("Invalid verifying key hex: {}", e),
            })?;
        let pk_arr: [u8; 32] = pk_bytes.as_slice().try_into().map_err(|_| {
            StateProvenanceError::InvalidSignature {
                sequence_id: self.sequence_id,
                reason: "Verifying key must be 32 bytes".to_string(),
            }
        })?;
        let verifying_key =
            VerifyingKey::from_bytes(&pk_arr).map_err(|e| StateProvenanceError::InvalidSignature {
                sequence_id: self.sequence_id,
                reason: format!("Malformed Ed25519 verifying key: {}", e),
            })?;

        let sig_bytes = hex::decode(&self.ed25519_signature_hex).map_err(|e| {
            StateProvenanceError::InvalidSignature {
                sequence_id: self.sequence_id,
                reason: format!("Invalid signature hex: {}", e),
            }
        })?;
        let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
            StateProvenanceError::InvalidSignature {
                sequence_id: self.sequence_id,
                reason: "Ed25519 signature must be 64 bytes".to_string(),
            }
        })?;
        let signature = Signature::from_bytes(&sig_arr);

        let payload = self.canonical_signing_payload();
        verifying_key
            .verify(&payload, &signature)
            .map_err(|e| StateProvenanceError::InvalidSignature {
                sequence_id: self.sequence_id,
                reason: e.to_string(),
            })?;

        Ok(())
    }
}

// ==============================================================================
// 4. Rollback Reports, Telemetry Evaluation & Script Compaction Ledger
// ==============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RestoredArtifactSummary {
    pub sequence_id: u64,
    pub artifact_key: String,
    pub artifact_path: PathBuf,
    pub restored_blake3: String,
    pub snapshot_used: PathBuf,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedRollbackReport {
    pub rollback_id: String,
    pub target_sequence_id: Option<u64>,
    pub target_merkle_root: String,
    pub verified_signatures_count: usize,
    pub verified_merkle_proofs_count: usize,
    pub verified_snapshots_count: usize,
    pub reverted_sequences: Vec<u64>,
    pub restored_artifacts: Vec<RestoredArtifactSummary>,
    pub quarantine_manifests: Vec<QuarantineManifest>,
    pub rollback_timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RollbackAuditRecord {
    pub rollback_id: String,
    pub timestamp_ms: u64,
    pub target_sequence_id: Option<u64>,
    pub reverted_sequences: Vec<u64>,
    pub restored_paths: Vec<String>,
    pub reason: String,
    pub verifying_key_hex: String,
    pub ed25519_signature_hex: String,
}

impl RollbackAuditRecord {
    fn canonical_payload(&self) -> Vec<u8> {
        let mut hasher = Blake3Hasher::new();
        hasher.update(b"HGB_ROLLBACK_AUDIT_V1\n");
        hash_len_prefixed(&mut hasher, self.rollback_id.as_bytes());
        hasher.update(&self.timestamp_ms.to_le_bytes());
        match self.target_sequence_id {
            Some(seq) => {
                hasher.update(&[1]);
                hasher.update(&seq.to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&(self.reverted_sequences.len() as u64).to_le_bytes());
        for seq in &self.reverted_sequences {
            hasher.update(&seq.to_le_bytes());
        }
        hasher.update(&(self.restored_paths.len() as u64).to_le_bytes());
        for p in &self.restored_paths {
            hash_len_prefixed(&mut hasher, p.as_bytes());
        }
        hash_len_prefixed(&mut hasher, self.reason.as_bytes());
        hash_len_prefixed(&mut hasher, self.verifying_key_hex.as_bytes());
        hasher.finalize().as_bytes().to_vec()
    }

    pub fn sign(&mut self, signing_key: &SigningKey) {
        self.verifying_key_hex = hex::encode(signing_key.verifying_key().as_bytes());
        let sig = signing_key.sign(&self.canonical_payload());
        self.ed25519_signature_hex = hex::encode(sig.to_bytes());
    }
}

/// Telemetry circuit-breaker thresholds controlling automatic verified rollback.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TelemetryTripCriteria {
    pub max_p99_latency_ms: f64,
    pub max_cpu_temp_celsius: f64,
    pub max_loss_regression_ratio: f64,
    pub max_panic_rate: f64,
    pub trip_on_oscillation: bool,
    pub rollback_target_sequence_override: Option<u64>,
}

impl Default for TelemetryTripCriteria {
    fn default() -> Self {
        Self {
            max_p99_latency_ms: 200.0,
            max_cpu_temp_celsius: 78.0,
            max_loss_regression_ratio: 0.15,
            max_panic_rate: 0.01,
            trip_on_oscillation: true,
            rollback_target_sequence_override: None,
        }
    }
}

/// Live telemetry observation evaluated against `TelemetryTripCriteria` and `PidAdaptiveHysteresisLoop`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TelemetryHealthObservation {
    pub observed_p99_latency_ms: f64,
    pub observed_cpu_temp_celsius: Option<f64>,
    pub observed_panic_rate: f64,
    pub baseline_loss: Option<f64>,
    pub observed_loss: Option<f64>,
    pub error_count: usize,
    pub ast_state_hash: String,
    pub target_crate: String,
    pub symbol_name: String,
    pub error_code: String,
    pub error_message: String,
}

impl TelemetryHealthObservation {
    pub fn from_anomaly_alert(alert: &AnomalyAlert, crate_name: impl Into<String>) -> Self {
        let (p99, temp, panic_rate) = match alert.kind {
            AnomalyKind::LatencyDegradation { p99_ms, .. } => (p99_ms, None, 0.0),
            AnomalyKind::CpuThermalRunaway { temp_celsius, .. } => (0.0, Some(temp_celsius), 0.0),
            AnomalyKind::PanicRateSpike { panic_rate, .. } => (0.0, None, panic_rate),
            AnomalyKind::CacheThrashing { miss_ratio, .. } => {
                (alert.observed_value.max(miss_ratio * 1000.0), None, 0.0)
            }
        };
        Self {
            observed_p99_latency_ms: p99,
            observed_cpu_temp_celsius: temp,
            observed_panic_rate: panic_rate,
            baseline_loss: None,
            observed_loss: None,
            error_count: 1,
            ast_state_hash: blake3_hex(alert.alert_id.as_bytes()),
            target_crate: crate_name.into(),
            symbol_name: alert.target_function.clone(),
            error_code: alert.kind.name().to_string(),
            error_message: format!(
                "Telemetry alert {} (observed={:.3}, threshold={:.3})",
                alert.kind.name(),
                alert.observed_value,
                alert.threshold_value
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryCircuitEvaluation {
    pub tripped: bool,
    pub trip_reasons: Vec<String>,
    pub circuit_state: HysteresisCircuitState,
    pub loop_decision: Option<LoopDecision>,
    pub rollback_report: Option<VerifiedRollbackReport>,
    pub quarantine_manifests: Vec<QuarantineManifest>,
}

/// JSONL entry emitted by `scripts/vector-ast-compaction.sh` into
/// `.hgb/autopoietic_provenance/compaction_transitions.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactionScriptTransitionEntry {
    pub sequence_id: u64,
    pub prev_transition_hash: String,
    pub transition_hash: String,
    pub mutation_kind: String,
    pub dataset_path: String,
    pub sqlite_path: String,
    pub pre_state_blake3: String,
    pub post_state_blake3: String,
    pub fragments_before: usize,
    pub fragments_after: usize,
    pub records_before: usize,
    pub records_after: usize,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub bytes_reclaimed: u64,
    pub timestamp_ms: u64,
    pub verified_blake3_mode: String,
}

impl CompactionScriptTransitionEntry {
    pub fn compute_canonical_transition_hash(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.update(b"HGB_COMPACTION_SCRIPT_TRANSITION_V1\n");
        hash_len_prefixed(&mut hasher, self.prev_transition_hash.as_bytes());
        hash_len_prefixed(&mut hasher, self.pre_state_blake3.as_bytes());
        hash_len_prefixed(&mut hasher, self.post_state_blake3.as_bytes());
        hash_len_prefixed(&mut hasher, self.dataset_path.as_bytes());
        hasher.update(&self.timestamp_ms.to_le_bytes());
        hasher.finalize().to_hex().to_string()
    }
}

/// Loads compaction transitions written by `scripts/vector-ast-compaction.sh`.
pub fn load_compaction_script_transitions(
    path: &Path,
) -> Result<Vec<CompactionScriptTransitionEntry>, StateProvenanceError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(path)?;
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        entries.push(serde_json::from_str::<CompactionScriptTransitionEntry>(trimmed)?);
    }
    Ok(entries)
}

/// Validates BLAKE3 chain linkage across script compaction transitions.
pub fn verify_compaction_script_chain(
    entries: &[CompactionScriptTransitionEntry],
) -> Result<bool, StateProvenanceError> {
    let mut expected_prev = GENESIS_TRANSITION_HASH.to_string();
    for entry in entries {
        if entry.prev_transition_hash != expected_prev {
            return Ok(false);
        }
        if entry.compute_canonical_transition_hash() != entry.transition_hash {
            return Ok(false);
        }
        expected_prev = entry.transition_hash.clone();
    }
    Ok(true)
}

// ==============================================================================
// 5. Internal Rollback Planning Structures
// ==============================================================================

struct PlannedArtifactWrite {
    sequence_id: u64,
    artifact_key: String,
    artifact_path: PathBuf,
    bytes: Vec<u8>,
    expected_blake3: String,
    snapshot_used: PathBuf,
    action: &'static str,
}

struct VerifiedRollbackPlan {
    target_sequence_id: Option<u64>,
    target_merkle_root: String,
    verified_signatures_count: usize,
    verified_merkle_proofs_count: usize,
    verified_snapshots_count: usize,
    reverted_indices: Vec<usize>,
    reverted_sequences: Vec<u64>,
    writes_by_path: BTreeMap<PathBuf, PlannedArtifactWrite>,
}

// ==============================================================================
// 6. AutopoieticProvenanceEngine
// ==============================================================================

/// Core cryptographic state-transition engine backed by `ProvenanceMerkleLedger`,
/// Ed25519 signatures, BLAKE3 binary Merkle trees, atomic disk WAL persistence,
/// immutable pre/post snapshots, and verified instant rollback.
pub struct AutopoieticProvenanceEngine {
    workspace_root: PathBuf,
    store_dir: PathBuf,
    snapshots_dir: PathBuf,
    wal_path: PathBuf,
    rollback_audit_path: PathBuf,
    signing_key_path: PathBuf,
    verifying_key_path: PathBuf,
    merkle_ledger: Arc<ProvenanceMerkleLedger>,
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    transitions: Arc<RwLock<Vec<StateTransitionProof>>>,
    commit_lock: Arc<Mutex<()>>,
}

impl AutopoieticProvenanceEngine {
    /// Initializes or reloads an `AutopoieticProvenanceEngine` rooted at
    /// `<workspace_root>/.hgb/autopoietic_provenance/`.
    pub fn new(workspace_root: impl Into<PathBuf>) -> Result<Self, StateProvenanceError> {
        let ws = workspace_root.into();
        let store_dir = ws.join(DEFAULT_AUTOPOIETIC_PROVENANCE_DIR);
        Self::with_store_dir(ws, store_dir, None)
    }

    /// Alias for opening an existing provenance store on disk (creates if missing).
    pub fn open(workspace_root: impl Into<PathBuf>) -> Result<Self, StateProvenanceError> {
        Self::new(workspace_root)
    }

    /// Initializes or reloads an engine using an explicit `store_dir` and optional `SigningKey`.
    pub fn with_store_dir(
        workspace_root: impl Into<PathBuf>,
        store_dir: impl Into<PathBuf>,
        signing_key_override: Option<SigningKey>,
    ) -> Result<Self, StateProvenanceError> {
        let ws = workspace_root.into();
        let store_dir = store_dir.into();
        let snapshots_dir = store_dir.join(SNAPSHOTS_SUBDIR);
        let wal_path = store_dir.join(TRANSITIONS_WAL_FILENAME);
        let rollback_audit_path = store_dir.join(ROLLBACK_AUDIT_FILENAME);
        let ledger_path = store_dir.join(PROVENANCE_LEDGER_FILENAME);
        let signing_key_path = store_dir.join(SIGNING_KEY_FILENAME);
        let verifying_key_path = store_dir.join(VERIFYING_KEY_FILENAME);

        fs::create_dir_all(&snapshots_dir)?;

        let signing_key = if let Some(sk) = signing_key_override {
            Self::persist_keypair(&signing_key_path, &verifying_key_path, &sk)?;
            sk
        } else if signing_key_path.exists() {
            ProvenanceMerkleLedger::load_signing_key(&signing_key_path)?
        } else {
            let (sk, _) = ProvenanceMerkleLedger::generate_keypair();
            Self::persist_keypair(&signing_key_path, &verifying_key_path, &sk)?;
            sk
        };
        let verifying_key = signing_key.verifying_key();

        let ledger_sk = SigningKey::from_bytes(&signing_key.to_bytes());
        // Load without eager failure so verify_all_transitions / rollback return explicit
        // StateProvenanceError variants if any disk line was tampered.
        let merkle_ledger = Arc::new(ProvenanceMerkleLedger::load_from_file(
            ledger_path,
            Some(ledger_sk),
            false,
        )?);

        let engine = Self {
            workspace_root: ws,
            store_dir,
            snapshots_dir,
            wal_path,
            rollback_audit_path,
            signing_key_path,
            verifying_key_path,
            merkle_ledger,
            signing_key,
            verifying_key,
            transitions: Arc::new(RwLock::new(Vec::new())),
            commit_lock: Arc::new(Mutex::new(())),
        };

        engine.reload_from_disk()?;
        Ok(engine)
    }

    fn persist_keypair(
        signing_key_path: &Path,
        verifying_key_path: &Path,
        signing_key: &SigningKey,
    ) -> io::Result<()> {
        atomic_write_bytes(signing_key_path, &signing_key.to_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(signing_key_path, fs::Permissions::from_mode(0o600));
        }
        let vk_hex = hex::encode(signing_key.verifying_key().as_bytes());
        atomic_write_bytes(verifying_key_path, vk_hex.as_bytes())?;
        Ok(())
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn store_dir(&self) -> &Path {
        &self.store_dir
    }

    pub fn snapshots_dir(&self) -> &Path {
        &self.snapshots_dir
    }

    pub fn wal_path(&self) -> &Path {
        &self.wal_path
    }

    pub fn rollback_audit_path(&self) -> &Path {
        &self.rollback_audit_path
    }

    pub fn signing_key_path(&self) -> &Path {
        &self.signing_key_path
    }

    pub fn verifying_key_path(&self) -> &Path {
        &self.verifying_key_path
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.verifying_key.as_bytes())
    }

    pub fn merkle_ledger(&self) -> &Arc<ProvenanceMerkleLedger> {
        &self.merkle_ledger
    }

    pub fn merkle_root(&self) -> String {
        self.merkle_ledger.merkle_root()
    }

    pub fn transitions(&self) -> Vec<StateTransitionProof> {
        self.transitions.read().unwrap().clone()
    }

    pub fn get_transition(&self, sequence_id: u64) -> Option<StateTransitionProof> {
        self.transitions
            .read()
            .unwrap()
            .iter()
            .find(|t| t.sequence_id == sequence_id)
            .cloned()
    }

    pub fn latest_safe_checkpoint(&self) -> Option<StateTransitionProof> {
        self.transitions
            .read()
            .unwrap()
            .iter()
            .rev()
            .find(|t| t.circuit_safe_checkpoint && !t.rogue_reverted)
            .cloned()
    }

    /// Reloads both the transition WAL and the underlying `ProvenanceMerkleLedger` from disk.
    pub fn reload_from_disk(&self) -> Result<usize, StateProvenanceError> {
        let _guard = self.commit_lock.lock().unwrap();
        self.merkle_ledger.reload_from_disk(false)?;

        if !self.wal_path.exists() {
            let mut tx = self.transitions.write().unwrap();
            tx.clear();
            return Ok(0);
        }

        let content = fs::read_to_string(&self.wal_path)?;
        let mut loaded = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            loaded.push(serde_json::from_str::<StateTransitionProof>(trimmed)?);
        }

        let count = loaded.len();
        let mut tx = self.transitions.write().unwrap();
        *tx = loaded;
        Ok(count)
    }

    fn append_wal_line(&self, proof: &StateTransitionProof) -> Result<(), StateProvenanceError> {
        fs::create_dir_all(&self.store_dir)?;
        let line = serde_json::to_string(proof)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.wal_path)?;
        writeln!(f, "{}", line)?;
        f.sync_all()?;
        Ok(())
    }

    fn rewrite_wal_atomically(
        &self,
        transitions: &[StateTransitionProof],
    ) -> Result<(), StateProvenanceError> {
        let mut buf = String::new();
        for t in transitions {
            buf.push_str(&serde_json::to_string(t)?);
            buf.push('\n');
        }
        atomic_write_bytes(&self.wal_path, buf.as_bytes())?;
        Ok(())
    }

    fn append_rollback_audit(&self, record: &RollbackAuditRecord) -> Result<(), StateProvenanceError> {
        fs::create_dir_all(&self.store_dir)?;
        let line = serde_json::to_string(record)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.rollback_audit_path)?;
        writeln!(f, "{}", line)?;
        f.sync_all()?;
        Ok(())
    }

    // --------------------------------------------------------------------------
    // Recording State Transitions
    // --------------------------------------------------------------------------

    /// Records a cryptographic state transition: persists atomic pre/post snapshots,
    /// appends an Ed25519-signed `PatchProvenanceRecord` to `ProvenanceMerkleLedger`,
    /// builds a BLAKE3 `MerkleProof`, signs the `StateTransitionProof` with Ed25519,
    /// and commits it atomically to `.hgb/autopoietic_provenance/transitions_wal.jsonl`.
    pub fn record_transition(
        &self,
        mutation_kind: AutopoieticMutationKind,
        artifact_key: impl Into<String>,
        artifact_path: impl AsRef<Path>,
        pre_bytes: &[u8],
        post_bytes: &[u8],
        circuit_safe_checkpoint: bool,
    ) -> Result<StateTransitionProof, StateProvenanceError> {
        let _guard = self.commit_lock.lock().unwrap();

        let artifact_key = artifact_key.into();
        let artifact_path = artifact_path.as_ref().to_path_buf();
        let pre_state_blake3 = blake3_hex(pre_bytes);
        let post_state_blake3 = blake3_hex(post_bytes);
        let timestamp_ms = current_timestamp_ms();
        let verifying_key_hex = self.verifying_key_hex();

        let (sequence_id, prev_transition_hash) = {
            let guard = self.transitions.read().unwrap();
            let next_seq = guard.last().map(|t| t.sequence_id + 1).unwrap_or(1);
            let prev_hash = guard
                .last()
                .map(|t| t.transition_hash.clone())
                .unwrap_or_else(|| GENESIS_TRANSITION_HASH.to_string());
            (next_seq, prev_hash)
        };

        fs::create_dir_all(&self.snapshots_dir)?;
        let pre_snapshot_path = self.snapshots_dir.join(format!(
            "seq_{:06}_pre_{}.snap",
            sequence_id,
            &pre_state_blake3[..16]
        ));
        let post_snapshot_path = self.snapshots_dir.join(format!(
            "seq_{:06}_post_{}.snap",
            sequence_id,
            &post_state_blake3[..16]
        ));

        atomic_write_bytes(&pre_snapshot_path, pre_bytes)?;
        atomic_write_bytes(&post_snapshot_path, post_bytes)?;

        // Compute deterministic transition core fingerprint for the Merkle ledger leaf.
        let mut core_hasher = Blake3Hasher::new();
        core_hasher.update(b"HGB_PROVENANCE_CORE_FP_V1\n");
        core_hasher.update(&sequence_id.to_le_bytes());
        hash_len_prefixed(&mut core_hasher, prev_transition_hash.as_bytes());
        mutation_kind.update_canonical_hash(&mut core_hasher);
        hash_len_prefixed(&mut core_hasher, artifact_key.as_bytes());
        hash_len_prefixed(&mut core_hasher, pre_state_blake3.as_bytes());
        hash_len_prefixed(&mut core_hasher, post_state_blake3.as_bytes());
        let core_fingerprint = core_hasher.finalize().to_hex().to_string();

        let mut author: AuthorIdentity = self.merkle_ledger.default_author_identity();
        author.public_key_hex = verifying_key_hex.clone();

        let audit_ctx = format!(
            "seq={}, kind={}, artifact_key={}, safe_checkpoint={}, prev={}",
            sequence_id,
            mutation_kind.kind_tag(),
            artifact_key,
            circuit_safe_checkpoint,
            prev_transition_hash
        );

        let prov_record = PatchProvenanceRecord {
            patch_id: format!("stp-seq-{}-{}", sequence_id, uuid::Uuid::new_v4()),
            author_identity: author,
            target_crate: mutation_kind.target_crate_label().to_string(),
            target_file: artifact_path.to_string_lossy().to_string(),
            pre_patch_hash: pre_state_blake3.clone(),
            post_patch_hash: post_state_blake3.clone(),
            patch_diff: mutation_kind.summary_diff(),
            patch_ast_fingerprint: core_fingerprint,
            audit_context: audit_ctx,
            ed25519_signature: String::new(),
        };

        let leaf_index = self.merkle_ledger.total_records();
        let _saved = self.merkle_ledger.append_record(prov_record)?;
        let tree = self.merkle_ledger.merkle_tree();
        let merkle_root = tree.merkle_root();
        let merkle_proof = tree.generate_merkle_proof(leaf_index)?;

        let mut proof = StateTransitionProof {
            sequence_id,
            prev_transition_hash,
            transition_hash: String::new(),
            mutation_kind,
            artifact_key,
            artifact_path,
            pre_state_blake3,
            post_state_blake3,
            pre_snapshot_path,
            post_snapshot_path,
            merkle_root,
            merkle_leaf_index: leaf_index,
            merkle_proof,
            ed25519_signature_hex: String::new(),
            verifying_key_hex,
            timestamp_ms,
            circuit_safe_checkpoint,
            rogue_reverted: false,
            reverted_at_ms: None,
            rollback_reason: None,
        };
        proof.finalize_and_sign(&self.signing_key);

        self.append_wal_line(&proof)?;
        self.transitions.write().unwrap().push(proof.clone());
        Ok(proof)
    }

    /// Records a state transition AND atomically writes `post_bytes` to `artifact_path`.
    pub fn apply_and_record_transition(
        &self,
        mutation_kind: AutopoieticMutationKind,
        artifact_key: impl Into<String>,
        artifact_path: impl AsRef<Path>,
        pre_bytes: &[u8],
        post_bytes: &[u8],
        circuit_safe_checkpoint: bool,
    ) -> Result<StateTransitionProof, StateProvenanceError> {
        let target = artifact_path.as_ref();
        let proof = self.record_transition(
            mutation_kind,
            artifact_key,
            target,
            pre_bytes,
            post_bytes,
            circuit_safe_checkpoint,
        )?;
        atomic_write_bytes(target, post_bytes)?;
        Ok(proof)
    }

    /// Records a `CompilerSelfHeal` transition without modifying `artifact_path` directly.
    #[allow(clippy::too_many_arguments)]
    pub fn record_compiler_self_heal(
        &self,
        crate_name: impl Into<String>,
        function_name: impl Into<String>,
        artifact_key: impl Into<String>,
        artifact_path: impl AsRef<Path>,
        pre_source: &str,
        post_source: &str,
        patch_diff: impl Into<String>,
        strategy: impl Into<String>,
        circuit_safe_checkpoint: bool,
    ) -> Result<StateTransitionProof, StateProvenanceError> {
        let kind = AutopoieticMutationKind::CompilerSelfHeal {
            crate_name: crate_name.into(),
            function_name: function_name.into(),
            ast_pre_hash: blake3_hex(pre_source.as_bytes()),
            ast_post_hash: blake3_hex(post_source.as_bytes()),
            patch_diff: patch_diff.into(),
            strategy: strategy.into(),
        };
        self.record_transition(
            kind,
            artifact_key,
            artifact_path,
            pre_source.as_bytes(),
            post_source.as_bytes(),
            circuit_safe_checkpoint,
        )
    }

    /// Records a `CompilerSelfHeal` transition and atomically writes `post_source` to `artifact_path`.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_compiler_self_heal(
        &self,
        crate_name: impl Into<String>,
        function_name: impl Into<String>,
        artifact_key: impl Into<String>,
        artifact_path: impl AsRef<Path>,
        pre_source: &str,
        post_source: &str,
        patch_diff: impl Into<String>,
        strategy: impl Into<String>,
        circuit_safe_checkpoint: bool,
    ) -> Result<StateTransitionProof, StateProvenanceError> {
        let target = artifact_path.as_ref();
        let proof = self.record_compiler_self_heal(
            crate_name,
            function_name,
            artifact_key,
            target,
            pre_source,
            post_source,
            patch_diff,
            strategy,
            circuit_safe_checkpoint,
        )?;
        atomic_write_bytes(target, post_source.as_bytes())?;
        Ok(proof)
    }

    /// Records a `VectorAstCompaction` transition with token reduction metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn record_vector_ast_compaction(
        &self,
        dataset_name: impl Into<String>,
        artifact_key: impl Into<String>,
        artifact_path: impl AsRef<Path>,
        pre_shard_bytes: &[u8],
        post_shard_bytes: &[u8],
        fragments_before: usize,
        fragments_after: usize,
        tokens_before: usize,
        tokens_after: usize,
        circuit_safe_checkpoint: bool,
    ) -> Result<StateTransitionProof, StateProvenanceError> {
        let tokens_reduced = tokens_before.saturating_sub(tokens_after);
        let bytes_reclaimed =
            (pre_shard_bytes.len() as u64).saturating_sub(post_shard_bytes.len() as u64);
        let kind = AutopoieticMutationKind::VectorAstCompaction {
            dataset_name: dataset_name.into(),
            fragments_before,
            fragments_after,
            tokens_before,
            tokens_after,
            tokens_reduced,
            bytes_reclaimed,
        };
        self.record_transition(
            kind,
            artifact_key,
            artifact_path,
            pre_shard_bytes,
            post_shard_bytes,
            circuit_safe_checkpoint,
        )
    }

    /// Records a `VectorAstCompaction` transition and atomically writes `post_shard_bytes` to `artifact_path`.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_vector_ast_compaction(
        &self,
        dataset_name: impl Into<String>,
        artifact_key: impl Into<String>,
        artifact_path: impl AsRef<Path>,
        pre_shard_bytes: &[u8],
        post_shard_bytes: &[u8],
        fragments_before: usize,
        fragments_after: usize,
        tokens_before: usize,
        tokens_after: usize,
        circuit_safe_checkpoint: bool,
    ) -> Result<StateTransitionProof, StateProvenanceError> {
        let target = artifact_path.as_ref();
        let proof = self.record_vector_ast_compaction(
            dataset_name,
            artifact_key,
            target,
            pre_shard_bytes,
            post_shard_bytes,
            fragments_before,
            fragments_after,
            tokens_before,
            tokens_after,
            circuit_safe_checkpoint,
        )?;
        atomic_write_bytes(target, post_shard_bytes)?;
        Ok(proof)
    }

    /// Records a `NeuralWeightUpdate` transition for quantized governor / NPU routing weights.
    #[allow(clippy::too_many_arguments)]
    pub fn record_neural_weight_update(
        &self,
        model_id: impl Into<String>,
        quantization_format: impl Into<String>,
        tensor_layer: impl Into<String>,
        artifact_key: impl Into<String>,
        artifact_path: impl AsRef<Path>,
        pre_weight_bytes: &[u8],
        post_weight_bytes: &[u8],
        loss_before: f64,
        loss_after: f64,
        parameter_count: usize,
        circuit_safe_checkpoint: bool,
    ) -> Result<StateTransitionProof, StateProvenanceError> {
        let kind = AutopoieticMutationKind::NeuralWeightUpdate {
            model_id: model_id.into(),
            quantization_format: quantization_format.into(),
            tensor_layer: tensor_layer.into(),
            loss_before,
            loss_after,
            parameter_count,
        };
        self.record_transition(
            kind,
            artifact_key,
            artifact_path,
            pre_weight_bytes,
            post_weight_bytes,
            circuit_safe_checkpoint,
        )
    }

    /// Records a `NeuralWeightUpdate` transition and atomically writes `post_weight_bytes` to `artifact_path`.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_neural_weight_update(
        &self,
        model_id: impl Into<String>,
        quantization_format: impl Into<String>,
        tensor_layer: impl Into<String>,
        artifact_key: impl Into<String>,
        artifact_path: impl AsRef<Path>,
        pre_weight_bytes: &[u8],
        post_weight_bytes: &[u8],
        loss_before: f64,
        loss_after: f64,
        parameter_count: usize,
        circuit_safe_checkpoint: bool,
    ) -> Result<StateTransitionProof, StateProvenanceError> {
        let target = artifact_path.as_ref();
        let proof = self.record_neural_weight_update(
            model_id,
            quantization_format,
            tensor_layer,
            artifact_key,
            target,
            pre_weight_bytes,
            post_weight_bytes,
            loss_before,
            loss_after,
            parameter_count,
            circuit_safe_checkpoint,
        )?;
        atomic_write_bytes(target, post_weight_bytes)?;
        Ok(proof)
    }

    /// Imports an entry emitted by `scripts/vector-ast-compaction.sh` into the signed
    /// Merkle-chained state-transition ledger.
    pub fn record_compaction_script_entry(
        &self,
        entry: &CompactionScriptTransitionEntry,
        pre_bytes: &[u8],
        post_bytes: &[u8],
        circuit_safe_checkpoint: bool,
    ) -> Result<StateTransitionProof, StateProvenanceError> {
        let actual_pre = blake3_hex(pre_bytes);
        if actual_pre != entry.pre_state_blake3 {
            return Err(StateProvenanceError::TamperedSnapshot {
                sequence_id: entry.sequence_id,
                snapshot_path: PathBuf::from(&entry.dataset_path),
                expected_blake3: entry.pre_state_blake3.clone(),
                actual_blake3: actual_pre,
            });
        }
        let actual_post = blake3_hex(post_bytes);
        if actual_post != entry.post_state_blake3 {
            return Err(StateProvenanceError::TamperedSnapshot {
                sequence_id: entry.sequence_id,
                snapshot_path: PathBuf::from(&entry.dataset_path),
                expected_blake3: entry.post_state_blake3.clone(),
                actual_blake3: actual_post,
            });
        }

        self.record_vector_ast_compaction(
            &entry.dataset_path,
            format!("vector_compaction:{}", entry.sequence_id),
            &entry.dataset_path,
            pre_bytes,
            post_bytes,
            entry.fragments_before,
            entry.fragments_after,
            entry.records_before,
            entry.records_after,
            circuit_safe_checkpoint,
        )
    }

    // --------------------------------------------------------------------------
    // Cryptographic Verification
    // --------------------------------------------------------------------------

    /// Verifies a single `StateTransitionProof` against this engine's trusted Ed25519
    /// verifying key, stored `merkle_proof` against `merkle_root`, AND live `ProvenanceMerkleLedger`
    /// inclusion against the ledger's top-level Merkle root.
    pub fn verify_transition_proof(
        &self,
        proof: &StateTransitionProof,
    ) -> Result<(), StateProvenanceError> {
        let trusted_vk = self.verifying_key_hex();
        proof.verify_signature(Some(&trusted_vk))?;

        // 1. Verify stored Merkle inclusion proof against the checkpoint's recorded Merkle root
        if !verify_merkle_proof(
            &proof.merkle_proof.leaf_hash,
            &proof.merkle_proof,
            &proof.merkle_root,
        ) {
            return Err(StateProvenanceError::MerkleProofMismatch {
                sequence_id: proof.sequence_id,
                expected_root: proof.merkle_root.clone(),
                actual_root: proof.merkle_proof.root.clone(),
            });
        }

        if proof.merkle_proof.leaf_index != proof.merkle_leaf_index {
            return Err(StateProvenanceError::MerkleProofMismatch {
                sequence_id: proof.sequence_id,
                expected_root: proof.merkle_root.clone(),
                actual_root: format!("leaf_index_mismatch:{}", proof.merkle_proof.leaf_index),
            });
        }

        // 2. Verify underlying signed ledger record and inclusion against current ledger Merkle root
        let ledger_rec = self
            .merkle_ledger
            .get_record(proof.merkle_leaf_index)
            .ok_or_else(|| StateProvenanceError::MerkleProofMismatch {
                sequence_id: proof.sequence_id,
                expected_root: proof.merkle_root.clone(),
                actual_root: "<missing_ledger_record>".to_string(),
            })?;

        ledger_rec
            .verify_signature()
            .map_err(|e| StateProvenanceError::InvalidSignature {
                sequence_id: proof.sequence_id,
                reason: format!("Ledger record signature invalid: {}", e),
            })?;

        let computed_leaf_hash = ledger_rec.compute_leaf_hash();
        if computed_leaf_hash != proof.merkle_proof.leaf_hash {
            return Err(StateProvenanceError::MerkleProofMismatch {
                sequence_id: proof.sequence_id,
                expected_root: proof.merkle_root.clone(),
                actual_root: format!("leaf_hash_mismatch:{}", computed_leaf_hash),
            });
        }

        let current_tree = self.merkle_ledger.merkle_tree();
        let current_root = current_tree.merkle_root();
        let current_proof = current_tree.generate_merkle_proof(proof.merkle_leaf_index)?;
        if !verify_merkle_proof(&computed_leaf_hash, &current_proof, &current_root) {
            return Err(StateProvenanceError::MerkleProofMismatch {
                sequence_id: proof.sequence_id,
                expected_root: current_root,
                actual_root: current_proof.root,
            });
        }

        Ok(())
    }

    /// Audits every transition in the WAL for chain linkage, Ed25519 signature, and Merkle inclusion.
    pub fn verify_all_transitions(&self) -> Result<usize, StateProvenanceError> {
        let transitions = self.transitions.read().unwrap();
        let mut expected_prev = GENESIS_TRANSITION_HASH.to_string();
        for proof in transitions.iter() {
            if proof.prev_transition_hash != expected_prev {
                return Err(StateProvenanceError::ChainLinkMismatch {
                    sequence_id: proof.sequence_id,
                    expected_prev,
                    actual_prev: proof.prev_transition_hash.clone(),
                });
            }
            self.verify_transition_proof(proof)?;
            expected_prev = proof.transition_hash.clone();
        }
        Ok(transitions.len())
    }

    /// Non-destructively verifies all proofs and snapshots required for rolling back to the
    /// last known good checkpoint without modifying disk artifacts or WAL state.
    pub fn preflight_verify_last_good(&self) -> Result<(), StateProvenanceError> {
        let _guard = self.commit_lock.lock().unwrap();
        let transitions = self.transitions.read().unwrap();
        if transitions.is_empty() {
            return Err(StateProvenanceError::NoSafeCheckpointAvailable);
        }
        let target_idx = Self::resolve_last_good_index(&transitions, None)?;
        let _plan = self.build_verified_rollback_plan(&transitions, target_idx)?;
        Ok(())
    }

    fn read_and_verify_snapshot(
        sequence_id: u64,
        snapshot_path: &Path,
        expected_blake3: &str,
    ) -> Result<Vec<u8>, StateProvenanceError> {
        let mut file =
            File::open(snapshot_path).map_err(|_| StateProvenanceError::TamperedSnapshot {
                sequence_id,
                snapshot_path: snapshot_path.to_path_buf(),
                expected_blake3: expected_blake3.to_string(),
                actual_blake3: "<missing_snapshot>".to_string(),
            })?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let actual_blake3 = blake3_hex(&bytes);
        if actual_blake3 != expected_blake3 {
            return Err(StateProvenanceError::TamperedSnapshot {
                sequence_id,
                snapshot_path: snapshot_path.to_path_buf(),
                expected_blake3: expected_blake3.to_string(),
                actual_blake3,
            });
        }
        Ok(bytes)
    }

    fn build_verified_rollback_plan(
        &self,
        transitions: &[StateTransitionProof],
        target_idx: Option<usize>,
    ) -> Result<VerifiedRollbackPlan, StateProvenanceError> {
        if transitions.is_empty() {
            return Err(StateProvenanceError::NoSafeCheckpointAvailable);
        }

        // Step 1: Verify chain linkage, Ed25519 signatures, and Merkle inclusion proofs
        // across every record BEFORE reading/writing snapshots.
        let mut expected_prev = GENESIS_TRANSITION_HASH.to_string();
        let mut verified_signatures_count = 0usize;
        let mut verified_merkle_proofs_count = 0usize;

        for t in transitions {
            if t.prev_transition_hash != expected_prev {
                return Err(StateProvenanceError::ChainLinkMismatch {
                    sequence_id: t.sequence_id,
                    expected_prev,
                    actual_prev: t.prev_transition_hash.clone(),
                });
            }
            self.verify_transition_proof(t)?;
            verified_signatures_count += 1;
            verified_merkle_proofs_count += 1;
            expected_prev = t.transition_hash.clone();
        }

        // Step 2: Determine transitions to revert and verify EVERY required snapshot digest
        // in memory BEFORE writing a single byte to target files.
        let revert_start_idx = match target_idx {
            Some(idx) => idx + 1,
            None => 0,
        };

        let mut reverted_indices = Vec::new();
        let mut reverted_sequences = Vec::new();
        let mut writes_by_path: BTreeMap<PathBuf, PlannedArtifactWrite> = BTreeMap::new();
        let mut verified_snapshots_count = 0usize;

        if revert_start_idx < transitions.len() {
            for idx in (revert_start_idx..transitions.len()).rev() {
                let t = &transitions[idx];
                if t.rogue_reverted {
                    continue;
                }
                let pre_bytes = Self::read_and_verify_snapshot(
                    t.sequence_id,
                    &t.pre_snapshot_path,
                    &t.pre_state_blake3,
                )?;
                verified_snapshots_count += 1;
                reverted_indices.push(idx);
                reverted_sequences.push(t.sequence_id);
                writes_by_path.insert(
                    t.artifact_path.clone(),
                    PlannedArtifactWrite {
                        sequence_id: t.sequence_id,
                        artifact_key: t.artifact_key.clone(),
                        artifact_path: t.artifact_path.clone(),
                        bytes: pre_bytes,
                        expected_blake3: t.pre_state_blake3.clone(),
                        snapshot_used: t.pre_snapshot_path.clone(),
                        action: "reverted_to_pre_snapshot",
                    },
                );
            }
        }

        let (target_sequence_id, target_merkle_root) = if let Some(idx) = target_idx {
            let target = &transitions[idx];
            let post_bytes = Self::read_and_verify_snapshot(
                target.sequence_id,
                &target.post_snapshot_path,
                &target.post_state_blake3,
            )?;
            verified_snapshots_count += 1;
            writes_by_path.insert(
                target.artifact_path.clone(),
                PlannedArtifactWrite {
                    sequence_id: target.sequence_id,
                    artifact_key: target.artifact_key.clone(),
                    artifact_path: target.artifact_path.clone(),
                    bytes: post_bytes,
                    expected_blake3: target.post_state_blake3.clone(),
                    snapshot_used: target.post_snapshot_path.clone(),
                    action: "restored_checkpoint_post_snapshot",
                },
            );
            (Some(target.sequence_id), target.merkle_root.clone())
        } else {
            (None, self.merkle_root())
        };

        Ok(VerifiedRollbackPlan {
            target_sequence_id,
            target_merkle_root,
            verified_signatures_count,
            verified_merkle_proofs_count,
            verified_snapshots_count,
            reverted_indices,
            reverted_sequences,
            writes_by_path,
        })
    }

    fn execute_verified_plan_locked(
        &self,
        transitions: &mut Vec<StateTransitionProof>,
        plan: VerifiedRollbackPlan,
        reason: &str,
        quarantine_manifests: Vec<QuarantineManifest>,
    ) -> Result<VerifiedRollbackReport, StateProvenanceError> {
        let mut restored_artifacts = Vec::with_capacity(plan.writes_by_path.len());
        let mut restored_paths = Vec::with_capacity(plan.writes_by_path.len());

        for (path, write_plan) in plan.writes_by_path {
            atomic_write_bytes(&path, &write_plan.bytes)?;
            restored_paths.push(path.to_string_lossy().to_string());
            restored_artifacts.push(RestoredArtifactSummary {
                sequence_id: write_plan.sequence_id,
                artifact_key: write_plan.artifact_key,
                artifact_path: write_plan.artifact_path,
                restored_blake3: write_plan.expected_blake3,
                snapshot_used: write_plan.snapshot_used,
                action: write_plan.action.to_string(),
            });
        }

        let now_ms = current_timestamp_ms();
        for idx in plan.reverted_indices {
            transitions[idx].rogue_reverted = true;
            transitions[idx].reverted_at_ms = Some(now_ms);
            transitions[idx].rollback_reason = Some(reason.to_string());
        }

        self.rewrite_wal_atomically(transitions)?;

        let rollback_id = format!("rb-{}", uuid::Uuid::new_v4());
        let mut audit = RollbackAuditRecord {
            rollback_id: rollback_id.clone(),
            timestamp_ms: now_ms,
            target_sequence_id: plan.target_sequence_id,
            reverted_sequences: plan.reverted_sequences.clone(),
            restored_paths,
            reason: reason.to_string(),
            verifying_key_hex: String::new(),
            ed25519_signature_hex: String::new(),
        };
        audit.sign(&self.signing_key);
        self.append_rollback_audit(&audit)?;

        Ok(VerifiedRollbackReport {
            rollback_id,
            target_sequence_id: plan.target_sequence_id,
            target_merkle_root: plan.target_merkle_root,
            verified_signatures_count: plan.verified_signatures_count,
            verified_merkle_proofs_count: plan.verified_merkle_proofs_count,
            verified_snapshots_count: plan.verified_snapshots_count,
            reverted_sequences: plan.reverted_sequences,
            restored_artifacts,
            quarantine_manifests,
            rollback_timestamp_ms: now_ms,
        })
    }

    // --------------------------------------------------------------------------
    // Cryptographically Verified Instant Rollback
    // --------------------------------------------------------------------------

    /// Verifies Ed25519 signatures, chain linkage, Merkle inclusion proofs, and snapshot
    /// BLAKE3 digests BEFORE atomically restoring state back to `target_sequence_id`.
    pub fn verify_and_rollback_to_sequence(
        &self,
        target_sequence_id: u64,
    ) -> Result<VerifiedRollbackReport, StateProvenanceError> {
        let _guard = self.commit_lock.lock().unwrap();
        let mut transitions = self.transitions.write().unwrap();

        let target_idx = transitions
            .iter()
            .position(|t| t.sequence_id == target_sequence_id)
            .ok_or(StateProvenanceError::SequenceNotFound {
                sequence_id: target_sequence_id,
            })?;

        let plan = self.build_verified_rollback_plan(&transitions, Some(target_idx))?;
        let reason = format!("Verified rollback to sequence {}", target_sequence_id);
        self.execute_verified_plan_locked(&mut transitions, plan, &reason, Vec::new())
    }

    /// Resolves the last known good checkpoint (`circuit_safe_checkpoint && !rogue_reverted`)
    /// or pre-mutation baseline, verifies all cryptographic proofs and snapshot digests, and
    /// atomically restores target artifacts (`temp + sync_all + rename`).
    pub fn verify_and_rollback_to_last_good(
        &self,
    ) -> Result<VerifiedRollbackReport, StateProvenanceError> {
        let _guard = self.commit_lock.lock().unwrap();
        let mut transitions = self.transitions.write().unwrap();

        if transitions.is_empty() {
            return Err(StateProvenanceError::NoSafeCheckpointAvailable);
        }

        let target_idx = Self::resolve_last_good_index(&transitions, None)?;
        let plan = self.build_verified_rollback_plan(&transitions, target_idx)?;
        let reason = match target_idx {
            Some(idx) => format!(
                "Verified instant rollback to last good checkpoint sequence {}",
                transitions[idx].sequence_id
            ),
            None => {
                "Verified instant rollback of uncheckpointed transitions to baseline".to_string()
            }
        };
        self.execute_verified_plan_locked(&mut transitions, plan, &reason, Vec::new())
    }

    fn resolve_last_good_index(
        transitions: &[StateTransitionProof],
        override_seq: Option<u64>,
    ) -> Result<Option<usize>, StateProvenanceError> {
        if let Some(seq) = override_seq {
            let idx = transitions
                .iter()
                .position(|t| t.sequence_id == seq)
                .ok_or(StateProvenanceError::SequenceNotFound { sequence_id: seq })?;
            return Ok(Some(idx));
        }

        // Highest un-reverted safe checkpoint.
        if let Some(idx) = transitions
            .iter()
            .rposition(|t| t.circuit_safe_checkpoint && !t.rogue_reverted)
        {
            return Ok(Some(idx));
        }

        // If no safe checkpoint exists yet, allow reverting any un-reverted transitions
        // back to their `pre_snapshot_path` baseline.
        if transitions.iter().any(|t| !t.rogue_reverted) {
            return Ok(None);
        }

        Err(StateProvenanceError::NoSafeCheckpointAvailable)
    }

    fn resolve_trip_target_index(
        transitions: &[StateTransitionProof],
        override_seq: Option<u64>,
    ) -> Result<Option<usize>, StateProvenanceError> {
        if let Some(seq) = override_seq {
            let idx = transitions
                .iter()
                .position(|t| t.sequence_id == seq)
                .ok_or(StateProvenanceError::SequenceNotFound { sequence_id: seq })?;
            return Ok(Some(idx));
        }

        // Prefer rolling back all un-reverted `circuit_safe_checkpoint == false` transitions
        // to the latest safe checkpoint preceding them.
        if let Some(first_unsafe) = transitions
            .iter()
            .position(|t| !t.circuit_safe_checkpoint && !t.rogue_reverted)
        {
            let preceding_safe = transitions[..first_unsafe]
                .iter()
                .rposition(|t| t.circuit_safe_checkpoint && !t.rogue_reverted);
            return Ok(preceding_safe);
        }

        // If every un-reverted transition was marked safe and telemetry still tripped,
        // revert the latest un-reverted transition to its immediate predecessor.
        let unreverted_indices: Vec<usize> = transitions
            .iter()
            .enumerate()
            .filter(|(_, t)| !t.rogue_reverted)
            .map(|(i, _)| i)
            .collect();

        if unreverted_indices.is_empty() {
            return Err(StateProvenanceError::NoSafeCheckpointAvailable);
        }
        if unreverted_indices.len() == 1 {
            return Ok(None);
        }
        let prev_idx = unreverted_indices[unreverted_indices.len() - 2];
        Ok(Some(prev_idx))
    }

    // --------------------------------------------------------------------------
    // Telemetry Circuit-Breaker Integration & Quarantine
    // --------------------------------------------------------------------------

    /// Evaluates live telemetry & PID hysteresis loop state. When a circuit-breaker
    /// trip occurs (latency/thermal/panic/loss breach, oscillation flap, or PID
    /// `LoopDecision::Quarantine`), cryptographically verifies rollback proofs and
    /// snapshots first, quarantines the failing artifacts via `PidAdaptiveHysteresisLoop`,
    /// marks rogue transitions `rogue_reverted = true`, and atomically restores the last
    /// known good state (`temp + rename`).
    pub fn evaluate_telemetry_and_rollback_if_tripped(
        &self,
        pid_loop: &mut PidAdaptiveHysteresisLoop,
        observation: &TelemetryHealthObservation,
        criteria: &TelemetryTripCriteria,
    ) -> Result<TelemetryCircuitEvaluation, StateProvenanceError> {
        let mut trip_reasons = Vec::new();

        if observation.observed_p99_latency_ms > criteria.max_p99_latency_ms {
            trip_reasons.push(format!(
                "P99 latency breach: {:.2}ms > {:.2}ms",
                observation.observed_p99_latency_ms, criteria.max_p99_latency_ms
            ));
        }
        if let Some(temp) = observation.observed_cpu_temp_celsius {
            if temp > criteria.max_cpu_temp_celsius {
                trip_reasons.push(format!(
                    "CPU thermal breach: {:.2}C > {:.2}C",
                    temp, criteria.max_cpu_temp_celsius
                ));
            }
        }
        if observation.observed_panic_rate > criteria.max_panic_rate {
            trip_reasons.push(format!(
                "Panic rate breach: {:.4} > {:.4}",
                observation.observed_panic_rate, criteria.max_panic_rate
            ));
        }
        if let (Some(base_loss), Some(obs_loss)) =
            (observation.baseline_loss, observation.observed_loss)
        {
            let allowed = if base_loss.abs() > f64::EPSILON {
                base_loss * (1.0 + criteria.max_loss_regression_ratio)
            } else {
                criteria.max_loss_regression_ratio
            };
            if obs_loss > allowed {
                trip_reasons.push(format!(
                    "Neural loss regression breach: {:.6} > {:.6} (baseline {:.6})",
                    obs_loss, allowed, base_loss
                ));
            }
        }

        let probe_target = {
            let tx = self.transitions.read().unwrap();
            tx.iter()
                .rev()
                .find(|t| !t.rogue_reverted)
                .map(|t| t.artifact_path.clone())
                .unwrap_or_else(|| self.workspace_root.join(&observation.symbol_name))
        };

        let loop_decision = pid_loop.step(
            observation.error_count,
            &observation.ast_state_hash,
            &probe_target,
            &observation.symbol_name,
            &observation.target_crate,
            &observation.error_code,
            &observation.error_message,
        )?;

        let mut pid_oscillation = OscillationPattern::None;
        let mut initial_quarantine_manifest: Option<QuarantineManifest> = None;

        match &loop_decision {
            LoopDecision::Quarantine { reason, manifest } => {
                trip_reasons.push(reason.clone());
                initial_quarantine_manifest = Some(manifest.clone());
            }
            LoopDecision::OscillationDamped { pattern, .. } => {
                pid_oscillation = pattern.clone();
                if criteria.trip_on_oscillation {
                    trip_reasons.push(format!(
                        "PID thrashing oscillation detected: {:?}",
                        pattern
                    ));
                }
            }
            _ => {}
        }

        if trip_reasons.is_empty() {
            return Ok(TelemetryCircuitEvaluation {
                tripped: false,
                trip_reasons,
                circuit_state: pid_loop.state(),
                loop_decision: Some(loop_decision),
                rollback_report: None,
                quarantine_manifests: Vec::new(),
            });
        }

        let combined_reason = trip_reasons.join("; ");

        let _guard = self.commit_lock.lock().unwrap();
        let mut transitions = self.transitions.write().unwrap();

        let target_idx = Self::resolve_trip_target_index(
            &transitions,
            criteria.rollback_target_sequence_override,
        )?;
        // Verify ALL signatures, Merkle proofs, and snapshot BLAKE3 hashes BEFORE
        // quarantining or writing any byte to disk.
        let plan = self.build_verified_rollback_plan(&transitions, target_idx)?;

        // Quarantine every distinct rogue artifact before overwriting it with verified clean bytes.
        let mut quarantine_manifests = Vec::new();
        let mut already_quarantined_paths: HashSet<PathBuf> = HashSet::new();

        if let Some(manifest) = initial_quarantine_manifest {
            already_quarantined_paths.insert(PathBuf::from(&manifest.target_file));
            quarantine_manifests.push(manifest);
        }

        let severity_error = (observation.error_count.max(1) as f64)
            + (observation.observed_p99_latency_ms / 100.0);

        for &idx in &plan.reverted_indices {
            let t = &transitions[idx];
            if already_quarantined_paths.insert(t.artifact_path.clone()) {
                let manifest = pid_loop.force_quarantine_on_breach(
                    &t.artifact_path,
                    t.mutation_kind.symbol_label(),
                    t.mutation_kind.target_crate_label(),
                    &observation.error_code,
                    &combined_reason,
                    severity_error,
                    pid_oscillation.clone(),
                )?;
                quarantine_manifests.push(manifest);
            }
        }

        let report = self.execute_verified_plan_locked(
            &mut transitions,
            plan,
            &combined_reason,
            quarantine_manifests.clone(),
        )?;

        Ok(TelemetryCircuitEvaluation {
            tripped: true,
            trip_reasons,
            circuit_state: pid_loop.state(),
            loop_decision: Some(loop_decision),
            rollback_report: Some(report),
            quarantine_manifests,
        })
    }

    /// Convenience wrapper bridging `TelemetryAnomalyMonitor`'s `AnomalyAlert` directly to
    /// verified provenance rollback and PID quarantine.
    pub fn evaluate_anomaly_and_rollback_if_tripped(
        &self,
        pid_loop: &mut PidAdaptiveHysteresisLoop,
        alert: &AnomalyAlert,
        crate_name: impl Into<String>,
        criteria: &TelemetryTripCriteria,
    ) -> Result<TelemetryCircuitEvaluation, StateProvenanceError> {
        let obs = TelemetryHealthObservation::from_anomaly_alert(alert, crate_name);
        self.evaluate_telemetry_and_rollback_if_tripped(pid_loop, &obs, criteria)
    }
}
