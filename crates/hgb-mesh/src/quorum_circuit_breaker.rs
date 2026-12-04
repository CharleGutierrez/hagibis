//! # Quorum-Based Circuit Breaker for Hagibis Mesh Nodes
//!
//! Strengthens distributed mesh resilience by combining:
//! 1. Quorum-based cluster state validation: requires agreement from at least 2 adjacent
//!    mesh nodes before transitioning to `GlobalOpen` or `PermTripped`.
//! 2. Localized fault isolation: transient error spikes with fewer than 2 peer endorsements
//!    are isolated to `LocalOpen`, preventing cluster-wide service isolation.
//! 3. Randomized exponential backoff with full jitter smoothing:
//!    `uniform(0.0, min(t_max, t0 * 2^failures))`

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};
use libp2p::identity::PublicKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::distributed_raft_state_machine::{AutopoieticPatchCommit, CircuitBreakerTransition};
use crate::error::{MeshError, Result};
use crate::secure_transport::{
    compute_hmac_sha256, verify_hmac_sha256_constant_time, NodeIdentity,
};

/// Circuit breaker operational states in the distributed mesh
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CircuitBreakerState {
    /// Normal operation; requests permitted
    Closed,
    /// Trial probing state allowing controlled test invocations
    HalfOpen,
    /// Recovery probation state requiring consecutive successes before returning to Closed
    Recovery,
    /// Localized transient trip isolated to this node (insufficient quorum for global trip)
    LocalOpen,
    /// Confirmed global cluster-wide open trip endorsed by >= 2 adjacent mesh peers
    GlobalOpen,
    /// Permanent trip due to repeated identical AST failures endorsed by mesh quorum
    PermTripped,
    /// Permanent cryptographic lockout due to flapping compilation oscillation
    PermTrippedCryptolocked,
}

impl CircuitBreakerState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Closed => "CLOSED",
            Self::HalfOpen => "HALF_OPEN",
            Self::Recovery => "RECOVERY",
            Self::LocalOpen => "LOCAL_OPEN",
            Self::GlobalOpen => "GLOBAL_OPEN",
            Self::PermTripped => "PERM_TRIPPED",
            Self::PermTrippedCryptolocked => "PERM_TRIPPED_CRYPTOLOCKED",
        }
    }

    pub fn is_open(&self) -> bool {
        matches!(self, Self::LocalOpen | Self::GlobalOpen | Self::PermTripped | Self::PermTrippedCryptolocked)
    }

    pub fn is_globally_tripped(&self) -> bool {
        matches!(self, Self::GlobalOpen | Self::PermTripped | Self::PermTrippedCryptolocked)
    }
}

/// Peer node endorsement for circuit breaker state transition
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerEndorsement {
    pub peer_id: String,
    pub endorsed: bool,
    pub timestamp_ms: u64,
    pub signature: Option<String>,
    pub reason: String,
}

impl PeerEndorsement {
    pub fn new(peer_id: impl Into<String>, endorsed: bool, reason: impl Into<String>) -> Self {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        Self {
            peer_id: peer_id.into(),
            endorsed,
            timestamp_ms: now_ms,
            signature: None,
            reason: reason.into(),
        }
    }

    pub fn with_signature(mut self, signature: impl Into<String>) -> Self {
        self.signature = Some(signature.into());
        self
    }
}

/// Result of evaluating mesh quorum across peer endorsements
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuorumVoteResult {
    /// Quorum accepted (>= required_quorum peer endorsements)
    QuorumAccepted {
        achieved_peers: usize,
        required_peers: usize,
        transitioned_state: CircuitBreakerState,
    },
    /// Quorum rejected (< required_quorum peer endorsements); breaker isolated locally
    QuorumRejected {
        achieved_peers: usize,
        required_peers: usize,
        isolated_state: CircuitBreakerState,
        reason: String,
    },
}

impl QuorumVoteResult {
    pub fn is_accepted(&self) -> bool {
        matches!(self, Self::QuorumAccepted { .. })
    }

    pub fn achieved_peers(&self) -> usize {
        match self {
            Self::QuorumAccepted { achieved_peers, .. } => *achieved_peers,
            Self::QuorumRejected { achieved_peers, .. } => *achieved_peers,
        }
    }
}

/// Categorized failure modes triggering distributed mesh immunity propagation
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FailureModeKind {
    CompilationError,
    MemoryLeak,
    ThermalRunaway,
    AbiMismatch,
}

impl FailureModeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CompilationError => "CompilationError",
            Self::MemoryLeak => "MemoryLeak",
            Self::ThermalRunaway => "ThermalRunaway",
            Self::AbiMismatch => "AbiMismatch",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "CompilationError" | "compilation_error" => Ok(Self::CompilationError),
            "MemoryLeak" | "memory_leak" => Ok(Self::MemoryLeak),
            "ThermalRunaway" | "thermal_runaway" => Ok(Self::ThermalRunaway),
            "AbiMismatch" | "abi_mismatch" => Ok(Self::AbiMismatch),
            other => Err(MeshError::InvalidState(format!(
                "Unknown FailureModeKind '{other}'"
            ))),
        }
    }
}

impl fmt::Display for FailureModeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Recommended compiler/builder configuration override patch replicated alongside an immunity signature
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BuilderConfigPatch {
    pub rustflags_add: Vec<String>,
    pub feature_flags_disable: Vec<String>,
    pub codegen_units_override: Option<u32>,
    pub env_overrides: BTreeMap<String, String>,
    pub quarantine_targets: Vec<String>,
}

impl BuilderConfigPatch {
    pub fn merge_from(&mut self, other: &Self) {
        for flag in &other.rustflags_add {
            if !self.rustflags_add.contains(flag) {
                self.rustflags_add.push(flag.clone());
            }
        }
        for feat in &other.feature_flags_disable {
            if !self.feature_flags_disable.contains(feat) {
                self.feature_flags_disable.push(feat.clone());
            }
        }
        if let Some(cgu) = other.codegen_units_override {
            self.codegen_units_override = Some(match self.codegen_units_override {
                Some(existing) => existing.min(cgu),
                None => cgu,
            });
        }
        for (k, v) in &other.env_overrides {
            self.env_overrides.insert(k.clone(), v.clone());
        }
        for target in &other.quarantine_targets {
            if !self.quarantine_targets.contains(target) {
                self.quarantine_targets.push(target.clone());
            }
        }
    }

    pub fn conflicts_with(&self, target_component: &str, proposed_rustflags: &str, enabled_features: &[String]) -> bool {
        if self.quarantine_targets.iter().any(|t| t == target_component) {
            return true;
        }
        for disabled in &self.feature_flags_disable {
            if enabled_features.iter().any(|f| f == disabled) {
                return true;
            }
        }
        for required_flag in &self.rustflags_add {
            if !proposed_rustflags.contains(required_flag.as_str()) {
                return true;
            }
        }
        false
    }
}

/// Cryptographic Immunity Signature broadcast across the mesh when a node's circuit breaker trips
/// or commits a verified autopoietic remediation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImmunitySignature {
    pub immunity_id: String,
    pub failure_mode: FailureModeKind,
    pub error_or_callsite_fingerprint: String,
    pub remediation_diff_hash: String,
    pub target_component: String,
    pub builder_patch: BuilderConfigPatch,
    pub issuer_node_id: String,
    pub timestamp_ms: u64,
    pub blake3_digest: String,
    pub hmac_sha256: [u8; 32],
    pub ed25519_signature: Vec<u8>,
    pub issuer_pubkey_protobuf: Option<Vec<u8>>,
}

impl ImmunitySignature {
    /// Builds deterministic sorted-key canonical JSON bytes for cryptographic hashing & signing
    /// (100% reproducible across Rust and Python CLI scripts).
    pub fn canonical_payload_bytes_for(
        failure_mode: FailureModeKind,
        error_or_callsite_fingerprint: &str,
        remediation_diff_hash: &str,
        target_component: &str,
        builder_patch: &BuilderConfigPatch,
        issuer_node_id: &str,
        timestamp_ms: u64,
    ) -> Vec<u8> {
        let mut patch_map = BTreeMap::new();
        patch_map.insert(
            "codegen_units_override",
            match builder_patch.codegen_units_override {
                Some(v) => Value::from(v),
                None => Value::Null,
            },
        );
        patch_map.insert(
            "env_overrides",
            serde_json::to_value(&builder_patch.env_overrides).unwrap_or(Value::Null),
        );
        patch_map.insert(
            "feature_flags_disable",
            json!(builder_patch.feature_flags_disable),
        );
        patch_map.insert(
            "quarantine_targets",
            json!(builder_patch.quarantine_targets),
        );
        patch_map.insert("rustflags_add", json!(builder_patch.rustflags_add));

        let mut root = BTreeMap::new();
        root.insert("builder_patch", serde_json::to_value(patch_map).unwrap_or(Value::Null));
        root.insert(
            "error_or_callsite_fingerprint",
            Value::from(error_or_callsite_fingerprint),
        );
        root.insert("failure_mode", Value::from(failure_mode.as_str()));
        root.insert("issuer_node_id", Value::from(issuer_node_id));
        root.insert("remediation_diff_hash", Value::from(remediation_diff_hash));
        root.insert("target_component", Value::from(target_component));
        root.insert("timestamp_ms", Value::from(timestamp_ms));

        serde_json::to_vec(&root).unwrap_or_default()
    }

    pub fn canonical_payload_bytes(&self) -> Vec<u8> {
        Self::canonical_payload_bytes_for(
            self.failure_mode,
            &self.error_or_callsite_fingerprint,
            &self.remediation_diff_hash,
            &self.target_component,
            &self.builder_patch,
            &self.issuer_node_id,
            self.timestamp_ms,
        )
    }

    /// Creates a deterministic ImmunitySignature authenticated with BLAKE3 + HMAC-SHA256
    pub fn sign_hmac_blake3(
        failure_mode: FailureModeKind,
        error_or_callsite_fingerprint: impl Into<String>,
        remediation_diff_hash: impl Into<String>,
        target_component: impl Into<String>,
        builder_patch: BuilderConfigPatch,
        issuer_node_id: impl Into<String>,
        timestamp_ms: u64,
        shared_hmac_secret: &[u8],
    ) -> Self {
        let error_or_callsite_fingerprint = error_or_callsite_fingerprint.into();
        let remediation_diff_hash = remediation_diff_hash.into();
        let target_component = target_component.into();
        let issuer_node_id = issuer_node_id.into();

        let canonical = Self::canonical_payload_bytes_for(
            failure_mode,
            &error_or_callsite_fingerprint,
            &remediation_diff_hash,
            &target_component,
            &builder_patch,
            &issuer_node_id,
            timestamp_ms,
        );
        let blake3_digest = blake3::hash(&canonical).to_hex().to_string();
        let hmac_sha256 = compute_hmac_sha256(shared_hmac_secret, &canonical);
        let immunity_id = format!("imm-{}", &blake3_digest[..16]);

        Self {
            immunity_id,
            failure_mode,
            error_or_callsite_fingerprint,
            remediation_diff_hash,
            target_component,
            builder_patch,
            issuer_node_id,
            timestamp_ms,
            blake3_digest,
            hmac_sha256,
            ed25519_signature: Vec::new(),
            issuer_pubkey_protobuf: None,
        }
    }

    /// Creates a deterministic ImmunitySignature authenticated with BLAKE3 + HMAC-SHA256 + Ed25519
    pub fn sign_with_identity(
        identity: &NodeIdentity,
        shared_hmac_secret: &[u8],
        failure_mode: FailureModeKind,
        error_or_callsite_fingerprint: impl Into<String>,
        remediation_diff_hash: impl Into<String>,
        target_component: impl Into<String>,
        builder_patch: BuilderConfigPatch,
        issuer_node_id: impl Into<String>,
        timestamp_ms: u64,
    ) -> Result<Self> {
        let mut sig = Self::sign_hmac_blake3(
            failure_mode,
            error_or_callsite_fingerprint,
            remediation_diff_hash,
            target_component,
            builder_patch,
            issuer_node_id,
            timestamp_ms,
            shared_hmac_secret,
        );
        let canonical = sig.canonical_payload_bytes();
        let mut signable = Vec::with_capacity(canonical.len() + 32);
        signable.extend_from_slice(&canonical);
        signable.extend_from_slice(&sig.hmac_sha256);

        sig.ed25519_signature = identity.sign(&signable)?;
        sig.issuer_pubkey_protobuf = Some(identity.public_key().encode_protobuf());
        Ok(sig)
    }

    /// Verifies BLAKE3 integrity, constant-time HMAC-SHA256 tag, and Ed25519 signature (if expected/present)
    pub fn verify(
        &self,
        shared_hmac_secret: &[u8],
        expected_pubkey: Option<&PublicKey>,
    ) -> Result<()> {
        let canonical = self.canonical_payload_bytes();
        let expected_b3 = blake3::hash(&canonical).to_hex().to_string();
        if expected_b3.as_bytes().len() != self.blake3_digest.as_bytes().len() {
            return Err(MeshError::CheckpointHashMismatch {
                expected: expected_b3,
                actual: self.blake3_digest.clone(),
            });
        }
        let mut b3_diff = 0u8;
        for (a, b) in expected_b3.as_bytes().iter().zip(self.blake3_digest.as_bytes().iter()) {
            b3_diff |= a ^ b;
        }
        if b3_diff != 0 {
            return Err(MeshError::CheckpointHashMismatch {
                expected: expected_b3,
                actual: self.blake3_digest.clone(),
            });
        }

        if !verify_hmac_sha256_constant_time(shared_hmac_secret, &canonical, &self.hmac_sha256) {
            return Err(MeshError::HmacMismatch);
        }

        let mut signable = Vec::with_capacity(canonical.len() + 32);
        signable.extend_from_slice(&canonical);
        signable.extend_from_slice(&self.hmac_sha256);

        if let Some(pk) = expected_pubkey {
            if self.ed25519_signature.is_empty() {
                return Err(MeshError::SignatureVerificationFailed(
                    "Missing Ed25519 signature on ImmunitySignature".to_string(),
                ));
            }
            NodeIdentity::verify_signature(pk, &signable, &self.ed25519_signature)?;
        } else if !self.ed25519_signature.is_empty() {
            let pb = self.issuer_pubkey_protobuf.as_deref().ok_or_else(|| {
                MeshError::SignatureVerificationFailed(
                    "Ed25519 signature present without issuer public key".to_string(),
                )
            })?;
            let pk = PublicKey::try_decode_protobuf(pb).map_err(|e| {
                MeshError::SignatureVerificationFailed(format!(
                    "Invalid issuer protobuf public key: {e}"
                ))
            })?;
            NodeIdentity::verify_signature(&pk, &signable, &self.ed25519_signature)?;
        }

        Ok(())
    }

    /// Converts this immunity signature into a Raft `AutopoieticPatchCommit` payload
    pub fn to_autopoietic_patch_commit(&self) -> AutopoieticPatchCommit {
        AutopoieticPatchCommit {
            patch_id: self.immunity_id.clone(),
            target_component: self.target_component.clone(),
            patch_checksum: self.blake3_digest.clone(),
            author_node_id: self.issuer_node_id.clone(),
            timestamp: self.timestamp_ms,
        }
    }

    /// Converts this immunity signature into a Raft `CircuitBreakerTransition` payload
    pub fn to_circuit_breaker_transition(&self) -> CircuitBreakerTransition {
        CircuitBreakerTransition {
            breaker_id: format!("immunity-breaker:{}", self.target_component),
            state: "PermTripped".to_string(),
            reason: format!(
                "{} fingerprint={} diff={}",
                self.failure_mode, self.error_or_callsite_fingerprint, self.remediation_diff_hash
            ),
            timestamp: self.timestamp_ms,
        }
    }
}

/// Persisted entry in `preemptive_builder_patches.json`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreemptiveBuilderPatchEntry {
    pub immunity: ImmunitySignature,
    pub applied_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PreemptiveBuilderPatchesDiskFormat {
    pub version: u32,
    pub updated_at_ms: u64,
    pub active_patches: Vec<PreemptiveBuilderPatchEntry>,
    pub merged_overrides_by_target: BTreeMap<String, BuilderConfigPatch>,
}

/// Persistent atomic store managing downstream `preemptive_builder_patches.json` and `immunity_ledger.json`.
///
/// Downstream peers verify incoming `ImmunitySignature`s and persist validated builder overrides here
/// so subsequent builds preemptively avoid known failing configurations.
pub struct PreemptiveBuilderPatchStore {
    base_dir: PathBuf,
    entries: RwLock<BTreeMap<String, PreemptiveBuilderPatchEntry>>,
}

impl PreemptiveBuilderPatchStore {
    pub fn open_or_create<P: AsRef<Path>>(base_dir: P) -> Result<Self> {
        let dir = base_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let mut map = BTreeMap::new();
        let patches_path = dir.join("preemptive_builder_patches.json");
        if patches_path.exists() {
            if let Ok(raw) = fs::read(&patches_path) {
                if let Ok(parsed) = serde_json::from_slice::<PreemptiveBuilderPatchesDiskFormat>(&raw)
                {
                    for entry in parsed.active_patches {
                        map.insert(entry.immunity.immunity_id.clone(), entry);
                    }
                }
            }
        }

        Ok(Self {
            base_dir: dir,
            entries: RwLock::new(map),
        })
    }

    pub fn patches_file_path(&self) -> PathBuf {
        self.base_dir.join("preemptive_builder_patches.json")
    }

    pub fn ledger_file_path(&self) -> PathBuf {
        self.base_dir.join("immunity_ledger.json")
    }

    /// Verifies `immunity` cryptographically and atomically persists it into `preemptive_builder_patches.json`
    /// and `immunity_ledger.json`. Returns `Ok(true)` if newly inserted, `Ok(false)` if already present.
    pub fn record_verified_immunity(
        &self,
        immunity: &ImmunitySignature,
        shared_hmac_secret: &[u8],
        expected_pubkey: Option<&PublicKey>,
    ) -> Result<bool> {
        immunity.verify(shared_hmac_secret, expected_pubkey)?;

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let inserted = {
            let mut guard = self
                .entries
                .write()
                .map_err(|_| MeshError::LockError("PreemptiveBuilderPatchStore lock poisoned".into()))?;
            if guard.contains_key(&immunity.immunity_id) {
                false
            } else {
                guard.insert(
                    immunity.immunity_id.clone(),
                    PreemptiveBuilderPatchEntry {
                        immunity: immunity.clone(),
                        applied_at_ms: now_ms,
                    },
                );
                true
            }
        };

        self.persist_atomic()?;
        Ok(inserted)
    }

    pub fn list_entries(&self) -> Vec<PreemptiveBuilderPatchEntry> {
        self.entries
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Computes merged `BuilderConfigPatch` applicable to `target_component` (or `"*"` global overrides)
    pub fn merged_patch_for_target(&self, target_component: &str) -> BuilderConfigPatch {
        let mut merged = BuilderConfigPatch::default();
        if let Ok(guard) = self.entries.read() {
            for entry in guard.values() {
                if entry.immunity.target_component == target_component
                    || entry.immunity.target_component == "*"
                    || entry
                        .immunity
                        .builder_patch
                        .quarantine_targets
                        .iter()
                        .any(|t| t == target_component)
                {
                    merged.merge_from(&entry.immunity.builder_patch);
                }
            }
        }
        merged
    }

    /// Returns matching `ImmunitySignature` if a proposed build configuration hits a known failing pattern
    pub fn should_avoid_build_config(
        &self,
        target_component: &str,
        proposed_rustflags: &str,
        enabled_features: &[String],
    ) -> Option<ImmunitySignature> {
        let guard = self.entries.read().ok()?;
        for entry in guard.values() {
            if entry.immunity.target_component == target_component
                || entry.immunity.target_component == "*"
            {
                if entry.immunity.builder_patch.conflicts_with(
                    target_component,
                    proposed_rustflags,
                    enabled_features,
                ) {
                    return Some(entry.immunity.clone());
                }
            }
        }
        None
    }

    fn persist_atomic(&self) -> Result<()> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let active_patches = self.list_entries();
        let mut merged_overrides_by_target: BTreeMap<String, BuilderConfigPatch> = BTreeMap::new();
        for entry in &active_patches {
            merged_overrides_by_target
                .entry(entry.immunity.target_component.clone())
                .or_default()
                .merge_from(&entry.immunity.builder_patch);
        }

        let disk = PreemptiveBuilderPatchesDiskFormat {
            version: 1,
            updated_at_ms: now_ms,
            active_patches: active_patches.clone(),
            merged_overrides_by_target,
        };
        let patches_bytes = serde_json::to_vec_pretty(&disk)
            .map_err(|e| MeshError::Serialization(e.to_string()))?;
        Self::write_atomic(&self.patches_file_path(), &patches_bytes)?;

        let ledger_json = serde_json::json!({
            "version": 1,
            "updated_at_ms": now_ms,
            "signatures": active_patches.iter().map(|e| &e.immunity).collect::<Vec<_>>(),
        });
        let ledger_bytes = serde_json::to_vec_pretty(&ledger_json)
            .map_err(|e| MeshError::Serialization(e.to_string()))?;
        Self::write_atomic(&self.ledger_file_path(), &ledger_bytes)?;
        Ok(())
    }

    fn write_atomic(target: &Path, bytes: &[u8]) -> Result<()> {
        let parent = target.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let tmp_name = format!(
            ".{}.tmp.{}",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("immunity"),
            uuid::Uuid::new_v4()
        );
        let tmp_path = parent.join(tmp_name);
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, target)?;
        Ok(())
    }
}

/// Mesh-aware Quorum Circuit Breaker with full jitter backoff smoothing and immunity propagation
#[derive(Debug, Clone)]
pub struct QuorumCircuitBreaker {
    pub node_id: String,
    pub skill_id: String,
    pub adjacent_peers: HashSet<String>,
    pub min_quorum_peers: usize,
    pub state: CircuitBreakerState,
    pub consecutive_failures: usize,
    pub consecutive_successes: usize,
    pub failure_threshold: usize,
    pub recovery_threshold: usize,
    pub t0_sec: f64,
    pub t_max_sec: f64,
    pub open_until_ms: u64,
    pub identical_ast_streak: usize,
    pub last_ast_fingerprint: Option<String>,
    pub rss_leak_streak: usize,
    pub last_rss_bytes: u64,
    pub rss_leak_threshold_bytes: u64,
    pub immunity_ledger: Vec<ImmunitySignature>,
}

impl QuorumCircuitBreaker {
    pub fn new(
        node_id: impl Into<String>,
        skill_id: impl Into<String>,
        adjacent_peers: Vec<String>,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            skill_id: skill_id.into(),
            adjacent_peers: adjacent_peers.into_iter().collect(),
            min_quorum_peers: 2,
            state: CircuitBreakerState::Closed,
            consecutive_failures: 0,
            consecutive_successes: 0,
            failure_threshold: 3,
            recovery_threshold: 2,
            t0_sec: 1.0,
            t_max_sec: 64.0,
            open_until_ms: 0,
            identical_ast_streak: 0,
            last_ast_fingerprint: None,
            rss_leak_streak: 0,
            last_rss_bytes: 0,
            rss_leak_threshold_bytes: 64 * 1024 * 1024,
            immunity_ledger: Vec::new(),
        }
    }

    pub fn with_rss_leak_threshold_bytes(mut self, threshold_bytes: u64) -> Self {
        self.rss_leak_threshold_bytes = threshold_bytes.max(1024);
        self
    }

    pub fn with_min_quorum(mut self, min_quorum: usize) -> Self {
        self.min_quorum_peers = min_quorum;
        self
    }

    pub fn with_thresholds(mut self, failure_threshold: usize, recovery_threshold: usize) -> Self {
        self.failure_threshold = failure_threshold;
        self.recovery_threshold = recovery_threshold;
        self
    }

    pub fn with_backoff_params(mut self, t0: f64, t_max: f64) -> Self {
        self.t0_sec = t0;
        self.t_max_sec = t_max;
        self
    }

    /// Check if skill invocation is currently permitted
    pub fn is_execution_permitted(&mut self, current_time_ms: u64) -> bool {
        match self.state {
            CircuitBreakerState::Closed => true,
            CircuitBreakerState::HalfOpen => true,
            CircuitBreakerState::Recovery => true,
            CircuitBreakerState::PermTripped | CircuitBreakerState::PermTrippedCryptolocked => false,
            CircuitBreakerState::LocalOpen | CircuitBreakerState::GlobalOpen => {
                if current_time_ms >= self.open_until_ms && self.open_until_ms > 0 {
                    self.state = CircuitBreakerState::HalfOpen;
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Record a successful execution probe
    pub fn record_success(&mut self) -> CircuitBreakerState {
        self.consecutive_failures = 0;
        match self.state {
            CircuitBreakerState::HalfOpen => {
                self.consecutive_successes = 1;
                if self.consecutive_successes >= self.recovery_threshold {
                    self.state = CircuitBreakerState::Closed;
                } else {
                    self.state = CircuitBreakerState::Recovery;
                }
            }
            CircuitBreakerState::Recovery => {
                self.consecutive_successes += 1;
                if self.consecutive_successes >= self.recovery_threshold {
                    self.state = CircuitBreakerState::Closed;
                }
            }
            CircuitBreakerState::Closed => {
                self.consecutive_successes += 1;
            }
            _ => {}
        }
        self.state
    }

    /// Calculates randomized exponential backoff with full jitter smoothing:
    ///   delay = uniform(0.0, min(t_max, t0 * 2^failures))
    pub fn calculate_full_jitter_backoff(failures: usize, t0: f64, t_max: f64) -> f64 {
        let cap = (t0 * (2.0f64.powi(failures as i32))).min(t_max);
        if cap <= 0.0 {
            return 0.0;
        }

        // Fast high-entropy uniform random generation in [0.0, cap]
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(42);
        let mut x = nanos ^ 0x5DEECE66D;
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        let frac = ((x >> 11) as f64) / ((1u64 << 53) as f64);
        frac * cap
    }

    /// Evaluates peer endorsements and applies quorum state transition:
    /// - If endorsements >= min_quorum_peers: transitions to proposed state (e.g. GlobalOpen).
    /// - If endorsements < min_quorum_peers: rejects quorum; transitions to LocalOpen.
    pub fn evaluate_quorum(
        &mut self,
        proposed_state: CircuitBreakerState,
        peer_endorsements: &[PeerEndorsement],
        current_time_ms: u64,
    ) -> QuorumVoteResult {
        // Collect unique endorsing adjacent peers
        let mut valid_peers = HashSet::new();
        for endorsement in peer_endorsements {
            if endorsement.endorsed && self.adjacent_peers.contains(&endorsement.peer_id) {
                valid_peers.insert(endorsement.peer_id.clone());
            }
        }

        let achieved = valid_peers.len();
        let backoff_sec = Self::calculate_full_jitter_backoff(
            self.consecutive_failures,
            self.t0_sec,
            self.t_max_sec,
        );
        self.open_until_ms = current_time_ms + (backoff_sec * 1000.0) as u64;

        if achieved >= self.min_quorum_peers {
            self.state = proposed_state;
            QuorumVoteResult::QuorumAccepted {
                achieved_peers: achieved,
                required_peers: self.min_quorum_peers,
                transitioned_state: proposed_state,
            }
        } else {
            // Local transient trip: prevent cluster-wide isolation!
            self.state = CircuitBreakerState::LocalOpen;
            QuorumVoteResult::QuorumRejected {
                achieved_peers: achieved,
                required_peers: self.min_quorum_peers,
                isolated_state: CircuitBreakerState::LocalOpen,
                reason: format!(
                    "Only {}/{} adjacent peers endorsed trip; isolated to LocalOpen",
                    achieved, self.min_quorum_peers
                ),
            }
        }
    }

    /// Record failure with peer endorsements
    pub fn record_failure_with_endorsements(
        &mut self,
        peer_endorsements: &[PeerEndorsement],
        current_time_ms: u64,
    ) -> (CircuitBreakerState, Option<QuorumVoteResult>) {
        self.consecutive_failures += 1;
        self.consecutive_successes = 0;

        if self.consecutive_failures >= self.failure_threshold {
            let vote_res = self.evaluate_quorum(
                CircuitBreakerState::GlobalOpen,
                peer_endorsements,
                current_time_ms,
            );
            (self.state, Some(vote_res))
        } else {
            (self.state, None)
        }
    }

    /// Record an AST compilation error fingerprint; trips to `PermTripped` (with quorum) or `LocalOpen`
    /// after `failure_threshold` (default 3) consecutive identical AST errors.
    pub fn record_ast_error_with_endorsements(
        &mut self,
        ast_fingerprint: &str,
        peer_endorsements: &[PeerEndorsement],
        current_time_ms: u64,
    ) -> (CircuitBreakerState, Option<QuorumVoteResult>, bool) {
        if self.last_ast_fingerprint.as_deref() == Some(ast_fingerprint) {
            self.identical_ast_streak += 1;
        } else {
            self.last_ast_fingerprint = Some(ast_fingerprint.to_string());
            self.identical_ast_streak = 1;
        }
        self.consecutive_failures += 1;
        self.consecutive_successes = 0;

        if self.identical_ast_streak >= self.failure_threshold {
            let vote_res = self.evaluate_quorum(
                CircuitBreakerState::PermTripped,
                peer_endorsements,
                current_time_ms,
            );
            (self.state, Some(vote_res), true)
        } else {
            (self.state, None, false)
        }
    }

    /// Record a sustained RSS memory sample; trips when RSS exceeds `baseline_bytes + rss_leak_threshold_bytes`
    /// without dropping across `failure_threshold` consecutive intervals.
    pub fn record_rss_sample_with_endorsements(
        &mut self,
        rss_bytes: u64,
        baseline_bytes: u64,
        peer_endorsements: &[PeerEndorsement],
        current_time_ms: u64,
    ) -> (CircuitBreakerState, Option<QuorumVoteResult>, bool) {
        let exceeded = rss_bytes >= baseline_bytes.saturating_add(self.rss_leak_threshold_bytes);
        let monotonic_or_first = self.rss_leak_streak == 0 || rss_bytes >= self.last_rss_bytes;
        self.last_rss_bytes = rss_bytes;

        if exceeded && monotonic_or_first {
            self.rss_leak_streak += 1;
            self.consecutive_failures += 1;
            self.consecutive_successes = 0;
        } else {
            self.rss_leak_streak = 0;
            return (self.state, None, false);
        }

        if self.rss_leak_streak >= self.failure_threshold {
            let vote_res = self.evaluate_quorum(
                CircuitBreakerState::GlobalOpen,
                peer_endorsements,
                current_time_ms,
            );
            (self.state, Some(vote_res), true)
        } else {
            (self.state, None, false)
        }
    }

    /// Verifies an incoming `ImmunitySignature` and records it in this breaker's local immunity ledger.
    pub fn accept_verified_immunity(
        &mut self,
        immunity: &ImmunitySignature,
        shared_hmac_secret: &[u8],
        expected_pubkey: Option<&PublicKey>,
    ) -> Result<bool> {
        immunity.verify(shared_hmac_secret, expected_pubkey)?;
        if self
            .immunity_ledger
            .iter()
            .any(|existing| existing.immunity_id == immunity.immunity_id)
        {
            return Ok(false);
        }
        self.immunity_ledger.push(immunity.clone());

        if immunity.target_component == self.skill_id
            || immunity
                .builder_patch
                .quarantine_targets
                .iter()
                .any(|t| t == &self.skill_id)
        {
            if !self.state.is_globally_tripped() {
                self.state = CircuitBreakerState::GlobalOpen;
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_immunity_signature_sign_verify_and_tamper_rejection() {
        let identity = NodeIdentity::generate();
        let secret = b"hagibis-mesh-immunity-test-secret-32b";
        let mut env = BTreeMap::new();
        env.insert("CARGO_INCREMENTAL".to_string(), "0".to_string());

        let patch = BuilderConfigPatch {
            rustflags_add: vec!["-C opt-level=2".to_string()],
            feature_flags_disable: vec!["unstable-avx512".to_string()],
            codegen_units_override: Some(1),
            env_overrides: env,
            quarantine_targets: vec!["broken-crate".to_string()],
        };

        let mut sig = ImmunitySignature::sign_with_identity(
            &identity,
            secret,
            FailureModeKind::CompilationError,
            "b3-ast-e0308-deadbeef",
            "b3-diff-11223344",
            "hgb-mesh",
            patch,
            "node-alpha",
            1_733_200_000_000,
        )
        .expect("sign immunity");

        sig.verify(secret, Some(&identity.public_key()))
            .expect("valid signature must verify");
        sig.verify(secret, None)
            .expect("embedded pubkey verification must also pass");

        // Tamper with codegen_units_override -> BLAKE3 + HMAC + Ed25519 must reject
        let orig_cgu = sig.builder_patch.codegen_units_override;
        sig.builder_patch.codegen_units_override = Some(16);
        assert!(sig.verify(secret, Some(&identity.public_key())).is_err());

        // Restore and verify wrong secret fails
        sig.builder_patch.codegen_units_override = orig_cgu;
        assert!(sig.verify(b"wrong-secret", Some(&identity.public_key())).is_err());

        // Wrong pubkey must reject
        let stranger = NodeIdentity::generate();
        assert!(sig.verify(secret, Some(&stranger.public_key())).is_err());
    }

    #[test]
    fn test_ast_three_strike_and_rss_leak_trips_and_patch_store() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PreemptiveBuilderPatchStore::open_or_create(tmp.path()).unwrap();
        let identity = NodeIdentity::generate();
        let secret = b"cluster-secret-for-breaker-tests";

        let mut breaker = QuorumCircuitBreaker::new(
            "node-alpha",
            "crate-foo",
            vec!["node-beta".to_string(), "node-gamma".to_string()],
        )
        .with_rss_leak_threshold_bytes(10 * 1024 * 1024);

        let endorsements = vec![
            PeerEndorsement::new("node-beta", true, "confirmed AST E0308 loop"),
            PeerEndorsement::new("node-gamma", true, "confirmed AST E0308 loop"),
        ];

        for strike in 1..=3 {
            let (st, _vote, tripped) = breaker.record_ast_error_with_endorsements(
                "ast_fp_001",
                &endorsements,
                1000 + strike as u64,
            );
            if strike < 3 {
                assert!(!tripped);
                assert_eq!(st, CircuitBreakerState::Closed);
            } else {
                assert!(tripped);
                assert_eq!(st, CircuitBreakerState::PermTripped);
            }
        }

        let sig = ImmunitySignature::sign_with_identity(
            &identity,
            secret,
            FailureModeKind::CompilationError,
            "ast_fp_001",
            "diff_hash_99",
            "crate-foo",
            BuilderConfigPatch {
                rustflags_add: vec!["-C codegen-units=1".to_string()],
                feature_flags_disable: vec!["bad-simd".to_string()],
                codegen_units_override: Some(1),
                env_overrides: BTreeMap::new(),
                quarantine_targets: vec!["crate-foo".to_string()],
            },
            "node-alpha",
            2000,
        )
        .unwrap();

        assert!(breaker
            .accept_verified_immunity(&sig, secret, Some(&identity.public_key()))
            .unwrap());
        assert!(store
            .record_verified_immunity(&sig, secret, Some(&identity.public_key()))
            .unwrap());
        assert!(store.patches_file_path().exists());
        assert!(store.ledger_file_path().exists());

        let avoidance = store.should_avoid_build_config(
            "crate-foo",
            "-C opt-level=3",
            &["bad-simd".to_string()],
        );
        assert!(avoidance.is_some());

        // Separate RSS breaker test
        let mut rss_breaker = QuorumCircuitBreaker::new(
            "node-beta",
            "worker-mem",
            vec!["node-alpha".to_string(), "node-gamma".to_string()],
        )
        .with_rss_leak_threshold_bytes(16 * 1024 * 1024);

        let base = 100 * 1024 * 1024;
        let rss_endorsements = vec![
            PeerEndorsement::new("node-alpha", true, "confirmed sustained RSS leak"),
            PeerEndorsement::new("node-gamma", true, "confirmed sustained RSS leak"),
        ];
        let (_, _, t1) = rss_breaker.record_rss_sample_with_endorsements(base + 20 * 1024 * 1024, base, &rss_endorsements, 3000);
        let (_, _, t2) = rss_breaker.record_rss_sample_with_endorsements(base + 28 * 1024 * 1024, base, &rss_endorsements, 4000);
        let (st3, _, t3) = rss_breaker.record_rss_sample_with_endorsements(base + 36 * 1024 * 1024, base, &rss_endorsements, 5000);
        assert!(!t1 && !t2 && t3);
        assert_eq!(st3, CircuitBreakerState::GlobalOpen);
        assert!(st3.is_globally_tripped());
    }
}
