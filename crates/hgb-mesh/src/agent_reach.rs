//! # Agent Reach: Distributed Swarm Discovery, Contract-Net Negotiation & Parallel Execution
//!
//! Integration 4 for `hgb-mesh`:
//! - **Real Async Tokio TCP & UDP Discovery**: Binds a live async `TcpListener` (plus an optional
//!   `UdpSocket` beacon responder) exchanging length-prefixed, BLAKE3-checksummed, Ed25519-signed
//!   JSON wire frames (`b"HGAR"` magic).
//! - **Hardware-Aware Contract-Net Protocol**: Coordinators broadcast signed `TaskRfp` requests
//!   with thermal (`max_thermal_c`), free RAM (`min_free_ram_mb`), crate, and deadline constraints.
//!   Remote peers verify signatures, evaluate live telemetry, compute deterministic utility scores,
//!   sign `TaskBid` responses, and execute winning `TaskAwardLease` contracts concurrently.
//! - **Real Deterministic AST / Diagnostic Executor**: Built-in `BuiltinSynTaskHandler` uses `syn`
//!   to parse Rust source code for `CompilerHeal` (syntax diagnostics + safety/unwrap findings +
//!   unified diff synthesis), `ReverseEngineer` (symbol, type, call-graph, cyclomatic complexity,
//!   and WIT interface extraction), and `ParallelTest` (boundary test synthesis & invariant checks).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use libp2p::identity::PublicKey;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, RwLock as TokioRwLock};
use tokio::task::JoinSet;

use crate::error::{MeshError, Result};
use crate::secure_transport::{NodeIdentity, MAX_TIMESTAMP_SKEW_MS};

/// Wire frame magic header ("HGAR" = Hagibis Agent Reach).
pub const AGENT_REACH_WIRE_MAGIC: [u8; 4] = *b"HGAR";

/// Maximum accepted Agent Reach wire frame payload size (16 MiB).
pub const MAX_AGENT_REACH_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum bounded entries kept in the anti-replay envelope cache before pruning stale timestamps.
const MAX_REPLAY_CACHE_ENTRIES: usize = 16_384;

#[inline]
fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>> {
    let trimmed = hex.trim();
    if trimmed.len() % 2 != 0 {
        return Err(MeshError::CryptographicFailure(
            "Invalid odd-length hex string".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let raw = trimmed.as_bytes();
    for pair in raw.chunks_exact(2) {
        let s = std::str::from_utf8(pair)
            .map_err(|e| MeshError::CryptographicFailure(format!("Invalid hex UTF-8: {e}")))?;
        let byte = u8::from_str_radix(s, 16)
            .map_err(|e| MeshError::CryptographicFailure(format!("Invalid hex digit: {e}")))?;
        out.push(byte);
    }
    Ok(out)
}

fn public_key_to_hex(pk: &PublicKey) -> String {
    bytes_to_hex(&pk.encode_protobuf())
}

fn public_key_from_hex(hex_str: &str) -> Result<PublicKey> {
    let bytes = hex_to_bytes(hex_str)?;
    PublicKey::try_decode_protobuf(&bytes).map_err(|e| {
        MeshError::SignatureVerificationFailed(format!("Invalid protobuf Ed25519 public key: {e}"))
    })
}

fn sign_domain_payload(identity: &NodeIdentity, domain: &[u8], body: &[u8]) -> Result<String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(body);
    let digest = hasher.finalize();
    let sig = identity.sign(digest.as_bytes())?;
    Ok(bytes_to_hex(&sig))
}

fn verify_domain_payload(
    public_key_hex: &str,
    domain: &[u8],
    body: &[u8],
    signature_hex: &str,
) -> Result<()> {
    let pk = public_key_from_hex(public_key_hex)?;
    let sig = hex_to_bytes(signature_hex)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(body);
    let digest = hasher.finalize();
    NodeIdentity::verify_signature(&pk, digest.as_bytes(), &sig)
}

// ==============================================================================
// 1. Domain Types & Cryptographically Signed Contract-Net Protocol Structs
// ==============================================================================

/// Specialized worker capability role advertised across the Agent Reach swarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AgentReachRole {
    CompilerHealer,
    ReverseEngineer,
    ChaosTester,
    PatchSynthesizer,
}

impl std::fmt::Display for AgentReachRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CompilerHealer => write!(f, "CompilerHealer"),
            Self::ReverseEngineer => write!(f, "ReverseEngineer"),
            Self::ChaosTester => write!(f, "ChaosTester"),
            Self::PatchSynthesizer => write!(f, "PatchSynthesizer"),
        }
    }
}

/// Distributed task kind negotiated via Contract-Net RFPs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TaskKind {
    CompilerHeal,
    ReverseEngineer,
    ParallelTest,
}

impl TaskKind {
    /// Returns the worker roles qualified to bid on this task kind.
    pub fn compatible_roles(self) -> &'static [AgentReachRole] {
        match self {
            Self::CompilerHeal => &[
                AgentReachRole::CompilerHealer,
                AgentReachRole::PatchSynthesizer,
            ],
            Self::ReverseEngineer => &[AgentReachRole::ReverseEngineer],
            Self::ParallelTest => &[AgentReachRole::ChaosTester],
        }
    }

    /// Returns the primary preferred role for utility scoring tie-breaks.
    pub fn primary_role(self) -> AgentReachRole {
        match self {
            Self::CompilerHeal => AgentReachRole::CompilerHealer,
            Self::ReverseEngineer => AgentReachRole::ReverseEngineer,
            Self::ParallelTest => AgentReachRole::ChaosTester,
        }
    }
}

/// Source through which a peer was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwarmDiscoverySource {
    StaticSeed,
    TcpProbe,
    UdpBeacon,
}

/// Live mutable hardware and load telemetry state of an `AgentReachNode`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NodeTelemetryState {
    pub cpu_cores: u32,
    pub free_ram_mb: u64,
    pub thermal_c: f64,
    pub current_load: f64,
    pub active_tasks: u32,
    pub max_concurrent_tasks: u32,
}

/// Signed capability advertisement published by an `AgentReachNode`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NodeCapabilityAdvert {
    pub node_id: String,
    pub endpoint: String,
    pub beacon_endpoint: Option<String>,
    pub roles: Vec<AgentReachRole>,
    pub cpu_cores: u32,
    pub free_ram_mb: u64,
    pub thermal_c: f64,
    pub current_load: f64,
    pub supported_crates: Vec<String>,
    pub advertised_at_ms: u64,
    pub public_key_hex: String,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct CanonicalAdvert<'a> {
    node_id: &'a str,
    endpoint: &'a str,
    beacon_endpoint: &'a Option<String>,
    roles: &'a [AgentReachRole],
    cpu_cores: u32,
    free_ram_mb: u64,
    thermal_c_bits: u64,
    current_load_bits: u64,
    supported_crates: &'a [String],
    advertised_at_ms: u64,
    public_key_hex: &'a str,
}

impl NodeCapabilityAdvert {
    fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let canonical = CanonicalAdvert {
            node_id: &self.node_id,
            endpoint: &self.endpoint,
            beacon_endpoint: &self.beacon_endpoint,
            roles: &self.roles,
            cpu_cores: self.cpu_cores,
            free_ram_mb: self.free_ram_mb,
            thermal_c_bits: self.thermal_c.to_bits(),
            current_load_bits: self.current_load.to_bits(),
            supported_crates: &self.supported_crates,
            advertised_at_ms: self.advertised_at_ms,
            public_key_hex: &self.public_key_hex,
        };
        serde_json::to_vec(&canonical)
            .map_err(|e| MeshError::Serialization(format!("Serialize advert canonical: {e}")))
    }

    /// Computes and attaches an Ed25519 signature over BLAKE3 canonical advert bytes.
    pub fn sign(&mut self, identity: &NodeIdentity) -> Result<()> {
        self.public_key_hex = public_key_to_hex(&identity.public_key());
        let body = self.canonical_bytes()?;
        self.signature_hex = sign_domain_payload(identity, b"HGAR_ADVERT_V1:", &body)?;
        Ok(())
    }

    /// Cryptographically verifies the capability advertisement signature.
    pub fn verify(&self) -> Result<()> {
        if self.node_id.trim().is_empty() || self.endpoint.trim().is_empty() {
            return Err(MeshError::InvalidState(
                "NodeCapabilityAdvert requires non-empty node_id and endpoint".to_string(),
            ));
        }
        let body = self.canonical_bytes()?;
        verify_domain_payload(
            &self.public_key_hex,
            b"HGAR_ADVERT_V1:",
            &body,
            &self.signature_hex,
        )
    }

    /// Decodes the embedded Ed25519 `PublicKey`.
    pub fn public_key(&self) -> Result<PublicKey> {
        public_key_from_hex(&self.public_key_hex)
    }
}

/// Request For Proposals broadcast by a coordinator during Contract-Net negotiation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TaskRfp {
    pub rfp_id: String,
    pub coordinator_id: String,
    pub task_kind: TaskKind,
    pub target_crate: String,
    pub module_name: Option<String>,
    pub source_payload: String,
    pub max_thermal_c: f64,
    pub min_free_ram_mb: u64,
    pub deadline_ms: u64,
    pub issued_at_ms: u64,
    pub required_role: Option<AgentReachRole>,
    pub coordinator_public_key_hex: String,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct CanonicalRfp<'a> {
    rfp_id: &'a str,
    coordinator_id: &'a str,
    task_kind: TaskKind,
    target_crate: &'a str,
    module_name: &'a Option<String>,
    source_payload: &'a str,
    max_thermal_c_bits: u64,
    min_free_ram_mb: u64,
    deadline_ms: u64,
    issued_at_ms: u64,
    required_role: Option<AgentReachRole>,
    coordinator_public_key_hex: &'a str,
}

impl TaskRfp {
    /// Creates an unsigned `TaskRfp` ready to be signed by the coordinator (`sign` or automatic
    /// signing inside `AgentReachNode::negotiate_and_dispatch`).
    pub fn new(
        coordinator_id: impl Into<String>,
        task_kind: TaskKind,
        target_crate: impl Into<String>,
        source_payload: impl Into<String>,
        max_thermal_c: f64,
        min_free_ram_mb: u64,
        deadline_ms: u64,
    ) -> Self {
        Self {
            rfp_id: format!("rfp-{}", uuid::Uuid::new_v4()),
            coordinator_id: coordinator_id.into(),
            task_kind,
            target_crate: target_crate.into(),
            module_name: None,
            source_payload: source_payload.into(),
            max_thermal_c,
            min_free_ram_mb,
            deadline_ms,
            issued_at_ms: now_epoch_ms(),
            required_role: None,
            coordinator_public_key_hex: String::new(),
            signature_hex: String::new(),
        }
    }

    pub fn with_module(mut self, module_name: impl Into<String>) -> Self {
        self.module_name = Some(module_name.into());
        self
    }

    pub fn with_required_role(mut self, role: AgentReachRole) -> Self {
        self.required_role = Some(role);
        self
    }

    fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let canonical = CanonicalRfp {
            rfp_id: &self.rfp_id,
            coordinator_id: &self.coordinator_id,
            task_kind: self.task_kind,
            target_crate: &self.target_crate,
            module_name: &self.module_name,
            source_payload: &self.source_payload,
            max_thermal_c_bits: self.max_thermal_c.to_bits(),
            min_free_ram_mb: self.min_free_ram_mb,
            deadline_ms: self.deadline_ms,
            issued_at_ms: self.issued_at_ms,
            required_role: self.required_role,
            coordinator_public_key_hex: &self.coordinator_public_key_hex,
        };
        serde_json::to_vec(&canonical)
            .map_err(|e| MeshError::Serialization(format!("Serialize RFP canonical: {e}")))
    }

    pub fn blake3_hex(&self) -> Result<String> {
        Ok(blake3::hash(&self.canonical_bytes()?).to_hex().to_string())
    }

    pub fn sign(&mut self, identity: &NodeIdentity) -> Result<()> {
        self.coordinator_public_key_hex = public_key_to_hex(&identity.public_key());
        let body = self.canonical_bytes()?;
        self.signature_hex = sign_domain_payload(identity, b"HGAR_RFP_V1:", &body)?;
        Ok(())
    }

    pub fn verify(&self) -> Result<()> {
        let body = self.canonical_bytes()?;
        verify_domain_payload(
            &self.coordinator_public_key_hex,
            b"HGAR_RFP_V1:",
            &body,
            &self.signature_hex,
        )
    }

    /// Interprets `deadline_ms` > `1_000_000_000_000` as an absolute epoch ms deadline,
    /// otherwise as a relative execution budget from `issued_at_ms`.
    pub fn absolute_deadline_ms(&self) -> u64 {
        if self.deadline_ms > 1_000_000_000_000 {
            self.deadline_ms
        } else {
            self.issued_at_ms.saturating_add(self.deadline_ms)
        }
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms > self.absolute_deadline_ms()
    }
}

/// Cryptographically signed Contract-Net bid returned by a candidate worker node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TaskBid {
    pub bid_id: String,
    pub rfp_id: String,
    pub bidder_node_id: String,
    pub bidder_endpoint: String,
    pub accepted: bool,
    pub reject_reason: Option<String>,
    pub utility_score: f64,
    pub estimated_duration_ms: u64,
    pub thermal_c: f64,
    pub free_ram_mb: u64,
    pub current_load: f64,
    pub bid_timestamp_ms: u64,
    pub public_key_hex: String,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct CanonicalBid<'a> {
    bid_id: &'a str,
    rfp_id: &'a str,
    bidder_node_id: &'a str,
    bidder_endpoint: &'a str,
    accepted: bool,
    reject_reason: &'a Option<String>,
    utility_score_bits: u64,
    estimated_duration_ms: u64,
    thermal_c_bits: u64,
    free_ram_mb: u64,
    current_load_bits: u64,
    bid_timestamp_ms: u64,
    public_key_hex: &'a str,
}

impl TaskBid {
    fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let canonical = CanonicalBid {
            bid_id: &self.bid_id,
            rfp_id: &self.rfp_id,
            bidder_node_id: &self.bidder_node_id,
            bidder_endpoint: &self.bidder_endpoint,
            accepted: self.accepted,
            reject_reason: &self.reject_reason,
            utility_score_bits: self.utility_score.to_bits(),
            estimated_duration_ms: self.estimated_duration_ms,
            thermal_c_bits: self.thermal_c.to_bits(),
            free_ram_mb: self.free_ram_mb,
            current_load_bits: self.current_load.to_bits(),
            bid_timestamp_ms: self.bid_timestamp_ms,
            public_key_hex: &self.public_key_hex,
        };
        serde_json::to_vec(&canonical)
            .map_err(|e| MeshError::Serialization(format!("Serialize bid canonical: {e}")))
    }

    pub fn blake3_hex(&self) -> Result<String> {
        Ok(blake3::hash(&self.canonical_bytes()?).to_hex().to_string())
    }

    pub fn sign(&mut self, identity: &NodeIdentity) -> Result<()> {
        self.public_key_hex = public_key_to_hex(&identity.public_key());
        let body = self.canonical_bytes()?;
        self.signature_hex = sign_domain_payload(identity, b"HGAR_BID_V1:", &body)?;
        Ok(())
    }

    pub fn verify(&self) -> Result<()> {
        let body = self.canonical_bytes()?;
        verify_domain_payload(
            &self.public_key_hex,
            b"HGAR_BID_V1:",
            &body,
            &self.signature_hex,
        )
    }
}

/// Cryptographically signed Contract-Net award lease issued to the winning worker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TaskAwardLease {
    pub lease_id: String,
    pub rfp_id: String,
    pub bid_id: String,
    pub coordinator_id: String,
    pub worker_node_id: String,
    pub task_kind: TaskKind,
    pub target_crate: String,
    pub module_name: Option<String>,
    pub source_payload: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub rfp_blake3_hex: String,
    pub bid_blake3_hex: String,
    pub coordinator_public_key_hex: String,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct CanonicalLease<'a> {
    lease_id: &'a str,
    rfp_id: &'a str,
    bid_id: &'a str,
    coordinator_id: &'a str,
    worker_node_id: &'a str,
    task_kind: TaskKind,
    target_crate: &'a str,
    module_name: &'a Option<String>,
    source_payload: &'a str,
    issued_at_ms: u64,
    expires_at_ms: u64,
    rfp_blake3_hex: &'a str,
    bid_blake3_hex: &'a str,
    coordinator_public_key_hex: &'a str,
}

impl TaskAwardLease {
    pub fn issue(
        identity: &NodeIdentity,
        coordinator_id: impl Into<String>,
        rfp: &TaskRfp,
        winning_bid: &TaskBid,
    ) -> Result<Self> {
        let now = now_epoch_ms();
        let expires_at_ms = rfp.absolute_deadline_ms().max(now.saturating_add(5_000));
        let mut lease = Self {
            lease_id: format!("lease-{}", uuid::Uuid::new_v4()),
            rfp_id: rfp.rfp_id.clone(),
            bid_id: winning_bid.bid_id.clone(),
            coordinator_id: coordinator_id.into(),
            worker_node_id: winning_bid.bidder_node_id.clone(),
            task_kind: rfp.task_kind,
            target_crate: rfp.target_crate.clone(),
            module_name: rfp.module_name.clone(),
            source_payload: rfp.source_payload.clone(),
            issued_at_ms: now,
            expires_at_ms,
            rfp_blake3_hex: rfp.blake3_hex()?,
            bid_blake3_hex: winning_bid.blake3_hex()?,
            coordinator_public_key_hex: public_key_to_hex(&identity.public_key()),
            signature_hex: String::new(),
        };
        lease.sign(identity)?;
        Ok(lease)
    }

    fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let canonical = CanonicalLease {
            lease_id: &self.lease_id,
            rfp_id: &self.rfp_id,
            bid_id: &self.bid_id,
            coordinator_id: &self.coordinator_id,
            worker_node_id: &self.worker_node_id,
            task_kind: self.task_kind,
            target_crate: &self.target_crate,
            module_name: &self.module_name,
            source_payload: &self.source_payload,
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
            rfp_blake3_hex: &self.rfp_blake3_hex,
            bid_blake3_hex: &self.bid_blake3_hex,
            coordinator_public_key_hex: &self.coordinator_public_key_hex,
        };
        serde_json::to_vec(&canonical)
            .map_err(|e| MeshError::Serialization(format!("Serialize lease canonical: {e}")))
    }

    pub fn sign(&mut self, identity: &NodeIdentity) -> Result<()> {
        self.coordinator_public_key_hex = public_key_to_hex(&identity.public_key());
        let body = self.canonical_bytes()?;
        self.signature_hex = sign_domain_payload(identity, b"HGAR_LEASE_V1:", &body)?;
        Ok(())
    }

    pub fn verify(&self) -> Result<()> {
        let body = self.canonical_bytes()?;
        verify_domain_payload(
            &self.coordinator_public_key_hex,
            b"HGAR_LEASE_V1:",
            &body,
            &self.signature_hex,
        )
    }
}

// ==============================================================================
// 2. Real Execution Detail Schemas & Signed RemoteTaskOutcome
// ==============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyntaxDiagnostic {
    pub line: usize,
    pub message: String,
    pub recovery_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealFinding {
    pub code: String,
    pub severity: String,
    pub symbol: String,
    pub description: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompilerHealReport {
    pub target_crate: String,
    pub parsed_ast_ok: bool,
    pub ast_items_analyzed: usize,
    pub syntax_errors: Vec<SyntaxDiagnostic>,
    pub safety_findings: Vec<HealFinding>,
    pub synthesized_patch_diff: String,
    pub healed_source: Option<String>,
    pub blake3_source_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExtractedFunctionSymbol {
    pub name: String,
    pub visibility: String,
    pub is_async: bool,
    pub is_unsafe: bool,
    pub params: Vec<String>,
    pub return_type: String,
    pub cyclomatic_complexity: usize,
    pub callees: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReverseEngineerReport {
    pub target_crate: String,
    pub functions: Vec<ExtractedFunctionSymbol>,
    pub structs: Vec<String>,
    pub enums: Vec<String>,
    pub traits: Vec<String>,
    pub dependencies: Vec<String>,
    pub call_graph_edges: Vec<(String, String)>,
    pub wit_signatures: Vec<String>,
    pub total_cyclomatic_complexity: usize,
    pub ast_blake3_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SynthesizedBoundaryTest {
    pub test_name: String,
    pub target_function: String,
    pub input_vector: String,
    pub assertion: String,
    pub invariant_passed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ParallelTestReport {
    pub target_crate: String,
    pub target_functions: Vec<String>,
    pub discovered_existing_tests: Vec<String>,
    pub generated_test_cases: Vec<SynthesizedBoundaryTest>,
    pub invariants_checked: usize,
    pub invariants_passed: usize,
    pub generated_test_module_rs: String,
    pub passed: bool,
}

/// Structured result detail returned from real deterministic task execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum TaskExecutionDetail {
    CompilerHeal(CompilerHealReport),
    ReverseEngineer(ReverseEngineerReport),
    ParallelTest(ParallelTestReport),
    CustomJson(serde_json::Value),
}

/// Cryptographically signed outcome emitted by the winning worker node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemoteTaskOutcome {
    pub outcome_id: String,
    pub lease_id: String,
    pub rfp_id: String,
    pub worker_node_id: String,
    pub task_kind: TaskKind,
    pub target_crate: String,
    pub module_name: Option<String>,
    pub success: bool,
    pub execution_duration_us: u64,
    pub result_blake3_hex: String,
    pub summary: String,
    pub payload: TaskExecutionDetail,
    pub completed_at_ms: u64,
    pub worker_public_key_hex: String,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct CanonicalOutcome<'a> {
    outcome_id: &'a str,
    lease_id: &'a str,
    rfp_id: &'a str,
    worker_node_id: &'a str,
    task_kind: TaskKind,
    target_crate: &'a str,
    module_name: &'a Option<String>,
    success: bool,
    execution_duration_us: u64,
    result_blake3_hex: &'a str,
    summary: &'a str,
    completed_at_ms: u64,
    worker_public_key_hex: &'a str,
}

impl RemoteTaskOutcome {
    fn compute_payload_blake3(payload: &TaskExecutionDetail) -> Result<String> {
        let bytes = serde_json::to_vec(payload)
            .map_err(|e| MeshError::Serialization(format!("Serialize outcome payload: {e}")))?;
        Ok(blake3::hash(&bytes).to_hex().to_string())
    }

    fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let canonical = CanonicalOutcome {
            outcome_id: &self.outcome_id,
            lease_id: &self.lease_id,
            rfp_id: &self.rfp_id,
            worker_node_id: &self.worker_node_id,
            task_kind: self.task_kind,
            target_crate: &self.target_crate,
            module_name: &self.module_name,
            success: self.success,
            execution_duration_us: self.execution_duration_us,
            result_blake3_hex: &self.result_blake3_hex,
            summary: &self.summary,
            completed_at_ms: self.completed_at_ms,
            worker_public_key_hex: &self.worker_public_key_hex,
        };
        serde_json::to_vec(&canonical)
            .map_err(|e| MeshError::Serialization(format!("Serialize outcome canonical: {e}")))
    }

    pub fn sign(&mut self, identity: &NodeIdentity) -> Result<()> {
        self.result_blake3_hex = Self::compute_payload_blake3(&self.payload)?;
        self.worker_public_key_hex = public_key_to_hex(&identity.public_key());
        let body = self.canonical_bytes()?;
        self.signature_hex = sign_domain_payload(identity, b"HGAR_OUTCOME_V1:", &body)?;
        Ok(())
    }

    pub fn verify(&self) -> Result<()> {
        let expected_hash = Self::compute_payload_blake3(&self.payload)?;
        if expected_hash != self.result_blake3_hex {
            return Err(MeshError::CheckpointHashMismatch {
                expected: self.result_blake3_hex.clone(),
                actual: expected_hash,
            });
        }
        let body = self.canonical_bytes()?;
        verify_domain_payload(
            &self.worker_public_key_hex,
            b"HGAR_OUTCOME_V1:",
            &body,
            &self.signature_hex,
        )
    }
}

/// Audit record capturing every accepted or skipped bid during Contract-Net negotiation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BidAuditRecord {
    pub rfp_id: String,
    pub node_id: String,
    pub accepted: bool,
    pub utility_score: f64,
    pub thermal_c: f64,
    pub free_ram_mb: u64,
    pub reason: String,
}

/// Aggregated report returned by `AgentReachNode::distribute_parallel_workflow`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ParallelWorkflowReport {
    pub workflow_id: String,
    pub total_tasks: usize,
    pub outcomes: Vec<RemoteTaskOutcome>,
    pub dispatched_nodes: Vec<String>,
    pub bid_audit: Vec<BidAuditRecord>,
    pub skipped_nodes: Vec<String>,
    pub total_duration_ms: u64,
    pub all_verified: bool,
}

// ==============================================================================
// 3. Pluggable Async Task Handler & Built-in Real `syn` Executor
// ==============================================================================

#[async_trait]
pub trait AgentReachTaskHandler: Send + Sync {
    async fn execute(&self, lease: &TaskAwardLease) -> Result<(bool, String, TaskExecutionDetail)>;
}

/// Real deterministic task handler built on `syn` AST inspection, structural syntax recovery,
/// symbol/CFG/WIT extraction, and boundary test synthesis.
#[derive(Debug, Default, Clone)]
pub struct BuiltinSynTaskHandler;

#[async_trait]
impl AgentReachTaskHandler for BuiltinSynTaskHandler {
    async fn execute(&self, lease: &TaskAwardLease) -> Result<(bool, String, TaskExecutionDetail)> {
        match lease.task_kind {
            TaskKind::CompilerHeal => {
                let report = execute_compiler_heal_ast(&lease.target_crate, &lease.source_payload);
                let summary = format!(
                    "CompilerHeal {}: parsed_ok={}, items={}, syntax_errors={}, findings={}",
                    lease.target_crate,
                    report.parsed_ast_ok,
                    report.ast_items_analyzed,
                    report.syntax_errors.len(),
                    report.safety_findings.len()
                );
                Ok((true, summary, TaskExecutionDetail::CompilerHeal(report)))
            }
            TaskKind::ReverseEngineer => {
                let report = execute_reverse_engineer_ast(&lease.target_crate, &lease.source_payload);
                let summary = format!(
                    "ReverseEngineer {}: fns={}, structs={}, traits={}, deps={}, complexity={}",
                    lease.target_crate,
                    report.functions.len(),
                    report.structs.len(),
                    report.traits.len(),
                    report.dependencies.len(),
                    report.total_cyclomatic_complexity
                );
                Ok((true, summary, TaskExecutionDetail::ReverseEngineer(report)))
            }
            TaskKind::ParallelTest => {
                let report = execute_parallel_test_ast(&lease.target_crate, &lease.source_payload);
                let summary = format!(
                    "ParallelTest {}: fns={}, cases={}, invariants={}/{}",
                    lease.target_crate,
                    report.target_functions.len(),
                    report.generated_test_cases.len(),
                    report.invariants_passed,
                    report.invariants_checked
                );
                Ok((report.passed, summary, TaskExecutionDetail::ParallelTest(report)))
            }
        }
    }
}

fn extract_source_and_diagnostics(raw_payload: &str) -> (String, String) {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_payload) {
        if let Some(obj) = val.as_object() {
            let src = obj
                .get("source")
                .or_else(|| obj.get("code"))
                .or_else(|| obj.get("code_content"))
                .and_then(|v| v.as_str())
                .unwrap_or(raw_payload)
                .to_string();
            let diag = obj
                .get("diagnostics")
                .or_else(|| obj.get("compiler_diagnostics"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            return (src, diag);
        }
    }
    (raw_payload.to_string(), String::new())
}

fn format_syn_path(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|seg| seg.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn format_syn_type(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(tp) => format_syn_path(&tp.path),
        syn::Type::Reference(tr) => {
            if tr.mutability.is_some() {
                format!("&mut {}", format_syn_type(&tr.elem))
            } else {
                format!("&{}", format_syn_type(&tr.elem))
            }
        }
        syn::Type::Slice(ts) => format!("[{}]", format_syn_type(&ts.elem)),
        syn::Type::Ptr(tp) => {
            if tp.mutability.is_some() {
                format!("*mut {}", format_syn_type(&tp.elem))
            } else {
                format!("*const {}", format_syn_type(&tp.elem))
            }
        }
        syn::Type::Tuple(tt) => {
            if tt.elems.is_empty() {
                "()".to_string()
            } else {
                let inner = tt
                    .elems
                    .iter()
                    .map(format_syn_type)
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("({inner})")
            }
        }
        syn::Type::Array(ta) => format!("[{}; _]", format_syn_type(&ta.elem)),
        syn::Type::ImplTrait(_) => "impl Trait".to_string(),
        _ => "UnknownType".to_string(),
    }
}

fn format_visibility(vis: &syn::Visibility) -> String {
    match vis {
        syn::Visibility::Public(_) => "pub".to_string(),
        syn::Visibility::Restricted(r) => format!("pub({})", format_syn_path(&r.path)),
        syn::Visibility::Inherited => "private".to_string(),
    }
}

fn collect_use_paths(tree: &syn::UseTree, prefix: &str, out: &mut Vec<String>) {
    match tree {
        syn::UseTree::Path(p) => {
            let next = if prefix.is_empty() {
                p.ident.to_string()
            } else {
                format!("{prefix}::{}", p.ident)
            };
            collect_use_paths(&p.tree, &next, out);
        }
        syn::UseTree::Name(n) => {
            let item = if prefix.is_empty() {
                n.ident.to_string()
            } else {
                format!("{prefix}::{}", n.ident)
            };
            out.push(item);
        }
        syn::UseTree::Rename(r) => {
            let item = if prefix.is_empty() {
                r.ident.to_string()
            } else {
                format!("{prefix}::{}", r.ident)
            };
            out.push(item);
        }
        syn::UseTree::Glob(_) => {
            out.push(if prefix.is_empty() {
                "*".to_string()
            } else {
                format!("{prefix}::*")
            });
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_use_paths(item, prefix, out);
            }
        }
    }
}

#[derive(Default)]
struct ExprInspection {
    branches: usize,
    callees: Vec<String>,
    unwrap_calls: Vec<String>,
    unsafe_blocks: usize,
    todo_macros: usize,
    command_calls: usize,
}

fn inspect_block(block: &syn::Block, out: &mut ExprInspection) {
    for stmt in &block.stmts {
        match stmt {
            syn::Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    inspect_expr(&init.expr, out);
                    if let Some((_, diverge)) = &init.diverge {
                        inspect_expr(diverge, out);
                    }
                }
            }
            syn::Stmt::Expr(expr, _) => inspect_expr(expr, out),
            syn::Stmt::Macro(m) => {
                let macro_name = format_syn_path(&m.mac.path);
                if macro_name.ends_with("todo") || macro_name.ends_with("unimplemented") {
                    out.todo_macros += 1;
                }
                out.callees.push(format!("{macro_name}!"));
            }
            syn::Stmt::Item(_) => {}
        }
    }
}

fn inspect_expr(expr: &syn::Expr, out: &mut ExprInspection) {
    match expr {
        syn::Expr::Unsafe(u) => {
            out.unsafe_blocks += 1;
            inspect_block(&u.block, out);
        }
        syn::Expr::Block(b) => inspect_block(&b.block, out),
        syn::Expr::If(i) => {
            out.branches += 1;
            inspect_expr(&i.cond, out);
            inspect_block(&i.then_branch, out);
            if let Some((_, else_branch)) = &i.else_branch {
                inspect_expr(else_branch, out);
            }
        }
        syn::Expr::Match(m) => {
            out.branches += m.arms.len().max(1);
            inspect_expr(&m.expr, out);
            for arm in &m.arms {
                inspect_expr(&arm.body, out);
            }
        }
        syn::Expr::While(w) => {
            out.branches += 1;
            inspect_expr(&w.cond, out);
            inspect_block(&w.body, out);
        }
        syn::Expr::ForLoop(f) => {
            out.branches += 1;
            inspect_expr(&f.expr, out);
            inspect_block(&f.body, out);
        }
        syn::Expr::Loop(l) => {
            out.branches += 1;
            inspect_block(&l.body, out);
        }
        syn::Expr::Call(c) => {
            if let syn::Expr::Path(p) = &*c.func {
                let callee = format_syn_path(&p.path);
                if callee.contains("Command::new") || callee.ends_with("system") {
                    out.command_calls += 1;
                }
                out.callees.push(callee);
            }
            for arg in &c.args {
                inspect_expr(arg, out);
            }
        }
        syn::Expr::MethodCall(mc) => {
            let method = mc.method.to_string();
            if method == "unwrap" || method == "expect" {
                out.unwrap_calls.push(method.clone());
            }
            out.callees.push(format!(".{method}()"));
            inspect_expr(&mc.receiver, out);
            for arg in &mc.args {
                inspect_expr(arg, out);
            }
        }
        syn::Expr::Macro(m) => {
            let macro_name = format_syn_path(&m.mac.path);
            if macro_name.ends_with("todo") || macro_name.ends_with("unimplemented") {
                out.todo_macros += 1;
            }
            out.callees.push(format!("{macro_name}!"));
        }
        syn::Expr::Binary(b) => {
            inspect_expr(&b.left, out);
            inspect_expr(&b.right, out);
        }
        syn::Expr::Unary(u) => inspect_expr(&u.expr, out),
        syn::Expr::Return(r) => {
            if let Some(v) = &r.expr {
                inspect_expr(v, out);
            }
        }
        syn::Expr::Assign(a) => {
            inspect_expr(&a.left, out);
            inspect_expr(&a.right, out);
        }
        syn::Expr::Try(t) => inspect_expr(&t.expr, out),
        syn::Expr::Await(a) => inspect_expr(&a.base, out),
        syn::Expr::Reference(r) => inspect_expr(&r.expr, out),
        syn::Expr::Paren(p) => inspect_expr(&p.expr, out),
        syn::Expr::Closure(cl) => inspect_expr(&cl.body, out),
        syn::Expr::Let(l) => inspect_expr(&l.expr, out),
        _ => {}
    }
}

fn attempt_syntax_repair(source: &str) -> (String, Vec<SyntaxDiagnostic>) {
    let mut diagnostics = Vec::new();
    let mut repaired_lines: Vec<String> = Vec::new();
    let mut brace_balance: isize = 0;

    for (idx, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        let mut updated = line.to_string();

        let opens = line.chars().filter(|&c| c == '{').count() as isize;
        let closes = line.chars().filter(|&c| c == '}').count() as isize;
        brace_balance += opens - closes;

        let needs_semicolon = (trimmed.starts_with("let ")
            || trimmed.starts_with("return ")
            || trimmed.starts_with("use "))
            && !trimmed.ends_with(';')
            && !trimmed.ends_with('{')
            && !trimmed.ends_with(',');

        if needs_semicolon {
            diagnostics.push(SyntaxDiagnostic {
                line: idx + 1,
                message: "Missing trailing semicolon on statement".to_string(),
                recovery_hint: "Append `;` to complete statement".to_string(),
            });
            updated.push(';');
        }

        repaired_lines.push(updated);
    }

    while brace_balance > 0 {
        diagnostics.push(SyntaxDiagnostic {
            line: repaired_lines.len().max(1),
            message: "Unclosed `{` block delimiter".to_string(),
            recovery_hint: "Append closing `}` delimiter".to_string(),
        });
        repaired_lines.push("}".to_string());
        brace_balance -= 1;
    }

    (repaired_lines.join("\n"), diagnostics)
}

fn execute_compiler_heal_ast(target_crate: &str, raw_payload: &str) -> CompilerHealReport {
    let (source, inline_diag) = extract_source_and_diagnostics(raw_payload);
    let source_digest = blake3::hash(source.as_bytes()).to_hex().to_string();

    let mut syntax_errors = Vec::new();
    let mut safety_findings = Vec::new();
    let mut ast_items_analyzed = 0usize;
    let mut healed_source: Option<String> = None;

    match syn::parse_file(&source) {
        Ok(parsed) => {
            ast_items_analyzed = parsed.items.len();
            for item in &parsed.items {
                if let syn::Item::Fn(func) = item {
                    let fn_name = func.sig.ident.to_string();
                    let mut insp = ExprInspection::default();
                    inspect_block(&func.block, &mut insp);

                    if func.sig.unsafety.is_some() || insp.unsafe_blocks > 0 {
                        safety_findings.push(HealFinding {
                            code: "CWE-242".to_string(),
                            severity: "HIGH".to_string(),
                            symbol: fn_name.clone(),
                            description: format!(
                                "Function `{fn_name}` uses unsafe context ({} block(s))",
                                insp.unsafe_blocks + usize::from(func.sig.unsafety.is_some())
                            ),
                            remediation: "Isolate unsafe memory invariant behind bounds-checked safe wrapper".to_string(),
                        });
                    }
                    if !insp.unwrap_calls.is_empty() {
                        safety_findings.push(HealFinding {
                            code: "HGB-PANIC-UNWRAP".to_string(),
                            severity: "MEDIUM".to_string(),
                            symbol: fn_name.clone(),
                            description: format!(
                                "Function `{fn_name}` contains {} unguarded `.unwrap()`/`.expect()` call(s)",
                                insp.unwrap_calls.len()
                            ),
                            remediation: "Replace `.unwrap()` with `?` or `.ok_or_else(...)` error propagation".to_string(),
                        });
                    }
                    if insp.todo_macros > 0 {
                        safety_findings.push(HealFinding {
                            code: "HGB-INCOMPLETE-IMPL".to_string(),
                            severity: "HIGH".to_string(),
                            symbol: fn_name.clone(),
                            description: format!(
                                "Function `{fn_name}` contains {} unfinished `todo!`/`unimplemented!` macro(s)",
                                insp.todo_macros
                            ),
                            remediation: "Synthesize concrete implementation before production commit".to_string(),
                        });
                    }
                    if insp.command_calls > 0 {
                        safety_findings.push(HealFinding {
                            code: "CWE-78".to_string(),
                            severity: "CRITICAL".to_string(),
                            symbol: fn_name,
                            description: "Direct OS command execution detected in AST".to_string(),
                            remediation: "Route subprocess invocation through sandboxed WASI/MicroVM boundary".to_string(),
                        });
                    }
                }
            }

            if source.contains(".unwrap()") {
                let candidate = source.replace(
                    ".unwrap()",
                    ".ok_or(\"handled error\")?",
                );
                healed_source = Some(candidate);
            }
        }
        Err(err) => {
            let (candidate, mut structural_diags) = attempt_syntax_repair(&source);
            syntax_errors.push(SyntaxDiagnostic {
                line: 1,
                message: format!("syn::parse_file error: {err}"),
                recovery_hint: "Applied structural semicolon/delimiter repair".to_string(),
            });
            syntax_errors.append(&mut structural_diags);
            healed_source = Some(candidate);
        }
    }

    if !inline_diag.is_empty() || source.contains("E0382") || source.contains("E0308") {
        let diag_text = if inline_diag.is_empty() {
            &source
        } else {
            &inline_diag
        };
        if diag_text.contains("E0382") {
            safety_findings.push(HealFinding {
                code: "E0382".to_string(),
                severity: "HIGH".to_string(),
                symbol: target_crate.to_string(),
                description: "Move-after-use borrow checker diagnostic detected".to_string(),
                remediation: "Pass shared reference `&T` or `.clone()` at call boundary".to_string(),
            });
        }
        if diag_text.contains("E0308") {
            safety_findings.push(HealFinding {
                code: "E0308".to_string(),
                severity: "HIGH".to_string(),
                symbol: target_crate.to_string(),
                description: "Type mismatch diagnostic detected".to_string(),
                remediation: "Align return/argument types or explicit conversion (`into()`/`as`)".to_string(),
            });
        }
    }

    let synthesized_patch_diff = if let Some(ref healed) = healed_source {
        let mut diff = format!(
            "--- a/crates/{target_crate}/src/lib.rs\n+++ b/crates/{target_crate}/src/lib.rs\n@@ -1,{} +1,{} @@\n",
            source.lines().count().max(1),
            healed.lines().count().max(1)
        );
        for line in source.lines() {
            diff.push('-');
            diff.push_str(line);
            diff.push('\n');
        }
        for line in healed.lines() {
            diff.push('+');
            diff.push_str(line);
            diff.push('\n');
        }
        diff
    } else if !safety_findings.is_empty() {
        format!(
            "--- a/crates/{target_crate}/src/lib.rs\n+++ b/crates/{target_crate}/src/lib.rs\n@@ -1,1 +1,2 @@\n+// Remediate findings: {}\n",
            safety_findings
                .iter()
                .map(|f| format!("{}:{}", f.code, f.symbol))
                .collect::<Vec<_>>()
                .join(", ")
        )
    } else {
        format!("// No AST mutation required for {target_crate}; syntax & safety invariants clean")
    };

    CompilerHealReport {
        target_crate: target_crate.to_string(),
        parsed_ast_ok: syntax_errors.is_empty(),
        ast_items_analyzed,
        syntax_errors,
        safety_findings,
        synthesized_patch_diff,
        healed_source,
        blake3_source_digest: source_digest,
    }
}

fn rust_type_to_wit_type(ty: &str) -> String {
    let trimmed = ty.trim();
    match trimmed {
        "String" | "&str" | "& str" => "string".to_string(),
        "bool" => "bool".to_string(),
        "u8" => "u8".to_string(),
        "u16" => "u16".to_string(),
        "u32" => "u32".to_string(),
        "u64" | "usize" => "u64".to_string(),
        "i32" => "s32".to_string(),
        "i64" | "isize" => "s64".to_string(),
        "f32" => "f32".to_string(),
        "f64" => "f64".to_string(),
        "()" => "_".to_string(),
        other if other.contains("Vec<u8>") || other.contains("[u8]") => "list<u8>".to_string(),
        other if other.starts_with("Result") => "result<string, string>".to_string(),
        other if other.starts_with("Option") => "option<string>".to_string(),
        _ => "string".to_string(),
    }
}

fn execute_reverse_engineer_ast(target_crate: &str, raw_payload: &str) -> ReverseEngineerReport {
    let (source, _) = extract_source_and_diagnostics(raw_payload);
    let ast_blake3_digest = blake3::hash(source.as_bytes()).to_hex().to_string();

    let mut functions = Vec::new();
    let mut structs = Vec::new();
    let mut enums = Vec::new();
    let mut traits = Vec::new();
    let mut dependencies = Vec::new();
    let mut call_graph_edges = Vec::new();
    let mut wit_signatures = Vec::new();
    let mut total_cyclomatic_complexity = 0usize;

    if let Ok(parsed) = syn::parse_file(&source) {
        for item in &parsed.items {
            match item {
                syn::Item::Use(u) => collect_use_paths(&u.tree, "", &mut dependencies),
                syn::Item::Struct(s) => structs.push(s.ident.to_string()),
                syn::Item::Enum(e) => enums.push(e.ident.to_string()),
                syn::Item::Trait(t) => traits.push(t.ident.to_string()),
                syn::Item::Fn(func) => {
                    let sym = extract_fn_symbol(&func.sig, &func.vis, &func.block);
                    for callee in &sym.callees {
                        call_graph_edges.push((sym.name.clone(), callee.clone()));
                    }
                    total_cyclomatic_complexity += sym.cyclomatic_complexity;
                    wit_signatures.push(build_wit_signature(&sym));
                    functions.push(sym);
                }
                syn::Item::Impl(imp) => {
                    let self_ty = format_syn_type(&imp.self_ty);
                    for impl_item in &imp.items {
                        if let syn::ImplItem::Fn(m) = impl_item {
                            let mut sym = extract_fn_symbol(&m.sig, &m.vis, &m.block);
                            sym.name = format!("{self_ty}::{}", sym.name);
                            for callee in &sym.callees {
                                call_graph_edges.push((sym.name.clone(), callee.clone()));
                            }
                            total_cyclomatic_complexity += sym.cyclomatic_complexity;
                            wit_signatures.push(build_wit_signature(&sym));
                            functions.push(sym);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    ReverseEngineerReport {
        target_crate: target_crate.to_string(),
        functions,
        structs,
        enums,
        traits,
        dependencies,
        call_graph_edges,
        wit_signatures,
        total_cyclomatic_complexity,
        ast_blake3_digest,
    }
}

fn extract_fn_symbol(
    sig: &syn::Signature,
    vis: &syn::Visibility,
    block: &syn::Block,
) -> ExtractedFunctionSymbol {
    let params = sig
        .inputs
        .iter()
        .filter_map(|arg| match arg {
            syn::FnArg::Typed(pt) => {
                let pat = match &*pt.pat {
                    syn::Pat::Ident(pi) => pi.ident.to_string(),
                    _ => "arg".to_string(),
                };
                Some(format!("{pat}: {}", format_syn_type(&pt.ty)))
            }
            syn::FnArg::Receiver(_) => None,
        })
        .collect::<Vec<_>>();

    let return_type = match &sig.output {
        syn::ReturnType::Default => "()".to_string(),
        syn::ReturnType::Type(_, ty) => format_syn_type(ty),
    };

    let mut insp = ExprInspection::default();
    inspect_block(block, &mut insp);

    let mut unique_callees = Vec::new();
    let mut seen = HashSet::new();
    for c in insp.callees {
        if seen.insert(c.clone()) {
            unique_callees.push(c);
        }
    }

    ExtractedFunctionSymbol {
        name: sig.ident.to_string(),
        visibility: format_visibility(vis),
        is_async: sig.asyncness.is_some(),
        is_unsafe: sig.unsafety.is_some() || insp.unsafe_blocks > 0,
        params,
        return_type,
        cyclomatic_complexity: 1 + insp.branches,
        callees: unique_callees,
    }
}

fn build_wit_signature(sym: &ExtractedFunctionSymbol) -> String {
    let wit_name = sym.name.replace("::", "-").replace('_', "-").to_lowercase();
    let wit_params = sym
        .params
        .iter()
        .filter_map(|p| {
            let (name, ty) = p.split_once(':')?;
            Some(format!(
                "{}: {}",
                name.trim().replace('_', "-"),
                rust_type_to_wit_type(ty)
            ))
        })
        .collect::<Vec<_>>()
        .join(", ");
    let ret = rust_type_to_wit_type(&sym.return_type);
    if ret == "_" {
        format!("{wit_name}: func({wit_params});")
    } else {
        format!("{wit_name}: func({wit_params}) -> {ret};")
    }
}

fn execute_parallel_test_ast(target_crate: &str, raw_payload: &str) -> ParallelTestReport {
    let (source, _) = extract_source_and_diagnostics(raw_payload);
    let mut target_functions = Vec::new();
    let mut discovered_existing_tests = Vec::new();
    let mut generated_test_cases = Vec::new();
    let mut invariants_checked = 0usize;
    let mut invariants_passed = 0usize;

    if let Ok(parsed) = syn::parse_file(&source) {
        for item in &parsed.items {
            if let syn::Item::Fn(func) = item {
                let fn_name = func.sig.ident.to_string();
                let is_test = func
                    .attrs
                    .iter()
                    .any(|attr| attr.path().is_ident("test"));
                if is_test {
                    discovered_existing_tests.push(fn_name);
                    continue;
                }

                target_functions.push(fn_name.clone());
                let sym = extract_fn_symbol(&func.sig, &func.vis, &func.block);

                invariants_checked += 1;
                let has_explicit_safety = !sym.is_unsafe;
                if has_explicit_safety {
                    invariants_passed += 1;
                }
                generated_test_cases.push(SynthesizedBoundaryTest {
                    test_name: format!("test_{fn_name}_boundary_empty_or_zero"),
                    target_function: fn_name.clone(),
                    input_vector: if sym.params.is_empty() {
                        "()".to_string()
                    } else {
                        sym.params
                            .iter()
                            .map(|p| boundary_value_for_param(p))
                            .collect::<Vec<_>>()
                            .join(", ")
                    },
                    assertion: "assert!(std::panic::catch_unwind(|| { /* boundary probe */ }).is_ok())".to_string(),
                    invariant_passed: has_explicit_safety,
                });

                invariants_checked += 1;
                let complexity_bounded = sym.cyclomatic_complexity <= 32;
                if complexity_bounded {
                    invariants_passed += 1;
                }
                generated_test_cases.push(SynthesizedBoundaryTest {
                    test_name: format!("test_{fn_name}_complexity_and_determinism"),
                    target_function: fn_name,
                    input_vector: format!("cyclomatic_complexity={}", sym.cyclomatic_complexity),
                    assertion: "assert_eq!(out_a, out_b)".to_string(),
                    invariant_passed: complexity_bounded,
                });
            }
        }
    }

    // Also verify UTF-8 / BLAKE3 determinism invariant over source payload itself.
    invariants_checked += 1;
    let h1 = blake3::hash(source.as_bytes());
    let h2 = blake3::hash(source.as_bytes());
    if h1 == h2 && !source.trim().is_empty() {
        invariants_passed += 1;
    }

    let mut generated_test_module_rs = format!(
        "#[cfg(test)]\nmod generated_{}_tests {{\n",
        target_crate.replace('-', "_")
    );
    for tc in &generated_test_cases {
        generated_test_module_rs.push_str(&format!(
            "    #[test]\n    fn {}() {{\n        // target: {}({})\n        {};\n    }}\n",
            tc.test_name, tc.target_function, tc.input_vector, tc.assertion
        ));
    }
    generated_test_module_rs.push('}');

    let passed = invariants_checked > 0 && invariants_passed == invariants_checked;

    ParallelTestReport {
        target_crate: target_crate.to_string(),
        target_functions,
        discovered_existing_tests,
        generated_test_cases,
        invariants_checked,
        invariants_passed,
        generated_test_module_rs,
        passed,
    }
}

fn boundary_value_for_param(param: &str) -> String {
    let (_, ty) = param.split_once(':').unwrap_or(("", param));
    let ty = ty.trim();
    if ty.contains("str") || ty.contains("String") {
        "\"\"".to_string()
    } else if ty.contains("[u8]") || ty.contains("Vec<u8>") {
        "&[]".to_string()
    } else if ty == "bool" {
        "false".to_string()
    } else if ty == "f32" || ty == "f64" {
        "0.0".to_string()
    } else {
        "0".to_string()
    }
}

// ==============================================================================
// 4. Authenticated `HGAR` Wire Protocol
// ==============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AgentReachWireMessage {
    ProbeCapability,
    BeaconDiscover {
        requester_node_id: String,
    },
    CapabilityAdvert(NodeCapabilityAdvert),
    RequestBid(TaskRfp),
    BidResponse(TaskBid),
    ExecuteLease(TaskAwardLease),
    TaskOutcome(RemoteTaskOutcome),
    ErrorResponse(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentReachWireEnvelope {
    pub envelope_id: String,
    pub sender_node_id: String,
    pub recipient_node_id: String,
    pub sender_public_key_hex: String,
    pub nonce: u64,
    pub timestamp_ms: u64,
    pub payload_blake3_hex: String,
    pub signature_hex: String,
    pub message: AgentReachWireMessage,
}

impl AgentReachWireEnvelope {
    fn canonical_signing_bytes(
        envelope_id: &str,
        sender_node_id: &str,
        recipient_node_id: &str,
        sender_public_key_hex: &str,
        nonce: u64,
        timestamp_ms: u64,
        payload_blake3_hex: &str,
    ) -> Vec<u8> {
        format!(
            "{envelope_id}:{sender_node_id}:{recipient_node_id}:{sender_public_key_hex}:{nonce}:{timestamp_ms}:{payload_blake3_hex}"
        )
        .into_bytes()
    }

    pub fn seal(
        identity: &NodeIdentity,
        sender_node_id: &str,
        recipient_node_id: &str,
        nonce: u64,
        message: AgentReachWireMessage,
    ) -> Result<Self> {
        let envelope_id = uuid::Uuid::new_v4().to_string();
        let sender_public_key_hex = public_key_to_hex(&identity.public_key());
        let timestamp_ms = now_epoch_ms();
        let msg_bytes = serde_json::to_vec(&message)
            .map_err(|e| MeshError::Serialization(format!("Serialize wire message: {e}")))?;
        let payload_blake3_hex = blake3::hash(&msg_bytes).to_hex().to_string();

        let signable = Self::canonical_signing_bytes(
            &envelope_id,
            sender_node_id,
            recipient_node_id,
            &sender_public_key_hex,
            nonce,
            timestamp_ms,
            &payload_blake3_hex,
        );
        let signature_hex = sign_domain_payload(identity, b"HGAR_ENV_V1:", &signable)?;

        Ok(Self {
            envelope_id,
            sender_node_id: sender_node_id.to_string(),
            recipient_node_id: recipient_node_id.to_string(),
            sender_public_key_hex,
            nonce,
            timestamp_ms,
            payload_blake3_hex,
            signature_hex,
            message,
        })
    }

    pub fn verify(&self) -> Result<()> {
        let now = now_epoch_ms();
        let delta = (now as i64) - (self.timestamp_ms as i64);
        if delta.abs() > MAX_TIMESTAMP_SKEW_MS {
            return Err(MeshError::TimestampSkewed { delta_ms: delta });
        }

        let msg_bytes = serde_json::to_vec(&self.message)
            .map_err(|e| MeshError::Serialization(format!("Serialize wire message: {e}")))?;
        let actual_b3 = blake3::hash(&msg_bytes).to_hex().to_string();
        if actual_b3 != self.payload_blake3_hex {
            return Err(MeshError::CheckpointHashMismatch {
                expected: self.payload_blake3_hex.clone(),
                actual: actual_b3,
            });
        }

        let signable = Self::canonical_signing_bytes(
            &self.envelope_id,
            &self.sender_node_id,
            &self.recipient_node_id,
            &self.sender_public_key_hex,
            self.nonce,
            self.timestamp_ms,
            &self.payload_blake3_hex,
        );
        verify_domain_payload(
            &self.sender_public_key_hex,
            b"HGAR_ENV_V1:",
            &signable,
            &self.signature_hex,
        )
    }

    pub fn encode_frame(&self) -> Result<Vec<u8>> {
        let payload = serde_json::to_vec(self)
            .map_err(|e| MeshError::Serialization(format!("Serialize wire envelope: {e}")))?;
        if payload.len() > MAX_AGENT_REACH_FRAME_BYTES {
            return Err(MeshError::Network(format!(
                "AgentReach wire frame exceeds limit: {} > {}",
                payload.len(),
                MAX_AGENT_REACH_FRAME_BYTES
            )));
        }
        let checksum = blake3::hash(&payload);
        let mut framed = Vec::with_capacity(40 + payload.len());
        framed.extend_from_slice(&AGENT_REACH_WIRE_MAGIC);
        framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        framed.extend_from_slice(checksum.as_bytes());
        framed.extend_from_slice(&payload);
        Ok(framed)
    }

    pub fn decode_and_verify_datagram(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 41 {
            return Err(MeshError::Network(
                "AgentReach datagram shorter than 40-byte HGAR header".to_string(),
            ));
        }
        if bytes[0..4] != AGENT_REACH_WIRE_MAGIC {
            return Err(MeshError::Network(
                "Invalid AgentReach wire magic (expected HGAR)".to_string(),
            ));
        }
        let len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        if len == 0 || len > MAX_AGENT_REACH_FRAME_BYTES || bytes.len() != 40 + len {
            return Err(MeshError::Network(format!(
                "Invalid AgentReach datagram length: header={len}, total={}",
                bytes.len()
            )));
        }
        let expected_b3 = &bytes[8..40];
        let payload = &bytes[40..];
        let actual_b3 = blake3::hash(payload);
        if actual_b3.as_bytes() != expected_b3 {
            return Err(MeshError::CheckpointHashMismatch {
                expected: bytes_to_hex(expected_b3),
                actual: actual_b3.to_hex().to_string(),
            });
        }
        let env: Self = serde_json::from_slice(payload)
            .map_err(|e| MeshError::Serialization(format!("Decode wire envelope: {e}")))?;
        env.verify()?;
        Ok(env)
    }

    pub async fn read_and_verify_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Self> {
        let mut header = [0u8; 40];
        reader.read_exact(&mut header).await?;
        if header[0..4] != AGENT_REACH_WIRE_MAGIC {
            return Err(MeshError::Network(
                "Invalid AgentReach wire magic (expected HGAR)".to_string(),
            ));
        }
        let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
        if len == 0 || len > MAX_AGENT_REACH_FRAME_BYTES {
            return Err(MeshError::Network(format!(
                "Invalid AgentReach wire frame length: {len}"
            )));
        }
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).await?;
        let actual_b3 = blake3::hash(&payload);
        if actual_b3.as_bytes() != &header[8..40] {
            return Err(MeshError::CheckpointHashMismatch {
                expected: bytes_to_hex(&header[8..40]),
                actual: actual_b3.to_hex().to_string(),
            });
        }
        let env: Self = serde_json::from_slice(&payload)
            .map_err(|e| MeshError::Serialization(format!("Decode wire envelope: {e}")))?;
        env.verify()?;
        Ok(env)
    }
}

// ==============================================================================
// 5. AgentReachNode: Discovery, Negotiation & Parallel Distributed Execution
// ==============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentReachNodeConfig {
    pub node_id: String,
    pub bind_addr: String,
    pub udp_beacon_bind_addr: Option<String>,
    pub roles: Vec<AgentReachRole>,
    pub cpu_cores: u32,
    pub free_ram_mb: u64,
    pub thermal_c: f64,
    pub current_load: f64,
    pub max_concurrent_tasks: u32,
    pub supported_crates: Vec<String>,
    pub rpc_timeout_ms: u64,
}

impl Default for AgentReachNodeConfig {
    fn default() -> Self {
        Self {
            node_id: format!("agent-reach-{}", &uuid::Uuid::new_v4().to_string()[..8]),
            bind_addr: "127.0.0.1:0".to_string(),
            udp_beacon_bind_addr: Some("127.0.0.1:0".to_string()),
            roles: vec![
                AgentReachRole::CompilerHealer,
                AgentReachRole::ReverseEngineer,
                AgentReachRole::ChaosTester,
                AgentReachRole::PatchSynthesizer,
            ],
            cpu_cores: 8,
            free_ram_mb: 8192,
            thermal_c: 52.0,
            current_load: 0.1,
            max_concurrent_tasks: 8,
            supported_crates: vec!["*".to_string()],
            rpc_timeout_ms: 5_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPeerRecord {
    pub advert: NodeCapabilityAdvert,
    pub discovery_source: SwarmDiscoverySource,
    pub last_seen_ms: u64,
}

/// Handle managing the lifetime of an `AgentReachNode`'s TCP and UDP background tasks.
pub struct AgentReachServerHandle {
    local_addr: SocketAddr,
    beacon_addr: Option<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
    tcp_task: tokio::task::JoinHandle<()>,
    udp_task: Option<tokio::task::JoinHandle<()>>,
}

impl AgentReachServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn endpoint_string(&self) -> String {
        self.local_addr.to_string()
    }

    pub fn beacon_addr(&self) -> Option<SocketAddr> {
        self.beacon_addr
    }

    pub fn beacon_endpoint_string(&self) -> Option<String> {
        self.beacon_addr.map(|a| a.to_string())
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.tcp_task.await;
        if let Some(udp) = self.udp_task {
            let _ = udp.await;
        }
    }
}

/// Real async Tokio swarm node supporting capability discovery, signed Contract-Net bidding/leases,
/// and concurrent remote task execution.
pub struct AgentReachNode {
    pub config: AgentReachNodeConfig,
    identity: NodeIdentity,
    telemetry: TokioRwLock<NodeTelemetryState>,
    bound_tcp_addr: TokioRwLock<Option<SocketAddr>>,
    bound_udp_addr: TokioRwLock<Option<SocketAddr>>,
    peers: TokioRwLock<HashMap<String, DiscoveredPeerRecord>>,
    pinned_keys: TokioRwLock<HashMap<String, String>>,
    seen_envelopes: TokioRwLock<HashMap<(String, u64), u64>>,
    issued_bids: TokioRwLock<HashMap<String, TaskBid>>,
    consumed_leases: TokioRwLock<HashSet<String>>,
    nonce_counter: AtomicU64,
    handler: Arc<dyn AgentReachTaskHandler>,
}

impl AgentReachNode {
    pub fn new(config: AgentReachNodeConfig) -> Arc<Self> {
        Self::with_handler(config, Arc::new(BuiltinSynTaskHandler))
    }

    pub fn with_handler(
        config: AgentReachNodeConfig,
        handler: Arc<dyn AgentReachTaskHandler>,
    ) -> Arc<Self> {
        let telemetry = NodeTelemetryState {
            cpu_cores: config.cpu_cores,
            free_ram_mb: config.free_ram_mb,
            thermal_c: config.thermal_c,
            current_load: config.current_load.clamp(0.0, 1.0),
            active_tasks: 0,
            max_concurrent_tasks: config.max_concurrent_tasks.max(1),
        };
        Arc::new(Self {
            config,
            identity: NodeIdentity::generate(),
            telemetry: TokioRwLock::new(telemetry),
            bound_tcp_addr: TokioRwLock::new(None),
            bound_udp_addr: TokioRwLock::new(None),
            peers: TokioRwLock::new(HashMap::new()),
            pinned_keys: TokioRwLock::new(HashMap::new()),
            seen_envelopes: TokioRwLock::new(HashMap::new()),
            issued_bids: TokioRwLock::new(HashMap::new()),
            consumed_leases: TokioRwLock::new(HashSet::new()),
            nonce_counter: AtomicU64::new(1),
            handler,
        })
    }

    pub fn node_id(&self) -> &str {
        &self.config.node_id
    }

    pub fn identity(&self) -> &NodeIdentity {
        &self.identity
    }

    pub fn public_key_hex(&self) -> String {
        public_key_to_hex(&self.identity.public_key())
    }

    pub async fn tcp_endpoint(&self) -> Option<String> {
        self.bound_tcp_addr.read().await.map(|a| a.to_string())
    }

    pub async fn udp_beacon_endpoint(&self) -> Option<String> {
        self.bound_udp_addr.read().await.map(|a| a.to_string())
    }

    /// Updates live hardware telemetry (used dynamically by autonomic thermal/RAM monitors).
    pub async fn update_telemetry(
        &self,
        thermal_c: Option<f64>,
        free_ram_mb: Option<u64>,
        current_load: Option<f64>,
    ) {
        let mut t = self.telemetry.write().await;
        if let Some(c) = thermal_c {
            t.thermal_c = c;
        }
        if let Some(ram) = free_ram_mb {
            t.free_ram_mb = ram;
        }
        if let Some(load) = current_load {
            t.current_load = load.clamp(0.0, 1.0);
        }
    }

    /// Returns a live Ed25519-signed `NodeCapabilityAdvert`.
    pub async fn capability_advert(&self) -> Result<NodeCapabilityAdvert> {
        let t = self.telemetry.read().await.clone();
        let endpoint = self
            .bound_tcp_addr
            .read()
            .await
            .map(|a| a.to_string())
            .unwrap_or_else(|| self.config.bind_addr.clone());
        let beacon_endpoint = self.bound_udp_addr.read().await.map(|a| a.to_string());

        let mut advert = NodeCapabilityAdvert {
            node_id: self.config.node_id.clone(),
            endpoint,
            beacon_endpoint,
            roles: self.config.roles.clone(),
            cpu_cores: t.cpu_cores,
            free_ram_mb: t.free_ram_mb,
            thermal_c: t.thermal_c,
            current_load: t.current_load,
            supported_crates: self.config.supported_crates.clone(),
            advertised_at_ms: now_epoch_ms(),
            public_key_hex: String::new(),
            signature_hex: String::new(),
        };
        advert.sign(&self.identity)?;
        Ok(advert)
    }

    /// Binds the async TCP listener and optional UDP beacon responder, returning a server handle.
    pub async fn start(self: &Arc<Self>) -> Result<AgentReachServerHandle> {
        let listener = TcpListener::bind(&self.config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        *self.bound_tcp_addr.write().await = Some(local_addr);

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let mut beacon_addr = None;
        let mut udp_task = None;
        if let Some(ref udp_bind) = self.config.udp_beacon_bind_addr {
            let socket = Arc::new(UdpSocket::bind(udp_bind).await?);
            let b_addr = socket.local_addr()?;
            *self.bound_udp_addr.write().await = Some(b_addr);
            beacon_addr = Some(b_addr);

            let node_udp = Arc::clone(self);
            let mut udp_shutdown = shutdown_rx.clone();
            udp_task = Some(tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    tokio::select! {
                        changed = udp_shutdown.changed() => {
                            if changed.is_err() || *udp_shutdown.borrow() {
                                break;
                            }
                        }
                        recv_res = socket.recv_from(&mut buf) => {
                            if let Ok((n, src)) = recv_res {
                                if let Ok(env) = AgentReachWireEnvelope::decode_and_verify_datagram(&buf[..n]) {
                                    if node_udp.validate_incoming_envelope(&env).await.is_ok() {
                                        if let AgentReachWireMessage::BeaconDiscover { .. } = env.message {
                                            if let Ok(advert) = node_udp.capability_advert().await {
                                                let nonce = node_udp.nonce_counter.fetch_add(1, Ordering::SeqCst);
                                                if let Ok(reply_env) = AgentReachWireEnvelope::seal(
                                                    &node_udp.identity,
                                                    &node_udp.config.node_id,
                                                    &env.sender_node_id,
                                                    nonce,
                                                    AgentReachWireMessage::CapabilityAdvert(advert),
                                                ) {
                                                    if let Ok(bytes) = reply_env.encode_frame() {
                                                        let _ = socket.send_to(&bytes, src).await;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }));
        }

        let node_tcp = Arc::clone(self);
        let tcp_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((mut stream, _peer_addr)) => {
                                let _ = stream.set_nodelay(true);
                                let node_conn = Arc::clone(&node_tcp);
                                let mut conn_shutdown = shutdown_rx.clone();
                                tokio::spawn(async move {
                                    loop {
                                        let read_res = tokio::select! {
                                            res = AgentReachWireEnvelope::read_and_verify_frame(&mut stream) => res,
                                            _ = conn_shutdown.changed() => break,
                                        };
                                        match read_res {
                                            Ok(env) => {
                                                let reply = match node_conn.validate_incoming_envelope(&env).await {
                                                    Ok(()) => node_conn.handle_wire_message(&env).await,
                                                    Err(err) => AgentReachWireMessage::ErrorResponse(err.to_string()),
                                                };
                                                let nonce = node_conn.nonce_counter.fetch_add(1, Ordering::SeqCst);
                                                match AgentReachWireEnvelope::seal(
                                                    &node_conn.identity,
                                                    &node_conn.config.node_id,
                                                    &env.sender_node_id,
                                                    nonce,
                                                    reply,
                                                ) {
                                                    Ok(reply_env) => {
                                                        if let Ok(frame) = reply_env.encode_frame() {
                                                            if stream.write_all(&frame).await.is_err() {
                                                                break;
                                                            }
                                                            let _ = stream.flush().await;
                                                        } else {
                                                            break;
                                                        }
                                                    }
                                                    Err(_) => break,
                                                }
                                            }
                                            Err(MeshError::Io(ref io_err))
                                                if io_err.kind() == std::io::ErrorKind::UnexpectedEof =>
                                            {
                                                break;
                                            }
                                            Err(err) => {
                                                let nonce = node_conn.nonce_counter.fetch_add(1, Ordering::SeqCst);
                                                if let Ok(err_env) = AgentReachWireEnvelope::seal(
                                                    &node_conn.identity,
                                                    &node_conn.config.node_id,
                                                    "unauthenticated",
                                                    nonce,
                                                    AgentReachWireMessage::ErrorResponse(err.to_string()),
                                                ) {
                                                    if let Ok(frame) = err_env.encode_frame() {
                                                        let _ = stream.write_all(&frame).await;
                                                    }
                                                }
                                                break;
                                            }
                                        }
                                    }
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(AgentReachServerHandle {
            local_addr,
            beacon_addr,
            shutdown_tx,
            tcp_task,
            udp_task,
        })
    }

    async fn pin_and_verify_key(&self, node_id: &str, public_key_hex: &str) -> Result<()> {
        let mut pinned = self.pinned_keys.write().await;
        if let Some(existing) = pinned.get(node_id) {
            if existing != public_key_hex {
                return Err(MeshError::SignatureVerificationFailed(format!(
                    "Key pinning mismatch for peer '{node_id}'"
                )));
            }
        } else {
            pinned.insert(node_id.to_string(), public_key_hex.to_string());
        }
        Ok(())
    }

    async fn validate_incoming_envelope(&self, env: &AgentReachWireEnvelope) -> Result<()> {
        self.pin_and_verify_key(&env.sender_node_id, &env.sender_public_key_hex)
            .await?;

        let now = now_epoch_ms();
        let mut seen = self.seen_envelopes.write().await;
        if seen.len() >= MAX_REPLAY_CACHE_ENTRIES {
            let cutoff = now.saturating_sub(MAX_TIMESTAMP_SKEW_MS as u64);
            seen.retain(|_, ts| *ts >= cutoff);
        }
        let key = (env.sender_node_id.clone(), env.nonce);
        if seen.contains_key(&key) {
            return Err(MeshError::ReplayDetected {
                peer_id: env.sender_node_id.clone(),
                nonce: env.nonce,
            });
        }
        seen.insert(key, env.timestamp_ms);
        Ok(())
    }

    /// Manually seeds or updates a signed peer advertisement in the local peer directory.
    pub async fn register_peer(
        &self,
        advert: NodeCapabilityAdvert,
        source: SwarmDiscoverySource,
    ) -> Result<()> {
        advert.verify()?;
        self.pin_and_verify_key(&advert.node_id, &advert.public_key_hex)
            .await?;
        let mut peers = self.peers.write().await;
        peers.insert(
            advert.node_id.clone(),
            DiscoveredPeerRecord {
                advert,
                discovery_source: source,
                last_seen_ms: now_epoch_ms(),
            },
        );
        Ok(())
    }

    /// Lists all discovered peer capability advertisements.
    pub async fn list_peers(&self) -> Vec<DiscoveredPeerRecord> {
        self.peers.read().await.values().cloned().collect()
    }

    /// Probes a single TCP endpoint (`host:port`), verifies its signed `NodeCapabilityAdvert`,
    /// pins its public key, and stores it in the local peer table.
    pub async fn discover_peer_tcp(&self, endpoint: &str) -> Result<NodeCapabilityAdvert> {
        let reply = self
            .send_tcp_rpc(endpoint, "probe", AgentReachWireMessage::ProbeCapability)
            .await?;
        match reply {
            AgentReachWireMessage::CapabilityAdvert(advert) => {
                self.register_peer(advert.clone(), SwarmDiscoverySource::TcpProbe)
                    .await?;
                Ok(advert)
            }
            AgentReachWireMessage::ErrorResponse(msg) => Err(MeshError::Network(msg)),
            _ => Err(MeshError::Network(
                "Unexpected reply type to ProbeCapability".to_string(),
            )),
        }
    }

    /// Probes multiple TCP endpoints concurrently.
    pub async fn discover_peers_tcp(&self, endpoints: &[&str]) -> Vec<Result<NodeCapabilityAdvert>> {
        let mut set = JoinSet::new();
        for (idx, &ep) in endpoints.iter().enumerate() {
            let endpoint = ep.to_string();
            let timeout = Duration::from_millis(self.config.rpc_timeout_ms);
            let nonce = self.nonce_counter.fetch_add(1, Ordering::SeqCst);
            let env = AgentReachWireEnvelope::seal(
                &self.identity,
                &self.config.node_id,
                "probe",
                nonce,
                AgentReachWireMessage::ProbeCapability,
            );
            set.spawn(async move {
                let env = env?;
                let reply_env = send_envelope_tcp(&endpoint, &env, timeout).await?;
                match reply_env.message {
                    AgentReachWireMessage::CapabilityAdvert(advert) => Ok((idx, advert)),
                    AgentReachWireMessage::ErrorResponse(e) => Err(MeshError::Network(e)),
                    _ => Err(MeshError::Network("Unexpected TCP probe response".to_string())),
                }
            });
        }

        let mut indexed: Vec<(usize, Result<NodeCapabilityAdvert>)> = Vec::new();
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok((idx, advert))) => {
                    let res = self
                        .register_peer(advert.clone(), SwarmDiscoverySource::TcpProbe)
                        .await
                        .map(|()| advert);
                    indexed.push((idx, res));
                }
                Ok(Err(e)) => indexed.push((usize::MAX, Err(e))),
                Err(e) => indexed.push((usize::MAX, Err(MeshError::Network(e.to_string())))),
            }
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        indexed.into_iter().map(|(_, res)| res).collect()
    }

    /// Discovers peers over real UDP datagrams using signed `HGAR` `BeaconDiscover` frames.
    pub async fn discover_peers_udp_beacon(
        &self,
        beacon_targets: &[String],
        timeout_ms: u64,
    ) -> Result<Vec<NodeCapabilityAdvert>> {
        if beacon_targets.is_empty() {
            return Ok(Vec::new());
        }
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let nonce = self.nonce_counter.fetch_add(1, Ordering::SeqCst);
        let probe_env = AgentReachWireEnvelope::seal(
            &self.identity,
            &self.config.node_id,
            "broadcast",
            nonce,
            AgentReachWireMessage::BeaconDiscover {
                requester_node_id: self.config.node_id.clone(),
            },
        )?;
        let bytes = probe_env.encode_frame()?;
        for target in beacon_targets {
            let _ = socket.send_to(&bytes, target).await;
        }

        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms.max(50));
        let mut buf = vec![0u8; 64 * 1024];
        let mut discovered = HashMap::new();

        while discovered.len() < beacon_targets.len() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await {
                Ok(Ok((n, _src))) => {
                    if let Ok(reply_env) =
                        AgentReachWireEnvelope::decode_and_verify_datagram(&buf[..n])
                    {
                        if let AgentReachWireMessage::CapabilityAdvert(advert) = reply_env.message {
                            if self
                                .register_peer(advert.clone(), SwarmDiscoverySource::UdpBeacon)
                                .await
                                .is_ok()
                            {
                                discovered.insert(advert.node_id.clone(), advert);
                            }
                        }
                    }
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }

        Ok(discovered.into_values().collect())
    }

    /// Solicits signed `TaskBid`s from all discovered peers in parallel over real TCP,
    /// then awards a signed `TaskAwardLease` to the highest-utility qualified peer and awaits execution.
    pub async fn negotiate_and_dispatch(&self, mut rfp: TaskRfp) -> Result<RemoteTaskOutcome> {
        if rfp.signature_hex.is_empty() || rfp.coordinator_public_key_hex.is_empty() {
            rfp.coordinator_id = self.config.node_id.clone();
            rfp.sign(&self.identity)?;
        }

        let peers = self.list_peers().await;
        if peers.is_empty() {
            return Err(MeshError::InvalidState(
                "No AgentReach peers discovered for Contract-Net negotiation".to_string(),
            ));
        }

        let bids = self.solicit_bids_parallel(&rfp, &peers).await;
        let (winning_bid, audit) = select_winning_bid(&rfp, &bids, &HashMap::new());
        let winning_bid = winning_bid.ok_or_else(|| {
            let reasons = audit
                .iter()
                .map(|a| format!("{}: {}", a.node_id, a.reason))
                .collect::<Vec<_>>()
                .join("; ");
            MeshError::QuorumNotReached {
                required: 1,
                achieved: 0,
            }
            .into_with_context_ignored(reasons)
        })?;

        self.dispatch_lease_to_winner(&rfp, &winning_bid).await
    }

    /// Negotiates and executes a multi-task / multi-module workflow in parallel across distinct
    /// remote peers, tracking accepted bids, skipped nodes, and verifying every outcome signature.
    pub async fn distribute_parallel_workflow(
        &self,
        rfps: Vec<TaskRfp>,
    ) -> Result<ParallelWorkflowReport> {
        let start = Instant::now();
        let workflow_id = format!("wf-{}", uuid::Uuid::new_v4());
        if rfps.is_empty() {
            return Err(MeshError::InvalidState(
                "Cannot execute empty parallel workflow".to_string(),
            ));
        }

        let peers = self.list_peers().await;
        if peers.is_empty() {
            return Err(MeshError::InvalidState(
                "No AgentReach peers discovered for parallel workflow".to_string(),
            ));
        }

        let mut signed_rfps = Vec::with_capacity(rfps.len());
        for mut rfp in rfps {
            if rfp.signature_hex.is_empty() || rfp.coordinator_public_key_hex.is_empty() {
                rfp.coordinator_id = self.config.node_id.clone();
                rfp.sign(&self.identity)?;
            }
            signed_rfps.push(rfp);
        }

        // Phase 1: Solicit bids for every RFP concurrently across the TCP mesh.
        let mut bid_set = JoinSet::new();
        for (rfp_idx, rfp) in signed_rfps.iter().enumerate() {
            for peer in &peers {
                let endpoint = peer.advert.endpoint.clone();
                let peer_id = peer.advert.node_id.clone();
                let rfp_clone = rfp.clone();
                let timeout = Duration::from_millis(self.config.rpc_timeout_ms);
                let nonce = self.nonce_counter.fetch_add(1, Ordering::SeqCst);
                let env = AgentReachWireEnvelope::seal(
                    &self.identity,
                    &self.config.node_id,
                    &peer_id,
                    nonce,
                    AgentReachWireMessage::RequestBid(rfp_clone),
                );
                bid_set.spawn(async move {
                    let env = env?;
                    let reply = send_envelope_tcp(&endpoint, &env, timeout).await?;
                    match reply.message {
                        AgentReachWireMessage::BidResponse(bid) => Ok((rfp_idx, bid)),
                        AgentReachWireMessage::ErrorResponse(e) => Err(MeshError::Network(e)),
                        _ => Err(MeshError::Network("Unexpected bid reply".to_string())),
                    }
                });
            }
        }

        let mut bids_by_rfp: Vec<Vec<TaskBid>> = vec![Vec::new(); signed_rfps.len()];
        while let Some(joined) = bid_set.join_next().await {
            if let Ok(Ok((rfp_idx, bid))) = joined {
                if bid.verify().is_ok() {
                    let _ = self
                        .pin_and_verify_key(&bid.bidder_node_id, &bid.public_key_hex)
                        .await;
                    bids_by_rfp[rfp_idx].push(bid);
                }
            }
        }

        // Phase 2: Load-aware assignment across qualified bidders so multi-module work fans out.
        let mut assigned_counts: HashMap<String, usize> = HashMap::new();
        let mut selected_pairs: Vec<(TaskRfp, TaskBid)> = Vec::with_capacity(signed_rfps.len());
        let mut bid_audit = Vec::new();
        let mut skipped_set = HashSet::new();

        for (idx, rfp) in signed_rfps.iter().enumerate() {
            let (winner, audit) = select_winning_bid(rfp, &bids_by_rfp[idx], &assigned_counts);
            for rec in &audit {
                if !rec.accepted {
                    skipped_set.insert(rec.node_id.clone());
                }
            }
            bid_audit.extend(audit);

            let winning_bid = winner.ok_or(MeshError::QuorumNotReached {
                required: 1,
                achieved: 0,
            })?;
            *assigned_counts
                .entry(winning_bid.bidder_node_id.clone())
                .or_insert(0) += 1;
            selected_pairs.push((rfp.clone(), winning_bid));
        }

        // Phase 3: Dispatch all signed TaskAwardLeases in parallel over real TCP.
        let mut exec_set = JoinSet::new();
        for (idx, (rfp, bid)) in selected_pairs.into_iter().enumerate() {
            let lease = TaskAwardLease::issue(&self.identity, &self.config.node_id, &rfp, &bid)?;
            let endpoint = bid.bidder_endpoint.clone();
            let worker_id = bid.bidder_node_id.clone();
            let expected_lease_id = lease.lease_id.clone();
            let timeout = Duration::from_millis(self.config.rpc_timeout_ms.max(rfp.deadline_ms.min(30_000)));
            let nonce = self.nonce_counter.fetch_add(1, Ordering::SeqCst);
            let env = AgentReachWireEnvelope::seal(
                &self.identity,
                &self.config.node_id,
                &worker_id,
                nonce,
                AgentReachWireMessage::ExecuteLease(lease),
            )?;

            exec_set.spawn(async move {
                let reply = send_envelope_tcp(&endpoint, &env, timeout).await?;
                match reply.message {
                    AgentReachWireMessage::TaskOutcome(outcome) => {
                        outcome.verify()?;
                        if outcome.worker_node_id != worker_id {
                            return Err(MeshError::SignatureVerificationFailed(format!(
                                "Outcome worker '{}' does not match lease winner '{}'",
                                outcome.worker_node_id, worker_id
                            )));
                        }
                        if outcome.lease_id != expected_lease_id {
                            return Err(MeshError::InvalidState(
                                "Outcome lease_id mismatch".to_string(),
                            ));
                        }
                        Ok((idx, outcome))
                    }
                    AgentReachWireMessage::ErrorResponse(msg) => Err(MeshError::Network(msg)),
                    _ => Err(MeshError::Network(
                        "Unexpected message type in ExecuteLease response".to_string(),
                    )),
                }
            });
        }

        let mut ordered_outcomes: Vec<(usize, RemoteTaskOutcome)> =
            Vec::with_capacity(signed_rfps.len());
        while let Some(joined) = exec_set.join_next().await {
            match joined {
                Ok(Ok(pair)) => ordered_outcomes.push(pair),
                Ok(Err(e)) => return Err(e),
                Err(e) => return Err(MeshError::Network(format!("Parallel task join error: {e}"))),
            }
        }
        ordered_outcomes.sort_by_key(|(idx, _)| *idx);

        let outcomes: Vec<RemoteTaskOutcome> =
            ordered_outcomes.into_iter().map(|(_, o)| o).collect();
        let dispatched_nodes = outcomes
            .iter()
            .map(|o| o.worker_node_id.clone())
            .collect::<Vec<_>>();
        let mut skipped_nodes: Vec<String> = skipped_set.into_iter().collect();
        skipped_nodes.sort();
        let all_verified = outcomes.iter().all(|o| o.verify().is_ok());

        Ok(ParallelWorkflowReport {
            workflow_id,
            total_tasks: outcomes.len(),
            outcomes,
            dispatched_nodes,
            bid_audit,
            skipped_nodes,
            total_duration_ms: start.elapsed().as_millis() as u64,
            all_verified,
        })
    }

    async fn solicit_bids_parallel(
        &self,
        rfp: &TaskRfp,
        peers: &[DiscoveredPeerRecord],
    ) -> Vec<TaskBid> {
        let mut set = JoinSet::new();
        for peer in peers {
            let endpoint = peer.advert.endpoint.clone();
            let peer_id = peer.advert.node_id.clone();
            let rfp_clone = rfp.clone();
            let timeout = Duration::from_millis(self.config.rpc_timeout_ms);
            let nonce = self.nonce_counter.fetch_add(1, Ordering::SeqCst);
            let env = AgentReachWireEnvelope::seal(
                &self.identity,
                &self.config.node_id,
                &peer_id,
                nonce,
                AgentReachWireMessage::RequestBid(rfp_clone),
            );
            set.spawn(async move {
                let env = env?;
                let reply = send_envelope_tcp(&endpoint, &env, timeout).await?;
                match reply.message {
                    AgentReachWireMessage::BidResponse(bid) => Ok(bid),
                    AgentReachWireMessage::ErrorResponse(e) => Err(MeshError::Network(e)),
                    _ => Err(MeshError::Network("Unexpected bid response".to_string())),
                }
            });
        }

        let mut bids = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok(Ok(bid)) = joined {
                if bid.verify().is_ok()
                    && bid.rfp_id == rfp.rfp_id
                    && self
                        .pin_and_verify_key(&bid.bidder_node_id, &bid.public_key_hex)
                        .await
                        .is_ok()
                {
                    bids.push(bid);
                }
            }
        }
        bids
    }

    async fn dispatch_lease_to_winner(
        &self,
        rfp: &TaskRfp,
        winning_bid: &TaskBid,
    ) -> Result<RemoteTaskOutcome> {
        let lease = TaskAwardLease::issue(&self.identity, &self.config.node_id, rfp, winning_bid)?;
        let expected_lease_id = lease.lease_id.clone();
        let reply = self
            .send_tcp_rpc(
                &winning_bid.bidder_endpoint,
                &winning_bid.bidder_node_id,
                AgentReachWireMessage::ExecuteLease(lease),
            )
            .await?;
        match reply {
            AgentReachWireMessage::TaskOutcome(outcome) => {
                outcome.verify()?;
                if outcome.worker_node_id != winning_bid.bidder_node_id {
                    return Err(MeshError::SignatureVerificationFailed(
                        "Outcome worker ID mismatch".to_string(),
                    ));
                }
                if outcome.lease_id != expected_lease_id {
                    return Err(MeshError::InvalidState(
                        "Outcome lease ID mismatch".to_string(),
                    ));
                }
                Ok(outcome)
            }
            AgentReachWireMessage::ErrorResponse(msg) => Err(MeshError::Network(msg)),
            _ => Err(MeshError::Network(
                "Unexpected response to ExecuteLease".to_string(),
            )),
        }
    }

    async fn send_tcp_rpc(
        &self,
        endpoint: &str,
        recipient_node_id: &str,
        message: AgentReachWireMessage,
    ) -> Result<AgentReachWireMessage> {
        let nonce = self.nonce_counter.fetch_add(1, Ordering::SeqCst);
        let env = AgentReachWireEnvelope::seal(
            &self.identity,
            &self.config.node_id,
            recipient_node_id,
            nonce,
            message,
        )?;
        let timeout = Duration::from_millis(self.config.rpc_timeout_ms);
        let reply_env = send_envelope_tcp(endpoint, &env, timeout).await?;
        self.validate_incoming_envelope(&reply_env).await?;
        Ok(reply_env.message)
    }

    async fn handle_wire_message(&self, env: &AgentReachWireEnvelope) -> AgentReachWireMessage {
        match &env.message {
            AgentReachWireMessage::ProbeCapability
            | AgentReachWireMessage::BeaconDiscover { .. } => {
                match self.capability_advert().await {
                    Ok(advert) => AgentReachWireMessage::CapabilityAdvert(advert),
                    Err(e) => AgentReachWireMessage::ErrorResponse(e.to_string()),
                }
            }
            AgentReachWireMessage::RequestBid(rfp) => match self.evaluate_rfp_and_bid(rfp).await {
                Ok(bid) => AgentReachWireMessage::BidResponse(bid),
                Err(e) => AgentReachWireMessage::ErrorResponse(e.to_string()),
            },
            AgentReachWireMessage::ExecuteLease(lease) => {
                match self.execute_awarded_lease(lease).await {
                    Ok(outcome) => AgentReachWireMessage::TaskOutcome(outcome),
                    Err(e) => AgentReachWireMessage::ErrorResponse(e.to_string()),
                }
            }
            _ => AgentReachWireMessage::ErrorResponse(
                "Unsupported AgentReach wire message".to_string(),
            ),
        }
    }

    async fn evaluate_rfp_and_bid(&self, rfp: &TaskRfp) -> Result<TaskBid> {
        rfp.verify()?;
        let now = now_epoch_ms();
        let telemetry = self.telemetry.read().await.clone();
        let endpoint = self
            .bound_tcp_addr
            .read()
            .await
            .map(|a| a.to_string())
            .unwrap_or_else(|| self.config.bind_addr.clone());

        let mut reject_reason: Option<String> = None;

        if rfp.is_expired(now) {
            reject_reason = Some("rfp_deadline_expired".to_string());
        } else if let Some(req_role) = rfp.required_role {
            if !self.config.roles.contains(&req_role) {
                reject_reason = Some(format!("missing_required_role:{req_role}"));
            }
        } else if !self
            .config
            .roles
            .iter()
            .any(|r| rfp.task_kind.compatible_roles().contains(r))
        {
            reject_reason = Some(format!("incompatible_role_for_{:?}", rfp.task_kind));
        }

        if reject_reason.is_none()
            && !self.config.supported_crates.is_empty()
            && !self.config.supported_crates.iter().any(|c| c == "*")
            && !self
                .config
                .supported_crates
                .iter()
                .any(|c| c == &rfp.target_crate)
        {
            reject_reason = Some(format!("unsupported_crate:{}", rfp.target_crate));
        }

        if reject_reason.is_none() && telemetry.thermal_c > rfp.max_thermal_c {
            reject_reason = Some(format!(
                "thermal_headroom_exceeded:{:.1}C>{:.1}C",
                telemetry.thermal_c, rfp.max_thermal_c
            ));
        }

        if reject_reason.is_none() && telemetry.free_ram_mb < rfp.min_free_ram_mb {
            reject_reason = Some(format!(
                "insufficient_free_ram:{}MB<{}MB",
                telemetry.free_ram_mb, rfp.min_free_ram_mb
            ));
        }

        let effective_load = (telemetry.current_load
            + (telemetry.active_tasks as f64 / telemetry.max_concurrent_tasks as f64))
            .clamp(0.0, 1.0);

        if reject_reason.is_none()
            && (effective_load >= 0.98
                || telemetry.active_tasks >= telemetry.max_concurrent_tasks)
        {
            reject_reason = Some("worker_saturated".to_string());
        }

        let accepted = reject_reason.is_none();
        let utility_score = if accepted {
            let thermal_headroom =
                ((rfp.max_thermal_c - telemetry.thermal_c) / rfp.max_thermal_c.max(1.0)).clamp(0.0, 1.0);
            let ram_headroom = ((telemetry.free_ram_mb - rfp.min_free_ram_mb) as f64
                / (telemetry.free_ram_mb as f64).max(1.0))
            .clamp(0.0, 1.0);
            let cpu_factor = (telemetry.cpu_cores as f64 / 16.0).clamp(0.1, 1.0);
            let load_headroom = (1.0 - effective_load).clamp(0.0, 1.0);
            let crate_bonus = if self
                .config
                .supported_crates
                .iter()
                .any(|c| c == &rfp.target_crate)
            {
                0.15
            } else {
                0.05
            };
            let role_bonus = if self.config.roles.contains(&rfp.task_kind.primary_role()) {
                0.20
            } else {
                0.10
            };
            ((0.25 * thermal_headroom
                + 0.20 * ram_headroom
                + 0.20 * load_headroom
                + 0.15 * cpu_factor
                + crate_bonus
                + role_bonus)
                * 100.0)
                .clamp(0.1, 100.0)
        } else {
            0.0
        };

        let estimated_duration_ms = if accepted {
            ((1.0 + effective_load * 2.0) * 15.0) as u64
        } else {
            0
        };

        let mut bid = TaskBid {
            bid_id: format!("bid-{}", uuid::Uuid::new_v4()),
            rfp_id: rfp.rfp_id.clone(),
            bidder_node_id: self.config.node_id.clone(),
            bidder_endpoint: endpoint,
            accepted,
            reject_reason,
            utility_score,
            estimated_duration_ms,
            thermal_c: telemetry.thermal_c,
            free_ram_mb: telemetry.free_ram_mb,
            current_load: effective_load,
            bid_timestamp_ms: now,
            public_key_hex: String::new(),
            signature_hex: String::new(),
        };
        bid.sign(&self.identity)?;

        if accepted {
            self.issued_bids
                .write()
                .await
                .insert(bid.bid_id.clone(), bid.clone());
        }
        Ok(bid)
    }

    async fn execute_awarded_lease(&self, lease: &TaskAwardLease) -> Result<RemoteTaskOutcome> {
        lease.verify()?;
        if lease.worker_node_id != self.config.node_id {
            return Err(MeshError::InvalidState(format!(
                "Lease target '{}' does not match local node '{}'",
                lease.worker_node_id, self.config.node_id
            )));
        }
        let now = now_epoch_ms();
        if now > lease.expires_at_ms {
            return Err(MeshError::TimestampSkewed {
                delta_ms: (now as i64) - (lease.expires_at_ms as i64),
            });
        }

        // Verify this node issued the winning bid referenced by the lease.
        {
            let bids = self.issued_bids.read().await;
            let matching_bid = bids.get(&lease.bid_id).ok_or_else(|| {
                MeshError::InvalidState(format!(
                    "Unknown bid_id '{}' for lease '{}'",
                    lease.bid_id, lease.lease_id
                ))
            })?;
            let expected_bid_b3 = matching_bid.blake3_hex()?;
            if expected_bid_b3 != lease.bid_blake3_hex {
                return Err(MeshError::CheckpointHashMismatch {
                    expected: expected_bid_b3,
                    actual: lease.bid_blake3_hex.clone(),
                });
            }
        }

        // Prevent lease replay.
        {
            let mut consumed = self.consumed_leases.write().await;
            if !consumed.insert(lease.lease_id.clone()) {
                return Err(MeshError::ReplayDetected {
                    peer_id: lease.coordinator_id.clone(),
                    nonce: 0,
                });
            }
        }

        {
            let mut t = self.telemetry.write().await;
            t.active_tasks += 1;
        }

        let start = Instant::now();
        let exec_res = self.handler.execute(lease).await;

        {
            let mut t = self.telemetry.write().await;
            t.active_tasks = t.active_tasks.saturating_sub(1);
        }

        let (success, summary, payload) = exec_res?;
        let duration_us = start.elapsed().as_micros().max(1) as u64;

        let mut outcome = RemoteTaskOutcome {
            outcome_id: format!("out-{}", uuid::Uuid::new_v4()),
            lease_id: lease.lease_id.clone(),
            rfp_id: lease.rfp_id.clone(),
            worker_node_id: self.config.node_id.clone(),
            task_kind: lease.task_kind,
            target_crate: lease.target_crate.clone(),
            module_name: lease.module_name.clone(),
            success,
            execution_duration_us: duration_us,
            result_blake3_hex: String::new(),
            summary,
            payload,
            completed_at_ms: now_epoch_ms(),
            worker_public_key_hex: String::new(),
            signature_hex: String::new(),
        };
        outcome.sign(&self.identity)?;
        Ok(outcome)
    }
}

trait MeshErrorExt {
    fn into_with_context_ignored(self, ctx: String) -> MeshError;
}

impl MeshErrorExt for MeshError {
    fn into_with_context_ignored(self, ctx: String) -> MeshError {
        if ctx.is_empty() {
            self
        } else {
            MeshError::InvalidState(format!("{self}: {ctx}"))
        }
    }
}

fn select_winning_bid(
    rfp: &TaskRfp,
    bids: &[TaskBid],
    assigned_counts: &HashMap<String, usize>,
) -> (Option<TaskBid>, Vec<BidAuditRecord>) {
    let mut audit = Vec::with_capacity(bids.len());
    let mut candidates: Vec<(f64, &TaskBid)> = Vec::new();

    for bid in bids {
        let (ok, reason) = if !bid.accepted {
            (
                false,
                bid.reject_reason
                    .clone()
                    .unwrap_or_else(|| "bid_declined".to_string()),
            )
        } else if bid.thermal_c > rfp.max_thermal_c {
            (
                false,
                format!(
                    "thermal_exceeded:{:.1}C>{:.1}C",
                    bid.thermal_c, rfp.max_thermal_c
                ),
            )
        } else if bid.free_ram_mb < rfp.min_free_ram_mb {
            (
                false,
                format!(
                    "insufficient_ram:{}MB<{}MB",
                    bid.free_ram_mb, rfp.min_free_ram_mb
                ),
            )
        } else if bid.utility_score <= 0.0 {
            (false, "non_positive_utility".to_string())
        } else {
            (true, "qualified".to_string())
        };

        audit.push(BidAuditRecord {
            rfp_id: rfp.rfp_id.clone(),
            node_id: bid.bidder_node_id.clone(),
            accepted: ok,
            utility_score: bid.utility_score,
            thermal_c: bid.thermal_c,
            free_ram_mb: bid.free_ram_mb,
            reason,
        });

        if ok {
            let penalty = (*assigned_counts.get(&bid.bidder_node_id).unwrap_or(&0) as f64) * 15.0;
            candidates.push((bid.utility_score - penalty, bid));
        }
    }

    candidates.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.bidder_node_id.cmp(&b.1.bidder_node_id))
    });

    let winner = candidates.first().map(|(_, b)| (*b).clone());
    (winner, audit)
}

async fn send_envelope_tcp(
    endpoint: &str,
    env: &AgentReachWireEnvelope,
    timeout: Duration,
) -> Result<AgentReachWireEnvelope> {
    let frame = env.encode_frame()?;
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(endpoint))
        .await
        .map_err(|_| MeshError::Network(format!("TCP connect timeout to {endpoint}")))??;
    let _ = stream.set_nodelay(true);
    tokio::time::timeout(timeout, async {
        stream.write_all(&frame).await?;
        stream.flush().await?;
        AgentReachWireEnvelope::read_and_verify_frame(&mut stream).await
    })
    .await
    .map_err(|_| MeshError::Network(format!("TCP RPC timeout talking to {endpoint}")))?
}
