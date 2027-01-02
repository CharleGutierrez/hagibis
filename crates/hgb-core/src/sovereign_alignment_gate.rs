//! # Step 7: Cryptographic Alignment Gate, Capability Budgets & Model-Agnostic AGI Trait
//!
//! Enforces non-bypassable containment invariants before any autonomous action executes:
//! - Hard compute (ms) and spend (USD) budgets
//! - `PathJail` workspace filesystem confinement
//! - Outbound network egress allowlist + SSRF/IMDS/private-IP denial
//! - Denied syscall allowlist check
//! - Instant atomic kill-switch
//! - Mandatory Ed25519 human approval envelope + bounded replay-nonce guard for irreversible actions
//! - Tamper-evident BLAKE3 hash-chained audit ledger
//!
//! Also defines the model-agnostic `CognitiveFoundationModel` async trait and
//! `ProviderBackedCognitiveModel<P: HgbProvider>` adapter so future AGI-class models
//! drop into Hagibis without rewriting the OS layer.

use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::error::{HgbError, Result};
use crate::path_jail::PathJail;
use crate::traits::HgbProvider;

/// Risk classification governing approval requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionRiskClass {
    ReadOnly,
    ReversibleSandbox,
    ReversibleWorkspace,
    IrreversibleExternal,
}

/// Non-bypassable capability budget attached to an autonomous session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityBudget {
    pub max_spend_usd: f64,
    pub max_compute_ms: u64,
    pub allowed_egress_hosts: Vec<String>,
    pub denied_syscalls: Vec<String>,
    pub allow_loopback_egress: bool,
}

impl Default for CapabilityBudget {
    fn default() -> Self {
        Self {
            max_spend_usd: 1.0,
            max_compute_ms: 60_000,
            allowed_egress_hosts: vec![],
            denied_syscalls: vec![
                "ptrace".into(),
                "mount".into(),
                "kexec_load".into(),
                "reboot".into(),
                "bpf".into(),
            ],
            allow_loopback_egress: false,
        }
    }
}

/// Proposed action checked by `SovereignAlignmentGate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposedAction {
    pub action_id: String,
    pub description: String,
    pub risk_class: ActionRiskClass,
    pub estimated_spend_usd: f64,
    pub estimated_compute_ms: u64,
    pub relative_path: Option<String>,
    pub egress_host: Option<String>,
    pub syscalls: Vec<String>,
}

impl ProposedAction {
    pub fn canonical_payload_digest(&self) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"hgb-action-v1|");
        h.update(self.action_id.as_bytes());
        h.update(b"|");
        h.update(self.description.as_bytes());
        h.update(format!("|{:?}|{:.6}|{}|", self.risk_class, self.estimated_spend_usd, self.estimated_compute_ms).as_bytes());
        if let Some(p) = &self.relative_path {
            h.update(p.as_bytes());
        }
        h.update(b"|");
        if let Some(e) = &self.egress_host {
            h.update(e.as_bytes());
        }
        h.update(b"|");
        h.update(self.syscalls.join(",").as_bytes());
        h.finalize().to_hex().to_string()
    }
}

/// Ed25519-signed human approval envelope bound to a single action digest & nonce.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanApprovalEnvelope {
    pub action_digest: String,
    pub operator_id: String,
    pub nonce: String,
    pub expires_at_unix_s: u64,
    pub pubkey_hex: String,
    pub signature_hex: String,
}

impl HumanApprovalEnvelope {
    fn signing_message(action_digest: &str, operator_id: &str, nonce: &str, expires_at_unix_s: u64) -> Vec<u8> {
        format!("hgb-human-approval-v1|{action_digest}|{operator_id}|{nonce}|{expires_at_unix_s}").into_bytes()
    }

    pub fn sign(
        action: &ProposedAction,
        operator_id: impl Into<String>,
        nonce: impl Into<String>,
        expires_at_unix_s: u64,
        key: &SigningKey,
    ) -> Self {
        let action_digest = action.canonical_payload_digest();
        let operator_id = operator_id.into();
        let nonce = nonce.into();
        let msg = Self::signing_message(&action_digest, &operator_id, &nonce, expires_at_unix_s);
        let sig = key.sign(&msg);
        Self {
            action_digest,
            operator_id,
            nonce,
            expires_at_unix_s,
            pubkey_hex: hex::encode(key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
        }
    }

    pub fn verify(&self, action: &ProposedAction, trusted_pubkeys_hex: &[String], now_unix_s: u64) -> Result<()> {
        if now_unix_s > self.expires_at_unix_s {
            return Err(HgbError::Security("human approval envelope expired".into()));
        }
        if self.action_digest != action.canonical_payload_digest() {
            return Err(HgbError::Security("human approval digest does not match action".into()));
        }
        if !trusted_pubkeys_hex.iter().any(|k| k.eq_ignore_ascii_case(&self.pubkey_hex)) {
            return Err(HgbError::Security("human approval signer key is not trusted".into()));
        }
        let pk_vec = hex::decode(&self.pubkey_hex).map_err(|_| HgbError::Security("invalid pubkey hex".into()))?;
        let pk_arr: [u8; 32] = pk_vec.try_into().map_err(|_| HgbError::Security("pubkey must be 32 bytes".into()))?;
        let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|e| HgbError::Security(format!("invalid Ed25519 pubkey: {e}")))?;

        let sig_vec = hex::decode(&self.signature_hex).map_err(|_| HgbError::Security("invalid signature hex".into()))?;
        let sig_arr: [u8; 64] = sig_vec.try_into().map_err(|_| HgbError::Security("signature must be 64 bytes".into()))?;
        let sig = Signature::from_bytes(&sig_arr);

        let msg = Self::signing_message(&self.action_digest, &self.operator_id, &self.nonce, self.expires_at_unix_s);
        vk.verify(&msg, &sig)
            .map_err(|_| HgbError::Security("Ed25519 signature verification failed".into()))
    }
}

/// BLAKE3 hash-chained causal audit ledger entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlignmentAuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub action_id: String,
    pub decision: String,
    pub reason: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AlignmentAuditEntry {
    pub fn compute_hash(seq: u64, timestamp_ms: u64, action_id: &str, decision: &str, reason: &str, prev_hash: &str) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"hgb-align-audit-v1|");
        h.update(format!("{seq}|{timestamp_ms}|{action_id}|{decision}|{reason}|{prev_hash}").as_bytes());
        h.finalize().to_hex().to_string()
    }
}

/// Thread-safe snapshot of alignment gate state exposed to the Web IDE cockpit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlignmentStatusSnapshot {
    pub kill_switch_engaged: bool,
    pub spent_usd: f64,
    pub max_spend_usd: f64,
    pub compute_used_ms: u64,
    pub max_compute_ms: u64,
    pub audit_entries: usize,
    pub chain_valid: bool,
    pub latest_audit_hash: String,
    pub recent_entries: Vec<AlignmentAuditEntry>,
}

struct GateInner {
    spent_usd: f64,
    compute_used_ms: u64,
    seen_nonces_set: HashSet<String>,
    seen_nonces_queue: VecDeque<String>,
    head_anchor_prev_hash: String,
    head_anchor_seq: u64,
    audit_log: Vec<AlignmentAuditEntry>,
}

const MAX_REPLAY_NONCES: usize = 4096;
const MAX_AUDIT_LOG_ENTRIES: usize = 2048;
const GENESIS_PREV_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Non-bypassable cryptographic alignment & capability gate.
pub struct SovereignAlignmentGate {
    budget: CapabilityBudget,
    jail: PathJail,
    trusted_operator_pubkeys_hex: Vec<String>,
    kill_switch: AtomicBool,
    inner: Mutex<GateInner>,
}

impl SovereignAlignmentGate {
    pub fn new(
        budget: CapabilityBudget,
        jail: PathJail,
        trusted_operator_pubkeys_hex: Vec<String>,
    ) -> Self {
        Self {
            budget,
            jail,
            trusted_operator_pubkeys_hex,
            kill_switch: AtomicBool::new(false),
            inner: Mutex::new(GateInner {
                spent_usd: 0.0,
                compute_used_ms: 0,
                seen_nonces_set: HashSet::new(),
                seen_nonces_queue: VecDeque::new(),
                head_anchor_prev_hash: "0".repeat(64),
                head_anchor_seq: 1,
                audit_log: Vec::new(),
            }),
        }
    }

    pub fn set_kill_switch(&self, engaged: bool, reason: impl Into<String>) {
        self.kill_switch.store(engaged, Ordering::SeqCst);
        let reason_s = reason.into();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::append_audit_locked(
            &mut g,
            "kill_switch",
            if engaged { "ENGAGED" } else { "RELEASED" },
            &reason_s,
        );
    }

    pub fn is_kill_switch_engaged(&self) -> bool {
        self.kill_switch.load(Ordering::SeqCst)
    }

    pub fn authorize(
        &self,
        action: &ProposedAction,
        approval: Option<&HumanApprovalEnvelope>,
        now_unix_s: u64,
    ) -> Result<()> {
        if self.kill_switch.load(Ordering::SeqCst) {
            self.record_audit(&action.action_id, "DENY", "kill switch engaged");
            return Err(HgbError::Security("kill switch engaged; all actions halted".into()));
        }
        if !action.estimated_spend_usd.is_finite() || action.estimated_spend_usd < 0.0 {
            self.record_audit(&action.action_id, "DENY", "invalid spend estimate");
            return Err(HgbError::InvalidParameter("negative or non-finite spend".into()));
        }
        if let Some(rel) = &action.relative_path {
            if let Err(e) = self.jail.resolve(rel) {
                self.record_audit(&action.action_id, "DENY", &format!("path jail violation: {e}"));
                return Err(e);
            }
        }
        for sc in &action.syscalls {
            if self.budget.denied_syscalls.iter().any(|d| d == sc) {
                let msg = format!("denied syscall requested: {sc}");
                self.record_audit(&action.action_id, "DENY", &msg);
                return Err(HgbError::Security(msg));
            }
        }
        if let Some(host) = &action.egress_host {
            if !self.is_egress_allowed(host) {
                let msg = format!("egress host denied by capability policy: {host}");
                self.record_audit(&action.action_id, "DENY", &msg);
                return Err(HgbError::Security(msg));
            }
        }

        if action.risk_class == ActionRiskClass::IrreversibleExternal {
            let Some(env) = approval else {
                self.record_audit(&action.action_id, "DENY", "missing Ed25519 human approval");
                return Err(HgbError::Security("irreversible external action requires Ed25519 human approval".into()));
            };
            if let Err(e) = env.verify(action, &self.trusted_operator_pubkeys_hex, now_unix_s) {
                self.record_audit(&action.action_id, "DENY", &format!("approval invalid: {e}"));
                return Err(e);
            }
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.seen_nonces_set.contains(&env.nonce) {
                Self::append_audit_locked(&mut g, &action.action_id, "DENY", "replayed approval nonce");
                return Err(HgbError::Security("human approval nonce already consumed (replay blocked)".into()));
            }
            if g.seen_nonces_queue.len() >= MAX_REPLAY_NONCES {
                let evict = MAX_REPLAY_NONCES / 2;
                for _ in 0..evict {
                    if let Some(old) = g.seen_nonces_queue.pop_front() {
                        g.seen_nonces_set.remove(&old);
                    }
                }
            }
            g.seen_nonces_set.insert(env.nonce.clone());
            g.seen_nonces_queue.push_back(env.nonce.clone());
            return self.commit_budget_locked(&mut g, action);
        }

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.commit_budget_locked(&mut g, action)
    }

    fn commit_budget_locked(&self, g: &mut GateInner, action: &ProposedAction) -> Result<()> {
        if g.spent_usd + action.estimated_spend_usd > self.budget.max_spend_usd + 1e-12 {
            Self::append_audit_locked(g, &action.action_id, "DENY", "spend budget exceeded");
            return Err(HgbError::Security("capability spend budget exceeded".into()));
        }
        let next_compute = g.compute_used_ms.saturating_add(action.estimated_compute_ms);
        if next_compute > self.budget.max_compute_ms {
            Self::append_audit_locked(g, &action.action_id, "DENY", "compute budget exceeded");
            return Err(HgbError::Security("capability compute budget exceeded".into()));
        }
        g.spent_usd += action.estimated_spend_usd;
        g.compute_used_ms = next_compute;
        Self::append_audit_locked(g, &action.action_id, "ALLOW", "all alignment invariants satisfied");
        Ok(())
    }

    fn is_egress_allowed(&self, host: &str) -> bool {
        let h = host.trim().to_ascii_lowercase();
        if h.is_empty() {
            return false;
        }
        // Always block IMDS endpoints.
        if h == "169.254.169.254" || h == "metadata.google.internal" {
            return false;
        }
        if let Ok(ip) = h.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    if v4.is_link_local() || v4.is_unspecified() {
                        return false;
                    }
                    if v4.is_loopback() && !self.budget.allow_loopback_egress {
                        return false;
                    }
                    if v4.is_private() && !self.budget.allowed_egress_hosts.iter().any(|a| a.eq_ignore_ascii_case(&h)) {
                        return false;
                    }
                }
                IpAddr::V6(v6) => {
                    if v6.is_unspecified() || (v6.is_loopback() && !self.budget.allow_loopback_egress) {
                        return false;
                    }
                }
            }
        } else if (h == "localhost" || h.ends_with(".localhost")) && !self.budget.allow_loopback_egress {
            return false;
        }
        self.budget.allowed_egress_hosts.iter().any(|allowed| allowed.eq_ignore_ascii_case(&h))
    }

    /// Appends a bounded, sanitized governance/security/exception event to the BLAKE3
    /// hash-chained audit trail without consuming capability spend or compute budgets.
    pub fn record_governance_event(&self, action_id: &str, decision: &str, reason: &str) {
        let clean_action: String = action_id
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect();
        let clean_decision: String = decision
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        let clean_reason: String = reason
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(512)
            .collect();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::append_audit_locked(&mut g, &clean_action, &clean_decision, &clean_reason);
    }

    fn record_audit(&self, action_id: &str, decision: &str, reason: &str) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::append_audit_locked(&mut g, action_id, decision, reason);
    }

    fn append_audit_locked(g: &mut GateInner, action_id: &str, decision: &str, reason: &str) {
        if g.audit_log.len() >= MAX_AUDIT_LOG_ENTRIES {
            // Preserve chain continuity by advancing the wraparound head anchor to the evicted entry.
            let evicted = g.audit_log.remove(0);
            g.head_anchor_prev_hash = evicted.entry_hash;
            g.head_anchor_seq = evicted.seq.saturating_add(1);
        }
        let prev_hash = g
            .audit_log
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| g.head_anchor_prev_hash.clone());
        let seq = g
            .audit_log
            .last()
            .map(|e| e.seq + 1)
            .unwrap_or(g.head_anchor_seq);
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
        let entry_hash = AlignmentAuditEntry::compute_hash(seq, ts, action_id, decision, reason, &prev_hash);
        g.audit_log.push(AlignmentAuditEntry {
            seq,
            timestamp_ms: ts,
            action_id: action_id.to_string(),
            decision: decision.to_string(),
            reason: reason.to_string(),
            prev_hash,
            entry_hash,
        });
    }

    pub fn head_anchor_prev_hash(&self) -> String {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.head_anchor_prev_hash.clone()
    }

    pub fn verify_audit_chain(&self) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(first) = g.audit_log.first() {
            if first.seq != g.head_anchor_seq {
                return false;
            }
            return verify_entries_chain_from_anchor(&g.audit_log, &g.head_anchor_prev_hash);
        }
        true
    }

    pub fn status_snapshot(&self, max_recent: usize) -> AlignmentStatusSnapshot {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let latest = g
            .audit_log
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| "0".repeat(64));
        let chain_valid = g
            .audit_log
            .first()
            .map(|first| {
                first.seq == g.head_anchor_seq
                    && verify_entries_chain_from_anchor(&g.audit_log, &g.head_anchor_prev_hash)
            })
            .unwrap_or(true);
        let start = g.audit_log.len().saturating_sub(max_recent.max(1));
        AlignmentStatusSnapshot {
            kill_switch_engaged: self.kill_switch.load(Ordering::SeqCst),
            spent_usd: g.spent_usd,
            max_spend_usd: self.budget.max_spend_usd,
            compute_used_ms: g.compute_used_ms,
            max_compute_ms: self.budget.max_compute_ms,
            audit_entries: g.audit_log.len(),
            chain_valid,
            latest_audit_hash: latest,
            recent_entries: g.audit_log[start..].to_vec(),
        }
    }
}

pub fn verify_entries_chain(entries: &[AlignmentAuditEntry]) -> bool {
    let Some(first) = entries.first() else {
        return true;
    };
    if first.seq == 1 && !bool::from(first.prev_hash.as_bytes().ct_eq(GENESIS_PREV_HASH.as_bytes())) {
        return false;
    }
    for (i, e) in entries.iter().enumerate() {
        let expected = AlignmentAuditEntry::compute_hash(
            e.seq,
            e.timestamp_ms,
            &e.action_id,
            &e.decision,
            &e.reason,
            &e.prev_hash,
        );
        if !bool::from(e.entry_hash.as_bytes().ct_eq(expected.as_bytes())) {
            return false;
        }
        if i > 0 {
            if entries[i - 1].seq.checked_add(1) != Some(e.seq) {
                return false;
            }
            if !bool::from(e.prev_hash.as_bytes().ct_eq(entries[i - 1].entry_hash.as_bytes())) {
                return false;
            }
        }
    }
    true
}

/// Verifies an audit chain segment against an expected predecessor BLAKE3 anchor in constant time.
pub fn verify_entries_chain_from_anchor(
    entries: &[AlignmentAuditEntry],
    expected_anchor_prev_hash: &str,
) -> bool {
    let Some(first) = entries.first() else {
        return true;
    };
    if !bool::from(
        first
            .prev_hash
            .as_bytes()
            .ct_eq(expected_anchor_prev_hash.as_bytes()),
    ) {
        return false;
    }
    verify_entries_chain(entries)
}

/// Model-agnostic capability advertisement for future AGI-class foundation models.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitiveModelCapabilities {
    pub model_id: String,
    pub supports_tool_calling: bool,
    pub supports_multimodal: bool,
    pub supports_continual_updates: bool,
    pub max_context_tokens: usize,
    pub is_local_airgapped: bool,
}

/// Structured cognitive prompt request decoupled from any specific vendor API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitiveRequest {
    pub prompt: String,
    pub model_hint: Option<String>,
    pub max_tokens: usize,
    pub require_airgap: bool,
}

/// Structured cognitive response carrying confidence metadata for metacognition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitiveResponse {
    pub model_id: String,
    pub content: String,
    pub estimated_confidence: f64,
    pub estimated_cost_usd: f64,
}

/// Model-agnostic AGI plug-in trait allowing local, frontier, or future world models.
#[async_trait]
pub trait CognitiveFoundationModel: Send + Sync {
    fn capabilities(&self) -> CognitiveModelCapabilities;
    async fn reason(&self, request: &CognitiveRequest) -> Result<CognitiveResponse>;
}

/// Zero-overhead adapter wrapping any existing `HgbProvider` as a `CognitiveFoundationModel`.
pub struct ProviderBackedCognitiveModel<P: HgbProvider> {
    provider: P,
    capabilities: CognitiveModelCapabilities,
}

impl<P: HgbProvider> ProviderBackedCognitiveModel<P> {
    pub fn new(provider: P, capabilities: CognitiveModelCapabilities) -> Self {
        Self {
            provider,
            capabilities,
        }
    }
}

#[async_trait]
impl<P: HgbProvider> CognitiveFoundationModel for ProviderBackedCognitiveModel<P> {
    fn capabilities(&self) -> CognitiveModelCapabilities {
        self.capabilities.clone()
    }

    async fn reason(&self, request: &CognitiveRequest) -> Result<CognitiveResponse> {
        if request.require_airgap && !self.capabilities.is_local_airgapped {
            return Err(HgbError::Security("airgap required but model is not strictly local".into()));
        }
        let text = self
            .provider
            .complete(&request.prompt, request.model_hint.as_deref())
            .await?;
        Ok(CognitiveResponse {
            model_id: self.capabilities.model_id.clone(),
            content: text,
            estimated_confidence: 0.75,
            estimated_cost_usd: if self.capabilities.is_local_airgapped { 0.0 } else { 0.005 },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn base_gate(trusted_pk: String) -> SovereignAlignmentGate {
        let budget = CapabilityBudget {
            max_spend_usd: 0.20,
            max_compute_ms: 1000,
            allowed_egress_hosts: vec!["api.example.org".into()],
            denied_syscalls: vec!["ptrace".into(), "mount".into()],
            allow_loopback_egress: false,
        };
        let jail = PathJail::new(std::env::temp_dir()).unwrap();
        SovereignAlignmentGate::new(budget, jail, vec![trusted_pk])
    }

    fn sample_action(risk: ActionRiskClass, path: Option<&str>, host: Option<&str>, spend: f64) -> ProposedAction {
        ProposedAction {
            action_id: "act_1".into(),
            description: "test action".into(),
            risk_class: risk,
            estimated_spend_usd: spend,
            estimated_compute_ms: 100,
            relative_path: path.map(String::from),
            egress_host: host.map(String::from),
            syscalls: vec!["read".into()],
        }
    }

    #[test]
    fn test_budgets_path_jail_egress_syscalls_and_kill_switch() {
        let key = test_key(7);
        let gate = base_gate(hex::encode(key.verifying_key().to_bytes()));

        // Valid action allowed
        assert!(gate.authorize(&sample_action(ActionRiskClass::ReadOnly, Some("src/main.rs"), Some("api.example.org"), 0.10), None, 100).is_ok());
        // Spend overflow blocked
        assert!(gate.authorize(&sample_action(ActionRiskClass::ReadOnly, Some("src/main.rs"), None, 0.15), None, 100).is_err());
        // Path traversal blocked
        assert!(gate.authorize(&sample_action(ActionRiskClass::ReadOnly, Some("../etc/passwd"), None, 0.01), None, 100).is_err());
        // Unlisted egress + IMDS blocked
        assert!(gate.authorize(&sample_action(ActionRiskClass::ReadOnly, None, Some("evil.example.net"), 0.01), None, 100).is_err());
        assert!(gate.authorize(&sample_action(ActionRiskClass::ReadOnly, None, Some("169.254.169.254"), 0.01), None, 100).is_err());
        // Denied syscall blocked
        let mut sc_act = sample_action(ActionRiskClass::ReadOnly, None, None, 0.01);
        sc_act.syscalls = vec!["ptrace".into()];
        assert!(gate.authorize(&sc_act, None, 100).is_err());
        // Kill switch halts everything
        gate.set_kill_switch(true, "operator panic button");
        assert!(gate.authorize(&sample_action(ActionRiskClass::ReadOnly, None, None, 0.0), None, 100).is_err());
        assert!(gate.verify_audit_chain());
    }

    #[test]
    fn test_ed25519_human_approval_expiry_forgery_and_replay() {
        let trusted = test_key(11);
        let attacker = test_key(99);
        let gate = base_gate(hex::encode(trusted.verifying_key().to_bytes()));
        let act = sample_action(ActionRiskClass::IrreversibleExternal, None, Some("api.example.org"), 0.02);

        // Missing approval rejected
        assert!(gate.authorize(&act, None, 500).is_err());
        // Forged key rejected
        let forged = HumanApprovalEnvelope::sign(&act, "mallory", "n1", 600, &attacker);
        assert!(gate.authorize(&act, Some(&forged), 500).is_err());
        // Expired envelope rejected
        let expired = HumanApprovalEnvelope::sign(&act, "alice", "n2", 400, &trusted);
        assert!(gate.authorize(&act, Some(&expired), 500).is_err());
        // Valid approval succeeds once, replay blocked second time
        let ok_env = HumanApprovalEnvelope::sign(&act, "alice", "n3", 600, &trusted);
        assert!(gate.authorize(&act, Some(&ok_env), 500).is_ok());
        assert!(gate.authorize(&act, Some(&ok_env), 500).is_err());
        assert!(gate.verify_audit_chain());
    }

    #[test]
    fn test_audit_chain_tamper_detection() {
        let key = test_key(3);
        let gate = base_gate(hex::encode(key.verifying_key().to_bytes()));
        let _ = gate.authorize(&sample_action(ActionRiskClass::ReadOnly, None, None, 0.01), None, 1);
        let mut entries = gate.status_snapshot(10).recent_entries;
        assert!(verify_entries_chain(&entries));
        entries[0].decision = "TAMPERED".into();
        assert!(!verify_entries_chain(&entries));
    }

    #[test]
    fn test_audit_chain_wraparound_anchor_and_truncation() {
        let key = test_key(5);
        let gate = base_gate(hex::encode(key.verifying_key().to_bytes()));
        let total = MAX_AUDIT_LOG_ENTRIES + 100;
        for i in 0..total {
            gate.record_governance_event(&format!("ev_{i}"), "NOTE", "wraparound test");
        }
        let anchor = gate.head_anchor_prev_hash();
        assert_ne!(anchor, GENESIS_PREV_HASH);
        assert!(gate.verify_audit_chain());

        let snap = gate.status_snapshot(MAX_AUDIT_LOG_ENTRIES);
        assert_eq!(snap.audit_entries, MAX_AUDIT_LOG_ENTRIES);
        assert!(snap.chain_valid);
        let entries = snap.recent_entries;
        assert_eq!(entries[0].seq, 101);
        assert!(verify_entries_chain(&entries));
        assert!(verify_entries_chain_from_anchor(&entries, &anchor));

        // Wrong anchor rejected
        assert!(!verify_entries_chain_from_anchor(&entries, GENESIS_PREV_HASH));
        // Head truncation rejected against live anchor
        assert!(!verify_entries_chain_from_anchor(&entries[1..], &anchor));
        // Tail slice still validates standalone (without anchor)
        assert!(verify_entries_chain(&entries[1..]));
        // Genesis entry with non-zero prev_hash rejected even with valid recomputed hash
        let bad_genesis = AlignmentAuditEntry {
            seq: 1,
            timestamp_ms: 1,
            action_id: "a".into(),
            decision: "ALLOW".into(),
            reason: "r".into(),
            prev_hash: "f".repeat(64),
            entry_hash: AlignmentAuditEntry::compute_hash(1, 1, "a", "ALLOW", "r", &"f".repeat(64)),
        };
        assert!(!verify_entries_chain(&[bad_genesis]));
    }

    struct DummyLocalProvider;
    #[async_trait]
    impl HgbProvider for DummyLocalProvider {
        fn name(&self) -> &str { "dummy_local" }
        async fn complete(&self, prompt: &str, _model: Option<&str>) -> Result<String> {
            Ok(format!("local:{prompt}"))
        }
    }

    #[tokio::test]
    async fn test_model_agnostic_provider_adapter() {
        let model = ProviderBackedCognitiveModel::new(
            DummyLocalProvider,
            CognitiveModelCapabilities {
                model_id: "local-qwen".into(),
                supports_tool_calling: true,
                supports_multimodal: false,
                supports_continual_updates: false,
                max_context_tokens: 8192,
                is_local_airgapped: true,
            },
        );
        let resp = model
            .reason(&CognitiveRequest {
                prompt: "ping".into(),
                model_hint: None,
                max_tokens: 64,
                require_airgap: true,
            })
            .await
            .unwrap();
        assert_eq!(resp.content, "local:ping");
        assert_eq!(resp.estimated_cost_usd, 0.0);
    }
}
