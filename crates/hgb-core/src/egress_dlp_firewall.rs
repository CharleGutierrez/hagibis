//! # Egress DLP Firewall & Zeroizing Session Vault
//!
//! Scans outbound text and bounded workspace files for credentials, private keys,
//! tokens, database connection secrets, high-entropy secret assignments, and
//! optional PII (email, phone, SSN). Matched values are deterministically replaced
//! with session-scoped placeholders (`<HGB_REDACTED_<KIND>_01>`) and stored ONLY
//! inside `zeroize::Zeroizing<String>` entries in `DlpSessionVault`.
//!
//! ## Security Invariants
//! - Raw secret values are **never** stored in `DlpFindingMetadata`, error messages,
//!   `audit_summary`, or `SovereignAlignmentGate` audit entries.
//! - `Debug` on `DlpSessionVault` never prints secret contents.
//! - Secret restoration via `restore_authorized` fails closed unless `authorized == true`.
//! - Overlapping spans resolve deterministically (non-PII secrets before PII,
//!   longest span, earliest start, rule priority) with zero double-replacement.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use hgb_wasm_kernel::calculate_shannon_entropy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{HgbError, Result};
use crate::sovereign_alignment_gate::SovereignAlignmentGate;

/// Classification of sensitive data detected by [`EgressDlpFirewall`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DlpRuleKind {
    AwsAccessKey,
    GcpApiKey,
    GitHubToken,
    OpenAiKey,
    AnthropicKey,
    StripeKey,
    SlackToken,
    PemPrivateKey,
    JwtToken,
    DbConnectionSecret,
    HighEntropySecret,
    EmailPii,
    PhonePii,
    SsnPii,
}

impl DlpRuleKind {
    /// Canonical uppercase label used inside placeholders and audit summaries.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AwsAccessKey => "AWS_ACCESS_KEY",
            Self::GcpApiKey => "GCP_API_KEY",
            Self::GitHubToken => "GITHUB_TOKEN",
            Self::OpenAiKey => "OPENAI_KEY",
            Self::AnthropicKey => "ANTHROPIC_KEY",
            Self::StripeKey => "STRIPE_KEY",
            Self::SlackToken => "SLACK_TOKEN",
            Self::PemPrivateKey => "PEM_PRIVATE_KEY",
            Self::JwtToken => "JWT_TOKEN",
            Self::DbConnectionSecret => "DB_CONNECTION_SECRET",
            Self::HighEntropySecret => "HIGH_ENTROPY_SECRET",
            Self::EmailPii => "EMAIL_PII",
            Self::PhonePii => "PHONE_PII",
            Self::SsnPii => "SSN_PII",
        }
    }

    /// Stable rule identifier for audit and policy correlation.
    pub fn rule_id(&self) -> &'static str {
        match self {
            Self::AwsAccessKey => "DLP-001",
            Self::GcpApiKey => "DLP-002",
            Self::GitHubToken => "DLP-003",
            Self::OpenAiKey => "DLP-004",
            Self::AnthropicKey => "DLP-005",
            Self::StripeKey => "DLP-006",
            Self::SlackToken => "DLP-007",
            Self::PemPrivateKey => "DLP-008",
            Self::JwtToken => "DLP-009",
            Self::DbConnectionSecret => "DLP-010",
            Self::HighEntropySecret => "DLP-011",
            Self::EmailPii => "DLP-012",
            Self::PhonePii => "DLP-013",
            Self::SsnPii => "DLP-014",
        }
    }

    fn is_pii(&self) -> bool {
        matches!(self, Self::EmailPii | Self::PhonePii | Self::SsnPii)
    }
}

/// Configuration controlling DLP scanning sensitivity and bounds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlpConfig {
    /// Enable optional PII scanning (email, phone, SSN). Defaults to `false`.
    pub scan_pii: bool,
    /// Minimum Shannon entropy (bits/byte) required for `HighEntropySecret` matches.
    pub min_entropy_bits: f64,
    /// Maximum byte size accepted for scanning. Defaults to 4 MiB.
    pub max_input_bytes: usize,
}

impl Default for DlpConfig {
    fn default() -> Self {
        Self {
            scan_pii: false,
            min_entropy_bits: 4.0,
            max_input_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Secret-free metadata describing a single redacted finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlpFindingMetadata {
    pub rule_id: String,
    pub kind: DlpRuleKind,
    pub placeholder: String,
    pub span_start: usize,
    pub span_end: usize,
    /// First 12 lowercase hex characters of the BLAKE3 digest of the matched value.
    pub value_blake3_prefix: String,
}

/// Outcome of scanning and redacting text through [`EgressDlpFirewall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlpRedactionResult {
    pub redacted_text: String,
    pub findings: Vec<DlpFindingMetadata>,
    /// Secret-free summary containing only rule counts and total redactions.
    pub audit_summary: String,
    pub redacted_count: usize,
}

/// Session-scoped vault mapping secret digests to placeholders and placeholders
/// to automatically zeroized secret strings.
pub struct DlpSessionVault {
    session_hash_key: [u8; 32],
    secret_hash_to_placeholder: HashMap<(DlpRuleKind, [u8; 32]), String>,
    placeholder_to_secret: HashMap<String, Zeroizing<String>>,
    kind_counters: BTreeMap<DlpRuleKind, usize>,
}

impl Default for DlpSessionVault {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for DlpSessionVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DlpSessionVault")
            .field("entry_count", &self.placeholder_to_secret.len())
            .finish()
    }
}

impl DlpSessionVault {
    /// Create an empty session vault with a fresh random keyed-hash salt.
    pub fn new() -> Self {
        let mut session_hash_key = [0u8; 32];
        session_hash_key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        session_hash_key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        Self {
            session_hash_key,
            secret_hash_to_placeholder: HashMap::new(),
            placeholder_to_secret: HashMap::new(),
            kind_counters: BTreeMap::new(),
        }
    }

    /// Number of unique sensitive values tracked in this session.
    pub fn len(&self) -> usize {
        self.placeholder_to_secret.len()
    }

    /// Returns `true` if no sensitive values are currently vaulted.
    pub fn is_empty(&self) -> bool {
        self.placeholder_to_secret.is_empty()
    }

    /// Return the deterministic session placeholder for `(kind, secret)`,
    /// inserting a zeroized copy if this exact value has not yet been seen.
    pub fn get_or_insert(&mut self, kind: DlpRuleKind, secret: &str) -> (String, String) {
        let keyed = blake3::keyed_hash(&self.session_hash_key, secret.as_bytes());
        let hash_bytes = *keyed.as_bytes();
        let prefix = keyed.to_hex()[..12].to_string();

        if let Some(existing) = self.secret_hash_to_placeholder.get(&(kind, hash_bytes)) {
            return (existing.clone(), prefix);
        }

        let counter = self.kind_counters.entry(kind).or_insert(0);
        *counter += 1;
        let placeholder = format!("<HGB_REDACTED_{}_{:02}>", kind.as_str(), *counter);

        self.secret_hash_to_placeholder
            .insert((kind, hash_bytes), placeholder.clone());
        self.placeholder_to_secret
            .insert(placeholder.clone(), Zeroizing::new(secret.to_string()));

        (placeholder, prefix)
    }

    /// Look up the secret associated with a placeholder (caller must enforce authorization).
    pub fn get_secret(&self, placeholder: &str) -> Option<&str> {
        self.placeholder_to_secret
            .get(placeholder)
            .map(|z| z.as_str())
    }
}

struct CompiledRule {
    kind: DlpRuleKind,
    regex: Regex,
    capture_group: usize,
    priority: usize,
    check_entropy: bool,
}

#[derive(Debug, Clone)]
struct CandidateMatch {
    kind: DlpRuleKind,
    span_start: usize,
    span_end: usize,
    priority: usize,
}

/// Outbound Data Loss Prevention firewall with deterministic redaction and
/// authorized session restoration.
pub struct EgressDlpFirewall {
    config: DlpConfig,
    vault: DlpSessionVault,
    secret_rules: Vec<CompiledRule>,
    pii_rules: Vec<CompiledRule>,
    init_failed: bool,
}

impl Default for EgressDlpFirewall {
    fn default() -> Self {
        Self::new(DlpConfig::default())
    }
}

impl fmt::Debug for EgressDlpFirewall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressDlpFirewall")
            .field("config", &self.config)
            .field("vault", &self.vault)
            .finish()
    }
}

impl EgressDlpFirewall {
    /// Construct a new firewall with the given configuration.
    pub fn new(config: DlpConfig) -> Self {
        let secret_specs: &[(DlpRuleKind, &str, usize, bool)] = &[
            (
                DlpRuleKind::PemPrivateKey,
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|[A-Za-z0-9+/=\s]{16,})",
                0,
                false,
            ),
            (
                DlpRuleKind::AnthropicKey,
                r"\bsk-ant-[A-Za-z0-9_-]{20,}\b",
                0,
                false,
            ),
            (
                DlpRuleKind::OpenAiKey,
                r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b",
                0,
                false,
            ),
            (
                DlpRuleKind::AwsAccessKey,
                r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
                0,
                false,
            ),
            (
                DlpRuleKind::GcpApiKey,
                r"\bAIza[0-9A-Za-z_-]{35}\b",
                0,
                false,
            ),
            (
                DlpRuleKind::GitHubToken,
                r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b",
                0,
                false,
            ),
            (
                DlpRuleKind::StripeKey,
                r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
                0,
                false,
            ),
            (
                DlpRuleKind::SlackToken,
                r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
                0,
                false,
            ),
            (
                DlpRuleKind::JwtToken,
                r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
                0,
                false,
            ),
            (
                DlpRuleKind::DbConnectionSecret,
                r"(?i)\b(?:postgres|postgresql|mysql|mongodb|redis|rediss|amqp|amqps|sqlserver)(?:\+srv)?://[^:\s]+:([^@\s]+)@",
                1,
                false,
            ),
            (
                DlpRuleKind::DbConnectionSecret,
                r"(?i)[?&](?:password|passwd|pwd)=([^&\s]+)",
                1,
                false,
            ),
            (
                DlpRuleKind::HighEntropySecret,
                r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{20,})",
                1,
                false,
            ),
            (
                DlpRuleKind::HighEntropySecret,
                r#"(?i)(?:^|[^A-Za-z0-9])(?:[A-Za-z0-9]*_)?(?:api_key|secret|token|password|passwd)\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{24,})["']?"#,
                1,
                true,
            ),
        ];

        let pii_specs: &[(DlpRuleKind, &str, usize, bool)] = &[
            (
                DlpRuleKind::EmailPii,
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                0,
                false,
            ),
            (DlpRuleKind::SsnPii, r"\b\d{3}-\d{2}-\d{4}\b", 0, false),
            (
                DlpRuleKind::PhonePii,
                r"(?:^|[^\w+])((?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4})\b",
                1,
                false,
            ),
        ];

        let mut init_failed = false;
        let mut secret_rules = Vec::with_capacity(secret_specs.len());
        for (priority, &(kind, pattern, capture_group, check_entropy)) in
            secret_specs.iter().enumerate()
        {
            match Regex::new(pattern) {
                Ok(regex) => secret_rules.push(CompiledRule {
                    kind,
                    regex,
                    capture_group,
                    priority,
                    check_entropy,
                }),
                Err(_) => init_failed = true,
            }
        }

        let mut pii_rules = Vec::with_capacity(pii_specs.len());
        for (offset, &(kind, pattern, capture_group, check_entropy)) in
            pii_specs.iter().enumerate()
        {
            match Regex::new(pattern) {
                Ok(regex) => pii_rules.push(CompiledRule {
                    kind,
                    regex,
                    capture_group,
                    priority: secret_specs.len() + offset,
                    check_entropy,
                }),
                Err(_) => init_failed = true,
            }
        }

        Self {
            config,
            vault: DlpSessionVault::new(),
            secret_rules,
            pii_rules,
            init_failed,
        }
    }

    /// Borrow the active configuration.
    pub fn config(&self) -> &DlpConfig {
        &self.config
    }

    /// Borrow the active session vault.
    pub fn vault(&self) -> &DlpSessionVault {
        &self.vault
    }

    /// Scan `text` for sensitive values and replace them with deterministic
    /// session placeholders. Oversized payloads fail closed.
    pub fn scan_and_redact(&mut self, text: &str) -> DlpRedactionResult {
        if self.init_failed {
            return DlpRedactionResult {
                redacted_text: "<HGB_REDACTED_DLP_INIT_ERROR>".to_string(),
                findings: Vec::new(),
                audit_summary: "dlp: fail-closed due to rule compilation error".to_string(),
                redacted_count: 1,
            };
        }
        if text.len() > self.config.max_input_bytes {
            let summary = format!(
                "dlp: blocked oversized payload ({} bytes > max {} bytes)",
                text.len(),
                self.config.max_input_bytes
            );
            return DlpRedactionResult {
                redacted_text: "<HGB_REDACTED_OVERSIZED_PAYLOAD>".to_string(),
                findings: Vec::new(),
                audit_summary: summary,
                redacted_count: 1,
            };
        }

        let mut candidates = Vec::new();
        self.collect_matches(&self.secret_rules, text, &mut candidates);
        if self.config.scan_pii {
            self.collect_matches(&self.pii_rules, text, &mut candidates);
        }

        // Resolve overlaps deterministically:
        // 1. Non-PII secret rules always beat PII heuristics
        // 2. Longer span wins (e.g., PEM block beats embedded token, Anthropic beats OpenAI prefix)
        // 3. Earlier start offset wins
        // 4. Higher rule priority (smaller index) breaks exact ties
        candidates.sort_by(|a, b| {
            a.kind
                .is_pii()
                .cmp(&b.kind.is_pii())
                .then_with(|| {
                    let len_a = a.span_end.saturating_sub(a.span_start);
                    let len_b = b.span_end.saturating_sub(b.span_start);
                    len_b.cmp(&len_a)
                })
                .then_with(|| a.span_start.cmp(&b.span_start))
                .then_with(|| a.priority.cmp(&b.priority))
        });

        let mut accepted: Vec<CandidateMatch> = Vec::new();
        for cand in candidates {
            let overlaps = accepted
                .iter()
                .any(|existing| cand.span_start < existing.span_end && cand.span_end > existing.span_start);
            if !overlaps {
                accepted.push(cand);
            }
        }

        // Sort accepted non-overlapping spans left-to-right for safe splicing.
        accepted.sort_by_key(|m| m.span_start);

        let mut redacted_text = String::with_capacity(text.len());
        let mut findings = Vec::with_capacity(accepted.len());
        let mut rule_counts: BTreeMap<DlpRuleKind, usize> = BTreeMap::new();
        let mut cursor = 0usize;

        for m in accepted {
            if let (Some(prefix_slice), Some(secret_slice)) =
                (text.get(cursor..m.span_start), text.get(m.span_start..m.span_end))
            {
                redacted_text.push_str(prefix_slice);
                let (placeholder, value_blake3_prefix) =
                    self.vault.get_or_insert(m.kind, secret_slice);
                redacted_text.push_str(&placeholder);
                *rule_counts.entry(m.kind).or_insert(0) += 1;
                findings.push(DlpFindingMetadata {
                    rule_id: m.kind.rule_id().to_string(),
                    kind: m.kind,
                    placeholder,
                    span_start: m.span_start,
                    span_end: m.span_end,
                    value_blake3_prefix,
                });
                cursor = m.span_end;
            }
        }

        if let Some(tail) = text.get(cursor..) {
            redacted_text.push_str(tail);
        }

        let redacted_count = findings.len();
        let audit_summary = build_audit_summary(&rule_counts, redacted_count);

        DlpRedactionResult {
            redacted_text,
            findings,
            audit_summary,
            redacted_count,
        }
    }

    fn collect_matches(
        &self,
        rules: &[CompiledRule],
        text: &str,
        out: &mut Vec<CandidateMatch>,
    ) {
        for rule in rules {
            for caps in rule.regex.captures_iter(text) {
                let Some(matched) = caps.get(rule.capture_group) else {
                    continue;
                };
                let value = matched.as_str();
                if value.is_empty() || value.starts_with("<HGB_REDACTED_") {
                    continue;
                }
                if rule.check_entropy {
                    let entropy = f64::from(calculate_shannon_entropy(value.as_bytes()));
                    if entropy < self.config.min_entropy_bits {
                        continue;
                    }
                }
                out.push(CandidateMatch {
                    kind: rule.kind,
                    span_start: matched.start(),
                    span_end: matched.end(),
                    priority: rule.priority,
                });
            }
        }
    }

    /// Restore known session placeholders back to original secrets when explicitly
    /// authorized. Fails closed with `HgbError::Security` when `authorized == false`.
    pub fn restore_authorized(&self, text: &str, authorized: bool) -> Result<String> {
        if !authorized {
            return Err(HgbError::Security(
                "DLP secret restoration denied: caller is not authorized".to_string(),
            ));
        }

        if self.vault.is_empty() || !text.contains("<HGB_REDACTED_") {
            return Ok(text.to_string());
        }

        // Single-pass scan over `<HGB_REDACTED_...>` tokens so restored values
        // cannot trigger recursive placeholder expansion.
        let mut out = String::with_capacity(text.len());
        let mut remaining = text;
        while let Some(start) = remaining.find("<HGB_REDACTED_") {
            out.push_str(&remaining[..start]);
            let after_start = &remaining[start..];
            if let Some(end_rel) = after_start.find('>') {
                let token = &after_start[..=end_rel];
                if let Some(secret) = self.vault.get_secret(token) {
                    out.push_str(secret);
                } else {
                    out.push_str(token);
                }
                remaining = &after_start[end_rel + 1..];
            } else {
                out.push_str(after_start);
                remaining = "";
            }
        }
        out.push_str(remaining);
        Ok(out)
    }

    /// Read a UTF-8 text file bounded by `config.max_input_bytes`, rejecting paths
    /// with NUL bytes, oversized files, and binary NUL content before scanning.
    pub fn scan_file_bounded(&mut self, path: &Path) -> Result<DlpRedactionResult> {
        if path_has_nul(path) {
            return Err(HgbError::Security(
                "DLP file scan rejected path containing NUL byte".to_string(),
            ));
        }

        let meta = fs::symlink_metadata(path).map_err(HgbError::Io)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(HgbError::Security(
                "DLP file scan rejected symlink or non-regular file".to_string(),
            ));
        }
        let limit = self.config.max_input_bytes;
        if meta.len() > limit as u64 {
            return Err(HgbError::Security(format!(
                "DLP file scan rejected oversized file ({} bytes > max {} bytes)",
                meta.len(),
                limit
            )));
        }

        let file = File::open(path).map_err(HgbError::Io)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity((meta.len() as usize).min(limit)));
        file.take((limit as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(HgbError::Io)?;

        if bytes.len() > limit {
            return Err(HgbError::Security(format!(
                "DLP file scan rejected file exceeding max {} bytes during read",
                limit
            )));
        }
        if bytes.contains(&0) {
            return Err(HgbError::Security(
                "DLP file scan rejected file containing NUL byte".to_string(),
            ));
        }

        let raw_bytes = std::mem::take(&mut *bytes);
        let text = Zeroizing::new(String::from_utf8(raw_bytes).map_err(|_| {
            HgbError::InvalidInput("DLP file scan requires valid UTF-8 text".to_string())
        })?);
        Ok(self.scan_and_redact(&text))
    }

    /// Record a secret-free DLP audit summary to [`SovereignAlignmentGate`].
    pub fn audit_to_gate(&self, gate: &SovereignAlignmentGate, result: &DlpRedactionResult) {
        let decision = if result.redacted_count > 0 {
            "REDACTED"
        } else {
            "ALLOW"
        };
        gate.record_governance_event("dlp:egress_redacted", decision, &result.audit_summary);
    }
}

fn build_audit_summary(rule_counts: &BTreeMap<DlpRuleKind, usize>, total: usize) -> String {
    if total == 0 {
        return "dlp: 0 redactions".to_string();
    }
    let parts: Vec<String> = rule_counts
        .iter()
        .map(|(kind, count)| format!("{}={}({})", kind.rule_id(), kind.as_str(), count))
        .collect();
    format!("dlp: {} redaction(s) [{}]", total, parts.join(", "))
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
    use crate::path_jail::PathJail;
    use crate::sovereign_alignment_gate::CapabilityBudget;

    fn assert_secret_never_leaks(secret: &str, result: &DlpRedactionResult) {
        assert!(
            !result.redacted_text.contains(secret),
            "raw secret leaked in redacted_text"
        );
        assert!(
            !result.audit_summary.contains(secret),
            "raw secret leaked in audit_summary"
        );
        let findings_json = serde_json::to_string(&result.findings).expect("serialize findings");
        assert!(
            !findings_json.contains(secret),
            "raw secret leaked in findings metadata"
        );
    }

    #[test]
    fn test_all_major_secret_types_redacted_without_leakage() {
        let aws = format!("AKIA{}", "0123456789ABCDEF");
        let gcp = format!("AIza{}", "AbCdEfGhIjKlMnOpQrStUvWxYz012345678");
        let gh = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2");
        let openai = format!("sk-proj-{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3");
        let anthropic = format!("sk-ant-{}", "api03_a1B2c3D4e5F6g7H8i9J0k1L2");
        let stripe = format!("sk_live_{}", "0123456789abcdefGH");
        let slack = format!("xoxb-{}", "1234567890-abcdefGHIJ");
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestkeydata\n-----END RSA PRIVATE KEY-----";
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let db_pass = "Sup3rS3cretDbPass!";
        let db_url = format!("postgresql://admin:{db_pass}@db.example.internal:5432/app");
        let high_ent = "a9X2kL7mQ4pZ8wR1tY6vN3bC5dF0gH";

        let payload = format!(
            "aws={aws}\ngcp={gcp}\ngh={gh}\nopenai={openai}\nanthropic={anthropic}\nstripe={stripe}\nslack={slack}\n{pem}\njwt={jwt}\ndb={db_url}\napi_key=\"{high_ent}\"\n"
        );

        let mut fw = EgressDlpFirewall::default();
        let res = fw.scan_and_redact(&payload);

        assert!(res.redacted_count >= 11, "expected at least 11 findings, got {}", res.redacted_count);
        for secret in [
            aws.as_str(),
            gcp.as_str(),
            gh.as_str(),
            openai.as_str(),
            anthropic.as_str(),
            stripe.as_str(),
            slack.as_str(),
            pem,
            jwt,
            db_pass,
            high_ent,
        ] {
            assert_secret_never_leaks(secret, &res);
        }

        // Verify rule specificity for Anthropic vs OpenAI
        assert!(res.findings.iter().any(|f| f.kind == DlpRuleKind::AnthropicKey));
        assert!(res.findings.iter().any(|f| f.kind == DlpRuleKind::OpenAiKey));
        assert!(res.findings.iter().any(|f| f.kind == DlpRuleKind::AwsAccessKey));
        assert!(res.findings.iter().any(|f| f.kind == DlpRuleKind::GcpApiKey));
        assert!(res.findings.iter().any(|f| f.kind == DlpRuleKind::GitHubToken));
        assert!(res.findings.iter().any(|f| f.kind == DlpRuleKind::StripeKey));
        assert!(res.findings.iter().any(|f| f.kind == DlpRuleKind::SlackToken));
        assert!(res.findings.iter().any(|f| f.kind == DlpRuleKind::PemPrivateKey));
        assert!(res.findings.iter().any(|f| f.kind == DlpRuleKind::JwtToken));
        assert!(res.findings.iter().any(|f| f.kind == DlpRuleKind::DbConnectionSecret));
        assert!(res.findings.iter().any(|f| f.kind == DlpRuleKind::HighEntropySecret));
        assert!(res.findings.iter().all(|f| f.value_blake3_prefix.len() == 12));

        // DB host remains readable while password is redacted.
        assert!(res.redacted_text.contains("@db.example.internal:5432/app"));
    }

    #[test]
    fn test_placeholder_deduplication_and_authorized_restore() {
        let secret = format!("ghp_{}", "Z9y8X7w6V5u4T3s2R1q0P9o8");
        let input = format!("first={secret} second={secret}");

        let mut fw = EgressDlpFirewall::default();
        let res = fw.scan_and_redact(&input);
        assert_eq!(res.redacted_count, 2);
        assert_eq!(res.findings[0].placeholder, "<HGB_REDACTED_GITHUB_TOKEN_01>");
        assert_eq!(res.findings[1].placeholder, "<HGB_REDACTED_GITHUB_TOKEN_01>");
        assert_eq!(fw.vault().len(), 1);
        assert_secret_never_leaks(&secret, &res);

        // Unauthorized restore is denied.
        assert!(fw.restore_authorized(&res.redacted_text, false).is_err());

        // Authorized restore round-trips accurately.
        let restored = fw
            .restore_authorized(&res.redacted_text, true)
            .expect("authorized restore");
        assert_eq!(restored, input);

        // Vault Debug must never print the secret.
        let dbg = format!("{:?}", fw.vault());
        assert!(!dbg.contains(&secret));
    }

    #[test]
    fn test_pii_toggle_off_vs_on() {
        let email = "alice.dev@example.org";
        let phone = "+1-555-234-5678";
        let ssn = "123-45-6789";
        let text = format!("contact {email} at {phone}, ssn {ssn}");

        let mut fw_off = EgressDlpFirewall::new(DlpConfig {
            scan_pii: false,
            ..DlpConfig::default()
        });
        let res_off = fw_off.scan_and_redact(&text);
        assert_eq!(res_off.redacted_count, 0);
        assert_eq!(res_off.redacted_text, text);

        let mut fw_on = EgressDlpFirewall::new(DlpConfig {
            scan_pii: true,
            ..DlpConfig::default()
        });
        let res_on = fw_on.scan_and_redact(&text);
        assert_eq!(res_on.redacted_count, 3);
        assert_secret_never_leaks(email, &res_on);
        assert_secret_never_leaks(phone, &res_on);
        assert_secret_never_leaks(ssn, &res_on);
    }

    #[test]
    fn test_scan_file_bounded_and_audit_to_gate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("env.txt");
        let aws = format!("AKIA{}", "ABCDEF0123456789");
        fs::write(&file_path, format!("AWS_ACCESS_KEY_ID={aws}\n")).expect("write");

        let mut fw = EgressDlpFirewall::new(DlpConfig {
            max_input_bytes: 128,
            ..DlpConfig::default()
        });
        let res = fw.scan_file_bounded(&file_path).expect("bounded scan");
        assert_eq!(res.redacted_count, 1);
        assert_secret_never_leaks(&aws, &res);

        // Audit records secret-free summary to SovereignAlignmentGate.
        let jail = PathJail::new(dir.path()).expect("jail");
        let gate = SovereignAlignmentGate::new(CapabilityBudget::default(), jail, vec![]);
        fw.audit_to_gate(&gate, &res);
        let snap = gate.status_snapshot(10);
        assert!(snap.chain_valid);
        assert_eq!(snap.recent_entries.len(), 1);
        assert_eq!(snap.recent_entries[0].action_id, "dlp:egress_redacted");
        assert!(!snap.recent_entries[0].reason.contains(&aws));

        // Oversized file rejected.
        let big_path = dir.path().join("big.txt");
        fs::write(&big_path, vec![b'a'; 256]).expect("write big");
        assert!(fw.scan_file_bounded(&big_path).is_err());

        // NUL byte file rejected.
        let nul_path = dir.path().join("bin.dat");
        fs::write(&nul_path, b"abc\0def").expect("write nul");
        assert!(fw.scan_file_bounded(&nul_path).is_err());

        // NUL byte in path rejected.
        assert!(fw.scan_file_bounded(Path::new("bad\0path.txt")).is_err());
    }

    #[test]
    fn test_db_url_beats_email_pii_and_low_entropy_ignored() {
        let mut fw = EgressDlpFirewall::new(DlpConfig {
            scan_pii: true,
            min_entropy_bits: 4.0,
            ..DlpConfig::default()
        });
        let db_pass = "UltraSecretPass987";
        let text = format!(
            "postgres://svc:{db_pass}@db.local/prod\npassword=aaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        );
        let res = fw.scan_and_redact(&text);
        assert_eq!(res.redacted_count, 1);
        assert_eq!(res.findings[0].kind, DlpRuleKind::DbConnectionSecret);
        assert_secret_never_leaks(db_pass, &res);
        assert!(res.redacted_text.contains("@db.local/prod"));
        assert!(res.redacted_text.contains("aaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    }

    #[test]
    fn test_extended_rules_prefixed_env_bearer_amqps_truncated_pem_and_symlink() {
        let mut fw = EgressDlpFirewall::new(DlpConfig::default());
        assert!(!fw.init_failed, "all DLP rules must compile cleanly");

        let env_secret = "9xK2mP7qR4tV8wY1zB6cN3fH5jL0";
        let bearer = "eyAbCdEf1234567890_XyZ-987654321";
        let amqps_pw = "RabbitPass42Secret";
        let text = format!(
            "MY_API_KEY={env_secret}\nAuthorization: Bearer {bearer}\namqps://svc:{amqps_pw}@mq.internal/v\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAv3r9sK2mP7qR4tV8wY1zB6cN3fH5jL0\n"
        );
        let res = fw.scan_and_redact(&text);
        assert_secret_never_leaks(env_secret, &res);
        assert_secret_never_leaks(bearer, &res);
        assert_secret_never_leaks(amqps_pw, &res);
        assert_secret_never_leaks("MIIEowIBAAKCAQEAv3r9sK2mP7qR4tV8wY1zB6cN3fH5jL0", &res);

        // Symlink rejected by scan_file_bounded
        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().expect("tempdir");
            let real_file = dir.path().join("real.txt");
            fs::write(&real_file, "hello").expect("write");
            let link_path = dir.path().join("link.txt");
            std::os::unix::fs::symlink(&real_file, &link_path).expect("symlink");
            assert!(fw.scan_file_bounded(&link_path).is_err());
        }
    }
}
