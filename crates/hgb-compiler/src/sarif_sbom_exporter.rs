//! # SARIF 2.1.0 & CycloneDX 1.5 SBOM Exporter (`sarif_sbom_exporter`)
//!
//! Exports Hagibis formal verification suites, Blood compiler diagnostics /
//! algebraic-effect policy decisions, workspace crate inventories, and WASM
//! plugin attestations into standard machine-readable formats:
//!
//! - **SARIF 2.1.0** (`SarifLog`, `export_contracts_to_sarif`,
//!   `export_blood_check_to_sarif`, `merge_sarif_runs`)
//! - **CycloneDX 1.5** (`CycloneDxBom`, `WasmPluginAttestationInput`,
//!   `export_workspace_sbom`)
//!
//! ## Security & Honesty Invariants
//! - Never fabricates `"PROVEN"` / `FormallyProven`: verification badges come
//!   strictly from [`VerificationLevel::badge`].
//! - Bounded `Cargo.toml` reads (`<= 512 KiB`) using [`read_bounded_bytes`].
//! - Path-Jail workspace containment for member crates (rejects NUL bytes,
//!   absolute paths, `..` traversal, and symlinks escaping `workspace_root`).
//! - Zero `unsafe`, zero `.unwrap()`/`.expect()` in production paths.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path};

use chrono::Utc;
use hgb_wasm_kernel::blood_effects::{BloodEffect, BloodEffectPolicyDecision};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::blood_toolchain::{read_bounded_bytes, BloodCheckResult, BloodDiagnosticSeverity};
use crate::formal_verification::{SecurityKernelVerificationSuite, VerificationLevel};

/// Canonical JSON schema URI for SARIF 2.1.0.
pub const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";
/// SARIF specification version string.
pub const SARIF_VERSION: &str = "2.1.0";
/// Rule ID for Hagibis security kernel contract verification results.
pub const RULE_CONTRACT_ID: &str = "HGB-CONTRACT-001";
/// Rule ID for Blood compiler diagnostics.
pub const RULE_BLOOD_DIAG_ID: &str = "HGB-BLOOD-DIAG-001";
/// Rule ID for Blood algebraic-effect policy denials and unparseable clauses.
pub const RULE_BLOOD_EFF_ID: &str = "HGB-BLOOD-EFF-001";

/// CycloneDX BOM format identifier.
pub const CYCLONEDX_BOM_FORMAT: &str = "CycloneDX";
/// CycloneDX specification version string.
pub const CYCLONEDX_SPEC_VERSION: &str = "1.5";
/// Maximum bytes read from any single `Cargo.toml` manifest during SBOM generation (512 KiB).
pub const SBOM_MAX_CARGO_TOML_BYTES: usize = 512 * 1024;

// ============================================================================
// SARIF 2.1.0 Models
// ============================================================================

/// Localized/plain message payload inside SARIF objects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifMessage {
    pub text: String,
}

/// Default configuration for a SARIF rule descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifRuleConfig {
    pub level: String,
}

/// Descriptor for a single analysis rule emitted by the Hagibis driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifRule {
    pub id: String,
    #[serde(rename = "shortDescription")]
    pub short_description: SarifMessage,
    #[serde(rename = "defaultConfiguration")]
    pub default_configuration: SarifRuleConfig,
}

/// Tool driver metadata in SARIF 2.1.0 format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifDriver {
    pub name: String,
    pub version: String,
    pub rules: Vec<SarifRule>,
}

/// Tool wrapper in a SARIF run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifTool {
    pub driver: SarifDriver,
}

/// File or logical artifact URI reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifArtifactLocation {
    pub uri: String,
}

/// 1-based source code region inside an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifRegion {
    #[serde(rename = "startLine")]
    pub start_line: u32,
    #[serde(rename = "startColumn", skip_serializing_if = "Option::is_none")]
    pub start_column: Option<u32>,
}

/// Physical location tying an artifact URI to an optional 1-based region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    pub artifact_location: SarifArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<SarifRegion>,
}

/// Location entry attached to a SARIF result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    pub physical_location: SarifPhysicalLocation,
}

/// Individual finding/outcome in a SARIF 2.1.0 run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SarifResult {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub level: String,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
    pub properties: BTreeMap<String, serde_json::Value>,
}

/// A single tool execution run within a SARIF log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SarifRun {
    pub tool: SarifTool,
    pub results: Vec<SarifResult>,
}

/// Top-level SARIF 2.1.0 log envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SarifLog {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub version: String,
    pub runs: Vec<SarifRun>,
}

impl SarifLog {
    /// Wraps one or more runs in a spec-compliant SARIF 2.1.0 envelope.
    pub fn from_runs(runs: Vec<SarifRun>) -> Self {
        Self {
            schema: SARIF_SCHEMA_URL.to_string(),
            version: SARIF_VERSION.to_string(),
            runs,
        }
    }
}

fn default_driver(rules: Vec<SarifRule>) -> SarifTool {
    SarifTool {
        driver: SarifDriver {
            name: "hagibis".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            rules,
        },
    }
}

fn contract_rule() -> SarifRule {
    SarifRule {
        id: RULE_CONTRACT_ID.to_string(),
        short_description: SarifMessage {
            text: "Hagibis security kernel contract verification outcome".to_string(),
        },
        default_configuration: SarifRuleConfig {
            level: "error".to_string(),
        },
    }
}

fn blood_diag_rule() -> SarifRule {
    SarifRule {
        id: RULE_BLOOD_DIAG_ID.to_string(),
        short_description: SarifMessage {
            text: "Blood compiler diagnostic".to_string(),
        },
        default_configuration: SarifRuleConfig {
            level: "error".to_string(),
        },
    }
}

fn blood_effect_rule() -> SarifRule {
    SarifRule {
        id: RULE_BLOOD_EFF_ID.to_string(),
        short_description: SarifMessage {
            text: "Blood algebraic-effect policy denial or unparseable effect clause".to_string(),
        },
        default_configuration: SarifRuleConfig {
            level: "error".to_string(),
        },
    }
}

/// Returns the honest badge string for a [`VerificationLevel`].
///
/// Guarantees `"PROVEN"` is returned ONLY for [`VerificationLevel::FormallyProven`].
fn honest_verification_badge(level: &VerificationLevel) -> &'static str {
    match level {
        VerificationLevel::FormallyProven { .. } => "PROVEN",
        VerificationLevel::BoundedChecked { .. } => "BOUNDED",
        VerificationLevel::PropertyTested { .. } => "TESTED",
        VerificationLevel::Failed { .. } => "FAILED",
        VerificationLevel::Unverified { .. } => "UNVERIFIED",
    }
}

/// Exports a [`SecurityKernelVerificationSuite`] into a SARIF 2.1.0 log.
///
/// Mapping:
/// - `VerificationLevel::Failed` -> `"error"`
/// - `VerificationLevel::Unverified` -> `"warning"`
/// - Passing levels (`PropertyTested`, `BoundedChecked`, `FormallyProven`) -> `"note"`
///
/// Every result carries an honest `verification_badge` property; `"PROVEN"` is
/// emitted exclusively when `level` is `VerificationLevel::FormallyProven`.
pub fn export_contracts_to_sarif(suite: &SecurityKernelVerificationSuite) -> SarifLog {
    let mut results = Vec::with_capacity(suite.kernels.len());

    for kernel in &suite.kernels {
        let (level, kind) = match &kernel.level {
            VerificationLevel::Failed { .. } => ("error", None),
            VerificationLevel::Unverified { .. } => ("warning", None),
            VerificationLevel::PropertyTested { .. }
            | VerificationLevel::BoundedChecked { .. }
            | VerificationLevel::FormallyProven { .. } => ("note", Some("pass".to_string())),
        };
        let badge = honest_verification_badge(&kernel.level);

        let message_text = match &kernel.level {
            VerificationLevel::FormallyProven { prover } => format!(
                "[{}] Contract '{}' formally proven by {} ({} passed, {} adversarial rejections)",
                badge, kernel.spec.target, prover, kernel.checks_passed, kernel.adversarial_rejections
            ),
            VerificationLevel::BoundedChecked { checker } => format!(
                "[{}] Contract '{}' bounded-checked by {} ({} passed, {} adversarial rejections)",
                badge, kernel.spec.target, checker, kernel.checks_passed, kernel.adversarial_rejections
            ),
            VerificationLevel::PropertyTested { cases_run } => format!(
                "[{}] Contract '{}' property-tested across {} cases ({} passed, {} adversarial rejections)",
                badge, kernel.spec.target, cases_run, kernel.checks_passed, kernel.adversarial_rejections
            ),
            VerificationLevel::Failed { counterexample } => format!(
                "[{}] Contract '{}' failed: {}",
                badge, kernel.spec.target, counterexample
            ),
            VerificationLevel::Unverified { reason } => format!(
                "[{}] Contract '{}' unverified: {}",
                badge, kernel.spec.target, reason
            ),
        };

        let mut properties = BTreeMap::new();
        properties.insert("verification_badge".to_string(), json!(badge));
        properties.insert("checks_passed".to_string(), json!(kernel.checks_passed));
        properties.insert("checks_failed".to_string(), json!(kernel.checks_failed));
        properties.insert(
            "adversarial_rejections".to_string(),
            json!(kernel.adversarial_rejections),
        );
        properties.insert("duration_ms".to_string(), json!(kernel.duration_ms));
        properties.insert("overall_passed".to_string(), json!(suite.overall_passed));
        properties.insert(
            "allowed_effects".to_string(),
            json!(kernel
                .spec
                .allowed_effects
                .iter()
                .map(|e| e.canonical_name())
                .collect::<Vec<_>>()),
        );
        if let Some(ref prover_detected) = suite.prover_detected {
            properties.insert("prover_detected".to_string(), json!(prover_detected));
        }
        match &kernel.level {
            VerificationLevel::FormallyProven { prover } => {
                properties.insert("prover".to_string(), json!(prover));
            }
            VerificationLevel::BoundedChecked { checker } => {
                properties.insert("checker".to_string(), json!(checker));
            }
            VerificationLevel::PropertyTested { cases_run } => {
                properties.insert("cases_run".to_string(), json!(cases_run));
            }
            VerificationLevel::Failed { counterexample } => {
                properties.insert("counterexample".to_string(), json!(counterexample));
            }
            VerificationLevel::Unverified { reason } => {
                properties.insert("reason".to_string(), json!(reason));
            }
        }

        let location = SarifLocation {
            physical_location: SarifPhysicalLocation {
                artifact_location: SarifArtifactLocation {
                    uri: format!("contract://{}", kernel.spec.target),
                },
                region: None,
            },
        };

        results.push(SarifResult {
            rule_id: RULE_CONTRACT_ID.to_string(),
            kind,
            level: level.to_string(),
            message: SarifMessage { text: message_text },
            locations: vec![location],
            properties,
        });
    }

    let run = SarifRun {
        tool: default_driver(vec![contract_rule()]),
        results,
    };
    SarifLog::from_runs(vec![run])
}

const FALLBACK_ARTIFACT_URI: &str = "unknown.blood";
const UNSAFE_ARTIFACT_URI: &str = "sanitized-invalid-path.blood";

/// Sanitizes an untrusted diagnostic file path before emitting it as a SARIF
/// `artifactLocation.uri`. Rejects control characters, URI schemes, Windows drive
/// prefixes, leading absolute slashes, and `..` traversal segments; normalizes
/// backslashes to forward slashes.
fn sanitize_artifact_uri(raw: Option<&str>) -> String {
    let Some(input) = raw else {
        return FALLBACK_ARTIFACT_URI.to_string();
    };
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return FALLBACK_ARTIFACT_URI.to_string();
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return UNSAFE_ARTIFACT_URI.to_string();
    }
    let normalized = trimmed.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    if lower.contains("://")
        || lower.starts_with("javascript:")
        || lower.starts_with("data:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("file:")
    {
        return UNSAFE_ARTIFACT_URI.to_string();
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return UNSAFE_ARTIFACT_URI.to_string();
    }
    if normalized.starts_with('/') {
        return UNSAFE_ARTIFACT_URI.to_string();
    }
    if normalized.split('/').any(|seg| seg == "..") {
        return UNSAFE_ARTIFACT_URI.to_string();
    }
    normalized
}

/// Exports a [`BloodCheckResult`] and optional [`BloodEffectPolicyDecision`]
/// into a SARIF 2.1.0 log with rules `HGB-BLOOD-DIAG-001` and `HGB-BLOOD-EFF-001`.
pub fn export_blood_check_to_sarif(
    check: &BloodCheckResult,
    decision: Option<&BloodEffectPolicyDecision>,
) -> SarifLog {
    let mut results = Vec::new();

    for diag in &check.diagnostics {
        let level = match diag.severity {
            BloodDiagnosticSeverity::Error => "error",
            BloodDiagnosticSeverity::Warning => "warning",
            BloodDiagnosticSeverity::Note => "note",
        };

        let mut locations = Vec::new();
        if diag.file.is_some() || diag.line.is_some() {
            let uri = sanitize_artifact_uri(diag.file.as_deref());
            let region = diag.line.map(|line| SarifRegion {
                start_line: line.max(1),
                start_column: diag.column.map(|c| c.max(1)),
            });
            locations.push(SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation { uri },
                    region,
                },
            });
        }

        let mut properties = BTreeMap::new();
        properties.insert("toolchain_available".to_string(), json!(check.available));
        properties.insert("check_ok".to_string(), json!(check.ok));
        properties.insert("duration_ms".to_string(), json!(check.duration_ms));
        properties.insert(
            "raw_output_truncated".to_string(),
            json!(check.raw_output_truncated),
        );
        if let Some(ref eff_err) = diag.effect_error {
            properties.insert("effect_error".to_string(), json!(eff_err));
        }

        results.push(SarifResult {
            rule_id: RULE_BLOOD_DIAG_ID.to_string(),
            kind: None,
            level: level.to_string(),
            message: SarifMessage {
                text: diag.message.clone(),
            },
            locations,
            properties,
        });
    }

    if let Some(dec) = decision {
        for denied in &dec.denied_effects {
            let mut properties = BTreeMap::new();
            properties.insert("denied_effect".to_string(), json!(denied.canonical_name()));
            properties.insert("risk_tier".to_string(), json!(denied.risk_tier().as_str()));
            properties.insert("policy_allowed".to_string(), json!(dec.allowed));
            properties.insert(
                "requires_alignment_gate".to_string(),
                json!(dec.requires_alignment_gate),
            );
            properties.insert(
                "requires_hitl_approval".to_string(),
                json!(dec.requires_hitl_approval),
            );
            properties.insert(
                "max_risk_tier".to_string(),
                json!(dec.max_risk_tier.as_str()),
            );

            results.push(SarifResult {
                rule_id: RULE_BLOOD_EFF_ID.to_string(),
                kind: None,
                level: "error".to_string(),
                message: SarifMessage {
                    text: format!(
                        "Denied Blood algebraic effect '{}' (risk tier: {})",
                        denied.canonical_name(),
                        denied.risk_tier().as_str()
                    ),
                },
                locations: Vec::new(),
                properties,
            });
        }

        for clause in &dec.unparseable_clauses {
            let mut properties = BTreeMap::new();
            properties.insert("unparseable_clause".to_string(), json!(clause));
            properties.insert("policy_allowed".to_string(), json!(dec.allowed));
            properties.insert(
                "max_risk_tier".to_string(),
                json!(dec.max_risk_tier.as_str()),
            );

            results.push(SarifResult {
                rule_id: RULE_BLOOD_EFF_ID.to_string(),
                kind: None,
                level: "error".to_string(),
                message: SarifMessage {
                    text: format!("Unparseable Blood effect clause (fail-closed): {}", clause),
                },
                locations: Vec::new(),
                properties,
            });
        }

        if !dec.allowed && dec.denied_effects.is_empty() && dec.unparseable_clauses.is_empty() {
            let mut properties = BTreeMap::new();
            properties.insert("policy_allowed".to_string(), json!(false));
            properties.insert("reasons".to_string(), json!(dec.reasons));
            properties.insert(
                "max_risk_tier".to_string(),
                json!(dec.max_risk_tier.as_str()),
            );
            let reason_summary = if dec.reasons.is_empty() {
                "Blood effect policy denied module".to_string()
            } else {
                format!("Blood effect policy denied module: {}", dec.reasons.join("; "))
            };
            results.push(SarifResult {
                rule_id: RULE_BLOOD_EFF_ID.to_string(),
                kind: None,
                level: "error".to_string(),
                message: SarifMessage {
                    text: reason_summary,
                },
                locations: Vec::new(),
                properties,
            });
        }
    }

    let run = SarifRun {
        tool: default_driver(vec![blood_diag_rule(), blood_effect_rule()]),
        results,
    };
    SarifLog::from_runs(vec![run])
}

/// Combines multiple [`SarifRun`] values into a single SARIF 2.1.0 log envelope.
pub fn merge_sarif_runs(runs: Vec<SarifRun>) -> SarifLog {
    SarifLog::from_runs(runs)
}

// ============================================================================
// CycloneDX 1.5 SBOM + Attestation Models
// ============================================================================

/// CycloneDX tool entry inside BOM metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxTool {
    pub vendor: String,
    pub name: String,
    pub version: String,
}

/// Arbitrary key/value metadata property attached to a CycloneDX component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxProperty {
    pub name: String,
    pub value: String,
}

/// Cryptographic digest attached to a CycloneDX component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxHash {
    pub alg: String,
    pub content: String,
}

/// Software component entry in a CycloneDX 1.5 BOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<CycloneDxHash>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<CycloneDxProperty>,
}

/// Top-level metadata block in a CycloneDX 1.5 BOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxMetadata {
    pub timestamp: String,
    pub tools: Vec<CycloneDxTool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component: Option<CycloneDxComponent>,
}

/// Top-level CycloneDX 1.5 Software Bill of Materials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxBom {
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    pub version: u32,
    #[serde(rename = "serialNumber")]
    pub serial_number: String,
    pub metadata: CycloneDxMetadata,
    pub components: Vec<CycloneDxComponent>,
}

/// Attestation input describing a WASM plugin included in the generated SBOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmPluginAttestationInput {
    pub name: String,
    pub version: String,
    pub blake3_hash: String,
    pub signature_verified: bool,
    pub granted_effects: Vec<BloodEffect>,
    pub wit_caps: Vec<String>,
    pub verification_level: VerificationLevel,
}

// ============================================================================
// Bounded Cargo.toml Parsing & Path-Jail Helpers
// ============================================================================

fn path_contains_nul(path: &Path) -> bool {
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

fn percent_encode_purl_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn read_bounded_cargo_toml(path: &Path) -> Result<String, String> {
    if path_contains_nul(path) {
        return Err("Cargo.toml path rejected: embedded NUL byte".to_string());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "Cargo.toml path '{}' rejected: must be a regular non-symlink file",
            path.display()
        ));
    }
    let file = fs::File::open(path)
        .map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let (bytes, truncated) = read_bounded_bytes(file, SBOM_MAX_CARGO_TOML_BYTES);
    if truncated {
        return Err(format!(
            "manifest '{}' exceeded {} byte SBOM read cap",
            path.display(),
            SBOM_MAX_CARGO_TOML_BYTES
        ));
    }
    if bytes.contains(&0) {
        return Err(format!("manifest '{}' rejected: embedded NUL byte", path.display()));
    }
    String::from_utf8(bytes)
        .map_err(|e| format!("manifest '{}' is not valid UTF-8: {e}", path.display()))
}

fn validate_relative_member_path(canon_root: &Path, raw_member: &str) -> Result<std::path::PathBuf, String> {
    if raw_member.is_empty() || raw_member.contains('\0') {
        return Err(format!("workspace member path '{raw_member}' rejected: empty or NUL byte"));
    }
    let rel = Path::new(raw_member);
    if rel.is_absolute() {
        return Err(format!("workspace member path '{raw_member}' rejected: must be relative"));
    }
    for comp in rel.components() {
        if matches!(comp, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
            return Err(format!(
                "workspace member path '{raw_member}' rejected: traversal outside workspace root"
            ));
        }
    }
    let joined = canon_root.join(rel);
    let canon_member = joined
        .canonicalize()
        .map_err(|e| format!("failed to resolve workspace member '{raw_member}': {e}"))?;
    if !canon_member.starts_with(canon_root) {
        return Err(format!(
            "workspace member path '{raw_member}' escapes workspace root via symlink"
        ));
    }
    Ok(canon_member)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut prev_backslash = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if ch == '\\' && !prev_backslash {
                prev_backslash = true;
                continue;
            }
            if ch == '"' && !prev_backslash {
                in_double = false;
            }
            prev_backslash = false;
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn unquote_toml_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(inner.to_string());
    }
    if let Some(inner) = trimmed.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Some(inner.to_string());
    }
    None
}

#[derive(Debug, Default)]
struct ParsedRootManifest {
    members: Vec<String>,
    workspace_version: Option<String>,
    package_name: Option<String>,
    package_version: Option<String>,
    has_bin_section: bool,
}

fn parse_root_cargo_toml(content: &str) -> ParsedRootManifest {
    let mut parsed = ParsedRootManifest::default();
    let mut current_section = String::new();
    let mut in_members_array = false;
    let mut members_buf = String::new();

    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if in_members_array {
            members_buf.push(' ');
            members_buf.push_str(line);
            if line.contains(']') {
                in_members_array = false;
                extract_quoted_items(&members_buf, &mut parsed.members);
                members_buf.clear();
            }
            continue;
        }

        if let Some(sec) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current_section = sec.trim().to_string();
            if current_section == "[bin]" {
                parsed.has_bin_section = true;
            }
            continue;
        }

        if line.starts_with("[[bin]]") {
            parsed.has_bin_section = true;
            continue;
        }

        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();

        match (current_section.as_str(), key) {
            ("workspace", "members") => {
                if val.starts_with('[') && val.contains(']') {
                    extract_quoted_items(val, &mut parsed.members);
                } else if val.starts_with('[') {
                    in_members_array = true;
                    members_buf.push_str(val);
                }
            }
            ("workspace.package", "version") => {
                parsed.workspace_version = unquote_toml_string(val);
            }
            ("package", "name") => {
                parsed.package_name = unquote_toml_string(val);
            }
            ("package", "version") => {
                parsed.package_version = unquote_toml_string(val);
            }
            ("package", "version.workspace") | ("package", "version .workspace") => {}
            _ => {}
        }
    }

    parsed
}

fn parse_member_cargo_toml(content: &str, workspace_version: Option<&str>) -> (Option<String>, String, bool) {
    let mut current_section = String::new();
    let mut name = None;
    let mut version = None;
    let mut uses_workspace_version = false;
    let mut has_bin_section = false;

    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(sec) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current_section = sec.trim().to_string();
            if current_section == "[bin]" {
                has_bin_section = true;
            }
            continue;
        }
        if current_section != "package" {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "name" => name = unquote_toml_string(val),
            "version" => {
                if let Some(v) = unquote_toml_string(val) {
                    version = Some(v);
                } else if val.contains("workspace") && val.contains("true") {
                    uses_workspace_version = true;
                }
            }
            "version.workspace" if val == "true" => {
                uses_workspace_version = true;
            }
            _ => {}
        }
    }

    let resolved_version = version
        .or_else(|| {
            if uses_workspace_version {
                workspace_version.map(ToOwned::to_owned)
            } else {
                None
            }
        })
        .unwrap_or_else(|| "0.0.0".to_string());

    (name, resolved_version, has_bin_section)
}

fn extract_quoted_items(array_text: &str, out: &mut Vec<String>) {
    let mut chars = array_text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' || ch == '\'' {
            let quote = ch;
            let mut item = String::new();
            for next in chars.by_ref() {
                if next == quote {
                    break;
                }
                item.push(next);
            }
            let trimmed = item.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                out.push(trimmed.to_string());
            }
        }
    }
}

fn deterministic_serial_number(seed_parts: &[String]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"hagibis-cyclonedx-1.5-serial:");
    for part in seed_parts {
        hasher.update(part.as_bytes());
        hasher.update(&[0x1f]);
    }
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    format!(
        "urn:uuid:{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        (b[6] & 0x0f) | 0x50,
        b[7],
        (b[8] & 0x3f) | 0x80,
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// Generates a CycloneDX 1.5 SBOM for a Cargo workspace plus attested WASM plugins.
///
/// Performs a bounded read (`<= 512 KiB`) of root `Cargo.toml` and each member
/// crate's `Cargo.toml` under strict Path-Jail containment. Each WASM plugin is
/// recorded with honest attestation properties:
/// - `hagibis:blake3`
/// - `hagibis:signature_verified`
/// - `hagibis:blood_effects`
/// - `hagibis:wit_caps`
/// - `hagibis:verification_badge`
pub fn export_workspace_sbom(
    workspace_root: &Path,
    wasm_plugins: &[WasmPluginAttestationInput],
) -> Result<CycloneDxBom, String> {
    if path_contains_nul(workspace_root) {
        return Err("workspace_root rejected: embedded NUL byte".to_string());
    }
    let canon_root = workspace_root
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize workspace_root '{}': {e}", workspace_root.display()))?;
    if !canon_root.is_dir() {
        return Err(format!("workspace_root '{}' is not a directory", canon_root.display()));
    }

    let root_manifest_path = canon_root.join("Cargo.toml");
    if path_contains_nul(&root_manifest_path) {
        return Err("root Cargo.toml path rejected: embedded NUL byte".to_string());
    }
    let root_meta = fs::symlink_metadata(&root_manifest_path).map_err(|e| {
        format!(
            "failed to inspect root Cargo.toml '{}': {e}",
            root_manifest_path.display()
        )
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_file() {
        return Err(format!(
            "root Cargo.toml '{}' rejected: must be a regular non-symlink file",
            root_manifest_path.display()
        ));
    }
    let canon_root_manifest = root_manifest_path.canonicalize().map_err(|e| {
        format!(
            "failed to canonicalize root Cargo.toml '{}': {e}",
            root_manifest_path.display()
        )
    })?;
    if !canon_root_manifest.starts_with(&canon_root) {
        return Err("root Cargo.toml escapes workspace root via symlink".to_string());
    }
    let root_manifest_text = read_bounded_cargo_toml(&canon_root_manifest)?;
    let parsed_root = parse_root_cargo_toml(&root_manifest_text);

    let mut components = Vec::new();
    let mut serial_seeds = Vec::new();
    serial_seeds.push(
        canon_root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "workspace".to_string()),
    );

    let root_component_name = parsed_root
        .package_name
        .clone()
        .or_else(|| canon_root.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "hagibis-workspace".to_string());
    let root_component_version = parsed_root
        .package_version
        .clone()
        .or_else(|| parsed_root.workspace_version.clone())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());

    if parsed_root.members.is_empty() {
        let is_app = parsed_root.has_bin_section || canon_root.join("src").join("main.rs").is_file();
        let comp_type = if is_app { "application" } else { "library" };
        serial_seeds.push(format!("{root_component_name}@{root_component_version}"));
        components.push(CycloneDxComponent {
            component_type: comp_type.to_string(),
            name: root_component_name.clone(),
            version: root_component_version.clone(),
            purl: Some(format!(
                "pkg:cargo/{}@{}",
                percent_encode_purl_component(&root_component_name),
                percent_encode_purl_component(&root_component_version)
            )),
            hashes: Vec::new(),
            properties: vec![CycloneDxProperty {
                name: "hagibis:workspace_member".to_string(),
                value: ".".to_string(),
            }],
        });
    } else {
        for member in &parsed_root.members {
            let member_dir = validate_relative_member_path(&canon_root, member)?;
            let member_manifest = member_dir.join("Cargo.toml");
            if path_contains_nul(&member_manifest) {
                return Err(format!(
                    "workspace member '{member}' Cargo.toml rejected: embedded NUL byte"
                ));
            }
            let member_meta = fs::symlink_metadata(&member_manifest).map_err(|e| {
                format!(
                    "workspace member '{member}' missing Cargo.toml at '{}': {e}",
                    member_manifest.display()
                )
            })?;
            if member_meta.file_type().is_symlink() || !member_meta.is_file() {
                return Err(format!(
                    "workspace member '{member}' Cargo.toml rejected: must be a regular non-symlink file"
                ));
            }
            let canon_member_manifest = member_manifest
                .canonicalize()
                .map_err(|e| format!("failed to canonicalize member Cargo.toml '{member}': {e}"))?;
            if !canon_member_manifest.starts_with(&canon_root) {
                return Err(format!(
                    "workspace member '{member}' Cargo.toml escapes workspace root via symlink"
                ));
            }

            let member_text = read_bounded_cargo_toml(&canon_member_manifest)?;
            let (parsed_name, resolved_version, has_bin) =
                parse_member_cargo_toml(&member_text, parsed_root.workspace_version.as_deref());
            let crate_name = parsed_name
                .or_else(|| member_dir.file_name().map(|n| n.to_string_lossy().into_owned()))
                .unwrap_or_else(|| member.clone());
            let is_app = has_bin || member_dir.join("src").join("main.rs").is_file();
            let comp_type = if is_app { "application" } else { "library" };

            serial_seeds.push(format!("{crate_name}@{resolved_version}"));
            components.push(CycloneDxComponent {
                component_type: comp_type.to_string(),
                name: crate_name.clone(),
                version: resolved_version.clone(),
                purl: Some(format!(
                    "pkg:cargo/{}@{}",
                    percent_encode_purl_component(&crate_name),
                    percent_encode_purl_component(&resolved_version)
                )),
                hashes: Vec::new(),
                properties: vec![CycloneDxProperty {
                    name: "hagibis:workspace_member".to_string(),
                    value: member.clone(),
                }],
            });
        }
    }

    for plugin in wasm_plugins {
        let badge = honest_verification_badge(&plugin.verification_level);
        let effects_csv = plugin
            .granted_effects
            .iter()
            .map(|e| e.canonical_name())
            .collect::<Vec<_>>()
            .join(",");
        let wit_caps_csv = plugin.wit_caps.join(",");

        let hashes = if plugin.blake3_hash.trim().is_empty() {
            Vec::new()
        } else {
            vec![CycloneDxHash {
                alg: "BLAKE3".to_string(),
                content: plugin.blake3_hash.clone(),
            }]
        };

        let properties = vec![
            CycloneDxProperty {
                name: "hagibis:blake3".to_string(),
                value: plugin.blake3_hash.clone(),
            },
            CycloneDxProperty {
                name: "hagibis:signature_verified".to_string(),
                value: plugin.signature_verified.to_string(),
            },
            CycloneDxProperty {
                name: "hagibis:blood_effects".to_string(),
                value: effects_csv,
            },
            CycloneDxProperty {
                name: "hagibis:wit_caps".to_string(),
                value: wit_caps_csv,
            },
            CycloneDxProperty {
                name: "hagibis:verification_badge".to_string(),
                value: badge.to_string(),
            },
        ];

        serial_seeds.push(format!(
            "wasm:{}@{}:{}",
            plugin.name, plugin.version, plugin.blake3_hash
        ));
        components.push(CycloneDxComponent {
            component_type: "library".to_string(),
            name: plugin.name.clone(),
            version: plugin.version.clone(),
            purl: Some(format!(
                "pkg:generic/{}@{}",
                percent_encode_purl_component(&plugin.name),
                percent_encode_purl_component(&plugin.version)
            )),
            hashes,
            properties,
        });
    }

    let serial_number = deterministic_serial_number(&serial_seeds);
    let metadata = CycloneDxMetadata {
        timestamp: Utc::now().to_rfc3339(),
        tools: vec![CycloneDxTool {
            vendor: "Hagibis".to_string(),
            name: "hagibis".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }],
        component: Some(CycloneDxComponent {
            component_type: "application".to_string(),
            name: root_component_name,
            version: root_component_version,
            purl: None,
            hashes: Vec::new(),
            properties: Vec::new(),
        }),
    };

    Ok(CycloneDxBom {
        bom_format: CYCLONEDX_BOM_FORMAT.to_string(),
        spec_version: CYCLONEDX_SPEC_VERSION.to_string(),
        version: 1,
        serial_number,
        metadata,
        components,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blood_toolchain::BloodDiagnostic;
    use crate::formal_verification::{ContractCheckReport, ContractSpec};
    use hgb_wasm_kernel::blood_effects::BloodEffectRiskTier;
    use std::collections::BTreeSet;

    fn sample_suite() -> SecurityKernelVerificationSuite {
        let proven_kernel = ContractCheckReport {
            spec: ContractSpec {
                target: "path_jail".to_string(),
                requires: vec!["no traversal".to_string()],
                ensures: vec!["contained in root".to_string()],
                invariants: vec!["symlink escape blocked".to_string()],
                allowed_effects: vec![BloodEffect::FsRead],
            },
            level: VerificationLevel::FormallyProven {
                prover: "kani-0.55".to_string(),
            },
            checks_passed: 4,
            checks_failed: 0,
            adversarial_rejections: 3,
            details: vec!["kani exited 0".to_string()],
            duration_ms: 120,
        };
        let tested_kernel = ContractCheckReport {
            spec: ContractSpec {
                target: "loopback_url".to_string(),
                requires: vec!["loopback only".to_string()],
                ensures: vec!["IMDS rejected".to_string()],
                invariants: vec![],
                allowed_effects: vec![BloodEffect::NetLoopback],
            },
            level: VerificationLevel::PropertyTested { cases_run: 50 },
            checks_passed: 50,
            checks_failed: 0,
            adversarial_rejections: 8,
            details: vec!["property tests passed".to_string()],
            duration_ms: 12,
        };
        let unverified_kernel = ContractCheckReport {
            spec: ContractSpec {
                target: "alignment_gate".to_string(),
                requires: vec![],
                ensures: vec![],
                invariants: vec![],
                allowed_effects: vec![BloodEffect::Pure],
            },
            level: VerificationLevel::Unverified {
                reason: "prover not installed".to_string(),
            },
            checks_passed: 0,
            checks_failed: 0,
            adversarial_rejections: 0,
            details: vec![],
            duration_ms: 0,
        };
        let failed_kernel = ContractCheckReport {
            spec: ContractSpec {
                target: "kill_switch".to_string(),
                requires: vec!["mutating blocked when engaged".to_string()],
                ensures: vec![],
                invariants: vec![],
                allowed_effects: vec![BloodEffect::Process],
            },
            level: VerificationLevel::Failed {
                counterexample: "mutating action bypassed switch".to_string(),
            },
            checks_passed: 0,
            checks_failed: 1,
            adversarial_rejections: 0,
            details: vec![],
            duration_ms: 5,
        };
        SecurityKernelVerificationSuite {
            prover_detected: Some("kani-0.55".to_string()),
            overall_passed: false,
            kernels: vec![proven_kernel, tested_kernel, unverified_kernel, failed_kernel],
            generated_at_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn sarif_contracts_schema_levels_and_honest_badges() {
        let suite = sample_suite();
        let log = export_contracts_to_sarif(&suite);
        let value = serde_json::to_value(&log).expect("serialize sarif");

        assert_eq!(value["$schema"], SARIF_SCHEMA_URL);
        assert_eq!(value["version"], "2.1.0");
        assert_eq!(value["runs"][0]["tool"]["driver"]["name"], "hagibis");
        assert_eq!(value["runs"][0]["tool"]["driver"]["rules"][0]["id"], RULE_CONTRACT_ID);

        let results = value["runs"][0]["results"].as_array().expect("results array");
        assert_eq!(results.len(), 4);

        // FormallyProven -> note + pass + PROVEN
        assert_eq!(results[0]["ruleId"], RULE_CONTRACT_ID);
        assert_eq!(results[0]["kind"], "pass");
        assert_eq!(results[0]["level"], "note");
        assert_eq!(results[0]["properties"]["verification_badge"], "PROVEN");

        // PropertyTested -> note + pass + TESTED (NEVER PROVEN)
        assert_eq!(results[1]["kind"], "pass");
        assert_eq!(results[1]["level"], "note");
        assert_eq!(results[1]["properties"]["verification_badge"], "TESTED");
        assert_ne!(results[1]["properties"]["verification_badge"], "PROVEN");

        // Unverified -> warning + UNVERIFIED
        assert!(results[2].get("kind").is_none());
        assert_eq!(results[2]["level"], "warning");
        assert_eq!(results[2]["properties"]["verification_badge"], "UNVERIFIED");

        // Failed -> error + FAILED
        assert!(results[3].get("kind").is_none());
        assert_eq!(results[3]["level"], "error");
        assert_eq!(results[3]["properties"]["verification_badge"], "FAILED");
    }

    #[test]
    fn sarif_blood_diagnostics_and_effect_denials() {
        let check = BloodCheckResult {
            ok: false,
            available: true,
            diagnostics: vec![BloodDiagnostic {
                file: Some("src/main.blood".to_string()),
                line: Some(12),
                column: Some(5),
                severity: BloodDiagnosticSeverity::Error,
                message: "unhandled effect Net.external".to_string(),
                effect_error: Some("Net.external".to_string()),
            }],
            effect_report: None,
            duration_ms: 42,
            raw_output_truncated: false,
        };
        let decision = BloodEffectPolicyDecision {
            allowed: false,
            denied_effects: vec![BloodEffect::NetExternal],
            unparseable_clauses: vec!["with { ??? }".to_string()],
            required_wit_caps: BTreeSet::new(),
            requires_alignment_gate: true,
            requires_hitl_approval: false,
            max_risk_tier: BloodEffectRiskTier::NetworkExternal,
            reasons: vec!["external network denied".to_string()],
        };

        let log = export_blood_check_to_sarif(&check, Some(&decision));
        let value = serde_json::to_value(&log).expect("serialize blood sarif");
        assert_eq!(value["$schema"], SARIF_SCHEMA_URL);
        assert_eq!(value["version"], "2.1.0");

        let results = value["runs"][0]["results"].as_array().expect("results array");
        assert_eq!(results.len(), 3);

        // Diagnostic with 1-based line/col
        assert_eq!(results[0]["ruleId"], RULE_BLOOD_DIAG_ID);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "src/main.blood");
        assert_eq!(results[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 12);
        assert_eq!(results[0]["locations"][0]["physicalLocation"]["region"]["startColumn"], 5);

        // Denied effect
        assert_eq!(results[1]["ruleId"], RULE_BLOOD_EFF_ID);
        assert_eq!(results[1]["level"], "error");
        assert_eq!(results[1]["properties"]["denied_effect"], "Net.external");

        // Unparseable clause
        assert_eq!(results[2]["ruleId"], RULE_BLOOD_EFF_ID);
        assert_eq!(results[2]["level"], "error");
        assert_eq!(results[2]["properties"]["unparseable_clause"], "with { ??? }");
    }

    #[test]
    fn merge_sarif_runs_preserves_envelope_and_all_runs() {
        let log1 = export_contracts_to_sarif(&sample_suite());
        let check = BloodCheckResult {
            ok: true,
            available: false,
            diagnostics: vec![],
            effect_report: None,
            duration_ms: 0,
            raw_output_truncated: false,
        };
        let log2 = export_blood_check_to_sarif(&check, None);

        let mut runs = log1.runs;
        runs.extend(log2.runs);
        let merged = merge_sarif_runs(runs);
        assert_eq!(merged.schema, SARIF_SCHEMA_URL);
        assert_eq!(merged.version, "2.1.0");
        assert_eq!(merged.runs.len(), 2);
    }

    #[test]
    fn cyclonedx_sbom_exports_workspace_crates_and_wasm_attestations() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();

        fs::write(
            root.join("Cargo.toml"),
            r#"
[workspace]
members = [
    "crates/alpha",
    "crates/beta-cli",
]

[workspace.package]
version = "2.5.0"
"#,
        )
        .expect("write root Cargo.toml");

        let alpha = root.join("crates/alpha/src");
        fs::create_dir_all(&alpha).expect("mkdir alpha");
        fs::write(
            root.join("crates/alpha/Cargo.toml"),
            "[package]\nname = \"alpha\"\nversion.workspace = true\n",
        )
        .expect("write alpha Cargo.toml");
        fs::write(alpha.join("lib.rs"), "pub fn ok() -> bool { true }\n").expect("write alpha lib");

        let beta = root.join("crates/beta-cli/src");
        fs::create_dir_all(&beta).expect("mkdir beta");
        fs::write(
            root.join("crates/beta-cli/Cargo.toml"),
            "[package]\nname = \"beta-cli\"\nversion = \"0.9.1\"\n",
        )
        .expect("write beta Cargo.toml");
        fs::write(beta.join("main.rs"), "fn main() {}\n").expect("write beta main");

        let plugins = vec![WasmPluginAttestationInput {
            name: "filter-plugin".to_string(),
            version: "1.0.0".to_string(),
            blake3_hash: "deadbeef0123456789".to_string(),
            signature_verified: true,
            granted_effects: vec![BloodEffect::Pure, BloodEffect::FsRead],
            wit_caps: vec!["wasi:filesystem/ro".to_string()],
            verification_level: VerificationLevel::PropertyTested { cases_run: 100 },
        }];

        let bom = export_workspace_sbom(root, &plugins).expect("export sbom");
        let value = serde_json::to_value(&bom).expect("serialize sbom");

        assert_eq!(value["bomFormat"], "CycloneDX");
        assert_eq!(value["specVersion"], "1.5");
        assert_eq!(value["version"], 1);
        assert!(value["serialNumber"].as_str().expect("serial").starts_with("urn:uuid:"));

        let comps = value["components"].as_array().expect("components");
        assert_eq!(comps.len(), 3);

        // Workspace lib crate inheriting workspace version
        assert_eq!(comps[0]["type"], "library");
        assert_eq!(comps[0]["name"], "alpha");
        assert_eq!(comps[0]["version"], "2.5.0");

        // Workspace bin crate
        assert_eq!(comps[1]["type"], "application");
        assert_eq!(comps[1]["name"], "beta-cli");
        assert_eq!(comps[1]["version"], "0.9.1");

        // WASM plugin with honest attestation properties
        assert_eq!(comps[2]["name"], "filter-plugin");
        let props = comps[2]["properties"].as_array().expect("plugin props");
        let find_prop = |k: &str| {
            props
                .iter()
                .find(|p| p["name"] == k)
                .and_then(|p| p["value"].as_str())
        };
        assert_eq!(find_prop("hagibis:blake3"), Some("deadbeef0123456789"));
        assert_eq!(find_prop("hagibis:signature_verified"), Some("true"));
        assert_eq!(find_prop("hagibis:blood_effects"), Some("Pure,FS.read"));
        assert_eq!(find_prop("hagibis:wit_caps"), Some("wasi:filesystem/ro"));
        assert_eq!(find_prop("hagibis:verification_badge"), Some("TESTED"));
    }

    #[test]
    fn cyclonedx_sbom_rejects_member_traversal() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"../escape\"]\n",
        )
        .expect("write root Cargo.toml");

        let err = export_workspace_sbom(root, &[]).expect_err("must reject traversal");
        assert!(err.contains("traversal"), "unexpected error: {err}");
    }

    #[test]
    fn sarif_sanitizes_unsafe_artifact_uris() {
        let diag = |file: &str| BloodDiagnostic {
            file: Some(file.to_string()),
            line: Some(1),
            column: Some(1),
            severity: BloodDiagnosticSeverity::Error,
            message: "test".to_string(),
            effect_error: None,
        };
        let check = BloodCheckResult {
            ok: false,
            available: true,
            diagnostics: vec![
                diag("../../etc/passwd"),
                diag("javascript:alert(1)"),
                diag("DATA:text/html,<script>alert(1)</script>"),
                diag("/etc/passwd"),
                diag("src\\..\\secret.blood"),
                diag("src/bad\nline.blood"),
                diag("file:///etc/shadow"),
                diag("src/nested\\ok.blood"),
            ],
            effect_report: None,
            duration_ms: 1,
            raw_output_truncated: false,
        };
        let log = export_blood_check_to_sarif(&check, None);
        let uris: Vec<&str> = log.runs[0]
            .results
            .iter()
            .map(|r| r.locations[0].physical_location.artifact_location.uri.as_str())
            .collect();
        assert_eq!(
            uris,
            vec![
                UNSAFE_ARTIFACT_URI,
                UNSAFE_ARTIFACT_URI,
                UNSAFE_ARTIFACT_URI,
                UNSAFE_ARTIFACT_URI,
                UNSAFE_ARTIFACT_URI,
                UNSAFE_ARTIFACT_URI,
                UNSAFE_ARTIFACT_URI,
                "src/nested/ok.blood",
            ]
        );
    }

    #[test]
    fn cyclonedx_sbom_percent_encodes_purl_components() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.0.0\"\n",
        )
        .expect("write root Cargo.toml");

        let plugins = vec![WasmPluginAttestationInput {
            name: "my plugin/v1".to_string(),
            version: "1.0.0+build 2".to_string(),
            blake3_hash: "abc123".to_string(),
            signature_verified: false,
            granted_effects: vec![BloodEffect::Pure],
            wit_caps: vec![],
            verification_level: VerificationLevel::Unverified {
                reason: "test".to_string(),
            },
        }];

        let bom = export_workspace_sbom(root, &plugins).expect("export sbom");
        assert_eq!(bom.components[0].purl.as_deref(), Some("pkg:cargo/demo@1.0.0"));
        assert_eq!(
            bom.components[1].purl.as_deref(),
            Some("pkg:generic/my%20plugin%2Fv1@1.0.0%2Bbuild%202")
        );
    }

    #[cfg(unix)]
    #[test]
    fn cyclonedx_sbom_rejects_symlinked_root_cargo_toml() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::tempdir().expect("outside tempdir");
        let target = outside.path().join("Cargo.toml");
        fs::write(&target, "[package]\nname = \"secret\"\nversion = \"1.0.0\"\n")
            .expect("write target");
        symlink(&target, temp.path().join("Cargo.toml")).expect("create symlink");

        let err = export_workspace_sbom(temp.path(), &[]).expect_err("must reject symlink");
        assert!(
            err.contains("symlink") || err.contains("regular"),
            "unexpected error: {err}"
        );
    }
}
