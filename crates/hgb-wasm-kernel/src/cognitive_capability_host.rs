//! # Step 6a: Unified Multimodal WIT Capability Host
//!
//! Validates `wit/cognitive-capabilities.wit` using `wit_parser::Resolve` and enforces
//! capability grants, lock-free O(1) revocation (`DynamicCapabilityManager`), path-jail
//! containment, and SSRF filtering across all 8 modalities.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use wit_parser::{Resolve, UnresolvedPackage};

use crate::dynamic_capability_manager::DynamicCapabilityManager;
use crate::multitenant_component_sandbox::{is_ssrf_blocked_host, resolve_jailed_path};

pub const COGNITIVE_CAPABILITIES_WIT_SOURCE: &str =
    include_str!("../wit/cognitive-capabilities.wit");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityModality {
    CodeExec,
    ShellSandbox,
    GuiBrowser,
    VisionPerception,
    AudioVoice,
    DocumentIo,
    ExternalApi,
    IoTSensor,
}

impl CapabilityModality {
    pub const ALL: [CapabilityModality; 8] = [
        CapabilityModality::CodeExec,
        CapabilityModality::ShellSandbox,
        CapabilityModality::GuiBrowser,
        CapabilityModality::VisionPerception,
        CapabilityModality::AudioVoice,
        CapabilityModality::DocumentIo,
        CapabilityModality::ExternalApi,
        CapabilityModality::IoTSensor,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            CapabilityModality::CodeExec => "code_exec",
            CapabilityModality::ShellSandbox => "shell_sandbox",
            CapabilityModality::GuiBrowser => "gui_browser",
            CapabilityModality::VisionPerception => "vision_perception",
            CapabilityModality::AudioVoice => "audio_voice",
            CapabilityModality::DocumentIo => "document_io",
            CapabilityModality::ExternalApi => "external_api",
            CapabilityModality::IoTSensor => "iot_sensor",
        }
    }
}

/// Report returned by parsing the embedded multimodal WIT contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitiveWitReport {
    pub package_name: String,
    pub world_name: String,
    pub interface_names: Vec<String>,
    pub valid: bool,
}

pub fn validate_cognitive_capabilities_wit() -> Result<CognitiveWitReport, String> {
    let mut resolve = Resolve::default();
    let unresolved = UnresolvedPackage::parse(
        std::path::Path::new("cognitive-capabilities.wit"),
        COGNITIVE_CAPABILITIES_WIT_SOURCE,
    )
    .map_err(|e| format!("WIT parse error: {e}"))?;
    let pkg_id = resolve
        .push(unresolved)
        .map_err(|e| format!("WIT resolve error: {e}"))?;
    let pkg = &resolve.packages[pkg_id];
    let world_name = pkg
        .worlds
        .keys()
        .next()
        .cloned()
        .ok_or_else(|| "missing world in cognitive-capabilities.wit".to_string())?;
    let mut interface_names: Vec<String> = pkg.interfaces.keys().cloned().collect();
    interface_names.sort();
    Ok(CognitiveWitReport {
        package_name: pkg.name.to_string(),
        world_name,
        interface_names,
        valid: true,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityInvocationResult {
    pub modality: CapabilityModality,
    pub token_id: u64,
    pub allowed: bool,
    pub detail: String,
    pub audit_digest: String,
}

/// Host enforcing explicit grants, O(1) revocation, path-jail, and SSRF policy per modality.
pub struct CognitiveCapabilityHost {
    jail_root: String,
    allowed_hosts: Vec<String>,
    grants: BTreeMap<CapabilityModality, u64>,
    revocation: DynamicCapabilityManager,
}

impl CognitiveCapabilityHost {
    pub fn new(jail_root: impl Into<String>, allowed_hosts: Vec<String>) -> Self {
        Self {
            jail_root: jail_root.into(),
            allowed_hosts,
            grants: BTreeMap::new(),
            revocation: DynamicCapabilityManager::new(),
        }
    }

    pub fn grant_modality(&mut self, modality: CapabilityModality, token_id: u64) {
        self.grants.insert(modality, token_id);
    }

    pub fn revoke_token(&self, token_id: u64, reason: &str) {
        let _ = self.revocation.revoke_capability(token_id, reason);
    }

    pub fn authorize_invocation(
        &self,
        modality: CapabilityModality,
        target: &str,
    ) -> Result<CapabilityInvocationResult, String> {
        let token_id = *self
            .grants
            .get(&modality)
            .ok_or_else(|| format!("capability denied: modality '{}' not granted", modality.as_str()))?;

        if self.revocation.is_capability_revoked(token_id) {
            return Err(format!(
                "capability revoked: token {token_id} for modality '{}'",
                modality.as_str()
            ));
        }

        match modality {
            CapabilityModality::DocumentIo => {
                resolve_jailed_path(std::path::Path::new(&self.jail_root), target)
                    .map_err(|e| format!("document-io path jail denied: {e}"))?;
            }
            CapabilityModality::ExternalApi => {
                let host = extract_host(target)
                    .ok_or_else(|| format!("external-api invalid URL: {target}"))?;
                if is_ssrf_blocked_host(&host, false) {
                    return Err(format!("external-api SSRF blocked host: {host}"));
                }
                if !self.allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
                    return Err(format!("external-api host not allowlisted: {host}"));
                }
            }
            CapabilityModality::ShellSandbox => {
                for bad in ["rm -rf", "sudo ", "| sh", "`", "$(", "&&"] {
                    if target.contains(bad) {
                        return Err(format!("shell-sandbox denied pattern: {bad}"));
                    }
                }
            }
            _ => {}
        }

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"hgb-cog-cap-v1|");
        hasher.update(format!("{}|{token_id}|{target}", modality.as_str()).as_bytes());
        Ok(CapabilityInvocationResult {
            modality,
            token_id,
            allowed: true,
            detail: format!("authorized '{}'", modality.as_str()),
            audit_digest: hasher.finalize().to_hex().to_string(),
        })
    }
}

fn extract_host(url: &str) -> Option<String> {
    let stripped = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = stripped.split('/').next()?;
    let host_port = authority.split('@').next_back()?;
    let host = if host_port.starts_with('[') {
        host_port.trim_start_matches('[').split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wit_contract_parses_all_eight_modalities() {
        let rep = validate_cognitive_capabilities_wit().unwrap();
        assert!(rep.valid);
        assert_eq!(rep.world_name, "cognitive-capability-host");
        assert!(rep.package_name.contains("cognitive-capabilities"));
        // 8 modality interfaces + types interface = 9
        assert_eq!(rep.interface_names.len(), 9);
    }

    #[test]
    fn test_grant_revoke_ssrf_and_path_jail() {
        let root = std::env::temp_dir().join("hgb_wit_jail_test");
        std::fs::create_dir_all(&root).unwrap();
        let mut host = CognitiveCapabilityHost::new(root.to_string_lossy().into_owned(), vec!["api.example.org".into()]);
        assert!(host.authorize_invocation(CapabilityModality::DocumentIo, "notes.md").is_err());

        host.grant_modality(CapabilityModality::DocumentIo, 41);
        host.grant_modality(CapabilityModality::ExternalApi, 42);
        host.grant_modality(CapabilityModality::ShellSandbox, 43);

        assert!(host.authorize_invocation(CapabilityModality::DocumentIo, "notes.md").is_ok());
        assert!(host.authorize_invocation(CapabilityModality::DocumentIo, "../../etc/passwd").is_err());
        assert!(host.authorize_invocation(CapabilityModality::ExternalApi, "https://api.example.org/v1").is_ok());
        assert!(host.authorize_invocation(CapabilityModality::ExternalApi, "http://169.254.169.254/latest").is_err());
        assert!(host.authorize_invocation(CapabilityModality::ExternalApi, "https://evil.invalid/x").is_err());
        assert!(host.authorize_invocation(CapabilityModality::ShellSandbox, "uptime").is_ok());
        assert!(host.authorize_invocation(CapabilityModality::ShellSandbox, "rm -rf /").is_err());

        host.revoke_token(42, "emergency revoke");
        assert!(host.authorize_invocation(CapabilityModality::ExternalApi, "https://api.example.org/v1").is_err());
    }
}
