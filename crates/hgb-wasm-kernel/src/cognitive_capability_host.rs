//! # Step 6a: Unified Multimodal WIT Capability Host
//!
//! Validates `wit/cognitive-capabilities.wit` using `wit_parser::Resolve` and enforces
//! capability grants, lock-free O(1) revocation (`DynamicCapabilityManager`), path-jail
//! containment, and SSRF filtering across all 8 modalities.

use std::collections::BTreeMap;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use wit_parser::{Resolve, UnresolvedPackage};

use crate::blood_effects::{
    authorize_blood_wasm_module, BloodEffectManifest, BloodEffectPolicyDecision,
    BloodEffectRiskTier, BloodWasmCapabilityGrant,
};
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

    /// Pre-execution Blood algebraic-effect authorization gate.
    ///
    /// Rejects undeclared, unknown, malformed, SSRF-unsafe, jail-escaping, or
    /// revoked Blood module capabilities before Wasmtime instantiation.
    pub fn authorize_blood_module(
        &self,
        source: &str,
        manifest: &BloodEffectManifest,
    ) -> Result<BloodWasmCapabilityGrant, BloodEffectPolicyDecision> {
        let grant = authorize_blood_wasm_module(source, manifest)?;
        let mut extra_reasons = Vec::new();

        if grant.allow_fs_read || grant.allow_fs_write {
            match grant.workspace_root.as_deref() {
                Some(ws_root) => {
                    if let Err(msg) = self.verify_workspace_containment(ws_root) {
                        extra_reasons.push(msg);
                    }
                }
                None => {
                    extra_reasons
                        .push("blood fs effect missing workspace_root for host path jail".to_string());
                }
            }
        }

        if grant.allow_net_external {
            if let Err(msg) = self.verify_external_hosts() {
                extra_reasons.push(msg);
            }
        }

        for modality in required_modalities_for_grant(&grant) {
            if let Some(&token_id) = self.grants.get(&modality) {
                if self.revocation.is_capability_revoked(token_id) {
                    extra_reasons.push(format!(
                        "host capability revoked: token {token_id} for modality '{}'",
                        modality.as_str()
                    ));
                }
            }
        }

        if !extra_reasons.is_empty() {
            let mut denied = grant.policy_decision;
            denied.allowed = false;
            denied.reasons.extend(extra_reasons);
            if denied.max_risk_tier < BloodEffectRiskTier::UnknownDenied {
                denied.max_risk_tier = BloodEffectRiskTier::UnknownDenied;
            }
            return Err(denied);
        }

        Ok(grant)
    }

    /// Maps an already-authorized `BloodWasmCapabilityGrant` onto host modalities
    /// with deterministic token IDs derived from `base_token_id`.
    pub fn apply_blood_capability_grant(
        &mut self,
        grant: &BloodWasmCapabilityGrant,
        base_token_id: u64,
    ) -> Result<Vec<(CapabilityModality, u64)>, String> {
        if !grant.policy_decision.allowed {
            return Err("cannot apply denied BloodWasmCapabilityGrant".to_string());
        }
        if grant.allow_fs_read || grant.allow_fs_write {
            let ws_root = grant
                .workspace_root
                .as_deref()
                .ok_or_else(|| "missing workspace_root for Blood fs capability grant".to_string())?;
            self.verify_workspace_containment(ws_root)?;
        }
        if grant.allow_net_external {
            self.verify_external_hosts()?;
        }

        let modalities = required_modalities_for_grant(grant);
        let mut assigned = Vec::with_capacity(modalities.len());
        for (idx, modality) in modalities.into_iter().enumerate() {
            let token_id = base_token_id
                .checked_add(idx as u64)
                .ok_or_else(|| "token_id overflow while applying Blood grant".to_string())?;
            if self.revocation.is_capability_revoked(token_id) {
                return Err(format!(
                    "cannot grant revoked token {token_id} for modality '{}'",
                    modality.as_str()
                ));
            }
            assigned.push((modality, token_id));
        }

        for &(modality, token_id) in &assigned {
            self.grant_modality(modality, token_id);
        }
        Ok(assigned)
    }

    /// Atomically authorizes a Blood module and applies its least-privilege host grants.
    pub fn authorize_and_grant_blood_module(
        &mut self,
        source: &str,
        manifest: &BloodEffectManifest,
        base_token_id: u64,
    ) -> Result<(BloodWasmCapabilityGrant, Vec<(CapabilityModality, u64)>), BloodEffectPolicyDecision>
    {
        let grant = self.authorize_blood_module(source, manifest)?;
        match self.apply_blood_capability_grant(&grant, base_token_id) {
            Ok(assigned) => Ok((grant, assigned)),
            Err(msg) => {
                let mut denied = grant.policy_decision;
                denied.allowed = false;
                denied.reasons.push(msg);
                Err(denied)
            }
        }
    }

    fn verify_workspace_containment(&self, workspace_root: &str) -> Result<(), String> {
        if self.jail_root.contains('\0') || workspace_root.contains('\0') {
            return Err("blood path jail rejected NUL byte".to_string());
        }
        if workspace_root
            .split(|c| c == '/' || c == '\\')
            .any(|seg| seg == "..")
            || Path::new(workspace_root)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(format!(
                "blood path jail rejected traversal in workspace_root '{workspace_root}'"
            ));
        }
        let jail_path = Path::new(&self.jail_root);
        let ws_path = Path::new(workspace_root);
        let contained = match (std::fs::canonicalize(jail_path), std::fs::canonicalize(ws_path)) {
            (Ok(jail_canon), Ok(ws_canon)) => ws_canon.starts_with(&jail_canon),
            _ => ws_path == jail_path || ws_path.starts_with(jail_path),
        };
        if !contained {
            return Err(format!(
                "blood workspace_root '{workspace_root}' escapes host jail '{}'",
                self.jail_root
            ));
        }
        Ok(())
    }

    fn verify_external_hosts(&self) -> Result<(), String> {
        if self.allowed_hosts.is_empty() {
            return Err("blood Net.external denied: host allowed_hosts is empty".to_string());
        }
        for host in &self.allowed_hosts {
            if host.trim() == "*" || is_ssrf_blocked_host(host, false) {
                return Err(format!(
                    "blood Net.external denied: host '{host}' blocked by SSRF/wildcard policy"
                ));
            }
        }
        Ok(())
    }
}

fn required_modalities_for_grant(grant: &BloodWasmCapabilityGrant) -> Vec<CapabilityModality> {
    let mut modalities = vec![CapabilityModality::CodeExec];
    if grant.allow_fs_read || grant.allow_fs_write {
        modalities.push(CapabilityModality::DocumentIo);
    }
    if grant.allow_net_external {
        modalities.push(CapabilityModality::ExternalApi);
    }
    if grant.allow_process {
        modalities.push(CapabilityModality::ShellSandbox);
    }
    modalities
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

    #[test]
    fn test_blood_effect_gating_on_capability_host() {
        let root = std::env::temp_dir().join("hgb_wit_blood_gate_test");
        let _ = std::fs::create_dir_all(&root);
        let root_str = root.to_string_lossy().into_owned();

        let mut host = CognitiveCapabilityHost::new(root_str.clone(), vec!["api.example.org".into()]);
        let pure_src = "fn inc(x: i32) -> i32 / pure { x + 1 }";
        let write_src = "fn save() -> i32 with FS.write { 0 }";
        let net_src = "fn call() -> i32 with Net.http { 0 }";

        // Unauthorized FS.write blocked before execution.
        let ro_manifest = BloodEffectManifest::read_only_sandbox("m_ro")
            .with_workspace_root(root_str.clone());
        assert!(host.authorize_blood_module(write_src, &ro_manifest).is_err());

        // Workspace escape outside host jail blocked.
        let escaped_manifest = BloodEffectManifest::read_only_sandbox("m_esc")
            .with_workspace_root("/etc");
        assert!(host
            .authorize_blood_module("fn r() -> i32 with FS.read { 0 }", &escaped_manifest)
            .is_err());

        // Pure module authorized and granted CodeExec only.
        let pure_manifest = BloodEffectManifest::pure_default("m_pure");
        let (_grant, assigned) = host
            .authorize_and_grant_blood_module(pure_src, &pure_manifest, 100)
            .unwrap();
        assert_eq!(assigned, vec![(CapabilityModality::CodeExec, 100)]);

        // External network authorized against non-SSRF allowlisted host, then revoked.
        let ext_manifest = BloodEffectManifest::from_effects(
            "m_net",
            [crate::blood_effects::BloodEffect::NetExternal],
            true,
            false,
            None,
        );
        let (_ng, n_assigned) = host
            .authorize_and_grant_blood_module(net_src, &ext_manifest, 200)
            .unwrap();
        assert!(n_assigned
            .iter()
            .any(|(m, _)| *m == CapabilityModality::ExternalApi));
        host.revoke_token(201, "revoke net");
        assert!(host.authorize_blood_module(net_src, &ext_manifest).is_err());

        // SSRF host in allowed_hosts blocks Net.external even with manifest flag.
        let ssrf_host = CognitiveCapabilityHost::new(root_str, vec!["169.254.169.254".into()]);
        assert!(ssrf_host.authorize_blood_module(net_src, &ext_manifest).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }
}
