//! Canonical Cockpit Telemetry & Pipeline Manifest Contract (v2).
//!
//! Single source of truth shared across `hgb-nextgen`, `hgb-daemon`, `hgb-cockpit-wasm`,
//! and the Web IDE / PWA frontends (`L1`–`L15`).

use serde::{Deserialize, Serialize};

use crate::execution_mode::SubsystemCapabilityStatus;

/// Canonical descriptor for each animated Cognitive OS / microkernel process pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CockpitPipelineManifestEntry {
    pub id: &'static str,
    pub tier: &'static str,
    pub label: &'static str,
}

/// Exact 15 canonical `L1`–`L15` pipelines enforced by CI UI parity checks.
pub const CANONICAL_PIPELINES_L1_TO_L15: &[CockpitPipelineManifestEntry] = &[
    CockpitPipelineManifestEntry {
        id: "super_complex_closed_loop",
        tier: "L1",
        label: "Closed-Loop Self-Healing & Zero-Drop Hot-Reload",
    },
    CockpitPipelineManifestEntry {
        id: "super_complex_ebpf_ssrf",
        tier: "L2",
        label: "eBPF Ring Syscall Trap & IMDS SSRF Rollback",
    },
    CockpitPipelineManifestEntry {
        id: "extreme_byzantine_pbft",
        tier: "L3",
        label: "Byzantine 3f+1 Swarm Consensus & Equivocation Rejection",
    },
    CockpitPipelineManifestEntry {
        id: "extreme_mojo_hysteresis_psi",
        tier: "L4",
        label: "Mojo Homeostatic 500ms-Ahead OOM/PSI Suppression",
    },
    CockpitPipelineManifestEntry {
        id: "impossible_non_terminating_spec",
        tier: "L5",
        label: "Bounded Fuel + Landlock Sandbox Guard",
    },
    CockpitPipelineManifestEntry {
        id: "impossible_split_brain_consensus",
        tier: "L6",
        label: "Merkle Anti-Entropy & Linearizable Converge",
    },
    CockpitPipelineManifestEntry {
        id: "super_complex_microvm_overlayfs",
        tier: "L7",
        label: "Firecracker MicroVM + OverlayFS Dual-Sandbox Handoff",
    },
    CockpitPipelineManifestEntry {
        id: "super_complex_zero_copy_npu_dma",
        tier: "L8",
        label: "Zero-Copy WASI-NN / Arrow / SHM SPSC + NPU DMA Pipeline",
    },
    CockpitPipelineManifestEntry {
        id: "extreme_unsloth_qlora_hotswap",
        tier: "L9",
        label: "Unsloth QLoRA to GGUF/SafeTensors WASM/NPU Hot-Swap",
    },
    CockpitPipelineManifestEntry {
        id: "extreme_autopoietic_ast_pgo_bolt",
        tier: "L10",
        label: "Autopoietic SLM AST Synthesis + PGO/BOLT Self-Recompile",
    },
    CockpitPipelineManifestEntry {
        id: "impossible_council_chrono_phantom",
        tier: "L11",
        label: "Council-of-Elders Debate + ChronoWarp 4D + Phantom Swarm",
    },
    CockpitPipelineManifestEntry {
        id: "cognitive_eval_promotion_gate",
        tier: "L12",
        label: "Deterministic Eval Harness & Promotion Gate",
    },
    CockpitPipelineManifestEntry {
        id: "cognitive_causal_world_model",
        tier: "L13",
        label: "3-Tier Causal World Model & Belief Decay",
    },
    CockpitPipelineManifestEntry {
        id: "cognitive_system2_mcts_verify",
        tier: "L14",
        label: "System-2 MCTS Speculative Search & Formal Verify",
    },
    CockpitPipelineManifestEntry {
        id: "cognitive_metacognition_alignment",
        tier: "L15",
        label: "Metacognitive Council, Safe Onboarding & Kill-Switch",
    },
];

/// Canonical v2 JSON telemetry snapshot shared across Rust, WASM, and JS clients.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CockpitTelemetryV2 {
    pub schema_version: u32,
    pub pipelines: Vec<String>,
    pub capabilities: Vec<SubsystemCapabilityStatus>,
    pub kill_switch_engaged: bool,
    pub audit_chain_valid: bool,
    pub latest_audit_hash: String,
    pub suite_manifest_blake3: String,
}

impl CockpitTelemetryV2 {
    pub const SCHEMA_VERSION: u32 = 2;

    pub fn new(
        capabilities: Vec<SubsystemCapabilityStatus>,
        kill_switch_engaged: bool,
        audit_chain_valid: bool,
        latest_audit_hash: String,
        suite_manifest_blake3: String,
    ) -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION,
            pipelines: CANONICAL_PIPELINES_L1_TO_L15
                .iter()
                .map(|p| p.id.to_string())
                .collect(),
            capabilities,
            kill_switch_engaged,
            audit_chain_valid,
            latest_audit_hash,
            suite_manifest_blake3,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_canonical_pipelines_l1_to_l15_sequential_and_unique() {
        assert_eq!(CANONICAL_PIPELINES_L1_TO_L15.len(), 15);
        let mut seen = HashSet::new();
        for (idx, entry) in CANONICAL_PIPELINES_L1_TO_L15.iter().enumerate() {
            assert_eq!(entry.tier, format!("L{}", idx + 1));
            assert!(seen.insert(entry.id), "duplicate pipeline id {}", entry.id);
        }
    }

    #[test]
    fn test_cockpit_telemetry_v2_roundtrip() {
        let t = CockpitTelemetryV2::new(
            crate::execution_mode::probe_host_capabilities(),
            false,
            true,
            "abc123".into(),
            "def456".into(),
        );
        let raw = serde_json::to_string(&t).unwrap();
        let back: CockpitTelemetryV2 = serde_json::from_str(&raw).unwrap();
        assert_eq!(back.schema_version, 2);
        assert_eq!(back.pipelines.len(), 15);
        assert_eq!(back.capabilities.len(), 6);
        assert!(back.audit_chain_valid);
    }
}
