//! # Step 6c: Mesh Cognitive Offload Router
//!
//! Splits Hagibis Cognitive OS execution cleanly between the sovereign local laptop
//! and remote mesh/cloud GPU peers:
//! - Sovereign control, causal memory, safety gates, and ANY `is_confidential_pii`
//!   workload MUST stay strictly local (hard airgap firewall).
//! - Heavy workloads (`HeavySystem2Search`, `LoRaReplayTraining`, `MultimodalSimulation`)
//!   offload to the highest-scoring alive peer when the local host is thermal-stressed
//!   (`>= 70°C`), memory-constrained (`< 2048 MB` available), or lacks a GPU.
//! - Falls back cleanly to throttled local or deferred execution when no peer qualifies.

use serde::{Deserialize, Serialize};

use crate::holographic_spiffe_mesh::{MeshAgentMember, PeerLivenessState};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CognitiveWorkloadKind {
    LocalSovereignControl,
    LocalCausalMemory,
    LocalSafetyGate,
    HeavySystem2Search,
    LoRaReplayTraining,
    MultimodalSimulation,
}

impl CognitiveWorkloadKind {
    pub fn must_stay_local(&self) -> bool {
        matches!(
            self,
            CognitiveWorkloadKind::LocalSovereignControl
                | CognitiveWorkloadKind::LocalCausalMemory
                | CognitiveWorkloadKind::LocalSafetyGate
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalHostHeadroom {
    pub avail_ram_mb: u64,
    pub thermal_c: f64,
    pub has_local_gpu: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitiveOffloadRequest {
    pub workload: CognitiveWorkloadKind,
    pub is_confidential_pii: bool,
    pub required_ram_mb: u64,
    pub prefers_gpu: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "target", rename_all = "snake_case")]
pub enum CognitivePlacement {
    LocalSovereign { reason: String },
    RemoteMeshPeer { node_id: String, spiffe_id: String, endpoint: String, reason: String },
    DeferredLocal { reason: String },
}

pub struct CognitiveOffloadRouter;

impl CognitiveOffloadRouter {
    pub fn decide_placement(
        req: &CognitiveOffloadRequest,
        local: &LocalHostHeadroom,
        peers: &[MeshAgentMember],
    ) -> CognitivePlacement {
        // Hard invariant 1: sovereign control, causal memory, and safety gates never leave host.
        if req.workload.must_stay_local() {
            return CognitivePlacement::LocalSovereign {
                reason: "sovereign control/memory/safety workload pinned locally".into(),
            };
        }
        // Hard invariant 2: confidential PII never leaves host, but defer heavy jobs near safety floor.
        if req.is_confidential_pii {
            if local.thermal_c >= 78.0
                || local.avail_ram_mb < 1000
                || local.avail_ram_mb < req.required_ram_mb
            {
                return CognitivePlacement::DeferredLocal {
                    reason: "airgap firewall: confidential PII deferred due to local thermal/RAM safety floor".into(),
                };
            }
            return CognitivePlacement::LocalSovereign {
                reason: "airgap firewall: confidential PII pinned locally".into(),
            };
        }

        let local_pressured = local.avail_ram_mb < 2048
            || local.thermal_c >= 70.0
            || (req.prefers_gpu && !local.has_local_gpu);

        if !local_pressured && local.avail_ram_mb >= req.required_ram_mb {
            return CognitivePlacement::LocalSovereign {
                reason: "local host has sufficient thermal/RAM/GPU headroom".into(),
            };
        }

        // Select highest-scoring Alive peer satisfying required_ram_mb.
        let best_peer = peers
            .iter()
            .filter(|p| p.liveness == PeerLivenessState::Alive && p.available_ram_mb >= req.required_ram_mb)
            .max_by(|a, b| {
                let sa = a.idle_npu_pct * 1.5 + a.idle_cpu_pct + (a.available_ram_mb as f64) * 0.01;
                let sb = b.idle_npu_pct * 1.5 + b.idle_cpu_pct + (b.available_ram_mb as f64) * 0.01;
                sa.partial_cmp(&sb).unwrap_or(std::cmp::Ordering::Equal)
            });

        if let Some(peer) = best_peer {
            return CognitivePlacement::RemoteMeshPeer {
                node_id: peer.node_id.clone(),
                spiffe_id: peer.spiffe_id.clone(),
                endpoint: peer.endpoint.clone(),
                reason: format!(
                    "offloaded heavy workload (local ram={}MB, temp={:.1}C, gpu={})",
                    local.avail_ram_mb, local.thermal_c, local.has_local_gpu
                ),
            };
        }

        if local.thermal_c >= 78.0 || local.avail_ram_mb < 1000 {
            return CognitivePlacement::DeferredLocal {
                reason: "no healthy mesh peer and local host near safety floor; deferring".into(),
            };
        }

        CognitivePlacement::LocalSovereign {
            reason: "no eligible remote peer; running throttled locally".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::holographic_spiffe_mesh::PeerRuntimeKind;

    fn sample_peer(id: &str, liveness: PeerLivenessState, ram: u64, npu: f64) -> MeshAgentMember {
        MeshAgentMember {
            node_id: id.into(),
            spiffe_id: format!("spiffe://hagibis.mesh/ns/default/agent/{id}"),
            endpoint: format!("https://{id}.local:9000"),
            runtime_kind: PeerRuntimeKind::NativeNpu,
            idle_cpu_pct: 70.0,
            idle_npu_pct: npu,
            available_ram_mb: ram,
            heartbeat_seq: 1,
            last_heartbeat_ms: 1000,
            liveness,
        }
    }

    #[test]
    fn test_sovereign_and_pii_always_stay_local() {
        let local = LocalHostHeadroom { avail_ram_mb: 900, thermal_c: 79.0, has_local_gpu: false };
        let peers = vec![sample_peer("gpu1", PeerLivenessState::Alive, 32768, 95.0)];

        let safety_req = CognitiveOffloadRequest {
            workload: CognitiveWorkloadKind::LocalSafetyGate,
            is_confidential_pii: false,
            required_ram_mb: 64,
            prefers_gpu: false,
        };
        assert!(matches!(
            CognitiveOffloadRouter::decide_placement(&safety_req, &local, &peers),
            CognitivePlacement::LocalSovereign { .. }
        ));

        let pii_req = CognitiveOffloadRequest {
            workload: CognitiveWorkloadKind::LoRaReplayTraining,
            is_confidential_pii: true,
            required_ram_mb: 4096,
            prefers_gpu: true,
        };
        // Near safety floor: PII must defer locally rather than offload remotely or OOM/overheat host.
        assert!(matches!(
            CognitiveOffloadRouter::decide_placement(&pii_req, &local, &peers),
            CognitivePlacement::DeferredLocal { .. }
        ));
        // With healthy headroom: PII stays pinned locally and never leaves the host.
        let healthy = LocalHostHeadroom { avail_ram_mb: 6000, thermal_c: 55.0, has_local_gpu: false };
        assert!(matches!(
            CognitiveOffloadRouter::decide_placement(&pii_req, &healthy, &peers),
            CognitivePlacement::LocalSovereign { .. }
        ));
    }

    #[test]
    fn test_heavy_workload_offloads_to_best_alive_peer_or_defers() {
        let local = LocalHostHeadroom { avail_ram_mb: 1500, thermal_c: 72.0, has_local_gpu: false };
        let peers = vec![
            sample_peer("dead_gpu", PeerLivenessState::Dead, 65536, 99.0),
            sample_peer("small_node", PeerLivenessState::Alive, 2048, 20.0),
            sample_peer("big_gpu", PeerLivenessState::Alive, 24576, 90.0),
        ];
        let req = CognitiveOffloadRequest {
            workload: CognitiveWorkloadKind::LoRaReplayTraining,
            is_confidential_pii: false,
            required_ram_mb: 4096,
            prefers_gpu: true,
        };
        match CognitiveOffloadRouter::decide_placement(&req, &local, &peers) {
            CognitivePlacement::RemoteMeshPeer { node_id, .. } => assert_eq!(node_id, "big_gpu"),
            other => panic!("expected RemoteMeshPeer, got {other:?}"),
        }

        let hot_local = LocalHostHeadroom { avail_ram_mb: 850, thermal_c: 79.0, has_local_gpu: false };
        assert!(matches!(
            CognitiveOffloadRouter::decide_placement(&req, &hot_local, &[]),
            CognitivePlacement::DeferredLocal { .. }
        ));
    }
}
