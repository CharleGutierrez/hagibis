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

    #[tokio::test]
    async fn test_loopback_mesh_pair_dispatch_pii_airgap_and_fallback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = MeshWorkerServer::new("worker-gpu-1", "tok-secret-mesh-1", 16384, true);
        let handle = tokio::spawn(async move {
            let _ = server.serve(listener).await;
        });

        let client = CognitiveOffloadClient::new(format!("http://{addr}"), "tok-secret-mesh-1");
        let paired = client.pair().await.expect("pair succeeds");
        assert_eq!(paired.peer_id, "worker-gpu-1");
        assert!(paired.has_gpu);
        assert!(paired.alive);

        let req = MeshOffloadJobRequest::new(
            "job-1",
            CognitiveWorkloadKind::HeavySystem2Search,
            r#"{"depth":4}"#,
            false,
        );
        let res = client.dispatch_or_fallback(&req).await.expect("remote dispatch ok");
        assert!(res.executed_remotely);
        assert_eq!(res.worker_id, "worker-gpu-1");
        assert!(res.verify_digest());

        let pii_req = MeshOffloadJobRequest::new(
            "job-pii",
            CognitiveWorkloadKind::LoRaReplayTraining,
            r#"{"secret":"ssn-000"}"#,
            true,
        );
        let pii_res = client.dispatch_or_fallback(&pii_req).await.expect("pii stays local");
        assert!(!pii_res.executed_remotely);
        assert!(pii_res.verify_digest());

        handle.abort();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let dead_res = client.dispatch_or_fallback(&req).await.expect("fallback succeeds");
        assert!(!dead_res.executed_remotely);
        assert!(dead_res.verify_digest());
    }
}

/// Turnkey paired peer descriptor persisted on control host (`hgb mesh pair`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairedMeshPeer {
    pub peer_id: String,
    pub addr: String,
    pub token_blake3: String,
    pub vram_mb: u64,
    pub has_gpu: bool,
    pub alive: bool,
    pub paired_at_epoch_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshOffloadJobRequest {
    pub job_id: String,
    pub workload_kind: CognitiveWorkloadKind,
    pub payload_json: String,
    pub payload_blake3: String,
    pub is_confidential_pii: bool,
}

impl MeshOffloadJobRequest {
    pub fn new(
        job_id: impl Into<String>,
        workload_kind: CognitiveWorkloadKind,
        payload_json: impl Into<String>,
        is_confidential_pii: bool,
    ) -> Self {
        let payload = payload_json.into();
        let payload_blake3 = blake3::hash(payload.as_bytes()).to_hex().to_string();
        Self {
            job_id: job_id.into(),
            workload_kind,
            payload_json: payload,
            payload_blake3,
            is_confidential_pii,
        }
    }

    pub fn verify_digest(&self) -> bool {
        blake3::hash(self.payload_json.as_bytes()).to_hex().as_str() == self.payload_blake3
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshOffloadJobResult {
    pub job_id: String,
    pub worker_id: String,
    pub result_json: String,
    pub result_blake3: String,
    pub executed_remotely: bool,
}

impl MeshOffloadJobResult {
    pub fn new(
        job_id: impl Into<String>,
        worker_id: impl Into<String>,
        result_json: impl Into<String>,
        executed_remotely: bool,
    ) -> Self {
        let result = result_json.into();
        let result_blake3 = blake3::hash(result.as_bytes()).to_hex().to_string();
        Self {
            job_id: job_id.into(),
            worker_id: worker_id.into(),
            result_json: result,
            result_blake3,
            executed_remotely,
        }
    }

    pub fn verify_digest(&self) -> bool {
        blake3::hash(self.result_json.as_bytes()).to_hex().as_str() == self.result_blake3
    }
}

fn now_epoch_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn constant_time_token_eq(a: &str, b: &str) -> bool {
    blake3::hash(a.as_bytes()) == blake3::hash(b.as_bytes())
}

/// Lightweight dependency-free HTTP/1.1 remote mesh worker (`hgb mesh worker`).
pub struct MeshWorkerServer {
    worker_id: String,
    pairing_token: String,
    vram_mb: u64,
    has_gpu: bool,
}

impl MeshWorkerServer {
    pub fn new(
        worker_id: impl Into<String>,
        pairing_token: impl Into<String>,
        vram_mb: u64,
        has_gpu: bool,
    ) -> Self {
        Self {
            worker_id: worker_id.into(),
            pairing_token: pairing_token.into(),
            vram_mb,
            has_gpu,
        }
    }

    pub async fn serve(self, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let (mut stream, _) = listener.accept().await?;
            let worker_id = self.worker_id.clone();
            let token = self.pairing_token.clone();
            let vram_mb = self.vram_mb;
            let has_gpu = self.has_gpu;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let Ok(n) = stream.read(&mut buf).await else { return; };
                if n == 0 { return; }
                let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                let mut parts = raw.splitn(2, "\r\n\r\n");
                let headers = parts.next().unwrap_or("");
                let body = parts.next().unwrap_or("");
                let first_line = headers.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("");
                let auth_hdr = headers
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    .and_then(|l| l.split_once(':').map(|(_, v)| v.trim()))
                    .and_then(|v| v.strip_prefix("Bearer "))
                    .unwrap_or("");

                let (status, resp_body) = if !constant_time_token_eq(auth_hdr, &token) {
                    ("403 Forbidden", serde_json::json!({"error":"invalid pairing token"}).to_string())
                } else if path == "/mesh/pair" {
                    let peer = PairedMeshPeer {
                        peer_id: worker_id,
                        addr: "loopback".into(),
                        token_blake3: blake3::hash(token.as_bytes()).to_hex().to_string(),
                        vram_mb,
                        has_gpu,
                        alive: true,
                        paired_at_epoch_s: now_epoch_s(),
                    };
                    ("200 OK", serde_json::to_string(&peer).unwrap_or_default())
                } else if path == "/mesh/execute" {
                    match serde_json::from_str::<MeshOffloadJobRequest>(body) {
                        Ok(job) if !job.is_confidential_pii && job.verify_digest() => {
                            let out = serde_json::json!({
                                "status": "completed",
                                "job_id": job.job_id,
                                "payload_blake3": job.payload_blake3,
                            })
                            .to_string();
                            let res = MeshOffloadJobResult::new(job.job_id, worker_id, out, true);
                            ("200 OK", serde_json::to_string(&res).unwrap_or_default())
                        }
                        Ok(job) if job.is_confidential_pii => (
                            "403 Forbidden",
                            serde_json::json!({"error":"worker refuses confidential PII payload"}).to_string(),
                        ),
                        _ => (
                            "400 Bad Request",
                            serde_json::json!({"error":"invalid job payload or BLAKE3 mismatch"}).to_string(),
                        ),
                    }
                } else {
                    ("404 Not Found", serde_json::json!({"error":"unknown endpoint"}).to_string())
                };
                let http_resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(http_resp.as_bytes()).await;
            });
        }
    }
}

/// Control-plane client dispatching non-PII jobs to a paired `MeshWorkerServer`
/// with strict PII airgap pinning and automatic local fallback on disconnect.
pub struct CognitiveOffloadClient {
    pub endpoint: String,
    pub pairing_token: String,
}

impl CognitiveOffloadClient {
    pub fn new(endpoint: impl Into<String>, pairing_token: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            pairing_token: pairing_token.into(),
        }
    }

    async fn http_post_json(&self, path: &str, body: &str) -> Result<String, String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let host_port = self
            .endpoint
            .strip_prefix("http://")
            .unwrap_or(&self.endpoint)
            .trim_end_matches('/');
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::net::TcpStream::connect(host_port),
        )
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.pairing_token,
            body.len()
        );
        stream.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.map_err(|e| e.to_string())?;
        let raw = String::from_utf8_lossy(&resp).to_string();
        let mut parts = raw.splitn(2, "\r\n\r\n");
        let head = parts.next().unwrap_or("");
        let body_out = parts.next().unwrap_or("").to_string();
        if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
            return Err(format!("remote error: {head} {body_out}"));
        }
        Ok(body_out)
    }

    pub async fn pair(&self) -> Result<PairedMeshPeer, String> {
        let body = self.http_post_json("/mesh/pair", "{}").await?;
        let mut peer: PairedMeshPeer =
            serde_json::from_str(&body).map_err(|e| e.to_string())?;
        peer.addr = self.endpoint.clone();
        Ok(peer)
    }

    pub async fn dispatch_or_fallback(
        &self,
        req: &MeshOffloadJobRequest,
    ) -> Result<MeshOffloadJobResult, String> {
        if req.is_confidential_pii || req.workload_kind.must_stay_local() {
            return Ok(MeshOffloadJobResult::new(
                &req.job_id,
                "local-sovereign",
                serde_json::json!({"status":"executed_local_airgap"}).to_string(),
                false,
            ));
        }
        let body = serde_json::to_string(req).map_err(|e| e.to_string())?;
        match self.http_post_json("/mesh/execute", &body).await {
            Ok(resp_body) => {
                let res: MeshOffloadJobResult =
                    serde_json::from_str(&resp_body).map_err(|e| e.to_string())?;
                if !res.verify_digest() {
                    return Err("remote worker result BLAKE3 verification failed".into());
                }
                Ok(res)
            }
            Err(_) => Ok(MeshOffloadJobResult::new(
                &req.job_id,
                "local-fallback",
                serde_json::json!({"status":"deferred_local_peer_disconnected"}).to_string(),
                false,
            )),
        }
    }
}
