//! `hgb mesh worker` & `hgb mesh pair` — Turnkey remote GPU / multi-node mesh offload.

use std::path::PathBuf;

use hgb_mesh::cognitive_offload::{CognitiveOffloadClient, MeshWorkerServer, PairedMeshPeer};

use crate::cli_types::MeshSubcommand;

fn mesh_peers_path() -> PathBuf {
    hgb_core::posix_runtime::default_hgb_dir().join("mesh_peers.json")
}

pub(crate) async fn handle_mesh_command(
    action: MeshSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        MeshSubcommand::Worker {
            listen,
            gpu,
            vram_mb,
            token,
            worker_id,
        } => {
            let listener = tokio::net::TcpListener::bind(&listen).await?;
            let id = worker_id.unwrap_or_else(|| {
                format!("worker-{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
            });
            println!(
                "Listening as Hagibis mesh worker '{id}' on {listen} (gpu={gpu}, vram_mb={vram_mb})"
            );
            MeshWorkerServer::new(id, token, vram_mb, gpu)
                .serve(listener)
                .await?;
            Ok(())
        }
        MeshSubcommand::Pair { peer_addr, token } => {
            let endpoint = if peer_addr.starts_with("http://") || peer_addr.starts_with("https://") {
                peer_addr
            } else {
                format!("http://{peer_addr}")
            };
            let client = CognitiveOffloadClient::new(endpoint, token);
            let peer = client
                .pair()
                .await
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let path = mesh_peers_path();
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let mut peers: Vec<PairedMeshPeer> = std::fs::read_to_string(&path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            peers.retain(|p| p.peer_id != peer.peer_id);
            peers.push(peer.clone());
            std::fs::write(&path, serde_json::to_string_pretty(&peers)?)?;
            println!(
                "Paired mesh peer '{}' ({}, gpu={}, vram={}MB) -> {}",
                peer.peer_id,
                peer.addr,
                peer.has_gpu,
                peer.vram_mb,
                path.display()
            );
            Ok(())
        }
    }
}
