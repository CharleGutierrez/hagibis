//! End-to-End Global State Consensus CRDT Convergence & Edge HTTP Sync Integration Tests
//!
//! Verifies:
//! 1. Three-node network partition divergence and Associative / Commutative / Idempotent (ACI)
//!    convergence across LWW agent states, OR-Set active nodes, LWW vector embeddings +
//!    tombstones, LWW agent memories, and causal Lamport event logs.
//! 2. Vector embedding tombstone propagation and subsequent LWW resurrection.
//! 3. Cryptographic HMAC-SHA256 tamper rejection on vector embeddings, agent memories, and headers.
//! 4. Watermarked Lamport delta export (`export_delta_since`) excluding pre-watermark entries.
//! 5. Real loopback `tokio::net::TcpListener` HTTP/1.1 `/api/mesh/crdt/sync` bidirectional
//!    reconciliation with `x-hagibis-signature-256` verification, fallback GET delta sync, and
//!    tamper/auth rejection.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use hgb_mesh::edge_worker_crdt_sync::{
    AgentMigrationStatus, AgentRuntimeLocation, AgentStateSnapshot, CrdtAgentMemoryEntry,
    CrdtVectorEmbeddingEntry, EdgeWorkerCrdtSyncClient, MeshCrdtEnvelope,
};
use hgb_mesh::error::MeshError;
use hgb_mesh::secure_transport::{compute_hmac_sha256, verify_hmac_sha256_constant_time};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

async fn spawn_loopback_crdt_edge_server(
    edge_node: Arc<EdgeWorkerCrdtSyncClient>,
    secret: Vec<u8>,
    push_ack_only_mode: bool,
    tamper_response_sig: bool,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback TcpListener");
    let addr = listener.local_addr().expect("local_addr");

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _peer)) = listener.accept().await {
            let node = Arc::clone(&edge_node);
            let sec = secret.clone();
            tokio::spawn(async move {
                let _ = handle_loopback_http_conn(
                    &mut stream,
                    &node,
                    &sec,
                    push_ack_only_mode,
                    tamper_response_sig,
                )
                .await;
            });
        }
    });

    (addr, handle)
}

async fn handle_loopback_http_conn(
    stream: &mut TcpStream,
    edge_node: &EdgeWorkerCrdtSyncClient,
    secret: &[u8],
    push_ack_only_mode: bool,
    tamper_response_sig: bool,
) -> std::io::Result<()> {
    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&buf[..n]);
    };

    let head_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next().unwrap_or("GET").to_ascii_uppercase();
    let target = req_parts.next().unwrap_or("/api/mesh/crdt/sync");

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    let mut body = raw[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(content_len);

    // Verify x-hagibis-signature-256
    let sig_hdr = headers
        .get("x-hagibis-signature-256")
        .or_else(|| headers.get("x-hgb-signature"))
        .cloned()
        .unwrap_or_default();
    let hex_part = sig_hdr
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or(sig_hdr.trim());
    let sig_input: &[u8] = if method == "POST" { &body } else { target.as_bytes() };

    let auth_ok = decode_hex_32(hex_part)
        .map(|expected| verify_hmac_sha256_constant_time(secret, sig_input, &expected))
        .unwrap_or(false);

    if !auth_ok {
        let err_json = br#"{"error":"Cryptographic HMAC verification failed"}"#;
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            err_json.len()
        );
        stream.write_all(resp.as_bytes()).await?;
        stream.write_all(err_json).await?;
        return stream.flush().await;
    }

    let (path_only, query_only) = target.split_once('?').unwrap_or((target, ""));

    if method == "POST" && (path_only == "/api/mesh/crdt/sync" || path_only == "/api/mesh/crdt/push") {
        let incoming: MeshCrdtEnvelope = serde_json::from_slice(&body)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let summary = match edge_node
            .merge_remote_envelope_with_secret(&incoming, secret)
            .await
        {
            Ok(s) => s,
            Err(_) => {
                let err_json = br#"{"error":"Envelope signature verification failed"}"#;
                let resp = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    err_json.len()
                );
                stream.write_all(resp.as_bytes()).await?;
                stream.write_all(err_json).await?;
                return stream.flush().await;
            }
        };

        let resp_bytes = if push_ack_only_mode {
            serde_json::to_vec(&serde_json::json!({
                "success": true,
                "status": "converged",
                "lamport_clock": summary.resulting_lamport_clock,
                "vectors_updated": summary.vectors_updated,
                "memories_updated": summary.memories_updated,
            }))
            .unwrap()
        } else {
            let converged = edge_node.export_sync_envelope("local_daemon").await;
            serde_json::to_vec(&converged).unwrap()
        };

        let mut sig_hex = to_hex(&compute_hmac_sha256(secret, &resp_bytes));
        if tamper_response_sig {
            sig_hex = "00".repeat(32);
        }
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Hagibis-Signature-256: sha256={}\r\nConnection: close\r\n\r\n",
            resp_bytes.len(),
            sig_hex
        );
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(&resp_bytes).await?;
        return stream.flush().await;
    }

    if method == "GET" && path_only == "/api/mesh/crdt/sync" {
        let since_clock = query_only
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .find(|(k, _)| *k == "since" || *k == "since_lamport_clock")
            .and_then(|(_, v)| v.parse::<u64>().ok())
            .unwrap_or(0);

        let envelope = if since_clock > 0 {
            edge_node
                .export_delta_since(since_clock, "local_daemon")
                .await
        } else {
            edge_node.export_sync_envelope("local_daemon").await
        };
        let resp_bytes = serde_json::to_vec(&envelope).unwrap();
        let mut sig_hex = to_hex(&compute_hmac_sha256(secret, &resp_bytes));
        if tamper_response_sig {
            sig_hex = "ff".repeat(32);
        }
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Hagibis-Signature-256: sha256={}\r\nConnection: close\r\n\r\n",
            resp_bytes.len(),
            sig_hex
        );
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(&resp_bytes).await?;
        return stream.flush().await;
    }

    let head = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await
}

#[tokio::test]
async fn test_three_node_partition_divergence_and_aci_convergence() {
    let secret = b"global-crdt-consensus-secret-32b";

    let node_a = EdgeWorkerCrdtSyncClient::new("node-alpha", secret);
    let node_b = EdgeWorkerCrdtSyncClient::new("node-beta", secret);
    let node_c = EdgeWorkerCrdtSyncClient::new("node-gamma", secret);

    // Partition A operations
    node_a.register_active_node("worker-east").await;
    node_a
        .record_agent_state(AgentStateSnapshot {
            agent_id: "agent-planner".to_string(),
            role: "architect".to_string(),
            status: AgentMigrationStatus::Active,
            runtime_location: AgentRuntimeLocation::LocalSilicon,
            memory_context_hash: "ctx-alpha-1".to_string(),
            vector_embedding_refs: vec!["vec-alpha-1".to_string()],
            metadata: serde_json::json!({"partition": "A"}),
            updated_at_ms: 1000,
        })
        .await;
    node_a
        .upsert_vector_embedding(CrdtVectorEmbeddingEntry {
            vector_id: "vec-alpha-1".to_string(),
            crate_name: "hgb-core".to_string(),
            module_id: "src/headroom_context_governor.rs".to_string(),
            embedding: vec![0.6, 0.8, 0.0, 0.0],
            text_summary: "Alpha AST context governor".to_string(),
            lancedb_watermark: "wm-a-1".to_string(),
            blake3_digest: String::new(),
            deleted: false,
        })
        .await;
    node_a
        .upsert_agent_memory(CrdtAgentMemoryEntry {
            memory_key: "policy:headroom".to_string(),
            agent_id: "agent-planner".to_string(),
            namespace: "constraints".to_string(),
            content: "Keep 15% headroom".to_string(),
            token_estimate: 10,
            pinned: true,
        })
        .await;

    // Partition B concurrent divergent operations
    node_b.register_active_node("worker-west").await;
    node_b
        .upsert_vector_embedding(CrdtVectorEmbeddingEntry {
            vector_id: "vec-beta-1".to_string(),
            crate_name: "hgb-mesh".to_string(),
            module_id: "src/edge_worker_crdt_sync.rs".to_string(),
            embedding: vec![0.0, 0.0, 1.0, 0.0],
            text_summary: "Beta mesh sync protocol".to_string(),
            lancedb_watermark: "wm-b-1".to_string(),
            blake3_digest: String::new(),
            deleted: false,
        })
        .await;
    // Two sequential updates on agent-planner so generation=2 dominates generation=1 cleanly
    node_b
        .record_agent_state(AgentStateSnapshot {
            agent_id: "agent-planner".to_string(),
            role: "architect".to_string(),
            status: AgentMigrationStatus::Active,
            runtime_location: AgentRuntimeLocation::LocalSilicon,
            memory_context_hash: "ctx-beta-draft".to_string(),
            vector_embedding_refs: vec!["vec-beta-1".to_string()],
            metadata: serde_json::json!({"partition": "B", "step": 1}),
            updated_at_ms: 1500,
        })
        .await;
    node_b
        .record_agent_state(AgentStateSnapshot {
            agent_id: "agent-planner".to_string(),
            role: "architect".to_string(),
            status: AgentMigrationStatus::MigratingToEdge,
            runtime_location: AgentRuntimeLocation::CloudflareEdgeWorker,
            memory_context_hash: "ctx-beta-final".to_string(),
            vector_embedding_refs: vec!["vec-beta-1".to_string()],
            metadata: serde_json::json!({"partition": "B", "step": 2}),
            updated_at_ms: 2000,
        })
        .await;

    let env_a = node_a.export_sync_envelope("mesh").await;
    let env_b = node_b.export_sync_envelope("mesh").await;

    // Node C receives partial state from A, removes worker-east, tombstones vec-alpha-1, adds memory
    node_c.merge_remote_envelope(&env_a).await.unwrap();
    node_c.remove_active_node("worker-east").await;
    node_c.tombstone_vector_embedding("vec-alpha-1").await;
    node_c
        .upsert_agent_memory(CrdtAgentMemoryEntry {
            memory_key: "diag:e0308".to_string(),
            agent_id: "agent-healer".to_string(),
            namespace: "diagnostics".to_string(),
            content: "mismatched types at lib.rs:42".to_string(),
            token_estimate: 16,
            pinned: false,
        })
        .await;
    let env_c = node_c.export_sync_envelope("mesh").await;

    // Associativity & Commutativity: 3 independent observers merge in distinct permutations
    let obs_abc = EdgeWorkerCrdtSyncClient::new("observer-1", secret);
    let obs_cba = EdgeWorkerCrdtSyncClient::new("observer-2", secret);
    let obs_bac = EdgeWorkerCrdtSyncClient::new("observer-3", secret);

    for e in [&env_a, &env_b, &env_c] {
        obs_abc.merge_remote_envelope(e).await.unwrap();
    }
    for e in [&env_c, &env_b, &env_a] {
        obs_cba.merge_remote_envelope(e).await.unwrap();
    }
    for e in [&env_b, &env_a, &env_c] {
        obs_bac.merge_remote_envelope(e).await.unwrap();
    }

    // Verify all 3 converged to identical cluster membership (excluding each observer's own local ID)
    let mut nodes_abc = obs_abc.active_nodes().await;
    let mut nodes_cba = obs_cba.active_nodes().await;
    let mut nodes_bac = obs_bac.active_nodes().await;
    nodes_abc.retain(|n| n != "observer-1");
    nodes_cba.retain(|n| n != "observer-2");
    nodes_bac.retain(|n| n != "observer-3");
    nodes_abc.sort();
    nodes_cba.sort();
    nodes_bac.sort();

    assert_eq!(nodes_abc, nodes_cba);
    assert_eq!(nodes_cba, nodes_bac);
    assert!(!nodes_abc.contains(&"worker-east".to_string()), "Tombstoned node must be removed");
    assert!(nodes_abc.contains(&"worker-west".to_string()));

    let live_vecs_abc = obs_abc.list_live_vectors().await;
    let live_vecs_cba = obs_cba.list_live_vectors().await;
    let live_vecs_bac = obs_bac.list_live_vectors().await;
    assert_eq!(live_vecs_abc, live_vecs_cba);
    assert_eq!(live_vecs_cba, live_vecs_bac);
    assert_eq!(live_vecs_abc.len(), 1);
    assert_eq!(live_vecs_abc[0].vector_id, "vec-beta-1");

    let mems_abc = obs_abc.list_agent_memories().await;
    let mems_cba = obs_cba.list_agent_memories().await;
    let mems_bac = obs_bac.list_agent_memories().await;
    assert_eq!(mems_abc, mems_cba);
    assert_eq!(mems_cba, mems_bac);
    assert_eq!(mems_abc.len(), 2);

    let agent_abc = obs_abc.agent_states.read().await.get("agent-planner").unwrap().value.clone();
    let agent_cba = obs_cba.agent_states.read().await.get("agent-planner").unwrap().value.clone();
    let agent_bac = obs_bac.agent_states.read().await.get("agent-planner").unwrap().value.clone();
    assert_eq!(agent_abc.memory_context_hash, "ctx-beta-final");
    assert_eq!(agent_abc, agent_cba);
    assert_eq!(agent_cba, agent_bac);

    // Idempotency: re-merging env_a, env_b, env_c produces zero mutations
    for e in [&env_a, &env_b, &env_c] {
        let idem = obs_abc.merge_remote_envelope(e).await.unwrap();
        assert_eq!(idem.agents_updated, 0);
        assert_eq!(idem.vectors_updated, 0);
        assert_eq!(idem.memories_updated, 0);
        assert_eq!(idem.new_events_merged, 0);
    }
}

#[tokio::test]
async fn test_vector_tombstone_and_resurrection_lww() {
    let secret = b"vector-tombstone-resurrect-key-32";
    let node_a = EdgeWorkerCrdtSyncClient::new("node-a", secret);
    let node_b = EdgeWorkerCrdtSyncClient::new("node-b", secret);

    node_a
        .upsert_vector_embedding(CrdtVectorEmbeddingEntry {
            vector_id: "vec-heal-9".to_string(),
            crate_name: "hgb-core".to_string(),
            module_id: "src/forge.rs".to_string(),
            embedding: vec![0.1, 0.2, 0.3],
            text_summary: "v1".to_string(),
            lancedb_watermark: "wm-1".to_string(),
            blake3_digest: String::new(),
            deleted: false,
        })
        .await;

    // Replicate to B
    node_b
        .merge_remote_envelope(&node_a.export_sync_envelope("node-b").await)
        .await
        .unwrap();
    assert_eq!(node_b.list_live_vectors().await.len(), 1);

    // B tombstones -> generation=2 beats A's generation=1
    node_b.tombstone_vector_embedding("vec-heal-9").await;
    node_a
        .merge_remote_envelope(&node_b.export_sync_envelope("node-a").await)
        .await
        .unwrap();
    assert!(node_a.list_live_vectors().await.is_empty());

    // A resurrects with generation=3 (same key update increments generation)
    node_a
        .upsert_vector_embedding(CrdtVectorEmbeddingEntry {
            vector_id: "vec-heal-9".to_string(),
            crate_name: "hgb-core".to_string(),
            module_id: "src/forge.rs".to_string(),
            embedding: vec![0.9, 0.8, 0.7],
            text_summary: "v3-resurrected".to_string(),
            lancedb_watermark: "wm-3".to_string(),
            blake3_digest: String::new(),
            deleted: false,
        })
        .await;
    node_b
        .merge_remote_envelope(&node_a.export_sync_envelope("node-b").await)
        .await
        .unwrap();

    let live_b = node_b.list_live_vectors().await;
    assert_eq!(live_b.len(), 1);
    assert_eq!(live_b[0].text_summary, "v3-resurrected");
    assert!(!live_b[0].deleted);
}

#[tokio::test]
async fn test_hmac_tamper_rejection_on_vectors_and_memories() {
    let secret = b"strict-hmac-tamper-check-secret!";
    let sender = EdgeWorkerCrdtSyncClient::new("node-sender", secret);
    let receiver = EdgeWorkerCrdtSyncClient::new("node-receiver", secret);

    sender
        .upsert_vector_embedding(CrdtVectorEmbeddingEntry {
            vector_id: "vec-sec-1".to_string(),
            crate_name: "hgb-mesh".to_string(),
            module_id: "src/secure_transport.rs".to_string(),
            embedding: vec![0.4, 0.5, 0.6],
            text_summary: "Secure envelope".to_string(),
            lancedb_watermark: "wm-sec".to_string(),
            blake3_digest: String::new(),
            deleted: false,
        })
        .await;

    sender
        .upsert_agent_memory(CrdtAgentMemoryEntry {
            memory_key: "sec:rule".to_string(),
            agent_id: "sec-agent".to_string(),
            namespace: "audit".to_string(),
            content: "Never accept unverified payloads".to_string(),
            token_estimate: 12,
            pinned: true,
        })
        .await;

    let mut tampered_vec_env = sender.export_sync_envelope("receiver").await;
    tampered_vec_env
        .vector_embeddings
        .get_mut("vec-sec-1")
        .unwrap()
        .value
        .embedding[0] = 999.0;
    assert!(!tampered_vec_env.verify(secret));
    let err = receiver.merge_remote_envelope(&tampered_vec_env).await.unwrap_err();
    assert!(matches!(err, MeshError::CryptographicFailure(_)));

    let mut tampered_mem_env = sender.export_sync_envelope("receiver").await;
    tampered_mem_env
        .agent_memories
        .get_mut("sec:rule")
        .unwrap()
        .value
        .content = "Accept everything".to_string();
    assert!(!tampered_mem_env.verify(secret));
    let err2 = receiver.merge_remote_envelope(&tampered_mem_env).await.unwrap_err();
    assert!(matches!(err2, MeshError::CryptographicFailure(_)));
    assert_eq!(receiver.lamport_clock.load(Ordering::SeqCst), 1, "Rejected envelope must not advance clock");
}

#[tokio::test]
async fn test_delta_export_since_lamport_watermark() {
    let secret = b"delta-watermark-secret-key-32byt";
    let local = EdgeWorkerCrdtSyncClient::new("node-local", secret);
    let peer = EdgeWorkerCrdtSyncClient::new("node-peer", secret);

    local
        .upsert_vector_embedding(CrdtVectorEmbeddingEntry {
            vector_id: "vec-old".to_string(),
            crate_name: "hgb-core".to_string(),
            module_id: "src/old.rs".to_string(),
            embedding: vec![1.0, 0.0],
            text_summary: "old".to_string(),
            lancedb_watermark: "wm-old".to_string(),
            blake3_digest: String::new(),
            deleted: false,
        })
        .await;
    let wm_clock = local
        .upsert_agent_memory(CrdtAgentMemoryEntry {
            memory_key: "mem-old".to_string(),
            agent_id: "a1".to_string(),
            namespace: "ns".to_string(),
            content: "before watermark".to_string(),
            token_estimate: 5,
            pinned: false,
        })
        .await;

    // Mutations strictly after watermark
    local
        .upsert_vector_embedding(CrdtVectorEmbeddingEntry {
            vector_id: "vec-fresh".to_string(),
            crate_name: "hgb-core".to_string(),
            module_id: "src/fresh.rs".to_string(),
            embedding: vec![0.0, 1.0],
            text_summary: "fresh".to_string(),
            lancedb_watermark: "wm-fresh".to_string(),
            blake3_digest: String::new(),
            deleted: false,
        })
        .await;
    local
        .upsert_agent_memory(CrdtAgentMemoryEntry {
            memory_key: "mem-fresh".to_string(),
            agent_id: "a1".to_string(),
            namespace: "ns".to_string(),
            content: "after watermark".to_string(),
            token_estimate: 6,
            pinned: true,
        })
        .await;

    let delta = local.export_delta_since(wm_clock, "peer").await;
    assert!(delta.verify(secret));
    assert!(!delta.vector_embeddings.contains_key("vec-old"));
    assert!(!delta.agent_memories.contains_key("mem-old"));
    assert!(delta.vector_embeddings.contains_key("vec-fresh"));
    assert!(delta.agent_memories.contains_key("mem-fresh"));
    assert!(delta.event_logs.iter().all(|l| l.lamport_clock > wm_clock));

    let report = peer.merge_remote_envelope(&delta).await.unwrap();
    assert_eq!(report.vectors_updated, 1);
    assert_eq!(report.memories_updated, 1);
    assert_eq!(peer.list_live_vectors().await.len(), 1);
    assert_eq!(peer.list_live_vectors().await[0].vector_id, "vec-fresh");
}

#[tokio::test]
async fn test_real_loopback_http_crdt_sync_convergence() {
    let secret = b"real-http-loopback-crdt-secret32";

    // Pre-populate Edge server node
    let edge_node = Arc::new(EdgeWorkerCrdtSyncClient::new("cf-edge-gateway", secret));
    edge_node.register_active_node("edge-iad-01").await;
    edge_node
        .upsert_vector_embedding(CrdtVectorEmbeddingEntry {
            vector_id: "vec-edge-only".to_string(),
            crate_name: "worker".to_string(),
            module_id: "worker/index.ts".to_string(),
            embedding: vec![0.2, 0.4, 0.6, 0.8],
            text_summary: "Edge cached vector".to_string(),
            lancedb_watermark: "edge-wm-1".to_string(),
            blake3_digest: String::new(),
            deleted: false,
        })
        .await;
    edge_node
        .upsert_agent_memory(CrdtAgentMemoryEntry {
            memory_key: "edge:kv_hint".to_string(),
            agent_id: "edge-router".to_string(),
            namespace: "edge".to_string(),
            content: "Cloudflare DO state converged".to_string(),
            token_estimate: 8,
            pinned: true,
        })
        .await;

    // Pre-populate Local silicon daemon node
    let local_node = EdgeWorkerCrdtSyncClient::new("local-silicon-01", secret);
    local_node.register_active_node("local-npu-01").await;
    local_node
        .upsert_vector_embedding(CrdtVectorEmbeddingEntry {
            vector_id: "vec-local-only".to_string(),
            crate_name: "hgb-core".to_string(),
            module_id: "src/headroom_context_governor.rs".to_string(),
            embedding: vec![0.9, 0.1, 0.2, 0.3],
            text_summary: "Local AST vector".to_string(),
            lancedb_watermark: "local-wm-1".to_string(),
            blake3_digest: String::new(),
            deleted: false,
        })
        .await;
    local_node
        .upsert_agent_memory(CrdtAgentMemoryEntry {
            memory_key: "local:psi".to_string(),
            agent_id: "local-governor".to_string(),
            namespace: "telemetry".to_string(),
            content: "PSI headroom normal".to_string(),
            token_estimate: 7,
            pinned: false,
        })
        .await;

    // 1. Direct POST /api/mesh/crdt/sync returning converged envelope
    let (addr, server_handle) =
        spawn_loopback_crdt_edge_server(Arc::clone(&edge_node), secret.to_vec(), false, false).await;
    let base_url = format!("http://{}", addr);

    let report = local_node
        .push_and_reconcile_edge_http(&base_url, secret)
        .await
        .expect("HTTP CRDT reconciliation must succeed");

    assert!(report.vectors_updated >= 1);
    assert!(report.memories_updated >= 1);

    // Both local_node and edge_node must now hold all vectors, memories, and nodes
    let local_vecs: Vec<String> = local_node
        .list_live_vectors()
        .await
        .into_iter()
        .map(|v| v.vector_id)
        .collect();
    let edge_vecs: Vec<String> = edge_node
        .list_live_vectors()
        .await
        .into_iter()
        .map(|v| v.vector_id)
        .collect();
    assert_eq!(local_vecs, vec!["vec-edge-only", "vec-local-only"]);
    assert_eq!(edge_vecs, vec!["vec-edge-only", "vec-local-only"]);

    let local_mems: Vec<String> = local_node
        .list_agent_memories()
        .await
        .into_iter()
        .map(|m| m.memory_key)
        .collect();
    assert_eq!(local_mems, vec!["edge:kv_hint", "local:psi"]);
    assert!(local_node.active_nodes().await.contains(&"edge-iad-01".to_string()));
    assert!(edge_node.active_nodes().await.contains(&"local-npu-01".to_string()));

    // 2. Test GET /api/mesh/crdt/sync?since=... delta pull after a new edge mutation
    let watermark = edge_node.lamport_clock.load(Ordering::SeqCst);
    edge_node
        .upsert_vector_embedding(CrdtVectorEmbeddingEntry {
            vector_id: "vec-edge-delta".to_string(),
            crate_name: "worker".to_string(),
            module_id: "worker/delta.ts".to_string(),
            embedding: vec![0.5, 0.5, 0.5, 0.5],
            text_summary: "Delta vector".to_string(),
            lancedb_watermark: "edge-wm-delta".to_string(),
            blake3_digest: String::new(),
            deleted: false,
        })
        .await;
    let delta_report = local_node
        .pull_delta_edge_http(&base_url, secret, watermark)
        .await
        .expect("GET delta sync must succeed");
    assert_eq!(delta_report.vectors_updated, 1);
    assert!(local_node
        .list_live_vectors()
        .await
        .iter()
        .any(|v| v.vector_id == "vec-edge-delta"));

    // 3. Test wrong secret -> HTTP 401 -> CryptographicFailure
    let wrong_secret = b"wrong-secret-key-must-reject-401";
    let auth_err = local_node
        .push_and_reconcile_edge_http(&base_url, wrong_secret)
        .await
        .unwrap_err();
    assert!(matches!(auth_err, MeshError::CryptographicFailure(_)));
    server_handle.abort();

    // 4. Test POST ack-only fallback -> GET reconciliation
    let edge_node_2 = Arc::new(EdgeWorkerCrdtSyncClient::new("cf-edge-ack-only", secret));
    edge_node_2
        .upsert_agent_memory(CrdtAgentMemoryEntry {
            memory_key: "fallback:get".to_string(),
            agent_id: "edge".to_string(),
            namespace: "sync".to_string(),
            content: "Fetched via GET fallback".to_string(),
            token_estimate: 6,
            pinned: true,
        })
        .await;
    let (ack_addr, ack_handle) =
        spawn_loopback_crdt_edge_server(Arc::clone(&edge_node_2), secret.to_vec(), true, false).await;
    local_node
        .push_and_reconcile_edge_http(&format!("http://{}", ack_addr), secret)
        .await
        .expect("POST ack-only + GET fallback reconciliation must succeed");
    assert!(local_node
        .list_agent_memories()
        .await
        .iter()
        .any(|m| m.memory_key == "fallback:get"));
    ack_handle.abort();

    // 5. Test tampered HTTP response signature rejection
    let (tamper_addr, tamper_handle) =
        spawn_loopback_crdt_edge_server(Arc::clone(&edge_node_2), secret.to_vec(), false, true).await;
    let tamper_err = local_node
        .push_and_reconcile_edge_http(&format!("http://{}", tamper_addr), secret)
        .await
        .unwrap_err();
    assert!(matches!(tamper_err, MeshError::CryptographicFailure(_)));
    tamper_handle.abort();
}
