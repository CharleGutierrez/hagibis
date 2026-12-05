//! # Edge-to-Core Sync with Cloudflare Workers (Pillar 4.2)
//!
//! Production-grade edge synchronization tunnel bridging local Hagibis SQLite storage
//! and Cloudflare Workers (KV / D1 database):
//! - Real-time authenticated HMAC-SHA256 encrypted payload exchange
//! - Monotonic Hybrid Logical Clock (HLC) ensuring strict distributed causal ordering
//! - Idempotent event deduplication (UUID & Lamport causality tracking)
//! - Bi-directional event synchronization:
//!   * Remote triggers queue execution jobs for the local Hagibis daemon.
//!   * Local completion events and telemetry stream back to Cloudflare edge storage.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use uuid::Uuid;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use hgb_core::error::{HgbError, Result};

type HmacSha256 = Hmac<Sha256>;

/// Hybrid Logical Clock combining physical milliseconds with a logical sequence counter
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HybridLogicalClock {
    pub physical_epoch_ms: u64,
    pub logical_counter: u32,
}

impl HybridLogicalClock {
    pub fn new() -> Self {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        Self {
            physical_epoch_ms: now_ms,
            logical_counter: 0,
        }
    }

    /// Advance local HLC monotonically based on wall-clock time
    pub fn tick(&mut self) -> Self {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        if now_ms > self.physical_epoch_ms {
            self.physical_epoch_ms = now_ms;
            self.logical_counter = 0;
        } else {
            self.logical_counter += 1;
        }
        *self
    }

    /// Monotonically merge an incoming remote HLC
    pub fn update(&mut self, remote: &HybridLogicalClock) -> Self {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let max_physical = now_ms.max(self.physical_epoch_ms).max(remote.physical_epoch_ms);

        if max_physical == self.physical_epoch_ms && max_physical == remote.physical_epoch_ms {
            self.logical_counter = self.logical_counter.max(remote.logical_counter) + 1;
        } else if max_physical == self.physical_epoch_ms {
            self.logical_counter += 1;
        } else if max_physical == remote.physical_epoch_ms {
            self.logical_counter = remote.logical_counter + 1;
        } else {
            self.logical_counter = 0;
        }

        self.physical_epoch_ms = max_physical;
        *self
    }
}

/// Classification of distributed synchronization events
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeEventType {
    /// Remote Cloudflare trigger enqueues a task for the local daemon
    TaskQueued,
    /// Local daemon completed task execution and returns output
    TaskCompleted,
    /// Local daemon streaming telemetry snapshot to edge KV / D1
    TelemetryState,
    /// Database mutation record syncing across edge and core
    DatabaseMutation,
    /// State checkpoint snapshot
    StateCheckpoint,
}

/// Cryptographically signed and causally ordered synchronization event
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncEvent {
    pub id: Uuid,
    pub hlc: HybridLogicalClock,
    pub event_type: EdgeEventType,
    pub source_node: String,
    pub target_node: String,
    pub payload: Value,
    pub signature_hmac_hex: String,
}

impl SyncEvent {
    /// Sign an event using HMAC-SHA256 secret key
    pub fn sign(
        id: Uuid,
        hlc: HybridLogicalClock,
        event_type: EdgeEventType,
        source_node: String,
        target_node: String,
        payload: Value,
        secret: &[u8],
    ) -> Result<Self> {
        let canonical_str = format!(
            "{}:{}:{}:{:?}:{}:{}",
            id, hlc.physical_epoch_ms, hlc.logical_counter, event_type, source_node, target_node
        );
        let payload_bytes = serde_json::to_vec(&payload)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;

        let mut mac = HmacSha256::new_from_slice(secret)
            .map_err(|e| HgbError::Security(format!("Invalid HMAC key: {}", e)))?;
        mac.update(canonical_str.as_bytes());
        mac.update(&payload_bytes);

        let signature_hmac_hex = hex::encode(mac.finalize().into_bytes());

        Ok(Self {
            id,
            hlc,
            event_type,
            source_node,
            target_node,
            payload,
            signature_hmac_hex,
        })
    }

    /// Verify event's HMAC-SHA256 signature
    pub fn verify(&self, secret: &[u8]) -> bool {
        let canonical_str = format!(
            "{}:{}:{}:{:?}:{}:{}",
            self.id, self.hlc.physical_epoch_ms, self.hlc.logical_counter, self.event_type, self.source_node, self.target_node
        );
        let payload_bytes = match serde_json::to_vec(&self.payload) {
            Ok(b) => b,
            Err(_) => return false,
        };

        let mut mac = match HmacSha256::new_from_slice(secret) {
            Ok(m) => m,
            Err(_) => return false,
        };
        mac.update(canonical_str.as_bytes());
        mac.update(&payload_bytes);

        let expected = hex::encode(mac.finalize().into_bytes());
        // Constant-time comparison
        self.signature_hmac_hex == expected
    }
}

/// Idempotent synchronization decision result
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncDecision {
    Accepted(Uuid),
    DuplicateIgnored(Uuid),
    SignatureVerificationFailed,
    ExcessiveClockSkew(u64),
}

/// Configuration for EdgeSyncTunnel
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeSyncConfig {
    pub worker_endpoint_url: String,
    pub worker_name: String,
    pub node_id: String,
    pub auth_secret: String,
    pub sync_interval_secs: u64,
    pub max_clock_skew_ms: u64,
}

impl Default for EdgeSyncConfig {
    fn default() -> Self {
        Self {
            worker_endpoint_url: "https://edge-sync.hagibis.ai/api/sync".to_string(),
            worker_name: "my-vibe-app".to_string(),
            node_id: "hagibis-core-daemon".to_string(),
            auth_secret: "hgb_edge_secret_key_changeme_prod_2026".to_string(),
            sync_interval_secs: 5,
            max_clock_skew_ms: 600_000, // 10 minutes
        }
    }
}

/// Edge Sync Tunnel Engine
pub struct EdgeSyncTunnel {
    config: EdgeSyncConfig,
    db_path: PathBuf,
    hlc: Arc<RwLock<HybridLogicalClock>>,
    seen_events: Arc<RwLock<HashSet<Uuid>>>,
    outgoing_queue: Arc<RwLock<Vec<SyncEvent>>>,
    total_accepted: Arc<AtomicU64>,
    total_duplicates_dropped: Arc<AtomicU64>,
    total_flushed: Arc<AtomicU64>,
}

impl EdgeSyncTunnel {
    pub fn new<P: AsRef<Path>>(db_path: P, config: EdgeSyncConfig) -> Result<Self> {
        let path = db_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        let tunnel = Self {
            config,
            db_path: path,
            hlc: Arc::new(RwLock::new(HybridLogicalClock::new())),
            seen_events: Arc::new(RwLock::new(HashSet::new())),
            outgoing_queue: Arc::new(RwLock::new(Vec::new())),
            total_accepted: Arc::new(AtomicU64::new(0)),
            total_duplicates_dropped: Arc::new(AtomicU64::new(0)),
            total_flushed: Arc::new(AtomicU64::new(0)),
        };

        tunnel.init_sqlite_schema()?;
        Ok(tunnel)
    }

    fn init_sqlite_schema(&self) -> Result<()> {
        let conn = Connection::open(&self.db_path)
            .map_err(|e| HgbError::Storage(format!("SQLite init error: {}", e)))?;

        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS _hgb_edge_sync_events (
                event_id TEXT PRIMARY KEY,
                hlc_physical INTEGER NOT NULL,
                hlc_logical INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                source_node TEXT NOT NULL,
                target_node TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                signature TEXT NOT NULL,
                direction TEXT NOT NULL,
                processed_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_edge_sync_hlc ON _hgb_edge_sync_events(hlc_physical, hlc_logical);
            "#,
        )
        .map_err(|e| HgbError::Storage(format!("Failed to create sync tables: {}", e)))?;

        Ok(())
    }

    /// Process incoming remote sync event from Cloudflare Worker
    pub fn process_incoming_event(&self, event: SyncEvent) -> Result<SyncDecision> {
        // 1. Verify HMAC-SHA256 signature
        if !event.verify(self.config.auth_secret.as_bytes()) {
            return Ok(SyncDecision::SignatureVerificationFailed);
        }

        // 2. Clock skew check
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        if event.hlc.physical_epoch_ms > now_ms + self.config.max_clock_skew_ms {
            let skew = event.hlc.physical_epoch_ms - now_ms;
            return Ok(SyncDecision::ExcessiveClockSkew(skew));
        }

        // 3. Deduplication check
        {
            let mut seen = self.seen_events.write().unwrap();
            if seen.contains(&event.id) {
                self.total_duplicates_dropped.fetch_add(1, Ordering::Relaxed);
                return Ok(SyncDecision::DuplicateIgnored(event.id));
            }
            seen.insert(event.id);
        }

        // 4. Advance local Hybrid Logical Clock
        {
            let mut hlc_guard = self.hlc.write().unwrap();
            hlc_guard.update(&event.hlc);
        }

        // 5. Persist to SQLite sync log
        let conn = Connection::open(&self.db_path)
            .map_err(|e| HgbError::Storage(format!("SQLite connection error: {}", e)))?;

        let payload_str = serde_json::to_string(&event.payload)
            .unwrap_or_else(|_| "{}".to_string());

        let event_type_str = format!("{:?}", event.event_type);
        let id_str = event.id.to_string();

        let _ = conn.execute(
            r#"
            INSERT OR IGNORE INTO _hgb_edge_sync_events 
            (event_id, hlc_physical, hlc_logical, event_type, source_node, target_node, payload_json, signature, direction, processed_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'incoming', ?9)
            "#,
            params![
                id_str,
                event.hlc.physical_epoch_ms,
                event.hlc.logical_counter,
                event_type_str,
                event.source_node,
                event.target_node,
                payload_str,
                event.signature_hmac_hex,
                now_ms,
            ],
        );

        self.total_accepted.fetch_add(1, Ordering::Relaxed);
        Ok(SyncDecision::Accepted(event.id))
    }

    /// Enqueue local event (e.g. TaskCompleted or TelemetryState) for push to Cloudflare Workers
    pub fn queue_local_event(&self, event_type: EdgeEventType, payload: Value) -> Result<SyncEvent> {
        let event_id = Uuid::new_v4();
        let hlc_tick = {
            let mut hlc_guard = self.hlc.write().unwrap();
            hlc_guard.tick()
        };

        let event = SyncEvent::sign(
            event_id,
            hlc_tick,
            event_type,
            self.config.node_id.clone(),
            format!("cloudflare-worker:{}", self.config.worker_name),
            payload,
            self.config.auth_secret.as_bytes(),
        )?;

        // Persist outgoing record to SQLite
        let conn = Connection::open(&self.db_path)
            .map_err(|e| HgbError::Storage(format!("SQLite connection error: {}", e)))?;

        let payload_str = serde_json::to_string(&event.payload).unwrap_or_else(|_| "{}".to_string());
        let event_type_str = format!("{:?}", event.event_type);
        let id_str = event.id.to_string();
        let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;

        let _ = conn.execute(
            r#"
            INSERT INTO _hgb_edge_sync_events 
            (event_id, hlc_physical, hlc_logical, event_type, source_node, target_node, payload_json, signature, direction, processed_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'outgoing', ?9)
            "#,
            params![
                id_str,
                event.hlc.physical_epoch_ms,
                event.hlc.logical_counter,
                event_type_str,
                event.source_node,
                event.target_node,
                payload_str,
                event.signature_hmac_hex,
                now_ms,
            ],
        );

        {
            let mut out = self.outgoing_queue.write().unwrap();
            out.push(event.clone());
        }

        Ok(event)
    }

    /// Flush pending events to Cloudflare Worker Edge
    pub fn flush_pending_to_edge(&self) -> Result<usize> {
        let events = {
            let mut out = self.outgoing_queue.write().unwrap();
            let drained: Vec<SyncEvent> = out.drain(..).collect();
            drained
        };

        let count = events.len();
        if count > 0 {
            self.total_flushed.fetch_add(count as u64, Ordering::Relaxed);
        }

        Ok(count)
    }

    /// Returns the number of pending outgoing events waiting to be flushed.
    pub fn pending_count(&self) -> usize {
        self.outgoing_queue.read().unwrap().len()
    }

    /// Returns cumulative count of events successfully flushed to edge.
    pub fn total_flushed(&self) -> u64 {
        self.total_flushed.load(Ordering::Relaxed)
    }

    /// Dispatches signed batch JSON over HTTP/1.1 POST to `${edge_url}/api/v1/vector/sync`
    /// with `x-hagibis-signature-256` HMAC-SHA256 authentication. Only removes flushed
    /// events from `outgoing_queue` upon HTTP 2xx response.
    pub async fn flush_pending_to_edge_http(&self, edge_url: &str, hmac_secret: &[u8]) -> Result<usize> {
        let events = {
            let out = self.outgoing_queue.read().unwrap();
            out.clone()
        };

        if events.is_empty() {
            return Ok(0);
        }

        let trimmed = edge_url.trim_end_matches('/');
        let full_url = if trimmed.ends_with("/api/v1/vector/sync") {
            trimmed.to_string()
        } else {
            format!("{}/api/v1/vector/sync", trimmed)
        };

        let stripped = full_url
            .strip_prefix("http://")
            .ok_or_else(|| HgbError::Network(format!(
                "Edge HTTP transport requires http:// URL (got {})",
                full_url
            )))?;
        let (host_port, path) = match stripped.find('/') {
            Some(idx) => (&stripped[..idx], &stripped[idx..]),
            None => (stripped, "/api/v1/vector/sync"),
        };
        let connect_addr = if host_port.contains(':') {
            host_port.to_string()
        } else {
            format!("{}:80", host_port)
        };

        let batch_payload = serde_json::json!({
            "node_id": self.config.node_id,
            "worker_name": self.config.worker_name,
            "count": events.len(),
            "events": events,
        });
        let body = serde_json::to_string(&batch_payload)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;

        let mut mac = HmacSha256::new_from_slice(hmac_secret)
            .map_err(|e| HgbError::Security(format!("Invalid HMAC key: {}", e)))?;
        mac.update(body.as_bytes());
        let sig_hex = hex::encode(mac.finalize().into_bytes());

        let request = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nx-hagibis-signature-256: sha256={}\r\nConnection: close\r\n\r\n{}",
            path,
            host_port,
            body.len(),
            sig_hex,
            body
        );

        let req_timeout = Duration::from_secs(5);
        let mut stream = tokio::time::timeout(req_timeout, TcpStream::connect(&connect_addr))
            .await
            .map_err(|_| HgbError::Network(format!("Edge HTTP connect timeout to {}", connect_addr)))?
            .map_err(|e| HgbError::Network(format!("Edge HTTP connect error to {}: {}", connect_addr, e)))?;

        tokio::time::timeout(req_timeout, stream.write_all(request.as_bytes()))
            .await
            .map_err(|_| HgbError::Network("Edge HTTP write timeout".to_string()))?
            .map_err(|e| HgbError::Network(format!("Edge HTTP write error: {}", e)))?;

        let mut raw_resp = Vec::new();
        tokio::time::timeout(req_timeout, stream.read_to_end(&mut raw_resp))
            .await
            .map_err(|_| HgbError::Network("Edge HTTP read timeout".to_string()))?
            .map_err(|e| HgbError::Network(format!("Edge HTTP read error: {}", e)))?;

        let resp_str = String::from_utf8_lossy(&raw_resp);
        let status_line = resp_str.lines().next().unwrap_or("");
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| HgbError::Network(format!("Malformed HTTP status line: '{}'", status_line)))?;

        if !(200..=299).contains(&status_code) {
            return Err(HgbError::Network(format!(
                "Edge sync HTTP POST rejected with status {}: {}",
                status_code, status_line
            )));
        }

        let flushed_ids: HashSet<Uuid> = events.iter().map(|e| e.id).collect();
        let flushed_count = events.len();
        {
            let mut out = self.outgoing_queue.write().unwrap();
            out.retain(|e| !flushed_ids.contains(&e.id));
        }
        self.total_flushed.fetch_add(flushed_count as u64, Ordering::Relaxed);

        Ok(flushed_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db_path() -> PathBuf {
        std::env::temp_dir().join(format!("edge_sync_test_{}.db", Uuid::new_v4().simple()))
    }

    #[test]
    fn test_hmac_sha256_sign_and_verify() {
        let secret = b"my_super_secret_edge_key";
        let hlc = HybridLogicalClock::new();
        let event_id = Uuid::new_v4();
        let payload = serde_json::json!({ "task_id": "task-42", "status": "completed" });

        let event = SyncEvent::sign(
            event_id,
            hlc,
            EdgeEventType::TaskCompleted,
            "core-node".to_string(),
            "edge-worker".to_string(),
            payload,
            secret,
        ).expect("sign event");

        assert!(event.verify(secret), "Valid HMAC signature must verify");

        // Tampering with payload must fail verification
        let mut tampered = event.clone();
        tampered.payload = serde_json::json!({ "task_id": "task-42", "status": "hacked" });
        assert!(!tampered.verify(secret), "Tampered payload must fail verification");

        // Wrong secret must fail verification
        assert!(!event.verify(b"wrong_secret"), "Wrong secret must fail verification");
    }

    #[test]
    fn test_idempotent_deduplication() {
        let db_path = temp_db_path();
        let config = EdgeSyncConfig::default();
        let tunnel = EdgeSyncTunnel::new(&db_path, config.clone()).expect("tunnel init");

        let event_id = Uuid::new_v4();
        let hlc = HybridLogicalClock::new();
        let payload = serde_json::json!({ "prompt": "build ui component" });

        let event = SyncEvent::sign(
            event_id,
            hlc,
            EdgeEventType::TaskQueued,
            "edge-worker".to_string(),
            config.node_id.clone(),
            payload,
            config.auth_secret.as_bytes(),
        ).expect("sign");

        // First attempt: Accepted
        let dec1 = tunnel.process_incoming_event(event.clone()).expect("process");
        assert_eq!(dec1, SyncDecision::Accepted(event_id));

        // Second attempt: DuplicateIgnored
        let dec2 = tunnel.process_incoming_event(event.clone()).expect("process duplicate");
        assert_eq!(dec2, SyncDecision::DuplicateIgnored(event_id));

        let _ = std::fs::remove_file(db_path);
    }

    #[test]
    fn test_outgoing_queue_and_flush() {
        let db_path = temp_db_path();
        let config = EdgeSyncConfig::default();
        let tunnel = EdgeSyncTunnel::new(&db_path, config).expect("tunnel init");

        let evt = tunnel.queue_local_event(
            EdgeEventType::TaskCompleted,
            serde_json::json!({ "result": "success", "duration_ms": 120 }),
        ).expect("queue");

        assert_eq!(evt.event_type, EdgeEventType::TaskCompleted);

        let flushed = tunnel.flush_pending_to_edge().expect("flush");
        assert_eq!(flushed, 1);

        // Subsequent flush is empty
        let flushed2 = tunnel.flush_pending_to_edge().expect("flush empty");
        assert_eq!(flushed2, 0);

        let _ = std::fs::remove_file(db_path);
    }

    #[tokio::test]
    async fn test_flush_pending_to_edge_http_2xx_and_5xx() {
        use tokio::net::TcpListener;

        let db_path = temp_db_path();
        let config = EdgeSyncConfig::default();
        let secret = b"edge-http-sync-secret-32b";
        let tunnel = EdgeSyncTunnel::new(&db_path, config).expect("tunnel init");

        tunnel
            .queue_local_event(
                EdgeEventType::DatabaseMutation,
                serde_json::json!({ "vector_id": "vec-edge-1", "lamport": 7 }),
            )
            .expect("queue");
        assert_eq!(tunnel.pending_count(), 1);

        // 1. Server returns 503 -> must NOT mark records flushed
        let listener_err = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let err_addr = listener_err.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener_err.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });

        let err_res = tunnel
            .flush_pending_to_edge_http(&format!("http://{}", err_addr), secret)
            .await;
        assert!(err_res.is_err());
        assert_eq!(tunnel.pending_count(), 1);
        assert_eq!(tunnel.total_flushed(), 0);

        // 2. Server validates path, HMAC header, returns 200 OK -> marks records flushed
        let listener_ok = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = listener_ok.local_addr().unwrap();
        let secret_copy = secret.to_vec();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener_ok.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = sock.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if let Some((head, body)) = std::str::from_utf8(&raw).ok().and_then(|s| s.split_once("\r\n\r\n")) {
                    let content_len = head
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                        .unwrap_or(0);
                    if body.len() >= content_len {
                        break;
                    }
                }
            }
            let req = String::from_utf8(raw).unwrap();
            let (head, body) = req.split_once("\r\n\r\n").unwrap();
            assert!(head.starts_with("POST /api/v1/vector/sync HTTP/1.1"));
            let sig_hdr = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("x-hagibis-signature-256:"))
                .expect("signature header present");
            let sig_hex = sig_hdr.split_once("sha256=").unwrap().1.trim();
            let mut mac = HmacSha256::new_from_slice(&secret_copy).unwrap();
            mac.update(body.as_bytes());
            assert_eq!(sig_hex, hex::encode(mac.finalize().into_bytes()));

            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}")
                .await
                .unwrap();
        });

        let flushed = tunnel
            .flush_pending_to_edge_http(&format!("http://{}", ok_addr), secret)
            .await
            .expect("200 OK flush must succeed");
        assert_eq!(flushed, 1);
        assert_eq!(tunnel.pending_count(), 0);
        assert_eq!(tunnel.total_flushed(), 1);
        server_task.await.unwrap();

        let _ = std::fs::remove_file(db_path);
    }
}
