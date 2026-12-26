//! Network-Dropout Resilience Queue combining an `hgb-storage` SPSC shared-memory ring buffer
//! and a SQLite WAL durable backlog (`office_offline_queue.db`).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::Utc;
use hgb_storage::shm_ring_buffer::ShmRingBuffer;
use rusqlite::{params, Connection};

use crate::types::{OfficeBridgeError, OfficeResult, OfficeSyncCommand, QueuedOfficeOp};

const SHM_OFFICE_RING_CAPACITY: usize = 512 * 1024; // 512 KiB staging ring

/// Dual-tier resilience spool: POSIX/mmap SPSC ring for lock-free local staging paired with
/// SQLite WAL durability so queued edits survive network dropouts and daemon restarts.
pub struct OfficeResilienceQueue {
    shm_ring: Option<ShmRingBuffer>,
    sqlite_path: PathBuf,
    conn: Mutex<Connection>,
}

impl OfficeResilienceQueue {
    /// Opens or initializes the offline resilience queue under `runtime_dir`.
    pub fn open(runtime_dir: impl AsRef<Path>, ring_suffix: &str) -> OfficeResult<Self> {
        let dir = runtime_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir).map_err(|e| {
            OfficeBridgeError::Storage(format!("create queue dir '{}': {}", dir.display(), e))
        })?;

        let safe_suffix: String = ring_suffix
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
            .collect();
        let ring_name = format!("office365_spsc_{}_{}", std::process::id(), safe_suffix);
        let shm_ring = ShmRingBuffer::new(&ring_name, SHM_OFFICE_RING_CAPACITY).ok();

        let sqlite_path = dir.join("office_offline_queue.db");
        let conn = Connection::open(&sqlite_path).map_err(|e| {
            OfficeBridgeError::Storage(format!("open sqlite queue '{}': {}", sqlite_path.display(), e))
        })?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS office_offline_queue (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 op_id TEXT NOT NULL UNIQUE,
                 document_id TEXT NOT NULL,
                 app TEXT NOT NULL,
                 payload_json TEXT NOT NULL,
                 enqueued_at_ms INTEGER NOT NULL,
                 attempts INTEGER NOT NULL DEFAULT 0,
                 last_error TEXT NOT NULL DEFAULT ''
             );
             CREATE INDEX IF NOT EXISTS idx_office_queue_doc
                 ON office_offline_queue (document_id, seq);
             CREATE TABLE IF NOT EXISTS office_offline_context (
                 op_id TEXT PRIMARY KEY,
                 context_json TEXT NOT NULL,
                 context_blake3 TEXT NOT NULL
             );",
        )
        .map_err(|e| OfficeBridgeError::Storage(format!("init queue schema: {}", e)))?;

        Ok(Self {
            shm_ring,
            sqlite_path,
            conn: Mutex::new(conn),
        })
    }

    pub fn sqlite_path(&self) -> &Path {
        &self.sqlite_path
    }

    /// Stages the serialized edit into the SPSC ring buffer and commits it to SQLite WAL.
    pub fn enqueue(&self, cmd: &OfficeSyncCommand, reason: &str) -> OfficeResult<QueuedOfficeOp> {
        let op_id = format!("op-{}", uuid::Uuid::new_v4().simple());
        let now_ms = Utc::now().timestamp_millis().max(0) as u64;
        let op = QueuedOfficeOp {
            op_id: op_id.clone(),
            document_id: cmd.document_id.clone(),
            app: cmd.app,
            command: cmd.clone(),
            enqueued_at_ms: now_ms,
            attempts: 0,
        };
        let payload_json = serde_json::to_string(&op)
            .map_err(|e| OfficeBridgeError::Storage(format!("serialize queued op: {}", e)))?;

        if let Some(ref ring) = self.shm_ring {
            let _ = ring.try_push_lockfree(payload_json.as_bytes());
        }

        let app_str = serde_json::to_string(&cmd.app)
            .unwrap_or_else(|_| "\"word\"".to_string())
            .trim_matches('"')
            .to_string();
        let guard = self
            .conn
            .lock()
            .map_err(|_| OfficeBridgeError::Storage("queue mutex poisoned".to_string()))?;
        guard
            .execute(
                "INSERT INTO office_offline_queue
                 (op_id, document_id, app, payload_json, enqueued_at_ms, attempts, last_error)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
                params![
                    op_id,
                    cmd.document_id,
                    app_str,
                    payload_json,
                    now_ms as i64,
                    reason,
                ],
            )
            .map_err(|e| OfficeBridgeError::Storage(format!("insert queued op: {}", e)))?;

        Ok(op)
    }

    /// Reads up to `max_batch` queued operations in FIFO order without removing them yet.
    pub fn peek_batch(&self, max_batch: usize) -> OfficeResult<Vec<QueuedOfficeOp>> {
        if let Some(ref ring) = self.shm_ring {
            while let Ok(Some(_)) = ring.try_pop_lockfree() {}
        }

        let guard = self
            .conn
            .lock()
            .map_err(|_| OfficeBridgeError::Storage("queue mutex poisoned".to_string()))?;
        let mut stmt = guard
            .prepare(
                "SELECT payload_json, attempts FROM office_offline_queue
                 ORDER BY seq ASC LIMIT ?1",
            )
            .map_err(|e| OfficeBridgeError::Storage(format!("prepare peek: {}", e)))?;

        let rows = stmt
            .query_map(params![max_batch.max(1) as i64], |row| {
                let raw: String = row.get(0)?;
                let attempts: u32 = row.get::<_, i64>(1)? as u32;
                Ok((raw, attempts))
            })
            .map_err(|e| OfficeBridgeError::Storage(format!("query peek: {}", e)))?;

        let mut ops = Vec::new();
        for row_res in rows {
            let (raw, attempts) =
                row_res.map_err(|e| OfficeBridgeError::Storage(format!("read queue row: {}", e)))?;
            let mut op: QueuedOfficeOp = serde_json::from_str(&raw)
                .map_err(|e| OfficeBridgeError::Storage(format!("decode queued op: {}", e)))?;
            op.attempts = attempts;
            ops.push(op);
        }
        Ok(ops)
    }

    /// Removes a successfully replayed operation by `op_id` and cleans its sidecar context.
    pub fn mark_replayed(&self, op_id: &str) -> OfficeResult<()> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| OfficeBridgeError::Storage("queue mutex poisoned".to_string()))?;
        guard
            .execute("DELETE FROM office_offline_queue WHERE op_id = ?1", params![op_id])
            .map_err(|e| OfficeBridgeError::Storage(format!("delete replayed op: {}", e)))?;
        let _ = guard.execute(
            "DELETE FROM office_offline_context WHERE op_id = ?1",
            params![op_id],
        );
        Ok(())
    }

    /// Enqueues an offline operation alongside its validated `EnterpriseContextHeader`.
    pub fn enqueue_with_context(
        &self,
        cmd: &OfficeSyncCommand,
        ctx: &hgb_core::apex_governance::EnterpriseContextHeader,
        reason: &str,
    ) -> OfficeResult<QueuedOfficeOp> {
        ctx.validate()
            .map_err(|e| OfficeBridgeError::WitValidation(e.to_string()))?;
        let op = self.enqueue(cmd, reason)?;
        let json = serde_json::to_string(ctx)
            .map_err(|e| OfficeBridgeError::Storage(format!("serialize context: {e}")))?;
        let digest = ctx.canonical_digest();
        let guard = self
            .conn
            .lock()
            .map_err(|_| OfficeBridgeError::Storage("queue mutex poisoned".to_string()))?;
        guard
            .execute(
                "INSERT OR REPLACE INTO office_offline_context (op_id, context_json, context_blake3)
                 VALUES (?1, ?2, ?3)",
                params![op.op_id, json, digest],
            )
            .map_err(|e| OfficeBridgeError::Storage(format!("insert offline context: {e}")))?;
        Ok(op)
    }

    /// Retrieves the preserved `EnterpriseContextHeader` for a queued operation.
    pub fn lookup_context(
        &self,
        op_id: &str,
    ) -> OfficeResult<Option<hgb_core::apex_governance::EnterpriseContextHeader>> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| OfficeBridgeError::Storage("queue mutex poisoned".to_string()))?;
        let mut stmt = guard
            .prepare("SELECT context_json FROM office_offline_context WHERE op_id = ?1")
            .map_err(|e| OfficeBridgeError::Storage(format!("prepare lookup_context: {e}")))?;
        let mut rows = stmt
            .query(params![op_id])
            .map_err(|e| OfficeBridgeError::Storage(format!("query lookup_context: {e}")))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| OfficeBridgeError::Storage(format!("read lookup_context: {e}")))?
        {
            let raw: String = row
                .get(0)
                .map_err(|e| OfficeBridgeError::Storage(format!("decode context col: {e}")))?;
            let ctx = serde_json::from_str(&raw)
                .map_err(|e| OfficeBridgeError::Storage(format!("parse context json: {e}")))?;
            return Ok(Some(ctx));
        }
        Ok(None)
    }

    /// Increments failure attempt counter and updates `last_error` when replay fails.
    pub fn mark_attempt_failed(&self, op_id: &str, err_msg: &str) -> OfficeResult<()> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| OfficeBridgeError::Storage("queue mutex poisoned".to_string()))?;
        guard
            .execute(
                "UPDATE office_offline_queue
                 SET attempts = attempts + 1, last_error = ?2
                 WHERE op_id = ?1",
                params![op_id, err_msg],
            )
            .map_err(|e| OfficeBridgeError::Storage(format!("update failed op: {}", e)))?;
        Ok(())
    }

    /// Returns count of operations awaiting replay.
    pub fn pending_count(&self) -> usize {
        let Ok(guard) = self.conn.lock() else {
            return 0;
        };
        guard
            .query_row("SELECT COUNT(*) FROM office_offline_queue", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap_or(0)
            .max(0) as usize
    }

    /// Returns unread byte count currently staged in the POSIX SHM / mmap SPSC ring.
    pub fn shm_unread_bytes(&self) -> usize {
        self.shm_ring
            .as_ref()
            .map(|r| r.status().unread_bytes)
            .unwrap_or(0)
    }
}
