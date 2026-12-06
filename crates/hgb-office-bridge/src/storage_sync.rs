//! Storage & Vector Sync Hook connecting Office 365 saves to `hgb-storage` (`LanceDbVectorEngine`),
//! incremental diff snapshots, and Raft vector replication payloads.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::Utc;
use hgb_storage::lancedb_vector_engine::{
    DistanceMetric, LanceDbVectorEngine, SearchQuery, SearchResult, VectorRecord,
};
use hgb_storage::native_simd_mmap_rag::compute_deterministic_embedding;
use rusqlite::{params, Connection};
use serde_json::json;

use crate::types::{IncrementalDiffSnapshot, OfficeApp, OfficeBridgeError, OfficeResult};

pub const OFFICE_VECTOR_DIM: usize = 128;
pub const OFFICE_LANCE_PARTITION: &str = "office365_docs";

/// Computes a deterministic line-level unified diff summary between `base` and `updated`.
pub fn compute_incremental_diff(base: &str, updated: &str) -> (usize, usize, String) {
    let old_lines: Vec<&str> = base.lines().collect();
    let new_lines: Vec<&str> = updated.lines().collect();

    let mut diff_lines = Vec::new();
    let mut added = 0usize;
    let mut removed = 0usize;

    let max_len = old_lines.len().max(new_lines.len());
    for i in 0..max_len {
        match (old_lines.get(i), new_lines.get(i)) {
            (Some(o), Some(n)) if o == n => {}
            (Some(o), Some(n)) => {
                removed += 1;
                added += 1;
                diff_lines.push(format!("@@ line {} @@", i + 1));
                diff_lines.push(format!("-{}", o));
                diff_lines.push(format!("+{}", n));
            }
            (Some(o), None) => {
                removed += 1;
                diff_lines.push(format!("@@ line {} @@", i + 1));
                diff_lines.push(format!("-{}", o));
            }
            (None, Some(n)) => {
                added += 1;
                diff_lines.push(format!("@@ line {} @@", i + 1));
                diff_lines.push(format!("+{}", n));
            }
            (None, None) => {}
        }
    }

    (added, removed, diff_lines.join("\n"))
}

/// Persists Office document metadata, incremental diff snapshots, and LanceDB embeddings.
pub struct OfficeStorageHook {
    lance: LanceDbVectorEngine,
    sqlite_path: PathBuf,
    conn: Mutex<Connection>,
}

impl OfficeStorageHook {
    /// Opens the Office snapshot SQLite store and `LanceDbVectorEngine` dataset under `runtime_dir`.
    pub fn open(runtime_dir: impl AsRef<Path>) -> OfficeResult<Self> {
        let base_dir = runtime_dir.as_ref().join("office365");
        std::fs::create_dir_all(&base_dir).map_err(|e| {
            OfficeBridgeError::Storage(format!("create office storage dir: {}", e))
        })?;

        let lance_dir = base_dir.join("lance_vectors");
        let lance =
            LanceDbVectorEngine::open_or_create(&lance_dir, OFFICE_VECTOR_DIM, DistanceMetric::Cosine)
                .map_err(|e| OfficeBridgeError::Storage(format!("open LanceDB engine: {}", e)))?;

        let sqlite_path = base_dir.join("office_snapshots.db");
        let conn = Connection::open(&sqlite_path)
            .map_err(|e| OfficeBridgeError::Storage(format!("open snapshot sqlite: {}", e)))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS office_documents (
                 document_id TEXT PRIMARY KEY,
                 app TEXT NOT NULL,
                 title TEXT NOT NULL,
                 etag TEXT NOT NULL,
                 version INTEGER NOT NULL,
                 content TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS office_diff_snapshots (
                 snapshot_id TEXT PRIMARY KEY,
                 document_id TEXT NOT NULL,
                 app TEXT NOT NULL,
                 base_version INTEGER NOT NULL,
                 new_version INTEGER NOT NULL,
                 base_blake3 TEXT NOT NULL,
                 new_blake3 TEXT NOT NULL,
                 added_lines INTEGER NOT NULL,
                 removed_lines INTEGER NOT NULL,
                 unified_diff TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_office_snapshots_doc
                 ON office_diff_snapshots (document_id, new_version);",
        )
        .map_err(|e| OfficeBridgeError::Storage(format!("init snapshot schema: {}", e)))?;

        Ok(Self {
            lance,
            sqlite_path,
            conn: Mutex::new(conn),
        })
    }

    pub fn sqlite_path(&self) -> &Path {
        &self.sqlite_path
    }

    pub fn lance_record_count(&self) -> usize {
        self.lance.count()
    }

    /// Reads the latest locally persisted revision `(version, etag, content)` for `document_id`.
    pub fn latest_document(&self, document_id: &str) -> OfficeResult<Option<(u64, String, String)>> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| OfficeBridgeError::Storage("storage mutex poisoned".to_string()))?;
        let mut stmt = guard
            .prepare("SELECT version, etag, content FROM office_documents WHERE document_id = ?1")
            .map_err(|e| OfficeBridgeError::Storage(format!("prepare doc lookup: {}", e)))?;
        let mut rows = stmt
            .query(params![document_id])
            .map_err(|e| OfficeBridgeError::Storage(format!("query doc lookup: {}", e)))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| OfficeBridgeError::Storage(format!("fetch doc row: {}", e)))?
        {
            let version = row.get::<_, i64>(0).map_err(|e| OfficeBridgeError::Storage(e.to_string()))? as u64;
            let etag: String = row.get(1).map_err(|e| OfficeBridgeError::Storage(e.to_string()))?;
            let content: String = row.get(2).map_err(|e| OfficeBridgeError::Storage(e.to_string()))?;
            Ok(Some((version, etag, content)))
        } else {
            Ok(None)
        }
    }

    /// Records an incremental diff snapshot, updates SQLite state, and upserts an embedding into LanceDB.
    pub fn record_diff_and_index(
        &self,
        document_id: &str,
        app: OfficeApp,
        title: &str,
        new_etag: &str,
        new_content: &str,
        author: &str,
    ) -> OfficeResult<(IncrementalDiffSnapshot, serde_json::Value)> {
        let prev = self.latest_document(document_id)?;
        let (base_version, base_content) = match prev {
            Some((v, _, c)) => (v, c),
            None => (0u64, String::new()),
        };
        let new_version = base_version + 1;
        let base_blake3 = blake3::hash(base_content.as_bytes()).to_hex().to_string();
        let new_blake3 = blake3::hash(new_content.as_bytes()).to_hex().to_string();
        let (added_lines, removed_lines, unified_diff) =
            compute_incremental_diff(&base_content, new_content);

        let now_ms = Utc::now().timestamp_millis().max(0) as u64;
        let snapshot_id = format!("snap-{}-v{}", document_id, new_version);
        let app_str = serde_json::to_string(&app)
            .unwrap_or_else(|_| "\"word\"".to_string())
            .trim_matches('"')
            .to_string();

        {
            let guard = self
                .conn
                .lock()
                .map_err(|_| OfficeBridgeError::Storage("storage mutex poisoned".to_string()))?;
            guard
                .execute(
                    "INSERT INTO office_documents
                     (document_id, app, title, etag, version, content, updated_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(document_id) DO UPDATE SET
                       app = excluded.app,
                       title = excluded.title,
                       etag = excluded.etag,
                       version = excluded.version,
                       content = excluded.content,
                       updated_at_ms = excluded.updated_at_ms",
                    params![
                        document_id,
                        app_str,
                        title,
                        new_etag,
                        new_version as i64,
                        new_content,
                        now_ms as i64,
                    ],
                )
                .map_err(|e| OfficeBridgeError::Storage(format!("upsert doc metadata: {}", e)))?;

            guard
                .execute(
                    "INSERT INTO office_diff_snapshots
                     (snapshot_id, document_id, app, base_version, new_version, base_blake3, new_blake3,
                      added_lines, removed_lines, unified_diff, created_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        snapshot_id,
                        document_id,
                        app_str,
                        base_version as i64,
                        new_version as i64,
                        base_blake3,
                        new_blake3,
                        added_lines as i64,
                        removed_lines as i64,
                        unified_diff,
                        now_ms as i64,
                    ],
                )
                .map_err(|e| OfficeBridgeError::Storage(format!("insert snapshot: {}", e)))?;
        }

        let index_text = format!(
            "office365 {} {} v{} {} {}",
            app_str, title, new_version, new_content, unified_diff
        );
        let embedding = compute_deterministic_embedding(&index_text, OFFICE_VECTOR_DIM);
        let meta = json!({
            "document_id": document_id,
            "snapshot_id": snapshot_id,
            "app": app_str,
            "title": title,
            "etag": new_etag,
            "version": new_version,
            "author": author,
            "added_lines": added_lines,
            "removed_lines": removed_lines,
            "new_blake3": new_blake3,
        });

        let rec = VectorRecord::new(snapshot_id.clone(), embedding.clone())
            .with_text(index_text)
            .with_metadata(meta.clone())
            .with_partition(OFFICE_LANCE_PARTITION)
            .with_timestamp(now_ms);
        self.lance
            .upsert(vec![rec])
            .map_err(|e| OfficeBridgeError::Storage(format!("LanceDB upsert failed: {}", e)))?;

        // Build Raft payload aligned with `skills/vector-lancedb/raft_lancedb_sync.py`.
        let raft_proposal = json!({
            "path_id": format!("office365/{}/v{}", document_id, new_version),
            "ast_pattern": unified_diff,
            "optimization_pass": format!("office365_{}_sync", app_str),
            "speedup_ratio": 1.0,
            "embedding": embedding,
            "partition": OFFICE_LANCE_PARTITION,
            "metadata": meta,
            "timestamp_ms": now_ms,
        });

        let snapshot = IncrementalDiffSnapshot {
            snapshot_id,
            document_id: document_id.to_string(),
            app,
            base_version,
            new_version,
            base_blake3,
            new_blake3,
            added_lines,
            removed_lines,
            unified_diff,
            vector_indexed: true,
            created_at_ms: now_ms,
        };

        Ok((snapshot, raft_proposal))
    }

    /// Executes semantic + lexical search across indexed Office document snapshots.
    pub fn search_snapshots(&self, query_text: &str, top_k: usize) -> OfficeResult<Vec<SearchResult>> {
        let q_vec = compute_deterministic_embedding(query_text, OFFICE_VECTOR_DIM);
        let query = SearchQuery::new(q_vec, top_k.max(1))
            .with_text(query_text)
            .with_partition(OFFICE_LANCE_PARTITION);
        self.lance
            .query(&query)
            .map_err(|e| OfficeBridgeError::Storage(format!("LanceDB query failed: {}", e)))
    }
}
