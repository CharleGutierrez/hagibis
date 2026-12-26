//! Deterministic SQLite Schema Migrations (`PRAGMA user_version`) &
//! Safe Online Backup / Restore Bundle (zero extra dependencies, uses SQLite `VACUUM INTO`
//! + `flate2` gzip bundle with BLAKE3 integrity verification).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use hgb_core::error::{HgbError, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

pub const CURRENT_SCHEMA_VERSION: i64 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationReport {
    pub db_path: String,
    pub previous_version: i64,
    pub new_version: i64,
    pub applied_migrations: Vec<String>,
}

/// Runs idempotent `PRAGMA user_version` migrations (v0 -> v1 -> v2) on any Hagibis SQLite DB.
pub fn run_migrations(conn: &Connection, db_label: &str) -> Result<MigrationReport> {
    let prev: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let mut applied = Vec::new();

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS hgb_schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at_epoch_ms INTEGER NOT NULL
        );",
    )?;

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;

    if prev < 1 {
        conn.execute(
            "INSERT OR IGNORE INTO hgb_schema_migrations (version, name, applied_at_epoch_ms)
             VALUES (?1, ?2, ?3)",
            params![1i64, "v1_baseline_journal_and_audit_meta", now_ms],
        )?;
        conn.execute_batch("PRAGMA user_version = 1;")?;
        applied.push("v1_baseline_journal_and_audit_meta".to_string());
    }

    if prev < 2 {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS hgb_runtime_metadata (
                meta_key TEXT PRIMARY KEY,
                meta_value TEXT NOT NULL,
                updated_at_epoch_ms INTEGER NOT NULL
            );",
        )?;
        conn.execute(
            "INSERT OR REPLACE INTO hgb_runtime_metadata (meta_key, meta_value, updated_at_epoch_ms)
             VALUES ('schema_profile', 'hagibis_v2_1_cognitive_os', ?1)",
            params![now_ms],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO hgb_schema_migrations (version, name, applied_at_epoch_ms)
             VALUES (?1, ?2, ?3)",
            params![2i64, "v2_cognitive_os_runtime_metadata", now_ms],
        )?;
        conn.execute_batch("PRAGMA user_version = 2;")?;
        applied.push("v2_cognitive_os_runtime_metadata".to_string());
    }

    let new_ver: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    Ok(MigrationReport {
        db_path: db_label.to_string(),
        previous_version: prev,
        new_version: new_ver,
        applied_migrations: applied,
    })
}

/// Performs a live, WAL-safe online snapshot of a SQLite database using `VACUUM INTO`.
pub fn backup_sqlite_online(src_db: &Path, dst_db: &Path) -> Result<()> {
    if let Some(parent) = dst_db.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if dst_db.exists() {
        let _ = std::fs::remove_file(dst_db);
    }
    let conn = Connection::open(src_db)?;
    let dst_str = dst_db
        .to_str()
        .ok_or_else(|| HgbError::InvalidInput("Non-UTF8 backup destination path".into()))?;
    conn.execute("VACUUM INTO ?1", params![dst_str])?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupBundle {
    format_version: u32,
    created_at_epoch_s: u64,
    files: BTreeMap<String, Vec<u8>>,
    blake3_digests: BTreeMap<String, String>,
}

/// Creates a gzip-compressed, BLAKE3-verified snapshot of all `*.db` databases inside `hgb_dir`.
pub fn backup_hgb_state_bundle(hgb_dir: &Path, out_archive: &Path) -> Result<usize> {
    let tmp_dir = std::env::temp_dir().join(format!("hgb-bkp-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&tmp_dir)?;

    let mut files = BTreeMap::new();
    let mut blake3_digests = BTreeMap::new();

    if hgb_dir.is_dir() {
        for entry in std::fs::read_dir(hgb_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("db") && path.is_file() {
                let name = entry.file_name().to_string_lossy().to_string();
                let snap = tmp_dir.join(&name);
                backup_sqlite_online(&path, &snap)?;
                let bytes = std::fs::read(&snap)?;
                blake3_digests.insert(name.clone(), blake3::hash(&bytes).to_hex().to_string());
                files.insert(name, bytes);
            }
        }
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let count = files.len();
    let created_at_epoch_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let bundle = BackupBundle {
        format_version: 1,
        created_at_epoch_s,
        files,
        blake3_digests,
    };
    let raw = serde_json::to_vec(&bundle).map_err(|e| HgbError::Serialization(e.to_string()))?;

    if let Some(parent) = out_archive.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let out_file = std::fs::File::create(out_archive)?;
    let mut enc = GzEncoder::new(out_file, Compression::fast());
    enc.write_all(&raw)?;
    enc.finish()?;
    Ok(count)
}

/// Restores a gzip-compressed, BLAKE3-verified backup bundle into `target_dir`.
pub fn restore_hgb_state_bundle(archive_path: &Path, target_dir: &Path) -> Result<Vec<String>> {
    let f = std::fs::File::open(archive_path)?;
    let mut dec = GzDecoder::new(f);
    let mut raw = Vec::new();
    dec.read_to_end(&mut raw)?;

    let bundle: BackupBundle =
        serde_json::from_slice(&raw).map_err(|e| HgbError::Serialization(e.to_string()))?;
    if bundle.format_version != 1 {
        return Err(HgbError::InvalidInput(format!(
            "Unsupported backup format version {}",
            bundle.format_version
        )));
    }

    std::fs::create_dir_all(target_dir)?;
    let mut restored = Vec::new();
    for (name, bytes) in &bundle.files {
        // Reject path traversal entries inside backup archives
        if name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(HgbError::Security(format!(
                "Unsafe path rejected in backup archive: {name}"
            )));
        }
        let expected = bundle
            .blake3_digests
            .get(name)
            .ok_or_else(|| HgbError::Security(format!("Missing digest for {name}")))?;
        let actual = blake3::hash(bytes).to_hex().to_string();
        if &actual != expected {
            return Err(HgbError::Security(format!(
                "BLAKE3 mismatch restoring {name}: archive tampered"
            )));
        }
        let dst: PathBuf = target_dir.join(name);
        std::fs::write(&dst, bytes)?;
        restored.push(name.clone());
    }
    Ok(restored)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_schema_migration_v1_to_v2_preserves_existing_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT NOT NULL);
             INSERT INTO items (id, val) VALUES (1, 'preserved');
             PRAGMA user_version = 1;",
        )
        .unwrap();

        let rep = run_migrations(&conn, "mem").unwrap();
        assert_eq!(rep.previous_version, 1);
        assert_eq!(rep.new_version, 2);
        assert_eq!(rep.applied_migrations, vec!["v2_cognitive_os_runtime_metadata"]);

        let val: String = conn
            .query_row("SELECT val FROM items WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(val, "preserved");

        // Idempotent second run
        let rep2 = run_migrations(&conn, "mem").unwrap();
        assert_eq!(rep2.previous_version, 2);
        assert_eq!(rep2.new_version, 2);
        assert!(rep2.applied_migrations.is_empty());
    }

    #[test]
    fn test_live_online_backup_and_restore_roundtrip() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let archive = dst_dir.path().join("hgb_state.bkp.gz");

        let db_path = src_dir.path().join("cognitive_eval.db");
        let live_conn = Connection::open(&db_path).unwrap();
        live_conn
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE runs (id TEXT PRIMARY KEY, score REAL);
                 INSERT INTO runs (id, score) VALUES ('r1', 0.99);",
            )
            .unwrap();

        // Backup while `live_conn` stays open!
        let count = backup_hgb_state_bundle(src_dir.path(), &archive).unwrap();
        assert_eq!(count, 1);
        assert!(archive.exists());

        let restore_dir = dst_dir.path().join("restored");
        let names = restore_hgb_state_bundle(&archive, &restore_dir).unwrap();
        assert_eq!(names, vec!["cognitive_eval.db"]);

        let restored_conn = Connection::open(restore_dir.join("cognitive_eval.db")).unwrap();
        let score: f64 = restored_conn
            .query_row("SELECT score FROM runs WHERE id = 'r1'", [], |r| r.get(0))
            .unwrap();
        assert!((score - 0.99).abs() < 1e-9);
    }
}
