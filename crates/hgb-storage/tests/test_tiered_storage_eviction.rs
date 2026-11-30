use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use hgb_storage::tiered_storage_eviction::{
    AssetOffloadStatus, EvictionCompressionCodec, OffloadAssetCategory, StatvfsMonitor,
    TieredEvictionConfig, TieredStorageEvictionDaemon,
};
use tempfile::TempDir;

fn set_file_age_secs(path: &Path, age_secs: u64) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs();
    let target_secs = now.saturating_sub(age_secs) as libc::time_t;
    let times = [
        libc::timespec {
            tv_sec: target_secs,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: target_secs,
            tv_nsec: 0,
        },
    ];
    let c_path = CString::new(path.as_os_str().as_bytes()).expect("valid path CString");
    // SAFETY: `c_path` is NUL-terminated and `times` points to a valid 2-element timespec array.
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
    assert_eq!(rc, 0, "utimensat failed for {}", path.display());
}

fn write_pattern_file(path: &Path, seed: &str, repeat: usize) -> Vec<u8> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    let mut data = Vec::with_capacity(seed.len() * repeat);
    for i in 0..repeat {
        data.extend_from_slice(seed.as_bytes());
        data.extend_from_slice(format!(":{:06}\n", i).as_bytes());
    }
    fs::write(path, &data).expect("write test payload");
    data
}

fn decompress_zstd_bytes(archive_path: &Path) -> Vec<u8> {
    let file = fs::File::open(archive_path).expect("open zstd archive");
    let mut decoder = zstd::stream::Decoder::new(file).expect("zstd decoder");
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).expect("decode zstd payload");
    out
}

#[test]
fn tiered_storage_eviction_real_root_statvfs_telemetry_and_threshold_gating() {
    let monitor = StatvfsMonitor::default();
    let usage = monitor.probe().expect("real statvfs('/') must succeed");

    println!(
        "Real '/' statvfs: total={}B used={}B avail={}B used_pct={:.2}% exceeds_80={}",
        usage.total_bytes, usage.used_bytes, usage.available_bytes, usage.used_pct, usage.exceeds_threshold
    );

    assert_eq!(usage.mount_path, PathBuf::from("/"));
    assert!(usage.total_bytes > 0);
    assert!(usage.used_bytes > 0);
    assert!(usage.used_pct > 0.0 && usage.used_pct <= 100.0);
    assert_eq!(usage.exceeds_threshold, usage.used_pct >= 80.0);

    let primary = TempDir::new().expect("primary tempdir");
    let cold = TempDir::new().expect("cold tempdir");
    let runtime = TempDir::new().expect("runtime tempdir");

    let stale_prof = primary.path().join("pgo-profiles/gated.profdata");
    write_pattern_file(&stale_prof, "PGO_PROFILE_GATE_DATA", 256);
    set_file_age_secs(&stale_prof, 7200);

    // Threshold strictly above current '/' usage must skip eviction cleanly
    let high_threshold = (usage.used_pct + 5.0).min(99.95);
    let skipped_daemon = TieredStorageEvictionDaemon::new(TieredEvictionConfig {
        primary_mount: PathBuf::from("/"),
        threshold_pct: high_threshold,
        force_threshold_pct: None,
        scan_roots: vec![primary.path().to_path_buf()],
        cold_tier_root: cold.path().to_path_buf(),
        runtime_dir: runtime.path().to_path_buf(),
        stale_after_secs: 3600,
        ..Default::default()
    })
    .expect("init daemon");

    let skipped_report = skipped_daemon
        .evaluate_and_evict_once()
        .expect("evaluate skipped pass");
    assert!(!skipped_report.threshold_triggered);
    assert_eq!(skipped_report.offloaded_files, 0);
    assert!(stale_prof.exists(), "stale file must remain when below threshold");

    // Forced threshold override must trigger eviction even on low-usage mounts
    let forced_daemon = TieredStorageEvictionDaemon::new(TieredEvictionConfig {
        primary_mount: primary.path().to_path_buf(),
        threshold_pct: 99.0,
        force_threshold_pct: Some(0.01),
        scan_roots: vec![primary.path().to_path_buf()],
        cold_tier_root: cold.path().to_path_buf(),
        runtime_dir: runtime.path().to_path_buf(),
        stale_after_secs: 3600,
        ..Default::default()
    })
    .expect("init forced daemon");

    let forced_report = forced_daemon
        .evaluate_and_evict_once()
        .expect("evaluate forced pass");
    assert!(forced_report.threshold_triggered);
    assert_eq!(forced_report.offloaded_files, 1);
    assert!(!stale_prof.exists(), "stale file must be deleted after forced offload");
}

#[test]
fn tiered_storage_eviction_pgo_and_lancedb_ast_zstd_offload_checksum_and_exclude_guards() {
    let primary = TempDir::new().expect("primary tempdir");
    let cold = TempDir::new().expect("cold tempdir");
    let runtime = TempDir::new().expect("runtime tempdir");

    // Stale eligible PGO & Vector/AST assets
    let profraw_path = primary.path().join("target/pgo-profiles/worker_01.profraw");
    let profdata_path = primary.path().join("pgo_data/merged.profdata");
    let lance_path = primary.path().join("vectors/code_embeddings.lance");
    let parquet_path = primary.path().join("lancedb_ast/data/part-000.parquet");
    let vec_path = primary.path().join("cache/ast.vec");
    let snapshot_path = primary.path().join("snapshots/ast_v4.snapshot.json");
    let failing_ast_path = primary.path().join("failing_ast_snapshots/panic_19.json");

    let profraw_bytes = write_pattern_file(&profraw_path, "PROFRAW_COUNTERS", 400);
    let profdata_bytes = write_pattern_file(&profdata_path, "PROFDATA_WEIGHTS", 800);
    let lance_bytes = write_pattern_file(&lance_path, "LANCE_COLUMN_CHUNK", 500);
    let parquet_bytes = write_pattern_file(&parquet_path, "PARQUET_VECTOR_PAGE", 600);
    let vec_bytes = write_pattern_file(&vec_path, "DENSE_VECTOR_SLAB", 300);
    let snapshot_bytes = write_pattern_file(&snapshot_path, "{\"ast\":\"node\"}", 250);
    let failing_ast_bytes = write_pattern_file(&failing_ast_path, "{\"error\":\"parse\"}", 200);

    for p in [
        &profraw_path,
        &profdata_path,
        &lance_path,
        &parquet_path,
        &vec_path,
        &snapshot_path,
        &failing_ast_path,
    ] {
        set_file_age_secs(p, 7200);
    }

    // Non-stale asset (age = 0s < 3600s) MUST NOT be evicted
    let fresh_profdata = primary.path().join("pgo_data/fresh_active.profdata");
    write_pattern_file(&fresh_profdata, "ACTIVE_PGO_RUN", 128);

    // Protected files inside eligible directories MUST NEVER be evicted
    let protected_files = [
        primary.path().join("target/pgo-profiles/keep_me.rs"),
        primary.path().join("pgo_data/keep_me.mojo"),
        primary.path().join("lancedb_ast/Cargo.toml"),
        primary.path().join("lancedb_ast/Cargo.lock"),
        primary.path().join("lancedb_ast/metadata.db"),
        primary.path().join("lancedb_ast/metadata.db-wal"),
        primary.path().join(".git/objects/protected.lance"),
    ];
    for p in &protected_files {
        write_pattern_file(p, "PROTECTED_DO_NOT_EVICT", 32);
        set_file_age_secs(p, 7200);
    }

    let root_usage = StatvfsMonitor::default().probe().expect("probe root");
    let force_override = if root_usage.used_pct >= 80.0 {
        None
    } else {
        Some(0.01)
    };

    let daemon = TieredStorageEvictionDaemon::new(TieredEvictionConfig {
        primary_mount: PathBuf::from("/"),
        threshold_pct: 80.0,
        force_threshold_pct: force_override,
        scan_roots: vec![primary.path().to_path_buf()],
        cold_tier_root: cold.path().to_path_buf(),
        runtime_dir: runtime.path().to_path_buf(),
        stale_after_secs: 3600,
        codec: EvictionCompressionCodec::Zstd,
        zstd_level: 3,
        ..Default::default()
    })
    .expect("create daemon");

    let report = daemon
        .evaluate_and_evict_once()
        .expect("run eviction pass");

    println!(
        "Eviction report: offloaded={} skipped_non_stale={} skipped_excluded={} reclaimed={}B cold={}B",
        report.offloaded_files,
        report.skipped_non_stale,
        report.skipped_excluded,
        report.bytes_reclaimed_primary,
        report.bytes_written_cold
    );

    assert!(report.threshold_triggered);
    assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
    assert_eq!(report.offloaded_files, 7);
    assert_eq!(report.skipped_non_stale, 1);

    let expected_total_bytes = (profraw_bytes.len()
        + profdata_bytes.len()
        + lance_bytes.len()
        + parquet_bytes.len()
        + vec_bytes.len()
        + snapshot_bytes.len()
        + failing_ast_bytes.len()) as u64;
    assert_eq!(report.bytes_reclaimed_primary, expected_total_bytes);
    assert!(report.bytes_written_cold < report.bytes_reclaimed_primary);

    // Primary stale files are gone
    for p in [
        &profraw_path,
        &profdata_path,
        &lance_path,
        &parquet_path,
        &vec_path,
        &snapshot_path,
        &failing_ast_path,
    ] {
        assert!(!p.exists(), "offloaded primary file still exists: {}", p.display());
    }

    // Fresh & protected files remain intact
    assert!(fresh_profdata.exists(), "fresh file must never be evicted");
    for p in &protected_files {
        assert!(p.exists(), "protected file must never be evicted: {}", p.display());
    }

    // Verify cold archives, .meta.json sidecars, and exact Zstd decompressed BLAKE3 digests
    let expected_map = vec![
        (profraw_path, profraw_bytes, OffloadAssetCategory::PgoProfile),
        (profdata_path, profdata_bytes, OffloadAssetCategory::PgoProfile),
        (lance_path, lance_bytes, OffloadAssetCategory::VectorAstSnapshot),
        (parquet_path, parquet_bytes, OffloadAssetCategory::VectorAstSnapshot),
        (vec_path, vec_bytes, OffloadAssetCategory::VectorAstSnapshot),
        (snapshot_path, snapshot_bytes, OffloadAssetCategory::VectorAstSnapshot),
        (failing_ast_path, failing_ast_bytes, OffloadAssetCategory::VectorAstSnapshot),
    ];

    for (orig_path, orig_bytes, expected_cat) in expected_map {
        let rec = report
            .offloaded_records
            .iter()
            .find(|r| r.original_path == orig_path)
            .expect("record present in report");
        assert_eq!(rec.category, expected_cat);
        assert_eq!(rec.status, AssetOffloadStatus::Offloaded);
        assert!(rec.cold_archive_path.exists());
        assert!(rec.sidecar_meta_path.exists());
        assert_eq!(
            rec.cold_archive_path.extension().and_then(|s| s.to_str()),
            Some("hgbzst")
        );

        let decompressed = decompress_zstd_bytes(&rec.cold_archive_path);
        assert_eq!(decompressed, orig_bytes);
        let actual_blake3 = blake3::hash(&decompressed).to_hex().to_string();
        assert_eq!(actual_blake3, rec.blake3_hash);
    }
}

#[test]
fn tiered_storage_eviction_lossless_hydration_and_sqlite_wal_persistence_across_reopen() {
    let primary = TempDir::new().expect("primary");
    let cold = TempDir::new().expect("cold");
    let runtime = TempDir::new().expect("runtime");

    let profdata_path = primary.path().join("pgo-profiles/app.profdata");
    let lance_path = primary.path().join("lancedb/idx.lance");
    let ast_path = primary.path().join("failing_ast_snapshots/err_77.json");

    let profdata_bytes = write_pattern_file(&profdata_path, "HYDRATE_PGO", 350);
    let lance_bytes = write_pattern_file(&lance_path, "HYDRATE_LANCE", 450);
    let _ast_bytes = write_pattern_file(&ast_path, "HYDRATE_AST", 150);

    for p in [&profdata_path, &lance_path, &ast_path] {
        set_file_age_secs(p, 10_000);
    }

    let config = TieredEvictionConfig {
        primary_mount: primary.path().to_path_buf(),
        threshold_pct: 80.0,
        force_threshold_pct: Some(0.01),
        scan_roots: vec![primary.path().to_path_buf()],
        cold_tier_root: cold.path().to_path_buf(),
        runtime_dir: runtime.path().to_path_buf(),
        stale_after_secs: 3600,
        write_pointer_file: true,
        ..Default::default()
    };

    let expected_index_db = runtime.path().join("tiered_eviction_index.db");
    let lance_asset_id;
    let ast_archive_path;
    let ast_asset_id;

    {
        let daemon = TieredStorageEvictionDaemon::new(config.clone()).expect("open daemon #1");
        assert_eq!(daemon.index_db_path(), expected_index_db);
        let report = daemon.evaluate_and_evict_once().expect("evict #1");
        assert_eq!(report.offloaded_files, 3);

        // Pointer stubs created alongside unlinked primary paths
        assert!(PathBuf::from(format!("{}.hgb.offloaded", profdata_path.display())).exists());
        assert!(!profdata_path.exists());

        lance_asset_id = report
            .offloaded_records
            .iter()
            .find(|r| r.original_path == lance_path)
            .unwrap()
            .asset_id
            .clone();
        let ast_rec = report
            .offloaded_records
            .iter()
            .find(|r| r.original_path == ast_path)
            .unwrap();
        ast_archive_path = ast_rec.cold_archive_path.clone();
        ast_asset_id = ast_rec.asset_id.clone();
    }

    // Reopen fresh daemon instance from persisted SQLite WAL index
    {
        let reopened = TieredStorageEvictionDaemon::new(config.clone()).expect("reopen daemon #2");
        let listed = reopened.list_offloaded_assets().expect("list offloaded");
        assert_eq!(listed.len(), 3);

        let stats_before = reopened.stats().expect("stats before hydration");
        assert_eq!(stats_before.offloaded_assets_count, 3);
        assert_eq!(stats_before.hydrated_assets_count, 0);
        assert_eq!(stats_before.evaluation_passes, 1);
        assert_eq!(stats_before.eviction_passes_triggered, 1);

        // 1. Hydrate back to original primary path via hydrate_by_original_path
        let h1 = reopened
            .hydrate_by_original_path(&profdata_path, None)
            .expect("hydrate profdata");
        assert!(h1.verified);
        assert_eq!(h1.hydration_count, 1);
        assert_eq!(h1.restored_path, profdata_path);
        assert_eq!(fs::read(&profdata_path).unwrap(), profdata_bytes);
        assert!(
            !PathBuf::from(format!("{}.hgb.offloaded", profdata_path.display())).exists(),
            "pointer stub should be removed after hydrating back to original path"
        );

        // 2. Hydrate to alternate destination via hydrate_asset(asset_id)
        let alt_lance = primary.path().join("restored_alt/idx.lance");
        let h2 = reopened
            .hydrate_asset(&lance_asset_id, Some(&alt_lance))
            .expect("hydrate lance to alt path");
        assert!(h2.verified);
        assert_eq!(h2.hydration_count, 1);
        assert_eq!(fs::read(&alt_lance).unwrap(), lance_bytes);
    }

    // Reopen third time to confirm HYDRATED vs OFFLOADED state & counts persisted across reopen
    {
        let reopened2 = TieredStorageEvictionDaemon::new(config).expect("reopen daemon #3");
        let offloaded_only = reopened2.list_offloaded_assets().expect("list offloaded");
        assert_eq!(offloaded_only.len(), 1);
        assert_eq!(offloaded_only[0].asset_id, ast_asset_id);

        let stats_after = reopened2.stats().expect("stats after hydration");
        assert_eq!(stats_after.offloaded_assets_count, 1);
        assert_eq!(stats_after.hydrated_assets_count, 2);
        assert_eq!(stats_after.total_hydrations, 2);

        // Corrupt cold archive and verify hydration refuses corrupted payload
        let mut corrupted = fs::read(&ast_archive_path).expect("read cold archive");
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xFF;
        fs::write(&ast_archive_path, &corrupted).expect("write corrupted archive");

        let corrupt_res = reopened2.hydrate_asset(&ast_asset_id, None);
        assert!(corrupt_res.is_err(), "corrupted archive must fail hydration verification");
        assert!(!ast_path.exists(), "corrupted hydration must not write primary file");
    }
}

#[test]
fn tiered_storage_eviction_aggressive_eviction_only_when_explicitly_configured() {
    let primary = TempDir::new().expect("primary");
    let cold = TempDir::new().expect("cold");
    let runtime = TempDir::new().expect("runtime");

    let fresh_prof = primary.path().join("pgo_data/fresh.profdata");
    write_pattern_file(&fresh_prof, "FRESH_DATA", 200);
    let protected_rs = primary.path().join("pgo_data/guard.rs");
    write_pattern_file(&protected_rs, "fn keep() {}", 10);

    // Non-stale file must NOT be evicted when aggressive non-stale eviction is false
    let safe_daemon = TieredStorageEvictionDaemon::new(TieredEvictionConfig {
        primary_mount: primary.path().to_path_buf(),
        threshold_pct: 80.0,
        force_threshold_pct: Some(0.01),
        scan_roots: vec![primary.path().to_path_buf()],
        cold_tier_root: cold.path().to_path_buf(),
        runtime_dir: runtime.path().to_path_buf(),
        stale_after_secs: 3600,
        max_bytes_to_reclaim: Some(1024),
        allow_aggressive_non_stale_eviction: false,
        ..Default::default()
    })
    .expect("safe daemon");

    let safe_rep = safe_daemon.evaluate_and_evict_once().expect("safe pass");
    assert_eq!(safe_rep.offloaded_files, 0);
    assert_eq!(safe_rep.skipped_non_stale, 1);
    assert!(fresh_prof.exists());

    // Only when explicitly configured with max_bytes_to_reclaim + allow_aggressive_non_stale_eviction
    let agg_daemon = TieredStorageEvictionDaemon::new(TieredEvictionConfig {
        primary_mount: primary.path().to_path_buf(),
        threshold_pct: 80.0,
        force_threshold_pct: Some(0.01),
        scan_roots: vec![primary.path().to_path_buf()],
        cold_tier_root: cold.path().to_path_buf(),
        runtime_dir: runtime.path().to_path_buf(),
        stale_after_secs: 3600,
        max_bytes_to_reclaim: Some(1024),
        allow_aggressive_non_stale_eviction: true,
        ..Default::default()
    })
    .expect("aggressive daemon");

    let agg_rep = agg_daemon.evaluate_and_evict_once().expect("aggressive pass");
    assert_eq!(agg_rep.offloaded_files, 1);
    assert!(!fresh_prof.exists());
    assert!(protected_rs.exists(), "exclude guard must hold even during aggressive eviction");
}

#[test]
fn tiered_storage_eviction_migrate_to_ext4_script_evict_stale_hydrate_and_verify() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root");
    let script_path = repo_root.join("scripts/migrate-to-ext4.sh");
    assert!(script_path.exists(), "script must exist at {}", script_path.display());

    let temp_dest = TempDir::new().expect("temp dest");
    let temp_cold = TempDir::new().expect("temp cold");

    let stale_profraw = temp_dest.path().join("pgo/train.profraw");
    let stale_profdata = temp_dest.path().join("pgo/merged.profdata");
    let stale_snap = temp_dest.path().join("ast/node.snapshot.json");
    let stale_lance = temp_dest.path().join("vec/table.lance");
    let fresh_profdata = temp_dest.path().join("pgo/recent.profdata");
    let guard_rs = temp_dest.path().join("pgo/keep.rs");
    let guard_cargo = temp_dest.path().join("Cargo.toml");
    let guard_db = temp_dest.path().join("vec/state.db");

    write_pattern_file(&stale_profraw, "BASH_PROFRAW", 120);
    let expected_profdata = write_pattern_file(&stale_profdata, "BASH_PROFDATA", 180);
    write_pattern_file(&stale_snap, "{\"snap\":true}", 90);
    write_pattern_file(&stale_lance, "BASH_LANCE", 140);
    write_pattern_file(&fresh_profdata, "BASH_FRESH", 60);
    write_pattern_file(&guard_rs, "pub fn intact() {}", 5);
    write_pattern_file(&guard_cargo, "[package]\nname=\"x\"\n", 1);
    write_pattern_file(&guard_db, "SQLITE_GUARD", 10);

    for p in [&stale_profraw, &stale_profdata, &stale_snap, &stale_lance] {
        set_file_age_secs(p, 7200);
    }

    // 1. Threshold 99% > real '/' usage (~86%): must skip all evictions
    let skip_out = Command::new("bash")
        .arg(&script_path)
        .arg("--evict-stale")
        .arg("--dest")
        .arg(temp_dest.path())
        .arg("--cold-tier")
        .arg(temp_cold.path())
        .arg("--evict-threshold")
        .arg("99")
        .arg("--stale-mins")
        .arg("60")
        .output()
        .expect("run migrate-to-ext4.sh --evict-stale (threshold 99)");
    assert!(
        skip_out.status.success(),
        "skip invocation failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&skip_out.stdout),
        String::from_utf8_lossy(&skip_out.stderr)
    );
    assert!(stale_profdata.exists(), "must not evict when '/' < 99%");

    // 2. Threshold 80% <= real '/' usage (~86%) (or 0 if host < 80%): must offload stale files
    let root_usage = StatvfsMonitor::default().probe().expect("probe root");
    let active_threshold = if root_usage.used_pct >= 80.0 { "80" } else { "0" };

    let evict_out = Command::new("bash")
        .arg(&script_path)
        .arg("--evict-stale")
        .arg("--dest")
        .arg(temp_dest.path())
        .arg("--cold-tier")
        .arg(temp_cold.path())
        .arg("--evict-threshold")
        .arg(active_threshold)
        .arg("--stale-mins")
        .arg("60")
        .output()
        .expect("run migrate-to-ext4.sh --evict-stale");
    let evict_stdout = String::from_utf8_lossy(&evict_out.stdout);
    let evict_stderr = String::from_utf8_lossy(&evict_out.stderr);
    println!("migrate-to-ext4.sh --evict-stale output:\n{}", evict_stdout);
    assert!(
        evict_out.status.success(),
        "evict invocation failed: stdout={}, stderr={}",
        evict_stdout,
        evict_stderr
    );

    assert!(!stale_profraw.exists());
    assert!(!stale_profdata.exists());
    assert!(!stale_snap.exists());
    assert!(!stale_lance.exists());
    assert!(fresh_profdata.exists(), "non-stale file must stay");
    assert!(guard_rs.exists(), "*.rs must never be evicted");
    assert!(guard_cargo.exists(), "Cargo.toml must never be evicted");
    assert!(guard_db.exists(), "*.db must never be evicted");

    let ledger_path = temp_cold.path().join("eviction_ledger.jsonl");
    assert!(ledger_path.exists(), "eviction_ledger.jsonl must exist");
    let ledger_text = fs::read_to_string(&ledger_path).expect("read ledger");
    assert!(ledger_text.contains("\"status\": \"OFFLOADED\""));

    // 3. Hydrate stale_profdata back via --hydrate
    let hydrate_out = Command::new("bash")
        .arg(&script_path)
        .arg("--hydrate")
        .arg(&stale_profdata)
        .arg("--cold-tier")
        .arg(temp_cold.path())
        .output()
        .expect("run migrate-to-ext4.sh --hydrate");
    assert!(
        hydrate_out.status.success(),
        "hydrate failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&hydrate_out.stdout),
        String::from_utf8_lossy(&hydrate_out.stderr)
    );
    assert!(stale_profdata.exists(), "hydrated file must exist again");
    assert_eq!(fs::read(&stale_profdata).unwrap(), expected_profdata);
    let ledger_after = fs::read_to_string(&ledger_path).expect("read ledger after hydrate");
    assert!(ledger_after.contains("\"status\": \"HYDRATED\""));

    // 4. Existing --verify 6/6 invariants still pass 100%
    let verify_out = Command::new("bash")
        .arg(&script_path)
        .arg("--verify")
        .output()
        .expect("run migrate-to-ext4.sh --verify");
    let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
    println!("migrate-to-ext4.sh --verify output:\n{}", verify_stdout);
    assert!(
        verify_out.status.success(),
        "--verify failed: stdout={}, stderr={}",
        verify_stdout,
        String::from_utf8_lossy(&verify_out.stderr)
    );
    assert!(verify_stdout.contains("6/6 INVARIANTS VERIFIED"));
}
