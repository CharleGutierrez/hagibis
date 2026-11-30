//! Zero-mock Integration Tests: Persistent Raft Consensus with SQLite WAL & LanceDB Storage
//!
//! Validates:
//! 1. 3-node election, quorum replication of `AcquireHealingLease` + `CommitSelfHealingResult`,
//!    and bit-for-bit consistency between SQLite WAL and binary `.lance` columnar files (CRC32 + BLAKE3).
//! 2. Leader crash & cold-boot restart (`PersistentRaftNode::recover`), minority uncommitted suffix
//!    truncation across memory + SQLite WAL + LanceDB `.lance` upon higher-term leader `AppendEntries`.
//! 3. Concurrent self-healing swarm lease fencing across commit, rollback, and TTL expiry, plus
//!    cosine vector similarity search across active & compacted `.lance` Raft consensus segments.

mod raft_persistent_log {
    use std::fs;

    use hgb_mesh::{
        decode_lance_segment, synthesize_healing_embedding, HealingLeaseStatus, MeshError,
        PersistentRaftNode, RaftRole, RaftSwarmCommand, SelfHealingCoordinationRequest,
        SwarmSelfHealingCluster, HEALING_EMBEDDING_DIM, LANCE_RAFT_MAGIC,
    };
    use rusqlite::Connection;
    use tempfile::TempDir;

    #[test]
    fn test_three_node_election_and_dual_sqlite_lance_persistence() {
        let tmp = TempDir::new().expect("Create TempDir");
        let mut cluster =
            SwarmSelfHealingCluster::bootstrap(tmp.path(), &["node-alpha", "node-beta", "node-gamma"])
                .expect("Bootstrap 3-node persistent Raft cluster");

        // Verify SQLite WAL mode is genuinely active on all 3 nodes.
        for id in ["node-alpha", "node-beta", "node-gamma"] {
            let node = cluster.node(id).unwrap();
            assert!(
                node.sqlite_store().verify_wal_mode().unwrap(),
                "{id} must use SQLite WAL mode"
            );
        }

        // 1. Elect node-alpha via strict majority quorum (2/3).
        let term = cluster.elect_leader("node-alpha").expect("Elect node-alpha");
        assert_eq!(term, 1);
        assert_eq!(cluster.node("node-alpha").unwrap().role, RaftRole::Leader);
        assert_eq!(cluster.node("node-beta").unwrap().role, RaftRole::Follower);
        assert_eq!(cluster.node("node-gamma").unwrap().role, RaftRole::Follower);

        // 2. Register swarm nodes and coordinate a full healing lifecycle across quorum.
        let reg_outcome = cluster
            .propose_command(RaftSwarmCommand::RegisterSwarmNode {
                node_id: "node-alpha".to_string(),
                endpoint: "/ip4/127.0.0.1/tcp/9201".to_string(),
                capabilities: vec!["compiler-heal".to_string(), "avx512".to_string()],
                role: "leader".to_string(),
                heartbeat_ms: 10_000,
            })
            .expect("Register node-alpha");
        assert!(reg_outcome.committed);
        assert_eq!(reg_outcome.log_index, 1);

        let lease_receipt = cluster
            .coordinate_self_healing(SelfHealingCoordinationRequest {
                requesting_node_id: "node-alpha".to_string(),
                target_crate_or_file: "crates/hgb-compiler/src/lowering.rs".to_string(),
                patch_id: "patch-lowering-001".to_string(),
                error_signature: "E0308 mismatched types in WASM IR lowering".to_string(),
                patch_checksum: None,
                summary: None,
                lease_ttl_ms: 30_000,
                auto_commit_patch: false,
                now_ms: Some(10_500),
            })
            .expect("Acquire quorum healing lease");

        assert!(lease_receipt.committed);
        assert_eq!(lease_receipt.log_index, 2);
        assert_eq!(lease_receipt.term, 1);
        assert_eq!(lease_receipt.leader_id, "node-alpha");
        assert_eq!(lease_receipt.lease_owner, "node-alpha");
        assert!(lease_receipt.sqlite_wal_verified);
        assert!(lease_receipt.lance_segment_path.exists());

        // Transition lease to COMPILING, then commit patch result across majority quorum.
        cluster
            .begin_healing_compilation("crates/hgb-compiler/src/lowering.rs", "node-alpha")
            .expect("Transition lease to COMPILING");
        assert_eq!(
            cluster
                .node("node-alpha")
                .unwrap()
                .get_healing_lease("crates/hgb-compiler/src/lowering.rs")
                .unwrap()
                .status,
            HealingLeaseStatus::Compiling
        );

        let patch_checksum = blake3::hash(b"fn lower_i64(x: usize) -> u64 { x as u64 }")
            .to_hex()
            .to_string();
        let commit_receipt = cluster
            .commit_healing_result(
                "crates/hgb-compiler/src/lowering.rs",
                "patch-lowering-001",
                "node-alpha",
                "E0308 mismatched types in WASM IR lowering",
                &patch_checksum,
                "Coerced usize operand to u64 in IR lowering",
            )
            .expect("Commit self-healing patch across quorum");
        assert!(commit_receipt.committed);
        assert_eq!(commit_receipt.log_index, 3);

        // Also replicate AST vector snapshot and BarrierNoop across quorum.
        let ast_out = cluster
            .propose_command(RaftSwarmCommand::RecordAstVectorSnapshot {
                snapshot_id: "ast-snap-001".to_string(),
                crate_name: "hgb-compiler".to_string(),
                ast_blake3: blake3::hash(b"ast-tree-v1").to_hex().to_string(),
                vector_count: 42,
                embedding_hint: Vec::new(),
                recorded_at_ms: 11_000,
            })
            .expect("Replicate RecordAstVectorSnapshot");
        assert!(ast_out.committed);
        assert_eq!(ast_out.log_index, 4);

        let barrier_out = cluster
            .propose_command(RaftSwarmCommand::BarrierNoop {
                leader_id: "node-alpha".to_string(),
                term: 1,
                timestamp_ms: 11_100,
            })
            .expect("Replicate BarrierNoop");
        assert!(barrier_out.committed);
        assert_eq!(barrier_out.log_index, 5);

        // 3. Independently verify SQLite WAL & .lance binary columnar files on ALL 3 nodes match bit-for-bit.
        for id in ["node-alpha", "node-beta", "node-gamma"] {
            let node_dir = tmp.path().join(id);
            let db_path = node_dir.join("raft_consensus.db");
            let lance_path = node_dir
                .join("lancedb_raft_log")
                .join("raft_log_segment_0001.lance");

            // Flush WAL checkpoint and inspect SQLite independently via raw rusqlite connection.
            cluster.node(id).unwrap().sqlite_store().wal_checkpoint().unwrap();
            let conn = Connection::open(&db_path).expect("Open SQLite directly");
            let journal_mode: String = conn
                .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
                .unwrap();
            assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

            let (db_term, db_commit): (i64, i64) = conn
                .query_row(
                    "SELECT current_term, commit_index FROM raft_meta WHERE node_id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(db_term, 1);
            assert_eq!(db_commit, 5);

            assert_eq!(
                cluster
                    .node(id)
                    .unwrap()
                    .get_ast_snapshot("ast-snap-001")
                    .unwrap()
                    .vector_count,
                42
            );

            let (lease_status, lease_checksum): (String, String) = conn
                .query_row(
                    "SELECT status, patch_checksum FROM raft_healing_leases WHERE target_crate_or_file = ?1",
                    ["crates/hgb-compiler/src/lowering.rs"],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(lease_status, "APPLIED");
            assert_eq!(lease_checksum, patch_checksum);

            let mut stmt = conn
                .prepare(
                    "SELECT log_index, term, command_type, payload_json, payload_blake3, committed
                     FROM raft_log ORDER BY log_index ASC",
                )
                .unwrap();
            let sqlite_rows: Vec<(u64, u64, String, String, String, bool)> = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, i64>(1)? as u64,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get::<_, i64>(5)? != 0,
                    ))
                })
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert_eq!(sqlite_rows.len(), 5);
            assert!(sqlite_rows.iter().all(|row| row.5));

            // Verify raw .lance columnar file magic, CRC32 footer, BLAKE3 hashes, and 128-D embeddings.
            let raw_lance = fs::read(&lance_path).expect("Read .lance file directly");
            assert_eq!(&raw_lance[0..8], &LANCE_RAFT_MAGIC);
            let (header, lance_rows, _crc) =
                decode_lance_segment(&raw_lance).expect("Verify .lance CRC32 & columns");
            assert_eq!(header.row_count, 5);
            assert_eq!(header.embedding_dim as usize, HEALING_EMBEDDING_DIM);
            assert_eq!(lance_rows.len(), sqlite_rows.len());

            for (sql, lance) in sqlite_rows.iter().zip(lance_rows.iter()) {
                assert_eq!(sql.0, lance.log_index);
                assert_eq!(sql.1, lance.term);
                assert_eq!(sql.2, lance.command_type);
                assert_eq!(sql.3, lance.payload_json);
                let lance_hex = blake3::Hash::from_bytes(lance.blake3_hash).to_hex().to_string();
                assert_eq!(sql.4, lance_hex);
                assert_eq!(lance.embedding.len(), HEALING_EMBEDDING_DIM);
            }
        }
    }

    #[test]
    fn test_leader_crash_cold_boot_recovery_and_conflict_truncation() {
        let tmp = TempDir::new().expect("Create TempDir");
        let mut cluster =
            SwarmSelfHealingCluster::bootstrap(tmp.path(), &["node-a", "node-b", "node-c"])
                .expect("Bootstrap 3-node cluster");

        // 1. Elect node-a in term 1 and commit entries 1 and 2 across all 3 nodes.
        assert_eq!(cluster.elect_leader("node-a").unwrap(), 1);
        let r1 = cluster
            .propose_command(RaftSwarmCommand::RegisterSwarmNode {
                node_id: "node-a".to_string(),
                endpoint: "/ip4/127.0.0.1/tcp/9301".to_string(),
                capabilities: vec!["healing".to_string()],
                role: "leader".to_string(),
                heartbeat_ms: 1_000,
            })
            .unwrap();
        assert!(r1.committed);

        let r2 = cluster
            .coordinate_self_healing(SelfHealingCoordinationRequest {
                requesting_node_id: "node-a".to_string(),
                target_crate_or_file: "crates/hgb-npu-router/src/lib.rs".to_string(),
                patch_id: "patch-npu-01".to_string(),
                error_signature: "NPU thermal throttle check missing".to_string(),
                patch_checksum: None,
                summary: None,
                lease_ttl_ms: 60_000,
                auto_commit_patch: false,
                now_ms: Some(5_000),
            })
            .unwrap();
        assert!(r2.committed);
        assert_eq!(r2.log_index, 2);

        // 2. Partition/isolate node-a and let isolated node-a append an UNCOMMITTED entry at index 3 (term 1).
        cluster.isolate_node("node-a");
        let stale_out = cluster
            .propose_on_node(
                "node-a",
                RaftSwarmCommand::AcquireHealingLease {
                    target_crate_or_file: "crates/hgb-core/src/stale_uncommitted.rs".to_string(),
                    patch_id: "stale-patch-999".to_string(),
                    owner_node_id: "node-a".to_string(),
                    error_signature: "Uncommitted stale divergence".to_string(),
                    lease_ttl_ms: 10_000,
                    requested_at_ms: 6_000,
                },
            )
            .expect("Isolated node-a appends uncommitted log entry 3");
        assert!(!stale_out.committed, "Isolated minority cannot commit");
        assert_eq!(stale_out.log_index, 3);
        assert_eq!(cluster.node("node-a").unwrap().commit_index, 2);
        assert_eq!(cluster.node("node-a").unwrap().last_log_index(), 3);

        // 3. Remaining 2 nodes (node-b, node-c) elect node-b in term 2 and commit index 3 in term 2.
        let new_term = cluster.elect_leader("node-b").expect("Elect node-b in term 2");
        assert_eq!(new_term, 2);
        assert_eq!(cluster.node("node-b").unwrap().role, RaftRole::Leader);

        let r3 = cluster
            .coordinate_self_healing(SelfHealingCoordinationRequest {
                requesting_node_id: "node-b".to_string(),
                target_crate_or_file: "crates/hgb-wasm-kernel/src/lib.rs".to_string(),
                patch_id: "patch-wasm-02".to_string(),
                error_signature: "Wasm memory bounds overflow".to_string(),
                patch_checksum: None,
                summary: None,
                lease_ttl_ms: 60_000,
                auto_commit_patch: false,
                now_ms: Some(7_000),
            })
            .expect("Majority quorum (node-b + node-c) commits entry 3 in term 2");
        assert!(r3.committed);
        assert_eq!(r3.log_index, 3);
        assert_eq!(r3.term, 2);

        // 4. Cold-boot restart node-a from disk via PersistentRaftNode::recover.
        let node_a_dir = tmp.path().join("node-a");
        let recovered_a = PersistentRaftNode::recover(
            "node-a",
            node_a_dir.join("raft_consensus.db"),
            node_a_dir.join("lancedb_raft_log"),
        )
        .expect("Cold-boot recover node-a");

        assert_eq!(recovered_a.current_term, 1);
        assert_eq!(recovered_a.voted_for.as_deref(), Some("node-a"));
        assert_eq!(recovered_a.commit_index, 2);
        assert_eq!(recovered_a.last_log_index(), 3);
        assert_eq!(
            recovered_a
                .get_healing_lease("crates/hgb-npu-router/src/lib.rs")
                .unwrap()
                .status,
            HealingLeaseStatus::Leased
        );

        // Plug recovered node-a back into cluster and check stale step-down + suffix truncation!
        // Also simulate an un-rebooted stale leader stepping down cleanly via direct AppendEntries first
        // on a clone? Even better: recovered_a has term=1 uncommitted index=3; once reconnected,
        // replicate_leader_to_followers sends term=2 AppendEntries from node-b, truncating index 3!
        cluster.replace_recovered_node(recovered_a);
        cluster
            .replicate_leader_to_followers("node-b")
            .expect("Replicate term-2 log to recovered node-a");

        let node_a_after = cluster.node("node-a").unwrap();
        assert_eq!(node_a_after.role, RaftRole::Follower);
        assert_eq!(node_a_after.current_term, 2);
        assert_eq!(node_a_after.current_leader.as_deref(), Some("node-b"));
        assert_eq!(node_a_after.commit_index, 3);
        assert_eq!(node_a_after.last_log_index(), 3);

        // Verify conflicting uncommitted term-1 entry was truncated in memory, SQLite WAL, AND .lance!
        let entry_3_sql = node_a_after.sqlite_store().get_entry(3).unwrap().unwrap();
        assert_eq!(entry_3_sql.term, 2);
        assert!(entry_3_sql.payload_json.contains("hgb-wasm-kernel"));
        assert!(!entry_3_sql.payload_json.contains("stale_uncommitted"));

        let lance_bytes = fs::read(node_a_after.lance_mirror().active_segment_path()).unwrap();
        let (_, lance_rows, _) = decode_lance_segment(&lance_bytes).unwrap();
        assert_eq!(lance_rows.len(), 3);
        assert_eq!(lance_rows[2].term, 2);
        assert!(lance_rows[2].payload_json.contains("hgb-wasm-kernel"));
        assert!(!lance_rows[2].payload_json.contains("stale_uncommitted"));

        // Verify active old leader steps down cleanly AND truncates conflicting uncommitted entries
        // across memory, SQLite WAL, and .lance upon AppendEntries from a higher-term leader.
        let stale_leader = cluster.node_mut("node-b").unwrap();
        assert_eq!(stale_leader.role, RaftRole::Leader);
        let uncommitted_entry = stale_leader
            .propose_local(RaftSwarmCommand::BarrierNoop {
                leader_id: "node-b".to_string(),
                term: 2,
                timestamp_ms: 8_000,
            })
            .expect("Old leader appends uncommitted entry 4 in term 2");
        assert_eq!(uncommitted_entry.log_index, 4);
        assert_eq!(stale_leader.commit_index, 3);

        let replacement_entry = hgb_mesh::PersistentRaftLogEntry::from_command(
            4,
            5,
            RaftSwarmCommand::BarrierNoop {
                leader_id: "node-c".to_string(),
                term: 5,
                timestamp_ms: 9_000,
            },
        )
        .unwrap();
        let higher_term_append = hgb_mesh::PersistentAppendEntriesArgs {
            term: 5,
            leader_id: "node-c".to_string(),
            prev_log_index: 3,
            prev_log_term: 2,
            entries: vec![replacement_entry],
            leader_commit: 4,
        };
        let step_reply = stale_leader
            .handle_append_entries(&higher_term_append)
            .unwrap();
        assert!(step_reply.success);
        assert_eq!(stale_leader.role, RaftRole::Follower);
        assert_eq!(stale_leader.current_term, 5);
        assert_eq!(stale_leader.commit_index, 4);
        assert_eq!(
            stale_leader.sqlite_store().get_entry(4).unwrap().unwrap().term,
            5
        );
        let (_, b_lance, _) = decode_lance_segment(
            &fs::read(stale_leader.lance_mirror().active_segment_path()).unwrap(),
        )
        .unwrap();
        assert_eq!(b_lance.len(), 4);
        assert_eq!(b_lance[3].term, 5);
    }

    #[test]
    fn test_concurrent_healing_lease_fencing_and_lancedb_vector_similarity() {
        let tmp = TempDir::new().expect("Create TempDir");
        let mut cluster =
            SwarmSelfHealingCluster::bootstrap(tmp.path(), &["node-a", "node-b", "node-c"])
                .expect("Bootstrap cluster");
        cluster.elect_leader("node-a").unwrap();

        // 1. Node A acquires quorum healing lease for crate `hgb-compiler` (TTL 10_000ms).
        let acq_a = cluster
            .coordinate_self_healing(SelfHealingCoordinationRequest {
                requesting_node_id: "node-a".to_string(),
                target_crate_or_file: "hgb-compiler".to_string(),
                patch_id: "patch-comp-1".to_string(),
                error_signature: "E0308 mismatched types in wasm_codegen expected u64 found usize"
                    .to_string(),
                patch_checksum: None,
                summary: None,
                lease_ttl_ms: 10_000,
                auto_commit_patch: false,
                now_ms: Some(1_000_000),
            })
            .expect("Node A acquires hgb-compiler lease");
        assert!(acq_a.committed);
        assert_eq!(acq_a.lease_owner, "node-a");

        // 2. Node B races on `hgb-compiler` while Node A holds active lease -> MUST be cleanly rejected.
        let race_b = cluster.coordinate_self_healing(SelfHealingCoordinationRequest {
            requesting_node_id: "node-b".to_string(),
            target_crate_or_file: "hgb-compiler".to_string(),
            patch_id: "patch-comp-race".to_string(),
            error_signature: "E0308 duplicate patch attempt".to_string(),
            patch_checksum: None,
            summary: None,
            lease_ttl_ms: 10_000,
            auto_commit_patch: false,
            now_ms: Some(1_002_000),
        });
        assert!(
            matches!(race_b, Err(MeshError::LockError(_))),
            "Concurrent healing attempt on leased crate must be rejected: {race_b:?}"
        );

        // Node B CAN still acquire a lease on a different crate concurrently.
        let other_crate = cluster
            .coordinate_self_healing(SelfHealingCoordinationRequest {
                requesting_node_id: "node-b".to_string(),
                target_crate_or_file: "hgb-autopoietic".to_string(),
                patch_id: "patch-auto-1".to_string(),
                error_signature: "E0502 mutable borrow conflict in reflection loop".to_string(),
                patch_checksum: Some("chk-auto-1".to_string()),
                summary: Some("Split immutable read before mutable state update".to_string()),
                lease_ttl_ms: 10_000,
                auto_commit_patch: true,
                now_ms: Some(1_002_500),
            })
            .expect("Node B heals disjoint crate hgb-autopoietic");
        assert!(other_crate.committed);

        // 3. Node A commits healing patch -> releases lease (`APPLIED`), allowing Node B next.
        let commit_a = cluster
            .commit_healing_result(
                "hgb-compiler",
                "patch-comp-1",
                "node-a",
                "E0308 mismatched types in wasm_codegen expected u64 found usize",
                "chk-comp-1",
                "Added explicit u64 cast in wasm_codegen",
            )
            .expect("Node A commits hgb-compiler patch");
        assert!(commit_a.committed);

        let acq_b = cluster
            .coordinate_self_healing(SelfHealingCoordinationRequest {
                requesting_node_id: "node-b".to_string(),
                target_crate_or_file: "hgb-compiler".to_string(),
                patch_id: "patch-comp-2".to_string(),
                error_signature: "E0308 mismatched types in wasm_codegen register table".to_string(),
                patch_checksum: None,
                summary: None,
                lease_ttl_ms: 5_000,
                auto_commit_patch: false,
                now_ms: Some(2_000_000),
            })
            .expect("Node B acquires hgb-compiler after Node A committed");
        assert!(acq_b.committed);

        // 4. Node C fenced while Node B holds lease, then Node B rolls back -> Node C acquires.
        let race_c = cluster.coordinate_self_healing(SelfHealingCoordinationRequest {
            requesting_node_id: "node-c".to_string(),
            target_crate_or_file: "hgb-compiler".to_string(),
            patch_id: "patch-comp-3".to_string(),
            error_signature: "E0599 missing method poll_quic_stream".to_string(),
            patch_checksum: None,
            summary: None,
            lease_ttl_ms: 5_000,
            auto_commit_patch: false,
            now_ms: Some(2_001_000),
        });
        assert!(matches!(race_c, Err(MeshError::LockError(_))));

        cluster
            .rollback_healing_lease(
                "hgb-compiler",
                "patch-comp-2",
                "node-b",
                "E0308 mismatched types in wasm_codegen register table",
                "Unit test regression triggered rollback",
            )
            .expect("Node B rolls back lease");

        let acq_c = cluster
            .coordinate_self_healing(SelfHealingCoordinationRequest {
                requesting_node_id: "node-c".to_string(),
                target_crate_or_file: "hgb-compiler".to_string(),
                patch_id: "patch-comp-3".to_string(),
                error_signature: "E0599 missing method poll_quic_stream on QuicTransport"
                    .to_string(),
                patch_checksum: None,
                summary: None,
                lease_ttl_ms: 5_000, // expires at 2_007_000
                auto_commit_patch: false,
                now_ms: Some(2_002_000),
            })
            .expect("Node C acquires after rollback");
        assert!(acq_c.committed);

        // 5. Node A fenced prior to TTL expiry (2_004_000 < 2_007_000), succeeds after expiry (2_008_000).
        let before_expiry = cluster.coordinate_self_healing(SelfHealingCoordinationRequest {
            requesting_node_id: "node-a".to_string(),
            target_crate_or_file: "hgb-compiler".to_string(),
            patch_id: "patch-comp-4".to_string(),
            error_signature: "E0308 type mismatch follow-up".to_string(),
            patch_checksum: None,
            summary: None,
            lease_ttl_ms: 5_000,
            auto_commit_patch: false,
            now_ms: Some(2_004_000),
        });
        assert!(matches!(before_expiry, Err(MeshError::LockError(_))));

        let after_expiry = cluster
            .coordinate_self_healing(SelfHealingCoordinationRequest {
                requesting_node_id: "node-a".to_string(),
                target_crate_or_file: "hgb-compiler".to_string(),
                patch_id: "patch-comp-4".to_string(),
                error_signature: "E0308 type mismatch follow-up".to_string(),
                patch_checksum: None,
                summary: None,
                lease_ttl_ms: 5_000,
                auto_commit_patch: false,
                now_ms: Some(2_008_000),
            })
            .expect("Node A acquires after lease TTL expires");
        assert!(after_expiry.committed);

        // 6. Compact prefix into a .lance snapshot segment and run cosine vector similarity search
        // across both snapshot and active .lance files.
        let snap = cluster
            .compact_node_log("node-a", Some(4))
            .expect("Compact log to LanceDB")
            .expect("Snapshot created");
        assert!(snap.lance_path.exists());

        let query_vec = synthesize_healing_embedding(
            "E0308 mismatched types in wasm_codegen expected u64 found usize",
        );
        let hits = cluster
            .search_similar_healing_consensus("node-a", &query_vec, 4)
            .expect("Search LanceDB consensus log");
        assert!(!hits.is_empty());
        assert!(
            hits[0].payload_json.contains("E0308") && hits[0].payload_json.contains("wasm_codegen"),
            "Top cosine similarity hit must match E0308 wasm_codegen healing consensus entry: {:?}",
            hits[0]
        );
        assert!(hits[0].cosine_similarity > 0.5);
        assert!(hits[0].segment_path.exists());
    }
}
