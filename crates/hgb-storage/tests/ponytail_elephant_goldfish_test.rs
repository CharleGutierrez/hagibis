//! Integration tests for Integration 1 (Ponytail Context & State Manestream)
//! and Integration 3 (Elephant Goldfish Tiered Associative Memory).

use std::collections::HashSet;

use serde_json::json;
use tempfile::tempdir;

use hgb_storage::{
    compute_elephant_embedding, compute_ponytail_embedding, cosine_similarity,
    decode_quantized_vector_zstd, encode_quantized_vector_zstd, BraidConfig,
    ChaosOutcomeEpisode, CompilerErrorEpisode, ElephantGoldfishMemory, EpisodeKind,
    EpisodePayload, MultiAgentHandoffBraid, OtelTelemetryEpisode, PonytailManestream,
    PonytailStrandNode, RecallQuery, DEFAULT_ZSTD_LEVEL,
};

#[test]
fn test_ponytail_multi_agent_alignment_ast_continuity_and_reopen() {
    let src_dir = tempdir().expect("src tempdir");
    let dst_dir = tempdir().expect("dst tempdir");
    let dim = 64;

    let stream = PonytailManestream::open_or_create(src_dir.path(), dim).expect("open stream");

    // Deep AST ancestry spanning multiple agent strands ingested out of chronological order:
    // root_mod (architect, lamport=1)
    //   -> parent_struct (architect, lamport=2)
    //   -> helper_trait (reviewer, lamport=4)
    //        -> patch_fn (coder, lamport=12, parent_hash=parent_struct, depends_on=[helper_trait])
    let root_mod = PonytailStrandNode::new(
        "strand-architect",
        "architect",
        1,
        10_000,
        1,
        "crates/hgb-storage/src/lib.rs",
        "hgb_storage",
        "module",
        "Top-level storage crate AST root module",
    )
    .with_node_hash("ast-root-mod")
    .with_salience(0.15)
    .with_token_estimate(35);

    let parent_struct = PonytailStrandNode::new(
        "strand-architect",
        "architect",
        2,
        10_010,
        2,
        "crates/hgb-storage/src/engine.rs",
        "hgb_storage::StorageEngine",
        "struct",
        "Concurrent transactional vector storage struct with RwLock slots",
    )
    .with_node_hash("ast-parent-struct")
    .with_parent_hash("ast-root-mod")
    .with_salience(0.20)
    .with_token_estimate(40);

    let helper_trait = PonytailStrandNode::new(
        "strand-reviewer",
        "reviewer",
        4,
        10_020,
        1,
        "crates/hgb-storage/src/traits.rs",
        "hgb_storage::WriteGuardFence",
        "trait",
        "Invariant trait guarding mutable slot acquisition",
    )
    .with_node_hash("ast-helper-trait")
    .with_parent_hash("ast-root-mod")
    .with_salience(0.18)
    .with_token_estimate(35);

    let patch_fn = PonytailStrandNode::new(
        "strand-patcher",
        "coder",
        12,
        10_100,
        1,
        "crates/hgb-storage/src/engine.rs",
        "hgb_storage::StorageEngine::commit_slot",
        "fn",
        "Fix borrow E0596 by upgrading read guard to write guard in commit_slot",
    )
    .with_node_hash("ast-patch-fn")
    .with_parent_hash("ast-parent-struct")
    .with_depends_on(vec!["ast-helper-trait".to_string()])
    .with_content_snippet("let mut slots = self.slots.write()?; slots.insert(k, v);")
    .with_salience(1.8)
    .with_token_estimate(45);

    // Deliberately ingest child before parents and interleave 20 repetitive saturation chatter nodes
    let mut batch = vec![patch_fn, helper_trait, parent_struct, root_mod];
    let chatter_vec = compute_ponytail_embedding(
        "agent heartbeat status polling idle unchanged telemetry loop",
        dim,
    );
    for i in 0..20u64 {
        batch.push(
            PonytailStrandNode::new(
                if i % 2 == 0 {
                    "strand-verifier"
                } else {
                    "strand-patcher"
                },
                "verifier",
                5 + (i % 6),
                10_030 + i,
                i + 1,
                "crates/hgb-storage/src/poll.rs",
                "hgb_storage::poll::heartbeat",
                "note",
                "agent heartbeat status polling idle unchanged telemetry loop",
            )
            .with_node_hash(format!("ast-chatter-{i:02}"))
            .with_salience(0.60)
            .with_token_estimate(30)
            .with_vector(chatter_vec.clone()),
        );
    }

    stream.ingest_strand_batch(batch).expect("ingest batch");
    assert_eq!(stream.len(), 24);
    assert_eq!(stream.lance_count(), 24);

    // 1. Chronological alignment across all concurrent strands
    let (aligned, align_receipt) = stream.align_streams(None).expect("align streams");
    assert_eq!(aligned.len(), 24);
    assert!(align_receipt.chronological_monotonic_verified);
    assert!(align_receipt.structural_continuity_verified);
    assert_eq!(align_receipt.strand_count, 4);
    assert_eq!(aligned[0].node_hash, "ast-root-mod");
    assert_eq!(aligned[1].node_hash, "ast-parent-struct");
    assert_eq!(aligned.last().unwrap().node_hash, "ast-patch-fn");
    for w in aligned.windows(2) {
        assert!(w[0].canonical_order_key() <= w[1].canonical_order_key());
    }

    // 2. Anti-saturation braiding under tight capacity caps (max_vectors=4, max_tokens=165)
    //    must collapse saturation chatter and NEVER drop AST ancestors of retained ast-patch-fn!
    let tight_cfg = BraidConfig::default()
        .with_max_vectors(4)
        .with_max_tokens(165)
        .with_cosine_dedup_threshold(0.95)
        .with_focus_query_text("commit_slot E0596 write guard");

    let braid = stream
        .export_handoff_braid("handoff-session-alpha", &tight_cfg)
        .expect("export handoff braid");

    assert!(braid.verify_integrity());
    assert!(braid.alignment_receipt.structural_continuity_verified);
    assert!(braid.alignment_receipt.chronological_monotonic_verified);
    assert!(
        braid.alignment_receipt.deduplicated_saturated_nodes >= 15,
        "expected saturation dedup >= 15, got {}",
        braid.alignment_receipt.deduplicated_saturated_nodes
    );

    let retained_hashes: HashSet<&str> =
        braid.nodes.iter().map(|n| n.node_hash.as_str()).collect();
    assert!(retained_hashes.contains("ast-patch-fn"));
    assert!(retained_hashes.contains("ast-parent-struct"));
    assert!(retained_hashes.contains("ast-helper-trait"));
    assert!(retained_hashes.contains("ast-root-mod"));
    assert!(braid.nodes.len() <= 4);
    assert!(braid.alignment_receipt.total_tokens <= 165);

    // Even under an ultra-tight cap smaller than the 4-node ancestor chain (max_vectors=2),
    // retaining ast-patch-fn MUST keep its full parent_hash & depends_on closure intact!
    let ultra_tight_cfg = BraidConfig::default()
        .with_max_vectors(2)
        .with_max_tokens(90)
        .with_pinned_hashes(vec!["ast-patch-fn".to_string()]);
    let ultra_braid = stream
        .braid_and_align("handoff-ultra-tight", &ultra_tight_cfg)
        .expect("ultra tight braid");
    assert!(ultra_braid.verify_integrity());
    let ultra_hashes: HashSet<&str> = ultra_braid
        .nodes
        .iter()
        .map(|n| n.node_hash.as_str())
        .collect();
    assert!(ultra_hashes.contains("ast-patch-fn"));
    assert!(ultra_hashes.contains("ast-parent-struct"));
    assert!(ultra_hashes.contains("ast-helper-trait"));
    assert!(ultra_hashes.contains("ast-root-mod"));

    // 3. Serialization round-trip & BLAKE3 tamper rejection
    let json_payload = braid.to_json().expect("serialize braid");
    let decoded = MultiAgentHandoffBraid::from_json(&json_payload).expect("deserialize braid");
    assert!(decoded.verify_integrity());

    let peer_engine =
        PonytailManestream::open_or_create(dst_dir.path(), dim).expect("open peer");
    let mut tampered = MultiAgentHandoffBraid::from_json(&json_payload).expect("clone");
    tampered.nodes[0].ast_summary.push_str(" [tampered]");
    assert!(!tampered.verify_integrity());
    assert!(peer_engine.import_handoff_braid(&tampered).is_err());
    assert_eq!(peer_engine.len(), 0);

    // 4. Import valid braid, drop engine, reopen from disk, verify LanceDB + query_aligned_context
    let import_report = peer_engine
        .import_handoff_braid(&decoded)
        .expect("import valid braid");
    assert_eq!(import_report.imported_nodes, 4);
    assert_eq!(import_report.upserted_to_lance, 4);
    drop(peer_engine);

    let reopened = PonytailManestream::open_or_create(dst_dir.path(), dim).expect("reopen peer");
    assert_eq!(reopened.len(), 4);
    assert_eq!(reopened.lance_count(), 4);
    let reopened_chron = reopened.get_chronological_braid();
    assert_eq!(reopened_chron[0].node_hash, "ast-root-mod");
    assert_eq!(reopened_chron[3].node_hash, "ast-patch-fn");

    let query_res = reopened
        .query_aligned_context(Some("commit_slot write guard E0596"), None, 1, true)
        .expect("query aligned context");
    assert!(query_res.structural_continuity_verified);
    let ctx_hashes: HashSet<&str> = query_res
        .chronological_context
        .iter()
        .map(|n| n.node_hash.as_str())
        .collect();
    assert!(ctx_hashes.contains("ast-patch-fn"));
    assert!(ctx_hashes.contains("ast-parent-struct"));
    assert!(ctx_hashes.contains("ast-helper-trait"));
    assert!(ctx_hashes.contains("ast-root-mod"));
    for w in query_res.chronological_context.windows(2) {
        assert!(w[0].canonical_order_key() <= w[1].canonical_order_key());
    }
}

#[test]
fn test_elephant_goldfish_bounded_hot_ram_500_multi_month_events_and_recall() {
    let dir = tempdir().expect("elephant tempdir");
    let hot_cap = 16;
    let dim = 128;

    // Verify raw INT8+zstd compression & cosine fidelity before multi-month ingestion
    let sample_vec = compute_elephant_embedding(
        "error[E0596] cannot borrow self.slots as mutable behind immutable reference",
        dim,
    );
    let zstd_blob = encode_quantized_vector_zstd(&sample_vec, DEFAULT_ZSTD_LEVEL).expect("encode");
    let dequantized = decode_quantized_vector_zstd(&zstd_blob).expect("decode");
    let quant_cos = cosine_similarity(&sample_vec, &dequantized);
    assert!(quant_cos > 0.995, "INT8 cosine fidelity too low: {quant_cos}");
    assert!(
        zstd_blob.len() < sample_vec.len() * 4,
        "zstd INT8 blob ({}) should be much smaller than f32 ({})",
        zstd_blob.len(),
        sample_vec.len() * 4
    );

    let mem = ElephantGoldfishMemory::open_or_create(dir.path(), hot_cap, dim)
        .expect("open elephant goldfish");
    let month_ms: u64 = 30 * 24 * 3600 * 1000;
    let base_ts: u64 = 1_700_000_000_000;

    // Month 1: Landmark resolved compiler error E0596
    let e0596_err = CompilerErrorEpisode {
        diagnostic_code: "E0596".to_string(),
        crate_name: "hgb-storage".to_string(),
        file_path: "crates/hgb-storage/src/slot_table.rs".to_string(),
        error_message:
            "cannot borrow `self.slots` as mutable, as it is behind a `&` reference".to_string(),
        patch_diff: Some(
            "- let slots = self.slots.read()?;\n+ let mut slots = self.slots.write()?;".to_string(),
        ),
        resolved: true,
    };
    let r1 = mem
        .ingest_compiler_error(e0596_err.clone(), Some(base_ts), None)
        .expect("ingest landmark compiler error");
    let e0596_fp = r1.fingerprint.clone();

    // Month 1: Landmark chaos-test recovery outcome
    mem.ingest_chaos_outcome(
        ChaosOutcomeEpisode {
            chaos_scenario: "nvme_split_brain_kill9".to_string(),
            exit_code: 0,
            recovery_ms: 84,
            root_cause: "Unclean SIGKILL during Lance manifest atomic swap left orphaned WAL frames"
                .to_string(),
            mitigation: "fsync WAL checkpoint barrier + Raft term fence replay".to_string(),
        },
        Some(base_ts + 5_000),
        None,
    )
    .expect("ingest landmark chaos outcome");

    // Simulate 550 events across 5+ months: compiler errors, chaos runs, and OTel traces
    for i in 0..550u64 {
        let ts = base_ts + ((i + 1) * (month_ms / 100));
        match i % 3 {
            0 => {
                mem.ingest_compiler_error(
                    CompilerErrorEpisode {
                        diagnostic_code: format!("E{:04}", 300 + (i % 90)),
                        crate_name: format!("hgb-mod-{}", i % 7),
                        file_path: format!("crates/hgb-mod-{}/src/file_{}.rs", i % 7, i),
                        error_message: format!(
                            "mismatched lifetime or trait bound on worker batch #{i} channel"
                        ),
                        patch_diff: if i % 6 == 0 {
                            Some(format!("+ impl Send + Sync for WorkerBatch{i} {{}}"))
                        } else {
                            None
                        },
                        resolved: i % 6 == 0,
                    },
                    Some(ts),
                    None,
                )
                .expect("ingest simulated compiler error");
            }
            1 => {
                mem.ingest_chaos_outcome(
                    ChaosOutcomeEpisode {
                        chaos_scenario: format!("packet_drop_storm_{i}"),
                        exit_code: if i % 4 == 1 { 0 } else { 137 },
                        recovery_ms: 50 + (i % 400),
                        root_cause: format!("Transient quorum stall under simulated partition #{i}"),
                        mitigation: format!("Adaptive backoff retry schedule #{i}"),
                    },
                    Some(ts),
                    None,
                )
                .expect("ingest simulated chaos run");
            }
            _ => {
                mem.ingest_otel_event(
                    OtelTelemetryEpisode {
                        trace_id: format!("trace-{i:06}"),
                        span_id: format!("span-{i:06}"),
                        parent_span_id: None,
                        service_name: "hgb-daemon".to_string(),
                        operation_name: format!("vector_compact_pass_{}", i % 11),
                        status_code: if i % 5 == 2 { "ERROR" } else { "OK" }.to_string(),
                        latency_ms: 12.5 + (i % 50) as f64,
                        attributes: json!({"batch": i, "nvme_queue": i % 4}),
                    },
                    Some(ts),
                    None,
                )
                .expect("ingest otel span");
            }
        }

        // Strict hot RAM bound check after EVERY single ingestion
        assert!(
            mem.hot_len() <= hot_cap,
            "GoldfishBuffer exceeded hot_capacity ({} > {hot_cap}) at iteration {i}",
            mem.hot_len()
        );
    }

    // Month 6: The same E0596 compiler error recurs (unresolved this time!).
    // Recurring fingerprint deduplication must bump occurrence_count, update last_seen_ms,
    // AND preserve the historical resolved patch_diff from Month 1!
    let recurrence_ts = base_ts + 6 * month_ms;
    mem.ingest_compiler_error(
        CompilerErrorEpisode {
            diagnostic_code: e0596_err.diagnostic_code,
            crate_name: e0596_err.crate_name,
            file_path: e0596_err.file_path,
            error_message: e0596_err.error_message,
            patch_diff: None,
            resolved: false,
        },
        Some(recurrence_ts),
        None,
    )
    .expect("ingest recurring E0596");
    assert!(mem.hot_len() <= hot_cap);

    // Explicit consolidation drains remaining hot items cleanly
    let summary = mem.consolidate().expect("consolidate");
    assert!(summary.consolidated_episodes > 0);
    assert_eq!(mem.hot_len(), 0);

    let stats = mem.stats().expect("stats");
    assert!(stats.fts5_active, "SQLite FTS5 should be active");
    assert!(stats.elephant_distinct_fingerprints >= 550);
    assert!(stats.elephant_total_occurrences >= 553);
    assert_eq!(stats.lance_vector_count, stats.elephant_distinct_fingerprints);
    assert!(
        stats.total_compressed_int8_vector_bytes < stats.total_raw_vector_bytes,
        "INT8 zstd vectors ({}) should be smaller than raw f32 ({})",
        stats.total_compressed_int8_vector_bytes,
        stats.total_raw_vector_bytes
    );
    assert!(
        stats.overall_compression_ratio > 1.3,
        "Expected compression ratio > 1.3, got {}",
        stats.overall_compression_ratio
    );

    // Reopen from disk in fresh instance and verify associative recall
    drop(mem);
    let reopened =
        ElephantGoldfishMemory::open_or_create(dir.path(), hot_cap, dim).expect("reopen");
    assert_eq!(reopened.hot_len(), 0);

    let e0596_stored = reopened
        .get_by_fingerprint(&e0596_fp)
        .expect("fetch fp")
        .expect("e0596 exists");
    assert_eq!(e0596_stored.occurrence_count, 2);
    assert_eq!(e0596_stored.first_seen_ms, base_ts);
    assert_eq!(e0596_stored.last_seen_ms, recurrence_ts);

    let compiler_hits = reopened
        .recall(&RecallQuery::new(
            "E0596 cannot borrow self.slots as mutable behind reference",
            5,
        ))
        .expect("recall E0596");
    assert!(!compiler_hits.is_empty());
    let top_compiler = &compiler_hits[0];
    assert_eq!(top_compiler.episode.fingerprint, e0596_fp);
    assert!(top_compiler.fts_bm25_score > 0.0);
    assert!(top_compiler.int8_dequantized_cosine_score > 0.5);
    assert!(top_compiler.resolution_boost > 0.0);
    match &top_compiler.episode.payload {
        EpisodePayload::CompilerError(c) => {
            assert_eq!(c.diagnostic_code, "E0596");
            assert!(c.resolved);
            assert!(c
                .patch_diff
                .as_deref()
                .unwrap_or("")
                .contains("self.slots.write()"));
        }
        other => panic!("Expected CompilerError, got {other:?}"),
    }

    let chaos_hits = reopened
        .recall(
            &RecallQuery::new("nvme_split_brain_kill9 WAL checkpoint barrier", 3)
                .with_kinds(vec![EpisodeKind::ChaosOutcome]),
        )
        .expect("recall chaos outcome");
    assert!(!chaos_hits.is_empty());
    match &chaos_hits[0].episode.payload {
        EpisodePayload::ChaosOutcome(c) => {
            assert_eq!(c.chaos_scenario, "nvme_split_brain_kill9");
            assert!(c.mitigation.contains("Raft term fence"));
        }
        other => panic!("Expected ChaosOutcome, got {other:?}"),
    }

    let otel_hits = reopened
        .recall(
            &RecallQuery::new("hgb-daemon vector_compact_pass", 3)
                .with_kinds(vec![EpisodeKind::OtelEvent]),
        )
        .expect("recall otel");
    assert!(!otel_hits.is_empty());
    assert_eq!(otel_hits[0].episode.kind, EpisodeKind::OtelEvent);
}
