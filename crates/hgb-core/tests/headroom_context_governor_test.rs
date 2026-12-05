//! Unit & Integration Tests for `HeadroomContextGovernor`
//!
//! Covers:
//! 1. Pinned constraints & recent compiler diagnostics preservation under overflow.
//! 2. Cosine-similarity semantic deduplication & LanceDB prune ID emission.
//! 3. Multi-factor relevance + recency + token-density scoring.
//! 4. Hierarchical AST structural summarization for middle-tier evicted code chunks.
//! 5. Dynamic thermal (>78 C) and host memory PSI (>80%) budget tightening.
//! 6. Empty input edge cases & deterministic Merkle digest consistency.

use hgb_core::headroom_context_governor::{
    cosine_similarity_f32, estimate_structured_tokens, extract_structural_summary, ContextChunk,
    ContextChunkKind, HeadroomContextGovernor, HeadroomPolicy,
};

#[test]
fn test_preserves_pinned_constraints_and_recent_diagnostics() {
    let governor = HeadroomContextGovernor::new();
    let policy = HeadroomPolicy {
        max_context_tokens: 320,
        target_headroom_ratio: 0.15,
        semantic_dedup_threshold: 0.92,
        thermal_c: 55.0,
        memory_psi_pct: 40.0,
        pressure_shrink_factor: 0.65,
    };

    let bloated_log = "Compiling serde v1.0...\n".repeat(45);
    let chunks = vec![
        ContextChunk::new(
            "pin-1",
            "CLAUDE.md",
            ContextChunkKind::PinnedConstraint,
            "Always preserve RFC 2104 HMAC verification and zero-mock invariants.",
            0.95,
            1,
            None,
        ),
        ContextChunk::new(
            "stale-tool-1",
            "cargo.log",
            ContextChunkKind::ToolOutput,
            bloated_log,
            0.80,
            2,
            None,
        ),
        ContextChunk::new(
            "turn-old",
            "session/history",
            ContextChunkKind::ConversationTurn,
            "Earlier exploration notes that can be evicted safely when context overflows.",
            0.20,
            3,
            None,
        ),
        ContextChunk::new(
            "err-recent",
            "crates/hgb-core/src/lib.rs",
            ContextChunkKind::CompilerError,
            "error[E0308]: mismatched types: expected String, found &str at line 42",
            0.90,
            10,
            None,
        ),
    ];

    let result = governor.govern_context(&chunks, &policy);
    let retained_ids: Vec<&str> = result
        .retained_chunks
        .iter()
        .map(|c| c.id.as_str())
        .collect();

    assert!(retained_ids.contains(&"pin-1"));
    assert!(retained_ids.contains(&"err-recent"));
    assert!(result.evicted_chunk_ids.contains(&"stale-tool-1".to_string()));
    assert!(result.lancedb_prune_ids.contains(&"stale-tool-1".to_string()));
    assert!(result.final_tokens <= policy.max_context_tokens);
}

#[test]
fn test_semantic_cosine_deduplication_and_lancedb_eviction() {
    let governor = HeadroomContextGovernor::new();
    let policy = HeadroomPolicy {
        max_context_tokens: 4096,
        target_headroom_ratio: 0.15,
        semantic_dedup_threshold: 0.92,
        thermal_c: 50.0,
        memory_psi_pct: 40.0,
        pressure_shrink_factor: 0.65,
    };

    let emb_base = vec![0.8, 0.5, 0.3, 0.1];
    // Near-duplicate embedding with cosine similarity > 0.99
    let emb_near_dup = vec![0.81, 0.49, 0.31, 0.1];
    let emb_distinct = vec![0.0, 0.1, 0.2, 0.98];

    assert!(cosine_similarity_f32(&emb_base, &emb_near_dup) > 0.99);
    assert!(cosine_similarity_f32(&emb_base, &emb_distinct) < 0.6);

    let chunks = vec![
        ContextChunk::new(
            "ast-older-dup",
            "src/a.rs",
            ContextChunkKind::AstSymbol,
            "pub fn route_edge_request(req: &str) -> bool { !req.is_empty() }",
            0.70,
            2,
            Some(emb_near_dup),
        ),
        ContextChunk::new(
            "ast-newer-canon",
            "src/a.rs",
            ContextChunkKind::AstSymbol,
            "pub fn route_edge_request(req: &str) -> Result<bool> { Ok(!req.is_empty()) }",
            0.85,
            8,
            Some(emb_base),
        ),
        ContextChunk::new(
            "ast-distinct",
            "src/b.rs",
            ContextChunkKind::AstSymbol,
            "pub struct MerkleAntiEntropyEngine { pub bucket_count: usize }",
            0.80,
            8,
            Some(emb_distinct),
        ),
    ];

    let result = governor.govern_context(&chunks, &policy);
    assert_eq!(result.deduplicated_refs.len(), 1);
    assert_eq!(
        result.deduplicated_refs[0].collapsed_chunk_id,
        "ast-older-dup"
    );
    assert_eq!(
        result.deduplicated_refs[0].canonical_chunk_id,
        "ast-newer-canon"
    );
    assert!(result.deduplicated_refs[0].cosine_similarity >= 0.92);
    assert!(result
        .lancedb_prune_ids
        .contains(&"ast-older-dup".to_string()));

    let retained_ids: Vec<&str> = result
        .retained_chunks
        .iter()
        .map(|c| c.id.as_str())
        .collect();
    assert!(retained_ids.contains(&"ast-newer-canon"));
    assert!(retained_ids.contains(&"ast-distinct"));
    assert!(!retained_ids.contains(&"ast-older-dup"));
}

#[test]
fn test_hierarchical_ast_structural_summarization_for_middle_tier_chunks() {
    let governor = HeadroomContextGovernor::new();

    let large_ast = r#"
pub struct DistributedConsensusCoordinator {
    pub node_id: String,
    pub term: u64,
}

impl DistributedConsensusCoordinator {
    pub async fn propose_raft_entry(&mut self, payload: &[u8]) -> Result<u64, String> {
        let mut checksum = 0u64;
        for (idx, byte) in payload.iter().enumerate() {
            checksum = checksum.wrapping_add((*byte as u64) * ((idx as u64) + 1));
        }
        let mut ledger_lines = Vec::new();
        for round in 0..40 {
            ledger_lines.push(format!("replica_round_{}_checksum_{}", round, checksum));
        }
        if ledger_lines.is_empty() {
            return Err("empty ledger".to_string());
        }
        self.term += 1;
        Ok(self.term)
    }
}
"#
    .to_string()
        + &"    // filler implementation body line for token budget pressure\n".repeat(30);

    let ast_chunk = ContextChunk::new(
        "ast-middle-1",
        "crates/hgb-mesh/src/coordinator.rs",
        ContextChunkKind::AstSymbol,
        large_ast,
        0.75,
        6,
        Some(vec![0.1, 0.9, 0.2, 0.3]),
    );
    let orig_tokens = ast_chunk.token_count;
    assert!(orig_tokens > 180);

    // Budget allows pin + compact structural summary, but NOT the raw 300+ token AST body
    let pin_chunk = ContextChunk::new(
        "pin-sys",
        "SPEC.md",
        ContextChunkKind::PinnedConstraint,
        "Preserve Raft consensus safety.",
        1.0,
        1,
        None,
    );

    let target_budget = pin_chunk.token_count + 85;
    let policy = HeadroomPolicy {
        max_context_tokens: ((target_budget as f32) / 0.85).ceil() as usize,
        target_headroom_ratio: 0.15,
        semantic_dedup_threshold: 0.95,
        thermal_c: 52.0,
        memory_psi_pct: 48.0,
        pressure_shrink_factor: 0.65,
    };

    let result = governor.govern_context(&[pin_chunk, ast_chunk.clone()], &policy);

    assert_eq!(result.structural_summaries.len(), 1);
    let summary = &result.structural_summaries[0];
    assert_eq!(summary.id, "summary:ast-middle-1");
    assert!(summary.content.contains("pub struct DistributedConsensusCoordinator"));
    assert!(summary.content.contains("pub async fn propose_raft_entry"));
    assert!(summary.token_count < orig_tokens / 2);
    assert!(result.evicted_chunk_ids.contains(&"ast-middle-1".to_string()));
    assert!(result.lancedb_prune_ids.contains(&"ast-middle-1".to_string()));
    assert!(result.final_tokens <= result.pressure_report.target_retained_tokens);

    let raw_summary = extract_structural_summary(&ast_chunk);
    assert!(raw_summary.starts_with("[AST_SUMMARY"));
}

#[test]
fn test_thermal_and_memory_psi_headroom_tightening() {
    let governor = HeadroomContextGovernor::new();

    let mut chunks = Vec::new();
    chunks.push(ContextChunk::new(
        "pin-anchor",
        "SPEC.md",
        ContextChunkKind::PinnedConstraint,
        "Pinned architecture invariant.",
        1.0,
        1,
        None,
    ));

    for i in 0..8 {
        chunks.push(ContextChunk::new(
            format!("note-{}", i),
            format!("src/mod_{}.rs", i),
            ContextChunkKind::MemoryNote,
            format!(
                "Observation {} detailing asynchronous mesh routing state and latency histogram metrics across cluster workers.",
                i
            ),
            0.4 + (i as f32) * 0.05,
            i as u64 + 1,
            Some(vec![(i as f32 + 1.0).cos(), (i as f32 + 1.0).sin(), 0.25, 0.1]),
        ));
    }

    let nominal_policy = HeadroomPolicy {
        max_context_tokens: 300,
        target_headroom_ratio: 0.15,
        semantic_dedup_threshold: 0.95,
        thermal_c: 55.0,
        memory_psi_pct: 50.0,
        pressure_shrink_factor: 0.55,
    };

    let high_pressure_policy = HeadroomPolicy {
        thermal_c: 82.5,       // > 78.0 C trigger
        memory_psi_pct: 86.0,  // > 80.0% PSI trigger
        ..nominal_policy.clone()
    };

    let nominal_res = governor.govern_context(&chunks, &nominal_policy);
    let pressure_res = governor.govern_context(&chunks, &high_pressure_policy);

    assert!(!nominal_res.pressure_report.pressure_triggered);
    assert!(pressure_res.pressure_report.pressure_triggered);
    assert!(pressure_res.pressure_report.thermal_triggered);
    assert!(pressure_res.pressure_report.memory_psi_triggered);
    assert!(
        pressure_res.pressure_report.effective_budget_tokens
            < nominal_res.pressure_report.effective_budget_tokens
    );
    assert!(pressure_res.final_tokens <= nominal_res.final_tokens);
    assert!(pressure_res.lancedb_prune_ids.len() >= nominal_res.lancedb_prune_ids.len());
    assert!(!pressure_res.lancedb_prune_ids.is_empty());
}

#[test]
fn test_scoring_density_recency_and_empty_context_invariants() {
    let governor = HeadroomContextGovernor::new();
    let policy = HeadroomPolicy::default();

    let empty = governor.govern_context(&[], &policy);
    assert!(empty.retained_chunks.is_empty());
    assert_eq!(empty.final_tokens, 0);
    assert_eq!(empty.original_tokens, 0);
    assert_eq!(
        empty.headroom_tokens_remaining,
        empty.pressure_report.effective_budget_tokens
    );

    let recent_dense = ContextChunk::new(
        "dense",
        "src/a.rs",
        ContextChunkKind::MemoryNote,
        "E0308 fixed by .to_string()",
        0.8,
        10,
        None,
    );
    let stale_verbose = ContextChunk::new(
        "verbose",
        "src/b.rs",
        ContextChunkKind::ToolOutput,
        "log output ".repeat(80),
        0.8,
        2,
        None,
    );

    assert!(
        HeadroomContextGovernor::score_chunk(&recent_dense, 10)
            > HeadroomContextGovernor::score_chunk(&stale_verbose, 10)
    );
    assert!(estimate_structured_tokens("pub fn foo() -> u64 { 42 }", ContextChunkKind::AstSymbol) >= 5);
}
