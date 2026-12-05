//! # Headroom Dynamic Memory & Context Window Governor (`headroom_context_governor`)
//!
//! Solves context window overflow, duplicate RAG/AST bloat, and host memory/thermal pressure
//! during multi-turn autonomous coding loops.
//!
//! Five-stage deterministic governance pipeline:
//! 1. **Thermal & Memory PSI Tightening**: Shrinks effective context budget dynamically when host
//!    memory PSI (`> 80.0%`) or silicon temperature (`> 78.0 C`) breaches safe thresholds.
//! 2. **Protected Anchors**: Unconditionally preserves `PinnedConstraint` rules and recent
//!    `CompilerError` diagnostics.
//! 3. **AST / Semantic Cosine Deduplication**: Collapses near-duplicate chunks exceeding
//!    `semantic_dedup_threshold` into compact `DeduplicatedReference` entries and emits LanceDB
//!    eviction IDs.
//! 4. **Multi-Factor Relevance Scoring**: Ranks candidate chunks via
//!    `score = (importance * recency_decay) / log2(tokens + 2)`.
//! 5. **Hierarchical Structural Summarization**: Compresses middle-tier evicted `AstSymbol`
//!    chunks into dense signature summaries instead of blind lossy truncation.

use std::collections::{BTreeMap, HashSet};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

use crate::error::Result;
use crate::mojo_governor_bridge::{
    global_mojo_governor, MojoGovernorBridge, NeuralPidRlDecision, NeuralPidRlTelemetrySample,
    NeuralPidRlWeightState,
};

/// Classification of a context window chunk
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContextChunkKind {
    PinnedConstraint,
    CompilerError,
    AstSymbol,
    MemoryNote,
    ToolOutput,
    ConversationTurn,
}

/// Individual prompt/memory chunk subject to Headroom context governance
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContextChunk {
    pub id: String,
    pub source_path: String,
    pub kind: ContextChunkKind,
    pub content: String,
    pub importance_score: f32,
    pub turn_index: u64,
    pub embedding: Option<Vec<f32>>,
    pub token_count: usize,
}

impl ContextChunk {
    /// Constructs a `ContextChunk` with automatically computed structured token count
    pub fn new(
        id: impl Into<String>,
        source_path: impl Into<String>,
        kind: ContextChunkKind,
        content: impl Into<String>,
        importance_score: f32,
        turn_index: u64,
        embedding: Option<Vec<f32>>,
    ) -> Self {
        let content_str = content.into();
        let token_count = estimate_structured_tokens(&content_str, kind);
        Self {
            id: id.into(),
            source_path: source_path.into(),
            kind,
            content: content_str,
            importance_score: importance_score.clamp(0.0, 1.0),
            turn_index,
            embedding,
            token_count,
        }
    }
}

/// Policy configuration governing context window capacity, deduplication, and hardware pressure
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeadroomPolicy {
    pub max_context_tokens: usize,
    pub target_headroom_ratio: f32,
    pub semantic_dedup_threshold: f32,
    pub thermal_c: f32,
    pub memory_psi_pct: f32,
    pub pressure_shrink_factor: f32,
}

impl Default for HeadroomPolicy {
    fn default() -> Self {
        Self {
            max_context_tokens: 32_768,
            target_headroom_ratio: 0.15,
            semantic_dedup_threshold: 0.92,
            thermal_c: 55.0,
            memory_psi_pct: 45.0,
            pressure_shrink_factor: 0.65,
        }
    }
}

impl HeadroomPolicy {
    /// Builds a `HeadroomPolicy` calibrated by Actor-Critic Neural-PID RL guidance.
    /// When `decision.preemptive_triggered` is active, tightens `max_context_tokens`,
    /// `target_headroom_ratio`, and `pressure_shrink_factor` proactively before static breaches.
    pub fn from_neural_pid_rl(
        base_budget: usize,
        decision: &NeuralPidRlDecision,
        thermal_c: f32,
        memory_psi_pct: f32,
    ) -> Self {
        let base = Self {
            max_context_tokens: base_budget.max(128),
            thermal_c,
            memory_psi_pct,
            ..Self::default()
        };
        base.with_neural_pid_guidance(decision)
    }

    /// Returns a copy of this policy tightened by Neural-PID RL guidance.
    pub fn with_neural_pid_guidance(&self, decision: &NeuralPidRlDecision) -> Self {
        let mut next = self.clone();
        if decision.preemptive_triggered {
            let prune = decision.target_context_prune_ratio.clamp(0.0, 0.70);
            let shrink = (1.0 - prune).clamp(0.25, 1.0) as f32;
            next.max_context_tokens =
                ((self.max_context_tokens as f64) * (shrink as f64)).round().max(128.0) as usize;
            next.target_headroom_ratio =
                ((self.target_headroom_ratio as f64) + 0.50 * prune).clamp(0.15, 0.80) as f32;
            next.pressure_shrink_factor = self.pressure_shrink_factor.min(shrink).clamp(0.15, 1.0);
        }
        next
    }
}

/// Disposition chosen for a governed chunk
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextDisposition {
    RetainedFull,
    CollapsedDuplicateRef,
    SummarizedStructural,
    Evicted,
}

/// Reference pointing from a collapsed near-duplicate chunk to its canonical representative
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeduplicatedReference {
    pub collapsed_chunk_id: String,
    pub canonical_chunk_id: String,
    pub cosine_similarity: f32,
    pub tokens_saved: usize,
}

/// Hardware thermal & memory PSI budget adjustment telemetry
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeadroomPressureReport {
    pub effective_budget_tokens: usize,
    pub target_retained_tokens: usize,
    pub pressure_triggered: bool,
    pub thermal_triggered: bool,
    pub memory_psi_triggered: bool,
    pub applied_shrink_factor: f32,
    pub preemptive_pruned: bool,
    pub recommended_npu_freq_scale: f32,
    pub rl_state_value: f64,
    pub applied_prune_ratio: f32,
    pub throttle_risk_prob: f64,
}

/// Final outcome emitted by `HeadroomContextGovernor::govern_context`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeadroomCompactionResult {
    pub retained_chunks: Vec<ContextChunk>,
    pub deduplicated_refs: Vec<DeduplicatedReference>,
    pub structural_summaries: Vec<ContextChunk>,
    pub evicted_chunk_ids: Vec<String>,
    pub lancedb_prune_ids: Vec<String>,
    pub original_tokens: usize,
    pub final_tokens: usize,
    pub headroom_tokens_remaining: usize,
    pub pressure_report: HeadroomPressureReport,
    pub context_merkle_digest: String,
    pub governed_at_iso: String,
    pub recommended_npu_freq_scale: f32,
    pub rl_state_value: f64,
    pub preemptive_pruned: bool,
}

/// Dynamic Memory & Context Window Governor
#[derive(Debug, Default, Clone)]
pub struct HeadroomContextGovernor {
    neural_pid_guidance: Option<NeuralPidRlDecision>,
}

impl HeadroomContextGovernor {
    pub fn new() -> Self {
        Self {
            neural_pid_guidance: None,
        }
    }

    /// Constructs a governor configured with Actor-Critic Hybrid Neural-PID RL guidance,
    /// enabling preemptive context pruning and surfacing `recommended_npu_freq_scale`.
    pub fn with_neural_pid_rl(decision: NeuralPidRlDecision) -> Self {
        Self {
            neural_pid_guidance: Some(decision),
        }
    }

    /// Evaluates `sample` through the Actor-Critic Neural-PID bridge and returns a governor
    /// armed with the resulting preemptive guidance.
    pub fn with_neural_pid_telemetry(
        sample: &NeuralPidRlTelemetrySample,
        weight_state: &mut NeuralPidRlWeightState,
        bridge: Option<&MojoGovernorBridge>,
    ) -> Result<Self> {
        let gov = bridge.unwrap_or_else(|| global_mojo_governor());
        let decision = gov.eval_neural_pid_rl_step(sample, weight_state, 2.0, 0.5, 1.0, 0.68, 0.25)?;
        Ok(Self::with_neural_pid_rl(decision))
    }

    /// Evaluates `sample` and returns both a tightened `HeadroomPolicy` and the underlying
    /// `NeuralPidRlDecision` before static `78C/82C` or `80%` thresholds breach.
    pub fn build_policy_from_neural_pid(
        sample: &NeuralPidRlTelemetrySample,
        base_budget: usize,
        weight_state: &mut NeuralPidRlWeightState,
        bridge: Option<&MojoGovernorBridge>,
    ) -> Result<(HeadroomPolicy, NeuralPidRlDecision)> {
        let gov = bridge.unwrap_or_else(|| global_mojo_governor());
        let decision = gov.eval_neural_pid_rl_step(sample, weight_state, 2.0, 0.5, 1.0, 0.68, 0.25)?;
        let policy = HeadroomPolicy::from_neural_pid_rl(
            base_budget,
            &decision,
            sample.thermal_c as f32,
            sample.mem_psi_pct as f32,
        );
        Ok((policy, decision))
    }

    pub fn neural_pid_guidance(&self) -> Option<&NeuralPidRlDecision> {
        self.neural_pid_guidance.as_ref()
    }

    /// Computes effective context budget & target retained ceiling under current thermal/PSI state
    pub fn compute_effective_budget(policy: &HeadroomPolicy) -> HeadroomPressureReport {
        Self::compute_effective_budget_with_rl(policy, None)
    }

    /// Computes effective context budget & target retained ceiling incorporating optional
    /// Actor-Critic Neural-PID preemptive pruning & NPU scaling guidance.
    pub fn compute_effective_budget_with_rl(
        policy: &HeadroomPolicy,
        guidance: Option<&NeuralPidRlDecision>,
    ) -> HeadroomPressureReport {
        let memory_psi_triggered = policy.memory_psi_pct > 80.0;
        let thermal_triggered = policy.thermal_c > 78.0;
        let preemptive_pruned = guidance.is_some_and(|g| g.preemptive_triggered);
        let pressure_triggered = memory_psi_triggered || thermal_triggered || preemptive_pruned;

        let prune_ratio = guidance
            .map(|g| g.target_context_prune_ratio.clamp(0.0, 0.70))
            .unwrap_or(0.0);
        let rl_shrink = (1.0 - prune_ratio).clamp(0.25, 1.0) as f32;

        let applied_shrink_factor = if memory_psi_triggered || thermal_triggered {
            let base_shrink = policy.pressure_shrink_factor.clamp(0.15, 1.0);
            if preemptive_pruned {
                base_shrink.min(rl_shrink)
            } else {
                base_shrink
            }
        } else if preemptive_pruned {
            rl_shrink
        } else {
            1.0
        };

        let effective_budget_tokens =
            ((policy.max_context_tokens as f64) * (applied_shrink_factor as f64)).round() as usize;
        let base_hr = policy.target_headroom_ratio.clamp(0.0, 0.85) as f64;
        let headroom_ratio = if preemptive_pruned {
            (base_hr + 0.50 * prune_ratio).clamp(0.0, 0.85)
        } else {
            base_hr
        };
        let target_retained_tokens =
            ((effective_budget_tokens as f64) * (1.0 - headroom_ratio)).floor() as usize;

        HeadroomPressureReport {
            effective_budget_tokens,
            target_retained_tokens,
            pressure_triggered,
            thermal_triggered,
            memory_psi_triggered,
            applied_shrink_factor,
            preemptive_pruned,
            recommended_npu_freq_scale: guidance
                .map(|g| g.target_npu_freq_scale.clamp(0.25, 1.0) as f32)
                .unwrap_or(1.0),
            rl_state_value: guidance.map(|g| g.state_value).unwrap_or(0.0),
            applied_prune_ratio: if preemptive_pruned { prune_ratio as f32 } else { 0.0 },
            throttle_risk_prob: guidance.map(|g| g.throttle_risk_prob).unwrap_or(0.0),
        }
    }

    /// Evaluates multi-factor relevance + recency + density score:
    /// `score = importance * recency_decay / log2(tokens + 2)`
    pub fn score_chunk(chunk: &ContextChunk, max_turn: u64) -> f64 {
        let importance = chunk.importance_score.clamp(0.01, 1.0) as f64;
        let age = max_turn.saturating_sub(chunk.turn_index) as f64;
        let recency_decay = 1.0 / (1.0 + 0.15 * age);
        let tokens = chunk.token_count.max(1) as f64;
        let density_denom = (tokens + 2.0).log2().max(1.0);
        (importance * recency_decay) / density_denom
    }

    /// Governs context explicitly under a supplied `NeuralPidRlDecision`.
    pub fn govern_context_with_neural_pid(
        &self,
        chunks: &[ContextChunk],
        policy: &HeadroomPolicy,
        decision: &NeuralPidRlDecision,
    ) -> HeadroomCompactionResult {
        self.govern_context_inner(chunks, policy, Some(decision))
    }

    /// Governs a context window slice according to `HeadroomPolicy`, returning retained chunks,
    /// deduplication references, dense AST structural summaries, and LanceDB eviction IDs.
    pub fn govern_context(
        &self,
        chunks: &[ContextChunk],
        policy: &HeadroomPolicy,
    ) -> HeadroomCompactionResult {
        self.govern_context_inner(chunks, policy, self.neural_pid_guidance.as_ref())
    }

    fn govern_context_inner(
        &self,
        chunks: &[ContextChunk],
        policy: &HeadroomPolicy,
        guidance: Option<&NeuralPidRlDecision>,
    ) -> HeadroomCompactionResult {
        let pressure_report = Self::compute_effective_budget_with_rl(policy, guidance);
        let target_limit = pressure_report.target_retained_tokens;

        if chunks.is_empty() {
            let digest = compute_context_merkle_digest(
                pressure_report.effective_budget_tokens,
                &[],
                &[],
                &[],
            );
            let recommended_npu_freq_scale = pressure_report.recommended_npu_freq_scale;
            let rl_state_value = pressure_report.rl_state_value;
            let preemptive_pruned = pressure_report.preemptive_pruned;
            return HeadroomCompactionResult {
                retained_chunks: Vec::new(),
                deduplicated_refs: Vec::new(),
                structural_summaries: Vec::new(),
                evicted_chunk_ids: Vec::new(),
                lancedb_prune_ids: Vec::new(),
                original_tokens: 0,
                final_tokens: 0,
                headroom_tokens_remaining: pressure_report.effective_budget_tokens,
                pressure_report,
                context_merkle_digest: digest,
                governed_at_iso: Utc::now().to_rfc3339(),
                recommended_npu_freq_scale,
                rl_state_value,
                preemptive_pruned,
            };
        }

        // Normalize token counts for any caller-supplied zero-initialized chunks
        let normalized: Vec<ContextChunk> = chunks
            .iter()
            .map(|c| {
                let mut cloned = c.clone();
                if cloned.token_count == 0 && !cloned.content.trim().is_empty() {
                    cloned.token_count = estimate_structured_tokens(&cloned.content, cloned.kind);
                }
                cloned.importance_score = cloned.importance_score.clamp(0.0, 1.0);
                cloned
            })
            .collect();

        let original_tokens: usize = normalized.iter().map(|c| c.token_count).sum();
        let max_turn = normalized.iter().map(|c| c.turn_index).max().unwrap_or(0);

        // Sort into canonical preference order before deduplication:
        // PinnedConstraint > Recent CompilerError > higher turn_index > higher importance > lexical id
        let mut prioritized = normalized;
        prioritized.sort_by(|a, b| {
            let prio_a = canonical_priority_tier(a, max_turn);
            let prio_b = canonical_priority_tier(b, max_turn);
            prio_b
                .cmp(&prio_a)
                .then_with(|| b.turn_index.cmp(&a.turn_index))
                .then_with(|| {
                    b.importance_score
                        .partial_cmp(&a.importance_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.id.cmp(&b.id))
        });

        // Stage 2: AST / semantic cosine deduplication
        let dedup_threshold = policy.semantic_dedup_threshold.clamp(0.5, 1.0);
        let mut canonicals: Vec<(ContextChunk, Option<Vec<f32>>)> = Vec::new();
        let mut deduplicated_refs: Vec<DeduplicatedReference> = Vec::new();
        let mut evicted_chunk_ids: Vec<String> = Vec::new();
        let mut lancedb_prune_ids: Vec<String> = Vec::new();
        let mut seen_prune_ids: HashSet<String> = HashSet::new();

        for chunk in prioritized {
            if chunk.kind == ContextChunkKind::PinnedConstraint {
                let sketch = chunk
                    .embedding
                    .clone()
                    .or_else(|| Some(structural_sketch_embedding(&chunk.content)));
                canonicals.push((chunk, sketch));
                continue;
            }

            let cand_sketch = if chunk.embedding.is_none() {
                Some(structural_sketch_embedding(&chunk.content))
            } else {
                None
            };

            let mut dup_match: Option<(String, f32)> = None;
            for (canon, canon_sketch) in &canonicals {
                let sim = match (&chunk.embedding, &canon.embedding) {
                    (Some(a), Some(b)) if a.len() == b.len() && !a.is_empty() => {
                        cosine_similarity_f32(a, b)
                    }
                    _ => {
                        if chunk.content.trim() == canon.content.trim() {
                            1.0
                        } else if chunk.kind == canon.kind {
                            match (&cand_sketch, canon_sketch) {
                                (Some(sa), Some(sb)) => cosine_similarity_f32(sa, sb),
                                _ => 0.0,
                            }
                        } else {
                            0.0
                        }
                    }
                };

                if sim >= dedup_threshold {
                    dup_match = Some((canon.id.clone(), sim));
                    break;
                }
            }

            if let Some((canonical_id, sim)) = dup_match {
                debug!(
                    collapsed_id = %chunk.id,
                    canonical_id = %canonical_id,
                    similarity = sim,
                    "Headroom collapsed near-duplicate context chunk"
                );
                deduplicated_refs.push(DeduplicatedReference {
                    collapsed_chunk_id: chunk.id.clone(),
                    canonical_chunk_id: canonical_id,
                    cosine_similarity: sim,
                    tokens_saved: chunk.token_count,
                });
                evicted_chunk_ids.push(chunk.id.clone());
                if seen_prune_ids.insert(chunk.id.clone()) {
                    lancedb_prune_ids.push(chunk.id.clone());
                }
            } else {
                let stored_sketch = chunk
                    .embedding
                    .clone()
                    .or(cand_sketch);
                canonicals.push((chunk, stored_sketch));
            }
        }

        // Stage 1 & 3: Partition protected anchors vs scored candidates
        let mut protected: Vec<ContextChunk> = Vec::new();
        let mut candidates: Vec<(ContextChunk, f64)> = Vec::new();

        for (chunk, _) in canonicals {
            if is_protected_chunk(&chunk, max_turn) {
                protected.push(chunk);
            } else {
                let score = Self::score_chunk(&chunk, max_turn);
                candidates.push((chunk, score));
            }
        }

        // Sort candidates descending by multi-factor relevance-recency-density score
        candidates.sort_by(|(ca, sa), (cb, sb)| {
            sb.partial_cmp(sa)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| cb.turn_index.cmp(&ca.turn_index))
                .then_with(|| ca.id.cmp(&cb.id))
        });

        // Stage 4: Budget packing with hierarchical AST structural summarization
        let mut retained_chunks: Vec<ContextChunk> = Vec::new();
        let mut structural_summaries: Vec<ContextChunk> = Vec::new();
        let mut used_tokens: usize = 0;

        // First retain all PinnedConstraint chunks unconditionally, then recent CompilerError chunks
        let mut pinned: Vec<ContextChunk> = Vec::new();
        let mut recent_errors: Vec<ContextChunk> = Vec::new();
        for chunk in protected {
            if chunk.kind == ContextChunkKind::PinnedConstraint {
                pinned.push(chunk);
            } else {
                recent_errors.push(chunk);
            }
        }

        for chunk in pinned {
            used_tokens += chunk.token_count;
            retained_chunks.push(chunk);
        }

        // Retain recent compiler errors (newest first if budget is severely constrained)
        recent_errors.sort_by(|a, b| b.turn_index.cmp(&a.turn_index).then_with(|| a.id.cmp(&b.id)));
        for (idx, chunk) in recent_errors.into_iter().enumerate() {
            if idx == 0 || used_tokens + chunk.token_count <= target_limit {
                used_tokens += chunk.token_count;
                retained_chunks.push(chunk);
            } else {
                // Even if older duplicate/overflow recent error cannot fit in full under extreme pressure,
                // keep compact diagnostic summary if budget allows
                let summary_text = extract_structural_summary(&chunk);
                let summary_tokens = estimate_structured_tokens(&summary_text, chunk.kind);
                if used_tokens + summary_tokens <= target_limit {
                    used_tokens += summary_tokens;
                    structural_summaries.push(ContextChunk {
                        id: format!("summary:{}", chunk.id),
                        source_path: chunk.source_path.clone(),
                        kind: chunk.kind,
                        content: summary_text,
                        importance_score: chunk.importance_score,
                        turn_index: chunk.turn_index,
                        embedding: None,
                        token_count: summary_tokens,
                    });
                }
                evicted_chunk_ids.push(chunk.id.clone());
                if seen_prune_ids.insert(chunk.id.clone()) {
                    lancedb_prune_ids.push(chunk.id);
                }
            }
        }

        // Pack candidates in score order; when middle-tier AstSymbol (or structured MemoryNote)
        // chunks cannot fit in full, attempt immediate structural summary compression so they
        // are condensed rather than replaced by low-value filler turns.
        let mut deferred_evicted: Vec<ContextChunk> = Vec::new();
        for (chunk, _score) in candidates {
            if used_tokens + chunk.token_count <= target_limit {
                used_tokens += chunk.token_count;
                retained_chunks.push(chunk);
            } else if is_summarizable_middle_tier(&chunk) {
                let summary_text = extract_structural_summary(&chunk);
                let summary_tokens = estimate_structured_tokens(&summary_text, chunk.kind);
                if summary_tokens < chunk.token_count && used_tokens + summary_tokens <= target_limit
                {
                    used_tokens += summary_tokens;
                    structural_summaries.push(ContextChunk {
                        id: format!("summary:{}", chunk.id),
                        source_path: chunk.source_path.clone(),
                        kind: chunk.kind,
                        content: summary_text,
                        importance_score: chunk.importance_score,
                        turn_index: chunk.turn_index,
                        embedding: None,
                        token_count: summary_tokens,
                    });
                }
                evicted_chunk_ids.push(chunk.id.clone());
                if seen_prune_ids.insert(chunk.id.clone()) {
                    lancedb_prune_ids.push(chunk.id);
                }
            } else {
                deferred_evicted.push(chunk);
            }
        }

        for chunk in deferred_evicted {
            evicted_chunk_ids.push(chunk.id.clone());
            if seen_prune_ids.insert(chunk.id.clone()) {
                lancedb_prune_ids.push(chunk.id);
            }
        }

        // Sort retained & summaries chronologically by (turn_index, id) for coherent LLM prompt order
        retained_chunks.sort_by(|a, b| a.turn_index.cmp(&b.turn_index).then_with(|| a.id.cmp(&b.id)));
        structural_summaries
            .sort_by(|a, b| a.turn_index.cmp(&b.turn_index).then_with(|| a.id.cmp(&b.id)));

        let final_tokens = used_tokens;
        let headroom_tokens_remaining = pressure_report
            .effective_budget_tokens
            .saturating_sub(final_tokens);

        let context_merkle_digest = compute_context_merkle_digest(
            pressure_report.effective_budget_tokens,
            &retained_chunks,
            &structural_summaries,
            &evicted_chunk_ids,
        );

        info!(
            original_tokens = original_tokens,
            final_tokens = final_tokens,
            effective_budget = pressure_report.effective_budget_tokens,
            pressure_triggered = pressure_report.pressure_triggered,
            deduped = deduplicated_refs.len(),
            summarized = structural_summaries.len(),
            evicted = evicted_chunk_ids.len(),
            "HeadroomContextGovernor completed context window compaction"
        );

        let recommended_npu_freq_scale = pressure_report.recommended_npu_freq_scale;
        let rl_state_value = pressure_report.rl_state_value;
        let preemptive_pruned = pressure_report.preemptive_pruned;

        HeadroomCompactionResult {
            retained_chunks,
            deduplicated_refs,
            structural_summaries,
            evicted_chunk_ids,
            lancedb_prune_ids,
            original_tokens,
            final_tokens,
            headroom_tokens_remaining,
            pressure_report,
            context_merkle_digest,
            governed_at_iso: Utc::now().to_rfc3339(),
            recommended_npu_freq_scale,
            rl_state_value,
            preemptive_pruned,
        }
    }
}

/// Structured subword-aware token estimator tuned for code AST, compiler diagnostics, and prose
pub fn estimate_structured_tokens(text: &str, kind: ContextChunkKind) -> usize {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return 0;
    }

    let mut lexical_units: usize = 0;
    let mut ident_len: usize = 0;
    let mut punct_run: usize = 0;
    let mut newlines: usize = 0;
    let mut prev_lower = false;

    for ch in trimmed.chars() {
        if ch == '\n' {
            newlines += 1;
        }
        if ch.is_whitespace() {
            if ident_len > 0 {
                lexical_units += 1 + (ident_len.saturating_sub(1) / 8);
                ident_len = 0;
            }
            if punct_run > 0 {
                lexical_units += (punct_run + 1) / 2;
                punct_run = 0;
            }
            prev_lower = false;
        } else if ch.is_alphanumeric() || ch == '_' {
            if punct_run > 0 {
                lexical_units += (punct_run + 1) / 2;
                punct_run = 0;
            }
            if ch == '_' || (prev_lower && ch.is_uppercase()) {
                lexical_units += 1;
                ident_len = 0;
            } else {
                ident_len += 1;
            }
            prev_lower = ch.is_lowercase();
        } else {
            if ident_len > 0 {
                lexical_units += 1 + (ident_len.saturating_sub(1) / 8);
                ident_len = 0;
            }
            punct_run += 1;
            prev_lower = false;
        }
    }

    if ident_len > 0 {
        lexical_units += 1 + (ident_len.saturating_sub(1) / 8);
    }
    if punct_run > 0 {
        lexical_units += (punct_run + 1) / 2;
    }

    let structural_units = lexical_units + (newlines / 3);
    let char_floor = (trimmed.chars().count() + 3) / 4;
    let base = structural_units.max(char_floor);

    let multiplier = match kind {
        ContextChunkKind::CompilerError | ContextChunkKind::AstSymbol | ContextChunkKind::ToolOutput => {
            1.12
        }
        ContextChunkKind::PinnedConstraint
        | ContextChunkKind::MemoryNote
        | ContextChunkKind::ConversationTurn => 1.0,
    };

    ((base as f64) * multiplier).ceil().max(1.0) as usize
}

/// Computes cosine similarity in `[-1.0, 1.0]` between two float vectors
pub fn cosine_similarity_f32(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0f64;
    let mut norm_a = 0.0f64;
    let mut norm_b = 0.0f64;
    for (x, y) in a.iter().zip(b.iter()) {
        let xf = *x as f64;
        let yf = *y as f64;
        dot += xf * yf;
        norm_a += xf * xf;
        norm_b += yf * yf;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom > 1e-12 {
        (dot / denom).clamp(-1.0, 1.0) as f32
    } else {
        0.0
    }
}

/// Extracts a dense structural summary preserving AST signatures and diagnostic anchors
pub fn extract_structural_summary(chunk: &ContextChunk) -> String {
    let mut sigs: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for line in chunk.content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        let is_structural = trimmed.starts_with("pub fn ")
            || trimmed.starts_with("pub async fn ")
            || trimmed.starts_with("async fn ")
            || trimmed.starts_with("fn ")
            || trimmed.starts_with("pub struct ")
            || trimmed.starts_with("struct ")
            || trimmed.starts_with("pub enum ")
            || trimmed.starts_with("enum ")
            || trimmed.starts_with("pub trait ")
            || trimmed.starts_with("trait ")
            || trimmed.starts_with("impl ")
            || trimmed.starts_with("impl<")
            || trimmed.starts_with("pub mod ")
            || trimmed.starts_with("export interface ")
            || trimmed.starts_with("export class ")
            || trimmed.starts_with("export async function ")
            || trimmed.starts_with("export function ")
            || trimmed.starts_with("class ")
            || trimmed.starts_with("def ")
            || trimmed.starts_with("async def ")
            || trimmed.contains("error[E");

        if is_structural {
            let clean = trimmed
                .split('{')
                .next()
                .unwrap_or(trimmed)
                .trim()
                .chars()
                .take(96)
                .collect::<String>();
            if !clean.is_empty() && seen.insert(clean.clone()) {
                sigs.push(clean);
                if sigs.len() >= 6 {
                    break;
                }
            }
        }
    }

    if sigs.is_empty() {
        let fallback: String = chunk
            .content
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("")
            .chars()
            .take(110)
            .collect();
        sigs.push(fallback);
    }

    let line_count = chunk.content.lines().count().max(1);
    format!(
        "[AST_SUMMARY id={} path={} turn={} lines={} orig_tokens={} | {}]",
        chunk.id,
        chunk.source_path,
        chunk.turn_index,
        line_count,
        chunk.token_count,
        sigs.join(" ; ")
    )
}

fn canonical_priority_tier(chunk: &ContextChunk, max_turn: u64) -> u8 {
    match chunk.kind {
        ContextChunkKind::PinnedConstraint => 3,
        ContextChunkKind::CompilerError if chunk.turn_index + 3 >= max_turn => 2,
        _ => 1,
    }
}

fn is_protected_chunk(chunk: &ContextChunk, max_turn: u64) -> bool {
    match chunk.kind {
        ContextChunkKind::PinnedConstraint => true,
        ContextChunkKind::CompilerError => chunk.turn_index + 3 >= max_turn,
        _ => false,
    }
}

fn is_summarizable_middle_tier(chunk: &ContextChunk) -> bool {
    match chunk.kind {
        ContextChunkKind::AstSymbol => true,
        ContextChunkKind::MemoryNote => chunk.importance_score >= 0.4 && chunk.token_count > 60,
        _ => false,
    }
}

/// Generates a deterministic 64-dim hashed identifier sketch for embedding-less AST chunks
fn structural_sketch_embedding(content: &str) -> Vec<f32> {
    let mut vec = vec![0.0f32; 64];
    let mut token = String::new();
    let mut token_count = 0usize;

    for ch in content.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            token.push(ch.to_ascii_lowercase());
        } else if !token.is_empty() {
            accumulate_sketch_token(&mut vec, &token);
            token.clear();
            token_count += 1;
        }
    }
    if !token.is_empty() {
        accumulate_sketch_token(&mut vec, &token);
        token_count += 1;
    }

    if token_count == 0 {
        return vec;
    }
    let norm: f32 = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 1e-8 {
        for v in &mut vec {
            *v /= norm;
        }
    }
    vec
}

fn accumulate_sketch_token(vec: &mut [f32], token: &str) {
    let digest = blake3::hash(token.as_bytes());
    let bytes = digest.as_bytes();
    let idx = (bytes[0] as usize) % vec.len();
    let sign = if (bytes[1] & 1) == 0 { 1.0f32 } else { -1.0f32 };
    vec[idx] += sign;
}

fn compute_context_merkle_digest(
    effective_budget: usize,
    retained: &[ContextChunk],
    summaries: &[ContextChunk],
    evicted_ids: &[String],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&(effective_budget as u64).to_le_bytes());

    let mut sorted_retained: BTreeMap<&str, &str> = BTreeMap::new();
    for c in retained {
        sorted_retained.insert(c.id.as_str(), c.content.as_str());
    }
    for (id, content) in sorted_retained {
        hasher.update(b"R:");
        hasher.update(id.as_bytes());
        hasher.update(content.as_bytes());
    }

    for s in summaries {
        hasher.update(b"S:");
        hasher.update(s.id.as_bytes());
        hasher.update(s.content.as_bytes());
    }

    for eid in evicted_ids {
        hasher.update(b"E:");
        hasher.update(eid.as_bytes());
    }

    format!("hgb-ctx-{}", &hasher.finalize().to_hex()[..24])
}
