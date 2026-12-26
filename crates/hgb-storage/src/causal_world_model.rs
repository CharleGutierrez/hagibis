//! # Step 2: Persistent World Model & Causal Memory Graph
//!
//! 3-tier ACID SQLite WAL cognitive memory store:
//! - **Episodic Memory:** Timestamped task trajectories, env diffs, failure root causes.
//! - **Semantic Memory:** Verified domain facts/schemas/API contracts with provenance & TTL.
//! - **Procedural Memory:** Reusable, test-verified skills and executable workflows.
//!
//! Plus a **Causal Belief Graph** linking `(precondition, action) -> observed_effect`:
//! - Beta-Bernoulli Bayesian updates (`alpha += 1.0` on confirmation, `beta += 1.5` on contradiction)
//! - Exponential temporal confidence decay on query
//! - Automatic invalidation when `confidence < 0.35 && contradiction_count >= 2`
//!
//! And a bounded `consolidate_episodes(max_batch, now_ms)` worker (`max_batch <= 64`)
//! that compresses raw episodes into verified causal belief edges and semantic facts.

use std::path::Path;
use std::sync::{Arc, Mutex};

use hgb_core::error::{HgbError, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

pub const MAX_CONSOLIDATION_BATCH: usize = 64;
pub const INVALIDATION_CONFIDENCE_THRESHOLD: f64 = 0.35;
pub const INVALIDATION_MIN_CONTRADICTIONS: u64 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpisodicMemoryRecord {
    pub episode_id: String,
    pub task_domain: String,
    pub precondition: String,
    pub action_taken: String,
    pub observed_effect: String,
    pub env_diff_summary: String,
    pub failure_root_cause: Option<String>,
    pub succeeded: bool,
    pub timestamp_ms: u64,
    pub consolidated: bool,
    pub blake3_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticFactRecord {
    pub fact_id: String,
    pub subject: String,
    pub predicate: String,
    pub object_value: String,
    pub provenance: String,
    pub confidence: f64,
    pub created_at_ms: u64,
    pub ttl_ms: Option<u64>,
    pub blake3_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProceduralSkillRecord {
    pub skill_id: String,
    pub name: String,
    pub domain: String,
    pub wit_signature: String,
    pub workflow_json: String,
    pub verified_tests_passed: u64,
    pub wasm_blake3: String,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CausalBeliefEdge {
    pub edge_id: String,
    pub precondition: String,
    pub action: String,
    pub observed_effect: String,
    pub alpha: f64,
    pub beta: f64,
    pub raw_confidence: f64,
    pub decayed_confidence: f64,
    pub support_count: u64,
    pub contradiction_count: u64,
    pub invalidated: bool,
    pub last_observed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsolidationReport {
    pub episodes_processed: usize,
    pub causal_edges_updated: usize,
    pub semantic_facts_derived: usize,
    pub edges_invalidated: usize,
}

fn hash_fields(prefix: &str, parts: &[&str]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(prefix.as_bytes());
    for p in parts {
        h.update(b"|");
        h.update(p.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

/// Persistent 3-tier World Model & Causal Belief Graph backed by SQLite WAL.
#[derive(Clone)]
pub struct CausalWorldModel {
    conn: Arc<Mutex<Connection>>,
    half_life_ms: f64,
}

impl CausalWorldModel {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -4000;
             PRAGMA journal_size_limit = 8388608;
             PRAGMA mmap_size = 0;",
        )?;
        let model = Self {
            conn: Arc::new(Mutex::new(conn)),
            half_life_ms: 7.0 * 24.0 * 3600.0 * 1000.0, // 7-day default half-life
        };
        model.init_schema()?;
        Ok(model)
    }

    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let model = Self {
            conn: Arc::new(Mutex::new(conn)),
            half_life_ms: 7.0 * 24.0 * 3600.0 * 1000.0,
        };
        model.init_schema()?;
        Ok(model)
    }

    pub fn with_half_life_ms(mut self, half_life_ms: f64) -> Self {
        self.half_life_ms = half_life_ms.max(1.0);
        self
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS episodic_memory (
                episode_id TEXT PRIMARY KEY,
                task_domain TEXT NOT NULL,
                precondition TEXT NOT NULL,
                action_taken TEXT NOT NULL,
                observed_effect TEXT NOT NULL,
                env_diff_summary TEXT NOT NULL,
                failure_root_cause TEXT,
                succeeded INTEGER NOT NULL,
                timestamp_ms INTEGER NOT NULL,
                consolidated INTEGER NOT NULL DEFAULT 0,
                blake3_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ep_cons ON episodic_memory(consolidated, timestamp_ms);

            CREATE TABLE IF NOT EXISTS semantic_memory (
                fact_id TEXT PRIMARY KEY,
                subject TEXT NOT NULL,
                predicate TEXT NOT NULL,
                object_value TEXT NOT NULL,
                provenance TEXT NOT NULL,
                confidence REAL NOT NULL,
                created_at_ms INTEGER NOT NULL,
                ttl_ms INTEGER,
                blake3_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sem_subj ON semantic_memory(subject, predicate);

            CREATE TABLE IF NOT EXISTS procedural_memory (
                skill_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                domain TEXT NOT NULL,
                wit_signature TEXT NOT NULL,
                workflow_json TEXT NOT NULL,
                verified_tests_passed INTEGER NOT NULL,
                wasm_blake3 TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS causal_belief_edges (
                edge_id TEXT PRIMARY KEY,
                precondition TEXT NOT NULL,
                action TEXT NOT NULL,
                observed_effect TEXT NOT NULL,
                alpha REAL NOT NULL,
                beta REAL NOT NULL,
                support_count INTEGER NOT NULL,
                contradiction_count INTEGER NOT NULL,
                invalidated INTEGER NOT NULL DEFAULT 0,
                last_observed_ms INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_causal_pa ON causal_belief_edges(precondition, action);",
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_episode(
        &self,
        episode_id: &str,
        task_domain: &str,
        precondition: &str,
        action_taken: &str,
        observed_effect: &str,
        env_diff_summary: &str,
        failure_root_cause: Option<&str>,
        succeeded: bool,
        timestamp_ms: u64,
    ) -> Result<EpisodicMemoryRecord> {
        let digest = hash_fields(
            "hgb-ep-v1",
            &[
                episode_id,
                task_domain,
                precondition,
                action_taken,
                observed_effect,
                if succeeded { "1" } else { "0" },
            ],
        );
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT OR REPLACE INTO episodic_memory
             (episode_id, task_domain, precondition, action_taken, observed_effect,
              env_diff_summary, failure_root_cause, succeeded, timestamp_ms, consolidated, blake3_hash)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,0,?10)",
            params![
                episode_id,
                task_domain,
                precondition,
                action_taken,
                observed_effect,
                env_diff_summary,
                failure_root_cause,
                if succeeded { 1i64 } else { 0i64 },
                timestamp_ms as i64,
                digest,
            ],
        )?;
        Ok(EpisodicMemoryRecord {
            episode_id: episode_id.into(),
            task_domain: task_domain.into(),
            precondition: precondition.into(),
            action_taken: action_taken.into(),
            observed_effect: observed_effect.into(),
            env_diff_summary: env_diff_summary.into(),
            failure_root_cause: failure_root_cause.map(String::from),
            succeeded,
            timestamp_ms,
            consolidated: false,
            blake3_hash: digest,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_semantic_fact(
        &self,
        fact_id: &str,
        subject: &str,
        predicate: &str,
        object_value: &str,
        provenance: &str,
        confidence: f64,
        created_at_ms: u64,
        ttl_ms: Option<u64>,
    ) -> Result<SemanticFactRecord> {
        let conf = confidence.clamp(0.0, 1.0);
        let digest = hash_fields("hgb-sem-v1", &[fact_id, subject, predicate, object_value, provenance]);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT OR REPLACE INTO semantic_memory
             (fact_id, subject, predicate, object_value, provenance, confidence, created_at_ms, ttl_ms, blake3_hash)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                fact_id,
                subject,
                predicate,
                object_value,
                provenance,
                conf,
                created_at_ms as i64,
                ttl_ms.map(|v| v as i64),
                digest,
            ],
        )?;
        Ok(SemanticFactRecord {
            fact_id: fact_id.into(),
            subject: subject.into(),
            predicate: predicate.into(),
            object_value: object_value.into(),
            provenance: provenance.into(),
            confidence: conf,
            created_at_ms,
            ttl_ms,
            blake3_hash: digest,
        })
    }

    /// Queries non-expired semantic facts with strict OOM-safe pagination (`limit <= 128`).
    pub fn query_semantic_facts(
        &self,
        subject: &str,
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<SemanticFactRecord>> {
        let capped = limit.clamp(1, 128) as i64;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT fact_id, subject, predicate, object_value, provenance, confidence, created_at_ms, ttl_ms, blake3_hash
             FROM semantic_memory
             WHERE subject = ?1
               AND (ttl_ms IS NULL OR (created_at_ms + ttl_ms) > ?2)
             ORDER BY confidence DESC, created_at_ms DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![subject, now_ms as i64, capped], |r| {
            let ttl_opt: Option<i64> = r.get(7)?;
            Ok(SemanticFactRecord {
                fact_id: r.get(0)?,
                subject: r.get(1)?,
                predicate: r.get(2)?,
                object_value: r.get(3)?,
                provenance: r.get(4)?,
                confidence: r.get(5)?,
                created_at_ms: r.get::<_, i64>(6)?.max(0) as u64,
                ttl_ms: ttl_opt.map(|v| v.max(0) as u64),
                blake3_hash: r.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn register_procedural_skill(&self, skill: &ProceduralSkillRecord) -> Result<()> {
        if skill.verified_tests_passed == 0 {
            return Err(HgbError::Verification(
                "procedural skill must pass at least 1 verified test before registration".into(),
            ));
        }
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT OR REPLACE INTO procedural_memory
             (skill_id, name, domain, wit_signature, workflow_json, verified_tests_passed, wasm_blake3, updated_at_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                skill.skill_id,
                skill.name,
                skill.domain,
                skill.wit_signature,
                skill.workflow_json,
                skill.verified_tests_passed as i64,
                skill.wasm_blake3,
                skill.updated_at_ms as i64,
            ],
        )?;
        Ok(())
    }

    pub fn list_procedural_skills(&self, domain: Option<&str>, limit: usize) -> Result<Vec<ProceduralSkillRecord>> {
        let capped = limit.clamp(1, 128) as i64;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<ProceduralSkillRecord> {
            Ok(ProceduralSkillRecord {
                skill_id: r.get(0)?,
                name: r.get(1)?,
                domain: r.get(2)?,
                wit_signature: r.get(3)?,
                workflow_json: r.get(4)?,
                verified_tests_passed: r.get::<_, i64>(5)?.max(0) as u64,
                wasm_blake3: r.get(6)?,
                updated_at_ms: r.get::<_, i64>(7)?.max(0) as u64,
            })
        };
        if let Some(d) = domain {
            let mut stmt = conn.prepare(
                "SELECT skill_id, name, domain, wit_signature, workflow_json, verified_tests_passed, wasm_blake3, updated_at_ms
                 FROM procedural_memory WHERE domain = ?1 ORDER BY updated_at_ms DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![d, capped], map_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT skill_id, name, domain, wit_signature, workflow_json, verified_tests_passed, wasm_blake3, updated_at_ms
                 FROM procedural_memory ORDER BY updated_at_ms DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![capped], map_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    /// Beta-Bernoulli Bayesian update for `(precondition, action) -> observed_effect`.
    pub fn observe_causal_outcome(
        &self,
        precondition: &str,
        action: &str,
        observed_effect: &str,
        held: bool,
        now_ms: u64,
    ) -> Result<CausalBeliefEdge> {
        let edge_id = hash_fields("hgb-causal-v1", &[precondition, action, observed_effect]);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let existing: Option<(f64, f64, i64, i64)> = conn
            .query_row(
                "SELECT alpha, beta, support_count, contradiction_count FROM causal_belief_edges WHERE edge_id = ?1",
                params![edge_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .ok();

        let (mut alpha, mut beta, mut support, mut contra) = match existing {
            Some((a, b, s, c)) => (a, b, s.max(0) as u64, c.max(0) as u64),
            None => (1.0, 1.0, 0, 0), // Uniform Beta(1,1) prior
        };

        if held {
            alpha += 1.0;
            support += 1;
        } else {
            beta += 1.5; // Asymmetric penalty: contradictions weigh faster than confirmations
            contra += 1;
        }
        let raw_conf = alpha / (alpha + beta);
        let invalidated = raw_conf < INVALIDATION_CONFIDENCE_THRESHOLD && contra >= INVALIDATION_MIN_CONTRADICTIONS;

        conn.execute(
            "INSERT OR REPLACE INTO causal_belief_edges
             (edge_id, precondition, action, observed_effect, alpha, beta, support_count, contradiction_count, invalidated, last_observed_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                edge_id,
                precondition,
                action,
                observed_effect,
                alpha,
                beta,
                support as i64,
                contra as i64,
                if invalidated { 1i64 } else { 0i64 },
                now_ms as i64,
            ],
        )?;

        Ok(CausalBeliefEdge {
            edge_id,
            precondition: precondition.into(),
            action: action.into(),
            observed_effect: observed_effect.into(),
            alpha,
            beta,
            raw_confidence: raw_conf,
            decayed_confidence: raw_conf,
            support_count: support,
            contradiction_count: contra,
            invalidated,
            last_observed_ms: now_ms,
        })
    }

    /// Queries causal edges for `(precondition, action)` applying exponential temporal decay.
    pub fn query_causal_beliefs(
        &self,
        precondition: &str,
        action: &str,
        now_ms: u64,
        include_invalidated: bool,
        limit: usize,
    ) -> Result<Vec<CausalBeliefEdge>> {
        let capped = limit.clamp(1, 64) as i64;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let sql = if include_invalidated {
            "SELECT edge_id, precondition, action, observed_effect, alpha, beta, support_count, contradiction_count, invalidated, last_observed_ms
             FROM causal_belief_edges WHERE precondition = ?1 AND action = ?2 LIMIT ?3"
        } else {
            "SELECT edge_id, precondition, action, observed_effect, alpha, beta, support_count, contradiction_count, invalidated, last_observed_ms
             FROM causal_belief_edges WHERE precondition = ?1 AND action = ?2 AND invalidated = 0 LIMIT ?3"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(params![precondition, action, capped], |r| {
            let alpha: f64 = r.get(4)?;
            let beta: f64 = r.get(5)?;
            let last_ms = r.get::<_, i64>(9)?.max(0) as u64;
            let raw = alpha / (alpha + beta);
            let age_ms = now_ms.saturating_sub(last_ms) as f64;
            let decay = (0.5_f64).powf(age_ms / self.half_life_ms);
            Ok(CausalBeliefEdge {
                edge_id: r.get(0)?,
                precondition: r.get(1)?,
                action: r.get(2)?,
                observed_effect: r.get(3)?,
                alpha,
                beta,
                raw_confidence: raw,
                decayed_confidence: raw * decay,
                support_count: r.get::<_, i64>(6)?.max(0) as u64,
                contradiction_count: r.get::<_, i64>(7)?.max(0) as u64,
                invalidated: r.get::<_, i64>(8)? != 0,
                last_observed_ms: last_ms,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out.sort_by(|a, b| b.decayed_confidence.partial_cmp(&a.decayed_confidence).unwrap_or(std::cmp::Ordering::Equal));
        Ok(out)
    }

    /// Bounded consolidation compressing raw episodes into causal edges and semantic rules.
    pub fn consolidate_episodes(&self, max_batch: usize, now_ms: u64) -> Result<ConsolidationReport> {
        let batch = max_batch.clamp(1, MAX_CONSOLIDATION_BATCH) as i64;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let outcome = (|| -> Result<ConsolidationReport> {
            let pending: Vec<(String, String, String, String, String, bool, u64)> = {
                let mut stmt = conn.prepare(
                    "SELECT episode_id, task_domain, precondition, action_taken, observed_effect, succeeded, timestamp_ms
                     FROM episodic_memory
                     WHERE consolidated = 0
                     ORDER BY timestamp_ms ASC
                     LIMIT ?1",
                )?;
                let rows = stmt.query_map(params![batch], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)? != 0,
                        r.get::<_, i64>(6)?.max(0) as u64,
                    ))
                })?;
                let mut v = Vec::new();
                for row in rows {
                    v.push(row?);
                }
                v
            };

            let mut report = ConsolidationReport {
                episodes_processed: 0,
                causal_edges_updated: 0,
                semantic_facts_derived: 0,
                edges_invalidated: 0,
            };

            for (ep_id, domain, pre, act, eff, ok, ts) in pending {
                let edge_id = hash_fields("hgb-causal-v1", &[&pre, &act, &eff]);
                let existing: Option<(f64, f64, i64, i64)> = conn
                    .query_row(
                        "SELECT alpha, beta, support_count, contradiction_count FROM causal_belief_edges WHERE edge_id = ?1",
                        params![edge_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .ok();
                let (mut alpha, mut beta, mut support, mut contra) = match existing {
                    Some((a, b, s, c)) => (a, b, s.max(0) as u64, c.max(0) as u64),
                    None => (1.0, 1.0, 0, 0),
                };
                if ok {
                    alpha += 1.0;
                    support += 1;
                } else {
                    beta += 1.5;
                    contra += 1;
                }
                let raw_conf = alpha / (alpha + beta);
                let invalidated = raw_conf < INVALIDATION_CONFIDENCE_THRESHOLD && contra >= INVALIDATION_MIN_CONTRADICTIONS;
                conn.execute(
                    "INSERT OR REPLACE INTO causal_belief_edges
                     (edge_id, precondition, action, observed_effect, alpha, beta, support_count, contradiction_count, invalidated, last_observed_ms)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    params![
                        edge_id, pre, act, eff, alpha, beta,
                        support as i64, contra as i64,
                        if invalidated { 1i64 } else { 0i64 },
                        ts.max(now_ms) as i64,
                    ],
                )?;
                report.causal_edges_updated += 1;
                if invalidated {
                    report.edges_invalidated += 1;
                }
                if support >= 2 && !invalidated && raw_conf >= 0.70 {
                    let fact_id = hash_fields("hgb-derived-sem", &[&pre, &act, &eff]);
                    let pred = format!("action:{act}");
                    let prov = format!("consolidated:{domain}:{edge_id}");
                    let digest = hash_fields("hgb-sem-v1", &[&fact_id, &pre, &pred, &eff, &prov]);
                    conn.execute(
                        "INSERT OR REPLACE INTO semantic_memory
                         (fact_id, subject, predicate, object_value, provenance, confidence, created_at_ms, ttl_ms, blake3_hash)
                         VALUES (?1,?2,?3,?4,?5,?6,?7,NULL,?8)",
                        params![fact_id, pre, pred, eff, prov, raw_conf.clamp(0.0, 1.0), now_ms as i64, digest],
                    )?;
                    report.semantic_facts_derived += 1;
                }
                conn.execute(
                    "UPDATE episodic_memory SET consolidated = 1 WHERE episode_id = ?1",
                    params![ep_id],
                )?;
                report.episodes_processed += 1;
            }
            Ok(report)
        })();
        match outcome {
            Ok(rep) => {
                conn.execute_batch("COMMIT;")?;
                Ok(rep)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    /// Returns live row counts across all 3 memory tiers and causal belief graph.
    pub fn counts(&self) -> Result<(u64, u64, u64, u64)> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let episodes: i64 = conn.query_row("SELECT COUNT(*) FROM episodic_memory", [], |r| r.get(0))?;
        let facts: i64 = conn.query_row("SELECT COUNT(*) FROM semantic_memory", [], |r| r.get(0))?;
        let skills: i64 = conn.query_row("SELECT COUNT(*) FROM procedural_memory", [], |r| r.get(0))?;
        let edges: i64 = conn.query_row("SELECT COUNT(*) FROM causal_belief_edges", [], |r| r.get(0))?;
        Ok((
            episodes.max(0) as u64,
            facts.max(0) as u64,
            skills.max(0) as u64,
            edges.max(0) as u64,
        ))
    }

    /// Returns recent episodes for a domain (most recent first), bounded to `limit`.
    pub fn query_recent_episodes(
        &self,
        task_domain: &str,
        limit: usize,
    ) -> Result<Vec<EpisodicMemoryRecord>> {
        let capped = limit.clamp(1, 32) as i64;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT episode_id, task_domain, precondition, action_taken, observed_effect,
                    env_diff_summary, failure_root_cause, succeeded, timestamp_ms, consolidated, blake3_hash
             FROM episodic_memory
             WHERE task_domain = ?1
             ORDER BY timestamp_ms DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![task_domain, capped], |r| {
            Ok(EpisodicMemoryRecord {
                episode_id: r.get(0)?,
                task_domain: r.get(1)?,
                precondition: r.get(2)?,
                action_taken: r.get(3)?,
                observed_effect: r.get(4)?,
                env_diff_summary: r.get(5)?,
                failure_root_cause: r.get(6)?,
                succeeded: r.get::<_, i64>(7)? != 0,
                timestamp_ms: r.get::<_, i64>(8)?.max(0) as u64,
                consolidated: r.get::<_, i64>(9)? != 0,
                blake3_hash: r.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Returns top active (non-invalidated) causal beliefs matching a precondition across all actions.
    pub fn query_beliefs_for_precondition(
        &self,
        precondition: &str,
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<CausalBeliefEdge>> {
        let capped = limit.clamp(1, 32) as i64;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT edge_id, precondition, action, observed_effect, alpha, beta, support_count, contradiction_count, invalidated, last_observed_ms
             FROM causal_belief_edges
             WHERE precondition = ?1 AND invalidated = 0
             ORDER BY last_observed_ms DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![precondition, capped], |r| {
            let alpha: f64 = r.get(4)?;
            let beta: f64 = r.get(5)?;
            let last_ms = r.get::<_, i64>(9)?.max(0) as u64;
            let raw = alpha / (alpha + beta);
            let age_ms = now_ms.saturating_sub(last_ms) as f64;
            let decay = (0.5_f64).powf(age_ms / self.half_life_ms);
            Ok(CausalBeliefEdge {
                edge_id: r.get(0)?,
                precondition: r.get(1)?,
                action: r.get(2)?,
                observed_effect: r.get(3)?,
                alpha,
                beta,
                raw_confidence: raw,
                decayed_confidence: raw * decay,
                support_count: r.get::<_, i64>(6)?.max(0) as u64,
                contradiction_count: r.get::<_, i64>(7)?.max(0) as u64,
                invalidated: r.get::<_, i64>(8)? != 0,
                last_observed_ms: last_ms,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out.sort_by(|a, b| {
            b.decayed_confidence
                .partial_cmp(&a.decayed_confidence)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_three_tier_memory_and_ttl_expiry() {
        let model = CausalWorldModel::in_memory().unwrap();
        model
            .upsert_semantic_fact("f1", "host", "ram_mb", "7867", "probe", 0.99, 1_000, Some(500))
            .unwrap();
        assert_eq!(model.query_semantic_facts("host", 1_200, 10).unwrap().len(), 1);
        assert_eq!(model.query_semantic_facts("host", 1_600, 10).unwrap().len(), 0);

        // Unverified procedural skill must be rejected
        let bad_skill = ProceduralSkillRecord {
            skill_id: "s0".into(),
            name: "unverified".into(),
            domain: "ops".into(),
            wit_signature: "func()".into(),
            workflow_json: "{}".into(),
            verified_tests_passed: 0,
            wasm_blake3: "abc".into(),
            updated_at_ms: 1_000,
        };
        assert!(model.register_procedural_skill(&bad_skill).is_err());

        let ok_skill = ProceduralSkillRecord {
            verified_tests_passed: 3,
            ..bad_skill
        };
        model.register_procedural_skill(&ok_skill).unwrap();
        assert_eq!(model.list_procedural_skills(Some("ops"), 10).unwrap().len(), 1);
    }

    #[test]
    fn test_bayesian_causal_confirmation_contradiction_and_decay() {
        let model = CausalWorldModel::in_memory().unwrap().with_half_life_ms(1_000.0);
        // 3 confirmations drive confidence up
        model.observe_causal_outcome("high_temp", "throttle_jobs", "cool_down", true, 100).unwrap();
        model.observe_causal_outcome("high_temp", "throttle_jobs", "cool_down", true, 200).unwrap();
        let confirmed = model.observe_causal_outcome("high_temp", "throttle_jobs", "cool_down", true, 300).unwrap();
        assert!(confirmed.raw_confidence > 0.75);
        assert!(!confirmed.invalidated);

        // Temporal decay after one half-life halves decayed_confidence
        let later = model.query_causal_beliefs("high_temp", "throttle_jobs", 1_300, false, 10).unwrap();
        assert!((later[0].decayed_confidence - confirmed.raw_confidence * 0.5).abs() < 0.02);

        // Repeated contradictions invalidate an unreliable edge
        let mut e = model.observe_causal_outcome("p", "a", "false_eff", false, 100).unwrap();
        assert!(!e.invalidated);
        e = model.observe_causal_outcome("p", "a", "false_eff", false, 200).unwrap();
        assert!(e.invalidated);
        assert!(model.query_causal_beliefs("p", "a", 200, false, 10).unwrap().is_empty());
        assert_eq!(model.query_causal_beliefs("p", "a", 200, true, 10).unwrap().len(), 1);
    }

    #[test]
    fn test_bounded_consolidation_derives_semantic_rules() {
        let model = CausalWorldModel::in_memory().unwrap();
        for i in 0..5 {
            model
                .record_episode(
                    &format!("ep_{i}"),
                    "build",
                    "8gb_laptop",
                    "jobs_1",
                    "no_oom",
                    "clean",
                    None,
                    true,
                    100 + i,
                )
                .unwrap();
        }
        let rep = model.consolidate_episodes(2, 200).unwrap();
        assert_eq!(rep.episodes_processed, 2);
        assert_eq!(rep.semantic_facts_derived, 1);

        let rep2 = model.consolidate_episodes(10, 300).unwrap();
        assert_eq!(rep2.episodes_processed, 3);
        let facts = model.query_semantic_facts("8gb_laptop", 300, 10).unwrap();
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].object_value, "no_oom");
    }
}
