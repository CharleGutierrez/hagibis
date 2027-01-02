//! # Live Token, Latency & Cost Ledger + Smart Model Cascade
//!
//! SQLite WAL-backed ledger tracking per-invocation token usage, TTFT/total latency
//! percentiles (exact nearest-rank p50/p95), timeout/cancel rates, and estimated USD
//! spend across local and remote models.
//!
//! Paired with [`ModelCascadePolicy`], which defaults strictly to the local fast model
//! for simple/interactive prompts and escalates to a local medium or remote frontier
//! model only under complexity or timeout triggers within configured budget caps.
//! Any non-local provider selection unconditionally sets `requires_dlp_scrub = true`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};

const MS_PER_DAY: u64 = 86_400_000;

/// Single recorded model invocation written to [`ModelCostLedger`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelInvocationRecord {
    pub ts_ms: u64,
    pub session_id: String,
    pub provider: String,
    pub model: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub ttft_ms: u64,
    pub total_ms: u64,
    pub timed_out: bool,
    pub cancelled: bool,
    pub estimated_usd: f64,
    pub escalated_from: Option<String>,
}

/// Aggregated usage, latency, reliability, and cost summary for one `(provider, model)` pair.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelUsageSummary {
    pub provider: String,
    pub model: String,
    pub calls: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub ttft_p50_ms: u64,
    pub total_p50_ms: u64,
    pub total_p95_ms: u64,
    pub timeout_rate: f64,
    pub cancel_rate: f64,
    pub total_usd: f64,
}

/// Overall ledger rollup across all models inside a lookback window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostLedgerReport {
    pub lookback_days: u32,
    pub total_calls: u64,
    pub total_tokens: u64,
    pub total_usd: f64,
    pub daily_usd: f64,
    pub models: Vec<ModelUsageSummary>,
}

/// Policy controlling local-first model routing, escalation, budgets, and DLP gating.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelCascadePolicy {
    pub local_fast_model: String,
    pub local_medium_model: String,
    pub remote_frontier_model: Option<String>,
    pub max_session_usd: f64,
    pub max_daily_usd: f64,
    pub escalate_timeout_rate_threshold: f64,
    pub require_dlp_for_remote: bool,
}

impl Default for ModelCascadePolicy {
    fn default() -> Self {
        Self {
            local_fast_model: "qwen2.5-coder:3b".to_string(),
            local_medium_model: "qwen2.5-coder:14b".to_string(),
            remote_frontier_model: None,
            max_session_usd: 1.0,
            max_daily_usd: 5.0,
            escalate_timeout_rate_threshold: 0.20,
            require_dlp_for_remote: true,
        }
    }
}

/// Runtime signals supplied to [`ModelCascadePolicy::select_model`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CascadeDecisionInput {
    pub complexity_score: f64,
    pub recent_local_timeout_rate: f64,
    pub session_spend_usd: f64,
    pub daily_spend_usd: f64,
    pub prefer_local_only: bool,
    pub has_sensitive_context: bool,
}

/// Routing decision produced by [`ModelCascadePolicy::select_model`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CascadeDecision {
    pub selected_provider: String,
    pub selected_model: String,
    pub escalated: bool,
    pub requires_dlp_scrub: bool,
    pub budget_blocked_remote: bool,
    pub reason: String,
}

impl ModelCascadePolicy {
    /// Select a model local-first, escalating only on complexity or timeout triggers.
    /// Enforces `max_session_usd`, `max_daily_usd`, and `prefer_local_only`.
    /// Always sets `requires_dlp_scrub = true` for any non-local provider.
    pub fn select_model(&self, input: &CascadeDecisionInput) -> CascadeDecision {
        let complexity = clamp_unit(input.complexity_score);
        let timeout_rate = clamp_unit(input.recent_local_timeout_rate);
        let timeout_threshold = clamp_unit(self.escalate_timeout_rate_threshold);
        let timeout_triggered = timeout_threshold > 0.0 && timeout_rate >= timeout_threshold;

        let max_session = non_neg_finite_or_zero(self.max_session_usd);
        let max_daily = non_neg_finite_or_zero(self.max_daily_usd);
        // Fail closed on non-finite spend inputs.
        let session_within_budget =
            input.session_spend_usd.is_finite() && input.session_spend_usd < max_session;
        let daily_within_budget =
            input.daily_spend_usd.is_finite() && input.daily_spend_usd < max_daily;
        let budget_allows_remote = session_within_budget && daily_within_budget;

        let remote_spec = self
            .remote_frontier_model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // Simple interactive prompts stay on the fast local model.
        if !timeout_triggered && complexity < 0.40 {
            return CascadeDecision {
                selected_provider: "local".to_string(),
                selected_model: self.local_fast_model.clone(),
                escalated: false,
                requires_dlp_scrub: false,
                budget_blocked_remote: false,
                reason: format!(
                    "local-first default for simple prompt (complexity={complexity:.2}, timeout_rate={timeout_rate:.2})"
                ),
            };
        }

        // High complexity or elevated timeout rate: consider remote frontier if permitted.
        if complexity >= 0.75 || timeout_triggered {
            let trigger = if timeout_triggered {
                format!("timeout_rate={timeout_rate:.2}>={timeout_threshold:.2}")
            } else {
                format!("complexity={complexity:.2}>=0.75")
            };

            if let Some(spec) = remote_spec {
                if !input.prefer_local_only {
                    if budget_allows_remote {
                        let (provider, model) = split_remote_provider_model(spec);
                        // Invariant: ANY non-local provider MUST require DLP scrubbing.
                        let requires_dlp_scrub = !is_local_provider(&provider)
                            || self.require_dlp_for_remote
                            || input.has_sensitive_context;
                        return CascadeDecision {
                            selected_provider: provider,
                            selected_model: model,
                            escalated: true,
                            requires_dlp_scrub,
                            budget_blocked_remote: false,
                            reason: format!(
                                "escalated to remote frontier on {trigger} within budget"
                            ),
                        };
                    }

                    let blocked_by = if !session_within_budget && !daily_within_budget {
                        "session and daily USD caps"
                    } else if !session_within_budget {
                        "session USD cap"
                    } else {
                        "daily USD cap"
                    };

                    return CascadeDecision {
                        selected_provider: "local".to_string(),
                        selected_model: self.local_medium_model.clone(),
                        escalated: true,
                        requires_dlp_scrub: false,
                        budget_blocked_remote: true,
                        reason: format!(
                            "remote blocked by {blocked_by} on {trigger}; fell back to local medium model"
                        ),
                    };
                }
            }

            return CascadeDecision {
                selected_provider: "local".to_string(),
                selected_model: self.local_medium_model.clone(),
                escalated: true,
                requires_dlp_scrub: false,
                budget_blocked_remote: false,
                reason: format!("escalated to local medium model on {trigger}"),
            };
        }

        // Moderate complexity stays local on the medium model.
        CascadeDecision {
            selected_provider: "local".to_string(),
            selected_model: self.local_medium_model.clone(),
            escalated: true,
            requires_dlp_scrub: false,
            budget_blocked_remote: false,
            reason: format!(
                "escalated to local medium model for moderate complexity ({complexity:.2})"
            ),
        }
    }
}

/// Thread-safe SQLite WAL-backed ledger for model invocations and cost rollups.
pub struct ModelCostLedger {
    conn: Mutex<Connection>,
}

impl ModelCostLedger {
    /// Open or create a WAL-mode SQLite cost ledger at `db_path`.
    /// Rejects paths containing NUL bytes or pointing to symlinks.
    pub fn open(db_path: &Path) -> Result<Self, String> {
        if path_has_nul(db_path) {
            return Err("model cost ledger path contains NUL byte".to_string());
        }
        match fs::symlink_metadata(db_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to open symlink as model cost ledger: '{}'",
                    db_path.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "failed to inspect model cost ledger path '{}': {e}",
                    db_path.display()
                ));
            }
        }

        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create cost ledger directory: {e}"))?;
            }
        }

        let conn = Connection::open(db_path)
            .map_err(|e| format!("failed to open SQLite cost ledger '{}': {e}", db_path.display()))?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS model_invocations (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts_ms INTEGER NOT NULL,
                 session_id TEXT NOT NULL,
                 provider TEXT NOT NULL,
                 model TEXT NOT NULL,
                 prompt_tokens INTEGER NOT NULL,
                 completion_tokens INTEGER NOT NULL,
                 ttft_ms INTEGER NOT NULL,
                 total_ms INTEGER NOT NULL,
                 timed_out INTEGER NOT NULL,
                 cancelled INTEGER NOT NULL,
                 estimated_usd REAL NOT NULL,
                 escalated_from TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_model_invocations_ts
                 ON model_invocations(ts_ms);
             CREATE INDEX IF NOT EXISTS idx_model_invocations_provider_model
                 ON model_invocations(provider, model);",
        )
        .map_err(|e| format!("failed to initialize model cost ledger schema: {e}"))?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Open an existing SQLite cost ledger strictly read-only without creating
    /// tables or switching journal mode. Rejects NUL bytes, symlink DB files,
    /// non-regular files, and symlink parent directories.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, String> {
        let db_path = path.as_ref();
        if path_has_nul(db_path) {
            return Err("model cost ledger path contains NUL byte".to_string());
        }
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                for ancestor in parent.ancestors() {
                    if ancestor.as_os_str().is_empty() {
                        break;
                    }
                    let meta = fs::symlink_metadata(ancestor).map_err(|e| {
                        format!(
                            "failed to inspect model cost ledger parent '{}': {e}",
                            ancestor.display()
                        )
                    })?;
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "refusing to traverse symlink parent for model cost ledger: '{}'",
                            ancestor.display()
                        ));
                    }
                    if !meta.is_dir() {
                        return Err(format!(
                            "model cost ledger parent '{}' is not a directory",
                            ancestor.display()
                        ));
                    }
                }
            }
        }
        let meta = fs::symlink_metadata(db_path).map_err(|e| {
            format!(
                "failed to inspect model cost ledger path '{}': {e}",
                db_path.display()
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to open symlink as model cost ledger: '{}'",
                db_path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "model cost ledger path '{}' is not a regular file",
                db_path.display()
            ));
        }

        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| {
            format!(
                "failed to open read-only SQLite cost ledger '{}': {e}",
                db_path.display()
            )
        })?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Record a single model invocation. Negative or non-finite USD values are clamped to `0.0`.
    pub fn record_invocation(&self, rec: &ModelInvocationRecord) -> Result<(), String> {
        let clamped_usd = non_neg_finite_or_zero(rec.estimated_usd);
        let conn = self
            .conn
            .lock()
            .map_err(|_| "model cost ledger connection lock poisoned".to_string())?;

        conn.execute(
            "INSERT INTO model_invocations (
                 ts_ms, session_id, provider, model,
                 prompt_tokens, completion_tokens,
                 ttft_ms, total_ms,
                 timed_out, cancelled,
                 estimated_usd, escalated_from
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                u64_to_i64(rec.ts_ms),
                rec.session_id,
                rec.provider,
                rec.model,
                u64_to_i64(rec.prompt_tokens),
                u64_to_i64(rec.completion_tokens),
                u64_to_i64(rec.ttft_ms),
                u64_to_i64(rec.total_ms),
                if rec.timed_out { 1i64 } else { 0i64 },
                if rec.cancelled { 1i64 } else { 0i64 },
                clamped_usd,
                rec.escalated_from.as_deref(),
            ],
        )
        .map_err(|e| format!("failed to insert model invocation: {e}"))?;

        Ok(())
    }

    /// Total non-negative USD spend recorded for `session_id` across all history.
    pub fn session_spend_usd(&self, session_id: &str) -> Result<f64, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "model cost ledger connection lock poisoned".to_string())?;
        query_session_spend_usd(&conn, session_id)
    }

    /// Total non-negative USD spend recorded within the rolling last 24 hours.
    pub fn daily_spend_usd(&self) -> Result<f64, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "model cost ledger connection lock poisoned".to_string())?;
        query_daily_spend_usd(&conn)
    }

    /// Evaluate `policy` against the current persisted session and rolling 24-hour spend
    /// using a single lock acquisition for a consistent budget snapshot.
    pub fn decide_session_cascade(
        &self,
        policy: &ModelCascadePolicy,
        session_id: &str,
        complexity_score: f64,
        recent_local_timeout_rate: f64,
        prefer_local_only: bool,
        has_sensitive_context: bool,
    ) -> Result<CascadeDecision, String> {
        let (session_spend_usd, daily_spend_usd) = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| "model cost ledger connection lock poisoned".to_string())?;
            (
                query_session_spend_usd(&conn, session_id)?,
                query_daily_spend_usd(&conn)?,
            )
        };
        Ok(policy.select_model(&CascadeDecisionInput {
            complexity_score,
            recent_local_timeout_rate,
            session_spend_usd,
            daily_spend_usd,
            prefer_local_only,
            has_sensitive_context,
        }))
    }

    /// Compute aggregated token, cost, rate, and exact nearest-rank p50/p95 latency metrics.
    /// When `lookback_days == 0`, all stored records are included and `daily_usd` divides by `1.0`.
    pub fn summary_report(&self, lookback_days: u32) -> Result<CostLedgerReport, String> {
        let cutoff_ms = if lookback_days == 0 {
            0i64
        } else {
            let now_ms = current_epoch_ms();
            u64_to_i64(now_ms.saturating_sub(u64::from(lookback_days).saturating_mul(MS_PER_DAY)))
        };

        let conn = self
            .conn
            .lock()
            .map_err(|_| "model cost ledger connection lock poisoned".to_string())?;

        let mut stmt = conn
            .prepare(
                "SELECT provider, model, prompt_tokens, completion_tokens,
                        ttft_ms, total_ms, timed_out, cancelled, estimated_usd
                 FROM model_invocations
                 WHERE ts_ms >= ?1",
            )
            .map_err(|e| format!("failed to prepare cost ledger query: {e}"))?;

        let rows = stmt
            .query_map(params![cutoff_ms], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, f64>(8)?,
                ))
            })
            .map_err(|e| format!("failed to execute cost ledger query: {e}"))?;

        let mut groups: BTreeMap<(String, String), ModelAgg> = BTreeMap::new();
        let mut total_calls = 0u64;
        let mut total_tokens = 0u64;
        let mut total_usd = 0.0f64;

        for row in rows {
            let (
                provider,
                model,
                prompt_tokens,
                completion_tokens,
                ttft_ms,
                total_ms,
                timed_out,
                cancelled,
                estimated_usd,
            ) = row.map_err(|e| format!("failed to decode cost ledger row: {e}"))?;

            let pt = i64_to_u64(prompt_tokens);
            let ct = i64_to_u64(completion_tokens);
            let usd = non_neg_finite_or_zero(estimated_usd);

            total_calls = total_calls.saturating_add(1);
            total_tokens = total_tokens.saturating_add(pt.saturating_add(ct));
            total_usd += usd;

            let agg = groups.entry((provider, model)).or_default();
            agg.calls = agg.calls.saturating_add(1);
            agg.prompt_tokens = agg.prompt_tokens.saturating_add(pt);
            agg.completion_tokens = agg.completion_tokens.saturating_add(ct);
            agg.ttft_samples.push(i64_to_u64(ttft_ms));
            agg.total_samples.push(i64_to_u64(total_ms));
            if timed_out != 0 {
                agg.timeouts = agg.timeouts.saturating_add(1);
            }
            if cancelled != 0 {
                agg.cancels = agg.cancels.saturating_add(1);
            }
            agg.usd += usd;
        }

        let mut models = Vec::with_capacity(groups.len());
        for ((provider, model), mut agg) in groups {
            let calls_f = agg.calls as f64;
            let ttft_p50_ms = percentile_nearest_rank(&mut agg.ttft_samples, 50.0);
            let total_p50_ms = percentile_nearest_rank(&mut agg.total_samples, 50.0);
            let total_p95_ms = percentile_nearest_rank(&mut agg.total_samples, 95.0);
            let timeout_rate = if agg.calls > 0 {
                agg.timeouts as f64 / calls_f
            } else {
                0.0
            };
            let cancel_rate = if agg.calls > 0 {
                agg.cancels as f64 / calls_f
            } else {
                0.0
            };

            models.push(ModelUsageSummary {
                provider,
                model,
                calls: agg.calls,
                prompt_tokens: agg.prompt_tokens,
                completion_tokens: agg.completion_tokens,
                ttft_p50_ms,
                total_p50_ms,
                total_p95_ms,
                timeout_rate,
                cancel_rate,
                total_usd: agg.usd,
            });
        }

        let day_divisor = f64::from(lookback_days.max(1));
        Ok(CostLedgerReport {
            lookback_days,
            total_calls,
            total_tokens,
            total_usd,
            daily_usd: total_usd / day_divisor,
            models,
        })
    }
}

#[derive(Default)]
struct ModelAgg {
    calls: u64,
    prompt_tokens: u64,
    completion_tokens: u64,
    ttft_samples: Vec<u64>,
    total_samples: Vec<u64>,
    timeouts: u64,
    cancels: u64,
    usd: f64,
}

fn query_session_spend_usd(conn: &Connection, session_id: &str) -> Result<f64, String> {
    let total: f64 = conn
        .query_row(
            "SELECT COALESCE(SUM(CASE WHEN estimated_usd > 0.0 THEN estimated_usd ELSE 0.0 END), 0.0)
             FROM model_invocations
             WHERE session_id = ?1",
            params![session_id],
            |row| row.get(0),
        )
        .map_err(|e| format!("failed to query session spend: {e}"))?;
    Ok(non_neg_finite_or_zero(total))
}

fn query_daily_spend_usd(conn: &Connection) -> Result<f64, String> {
    let cutoff_ms = u64_to_i64(current_epoch_ms().saturating_sub(MS_PER_DAY));
    let total: f64 = conn
        .query_row(
            "SELECT COALESCE(SUM(CASE WHEN estimated_usd > 0.0 THEN estimated_usd ELSE 0.0 END), 0.0)
             FROM model_invocations
             WHERE ts_ms >= ?1",
            params![cutoff_ms],
            |row| row.get(0),
        )
        .map_err(|e| format!("failed to query daily spend: {e}"))?;
    Ok(non_neg_finite_or_zero(total))
}

fn percentile_nearest_rank(values: &mut [u64], pct: f64) -> u64 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let n = values.len();
    let p = pct.clamp(0.0, 100.0);
    let rank = ((p / 100.0) * (n as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(n - 1);
    values[idx]
}

fn split_remote_provider_model(spec: &str) -> (String, String) {
    if let Some((provider, model)) = spec.split_once('/') {
        let p = provider.trim();
        let m = model.trim();
        if !p.is_empty() && !m.is_empty() && !is_local_provider(p) {
            return (p.to_string(), m.to_string());
        }
    }
    ("remote".to_string(), spec.trim().to_string())
}

fn is_local_provider(provider: &str) -> bool {
    let p = provider.trim().to_ascii_lowercase();
    p == "local" || p == "ollama"
}

fn non_neg_finite_or_zero(val: f64) -> f64 {
    if val.is_finite() && val > 0.0 {
        val
    } else {
        0.0
    }
}

fn clamp_unit(val: f64) -> f64 {
    if val.is_finite() {
        val.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

fn u64_to_i64(val: u64) -> i64 {
    i64::try_from(val).unwrap_or(i64::MAX)
}

fn i64_to_u64(val: i64) -> u64 {
    u64::try_from(val).unwrap_or(0)
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn path_has_nul(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().contains(&0)
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().contains('\0')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wal_persistence_percentiles_and_rates() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("cost_ledger.db");
        let now = current_epoch_ms();

        {
            let ledger = ModelCostLedger::open(&db_path).expect("open ledger");
            // 20 invocations with deterministic total_ms = 100..=2000 (step 100)
            for i in 1u64..=20 {
                ledger
                    .record_invocation(&ModelInvocationRecord {
                        ts_ms: now.saturating_sub(i * 1000),
                        session_id: "sess-1".to_string(),
                        provider: "ollama".to_string(),
                        model: "qwen2.5-coder:3b".to_string(),
                        prompt_tokens: 100,
                        completion_tokens: 50,
                        ttft_ms: i * 10,
                        total_ms: i * 100,
                        timed_out: i <= 2,
                        cancelled: i == 3,
                        estimated_usd: if i == 20 { -5.0 } else { 0.0 },
                        escalated_from: None,
                    })
                    .expect("record");
            }
            ledger
                .record_invocation(&ModelInvocationRecord {
                    ts_ms: now,
                    session_id: "sess-1".to_string(),
                    provider: "anthropic".to_string(),
                    model: "claude-sonnet-4".to_string(),
                    prompt_tokens: 500,
                    completion_tokens: 300,
                    ttft_ms: 250,
                    total_ms: 1200,
                    timed_out: false,
                    cancelled: false,
                    estimated_usd: 0.42,
                    escalated_from: Some("qwen2.5-coder:3b".to_string()),
                })
                .expect("record remote");
        }

        // Re-open to verify SQLite WAL persistence across handles.
        let ledger = ModelCostLedger::open(&db_path).expect("reopen ledger");
        let mode: String = ledger
            .conn
            .lock()
            .expect("lock")
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .expect("pragma");
        assert_eq!(mode.to_ascii_lowercase(), "wal");

        let report = ledger.summary_report(7).expect("report");
        assert_eq!(report.total_calls, 21);
        assert_eq!(report.total_tokens, 20 * 150 + 800);
        assert!((report.total_usd - 0.42).abs() < 1e-9);
        assert!((report.daily_usd - (0.42 / 7.0)).abs() < 1e-9);

        let local = report
            .models
            .iter()
            .find(|m| m.provider == "ollama")
            .expect("local model summary");
        assert_eq!(local.calls, 20);
        assert_eq!(local.ttft_p50_ms, 100);
        assert_eq!(local.total_p50_ms, 1000);
        assert_eq!(local.total_p95_ms, 1900);
        assert!((local.timeout_rate - 0.10).abs() < 1e-9);
        assert!((local.cancel_rate - 0.05).abs() < 1e-9);
        assert!((local.total_usd - 0.0).abs() < 1e-9); // Negative USD clamped to 0.0
    }

    #[test]
    fn test_cascade_defaults_to_local_fast_for_simple_prompt() {
        let policy = ModelCascadePolicy {
            remote_frontier_model: Some("anthropic/claude-sonnet-4".to_string()),
            ..ModelCascadePolicy::default()
        };

        let decision = policy.select_model(&CascadeDecisionInput {
            complexity_score: 0.15,
            recent_local_timeout_rate: 0.0,
            session_spend_usd: 0.0,
            daily_spend_usd: 0.0,
            prefer_local_only: false,
            has_sensitive_context: false,
        });

        assert_eq!(decision.selected_provider, "local");
        assert_eq!(decision.selected_model, policy.local_fast_model);
        assert!(!decision.escalated);
        assert!(!decision.requires_dlp_scrub);
        assert!(!decision.budget_blocked_remote);
    }

    #[test]
    fn test_cascade_escalates_to_remote_with_mandatory_dlp_scrub() {
        let policy = ModelCascadePolicy {
            remote_frontier_model: Some("anthropic/claude-sonnet-4".to_string()),
            require_dlp_for_remote: false, // Even if false, non-local MUST require DLP scrub
            ..ModelCascadePolicy::default()
        };

        let decision = policy.select_model(&CascadeDecisionInput {
            complexity_score: 0.90,
            recent_local_timeout_rate: 0.05,
            session_spend_usd: 0.10,
            daily_spend_usd: 0.50,
            prefer_local_only: false,
            has_sensitive_context: false,
        });

        assert_eq!(decision.selected_provider, "anthropic");
        assert_eq!(decision.selected_model, "claude-sonnet-4");
        assert!(decision.escalated);
        assert!(decision.requires_dlp_scrub);
        assert!(!decision.budget_blocked_remote);
    }

    #[test]
    fn test_cascade_blocks_remote_when_budget_exceeded() {
        let policy = ModelCascadePolicy {
            remote_frontier_model: Some("openai/gpt-5".to_string()),
            max_session_usd: 0.50,
            max_daily_usd: 2.00,
            ..ModelCascadePolicy::default()
        };

        let session_blocked = policy.select_model(&CascadeDecisionInput {
            complexity_score: 0.85,
            recent_local_timeout_rate: 0.0,
            session_spend_usd: 0.50,
            daily_spend_usd: 0.50,
            prefer_local_only: false,
            has_sensitive_context: true,
        });
        assert_eq!(session_blocked.selected_provider, "local");
        assert_eq!(session_blocked.selected_model, policy.local_medium_model);
        assert!(session_blocked.escalated);
        assert!(session_blocked.budget_blocked_remote);

        let daily_blocked = policy.select_model(&CascadeDecisionInput {
            complexity_score: 0.85,
            recent_local_timeout_rate: 0.0,
            session_spend_usd: 0.10,
            daily_spend_usd: 2.10,
            prefer_local_only: false,
            has_sensitive_context: true,
        });
        assert_eq!(daily_blocked.selected_provider, "local");
        assert_eq!(daily_blocked.selected_model, policy.local_medium_model);
        assert!(daily_blocked.escalated);
        assert!(daily_blocked.budget_blocked_remote);
    }

    #[test]
    fn test_open_read_only_reads_and_blocks_writes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("readonly_ledger.db");
        let now = current_epoch_ms();

        {
            let rw = ModelCostLedger::open(&db_path).expect("open rw");
            rw.record_invocation(&ModelInvocationRecord {
                ts_ms: now,
                session_id: "sess-ro".to_string(),
                provider: "ollama".to_string(),
                model: "qwen2.5-coder:3b".to_string(),
                prompt_tokens: 42,
                completion_tokens: 8,
                ttft_ms: 50,
                total_ms: 120,
                timed_out: false,
                cancelled: false,
                estimated_usd: 0.0,
                escalated_from: None,
            })
            .expect("seed record");
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&db_path).expect("meta").permissions();
            perms.set_mode(0o444);
            fs::set_permissions(&db_path, perms).expect("chmod 0444");
        }

        let ro = ModelCostLedger::open_read_only(&db_path).expect("open read-only");
        let report = ro.summary_report(7).expect("summary report");
        assert_eq!(report.total_calls, 1);
        assert_eq!(report.total_tokens, 50);

        let write_err = ro.record_invocation(&ModelInvocationRecord {
            ts_ms: now,
            session_id: "sess-ro".to_string(),
            provider: "ollama".to_string(),
            model: "qwen2.5-coder:3b".to_string(),
            prompt_tokens: 1,
            completion_tokens: 1,
            ttft_ms: 1,
            total_ms: 1,
            timed_out: false,
            cancelled: false,
            estimated_usd: 0.0,
            escalated_from: None,
        });
        assert!(write_err.is_err(), "read-only ledger must reject writes");

        // Reject embedded NUL byte.
        let nul_err = ModelCostLedger::open_read_only(Path::new("/tmp/evil\0.db"));
        assert!(nul_err.is_err());

        // Restore write permission for clean tempdir removal.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&db_path).expect("meta").permissions();
            perms.set_mode(0o644);
            let _ = fs::set_permissions(&db_path, perms);
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_open_read_only_rejects_symlink_db_and_parent() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().expect("tempdir");
        let real_dir = dir.path().join("real");
        fs::create_dir_all(&real_dir).expect("mkdir real");
        let real_db = real_dir.join("ledger.db");
        {
            let _ = ModelCostLedger::open(&real_db).expect("create db");
        }

        let db_link = dir.path().join("ledger_link.db");
        symlink(&real_db, &db_link).expect("symlink db");
        let err_db = ModelCostLedger::open_read_only(&db_link);
        assert!(err_db.is_err(), "must reject symlink db file");

        let dir_link = dir.path().join("dir_link");
        symlink(&real_dir, &dir_link).expect("symlink dir");
        let err_dir = ModelCostLedger::open_read_only(dir_link.join("ledger.db"));
        assert!(err_dir.is_err(), "must reject symlink parent dir");
    }

    #[test]
    fn test_session_and_daily_spend_usd() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("spend_ledger.db");
        let ledger = ModelCostLedger::open(&db_path).expect("open ledger");
        let now = current_epoch_ms();
        let two_days_ago = now.saturating_sub(2 * MS_PER_DAY);

        // Old record in sess-a (> 24h ago): counts toward session, not daily.
        ledger
            .record_invocation(&ModelInvocationRecord {
                ts_ms: two_days_ago,
                session_id: "sess-a".to_string(),
                provider: "gemini".to_string(),
                model: "gemini-2.5-pro".to_string(),
                prompt_tokens: 100,
                completion_tokens: 50,
                ttft_ms: 100,
                total_ms: 500,
                timed_out: false,
                cancelled: false,
                estimated_usd: 0.30,
                escalated_from: None,
            })
            .expect("record old");
        // Recent record in sess-a.
        ledger
            .record_invocation(&ModelInvocationRecord {
                ts_ms: now,
                session_id: "sess-a".to_string(),
                provider: "gemini".to_string(),
                model: "gemini-2.5-flash".to_string(),
                prompt_tokens: 100,
                completion_tokens: 50,
                ttft_ms: 80,
                total_ms: 300,
                timed_out: false,
                cancelled: false,
                estimated_usd: 0.25,
                escalated_from: None,
            })
            .expect("record sess-a recent");
        // Recent record in sess-b plus a negative entry that must be clamped.
        ledger
            .record_invocation(&ModelInvocationRecord {
                ts_ms: now,
                session_id: "sess-b".to_string(),
                provider: "anthropic".to_string(),
                model: "claude-sonnet-4".to_string(),
                prompt_tokens: 200,
                completion_tokens: 100,
                ttft_ms: 120,
                total_ms: 600,
                timed_out: false,
                cancelled: false,
                estimated_usd: 0.40,
                escalated_from: None,
            })
            .expect("record sess-b");
        ledger
            .record_invocation(&ModelInvocationRecord {
                ts_ms: now,
                session_id: "sess-b".to_string(),
                provider: "anthropic".to_string(),
                model: "claude-sonnet-4".to_string(),
                prompt_tokens: 10,
                completion_tokens: 10,
                ttft_ms: 50,
                total_ms: 100,
                timed_out: false,
                cancelled: false,
                estimated_usd: -9.0,
                escalated_from: None,
            })
            .expect("record negative");

        assert!((ledger.session_spend_usd("sess-a").expect("sess-a") - 0.55).abs() < 1e-9);
        assert!((ledger.session_spend_usd("sess-b").expect("sess-b") - 0.40).abs() < 1e-9);
        assert!((ledger.session_spend_usd("unknown").expect("unknown") - 0.0).abs() < 1e-9);
        assert!((ledger.daily_spend_usd().expect("daily") - 0.65).abs() < 1e-9);
    }

    #[test]
    fn test_decide_session_cascade_escalation_and_budget_caps() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("cascade_ledger.db");
        let ledger = ModelCostLedger::open(&db_path).expect("open ledger");
        let now = current_epoch_ms();
        let policy = ModelCascadePolicy {
            remote_frontier_model: Some("gemini/gemini-2.5-pro".to_string()),
            max_session_usd: 0.50,
            max_daily_usd: 0.80,
            ..ModelCascadePolicy::default()
        };

        // Simple prompt stays on local fast model.
        let simple = ledger
            .decide_session_cascade(&policy, "sess-1", 0.15, 0.0, false, false)
            .expect("simple decision");
        assert_eq!(simple.selected_provider, "local");
        assert_eq!(simple.selected_model, policy.local_fast_model);
        assert!(!simple.escalated);
        assert!(!simple.budget_blocked_remote);

        // Complex prompt under budget escalates to remote with mandatory DLP scrub.
        let escalated = ledger
            .decide_session_cascade(&policy, "sess-1", 0.90, 0.0, false, false)
            .expect("escalated decision");
        assert_eq!(escalated.selected_provider, "gemini");
        assert_eq!(escalated.selected_model, "gemini-2.5-pro");
        assert!(escalated.escalated);
        assert!(escalated.requires_dlp_scrub);
        assert!(!escalated.budget_blocked_remote);

        // Local-only preference stays local without marking budget_blocked_remote.
        let local_only = ledger
            .decide_session_cascade(&policy, "sess-1", 0.90, 0.0, true, true)
            .expect("local-only decision");
        assert_eq!(local_only.selected_provider, "local");
        assert_eq!(local_only.selected_model, policy.local_medium_model);
        assert!(!local_only.budget_blocked_remote);

        // Hit session cap on sess-1 (0.50 >= 0.50); sess-2 still within daily cap (0.50 < 0.80).
        ledger
            .record_invocation(&ModelInvocationRecord {
                ts_ms: now,
                session_id: "sess-1".to_string(),
                provider: "gemini".to_string(),
                model: "gemini-2.5-pro".to_string(),
                prompt_tokens: 1000,
                completion_tokens: 500,
                ttft_ms: 200,
                total_ms: 1000,
                timed_out: false,
                cancelled: false,
                estimated_usd: 0.50,
                escalated_from: Some("qwen2.5-coder:3b".to_string()),
            })
            .expect("record sess-1 cap");

        let sess_blocked = ledger
            .decide_session_cascade(&policy, "sess-1", 0.90, 0.0, false, false)
            .expect("session blocked");
        assert_eq!(sess_blocked.selected_provider, "local");
        assert_eq!(sess_blocked.selected_model, policy.local_medium_model);
        assert!(sess_blocked.budget_blocked_remote);

        let sess2_ok = ledger
            .decide_session_cascade(&policy, "sess-2", 0.90, 0.0, false, false)
            .expect("sess-2 ok");
        assert_eq!(sess2_ok.selected_provider, "gemini");
        assert!(!sess2_ok.budget_blocked_remote);

        // Push daily spend to 0.80 (>= 0.80); sess-2 is now blocked by daily cap.
        ledger
            .record_invocation(&ModelInvocationRecord {
                ts_ms: now,
                session_id: "sess-2".to_string(),
                provider: "gemini".to_string(),
                model: "gemini-2.5-pro".to_string(),
                prompt_tokens: 600,
                completion_tokens: 300,
                ttft_ms: 180,
                total_ms: 850,
                timed_out: false,
                cancelled: false,
                estimated_usd: 0.30,
                escalated_from: Some("qwen2.5-coder:3b".to_string()),
            })
            .expect("record daily cap");

        let daily_blocked = ledger
            .decide_session_cascade(&policy, "sess-2", 0.90, 0.0, false, false)
            .expect("daily blocked");
        assert_eq!(daily_blocked.selected_provider, "local");
        assert_eq!(daily_blocked.selected_model, policy.local_medium_model);
        assert!(daily_blocked.budget_blocked_remote);
    }
}
