//! # Step 2b: Lightweight Background Memory Consolidation Worker
//!
//! Compresses unconsolidated episodic records in `CausalWorldModel` into verified
//! causal belief edges and semantic rules, strictly bounded to `<= 64` episodes/tick
//! and pausing automatically under laptop thermal (`>= 78°C`) or RAM (`< 1000 MB`) pressure.

use std::fs;
use std::sync::Arc;

use hgb_core::error::Result;
use hgb_storage::causal_world_model::{
    CausalWorldModel, ConsolidationReport, MAX_CONSOLIDATION_BATCH,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsolidationTelemetry {
    pub thermal_c: f64,
    pub avail_ram_mb: u64,
}

impl ConsolidationTelemetry {
    pub fn sample_host() -> Self {
        let mut max_temp_c = 100.0_f64;
        let mut found_temp = false;
        if let Ok(entries) = fs::read_dir("/sys/class/thermal") {
            for e in entries.flatten() {
                let p = e.path().join("temp");
                if let Ok(raw) = fs::read_to_string(p) {
                    if let Ok(mc) = raw.trim().parse::<f64>() {
                        let c = mc / 1000.0;
                        if c.is_finite() && (!found_temp || c > max_temp_c) {
                            max_temp_c = c;
                            found_temp = true;
                        }
                    }
                }
            }
        }
        let mut avail_ram_mb = 0_u64;
        if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
            for line in meminfo.lines() {
                if let Some(rest) = line.strip_prefix("MemAvailable:") {
                    if let Some(kb_str) = rest.split_whitespace().next() {
                        if let Ok(kb) = kb_str.parse::<u64>() {
                            avail_ram_mb = kb / 1024;
                        }
                    }
                    break;
                }
            }
        }
        Self {
            thermal_c: max_temp_c,
            avail_ram_mb,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ConsolidationTickReceipt {
    SkippedThermalPressure { thermal_c: f64, ceiling_c: f64 },
    SkippedLowMemory { avail_ram_mb: u64, min_ram_mb: u64 },
    Consolidated(ConsolidationReport),
}

pub struct MemoryConsolidationWorker {
    world_model: Arc<CausalWorldModel>,
    max_batch_per_tick: usize,
    thermal_ceiling_c: f64,
    min_avail_ram_mb: u64,
}

impl MemoryConsolidationWorker {
    pub fn new(world_model: Arc<CausalWorldModel>) -> Self {
        Self {
            world_model,
            max_batch_per_tick: MAX_CONSOLIDATION_BATCH,
            thermal_ceiling_c: 72.0,
            min_avail_ram_mb: 1536,
        }
    }

    pub fn with_limits(mut self, max_batch: usize, thermal_ceiling_c: f64, min_avail_ram_mb: u64) -> Self {
        self.max_batch_per_tick = max_batch.clamp(1, MAX_CONSOLIDATION_BATCH);
        self.thermal_ceiling_c = thermal_ceiling_c.clamp(50.0, 78.0);
        self.min_avail_ram_mb = min_avail_ram_mb.max(512);
        self
    }

    pub fn run_tick_with_telemetry(
        &self,
        telemetry: &ConsolidationTelemetry,
        now_ms: u64,
    ) -> Result<ConsolidationTickReceipt> {
        if telemetry.thermal_c >= self.thermal_ceiling_c {
            return Ok(ConsolidationTickReceipt::SkippedThermalPressure {
                thermal_c: telemetry.thermal_c,
                ceiling_c: self.thermal_ceiling_c,
            });
        }
        if telemetry.avail_ram_mb < self.min_avail_ram_mb {
            return Ok(ConsolidationTickReceipt::SkippedLowMemory {
                avail_ram_mb: telemetry.avail_ram_mb,
                min_ram_mb: self.min_avail_ram_mb,
            });
        }
        let report = self
            .world_model
            .consolidate_episodes(self.max_batch_per_tick, now_ms)?;
        Ok(ConsolidationTickReceipt::Consolidated(report))
    }

    pub fn run_tick(&self, now_ms: u64) -> Result<ConsolidationTickReceipt> {
        self.run_tick_with_telemetry(&ConsolidationTelemetry::sample_host(), now_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_worker_respects_thermal_and_ram_caps() {
        let model = Arc::new(CausalWorldModel::in_memory().unwrap());
        model
            .record_episode("e1", "ops", "p", "a", "ok", "d", None, true, 100)
            .unwrap();
        model
            .record_episode("e2", "ops", "p", "a", "ok", "d", None, true, 200)
            .unwrap();
        let worker = MemoryConsolidationWorker::new(model.clone()).with_limits(16, 78.0, 1000);

        let hot = worker
            .run_tick_with_telemetry(&ConsolidationTelemetry { thermal_c: 79.0, avail_ram_mb: 4000 }, 300)
            .unwrap();
        assert!(matches!(hot, ConsolidationTickReceipt::SkippedThermalPressure { .. }));

        let low_ram = worker
            .run_tick_with_telemetry(&ConsolidationTelemetry { thermal_c: 55.0, avail_ram_mb: 800 }, 300)
            .unwrap();
        assert!(matches!(low_ram, ConsolidationTickReceipt::SkippedLowMemory { .. }));

        let ok = worker
            .run_tick_with_telemetry(&ConsolidationTelemetry { thermal_c: 55.0, avail_ram_mb: 4000 }, 300)
            .unwrap();
        match ok {
            ConsolidationTickReceipt::Consolidated(rep) => {
                assert_eq!(rep.episodes_processed, 2);
                assert_eq!(rep.semantic_facts_derived, 1);
            }
            other => panic!("expected Consolidated, got {other:?}"),
        }
    }
}
