//! # Asynchronous Model Hot-Swapping & PID Thermal/Memory Governor (`model_hotswap`)
//!
//! Coordinates zero-downtime asynchronous loading, eviction, and atomic swapping of validated
//! GGUF, ONNX, and Mojo AST Weight artifacts from `DynamicModelRegistry`, governed by
//! `pid_adaptive_governor.mojo` (`hgb_mojo_model_hotswap_governor_step`).

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use memmap2::{Mmap, MmapOptions};
use serde::{Deserialize, Serialize};

use hgb_storage::model_registry::{DynamicModelRegistry, ModelArtifactEntry, ModelFormat};

use crate::error::{NpuRouterError, Result};

type HotSwapGovernorStepFn = unsafe extern "C" fn(
    mem_used_pct: f64,
    mem_available_mb: f64,
    candidate_size_mb: f64,
    headroom_margin_mb: f64,
    thermal_c: f64,
    thermal_limit_c: f64,
    active_model_count: i32,
    max_active_models: i32,
    out_decision: *mut i32,
    out_pid_pressure: *mut f64,
    out_recommended_evict_mb: *mut f64,
) -> i32;

struct GovernorLib {
    step_fn: Option<HotSwapGovernorStepFn>,
}

unsafe impl Send for GovernorLib {}
unsafe impl Sync for GovernorLib {}

static GOVERNOR_LIB: OnceLock<GovernorLib> = OnceLock::new();

fn resolve_governor_step_fn() -> Option<HotSwapGovernorStepFn> {
    GOVERNOR_LIB
        .get_or_init(|| {
            let candidates = [
                "/home/toshiba/.local/lib/libhgb_mojo_governor.so",
                "/var/tmp/hagibis-lexar-target/release/libhgb_mojo_governor.so",
                "/var/tmp/hagibis-target/release/libhgb_mojo_governor.so",
                "/home/toshiba/hagibis/target/release/libhgb_mojo_governor.so",
                "target/release/libhgb_mojo_governor.so",
                "libhgb_mojo_governor.so",
            ];
            let mut loaded = None;
            for path in candidates {
                let Ok(c_path) = CString::new(path) else {
                    continue;
                };
                // SAFETY: `c_path` is a NUL-terminated path passed cleanly to dlopen.
                let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
                if !handle.is_null() {
                    let sym = CString::new("hgb_mojo_model_hotswap_governor_step").unwrap();
                    // SAFETY: symbol matches the C-ABI export in `pid_adaptive_governor.mojo`.
                    let raw = unsafe { libc::dlsym(handle, sym.as_ptr()) };
                    if !raw.is_null() {
                        // SAFETY: function signature verified against `hagibis_mojo_ffi.h`.
                        let func: HotSwapGovernorStepFn = unsafe { std::mem::transmute(raw) };
                        loaded = Some(func);
                        break;
                    }
                }
            }
            GovernorLib { step_fn: loaded }
        })
        .step_fn
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Governance decision returned by `pid_adaptive_governor.mojo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HotSwapDecision {
    AllowLoad = 0,
    EvictLruThenLoad = 1,
    SwapActive = 2,
    DenyThermalPressure = 3,
    DenyOom = 4,
}

impl HotSwapDecision {
    pub fn from_code(code: i32) -> Self {
        match code {
            0 => Self::AllowLoad,
            1 => Self::EvictLruThenLoad,
            2 => Self::SwapActive,
            3 => Self::DenyThermalPressure,
            4 => Self::DenyOom,
            _ => Self::DenyThermalPressure,
        }
    }
}

/// Instantaneous memory and thermal telemetry fed into the hot-swap governor.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct HotSwapTelemetryInput {
    pub mem_used_pct: f64,
    pub mem_available_mb: f64,
    pub thermal_c: f64,
    pub thermal_limit_c: f64,
    pub headroom_margin_mb: f64,
}

impl Default for HotSwapTelemetryInput {
    fn default() -> Self {
        Self {
            mem_used_pct: 45.0,
            mem_available_mb: 4096.0,
            thermal_c: 58.0,
            thermal_limit_c: 78.0,
            headroom_margin_mb: 256.0,
        }
    }
}

impl HotSwapTelemetryInput {
    /// Reads live host `/proc/meminfo` and `/sys/class/thermal`, falling back to defaults cleanly.
    pub fn sample_host(headroom_margin_mb: f64, thermal_limit_c: f64) -> Self {
        let mut mem_total_kb = 0u64;
        let mut mem_avail_kb = 0u64;
        if let Ok(raw) = std::fs::read_to_string("/proc/meminfo") {
            for line in raw.lines() {
                let mut parts = line.split_whitespace();
                let key = parts.next().unwrap_or("");
                let val = parts.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
                if key == "MemTotal:" {
                    mem_total_kb = val;
                } else if key == "MemAvailable:" {
                    mem_avail_kb = val;
                }
            }
        }
        let mem_available_mb = if mem_avail_kb > 0 {
            (mem_avail_kb as f64) / 1024.0
        } else {
            4096.0
        };
        let mem_used_pct = if mem_total_kb > 0 {
            (((mem_total_kb.saturating_sub(mem_avail_kb)) as f64) / (mem_total_kb as f64)) * 100.0
        } else {
            45.0
        };

        let mut max_temp_c = 55.0f64;
        if let Ok(entries) = std::fs::read_dir("/sys/class/thermal") {
            for entry in entries.flatten() {
                if !entry.file_name().to_string_lossy().starts_with("thermal_zone") {
                    continue;
                }
                if let Ok(temp_str) = std::fs::read_to_string(entry.path().join("temp")) {
                    if let Ok(raw_t) = temp_str.trim().parse::<f64>() {
                        let t_c = if raw_t > 1000.0 { raw_t / 1000.0 } else { raw_t };
                        if t_c > 0.0 && t_c < 140.0 && t_c > max_temp_c {
                            max_temp_c = t_c;
                        }
                    }
                }
            }
        }

        Self {
            mem_used_pct,
            mem_available_mb,
            thermal_c: max_temp_c,
            thermal_limit_c,
            headroom_margin_mb,
        }
    }
}

/// Configuration for `ModelHotSwapManager`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotSwapConfig {
    pub max_active_models: usize,
    pub verify_digest_before_swap: bool,
    pub max_resident_budget_mb: f64,
}

impl Default for HotSwapConfig {
    fn default() -> Self {
        Self {
            max_active_models: 2,
            verify_digest_before_swap: true,
            max_resident_budget_mb: 1536.0,
        }
    }
}

/// Active read-only memory-mapped resident model slot.
pub struct LoadedModelSlot {
    pub entry: ModelArtifactEntry,
    pub mmap: Mmap,
    pub loaded_at_epoch_ms: u64,
    pub last_accessed_epoch_ms: AtomicU64,
    pub swap_generation: u64,
    pub pin_count: AtomicU64,
}

impl LoadedModelSlot {
    pub fn mapped_bytes(&self) -> &[u8] {
        &self.mmap
    }
}

/// RAII pin guard preventing LRU eviction while inference reads from the mmap slab.
pub struct PinnedModelLease {
    slot: Arc<LoadedModelSlot>,
}

impl PinnedModelLease {
    pub fn model_id(&self) -> &str {
        &self.slot.entry.model_id
    }

    pub fn format(&self) -> ModelFormat {
        self.slot.entry.format
    }

    pub fn bytes(&self) -> &[u8] {
        self.slot.mapped_bytes()
    }

    pub fn generation(&self) -> u64 {
        self.slot.swap_generation
    }
}

impl Drop for PinnedModelLease {
    fn drop(&mut self) {
        self.slot.pin_count.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Receipt emitted after an asynchronous model load, eviction, or hot-swap evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HotSwapReceipt {
    pub model_id: String,
    pub format: ModelFormat,
    pub decision: HotSwapDecision,
    pub governed_by_mojo: bool,
    pub pid_pressure: f64,
    pub evicted_model_ids: Vec<String>,
    pub swap_generation: u64,
    pub latency_us: u64,
    pub cache_hit: bool,
    pub active_models: usize,
    pub active_resident_mb: f64,
    pub mapped_bytes: usize,
}

/// Snapshot summary of model cache and hot-swap runtime efficiency.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelHotSwapMetrics {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub hot_swaps: u64,
    pub evictions: u64,
    pub thermal_denials: u64,
    pub oom_denials: u64,
    pub active_models: usize,
    pub active_resident_mb: f64,
    pub cache_hit_ratio: f64,
}

/// Evaluates `pid_adaptive_governor.mojo` hot-swap policy (or deterministic Rust parity fallback).
pub fn evaluate_governor_hotswap_step(
    telemetry: &HotSwapTelemetryInput,
    candidate_size_mb: f64,
    active_model_count: usize,
    max_active_models: usize,
) -> (HotSwapDecision, bool, f64, f64) {
    if let Some(func) = resolve_governor_step_fn() {
        let mut decision_code: i32 = 0;
        let mut pid_pressure: f64 = 0.0;
        let mut rec_evict_mb: f64 = 0.0;
        // SAFETY: Output pointers point to initialized stack locals.
        let rc = unsafe {
            func(
                telemetry.mem_used_pct,
                telemetry.mem_available_mb,
                candidate_size_mb,
                telemetry.headroom_margin_mb,
                telemetry.thermal_c,
                telemetry.thermal_limit_c,
                active_model_count as i32,
                max_active_models as i32,
                &mut decision_code,
                &mut pid_pressure,
                &mut rec_evict_mb,
            )
        };
        let decision = if rc < 0 {
            HotSwapDecision::DenyThermalPressure
        } else {
            HotSwapDecision::from_code(decision_code)
        };
        return (decision, true, pid_pressure, rec_evict_mb);
    }

    // Deterministic Rust fallback matching `pid_adaptive_governor.mojo` semantics
    let safe_therm = if telemetry.thermal_limit_c > 20.0 {
        telemetry.thermal_limit_c
    } else {
        82.0
    };
    let required_mb = candidate_size_mb + telemetry.headroom_margin_mb.max(0.0);
    let deficit_mb = (required_mb - telemetry.mem_available_mb).max(0.0);
    let thermal_ratio = ((telemetry.thermal_c - (safe_therm - 15.0)) / 15.0).clamp(0.0, 2.0);
    let mem_ratio = (telemetry.mem_used_pct / 100.0).clamp(0.0, 1.5);
    let deficit_ratio = (deficit_mb / telemetry.headroom_margin_mb.max(64.0)).clamp(0.0, 2.0);
    let err = (0.50 * thermal_ratio + 0.35 * mem_ratio + 0.65 * deficit_ratio - 0.35).max(0.0);
    let pid_pressure = (1.8 * err).clamp(0.0, 10.0);

    let (decision, evict_mb) = if telemetry.thermal_c >= safe_therm {
        (
            HotSwapDecision::DenyThermalPressure,
            if active_model_count > 0 { candidate_size_mb } else { 0.0 },
        )
    } else if deficit_mb > 0.0 {
        if active_model_count > 0 {
            let d = if active_model_count == 1 {
                HotSwapDecision::SwapActive
            } else {
                HotSwapDecision::EvictLruThenLoad
            };
            (d, deficit_mb)
        } else {
            (HotSwapDecision::DenyOom, deficit_mb)
        }
    } else if active_model_count >= max_active_models.max(1) {
        let d = if max_active_models <= 1 {
            HotSwapDecision::SwapActive
        } else {
            HotSwapDecision::EvictLruThenLoad
        };
        (d, candidate_size_mb)
    } else {
        (HotSwapDecision::AllowLoad, 0.0)
    };

    (decision, false, pid_pressure, evict_mb)
}

/// Manages asynchronous mmap-backed loading, LRU eviction, and thermal-governed hot-swapping.
pub struct ModelHotSwapManager {
    registry: Arc<DynamicModelRegistry>,
    config: HotSwapConfig,
    slots: Arc<RwLock<HashMap<String, Arc<LoadedModelSlot>>>>,
    active_history: Arc<RwLock<Vec<String>>>,
    swap_lock: Arc<tokio::sync::Mutex<()>>,
    generation: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    hot_swaps: AtomicU64,
    evictions: AtomicU64,
    thermal_denials: AtomicU64,
    oom_denials: AtomicU64,
    thermal_locked: std::sync::atomic::AtomicBool,
}

impl ModelHotSwapManager {
    pub fn new(registry: Arc<DynamicModelRegistry>, config: HotSwapConfig) -> Self {
        Self {
            registry,
            config,
            slots: Arc::new(RwLock::new(HashMap::new())),
            active_history: Arc::new(RwLock::new(Vec::new())),
            swap_lock: Arc::new(tokio::sync::Mutex::new(())),
            generation: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            hot_swaps: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            thermal_denials: AtomicU64::new(0),
            oom_denials: AtomicU64::new(0),
            thermal_locked: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Returns a reference to the backing `DynamicModelRegistry`.
    pub fn registry(&self) -> &Arc<DynamicModelRegistry> {
        &self.registry
    }

    /// Loads or atomically hot-swaps `model_id` into memory if permitted by thermal/memory PID governance.
    pub async fn load_or_swap(
        &self,
        model_id: &str,
        telemetry: &HotSwapTelemetryInput,
    ) -> Result<HotSwapReceipt> {
        let _swap_guard = self.swap_lock.lock().await;
        let start = Instant::now();
        let now_ms = now_epoch_ms();

        // Fast-path cache hit ONLY when already mapped AND backing registry digest is unchanged
        if let Some(existing) = self.slots.read().ok().and_then(|g| g.get(model_id).cloned()) {
            let digest_matches = self
                .registry
                .get(model_id)
                .map(|reg| reg.blake3_digest == existing.entry.blake3_digest)
                .unwrap_or(false);
            if digest_matches {
                existing.last_accessed_epoch_ms.store(now_ms, Ordering::Release);
                self.cache_hits.fetch_add(1, Ordering::AcqRel);
                let (active_models, active_resident_mb) = self.resident_totals();
                return Ok(HotSwapReceipt {
                    model_id: model_id.to_string(),
                    format: existing.entry.format,
                    decision: HotSwapDecision::AllowLoad,
                    governed_by_mojo: resolve_governor_step_fn().is_some(),
                    pid_pressure: 0.0,
                    evicted_model_ids: Vec::new(),
                    swap_generation: existing.swap_generation,
                    latency_us: start.elapsed().as_micros() as u64,
                    cache_hit: true,
                    active_models,
                    active_resident_mb,
                    mapped_bytes: existing.mmap.len(),
                });
            }
        }

        self.cache_misses.fetch_add(1, Ordering::AcqRel);

        let entry = self
            .registry
            .get(model_id)
            .ok_or_else(|| NpuRouterError::InvalidPayload(format!("Model '{model_id}' not found in registry")))?;

        if self.config.verify_digest_before_swap {
            let validation = self.registry.revalidate_model(model_id)?;
            if !validation.valid {
                return Err(NpuRouterError::InvalidPayload(format!(
                    "Model '{model_id}' failed integrity check: {}",
                    validation.error.unwrap_or_default()
                )));
            }
        }

        let safe_limit = if telemetry.thermal_limit_c > 20.0 {
            telemetry.thermal_limit_c
        } else {
            82.0
        };
        if self.thermal_locked.load(Ordering::Acquire) {
            if telemetry.thermal_c <= safe_limit - 3.0 {
                self.thermal_locked.store(false, Ordering::Release);
            } else {
                self.thermal_denials.fetch_add(1, Ordering::AcqRel);
                return Err(NpuRouterError::ThermalSafeguardEngaged(format!(
                    "Hot-swap of '{model_id}' remains locked by PID thermal governor hysteresis: {:.1}C > {:.1}C reset threshold",
                    telemetry.thermal_c, safe_limit - 3.0
                )));
            }
        }

        let (active_before, resident_before_mb) = self.resident_totals();
        let (decision, governed_by_mojo, pid_pressure, mut target_evict_mb) =
            evaluate_governor_hotswap_step(
                telemetry,
                entry.estimated_ram_mb,
                active_before,
                self.config.max_active_models,
            );

        // Enforce local resident budget ceiling in addition to host RAM availability
        if decision == HotSwapDecision::AllowLoad
            && active_before > 0
            && (resident_before_mb + entry.estimated_ram_mb) > self.config.max_resident_budget_mb
        {
            target_evict_mb =
                (resident_before_mb + entry.estimated_ram_mb) - self.config.max_resident_budget_mb;
        }

        match decision {
            HotSwapDecision::DenyThermalPressure => {
                self.thermal_locked.store(true, Ordering::Release);
                self.thermal_denials.fetch_add(1, Ordering::AcqRel);
                return Err(NpuRouterError::ThermalSafeguardEngaged(format!(
                    "Hot-swap of '{model_id}' blocked by PID thermal governor: {:.1}C >= {:.1}C (pressure={pid_pressure:.2})",
                    telemetry.thermal_c, telemetry.thermal_limit_c
                )));
            }
            HotSwapDecision::DenyOom => {
                self.oom_denials.fetch_add(1, Ordering::AcqRel);
                return Err(NpuRouterError::ExecutionFailed(format!(
                    "Insufficient memory for '{model_id}': need {:.1}MB + {:.1}MB headroom, have {:.1}MB",
                    entry.estimated_ram_mb, telemetry.headroom_margin_mb, telemetry.mem_available_mb
                )));
            }
            _ => {}
        }

        // Asynchronously mmap and digest-verify the artifact BEFORE evicting healthy resident slots
        let artifact_path: PathBuf = entry.path.clone();
        let expected_blake3 = entry.blake3_digest.clone();
        let verify_mapped = self.config.verify_digest_before_swap;
        let mmap = tokio::task::spawn_blocking(move || -> Result<Mmap> {
            let sym_meta = std::fs::symlink_metadata(&artifact_path)?;
            if sym_meta.file_type().is_symlink() {
                return Err(NpuRouterError::InvalidPayload(format!(
                    "Refusing symlinked model artifact: {}",
                    artifact_path.display()
                )));
            }
            let file = File::open(&artifact_path)?;
            // SAFETY: File is validated immutable model weight artifact mapped read-only.
            let mapped = unsafe { MmapOptions::new().map(&file) }?;
            if verify_mapped && !expected_blake3.is_empty() {
                let actual = blake3::hash(&mapped).to_hex().to_string();
                if actual != expected_blake3 {
                    return Err(NpuRouterError::InvalidPayload(format!(
                        "Mapped artifact TOCTOU digest mismatch: expected {expected_blake3}, got {actual}"
                    )));
                }
            }
            Ok(mapped)
        })
        .await
        .map_err(|e| NpuRouterError::ExecutionFailed(format!("Async mmap task join failed: {e}")))??;

        let need_slot_eviction = active_before >= self.config.max_active_models.max(1);
        let evicted_model_ids = if matches!(
            decision,
            HotSwapDecision::EvictLruThenLoad | HotSwapDecision::SwapActive
        ) || target_evict_mb > 0.0
            || need_slot_eviction
        {
            self.evict_lru_slots(
                target_evict_mb,
                entry.estimated_ram_mb,
                if need_slot_eviction { 1 } else { 0 },
                model_id,
            )?
        } else {
            Vec::new()
        };

        let mapped_bytes = mmap.len();
        let swap_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let slot = Arc::new(LoadedModelSlot {
            entry: entry.clone(),
            mmap,
            loaded_at_epoch_ms: now_ms,
            last_accessed_epoch_ms: AtomicU64::new(now_ms),
            swap_generation: swap_gen,
            pin_count: AtomicU64::new(0),
        });

        {
            let mut guard = self
                .slots
                .write()
                .map_err(|_| NpuRouterError::ExecutionFailed("Model slots RwLock poisoned".into()))?;
            guard.insert(model_id.to_string(), slot);
        }

        self.hot_swaps.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut hist) = self.active_history.write() {
            if hist.last().map(String::as_str) != Some(model_id) {
                hist.push(model_id.to_string());
                if hist.len() > 32 {
                    let excess = hist.len() - 32;
                    hist.drain(0..excess);
                }
            }
        }
        let (active_models, active_resident_mb) = self.resident_totals();

        Ok(HotSwapReceipt {
            model_id: model_id.to_string(),
            format: entry.format,
            decision,
            governed_by_mojo,
            pid_pressure,
            evicted_model_ids,
            swap_generation: swap_gen,
            latency_us: start.elapsed().as_micros() as u64,
            cache_hit: false,
            active_models,
            active_resident_mb,
            mapped_bytes,
        })
    }

    /// Rolls back the active model to the previous entry recorded in `active_history`.
    pub async fn rollback_to_previous(
        &self,
        telemetry: &HotSwapTelemetryInput,
    ) -> Result<HotSwapReceipt> {
        let (popped, prev_id) = {
            let mut hist = self
                .active_history
                .write()
                .map_err(|_| NpuRouterError::ExecutionFailed("active_history RwLock poisoned".into()))?;
            if hist.len() < 2 {
                return Err(NpuRouterError::InvalidPayload(
                    "No previous model generation available for rollback".into(),
                ));
            }
            let cur = hist.pop().expect("len >= 2");
            let prev = hist.last().cloned().expect("len >= 1");
            (cur, prev)
        };

        match self.load_or_swap(&prev_id, telemetry).await {
            Ok(receipt) => Ok(receipt),
            Err(err) => {
                if let Ok(mut hist) = self.active_history.write() {
                    if hist.last().map(String::as_str) == Some(prev_id.as_str()) {
                        hist.push(popped);
                    }
                }
                Err(err)
            }
        }
    }

    fn evict_lru_slots(
        &self,
        required_mb: f64,
        incoming_ram_mb: f64,
        min_slots_to_free: usize,
        incoming_id: &str,
    ) -> Result<Vec<String>> {
        let mut guard = self
            .slots
            .write()
            .map_err(|_| NpuRouterError::ExecutionFailed("Model slots RwLock poisoned".into()))?;

        let mut candidates: Vec<(String, u64, f64)> = guard
            .iter()
            .filter(|(id, slot)| id.as_str() != incoming_id && slot.pin_count.load(Ordering::Acquire) == 0)
            .map(|(id, slot)| {
                (
                    id.clone(),
                    slot.last_accessed_epoch_ms.load(Ordering::Acquire),
                    slot.entry.estimated_ram_mb,
                )
            })
            .collect();

        candidates.sort_by_key(|(_, ts, _)| *ts);

        let mut freed_mb = 0.0;
        let mut evicted = Vec::new();
        for (id, _, ram_mb) in candidates {
            if freed_mb >= required_mb && evicted.len() >= min_slots_to_free {
                break;
            }
            if guard.remove(&id).is_some() {
                freed_mb += ram_mb;
                evicted.push(id);
            }
        }

        if !guard.is_empty() && evicted.len() < min_slots_to_free && guard.len() >= self.config.max_active_models {
            return Err(NpuRouterError::ExecutionFailed(
                "Cannot evict any active model slot: all loaded models are currently pinned".into(),
            ));
        }
        let remaining_mb: f64 = guard.values().map(|s| s.entry.estimated_ram_mb).sum();
        if incoming_ram_mb > 0.0
            && (remaining_mb + incoming_ram_mb) > self.config.max_resident_budget_mb
        {
            return Err(NpuRouterError::ExecutionFailed(format!(
                "Resident RAM budget exceeded ({:.1} + {:.1} > {:.1} MB) after evicting unpinned slots",
                remaining_mb, incoming_ram_mb, self.config.max_resident_budget_mb
            )));
        }

        if !evicted.is_empty() {
            self.evictions.fetch_add(evicted.len() as u64, Ordering::AcqRel);
        }
        Ok(evicted)
    }

    /// Acquires a pinned RAII lease on an active loaded model slot.
    pub fn acquire_pinned(&self, model_id: &str) -> Result<PinnedModelLease> {
        let guard = self
            .slots
            .read()
            .map_err(|_| NpuRouterError::ExecutionFailed("Model slots RwLock poisoned".into()))?;
        let slot = guard
            .get(model_id)
            .cloned()
            .ok_or_else(|| NpuRouterError::DeviceNotFound(format!("Model '{model_id}' is not loaded")))?;
        slot.pin_count.fetch_add(1, Ordering::AcqRel);
        slot.last_accessed_epoch_ms
            .store(now_epoch_ms(), Ordering::Release);
        Ok(PinnedModelLease { slot })
    }

    /// Explicitly unloads an unpinned model slot.
    pub async fn unload(&self, model_id: &str) -> Result<bool> {
        let _swap_guard = self.swap_lock.lock().await;
        let mut guard = self
            .slots
            .write()
            .map_err(|_| NpuRouterError::ExecutionFailed("Model slots RwLock poisoned".into()))?;
        if let Some(slot) = guard.get(model_id) {
            if slot.pin_count.load(Ordering::Acquire) > 0 {
                return Err(NpuRouterError::ExecutionFailed(format!(
                    "Cannot unload '{model_id}': slot currently pinned"
                )));
            }
        } else {
            return Ok(false);
        }
        guard.remove(model_id);
        drop(guard);
        if let Ok(mut hist) = self.active_history.write() {
            hist.retain(|id| id != model_id);
        }
        Ok(true)
    }

    pub fn active_model_ids(&self) -> Vec<String> {
        let Ok(guard) = self.slots.read() else {
            return Vec::new();
        };
        let mut ids: Vec<String> = guard.keys().cloned().collect();
        ids.sort();
        ids
    }

    fn resident_totals(&self) -> (usize, f64) {
        let Ok(guard) = self.slots.read() else {
            return (0, 0.0);
        };
        let count = guard.len();
        let mb: f64 = guard.values().map(|s| s.entry.estimated_ram_mb).sum();
        (count, mb)
    }

    /// Returns telemetry metrics suitable for OTel export (`cache_hit_ratio`, swaps, evictions, denials).
    pub fn metrics(&self) -> ModelHotSwapMetrics {
        let cache_hits = self.cache_hits.load(Ordering::Acquire);
        let cache_misses = self.cache_misses.load(Ordering::Acquire);
        let total = cache_hits + cache_misses;
        let cache_hit_ratio = if total > 0 {
            (cache_hits as f64) / (total as f64)
        } else {
            0.0
        };
        let (active_models, active_resident_mb) = self.resident_totals();
        ModelHotSwapMetrics {
            cache_hits,
            cache_misses,
            hot_swaps: self.hot_swaps.load(Ordering::Acquire),
            evictions: self.evictions.load(Ordering::Acquire),
            thermal_denials: self.thermal_denials.load(Ordering::Acquire),
            oom_denials: self.oom_denials.load(Ordering::Acquire),
            active_models,
            active_resident_mb,
            cache_hit_ratio,
        }
    }
}
