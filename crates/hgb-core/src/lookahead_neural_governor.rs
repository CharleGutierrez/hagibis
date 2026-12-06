//! # Predictive Machine Learning-Based Lookahead Neural Governor (Enhancement #1)
//!
//! Hardware-accelerated FFI bridge & telemetry governor executing a quantized INT8
//! causal Temporal Conv1D + 8-unit GRU lookahead neural network compiled in Mojo
//! (`libhgb_mojo_governor.so`).
//!
//! Capabilities:
//! - Dynamic discovery & `libc::dlopen` binding of `hgb_mojo_lookahead_temporal_*` symbols.
//! - Direct zero-copy ingestion & training over POSIX Shared Memory SPSC telemetry ring
//!   buffers (`ZeroCopySpscRingBuffer` / `SpscTelemetryRecord`) and sliding `TelemetryRingWindow`s.
//! - Quantized INT8 symmetric per-channel forward inference & Quantization-Aware BPTT+Adam
//!   online training against realized 500ms-ahead resource spikes.
//! - Pre-emptive non-critical agent task shedding (`SheddableTaskTier`, `TaskSheddingPlan`)
//!   and NPU clock-gating (`NpuClockGateState`) triggered 500ms BEFORE threshold breaches.
//! - Exact pure-Rust numerical parity fallback when the Mojo `.so` is unavailable.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use memmap2::Mmap;
use serde::{Deserialize, Serialize};

use crate::error::{HgbError, Result};
use crate::spsc_ring_buffer::{
    calculate_adler32, SpscTelemetryRecord, ZeroCopySpscRingBuffer, OFFSET_CAPACITY, OFFSET_HEAD,
    OFFSET_MAGIC, OFFSET_SLOTS, OFFSET_SLOT_SIZE, OFFSET_TAIL, SPSC_CONTROL_HEADER_SIZE,
    SPSC_RING_MAGIC, SPSC_TELEMETRY_SLOT_SIZE,
};

pub const LOOKAHEAD_FEATURE_DIM: usize = 8;
pub const LOOKAHEAD_HIDDEN_DIM: usize = 8;
pub const LOOKAHEAD_MAX_SEQ: usize = 16;
pub const LOOKAHEAD_NUM_WEIGHTS: usize = 600;
pub const LOOKAHEAD_NUM_SCALES: usize = 75;
pub const LOOKAHEAD_NUM_BIASES: usize = 35;
pub const LOOKAHEAD_NUM_PARAMS: usize = 635;
pub const LOOKAHEAD_QWEIGHTS_LEN: usize = 640;
pub const LOOKAHEAD_SCALES_LEN: usize = 128;
pub const LOOKAHEAD_TRAIN_STATE_LEN: usize = 2048;
pub const LOOKAHEAD_MAGIC: f64 = 1280002888.0;

const SPSC_LKHD_EXT_MAGIC: u32 = 0x4C4B_4844; // "LKHD"

const LK_OFF_WC0: usize = 0;
const LK_OFF_WC1: usize = 64;
const LK_OFF_WC2: usize = 128;
const LK_OFF_WZ: usize = 192;
const LK_OFF_UZ: usize = 256;
const LK_OFF_WR: usize = 320;
const LK_OFF_UR: usize = 384;
const LK_OFF_WH: usize = 448;
const LK_OFF_UH: usize = 512;
const LK_OFF_WOUT: usize = 576;

const LK_SC_WC0: usize = 0;
const LK_SC_WC1: usize = 8;
const LK_SC_WC2: usize = 16;
const LK_SC_WZ: usize = 24;
const LK_SC_UZ: usize = 32;
const LK_SC_WR: usize = 40;
const LK_SC_UR: usize = 48;
const LK_SC_WH: usize = 56;
const LK_SC_UH: usize = 64;
const LK_SC_WOUT: usize = 72;

const LK_SC_BC: usize = 75;
const LK_SC_BZ: usize = 83;
const LK_SC_BR: usize = 91;
const LK_SC_BH: usize = 99;
const LK_SC_BOUT: usize = 107;
const LK_SC_MAGIC: usize = 110;
const LK_SC_UPDATES: usize = 111;
const LK_SC_EMA_MSE: usize = 112;
const LK_SC_LAST_MSE: usize = 113;
const LK_SC_QERR_RMS: usize = 114;

const LK_TR_MASTER_W: usize = 0;
const LK_TR_MASTER_B: usize = 600;
const LK_TR_ADAM_M: usize = 635;
const LK_TR_ADAM_V: usize = 1270;
const LK_TR_ADAM_T: usize = 1905;
const LK_TR_LR: usize = 1906;
const LK_TR_L2: usize = 1907;
const LK_TR_CLIP: usize = 1908;
const LK_TR_EMA_MSE: usize = 1909;
const LK_TR_LAST_MSE: usize = 1910;
const LK_TR_MAGIC: usize = 1911;

type LookaheadInitWeightsFn = unsafe extern "C" fn(
    q_weights_ptr: *mut i8,
    q_weights_len: i32,
    scales_ptr: *mut f64,
    scales_len: i32,
    train_state_ptr: *mut f64,
    train_state_len: i32,
    seed: u64,
) -> i32;

type LookaheadTrainStepFn = unsafe extern "C" fn(
    window_features_ptr: *const f64,
    timesteps: i32,
    target_spike_500ms: f64,
    target_mem_mb_500ms: f64,
    target_p99_ms_500ms: f64,
    mem_limit_mb: f64,
    learning_rate: f64,
    q_weights_ptr: *mut i8,
    q_weights_len: i32,
    scales_ptr: *mut f64,
    scales_len: i32,
    train_state_ptr: *mut f64,
    train_state_len: i32,
    out_metrics_ptr: *mut f64,
) -> i32;

type LookaheadTrainFromShmFn = unsafe extern "C" fn(
    shm_path: *const libc::c_char,
    window_len: i32,
    lookahead_steps: i32,
    mem_limit_mb: f64,
    learning_rate: f64,
    epochs: i32,
    advance_tail: i32,
    q_weights_ptr: *mut i8,
    q_weights_len: i32,
    scales_ptr: *mut f64,
    scales_len: i32,
    train_state_ptr: *mut f64,
    train_state_len: i32,
    out_metrics_ptr: *mut f64,
) -> i32;

type LookaheadInfer500msFn = unsafe extern "C" fn(
    window_features_ptr: *const f64,
    timesteps: i32,
    current_mem_mb: f64,
    mem_limit_mb: f64,
    current_thermal_c: f64,
    q_weights_ptr: *const i8,
    q_weights_len: i32,
    scales_ptr: *const f64,
    scales_len: i32,
    out_spike_prob_500ms: *mut f64,
    out_pred_mem_mb_500ms: *mut f64,
    out_pred_p99_ms_500ms: *mut f64,
    out_npu_clock_gate_pct: *mut f64,
    out_shed_task_mask: *mut u64,
    out_action_code: *mut i32,
) -> i32;

type LookaheadInferFromShmFn = unsafe extern "C" fn(
    shm_path: *const libc::c_char,
    window_len: i32,
    mem_limit_mb: f64,
    q_weights_ptr: *const i8,
    q_weights_len: i32,
    scales_ptr: *const f64,
    scales_len: i32,
    out_spike_prob_500ms: *mut f64,
    out_pred_mem_mb_500ms: *mut f64,
    out_pred_p99_ms_500ms: *mut f64,
    out_npu_clock_gate_pct: *mut f64,
    out_shed_task_mask: *mut u64,
    out_action_code: *mut i32,
) -> i32;

struct DlHandle {
    handle: *mut libc::c_void,
}

unsafe impl Send for DlHandle {}
unsafe impl Sync for DlHandle {}

impl Drop for DlHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                libc::dlclose(self.handle);
            }
        }
    }
}

struct LookaheadSymbols {
    _handle: DlHandle,
    init_weights_fn: Option<LookaheadInitWeightsFn>,
    train_step_fn: Option<LookaheadTrainStepFn>,
    train_from_shm_fn: Option<LookaheadTrainFromShmFn>,
    infer_500ms_fn: Option<LookaheadInfer500msFn>,
    infer_from_shm_fn: Option<LookaheadInferFromShmFn>,
}

/// Non-critical agent background tiers that can be pre-emptively shed via bitmask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u64)]
pub enum SheddableTaskTier {
    SpeculativeIndexing = 1 << 0,
    DocHarvest = 1 << 1,
    BackgroundDream = 1 << 2,
    VerboseTelemetryTracing = 1 << 3,
    PrefetchWarmup = 1 << 4,
    LowPriorityCompaction = 1 << 5,
}

impl SheddableTaskTier {
    pub const ALL: [Self; 6] = [
        Self::SpeculativeIndexing,
        Self::DocHarvest,
        Self::BackgroundDream,
        Self::VerboseTelemetryTracing,
        Self::PrefetchWarmup,
        Self::LowPriorityCompaction,
    ];

    #[inline]
    pub const fn bit(self) -> u64 {
        self as u64
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SpeculativeIndexing => "speculative_indexing",
            Self::DocHarvest => "doc_harvest",
            Self::BackgroundDream => "background_dream",
            Self::VerboseTelemetryTracing => "verbose_telemetry_tracing",
            Self::PrefetchWarmup => "prefetch_warmup",
            Self::LowPriorityCompaction => "low_priority_compaction",
        }
    }

    #[inline]
    pub const fn is_shed_in(self, mask: u64) -> bool {
        (mask & self.bit()) != 0
    }

    pub fn from_bitmask(mask: u64) -> Vec<Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|t| t.is_shed_in(mask))
            .collect()
    }

    pub fn retained_from_bitmask(mask: u64) -> Vec<Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|t| !t.is_shed_in(mask))
            .collect()
    }
}

/// Action regime emitted by the 500ms lookahead neural governor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum LookaheadActionCode {
    Nominal = 0,
    PreemptiveShedLight = 1,
    PreemptiveShedModerate = 2,
    CriticalShedAll = 3,
}

impl LookaheadActionCode {
    pub fn from_code(code: i32) -> Self {
        match code {
            1 => Self::PreemptiveShedLight,
            2 => Self::PreemptiveShedModerate,
            3 => Self::CriticalShedAll,
            _ => Self::Nominal,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "NOMINAL",
            Self::PreemptiveShedLight => "PREEMPTIVE_SHED_LIGHT",
            Self::PreemptiveShedModerate => "PREEMPTIVE_SHED_MODERATE",
            Self::CriticalShedAll => "CRITICAL_SHED_ALL",
        }
    }
}

/// NPU clock-gating decision derived from the 500ms lookahead forecast.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NpuClockGateState {
    /// Percentage [0.0..100.0] of NPU clock cycles gated (0 = full unthrottled clock).
    pub gate_pct: f64,
    /// Remaining active NPU clock frequency scale [0.0..1.0].
    pub active_clock_scale: f64,
    pub thermal_guard_active: bool,
    pub mode_label: String,
}

impl Default for NpuClockGateState {
    fn default() -> Self {
        Self {
            gate_pct: 0.0,
            active_clock_scale: 1.0,
            thermal_guard_active: false,
            mode_label: "FULL_CLOCK".to_string(),
        }
    }
}

impl NpuClockGateState {
    pub fn from_gate_pct(gate_pct: f64, current_thermal_c: f64) -> Self {
        let clamped = gate_pct.clamp(0.0, 100.0);
        let active_clock_scale = (1.0 - clamped / 100.0).clamp(0.0, 1.0);
        let mode_label = if clamped >= 70.0 {
            "CRITICAL_GATE"
        } else if clamped >= 35.0 {
            "PREEMPTIVE_GATE"
        } else if clamped > 0.0 {
            "LIGHT_GATE"
        } else {
            "FULL_CLOCK"
        };
        Self {
            gate_pct: clamped,
            active_clock_scale,
            thermal_guard_active: current_thermal_c >= 76.0 || clamped >= 40.0,
            mode_label: mode_label.to_string(),
        }
    }
}

/// Structured non-critical task shedding plan produced from `shed_task_mask`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskSheddingPlan {
    pub shed_task_mask: u64,
    pub shed_tiers: Vec<SheddableTaskTier>,
    pub retained_tiers: Vec<SheddableTaskTier>,
    pub reason: String,
}

/// Descriptor of a live registered agent background or critical task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredAgentTask {
    pub task_id: String,
    pub tier: Option<SheddableTaskTier>,
}

impl RegisteredAgentTask {
    pub fn sheddable(task_id: impl Into<String>, tier: SheddableTaskTier) -> Self {
        Self {
            task_id: task_id.into(),
            tier: Some(tier),
        }
    }

    pub fn critical(task_id: impl Into<String>) -> Self {
        Self {
            task_id: task_id.into(),
            tier: None,
        }
    }
}

/// Concrete execution receipt generated when applying a `TaskSheddingPlan` + `NpuClockGateState`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SheddingExecutionReceipt {
    pub execution_seq: u64,
    pub action: LookaheadActionCode,
    pub shed_task_mask: u64,
    pub shed_task_ids: Vec<String>,
    pub retained_task_ids: Vec<String>,
    pub applied_npu_gate_pct: f64,
    pub applied_npu_clock_scale: f64,
    pub spike_prob_500ms: f64,
    pub is_mojo_accelerated: bool,
    pub reason: String,
}

/// Single telemetry frame ingested from POSIX SHM SPSC ring or structured monitoring stream.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TelemetryFeatureSample {
    pub cpu_load_pct: f64,
    pub current_mem_mb: f64,
    pub mem_limit_mb: f64,
    pub mem_alloc_trend_mb_s: f64,
    pub p99_latency_ms: f64,
    pub queue_depth: f64,
    pub thermal_c: f64,
    pub ast_token_velocity: f64,
    pub error_rate: f64,
    pub active_workers: u32,
    pub npu_util_pct: f64,
    pub timestamp_ns: u64,
}

impl Default for TelemetryFeatureSample {
    fn default() -> Self {
        Self {
            cpu_load_pct: 20.0,
            current_mem_mb: 512.0,
            mem_limit_mb: 2048.0,
            mem_alloc_trend_mb_s: 0.0,
            p99_latency_ms: 20.0,
            queue_depth: 0.0,
            thermal_c: 46.0,
            ast_token_velocity: 800.0,
            error_rate: 0.002,
            active_workers: 4,
            npu_util_pct: 25.0,
            timestamp_ns: 0,
        }
    }
}

impl TelemetryFeatureSample {
    /// Normalizes raw telemetry units into the 8-element input feature vector expected by Mojo.
    #[inline]
    pub fn to_normalized_features(&self) -> [f64; LOOKAHEAD_FEATURE_DIM] {
        let safe_lim = self.mem_limit_mb.max(1.0);
        [
            (self.cpu_load_pct / 100.0).clamp(0.0, 1.5),
            (self.current_mem_mb / safe_lim).clamp(0.0, 1.5),
            (self.mem_alloc_trend_mb_s / 256.0).clamp(-2.0, 4.0),
            (self.p99_latency_ms / 200.0).clamp(0.0, 5.0),
            (self.queue_depth / 32.0).clamp(0.0, 4.0),
            ((self.thermal_c - 45.0) / 45.0).clamp(-0.5, 2.0),
            (self.ast_token_velocity / 10000.0).clamp(0.0, 4.0),
            (self.error_rate / 0.25).clamp(0.0, 2.0),
        ]
    }

    /// Encodes this telemetry frame into a checksummed 256-byte `SpscTelemetryRecord`
    /// with the `LKHD` extension embedded inside `_padding[0..32]` (leaving bytes 0..176 ABI-intact).
    pub fn to_spsc_record(&self, name: &str, service: &str) -> SpscTelemetryRecord {
        let dur_ns = (self.p99_latency_ms.max(0.0) * 1_000_000.0).round() as u64;
        let status_code = if self.error_rate >= 0.05 { 2 } else { 1 };
        let q = self.queue_depth.max(0.0).round() as u32;
        let workers = self.active_workers.max(1);
        let mut rec = SpscTelemetryRecord::new(name, service, dur_ns, status_code, q, workers);
        if self.timestamp_ns > 0 {
            rec.start_time_unix_nano = self.timestamp_ns;
        }
        rec.cpu_temp_c_x100 = (self.thermal_c * 100.0).round().clamp(0.0, 20_000.0) as u32;
        rec.error_rate_ppm = (self.error_rate * 1_000_000.0)
            .round()
            .clamp(0.0, 1_000_000.0) as u32;

        rec._padding[0..4].copy_from_slice(&SPSC_LKHD_EXT_MAGIC.to_le_bytes());
        rec._padding[4..8].copy_from_slice(&(self.current_mem_mb as f32).to_le_bytes());
        rec._padding[8..12].copy_from_slice(&(self.mem_limit_mb as f32).to_le_bytes());
        rec._padding[12..16].copy_from_slice(&(self.mem_alloc_trend_mb_s as f32).to_le_bytes());
        rec._padding[16..20].copy_from_slice(&(self.cpu_load_pct as f32).to_le_bytes());
        rec._padding[20..24].copy_from_slice(&(self.ast_token_velocity as f32).to_le_bytes());
        rec._padding[24..28].copy_from_slice(&(self.npu_util_pct as f32).to_le_bytes());
        rec._padding[28..32].copy_from_slice(&(self.p99_latency_ms as f32).to_le_bytes());

        rec.recompute_checksum();
        rec
    }

    /// Reconstructs a `TelemetryFeatureSample` from a zero-copy `SpscTelemetryRecord`.
    pub fn from_spsc_record(
        rec: &SpscTelemetryRecord,
        default_mem_limit_mb: f64,
        prev_mem_mb: Option<(f64, u64)>,
    ) -> Self {
        let mut p99_ms = rec.duration_ns as f64 / 1_000_000.0;
        let q_f = rec.queue_depth as f64;
        let workers_f = rec.active_workers as f64;
        let mut thermal_c = rec.cpu_temp_c_x100 as f64 / 100.0;
        if !(15.0..=130.0).contains(&thermal_c) {
            thermal_c = 45.0;
        }
        let mut error_rate = rec.error_rate_ppm as f64 / 1_000_000.0;
        if rec.status_code == 2 && error_rate < 0.05 {
            error_rate = 0.05;
        }
        let safe_lim = default_mem_limit_mb.max(1.0);

        let magic = u32::from_le_bytes([
            rec._padding[0],
            rec._padding[1],
            rec._padding[2],
            rec._padding[3],
        ]);
        let (mem_mb, mem_lim, mem_trend, cpu_load, tok_vel, npu_util) =
            if magic == SPSC_LKHD_EXT_MAGIC {
                let m = f32::from_le_bytes([
                    rec._padding[4],
                    rec._padding[5],
                    rec._padding[6],
                    rec._padding[7],
                ]) as f64;
                let lim_raw = f32::from_le_bytes([
                    rec._padding[8],
                    rec._padding[9],
                    rec._padding[10],
                    rec._padding[11],
                ]) as f64;
                let tr = f32::from_le_bytes([
                    rec._padding[12],
                    rec._padding[13],
                    rec._padding[14],
                    rec._padding[15],
                ]) as f64;
                let cpu = f32::from_le_bytes([
                    rec._padding[16],
                    rec._padding[17],
                    rec._padding[18],
                    rec._padding[19],
                ]) as f64;
                let tok = f32::from_le_bytes([
                    rec._padding[20],
                    rec._padding[21],
                    rec._padding[22],
                    rec._padding[23],
                ]) as f64;
                let npu = f32::from_le_bytes([
                    rec._padding[24],
                    rec._padding[25],
                    rec._padding[26],
                    rec._padding[27],
                ]) as f64;
                let p99_ovr = f32::from_le_bytes([
                    rec._padding[28],
                    rec._padding[29],
                    rec._padding[30],
                    rec._padding[31],
                ]) as f64;
                if p99_ovr > 0.0 {
                    p99_ms = p99_ovr;
                }
                (m, if lim_raw > 1.0 { lim_raw } else { safe_lim }, tr, cpu, tok, npu)
            } else {
                let cpu = (15.0 + 7.5 * workers_f + 3.0 * q_f).clamp(5.0, 120.0);
                let est_ratio = (0.25 + 0.03 * q_f + 0.0022 * p99_ms).clamp(0.15, 1.15);
                let m = est_ratio * safe_lim;
                let tr = match prev_mem_mb {
                    Some((pm, pts)) => {
                        let dt_s = if rec.start_time_unix_nano > pts {
                            ((rec.start_time_unix_nano - pts) as f64 * 1e-9).clamp(0.01, 5.0)
                        } else {
                            0.1
                        };
                        (m - pm) / dt_s
                    }
                    None => 0.0,
                };
                let tok = workers_f * 850.0 + q_f * 450.0;
                (m, safe_lim, tr, cpu, tok, 30.0)
            };

        Self {
            cpu_load_pct: cpu_load,
            current_mem_mb: mem_mb,
            mem_limit_mb: mem_lim,
            mem_alloc_trend_mb_s: mem_trend,
            p99_latency_ms: p99_ms,
            queue_depth: q_f,
            thermal_c,
            ast_token_velocity: tok_vel,
            error_rate,
            active_workers: rec.active_workers,
            npu_util_pct: npu_util,
            timestamp_ns: rec.start_time_unix_nano,
        }
    }
}

/// Sliding window of structured telemetry samples (from SPSC SHM or live collector).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryRingWindow {
    pub samples: Vec<TelemetryFeatureSample>,
    pub mem_limit_mb: f64,
    pub source_shm_path: Option<PathBuf>,
}

impl TelemetryRingWindow {
    pub fn new(samples: Vec<TelemetryFeatureSample>, mem_limit_mb: f64) -> Self {
        Self {
            samples,
            mem_limit_mb: mem_limit_mb.max(1.0),
            source_shm_path: None,
        }
    }

    pub fn push_to_spsc_ring(
        ring: &ZeroCopySpscRingBuffer,
        samples: &[TelemetryFeatureSample],
        service: &str,
    ) -> Result<usize> {
        let mut pushed = 0usize;
        for (i, sample) in samples.iter().enumerate() {
            let mut rec = sample.to_spsc_record(&format!("lkhd_frame_{}", i), service);
            ring.try_push(&mut rec)
                .map_err(|e| HgbError::Ipc(format!("SPSC ring push failed: {}", e)))?;
            pushed += 1;
        }
        Ok(pushed)
    }

    /// Snapshots records non-destructively from a `ZeroCopySpscRingBuffer`.
    pub fn from_spsc_ring(
        ring: &ZeroCopySpscRingBuffer,
        max_frames: usize,
        default_mem_limit_mb: f64,
    ) -> Self {
        let recs = ring.snapshot(max_frames);
        let mut samples = Vec::with_capacity(recs.len());
        let mut prev: Option<(f64, u64)> = None;
        for rec in &recs {
            let s = TelemetryFeatureSample::from_spsc_record(rec, default_mem_limit_mb, prev);
            prev = Some((s.current_mem_mb, s.timestamp_ns));
            samples.push(s);
        }
        Self {
            samples,
            mem_limit_mb: default_mem_limit_mb.max(1.0),
            source_shm_path: None,
        }
    }

    /// Reads trailing valid frames directly from a POSIX SHM SPSC ring file.
    pub fn from_shm_path(
        path: impl AsRef<Path>,
        max_frames: usize,
        default_mem_limit_mb: f64,
    ) -> Result<Self> {
        let p = path.as_ref();
        let recs = read_spsc_shm_records(p, max_frames, false)?;
        let mut samples = Vec::with_capacity(recs.len());
        let mut prev: Option<(f64, u64)> = None;
        for rec in &recs {
            let s = TelemetryFeatureSample::from_spsc_record(rec, default_mem_limit_mb, prev);
            prev = Some((s.current_mem_mb, s.timestamp_ns));
            samples.push(s);
        }
        Ok(Self {
            samples,
            mem_limit_mb: default_mem_limit_mb.max(1.0),
            source_shm_path: Some(p.to_path_buf()),
        })
    }
}

/// 500ms-ahead lookahead prediction + shedding & NPU clock gating directives.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LookaheadForecast500ms {
    pub spike_prob_500ms: f64,
    pub pred_mem_mb_500ms: f64,
    pub pred_p99_ms_500ms: f64,
    pub npu_clock_gate_pct: f64,
    pub shed_task_mask: u64,
    pub action_code: i32,
    pub action: LookaheadActionCode,
    pub action_label: String,
    pub preemptive_shed_active: bool,
    pub shedding_plan: TaskSheddingPlan,
    pub npu_clock_gate: NpuClockGateState,
    pub is_mojo_accelerated: bool,
}

/// Metrics returned by a single online QAT BPTT + INT8 re-quantization training step.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LookaheadTrainMetrics {
    pub mse_before: f64,
    pub mse_after: f64,
    pub pred_spike_prob: f64,
    pub pred_mem_mb: f64,
    pub pred_p99_ms: f64,
    pub grad_norm: f64,
    pub quant_error_rms: f64,
    pub is_mojo_accelerated: bool,
}

/// Summary report returned after multi-epoch training over POSIX SHM SPSC telemetry frames.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LookaheadShmTrainReport {
    pub records_read: usize,
    pub windows_trained: usize,
    pub initial_epoch_mse: f64,
    pub final_epoch_mse: f64,
    pub quant_error_rms: f64,
    pub total_updates: usize,
    pub is_mojo_accelerated: bool,
}

/// Quantized INT8 temporal model buffers (640 INT8 weights, 128 FP64 scales/biases, 2048 FP64 QAT state).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LookaheadQuantizedModelState {
    pub q_weights: Vec<i8>,
    pub scales: Vec<f64>,
    pub train_state: Vec<f64>,
}

impl Default for LookaheadQuantizedModelState {
    fn default() -> Self {
        Self::new_zeroed()
    }
}

impl LookaheadQuantizedModelState {
    pub fn new_zeroed() -> Self {
        Self {
            q_weights: vec![0i8; LOOKAHEAD_QWEIGHTS_LEN],
            scales: vec![0.0f64; LOOKAHEAD_SCALES_LEN],
            train_state: vec![0.0f64; LOOKAHEAD_TRAIN_STATE_LEN],
        }
    }

    pub fn active_q_weights(&self) -> &[i8] {
        &self.q_weights[..LOOKAHEAD_NUM_WEIGHTS.min(self.q_weights.len())]
    }

    pub fn channel_scales(&self) -> &[f64] {
        &self.scales[..LOOKAHEAD_NUM_SCALES.min(self.scales.len())]
    }

    pub fn quant_error_rms(&self) -> f64 {
        self.scales.get(LK_SC_QERR_RMS).copied().unwrap_or(0.0)
    }

    pub fn updates_count(&self) -> usize {
        self.scales.get(LK_SC_UPDATES).copied().unwrap_or(0.0).round().max(0.0) as usize
    }

    pub fn is_initialized(&self) -> bool {
        self.q_weights.len() >= LOOKAHEAD_QWEIGHTS_LEN
            && self.scales.len() >= LOOKAHEAD_SCALES_LEN
            && self.train_state.len() >= LOOKAHEAD_TRAIN_STATE_LEN
            && (self.scales[LK_SC_MAGIC] - LOOKAHEAD_MAGIC).abs() < 1e-6
    }
}

fn read_spsc_shm_records(
    path: &Path,
    max_records: usize,
    unread_only: bool,
) -> Result<Vec<SpscTelemetryRecord>> {
    let file = File::open(path)
        .map_err(|e| HgbError::Io(std::io::Error::new(e.kind(), format!("{}: {}", path.display(), e))))?;
    let meta = file.metadata()?;
    if (meta.len() as usize) < SPSC_CONTROL_HEADER_SIZE {
        return Err(HgbError::Ipc(format!(
            "SHM SPSC ring '{}' too small: {} bytes",
            path.display(),
            meta.len()
        )));
    }
    let mmap = unsafe {
        Mmap::map(&file).map_err(|e| HgbError::Ipc(format!("mmap failed: {}", e)))?
    };
    let base = mmap.as_ptr();
    let magic = unsafe { std::ptr::read_unaligned(base.add(OFFSET_MAGIC) as *const u64) };
    if magic != SPSC_RING_MAGIC {
        return Err(HgbError::Ipc(format!(
            "SHM SPSC magic mismatch in '{}': 0x{:X}",
            path.display(),
            magic
        )));
    }
    let capacity = unsafe { std::ptr::read_unaligned(base.add(OFFSET_CAPACITY) as *const u32) } as usize;
    let slot_size = unsafe { std::ptr::read_unaligned(base.add(OFFSET_SLOT_SIZE) as *const u32) } as usize;
    if capacity == 0 || slot_size < SPSC_TELEMETRY_SLOT_SIZE {
        return Err(HgbError::Ipc("Invalid SPSC ring geometry".to_string()));
    }
    if mmap.len() < SPSC_CONTROL_HEADER_SIZE + capacity * slot_size {
        return Err(HgbError::Ipc("Truncated SPSC ring file".to_string()));
    }

    let head = unsafe { std::ptr::read_volatile(base.add(OFFSET_HEAD) as *const u64) };
    let tail = unsafe { std::ptr::read_volatile(base.add(OFFSET_TAIL) as *const u64) };
    let mask = capacity - 1;

    let avail = if unread_only {
        head.saturating_sub(tail) as usize
    } else if head > tail {
        head.saturating_sub(tail) as usize
    } else {
        head as usize
    };
    let span = avail.min(capacity);
    let count = if max_records > 0 { span.min(max_records) } else { span };
    let start_seq = if unread_only || head > tail {
        let base_tail = if (head.saturating_sub(tail) as usize) > capacity {
            head - capacity as u64
        } else {
            tail
        };
        if !unread_only && count < span {
            head - count as u64
        } else {
            base_tail
        }
    } else {
        head.saturating_sub(count as u64)
    };

    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let seq = start_seq + i as u64;
        let slot_idx = (seq as usize) & mask;
        let slot_off = OFFSET_SLOTS + slot_idx * slot_size;
        let mut rec = SpscTelemetryRecord::default();
        unsafe {
            std::ptr::copy_nonoverlapping(
                base.add(slot_off),
                &mut rec as *mut SpscTelemetryRecord as *mut u8,
                SPSC_TELEMETRY_SLOT_SIZE,
            );
        }
        let ck = calculate_adler32(unsafe {
            std::slice::from_raw_parts(&rec as *const SpscTelemetryRecord as *const u8, 176)
        });
        if ck == rec.checksum {
            out.push(rec);
        }
    }
    Ok(out)
}

/// Predictive Machine Learning-Based Lookahead Neural Governor.
pub struct LookaheadNeuralGovernor {
    symbols: Option<Arc<LookaheadSymbols>>,
    loaded_path: Option<PathBuf>,
    model: LookaheadQuantizedModelState,
    current_npu_gate: NpuClockGateState,
    active_shed_mask: u64,
    execution_seq: u64,
    execution_history: Vec<SheddingExecutionReceipt>,
}

impl Default for LookaheadNeuralGovernor {
    fn default() -> Self {
        Self::discover(42).unwrap_or_else(|_| Self::fallback_only_with_seed(42))
    }
}

impl LookaheadNeuralGovernor {
    /// Dynamically discovers `libhgb_mojo_governor.so` across standard build & install paths,
    /// verifies all `hgb_mojo_lookahead_temporal_*` C-ABI symbols are present, and initializes weights.
    pub fn discover(seed: u64) -> Result<Self> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(env_path) = std::env::var("HGB_MOJO_GOVERNOR_LIB_PATH") {
            candidates.push(PathBuf::from(env_path));
        }
        candidates.push(PathBuf::from("/var/tmp/hagibis-target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("/home/toshiba/hagibis/target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("../target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("../../target/release/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("/var/tmp/hagibis-target/debug/libhgb_mojo_governor.so"));
        candidates.push(PathBuf::from("target/debug/libhgb_mojo_governor.so"));
        if let Ok(home) = std::env::var("HOME") {
            candidates.push(PathBuf::from(home).join(".cargo/bin/libhgb_mojo_governor.so"));
        }
        candidates.push(PathBuf::from("./libhgb_mojo_governor.so"));

        for path in candidates {
            if path.exists() {
                if let Ok(gov) = Self::from_path(&path, seed) {
                    if gov.is_mojo_accelerated() {
                        return Ok(gov);
                    }
                }
            }
        }

        if let Ok(gov) = Self::from_filename("libhgb_mojo_governor.so", seed) {
            if gov.is_mojo_accelerated() {
                return Ok(gov);
            }
        }

        Ok(Self::fallback_only_with_seed(seed))
    }

    pub fn fallback_only() -> Self {
        Self::fallback_only_with_seed(42)
    }

    pub fn fallback_only_with_seed(seed: u64) -> Self {
        let mut gov = Self {
            symbols: None,
            loaded_path: None,
            model: LookaheadQuantizedModelState::new_zeroed(),
            current_npu_gate: NpuClockGateState::default(),
            active_shed_mask: 0,
            execution_seq: 0,
            execution_history: Vec::new(),
        };
        let _ = gov.init_weights(seed);
        gov
    }

    pub fn from_path(path: &Path, seed: u64) -> Result<Self> {
        let path_str = path.to_string_lossy();
        let c_path = CString::new(path_str.as_ref())
            .map_err(|e| HgbError::System(format!("Invalid path: {}", e)))?;

        let symbols = unsafe {
            let _ = libc::dlerror();
            let handle = libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if handle.is_null() {
                let err_ptr = libc::dlerror();
                let err_msg = if !err_ptr.is_null() {
                    CStr::from_ptr(err_ptr).to_string_lossy().to_string()
                } else {
                    "dlopen failed".to_string()
                };
                return Err(HgbError::System(format!(
                    "Failed to dlopen '{}': {}",
                    path_str, err_msg
                )));
            }
            Self::resolve_symbols(DlHandle { handle })
        };

        let mut gov = Self {
            symbols: Some(Arc::new(symbols)),
            loaded_path: Some(path.to_path_buf()),
            model: LookaheadQuantizedModelState::new_zeroed(),
            current_npu_gate: NpuClockGateState::default(),
            active_shed_mask: 0,
            execution_seq: 0,
            execution_history: Vec::new(),
        };
        gov.init_weights(seed)?;
        Ok(gov)
    }

    pub fn from_filename(filename: &str, seed: u64) -> Result<Self> {
        let c_name = CString::new(filename)
            .map_err(|e| HgbError::System(format!("Invalid filename: {}", e)))?;

        let symbols = unsafe {
            let _ = libc::dlerror();
            let handle = libc::dlopen(c_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if handle.is_null() {
                return Err(HgbError::System(format!("Failed to dlopen '{}'", filename)));
            }
            Self::resolve_symbols(DlHandle { handle })
        };

        let mut gov = Self {
            symbols: Some(Arc::new(symbols)),
            loaded_path: Some(PathBuf::from(filename)),
            model: LookaheadQuantizedModelState::new_zeroed(),
            current_npu_gate: NpuClockGateState::default(),
            active_shed_mask: 0,
            execution_seq: 0,
            execution_history: Vec::new(),
        };
        gov.init_weights(seed)?;
        Ok(gov)
    }

    unsafe fn resolve_symbols(dl_handle: DlHandle) -> LookaheadSymbols {
        let handle = dl_handle.handle;
        unsafe {
            let resolve = |sym: &[u8]| -> *mut libc::c_void {
                libc::dlsym(handle, sym.as_ptr() as *const libc::c_char)
            };

            let p_init = resolve(b"hgb_mojo_lookahead_temporal_init_weights\0");
            let init_weights_fn: Option<LookaheadInitWeightsFn> = if !p_init.is_null() {
                Some(std::mem::transmute(p_init))
            } else {
                None
            };

            let p_tstep = resolve(b"hgb_mojo_lookahead_temporal_train_step\0");
            let train_step_fn: Option<LookaheadTrainStepFn> = if !p_tstep.is_null() {
                Some(std::mem::transmute(p_tstep))
            } else {
                None
            };

            let p_tshm = resolve(b"hgb_mojo_lookahead_temporal_train_from_shm\0");
            let train_from_shm_fn: Option<LookaheadTrainFromShmFn> = if !p_tshm.is_null() {
                Some(std::mem::transmute(p_tshm))
            } else {
                None
            };

            let p_infer = resolve(b"hgb_mojo_lookahead_temporal_infer_500ms\0");
            let infer_500ms_fn: Option<LookaheadInfer500msFn> = if !p_infer.is_null() {
                Some(std::mem::transmute(p_infer))
            } else {
                None
            };

            let p_ishm = resolve(b"hgb_mojo_lookahead_temporal_infer_from_shm\0");
            let infer_from_shm_fn: Option<LookaheadInferFromShmFn> = if !p_ishm.is_null() {
                Some(std::mem::transmute(p_ishm))
            } else {
                None
            };

            LookaheadSymbols {
                _handle: dl_handle,
                init_weights_fn,
                train_step_fn,
                train_from_shm_fn,
                infer_500ms_fn,
                infer_from_shm_fn,
            }
        }
    }

    #[inline]
    pub fn is_mojo_accelerated(&self) -> bool {
        self.symbols.as_ref().is_some_and(|s| {
            s.init_weights_fn.is_some()
                && s.train_step_fn.is_some()
                && s.train_from_shm_fn.is_some()
                && s.infer_500ms_fn.is_some()
                && s.infer_from_shm_fn.is_some()
        })
    }

    pub fn loaded_path(&self) -> Option<&Path> {
        self.loaded_path.as_deref()
    }

    pub fn model_state(&self) -> &LookaheadQuantizedModelState {
        &self.model
    }

    pub fn current_npu_gate(&self) -> &NpuClockGateState {
        &self.current_npu_gate
    }

    pub fn active_shed_mask(&self) -> u64 {
        self.active_shed_mask
    }

    pub fn execution_history(&self) -> &[SheddingExecutionReceipt] {
        &self.execution_history
    }

    /// Initializes quantized INT8 per-channel Conv1D+GRU weights, scales, and QAT Adam state.
    pub fn init_weights(&mut self, seed: u64) -> Result<bool> {
        if self.model.q_weights.len() < LOOKAHEAD_QWEIGHTS_LEN {
            self.model.q_weights.resize(LOOKAHEAD_QWEIGHTS_LEN, 0);
        }
        if self.model.scales.len() < LOOKAHEAD_SCALES_LEN {
            self.model.scales.resize(LOOKAHEAD_SCALES_LEN, 0.0);
        }
        if self.model.train_state.len() < LOOKAHEAD_TRAIN_STATE_LEN {
            self.model.train_state.resize(LOOKAHEAD_TRAIN_STATE_LEN, 0.0);
        }

        if let Some(ref sym) = self.symbols {
            if let Some(init_fn) = sym.init_weights_fn {
                let rc = unsafe {
                    init_fn(
                        self.model.q_weights.as_mut_ptr(),
                        self.model.q_weights.len() as i32,
                        self.model.scales.as_mut_ptr(),
                        self.model.scales.len() as i32,
                        self.model.train_state.as_mut_ptr(),
                        self.model.train_state.len() as i32,
                        seed,
                    )
                };
                if rc < 0 {
                    return Err(HgbError::Execution(format!(
                        "hgb_mojo_lookahead_temporal_init_weights returned error {}",
                        rc
                    )));
                }
                return Ok(true);
            }
        }

        Self::init_weights_fallback(&mut self.model, seed);
        Ok(false)
    }

    /// Executes one online Quantization-Aware Training step over a telemetry window.
    pub fn train_step(
        &mut self,
        window: &[TelemetryFeatureSample],
        target_spike_500ms: f64,
        target_mem_mb_500ms: f64,
        target_p99_ms_500ms: f64,
        mem_limit_mb: f64,
        learning_rate: f64,
    ) -> Result<LookaheadTrainMetrics> {
        if window.is_empty() {
            return Err(HgbError::InvalidInput(
                "Lookahead training window must contain at least 1 sample".to_string(),
            ));
        }
        if !self.model.is_initialized() {
            self.init_weights(42)?;
        }

        let mut flat = Vec::with_capacity(window.len() * LOOKAHEAD_FEATURE_DIM);
        for s in window {
            flat.extend_from_slice(&s.to_normalized_features());
        }

        if let Some(ref sym) = self.symbols {
            if let Some(t_fn) = sym.train_step_fn {
                let mut out_m = [0.0f64; 8];
                let rc = unsafe {
                    t_fn(
                        flat.as_ptr(),
                        window.len() as i32,
                        target_spike_500ms,
                        target_mem_mb_500ms,
                        target_p99_ms_500ms,
                        mem_limit_mb,
                        learning_rate,
                        self.model.q_weights.as_mut_ptr(),
                        self.model.q_weights.len() as i32,
                        self.model.scales.as_mut_ptr(),
                        self.model.scales.len() as i32,
                        self.model.train_state.as_mut_ptr(),
                        self.model.train_state.len() as i32,
                        out_m.as_mut_ptr(),
                    )
                };
                if rc < 0 {
                    return Err(HgbError::Execution(format!(
                        "hgb_mojo_lookahead_temporal_train_step returned error {}",
                        rc
                    )));
                }
                return Ok(LookaheadTrainMetrics {
                    mse_before: out_m[0],
                    mse_after: out_m[1],
                    pred_spike_prob: out_m[2],
                    pred_mem_mb: out_m[3],
                    pred_p99_ms: out_m[4],
                    grad_norm: out_m[5],
                    quant_error_rms: out_m[6],
                    is_mojo_accelerated: true,
                });
            }
        }

        Ok(Self::train_step_fallback(
            &mut self.model,
            &flat,
            window.len(),
            target_spike_500ms,
            target_mem_mb_500ms,
            target_p99_ms_500ms,
            mem_limit_mb,
            learning_rate,
        ))
    }

    /// Trains the quantized INT8 temporal model directly over a POSIX SHM SPSC telemetry ring file.
    #[allow(clippy::too_many_arguments)]
    pub fn train_from_shm(
        &mut self,
        shm_path: impl AsRef<Path>,
        window_len: usize,
        lookahead_steps: usize,
        mem_limit_mb: f64,
        learning_rate: f64,
        epochs: usize,
        advance_tail: bool,
    ) -> Result<LookaheadShmTrainReport> {
        if window_len == 0 || lookahead_steps == 0 || epochs == 0 {
            return Err(HgbError::InvalidInput(
                "window_len, lookahead_steps, and epochs must be >= 1".to_string(),
            ));
        }
        if !self.model.is_initialized() {
            self.init_weights(42)?;
        }

        let path = shm_path.as_ref();
        if let Some(ref sym) = self.symbols {
            if let Some(tshm_fn) = sym.train_from_shm_fn {
                let c_path = CString::new(path.to_string_lossy().as_ref())
                    .map_err(|e| HgbError::InvalidInput(format!("Invalid SHM path: {}", e)))?;
                let mut out_m = [0.0f64; 6];
                let rc = unsafe {
                    tshm_fn(
                        c_path.as_ptr(),
                        window_len as i32,
                        lookahead_steps as i32,
                        mem_limit_mb,
                        learning_rate,
                        epochs as i32,
                        if advance_tail { 1 } else { 0 },
                        self.model.q_weights.as_mut_ptr(),
                        self.model.q_weights.len() as i32,
                        self.model.scales.as_mut_ptr(),
                        self.model.scales.len() as i32,
                        self.model.train_state.as_mut_ptr(),
                        self.model.train_state.len() as i32,
                        out_m.as_mut_ptr(),
                    )
                };
                if rc < 0 {
                    return Err(HgbError::Execution(format!(
                        "hgb_mojo_lookahead_temporal_train_from_shm('{}') failed with error {}",
                        path.display(),
                        rc
                    )));
                }
                return Ok(LookaheadShmTrainReport {
                    records_read: out_m[0].round().max(0.0) as usize,
                    windows_trained: out_m[1].round().max(0.0) as usize,
                    initial_epoch_mse: out_m[2],
                    final_epoch_mse: out_m[3],
                    quant_error_rms: out_m[4],
                    total_updates: out_m[5].round().max(0.0) as usize,
                    is_mojo_accelerated: true,
                });
            }
        }

        let recs = read_spsc_shm_records(path, 0, true)?;
        let mut samples = Vec::with_capacity(recs.len());
        let mut prev: Option<(f64, u64)> = None;
        for rec in &recs {
            let s = TelemetryFeatureSample::from_spsc_record(rec, mem_limit_mb, prev);
            prev = Some((s.current_mem_mb, s.timestamp_ns));
            samples.push(s);
        }
        let win = TelemetryRingWindow::new(samples, mem_limit_mb);
        self.train_window_fallback(&win, window_len, lookahead_steps, learning_rate, epochs)
    }

    /// Trains over an in-memory `TelemetryRingWindow` using quantized INT8 steps.
    pub fn train_window(
        &mut self,
        window: &TelemetryRingWindow,
        window_len: usize,
        lookahead_steps: usize,
        learning_rate: f64,
        epochs: usize,
    ) -> Result<LookaheadShmTrainReport> {
        if window_len == 0 || lookahead_steps == 0 || epochs == 0 {
            return Err(HgbError::InvalidInput(
                "window_len, lookahead_steps, and epochs must be >= 1".to_string(),
            ));
        }
        if !self.model.is_initialized() {
            self.init_weights(42)?;
        }
        if let Some(ref shm_path) = window.source_shm_path {
            if self.is_mojo_accelerated() {
                return self.train_from_shm(
                    shm_path,
                    window_len,
                    lookahead_steps,
                    window.mem_limit_mb,
                    learning_rate,
                    epochs,
                    false,
                );
            }
        }

        let avail = window.samples.len();
        if avail <= lookahead_steps {
            return Ok(LookaheadShmTrainReport {
                records_read: avail,
                windows_trained: 0,
                initial_epoch_mse: 0.0,
                final_epoch_mse: 0.0,
                quant_error_rms: self.model.quant_error_rms(),
                total_updates: self.model.updates_count(),
                is_mojo_accelerated: self.is_mojo_accelerated(),
            });
        }

        let eff_win = window_len.min(LOOKAHEAD_MAX_SEQ);
        let base_lr = if learning_rate > 0.0 {
            learning_rate
        } else {
            0.015
        };
        let mut initial_epoch_mse = 0.0f64;
        let mut final_epoch_mse = 0.0f64;
        let mut total_windows = 0usize;
        let mut used_mojo = false;
        let mut last_qerr = self.model.quant_error_rms();
        let safe_lim = window.mem_limit_mb.max(1.0);

        for ep in 0..epochs {
            let ep_lr = base_lr / (1.0 + 0.06 * ep as f64);
            let mut ep_sum = 0.0f64;
            let mut ep_cnt = 0usize;
            for idx in 0..(avail - lookahead_steps) {
                let w_start = (idx + 1).saturating_sub(eff_win);
                let slice = &window.samples[w_start..=idx];
                let fut = &window.samples[idx + lookahead_steps];
                let fut_ratio = fut.current_mem_mb / safe_lim;
                let is_spike = fut_ratio >= 0.80
                    || fut.p99_latency_ms >= 180.0
                    || fut.thermal_c >= 80.0
                    || fut.queue_depth >= 10.0
                    || fut.error_rate >= 0.05;
                let tm = self.train_step(
                    slice,
                    if is_spike { 1.0 } else { 0.0 },
                    fut.current_mem_mb,
                    fut.p99_latency_ms,
                    safe_lim,
                    ep_lr,
                )?;
                used_mojo |= tm.is_mojo_accelerated;
                ep_sum += tm.mse_before;
                ep_cnt += 1;
                total_windows += 1;
                last_qerr = tm.quant_error_rms;
            }
            if ep_cnt > 0 {
                let mean = ep_sum / ep_cnt as f64;
                if ep == 0 {
                    initial_epoch_mse = mean;
                }
                final_epoch_mse = mean;
            }
        }

        Ok(LookaheadShmTrainReport {
            records_read: avail,
            windows_trained: total_windows,
            initial_epoch_mse,
            final_epoch_mse,
            quant_error_rms: last_qerr,
            total_updates: self.model.updates_count(),
            is_mojo_accelerated: used_mojo,
        })
    }

    fn train_window_fallback(
        &mut self,
        window: &TelemetryRingWindow,
        window_len: usize,
        lookahead_steps: usize,
        learning_rate: f64,
        epochs: usize,
    ) -> Result<LookaheadShmTrainReport> {
        let mut report = self.train_window(window, window_len, lookahead_steps, learning_rate, epochs)?;
        report.is_mojo_accelerated = false;
        Ok(report)
    }

    /// Runs the quantized INT8 temporal lookahead model over `TelemetryRingWindow` to predict 500ms ahead.
    pub fn infer_500ms(&self, window: &TelemetryRingWindow) -> Result<LookaheadForecast500ms> {
        if window.samples.is_empty() {
            return Err(HgbError::InvalidInput(
                "TelemetryRingWindow must contain at least 1 sample".to_string(),
            ));
        }
        if !self.model.is_initialized() {
            return Err(HgbError::InvalidState(
                "Quantized lookahead model weights are not initialized".to_string(),
            ));
        }

        let tail_start = window.samples.len().saturating_sub(LOOKAHEAD_MAX_SEQ);
        let slice = &window.samples[tail_start..];
        let mut flat = Vec::with_capacity(slice.len() * LOOKAHEAD_FEATURE_DIM);
        for s in slice {
            flat.extend_from_slice(&s.to_normalized_features());
        }
        let last = slice.last().expect("non-empty");
        let safe_lim = window.mem_limit_mb.max(1.0);

        if let Some(ref sym) = self.symbols {
            if let Some(infer_fn) = sym.infer_500ms_fn {
                let mut spike_prob = 0.0f64;
                let mut pred_mem = 0.0f64;
                let mut pred_p99 = 0.0f64;
                let mut npu_gate = 0.0f64;
                let mut shed_mask = 0u64;
                let mut action_code = 0i32;

                let rc = unsafe {
                    infer_fn(
                        flat.as_ptr(),
                        slice.len() as i32,
                        last.current_mem_mb,
                        safe_lim,
                        last.thermal_c,
                        self.model.q_weights.as_ptr(),
                        self.model.q_weights.len() as i32,
                        self.model.scales.as_ptr(),
                        self.model.scales.len() as i32,
                        &mut spike_prob,
                        &mut pred_mem,
                        &mut pred_p99,
                        &mut npu_gate,
                        &mut shed_mask,
                        &mut action_code,
                    )
                };
                if rc < 0 {
                    return Err(HgbError::Execution(format!(
                        "hgb_mojo_lookahead_temporal_infer_500ms returned error {}",
                        rc
                    )));
                }
                return Ok(Self::build_forecast(
                    spike_prob,
                    pred_mem,
                    pred_p99,
                    npu_gate,
                    shed_mask,
                    action_code,
                    last.thermal_c,
                    safe_lim,
                    true,
                ));
            }
        }

        Ok(Self::infer_500ms_fallback(
            &self.model,
            &flat,
            slice.len(),
            last.current_mem_mb,
            safe_lim,
            last.thermal_c,
        ))
    }

    /// Runs quantized INT8 temporal lookahead inference directly on a POSIX SHM SPSC ring buffer tail.
    pub fn infer_from_shm(
        &self,
        shm_path: impl AsRef<Path>,
        window_len: usize,
        mem_limit_mb: f64,
    ) -> Result<LookaheadForecast500ms> {
        if window_len == 0 {
            return Err(HgbError::InvalidInput("window_len must be >= 1".to_string()));
        }
        if !self.model.is_initialized() {
            return Err(HgbError::InvalidState(
                "Quantized lookahead model weights are not initialized".to_string(),
            ));
        }

        let path = shm_path.as_ref();
        let safe_lim = mem_limit_mb.max(1.0);
        if let Some(ref sym) = self.symbols {
            if let Some(ishm_fn) = sym.infer_from_shm_fn {
                let c_path = CString::new(path.to_string_lossy().as_ref())
                    .map_err(|e| HgbError::InvalidInput(format!("Invalid SHM path: {}", e)))?;
                let mut spike_prob = 0.0f64;
                let mut pred_mem = 0.0f64;
                let mut pred_p99 = 0.0f64;
                let mut npu_gate = 0.0f64;
                let mut shed_mask = 0u64;
                let mut action_code = 0i32;

                let rc = unsafe {
                    ishm_fn(
                        c_path.as_ptr(),
                        window_len as i32,
                        safe_lim,
                        self.model.q_weights.as_ptr(),
                        self.model.q_weights.len() as i32,
                        self.model.scales.as_ptr(),
                        self.model.scales.len() as i32,
                        &mut spike_prob,
                        &mut pred_mem,
                        &mut pred_p99,
                        &mut npu_gate,
                        &mut shed_mask,
                        &mut action_code,
                    )
                };
                if rc < 0 {
                    return Err(HgbError::Execution(format!(
                        "hgb_mojo_lookahead_temporal_infer_from_shm('{}') returned error {}",
                        path.display(),
                        rc
                    )));
                }
                let recs = read_spsc_shm_records(path, 1, false).unwrap_or_default();
                let thermal = recs
                    .last()
                    .map(|r| TelemetryFeatureSample::from_spsc_record(r, safe_lim, None).thermal_c)
                    .unwrap_or(45.0);
                return Ok(Self::build_forecast(
                    spike_prob,
                    pred_mem,
                    pred_p99,
                    npu_gate,
                    shed_mask,
                    action_code,
                    thermal,
                    safe_lim,
                    true,
                ));
            }
        }

        let win = TelemetryRingWindow::from_shm_path(path, window_len, safe_lim)?;
        self.infer_500ms(&win)
    }

    /// Executes the Task Shedding Plan & NPU Clock Gate Decision against active registered tasks,
    /// recording the applied state transition and returning an audit receipt.
    pub fn execute_shedding_and_gate_plan(
        &mut self,
        forecast: &LookaheadForecast500ms,
        registered_tasks: &[RegisteredAgentTask],
    ) -> SheddingExecutionReceipt {
        let mut shed_task_ids = Vec::new();
        let mut retained_task_ids = Vec::new();
        for task in registered_tasks {
            match task.tier {
                Some(tier) if tier.is_shed_in(forecast.shed_task_mask) => {
                    shed_task_ids.push(task.task_id.clone());
                }
                _ => retained_task_ids.push(task.task_id.clone()),
            }
        }

        self.execution_seq += 1;
        self.active_shed_mask = forecast.shed_task_mask;
        self.current_npu_gate = forecast.npu_clock_gate.clone();

        let receipt = SheddingExecutionReceipt {
            execution_seq: self.execution_seq,
            action: forecast.action,
            shed_task_mask: forecast.shed_task_mask,
            shed_task_ids,
            retained_task_ids,
            applied_npu_gate_pct: forecast.npu_clock_gate.gate_pct,
            applied_npu_clock_scale: forecast.npu_clock_gate.active_clock_scale,
            spike_prob_500ms: forecast.spike_prob_500ms,
            is_mojo_accelerated: forecast.is_mojo_accelerated,
            reason: forecast.shedding_plan.reason.clone(),
        };
        self.execution_history.push(receipt.clone());
        receipt
    }

    #[allow(clippy::too_many_arguments)]
    fn build_forecast(
        spike_prob_500ms: f64,
        pred_mem_mb_500ms: f64,
        pred_p99_ms_500ms: f64,
        npu_clock_gate_pct: f64,
        shed_task_mask: u64,
        action_code: i32,
        current_thermal_c: f64,
        mem_limit_mb: f64,
        is_mojo_accelerated: bool,
    ) -> LookaheadForecast500ms {
        let action = LookaheadActionCode::from_code(action_code);
        let shed_tiers = SheddableTaskTier::from_bitmask(shed_task_mask);
        let retained_tiers = SheddableTaskTier::retained_from_bitmask(shed_task_mask);
        let npu_clock_gate = NpuClockGateState::from_gate_pct(npu_clock_gate_pct, current_thermal_c);
        let reason = if shed_task_mask != 0 {
            format!(
                "{}: 500ms spike_prob={:.3}, pred_mem={:.1}/{:.1}MB, pred_p99={:.1}ms -> shedding {} tiers, NPU gate={:.1}%",
                action.as_str(),
                spike_prob_500ms,
                pred_mem_mb_500ms,
                mem_limit_mb,
                pred_p99_ms_500ms,
                shed_tiers.len(),
                npu_clock_gate.gate_pct
            )
        } else {
            format!(
                "NOMINAL: 500ms spike_prob={:.3}, pred_mem={:.1}/{:.1}MB, pred_p99={:.1}ms -> full NPU clock",
                spike_prob_500ms, pred_mem_mb_500ms, mem_limit_mb, pred_p99_ms_500ms
            )
        };
        LookaheadForecast500ms {
            spike_prob_500ms,
            pred_mem_mb_500ms,
            pred_p99_ms_500ms,
            npu_clock_gate_pct: npu_clock_gate.gate_pct,
            shed_task_mask,
            action_code,
            action,
            action_label: action.as_str().to_string(),
            preemptive_shed_active: shed_task_mask != 0 || action_code > 0,
            shedding_plan: TaskSheddingPlan {
                shed_task_mask,
                shed_tiers,
                retained_tiers,
                reason,
            },
            npu_clock_gate,
            is_mojo_accelerated,
        }
    }

    // =========================================================================
    // Pure-Rust Parity Implementation (fallback when `.so` is absent)
    // =========================================================================

    #[inline]
    fn sigmoid_f64(v: f64) -> f64 {
        1.0 / (1.0 + (-v.clamp(-40.0, 40.0)).exp())
    }

    #[inline]
    fn splitmix_next(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    fn rand_sym(state: &mut u64, amp: f64) -> f64 {
        let r = Self::splitmix_next(state);
        let u = ((r >> 11) as f64) / ((1u64 << 53) as f64);
        (2.0 * u - 1.0) * amp
    }

    #[inline]
    fn quantize_act8(v: &[f64; 8]) -> ([i8; 8], f64) {
        let max_abs = v.iter().fold(0.0f64, |acc, &x| acc.max(x.abs()));
        if max_abs < 1e-12 {
            return ([0i8; 8], 0.0);
        }
        let scale = max_abs / 127.0;
        let mut q = [0i8; 8];
        for i in 0..8 {
            q[i] = (v[i] / scale).clamp(-127.0, 127.0).round() as i8;
        }
        (q, scale)
    }

    #[inline]
    fn int8_matvec8(
        q_w: &[i8],
        w_off: usize,
        scales: &[f64],
        s_off: usize,
        act_q: &[i8; 8],
        act_scale: f64,
    ) -> [f64; 8] {
        let mut out = [0.0f64; 8];
        if act_scale <= 0.0 {
            return out;
        }
        for r in 0..8 {
            let row = &q_w[w_off + r * 8..w_off + (r + 1) * 8];
            let mut dot_i32 = 0i32;
            for c in 0..8 {
                dot_i32 += (act_q[c] as i32) * (row[c] as i32);
            }
            out[r] = (dot_i32 as f64) * act_scale * scales[s_off + r];
        }
        out
    }

    #[inline]
    fn int8_matvec3(
        q_w: &[i8],
        w_off: usize,
        scales: &[f64],
        s_off: usize,
        act_q: &[i8; 8],
        act_scale: f64,
    ) -> [f64; 3] {
        let mut out = [0.0f64; 3];
        if act_scale <= 0.0 {
            return out;
        }
        for r in 0..3 {
            let row = &q_w[w_off + r * 8..w_off + (r + 1) * 8];
            let mut dot_i32 = 0i32;
            for c in 0..8 {
                dot_i32 += (act_q[c] as i32) * (row[c] as i32);
            }
            out[r] = (dot_i32 as f64) * act_scale * scales[s_off + r];
        }
        out
    }

    fn quantize_matrix_rows(
        master: &[f64],
        w_off: usize,
        rows: usize,
        q_w: &mut [i8],
        scales: &mut [f64],
        s_off: usize,
    ) -> f64 {
        let mut sq_err = 0.0f64;
        for r in 0..rows {
            let row_off = w_off + r * 8;
            let max_abs = master[row_off..row_off + 8]
                .iter()
                .fold(0.0f64, |acc, &x| acc.max(x.abs()));
            let scale = (max_abs / 127.0).max(1e-8);
            scales[s_off + r] = scale;
            for c in 0..8 {
                let w = master[row_off + c];
                let qi = (w / scale).clamp(-127.0, 127.0).round() as i8;
                q_w[row_off + c] = qi;
                let diff = w - (qi as f64) * scale;
                sq_err += diff * diff;
            }
        }
        sq_err
    }

    fn quantize_all_layers(model: &mut LookaheadQuantizedModelState) -> f64 {
        let master = &model.train_state[..LOOKAHEAD_NUM_WEIGHTS];
        let mut sq = 0.0;
        let specs = [
            (LK_OFF_WC0, 8, LK_SC_WC0),
            (LK_OFF_WC1, 8, LK_SC_WC1),
            (LK_OFF_WC2, 8, LK_SC_WC2),
            (LK_OFF_WZ, 8, LK_SC_WZ),
            (LK_OFF_UZ, 8, LK_SC_UZ),
            (LK_OFF_WR, 8, LK_SC_WR),
            (LK_OFF_UR, 8, LK_SC_UR),
            (LK_OFF_WH, 8, LK_SC_WH),
            (LK_OFF_UH, 8, LK_SC_UH),
            (LK_OFF_WOUT, 3, LK_SC_WOUT),
        ];
        for (woff, rows, soff) in specs {
            sq += Self::quantize_matrix_rows(
                master,
                woff,
                rows,
                &mut model.q_weights,
                &mut model.scales,
                soff,
            );
        }
        let rms = (sq / LOOKAHEAD_NUM_WEIGHTS as f64).sqrt();
        model.scales[LK_SC_QERR_RMS] = rms;
        rms
    }

    pub fn init_weights_fallback(model: &mut LookaheadQuantizedModelState, seed: u64) {
        model.q_weights.fill(0);
        model.scales.fill(0.0);
        model.train_state.fill(0.0);
        let mut rng = seed ^ 0x517C_C1B7_2722_0A95;

        for r in 0..8 {
            for c in 0..8 {
                let diag = if r == c { 1.0 } else { 0.0 };
                let idx = r * 8 + c;
                model.train_state[LK_OFF_WC0 + idx] = 0.55 * diag + Self::rand_sym(&mut rng, 0.10);
                model.train_state[LK_OFF_WC1 + idx] = -0.25 * diag + Self::rand_sym(&mut rng, 0.08);
                model.train_state[LK_OFF_WC2 + idx] = -0.10 * diag + Self::rand_sym(&mut rng, 0.06);
                model.train_state[LK_OFF_WZ + idx] = 0.30 * diag + Self::rand_sym(&mut rng, 0.12);
                model.train_state[LK_OFF_UZ + idx] = 0.25 * diag + Self::rand_sym(&mut rng, 0.10);
                model.train_state[LK_OFF_WR + idx] = 0.30 * diag + Self::rand_sym(&mut rng, 0.12);
                model.train_state[LK_OFF_UR + idx] = 0.25 * diag + Self::rand_sym(&mut rng, 0.10);
                model.train_state[LK_OFF_WH + idx] = 0.65 * diag + Self::rand_sym(&mut rng, 0.12);
                model.train_state[LK_OFF_UH + idx] = 0.25 * diag + Self::rand_sym(&mut rng, 0.10);
            }
        }
        for r in 0..3 {
            for c in 0..8 {
                let prior = match r {
                    0 => {
                        if c == 1 || c == 2 || c == 3 || c == 5 {
                            0.35
                        } else {
                            0.20
                        }
                    }
                    1 => {
                        if c == 1 || c == 2 {
                            0.55
                        } else {
                            0.10
                        }
                    }
                    _ => {
                        if c == 3 || c == 4 {
                            0.55
                        } else {
                            0.10
                        }
                    }
                };
                model.train_state[LK_OFF_WOUT + r * 8 + c] =
                    prior + Self::rand_sym(&mut rng, 0.08);
            }
        }
        for r in 0..8 {
            model.train_state[LK_TR_MASTER_B + r] = -0.15;
            model.train_state[LK_TR_MASTER_B + 8 + r] = -0.35;
            model.train_state[LK_TR_MASTER_B + 16 + r] = 0.20;
            model.train_state[LK_TR_MASTER_B + 24 + r] = 0.0;
        }
        model.train_state[LK_TR_MASTER_B + 32] = -1.35;
        model.train_state[LK_TR_MASTER_B + 33] = 0.28;
        model.train_state[LK_TR_MASTER_B + 34] = 0.15;

        model.scales[LK_SC_BC..LK_SC_BC + LOOKAHEAD_NUM_BIASES]
            .copy_from_slice(&model.train_state[LK_TR_MASTER_B..LK_TR_MASTER_B + LOOKAHEAD_NUM_BIASES]);
        model.train_state[LK_TR_LR] = 0.015;
        model.train_state[LK_TR_L2] = 0.0001;
        model.train_state[LK_TR_CLIP] = 2.0;
        model.train_state[LK_TR_MAGIC] = LOOKAHEAD_MAGIC;
        model.scales[LK_SC_MAGIC] = LOOKAHEAD_MAGIC;
        Self::quantize_all_layers(model);
    }

    #[allow(clippy::type_complexity)]
    fn forward_quantized_seq_fallback(
        model: &LookaheadQuantizedModelState,
        x_seq: &[[f64; 8]],
    ) -> (
        Vec<[f64; 8]>,
        Vec<[f64; 8]>,
        Vec<[f64; 8]>,
        Vec<[f64; 8]>,
        Vec<[f64; 8]>,
        Vec<[f64; 8]>,
        [f64; 3],
    ) {
        let t_count = x_seq.len();
        let mut c_seq = vec![[0.0f64; 8]; t_count];
        let mut z_seq = vec![[0.0f64; 8]; t_count];
        let mut r_seq = vec![[0.0f64; 8]; t_count];
        let mut g_seq = vec![[0.0f64; 8]; t_count];
        let mut ht_seq = vec![[0.0f64; 8]; t_count];
        let mut h_seq = vec![[0.0f64; 8]; t_count];

        let mut h_prev = [0.0f64; 8];
        for t in 0..t_count {
            let t1 = t.saturating_sub(1);
            let t2 = t.saturating_sub(2);
            let (qx0, sx0) = Self::quantize_act8(&x_seq[t]);
            let (qx1, sx1) = Self::quantize_act8(&x_seq[t1]);
            let (qx2, sx2) = Self::quantize_act8(&x_seq[t2]);

            let p0 = Self::int8_matvec8(&model.q_weights, LK_OFF_WC0, &model.scales, LK_SC_WC0, &qx0, sx0);
            let p1 = Self::int8_matvec8(&model.q_weights, LK_OFF_WC1, &model.scales, LK_SC_WC1, &qx1, sx1);
            let p2 = Self::int8_matvec8(&model.q_weights, LK_OFF_WC2, &model.scales, LK_SC_WC2, &qx2, sx2);

            let mut c_t = [0.0f64; 8];
            for i in 0..8 {
                c_t[i] = (p0[i] + p1[i] + p2[i] + model.scales[LK_SC_BC + i])
                    .clamp(-20.0, 20.0)
                    .tanh();
            }

            let (qc, sc) = Self::quantize_act8(&c_t);
            let (qh, sh) = Self::quantize_act8(&h_prev);

            let wz = Self::int8_matvec8(&model.q_weights, LK_OFF_WZ, &model.scales, LK_SC_WZ, &qc, sc);
            let uz = Self::int8_matvec8(&model.q_weights, LK_OFF_UZ, &model.scales, LK_SC_UZ, &qh, sh);
            let wr = Self::int8_matvec8(&model.q_weights, LK_OFF_WR, &model.scales, LK_SC_WR, &qc, sc);
            let ur = Self::int8_matvec8(&model.q_weights, LK_OFF_UR, &model.scales, LK_SC_UR, &qh, sh);

            let mut z_t = [0.0f64; 8];
            let mut r_t = [0.0f64; 8];
            let mut g_t = [0.0f64; 8];
            for i in 0..8 {
                z_t[i] = Self::sigmoid_f64(wz[i] + uz[i] + model.scales[LK_SC_BZ + i]);
                r_t[i] = Self::sigmoid_f64(wr[i] + ur[i] + model.scales[LK_SC_BR + i]);
                g_t[i] = r_t[i] * h_prev[i];
            }

            let (qg, sg) = Self::quantize_act8(&g_t);
            let wh = Self::int8_matvec8(&model.q_weights, LK_OFF_WH, &model.scales, LK_SC_WH, &qc, sc);
            let uh = Self::int8_matvec8(&model.q_weights, LK_OFF_UH, &model.scales, LK_SC_UH, &qg, sg);
            let mut ht_t = [0.0f64; 8];
            let mut h_t = [0.0f64; 8];
            for i in 0..8 {
                ht_t[i] = (wh[i] + uh[i] + model.scales[LK_SC_BH + i])
                    .clamp(-20.0, 20.0)
                    .tanh();
                h_t[i] = (1.0 - z_t[i]) * h_prev[i] + z_t[i] * ht_t[i];
            }

            c_seq[t] = c_t;
            z_seq[t] = z_t;
            r_seq[t] = r_t;
            g_seq[t] = g_t;
            ht_seq[t] = ht_t;
            h_seq[t] = h_t;
            h_prev = h_t;
        }

        let (qh_last, sh_last) = Self::quantize_act8(&h_prev);
        let head = Self::int8_matvec3(
            &model.q_weights,
            LK_OFF_WOUT,
            &model.scales,
            LK_SC_WOUT,
            &qh_last,
            sh_last,
        );
        let raw_out = [
            head[0] + model.scales[LK_SC_BOUT],
            head[1] + model.scales[LK_SC_BOUT + 1],
            head[2] + model.scales[LK_SC_BOUT + 2],
        ];
        (c_seq, z_seq, r_seq, g_seq, ht_seq, h_seq, raw_out)
    }

    fn dequant_mat_t_vec(
        model: &LookaheadQuantizedModelState,
        w_off: usize,
        s_off: usize,
        rows: usize,
        d_out: &[f64],
    ) -> [f64; 8] {
        let mut acc = [0.0f64; 8];
        for r in 0..rows {
            let sc = model.scales[s_off + r];
            let row = &model.q_weights[w_off + r * 8..w_off + (r + 1) * 8];
            for c in 0..8 {
                acc[c] += (row[c] as f64) * sc * d_out[r];
            }
        }
        acc
    }

    #[allow(clippy::too_many_arguments)]
    pub fn train_step_fallback(
        model: &mut LookaheadQuantizedModelState,
        flat_features: &[f64],
        timesteps: usize,
        target_spike_500ms: f64,
        target_mem_mb_500ms: f64,
        target_p99_ms_500ms: f64,
        mem_limit_mb: f64,
        learning_rate: f64,
    ) -> LookaheadTrainMetrics {
        let t_count = timesteps.min(LOOKAHEAD_MAX_SEQ);
        let start_t = timesteps - t_count;
        let lo = [0.0, 0.0, -2.0, 0.0, 0.0, -0.5, 0.0, 0.0];
        let hi = [1.5, 1.5, 4.0, 5.0, 4.0, 2.0, 4.0, 2.0];
        let mut x_seq = vec![[0.0f64; 8]; t_count];
        for t in 0..t_count {
            let base = (start_t + t) * LOOKAHEAD_FEATURE_DIM;
            for c in 0..8 {
                x_seq[t][c] = flat_features[base + c].clamp(lo[c], hi[c]);
            }
        }

        let (c_seq, z_seq, r_seq, g_seq, ht_seq, h_seq, raw_out) =
            Self::forward_quantized_seq_fallback(model, &x_seq);

        let safe_lim = mem_limit_mb.max(1.0);
        let y_spike = target_spike_500ms.clamp(0.0, 1.0);
        let y_mem = (target_mem_mb_500ms / safe_lim).clamp(0.0, 2.0);
        let y_p99 = (target_p99_ms_500ms / 200.0).clamp(0.0, 5.0);

        let p_spike = Self::sigmoid_f64(raw_out[0]);
        let e_spike = p_spike - y_spike;
        let e_mem = raw_out[1] - y_mem;
        let e_p99 = raw_out[2] - y_p99;
        let pre_mse = (e_spike * e_spike + e_mem * e_mem + e_p99 * e_p99) / 3.0;

        let mut grads = [0.0f64; LOOKAHEAD_NUM_PARAMS];
        let d_out = [e_spike, e_mem, e_p99];
        let last_t = t_count - 1;
        for r in 0..3 {
            let off = LK_OFF_WOUT + r * 8;
            for c in 0..8 {
                grads[off + c] = h_seq[last_t][c] * d_out[r];
            }
            grads[LK_TR_MASTER_B + 32 + r] = d_out[r];
        }

        let mut dh_next = Self::dequant_mat_t_vec(model, LK_OFF_WOUT, LK_SC_WOUT, 3, &d_out);
        for t in (0..=last_t).rev() {
            let h_prev = if t > 0 { h_seq[t - 1] } else { [0.0; 8] };
            let dh = dh_next;
            let mut dz_raw = [0.0f64; 8];
            let mut dht_raw = [0.0f64; 8];
            for i in 0..8 {
                dz_raw[i] = dh[i] * (ht_seq[t][i] - h_prev[i]) * z_seq[t][i] * (1.0 - z_seq[t][i]);
                dht_raw[i] = dh[i] * z_seq[t][i] * (1.0 - ht_seq[t][i] * ht_seq[t][i]);
            }
            let dg = Self::dequant_mat_t_vec(model, LK_OFF_UH, LK_SC_UH, 8, &dht_raw);
            let mut dr_raw = [0.0f64; 8];
            for i in 0..8 {
                dr_raw[i] = dg[i] * h_prev[i] * r_seq[t][i] * (1.0 - r_seq[t][i]);
            }
            let uz_t = Self::dequant_mat_t_vec(model, LK_OFF_UZ, LK_SC_UZ, 8, &dz_raw);
            let ur_t = Self::dequant_mat_t_vec(model, LK_OFF_UR, LK_SC_UR, 8, &dr_raw);
            for i in 0..8 {
                dh_next[i] = dh[i] * (1.0 - z_seq[t][i]) + uz_t[i] + ur_t[i] + dg[i] * r_seq[t][i];
            }

            for r in 0..8 {
                for c in 0..8 {
                    grads[LK_OFF_WZ + r * 8 + c] += dz_raw[r] * c_seq[t][c];
                    grads[LK_OFF_UZ + r * 8 + c] += dz_raw[r] * h_prev[c];
                    grads[LK_OFF_WR + r * 8 + c] += dr_raw[r] * c_seq[t][c];
                    grads[LK_OFF_UR + r * 8 + c] += dr_raw[r] * h_prev[c];
                    grads[LK_OFF_WH + r * 8 + c] += dht_raw[r] * c_seq[t][c];
                    grads[LK_OFF_UH + r * 8 + c] += dht_raw[r] * g_seq[t][c];
                }
                grads[LK_TR_MASTER_B + 8 + r] += dz_raw[r];
                grads[LK_TR_MASTER_B + 16 + r] += dr_raw[r];
                grads[LK_TR_MASTER_B + 24 + r] += dht_raw[r];
            }

            let wz_t = Self::dequant_mat_t_vec(model, LK_OFF_WZ, LK_SC_WZ, 8, &dz_raw);
            let wr_t = Self::dequant_mat_t_vec(model, LK_OFF_WR, LK_SC_WR, 8, &dr_raw);
            let wh_t = Self::dequant_mat_t_vec(model, LK_OFF_WH, LK_SC_WH, 8, &dht_raw);
            let mut dc_raw = [0.0f64; 8];
            for i in 0..8 {
                dc_raw[i] = (wz_t[i] + wr_t[i] + wh_t[i]) * (1.0 - c_seq[t][i] * c_seq[t][i]);
            }
            let t1 = t.saturating_sub(1);
            let t2 = t.saturating_sub(2);
            for r in 0..8 {
                for c in 0..8 {
                    grads[LK_OFF_WC0 + r * 8 + c] += dc_raw[r] * x_seq[t][c];
                    grads[LK_OFF_WC1 + r * 8 + c] += dc_raw[r] * x_seq[t1][c];
                    grads[LK_OFF_WC2 + r * 8 + c] += dc_raw[r] * x_seq[t2][c];
                }
                grads[LK_TR_MASTER_B + r] += dc_raw[r];
            }
        }

        let l2 = model.train_state[LK_TR_L2].max(0.0);
        let mut sq_norm = 0.0f64;
        for i in 0..LOOKAHEAD_NUM_WEIGHTS {
            grads[i] += l2 * model.train_state[LK_TR_MASTER_W + i];
            sq_norm += grads[i] * grads[i];
        }
        for i in LOOKAHEAD_NUM_WEIGHTS..LOOKAHEAD_NUM_PARAMS {
            sq_norm += grads[i] * grads[i];
        }
        let grad_norm = sq_norm.sqrt();
        let max_clip = if model.train_state[LK_TR_CLIP] > 1e-6 {
            model.train_state[LK_TR_CLIP]
        } else {
            2.0
        };
        let clip_scale = (max_clip / grad_norm.max(1e-12)).min(1.0);
        let lr = if learning_rate > 0.0 {
            learning_rate
        } else {
            0.015
        };
        let step_t = model.train_state[LK_TR_ADAM_T] + 1.0;
        model.train_state[LK_TR_ADAM_T] = step_t;
        let beta1 = 0.9f64;
        let beta2 = 0.999f64;
        let b1_corr = (1.0 - beta1.powf(step_t)).max(1e-6);
        let b2_corr = (1.0 - beta2.powf(step_t)).max(1e-6);

        for i in 0..LOOKAHEAD_NUM_PARAMS {
            let g = grads[i] * clip_scale;
            let m = beta1 * model.train_state[LK_TR_ADAM_M + i] + (1.0 - beta1) * g;
            let v = beta2 * model.train_state[LK_TR_ADAM_V + i] + (1.0 - beta2) * g * g;
            model.train_state[LK_TR_ADAM_M + i] = m;
            model.train_state[LK_TR_ADAM_V + i] = v;
            let updated = model.train_state[LK_TR_MASTER_W + i]
                - lr * (m / b1_corr) / ((v / b2_corr).sqrt() + 1e-8);
            model.train_state[LK_TR_MASTER_W + i] = updated.clamp(-6.0, 6.0);
        }
        for b in 0..LOOKAHEAD_NUM_BIASES {
            model.scales[LK_SC_BC + b] = model.train_state[LK_TR_MASTER_B + b];
        }
        let qerr_rms = Self::quantize_all_layers(model);

        let (_, _, _, _, _, _, post_raw) = Self::forward_quantized_seq_fallback(model, &x_seq);
        let post_spike = Self::sigmoid_f64(post_raw[0]);
        let post_mem = post_raw[1];
        let post_p99 = post_raw[2];
        let post_mse = ((post_spike - y_spike).powi(2)
            + (post_mem - y_mem).powi(2)
            + (post_p99 - y_p99).powi(2))
            / 3.0;

        let prev_upd = model.scales[LK_SC_UPDATES];
        let ema_mse = if prev_upd > 0.0 {
            0.85 * model.scales[LK_SC_EMA_MSE] + 0.15 * post_mse
        } else {
            post_mse
        };
        model.scales[LK_SC_UPDATES] = prev_upd + 1.0;
        model.scales[LK_SC_EMA_MSE] = ema_mse;
        model.scales[LK_SC_LAST_MSE] = post_mse;
        model.train_state[LK_TR_EMA_MSE] = ema_mse;
        model.train_state[LK_TR_LAST_MSE] = post_mse;

        LookaheadTrainMetrics {
            mse_before: pre_mse,
            mse_after: post_mse,
            pred_spike_prob: post_spike,
            pred_mem_mb: post_mem.clamp(0.0, 2.0) * safe_lim,
            pred_p99_ms: post_p99.clamp(0.01, 6.0) * 200.0,
            grad_norm,
            quant_error_rms: qerr_rms,
            is_mojo_accelerated: false,
        }
    }

    pub fn infer_500ms_fallback(
        model: &LookaheadQuantizedModelState,
        flat_features: &[f64],
        timesteps: usize,
        current_mem_mb: f64,
        mem_limit_mb: f64,
        current_thermal_c: f64,
    ) -> LookaheadForecast500ms {
        let t_count = timesteps.min(LOOKAHEAD_MAX_SEQ);
        let start_t = timesteps - t_count;
        let lo = [0.0, 0.0, -2.0, 0.0, 0.0, -0.5, 0.0, 0.0];
        let hi = [1.5, 1.5, 4.0, 5.0, 4.0, 2.0, 4.0, 2.0];
        let mut x_seq = vec![[0.0f64; 8]; t_count];
        for t in 0..t_count {
            let base = (start_t + t) * LOOKAHEAD_FEATURE_DIM;
            for c in 0..8 {
                x_seq[t][c] = flat_features[base + c].clamp(lo[c], hi[c]);
            }
        }
        let (_, _, _, _, _, _, raw_out) = Self::forward_quantized_seq_fallback(model, &x_seq);
        let safe_lim = mem_limit_mb.max(1.0);
        let spike_prob = Self::sigmoid_f64(raw_out[0]);
        let pred_mem_mb = raw_out[1].clamp(0.0, 2.0) * safe_lim;
        let pred_p99_ms = raw_out[2].clamp(0.01, 6.0) * 200.0;

        let eff_mem_ratio = (pred_mem_mb / safe_lim).max(current_mem_mb / safe_lim);
        let (action_code, shed_mask, npu_gate_pct) = if spike_prob >= 0.80
            || eff_mem_ratio >= 0.88
            || pred_p99_ms >= 220.0
            || current_thermal_c >= 82.0
        {
            let mask = SheddableTaskTier::SpeculativeIndexing.bit()
                | SheddableTaskTier::DocHarvest.bit()
                | SheddableTaskTier::BackgroundDream.bit()
                | SheddableTaskTier::VerboseTelemetryTracing.bit()
                | SheddableTaskTier::PrefetchWarmup.bit()
                | SheddableTaskTier::LowPriorityCompaction.bit();
            let sev = spike_prob
                .max(eff_mem_ratio)
                .max(current_thermal_c / 90.0);
            (3, mask, (70.0 + 25.0 * sev).clamp(70.0, 95.0))
        } else if spike_prob >= 0.55
            || eff_mem_ratio >= 0.78
            || pred_p99_ms >= 170.0
            || current_thermal_c >= 76.0
        {
            let mask = SheddableTaskTier::SpeculativeIndexing.bit()
                | SheddableTaskTier::DocHarvest.bit()
                | SheddableTaskTier::BackgroundDream.bit()
                | SheddableTaskTier::VerboseTelemetryTracing.bit();
            let sev = spike_prob
                .max(eff_mem_ratio)
                .max(pred_p99_ms / 240.0);
            (2, mask, (40.0 + 40.0 * sev).clamp(40.0, 75.0))
        } else if spike_prob >= 0.35
            || eff_mem_ratio >= 0.70
            || pred_p99_ms >= 130.0
            || current_thermal_c >= 72.0
        {
            let mask = SheddableTaskTier::SpeculativeIndexing.bit()
                | SheddableTaskTier::DocHarvest.bit();
            (1, mask, (15.0 + 35.0 * spike_prob).clamp(15.0, 40.0))
        } else {
            (0, 0u64, 0.0)
        };

        Self::build_forecast(
            spike_prob,
            pred_mem_mb,
            pred_p99_ms,
            npu_gate_pct,
            shed_mask,
            action_code,
            current_thermal_c,
            safe_lim,
            false,
        )
    }
}

pub fn global_lookahead_governor() -> &'static OnceLock<LookaheadNeuralGovernor> {
    static INSTANCE: OnceLock<LookaheadNeuralGovernor> = OnceLock::new();
    &INSTANCE
}
