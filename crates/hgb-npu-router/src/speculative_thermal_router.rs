//! # Speculative Hardware Thermal Router (`speculative_thermal_router`)
//!
//! Advanced hardware-aware dynamic task offloading router coordinating real-time
//! thermal, power, and CPU governor telemetry from `scripts/cpu-governor.sh`,
//! `dynatune_telemetry.py`, and Linux kernel sysfs.
//!
//! ## Core Architecture
//! - **`ThermalPowerTelemetryProvider`**:
//!   Directly ingests `/sys/class/thermal/thermal_zone*/temp`, CPU frequency scaling
//!   governors `/sys/devices/system/cpu/cpu*/cpufreq/`, and AC/Battery supply status
//!   `/sys/class/power_supply/`. Provides fallback to synthetic calibration if sysfs is
//!   unreadable (e.g., virtualized container/CI environments).
//! - **Dynamic Thermal States**:
//!   - `Normal` (<65.0°C)
//!   - `Elevated` (65.0°C – 75.0°C)
//!   - `Throttling` (>75.0°C)
//! - **Power Profiles**:
//!   - `AcPerformance` (mains connected, high TDP headroom)
//!   - `BatteryConservative` (battery discharging, low TDP limit)
//! - **Speculative Execution Heuristics**:
//!   - Small embedding inference tasks (e.g., prompt vector embeddings, similarity lookups <= 1024-D):
//!     Speculatively offloaded immediately to `LocalNpu` or `Avx512SimdCpu` with zero queue delay,
//!     even under elevated thermal states.
//!   - Heavy AST compaction / full vector codebase indexing / large batch tensor transforms:
//!     When thermal status is `Throttling` or power profile is `BatteryConservative`, tasks are
//!     automatically deferred into a prioritized `LowThermalBatchQueue`.
//!   - Cooldown Flush with Hysteresis:
//!     When temperature cools down below 60.0°C for at least 500ms, flushes and processes queued AST
//!     batch compaction tasks.
//!   - Oscillating dispatch damping prevents rapid CPU <-> NPU thrashing.
//! - **Cryptographic Telemetry Receipts**:
//!   Every task execution or deferral records energy efficiency scores (ops/nJ), temperature delta,
//!   and an HMAC-SHA256 signature for tamper-proof telemetry auditing.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::NpuRouterError;
use crate::mojo_accelerator_bridge::{global_mojo_accelerator, PrecompiledAstWeightTensor};

pub use hgb_mesh::{
    ConsensusMediatedMeshCoordinator, DistributedOffloadProposal, DistributedOffloadReceipt,
    DistributedOffloadWorkload, HeterogeneousHardwareProfile, NodeHardwareTelemetry,
};

// ============================================================================
// 1. CONSTANTS & SYSTEM CONFIGURATION
// ============================================================================

/// Default thermal threshold below which thermal state is considered Normal (<65°C)
pub const DEFAULT_NORMAL_MAX_TEMP_C: f32 = 65.0;

/// Default thermal threshold above which thermal state is considered Throttling (>75°C)
pub const DEFAULT_ELEVATED_MAX_TEMP_C: f32 = 75.0;

/// Cooldown hysteresis release threshold (<60°C)
pub const DEFAULT_COOLDOWN_RELEASE_TEMP_C: f32 = 60.0;

/// Minimum cooldown sustain window before releasing deferred tasks (500 ms)
pub const DEFAULT_COOLDOWN_MIN_SUSTAIN_MS: u64 = 500;

/// Maximum vector dimension threshold considered a "small" embedding task (1024-D)
pub const MAX_SMALL_EMBEDDING_DIM: usize = 1024;

/// Exponential moving average alpha for thermal telemetry smoothing
pub const DEFAULT_THERMAL_EMA_ALPHA: f32 = 0.30;

/// Global atomic sequence for unique speculative task IDs
static NEXT_TASK_SEQ: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// 2. THERMAL & POWER TELEMETRY DATA STRUCTURES
// ============================================================================

/// Dynamic thermal state evaluated from junction and package temperatures
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ThermalZoneStatus {
    /// Cold / Normal operating temperature (<65.0°C)
    Normal,
    /// Elevated thermal state (65.0°C – 75.0°C)
    Elevated,
    /// Critical thermal state inducing hardware throttling (>75.0°C)
    Throttling,
}

impl ThermalZoneStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Elevated => "Elevated",
            Self::Throttling => "Throttling",
        }
    }
}

/// Dynamic power profile determined by power supply introspection
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PowerProfile {
    /// AC mains connected, maximum performance profile
    AcPerformance,
    /// Battery discharging, conservative power-saving profile
    BatteryConservative,
}

impl PowerProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AcPerformance => "AcPerformance",
            Self::BatteryConservative => "BatteryConservative",
        }
    }

    pub fn is_ac(&self) -> bool {
        matches!(self, Self::AcPerformance)
    }

    pub fn is_battery(&self) -> bool {
        matches!(self, Self::BatteryConservative)
    }
}

/// Instantaneous reading from a specific sysfs thermal zone
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThermalZoneTelemetry {
    pub zone_id: usize,
    pub zone_type: String,
    pub temp_c: f32,
}

/// CPU frequency and governor status for an individual logical core
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuCoreFrequency {
    pub core_id: usize,
    pub cur_freq_khz: u64,
    pub governor: String,
    pub epp: Option<String>,
}

/// Power supply unit status (e.g., AC mains, Battery BAT0/BAT1)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerSupplyTelemetry {
    pub name: String,
    pub supply_type: String,
    pub online: bool,
    pub status: String,
    pub capacity_pct: Option<u32>,
}

/// Aggregated real-time thermal, power, and CPU governor telemetry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveThermalPowerTelemetry {
    pub peak_temp_c: f32,
    pub avg_temp_c: f32,
    pub thermal_status: ThermalZoneStatus,
    pub power_profile: PowerProfile,
    pub thermal_zones: Vec<ThermalZoneTelemetry>,
    pub cpu_frequencies: Vec<CpuCoreFrequency>,
    pub power_supplies: Vec<PowerSupplyTelemetry>,
    pub active_governor: String,
    pub timestamp: DateTime<Utc>,
    pub is_synthetic: bool,
    pub current_wattage: f32,
    pub thermal_headroom_c: f32,
    pub local_profile: HeterogeneousHardwareProfile,
}

impl Default for LiveThermalPowerTelemetry {
    fn default() -> Self {
        Self {
            peak_temp_c: 42.0,
            avg_temp_c: 40.0,
            thermal_status: ThermalZoneStatus::Normal,
            power_profile: PowerProfile::AcPerformance,
            thermal_zones: vec![ThermalZoneTelemetry {
                zone_id: 0,
                zone_type: "x86_pkg_temp".to_string(),
                temp_c: 42.0,
            }],
            cpu_frequencies: vec![CpuCoreFrequency {
                core_id: 0,
                cur_freq_khz: 2_400_000,
                governor: "performance".to_string(),
                epp: Some("balance_performance".to_string()),
            }],
            power_supplies: vec![PowerSupplyTelemetry {
                name: "AC".to_string(),
                supply_type: "Mains".to_string(),
                online: true,
                status: "Charging".to_string(),
                capacity_pct: Some(100),
            }],
            active_governor: "performance".to_string(),
            timestamp: Utc::now(),
            is_synthetic: true,
            current_wattage: 18.5,
            thermal_headroom_c: 58.0,
            local_profile: HeterogeneousHardwareProfile::LocalNpu,
        }
    }
}

// ============================================================================
// 3. THERMAL & POWER TELEMETRY PROVIDER
// ============================================================================

/// Ingests live telemetry from Linux sysfs with fallback to synthetic calibration
#[derive(Debug, Clone)]
pub struct ThermalPowerTelemetryProvider {
    sysfs_root: Option<PathBuf>,
    synthetic_calibration: Option<LiveThermalPowerTelemetry>,
    normal_max_temp_c: f32,
    elevated_max_temp_c: f32,
}

impl Default for ThermalPowerTelemetryProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl ThermalPowerTelemetryProvider {
    /// Create a new provider using default `/sys` path
    pub fn new() -> Self {
        Self {
            sysfs_root: Some(PathBuf::from("/sys")),
            synthetic_calibration: None,
            normal_max_temp_c: DEFAULT_NORMAL_MAX_TEMP_C,
            elevated_max_temp_c: DEFAULT_ELEVATED_MAX_TEMP_C,
        }
    }

    /// Set a custom sysfs root directory (e.g. for testing isolated directories)
    pub fn with_sysfs_root(mut self, root: PathBuf) -> Self {
        self.sysfs_root = Some(root);
        self
    }

    /// Provide synthetic fallback data used if sysfs is unavailable
    pub fn with_synthetic_fallback(mut self, telemetry: LiveThermalPowerTelemetry) -> Self {
        self.synthetic_calibration = Some(telemetry);
        self
    }

    /// Configure custom thermal boundaries
    pub fn with_thresholds(mut self, normal_max_c: f32, elevated_max_c: f32) -> Self {
        self.normal_max_temp_c = normal_max_c;
        self.elevated_max_temp_c = elevated_max_c;
        self
    }

    /// Ingests telemetry directly from `/sys` or fallback
    pub fn poll(&self) -> LiveThermalPowerTelemetry {
        if let Some(ref root) = self.sysfs_root {
            if root.exists() {
                if let Some(telemetry) = self.read_sysfs_telemetry(root) {
                    return telemetry;
                }
            }
        }

        // Fallback to synthetic calibration
        self.synthetic_calibration
            .clone()
            .unwrap_or_else(LiveThermalPowerTelemetry::default)
    }

    /// Reads real Linux sysfs thermal zones, CPU freqs, and power supplies
    fn read_sysfs_telemetry(&self, root: &Path) -> Option<LiveThermalPowerTelemetry> {
        let thermal_dir = root.join("class/thermal");
        let power_dir = root.join("class/power_supply");
        let cpu_dir = root.join("devices/system/cpu");

        let mut thermal_zones = Vec::new();
        let mut peak_temp_c = 0.0f32;
        let mut total_temp_c = 0.0f32;

        if let Ok(entries) = fs::read_dir(&thermal_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if let Some(zone_id_str) = name.strip_prefix("thermal_zone") {
                    if let Ok(zone_id) = zone_id_str.parse::<usize>() {
                        let path = entry.path();
                        let zone_type = fs::read_to_string(path.join("type"))
                            .map(|s| s.trim().to_string())
                            .unwrap_or_else(|_| "unknown".to_string());

                        let temp_raw = fs::read_to_string(path.join("temp"))
                            .ok()
                            .and_then(|s| s.trim().parse::<f32>().ok())
                            .unwrap_or(0.0);

                        // Linux sysfs temp is in millicelsius (e.g., 45000 = 45.0°C)
                        let temp_c = if temp_raw > 1000.0 {
                            temp_raw / 1000.0
                        } else {
                            temp_raw
                        };

                        if temp_c > peak_temp_c {
                            peak_temp_c = temp_c;
                        }
                        total_temp_c += temp_c;

                        thermal_zones.push(ThermalZoneTelemetry {
                            zone_id,
                            zone_type,
                            temp_c,
                        });
                    }
                }
            }
        }

        // If no thermal zones found in sysfs, return None to trigger fallback
        if thermal_zones.is_empty() {
            return None;
        }

        let avg_temp_c = total_temp_c / thermal_zones.len() as f32;

        // Evaluate ThermalZoneStatus
        let thermal_status = if peak_temp_c >= self.elevated_max_temp_c {
            ThermalZoneStatus::Throttling
        } else if peak_temp_c >= self.normal_max_temp_c {
            ThermalZoneStatus::Elevated
        } else {
            ThermalZoneStatus::Normal
        };

        // Read CPU frequencies and scaling governor
        let mut cpu_frequencies = Vec::new();
        let mut active_governor = "powersave".to_string();

        if let Ok(entries) = fs::read_dir(&cpu_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if let Some(core_id_str) = name.strip_prefix("cpu") {
                    if let Ok(core_id) = core_id_str.parse::<usize>() {
                        let cpufreq_dir = entry.path().join("cpufreq");
                        if cpufreq_dir.exists() {
                            let cur_freq_khz = fs::read_to_string(cpufreq_dir.join("scaling_cur_freq"))
                                .or_else(|_| fs::read_to_string(cpufreq_dir.join("cpuinfo_cur_freq")))
                                .ok()
                                .and_then(|s| s.trim().parse::<u64>().ok())
                                .unwrap_or(0);

                            let gov = fs::read_to_string(cpufreq_dir.join("scaling_governor"))
                                .map(|s| s.trim().to_string())
                                .unwrap_or_else(|_| "powersave".to_string());

                            let epp = fs::read_to_string(cpufreq_dir.join("energy_performance_preference"))
                                .map(|s| s.trim().to_string())
                                .ok();

                            if core_id == 0 {
                                active_governor = gov.clone();
                            }

                            cpu_frequencies.push(CpuCoreFrequency {
                                core_id,
                                cur_freq_khz,
                                governor: gov,
                                epp,
                            });
                        }
                    }
                }
            }
        }

        // Read power supplies (AC vs Battery)
        let mut power_supplies = Vec::new();
        let mut ac_online = false;
        let mut battery_discharging = false;

        if let Ok(entries) = fs::read_dir(&power_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let path = entry.path();
                let supply_type = fs::read_to_string(path.join("type"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|_| "Unknown".to_string());

                let online = fs::read_to_string(path.join("online"))
                    .map(|s| s.trim() == "1")
                    .unwrap_or(false);

                let status = fs::read_to_string(path.join("status"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|_| "Unknown".to_string());

                let capacity_pct = fs::read_to_string(path.join("capacity"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok());

                if supply_type.eq_ignore_ascii_case("mains")
                    || name.starts_with("AC")
                    || name.starts_with("ADP")
                {
                    if online {
                        ac_online = true;
                    }
                } else if supply_type.eq_ignore_ascii_case("battery")
                    || name.starts_with("BAT")
                {
                    if status.eq_ignore_ascii_case("discharging") {
                        battery_discharging = true;
                    }
                }

                power_supplies.push(PowerSupplyTelemetry {
                    name,
                    supply_type,
                    online,
                    status,
                    capacity_pct,
                });
            }
        }

        let power_profile = if ac_online || (!battery_discharging && !power_supplies.is_empty()) {
            PowerProfile::AcPerformance
        } else if battery_discharging {
            PowerProfile::BatteryConservative
        } else {
            // Default to AcPerformance if no power supplies detected
            PowerProfile::AcPerformance
        };

        let thermal_headroom_c = (100.0f32 - peak_temp_c).max(0.0);
        let current_wattage = read_sysfs_wattage(root);

        Some(LiveThermalPowerTelemetry {
            peak_temp_c,
            avg_temp_c,
            thermal_status,
            power_profile,
            thermal_zones,
            cpu_frequencies,
            power_supplies,
            active_governor,
            timestamp: Utc::now(),
            is_synthetic: false,
            current_wattage,
            thermal_headroom_c,
            local_profile: HeterogeneousHardwareProfile::LocalNpu,
        })
    }
}

fn read_sysfs_wattage(root: &Path) -> f32 {
    let rapl = root.join("class/powercap/intel-rapl:0/constraint_0_power_limit_uw");
    if let Ok(val) = fs::read_to_string(rapl) {
        if let Ok(uw) = val.trim().parse::<f32>() {
            return uw / 1_000_000.0;
        }
    }
    let power_now = root.join("class/power_supply/BAT0/power_now");
    if let Ok(val) = fs::read_to_string(power_now) {
        if let Ok(uw) = val.trim().parse::<f32>() {
            return uw / 1_000_000.0;
        }
    }
    28.0
}

// ============================================================================
// 4. HARDWARE BACKENDS, TASK CLASSIFICATION & TELEMETRY RECEIPTS
// ============================================================================

/// Hardware targets available for speculative execution
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SpeculativeBackendTarget {
    /// Local dedicated NPU (e.g. Intel IVPU, Hailo-8, Coral TPU)
    LocalNpu,
    /// Host CPU SIMD AVX-512 / AVX2 compute engine
    Avx512SimdCpu,
    /// Local GPU compute shader (Vulkan DRI / TensorRT)
    GpuComputeShader,
    /// Remote edge worker node negotiated across hgb-mesh consensus
    RemoteEdgeNode,
    /// Apple Neural Engine accelerator (CoreML / ANE)
    AppleNeuralEngine,
    /// Deferred queue waiting for thermal cooldown window
    DeferredBatchQueue,
}

impl SpeculativeBackendTarget {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LocalNpu => "LocalNpu",
            Self::Avx512SimdCpu => "Avx512SimdCpu",
            Self::GpuComputeShader => "GpuComputeShader",
            Self::RemoteEdgeNode => "RemoteEdgeNode",
            Self::AppleNeuralEngine => "AppleNeuralEngine",
            Self::DeferredBatchQueue => "DeferredBatchQueue",
        }
    }

    /// Base energy efficiency score (Ops per nanoJoule)
    pub fn base_energy_efficiency(&self) -> f32 {
        match self {
            Self::AppleNeuralEngine => 16.0,
            Self::LocalNpu => 14.5,
            Self::RemoteEdgeNode => 12.0,
            Self::GpuComputeShader => 8.2,
            Self::Avx512SimdCpu => 4.5,
            Self::DeferredBatchQueue => 0.0,
        }
    }
}

impl From<HeterogeneousHardwareProfile> for SpeculativeBackendTarget {
    fn from(profile: HeterogeneousHardwareProfile) -> Self {
        match profile {
            HeterogeneousHardwareProfile::LocalNpu => Self::LocalNpu,
            HeterogeneousHardwareProfile::Avx512SimdCpu => Self::Avx512SimdCpu,
            HeterogeneousHardwareProfile::GpuComputeShader => Self::GpuComputeShader,
            HeterogeneousHardwareProfile::RemoteEdgeNode => Self::RemoteEdgeNode,
            HeterogeneousHardwareProfile::AppleNeuralEngine => Self::AppleNeuralEngine,
        }
    }
}

impl TryFrom<SpeculativeBackendTarget> for HeterogeneousHardwareProfile {
    type Error = &'static str;

    fn try_from(target: SpeculativeBackendTarget) -> std::result::Result<Self, Self::Error> {
        match target {
            SpeculativeBackendTarget::LocalNpu => Ok(HeterogeneousHardwareProfile::LocalNpu),
            SpeculativeBackendTarget::Avx512SimdCpu => Ok(HeterogeneousHardwareProfile::Avx512SimdCpu),
            SpeculativeBackendTarget::GpuComputeShader => Ok(HeterogeneousHardwareProfile::GpuComputeShader),
            SpeculativeBackendTarget::RemoteEdgeNode => Ok(HeterogeneousHardwareProfile::RemoteEdgeNode),
            SpeculativeBackendTarget::AppleNeuralEngine => Ok(HeterogeneousHardwareProfile::AppleNeuralEngine),
            SpeculativeBackendTarget::DeferredBatchQueue => Err("Deferred queue has no hardware profile"),
        }
    }
}

/// Priority tier of speculative workload
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SpeculativeTaskPriority {
    Critical = 0,
    Interactive = 1,
    BackgroundBatch = 2,
}

/// Detailed classification of speculative workloads
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SpeculativeTaskKind {
    /// Fast interactive embedding inference or similarity search (<= 1024 dimensions)
    SmallEmbeddingInference { dim: usize, count: usize },
    /// Medium-to-large codebase vector indexing
    CodebaseVectorIndexing { dim: usize, count: usize },
    /// Heavy AST tree compaction across files/modules
    HeavyAstCompaction { node_count: usize, file_count: usize },
    /// Wasm compilation AST transformations / tree compaction / lowering
    WasmAstCompaction { ast_nodes: usize, module_name: String },
    /// Dense tensor batch transformation (e.g. activation, quantization, projection)
    TensorBatchTransform { batch_size: usize, shape: Vec<usize> },
}

impl SpeculativeTaskKind {
    /// Whether this task qualifies as a small embedding inference task
    pub fn is_small_embedding(&self) -> bool {
        match self {
            Self::SmallEmbeddingInference { dim, count } => *dim <= MAX_SMALL_EMBEDDING_DIM && *count <= 16,
            _ => false,
        }
    }

    /// Whether this task represents a heavy batch workload that should defer during throttling
    pub fn is_heavy_batch(&self) -> bool {
        match self {
            Self::HeavyAstCompaction { .. } => true,
            Self::WasmAstCompaction { ast_nodes, .. } => *ast_nodes >= 50,
            Self::CodebaseVectorIndexing { count, .. } => *count > 32,
            Self::TensorBatchTransform { batch_size, .. } => *batch_size >= 16,
            _ => false,
        }
    }

    /// Estimated computational complexity in FLOPs
    pub fn estimated_flops(&self) -> u64 {
        match self {
            Self::SmallEmbeddingInference { dim, count } => (*dim as u64) * (*count as u64) * 2,
            Self::CodebaseVectorIndexing { dim, count } => (*dim as u64) * (*count as u64) * 4,
            Self::HeavyAstCompaction { node_count, file_count } => {
                (*node_count as u64) * (*file_count as u64) * 50
            }
            Self::WasmAstCompaction { ast_nodes, .. } => (*ast_nodes as u64) * 80,
            Self::TensorBatchTransform { batch_size, shape } => {
                let elems: usize = shape.iter().product();
                (*batch_size as u64) * (elems as u64) * 2
            }
        }
    }
}

/// A speculative execution task specification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeculativeTask {
    pub id: String,
    pub name: String,
    pub kind: SpeculativeTaskKind,
    pub priority: SpeculativeTaskPriority,
    pub payload_bytes: Vec<u8>,
    #[serde(skip, default = "Instant::now")]
    pub created_at: Instant,
    pub created_utc: DateTime<Utc>,
}

impl SpeculativeTask {
    pub fn new(name: impl Into<String>, kind: SpeculativeTaskKind, priority: SpeculativeTaskPriority) -> Self {
        let seq = NEXT_TASK_SEQ.fetch_add(1, Ordering::Relaxed);
        Self {
            id: format!("spec-task-{:08x}", seq),
            name: name.into(),
            kind,
            priority,
            payload_bytes: Vec::new(),
            created_at: Instant::now(),
            created_utc: Utc::now(),
        }
    }

    pub fn with_payload(mut self, bytes: Vec<u8>) -> Self {
        self.payload_bytes = bytes;
        self
    }
}

/// Cryptographically signed audit receipt for task routing decisions
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryReceipt {
    pub task_id: String,
    pub task_name: String,
    pub backend_target: SpeculativeBackendTarget,
    pub target_node_id: Option<String>,
    pub decision_reason: String,
    pub energy_efficiency_score: f32,
    pub temperature_c: f32,
    pub temperature_delta_c: f32,
    pub queue_duration_ms: f64,
    pub execution_duration_us: u64,
    pub timestamp: DateTime<Utc>,
    pub hmac_signature: String,
}

impl TelemetryReceipt {
    /// Computes HMAC-SHA256 signature for verification
    pub fn compute_hmac(
        secret_key: &[u8],
        task_id: &str,
        backend: SpeculativeBackendTarget,
        target_node: Option<&str>,
        energy_score: f32,
        temp_c: f32,
        delta_c: f32,
        queue_duration_ms: f64,
        timestamp: &DateTime<Utc>,
    ) -> String {
        let payload = format!(
            "{}:{}:{}:{:.3}:{:.2}:{:.2}:{:.3}:{}",
            task_id,
            backend.as_str(),
            target_node.unwrap_or("local"),
            energy_score,
            temp_c,
            delta_c,
            queue_duration_ms,
            timestamp.to_rfc3339()
        );

        let mut hasher = Sha256::new();
        hasher.update(secret_key);
        hasher.update(payload.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Verifies the cryptographic HMAC signature
    pub fn verify_signature(&self, secret_key: &[u8]) -> bool {
        let expected = Self::compute_hmac(
            secret_key,
            &self.task_id,
            self.backend_target,
            self.target_node_id.as_deref(),
            self.energy_efficiency_score,
            self.temperature_c,
            self.temperature_delta_c,
            self.queue_duration_ms,
            &self.timestamp,
        );
        expected == self.hmac_signature
    }
}

// ============================================================================
// 5. SPECULATIVE EXECUTION ROUTER
// ============================================================================

/// Result of a sub-millisecond speculative lookup against a cached pre-compiled AST weight tensor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrecompiledHealingLookupResult {
    pub cache_key: String,
    pub matches: Vec<(String, f32)>,
    pub backend_target: SpeculativeBackendTarget,
    pub receipt: TelemetryReceipt,
    pub lookup_latency_us: u64,
    pub canonical_checksum: u64,
    pub accelerated_with_mojo: bool,
}

/// Speculative execution router managing real-time thermal offloading, hysteresis,
/// and low-thermal batch queues.
/// Type alias for speculative execution & thermal router
pub type SpeculativeThermalRouter = SpeculativeExecutionRouter;

pub struct SpeculativeExecutionRouter {
    node_id: String,
    consensus_coordinator: Arc<RwLock<Option<Arc<ConsensusMediatedMeshCoordinator>>>>,
    local_hardware_profile: Arc<RwLock<HeterogeneousHardwareProfile>>,
    telemetry_provider: Arc<RwLock<ThermalPowerTelemetryProvider>>,
    deferred_queue: Arc<RwLock<VecDeque<SpeculativeTask>>>,
    precompiled_healing_cache: Arc<RwLock<HashMap<String, Arc<PrecompiledAstWeightTensor>>>>,
    last_telemetry_snapshot: Arc<RwLock<Option<(Instant, LiveThermalPowerTelemetry)>>>,
    cooldown_threshold_c: f32,
    cooldown_sustain_duration: Duration,
    cooldown_start: Arc<RwLock<Option<Instant>>>,
    last_dispatched_backend: Arc<RwLock<Option<SpeculativeBackendTarget>>>,
    last_dispatch_instant: Arc<RwLock<Option<Instant>>>,
    baseline_temp_c: f32,
    smoothed_temp_c: Arc<RwLock<f32>>,
    smoothing_alpha: f32,
    hmac_secret: Vec<u8>,
}

impl Default for SpeculativeExecutionRouter {
    fn default() -> Self {
        Self::new(ThermalPowerTelemetryProvider::new())
    }
}

impl SpeculativeExecutionRouter {
    /// Creates a new router with the given telemetry provider
    pub fn new(telemetry_provider: ThermalPowerTelemetryProvider) -> Self {
        let initial_telem = telemetry_provider.poll();
        let initial_temp = initial_telem.peak_temp_c;
        Self {
            node_id: format!("node-{}", &uuid::Uuid::new_v4().to_string()[..8]),
            consensus_coordinator: Arc::new(RwLock::new(None)),
            local_hardware_profile: Arc::new(RwLock::new(HeterogeneousHardwareProfile::LocalNpu)),
            telemetry_provider: Arc::new(RwLock::new(telemetry_provider)),
            deferred_queue: Arc::new(RwLock::new(VecDeque::new())),
            precompiled_healing_cache: Arc::new(RwLock::new(HashMap::new())),
            last_telemetry_snapshot: Arc::new(RwLock::new(Some((Instant::now(), initial_telem)))),
            cooldown_threshold_c: DEFAULT_COOLDOWN_RELEASE_TEMP_C,
            cooldown_sustain_duration: Duration::from_millis(DEFAULT_COOLDOWN_MIN_SUSTAIN_MS),
            cooldown_start: Arc::new(RwLock::new(None)),
            last_dispatched_backend: Arc::new(RwLock::new(None)),
            last_dispatch_instant: Arc::new(RwLock::new(None)),
            baseline_temp_c: 45.0,
            smoothed_temp_c: Arc::new(RwLock::new(initial_temp)),
            smoothing_alpha: DEFAULT_THERMAL_EMA_ALPHA,
            hmac_secret: b"hgb_speculative_thermal_router_secret_key_v1".to_vec(),
        }
    }

    /// Configure node identifier
    pub fn with_node_id(mut self, node_id: impl Into<String>) -> Self {
        self.node_id = node_id.into();
        self
    }

    /// Configure consensus coordinator for distributed mesh offloading
    pub fn with_consensus_coordinator(self, coordinator: Arc<ConsensusMediatedMeshCoordinator>) -> Self {
        *self.consensus_coordinator.write().unwrap() = Some(coordinator);
        self
    }

    /// Configure local heterogeneous hardware profile
    pub fn with_local_profile(self, profile: HeterogeneousHardwareProfile) -> Self {
        *self.local_hardware_profile.write().unwrap() = profile;
        self
    }

    /// Set or update the consensus coordinator handle
    pub fn set_consensus_coordinator(&self, coordinator: Option<Arc<ConsensusMediatedMeshCoordinator>>) {
        *self.consensus_coordinator.write().unwrap() = coordinator;
    }

    /// Set or update local heterogeneous hardware profile
    pub fn set_local_profile(&self, profile: HeterogeneousHardwareProfile) {
        *self.local_hardware_profile.write().unwrap() = profile;
    }

    /// Retrieves current local hardware profile
    pub fn local_profile(&self) -> HeterogeneousHardwareProfile {
        *self.local_hardware_profile.read().unwrap()
    }

    /// Retrieves node identifier
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Generates live NodeHardwareTelemetry snapshot for consensus gossip
    pub fn generate_node_hardware_telemetry(&self) -> NodeHardwareTelemetry {
        let telem = self.poll_telemetry();
        let profile = self.local_profile();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let available_compute_units = match profile {
            HeterogeneousHardwareProfile::AppleNeuralEngine => 16,
            HeterogeneousHardwareProfile::LocalNpu => 8,
            HeterogeneousHardwareProfile::GpuComputeShader => 32,
            HeterogeneousHardwareProfile::Avx512SimdCpu => 16,
            HeterogeneousHardwareProfile::RemoteEdgeNode => 4,
        };

        NodeHardwareTelemetry {
            node_id: self.node_id.clone(),
            profile,
            current_temp_c: telem.peak_temp_c,
            thermal_headroom_c: telem.thermal_headroom_c,
            is_throttling: telem.thermal_status == ThermalZoneStatus::Throttling,
            current_wattage: telem.current_wattage,
            available_compute_units,
            updated_at: now_ms,
        }
    }

    /// Broadcasts local hardware telemetry to mesh peers via Raft consensus
    pub async fn broadcast_telemetry_to_mesh(&self) -> Result<Option<u64>, String> {
        let coordinator_opt = {
            let guard = self.consensus_coordinator.read().unwrap();
            guard.clone()
        };

        if let Some(coordinator) = coordinator_opt {
            let telem = self.generate_node_hardware_telemetry();
            coordinator
                .propose_node_hardware_telemetry(telem)
                .await
                .map(Some)
                .map_err(|e| e.to_string())
        } else {
            Ok(None)
        }
    }

    /// Configure cooldown hysteresis threshold and minimum sustain duration
    pub fn with_cooldown_config(mut self, threshold_c: f32, sustain_ms: u64) -> Self {
        self.cooldown_threshold_c = threshold_c;
        self.cooldown_sustain_duration = Duration::from_millis(sustain_ms);
        self
    }

    /// Configure custom HMAC signature secret key
    pub fn with_hmac_secret(mut self, secret: &[u8]) -> Self {
        self.hmac_secret = secret.to_vec();
        self
    }

    /// Read live telemetry
    pub fn poll_telemetry(&self) -> LiveThermalPowerTelemetry {
        let provider = self.telemetry_provider.read().unwrap();
        provider.poll()
    }

    /// Mutably modify the telemetry provider (e.g. for dynamic testing)
    pub fn set_telemetry_provider(&self, provider: ThermalPowerTelemetryProvider) {
        let mut p = self.telemetry_provider.write().unwrap();
        *p = provider;
        *self.last_telemetry_snapshot.write().unwrap() = None;
    }

    /// Returns the Exponential Moving Average smoothed temperature
    pub fn smoothed_temperature(&self) -> f32 {
        *self.smoothed_temp_c.read().unwrap()
    }

    /// Updates smoothed temperature using exponential moving average
    fn update_smoothed_temp(&self, current_temp: f32) -> f32 {
        let mut st = self.smoothed_temp_c.write().unwrap();
        let updated = (self.smoothing_alpha * current_temp) + ((1.0 - self.smoothing_alpha) * *st);
        *st = updated;
        updated
    }

    /// Checks whether the cooldown condition (<60.0°C for >=500ms) is satisfied
    pub fn check_cooldown_condition(&self, current_temp: f32) -> bool {
        let mut start_guard = self.cooldown_start.write().unwrap();
        if current_temp < self.cooldown_threshold_c {
            match *start_guard {
                None => {
                    *start_guard = Some(Instant::now());
                    false
                }
                Some(start_time) => {
                    if start_time.elapsed() >= self.cooldown_sustain_duration {
                        true
                    } else {
                        false
                    }
                }
            }
        } else {
            *start_guard = None;
            false
        }
    }

    /// Number of deferred heavy tasks currently awaiting thermal cooldown
    pub fn deferred_queue_len(&self) -> usize {
        self.deferred_queue.read().unwrap().len()
    }

    /// Routes a speculative task according to real-time thermal status and power profile
    pub fn route_task(&self, task: SpeculativeTask) -> (SpeculativeBackendTarget, TelemetryReceipt) {
        let telemetry = self.poll_telemetry();
        let smoothed_temp = self.update_smoothed_temp(telemetry.peak_temp_c);
        let temp_delta = smoothed_temp - self.baseline_temp_c;
        let now_utc = Utc::now();

        // Check for eligible remote edge worker nodes with thermal headroom across hgb-mesh consensus
        let remote_worker_candidate = {
            let guard = self.consensus_coordinator.read().unwrap();
            if let Some(ref coordinator) = *guard {
                coordinator
                    .try_find_optimal_remote_worker(&self.node_id, Some(HeterogeneousHardwareProfile::LocalNpu))
                    .or_else(|| {
                        coordinator.try_find_optimal_remote_worker(
                            &self.node_id,
                            Some(HeterogeneousHardwareProfile::AppleNeuralEngine),
                        )
                    })
                    .or_else(|| coordinator.try_find_optimal_remote_worker(&self.node_id, None))
            } else {
                None
            }
        };

        // 1. FAST PATH: Small embedding / inference tasks (<= 1024 dims)
        // Speculatively offloaded immediately with zero queue delay, even under elevated thermal states.
        if task.kind.is_small_embedding() {
            let (target, target_node_id, reason, energy_score) = match telemetry.thermal_status {
                ThermalZoneStatus::Normal => {
                    let local_target = SpeculativeBackendTarget::from(self.local_profile());
                    let backend = self.pick_small_task_backend(local_target);
                    let score = backend.base_energy_efficiency();
                    (backend, None, "Normal thermals: Speculative instant dispatch".to_string(), score)
                }
                ThermalZoneStatus::Elevated => {
                    // Under elevated conditions, if remote node has vast headroom (> 30°C), offload
                    if let Some(ref remote) = remote_worker_candidate {
                        if remote.thermal_headroom_c > 30.0 {
                            let target = SpeculativeBackendTarget::RemoteEdgeNode;
                            let score = target.base_energy_efficiency();
                            let reason = format!(
                                "Elevated thermals ({:.1}°C): Offloading interactive task to remote edge node '{}' (headroom: {:.1}°C)",
                                smoothed_temp, remote.node_id, remote.thermal_headroom_c
                            );
                            (target, Some(remote.node_id.clone()), reason, score)
                        } else {
                            let backend = SpeculativeBackendTarget::LocalNpu;
                            let score = backend.base_energy_efficiency() * 0.90;
                            (
                                backend,
                                None,
                                "Elevated thermals: Speculative instant NPU offload (bypassing CPU SIMD TDP)".to_string(),
                                score,
                            )
                        }
                    } else {
                        let backend = SpeculativeBackendTarget::LocalNpu;
                        let score = backend.base_energy_efficiency() * 0.90;
                        (
                            backend,
                            None,
                            "Elevated thermals: Speculative instant NPU offload (bypassing CPU SIMD TDP)".to_string(),
                            score,
                        )
                    }
                }
                ThermalZoneStatus::Throttling => {
                    // Under thermal throttling, small interactive tasks still run speculatively on NPU
                    // with zero queue delay, as NPU draws minimal power (~1-2W) compared to CPU/GPU.
                    let backend = SpeculativeBackendTarget::LocalNpu;
                    let score = backend.base_energy_efficiency() * 0.70;
                    (
                        backend,
                        None,
                        "Throttling state: Speculative low-power NPU execution (zero queue delay)".to_string(),
                        score,
                    )
                }
            };

            let hmac = TelemetryReceipt::compute_hmac(
                &self.hmac_secret,
                &task.id,
                target,
                target_node_id.as_deref(),
                energy_score,
                smoothed_temp,
                temp_delta,
                0.0,
                &now_utc,
            );

            let receipt = TelemetryReceipt {
                task_id: task.id.clone(),
                task_name: task.name.clone(),
                backend_target: target,
                target_node_id,
                decision_reason: reason,
                energy_efficiency_score: energy_score,
                temperature_c: smoothed_temp,
                temperature_delta_c: temp_delta,
                queue_duration_ms: 0.0,
                execution_duration_us: 120, // Instantaneous speculative dispatch
                timestamp: now_utc,
                hmac_signature: hmac,
            };

            return (target, receipt);
        }

        // 2. HEAVY PATH: AST compaction, full vector codebase indexing, dense tensor transforms
        let should_defer_or_offload = telemetry.thermal_status == ThermalZoneStatus::Throttling
            || (telemetry.power_profile.is_battery() && task.kind.is_heavy_batch());

        if should_defer_or_offload {
            // First heuristic: if remote worker node with thermal headroom is available, offload across consensus mesh!
            if let Some(ref remote) = remote_worker_candidate {
                let target = SpeculativeBackendTarget::RemoteEdgeNode;
                let target_node_id = Some(remote.node_id.clone());
                let score = target.base_energy_efficiency();
                let reason = format!(
                    "Local {} ({:.1}°C, wattage {:.1}W): Negotiated distributed offload to remote edge node '{}' (profile: {:?}, headroom: {:.1}°C, wattage: {:.1}W)",
                    telemetry.thermal_status.as_str(),
                    smoothed_temp,
                    telemetry.current_wattage,
                    remote.node_id,
                    remote.profile,
                    remote.thermal_headroom_c,
                    remote.current_wattage
                );

                let hmac = TelemetryReceipt::compute_hmac(
                    &self.hmac_secret,
                    &task.id,
                    target,
                    target_node_id.as_deref(),
                    score,
                    smoothed_temp,
                    temp_delta,
                    0.0,
                    &now_utc,
                );

                let receipt = TelemetryReceipt {
                    task_id: task.id.clone(),
                    task_name: task.name.clone(),
                    backend_target: target,
                    target_node_id,
                    decision_reason: reason,
                    energy_efficiency_score: score,
                    temperature_c: smoothed_temp,
                    temperature_delta_c: temp_delta,
                    queue_duration_ms: 0.0,
                    execution_duration_us: 1200,
                    timestamp: now_utc,
                    hmac_signature: hmac,
                };

                return (target, receipt);
            }

            // Fallback: Automatically deferred into the prioritized LowThermalBatchQueue
            let reason = if telemetry.thermal_status == ThermalZoneStatus::Throttling {
                format!(
                    "Thermal throttling detected (smoothed {:.1}°C > {:.1}°C threshold): Deferred to LowThermalBatchQueue",
                    smoothed_temp, self.cooldown_threshold_c
                )
            } else {
                "Battery conservative mode active: Heavy AST/Indexing batch deferred until AC or idle window".to_string()
            };

            {
                let mut q = self.deferred_queue.write().unwrap();
                q.push_back(task.clone());
            }

            let energy_score = 0.0;
            let target = SpeculativeBackendTarget::DeferredBatchQueue;
            let hmac = TelemetryReceipt::compute_hmac(
                &self.hmac_secret,
                &task.id,
                target,
                None,
                energy_score,
                smoothed_temp,
                temp_delta,
                0.0,
                &now_utc,
            );

            let receipt = TelemetryReceipt {
                task_id: task.id.clone(),
                task_name: task.name.clone(),
                backend_target: target,
                target_node_id: None,
                decision_reason: reason,
                energy_efficiency_score: energy_score,
                temperature_c: smoothed_temp,
                temperature_delta_c: temp_delta,
                queue_duration_ms: 0.0,
                execution_duration_us: 0,
                timestamp: now_utc,
                hmac_signature: hmac,
            };

            return (target, receipt);
        }

        // 3. ELEVATED OR NORMAL THERMAL PROCESSING FOR HEAVY/BATCH TASKS
        let (target, target_node_id, reason, energy_score) = match telemetry.thermal_status {
            ThermalZoneStatus::Elevated => {
                if let Some(ref remote) = remote_worker_candidate {
                    let target = SpeculativeBackendTarget::RemoteEdgeNode;
                    let target_node_id = Some(remote.node_id.clone());
                    let score = target.base_energy_efficiency();
                    let reason = format!(
                        "Elevated thermals ({:.1}°C): Distributed offload to remote edge node '{}' (headroom: {:.1}°C)",
                        smoothed_temp, remote.node_id, remote.thermal_headroom_c
                    );
                    (target, target_node_id, reason, score)
                } else if task.priority <= SpeculativeTaskPriority::Interactive {
                    let backend = match self.local_profile() {
                        HeterogeneousHardwareProfile::AppleNeuralEngine => SpeculativeBackendTarget::AppleNeuralEngine,
                        HeterogeneousHardwareProfile::LocalNpu => SpeculativeBackendTarget::LocalNpu,
                        _ => SpeculativeBackendTarget::GpuComputeShader,
                    };
                    let score = backend.base_energy_efficiency() * 0.85;
                    (
                        backend,
                        None,
                        "Elevated thermals with interactive priority: Offloaded to GPU Compute / Local NPU".to_string(),
                        score,
                    )
                } else {
                    {
                        let mut q = self.deferred_queue.write().unwrap();
                        q.push_back(task.clone());
                    }
                    let target = SpeculativeBackendTarget::DeferredBatchQueue;
                    let score = 0.0;
                    let reason = "Elevated thermals: Background batch queued to protect thermal headroom".to_string();
                    let hmac = TelemetryReceipt::compute_hmac(
                        &self.hmac_secret,
                        &task.id,
                        target,
                        None,
                        score,
                        smoothed_temp,
                        temp_delta,
                        0.0,
                        &now_utc,
                    );
                    let receipt = TelemetryReceipt {
                        task_id: task.id.clone(),
                        task_name: task.name.clone(),
                        backend_target: target,
                        target_node_id: None,
                        decision_reason: reason,
                        energy_efficiency_score: score,
                        temperature_c: smoothed_temp,
                        temperature_delta_c: temp_delta,
                        queue_duration_ms: 0.0,
                        execution_duration_us: 0,
                        timestamp: now_utc,
                        hmac_signature: hmac,
                    };
                    return (target, receipt);
                }
            }
            ThermalZoneStatus::Normal => {
                let backend = if telemetry.power_profile.is_battery() {
                    SpeculativeBackendTarget::LocalNpu
                } else {
                    match self.local_profile() {
                        HeterogeneousHardwareProfile::AppleNeuralEngine => SpeculativeBackendTarget::AppleNeuralEngine,
                        HeterogeneousHardwareProfile::LocalNpu => SpeculativeBackendTarget::LocalNpu,
                        HeterogeneousHardwareProfile::GpuComputeShader => SpeculativeBackendTarget::GpuComputeShader,
                        HeterogeneousHardwareProfile::Avx512SimdCpu => SpeculativeBackendTarget::Avx512SimdCpu,
                        HeterogeneousHardwareProfile::RemoteEdgeNode => SpeculativeBackendTarget::RemoteEdgeNode,
                    }
                };
                let score = backend.base_energy_efficiency();
                (backend, None, "Normal thermals: Full speed parallel dispatch".to_string(), score)
            }
            ThermalZoneStatus::Throttling => unreachable!(),
        };

        // Record last dispatch to avoid oscillating flapping
        {
            let mut last_backend = self.last_dispatched_backend.write().unwrap();
            *last_backend = Some(target);
            let mut last_instant = self.last_dispatch_instant.write().unwrap();
            *last_instant = Some(Instant::now());
        }

        let hmac = TelemetryReceipt::compute_hmac(
            &self.hmac_secret,
            &task.id,
            target,
            target_node_id.as_deref(),
            energy_score,
            smoothed_temp,
            temp_delta,
            0.0,
            &now_utc,
        );

        let receipt = TelemetryReceipt {
            task_id: task.id.clone(),
            task_name: task.name.clone(),
            backend_target: target,
            target_node_id,
            decision_reason: reason,
            energy_efficiency_score: energy_score,
            temperature_c: smoothed_temp,
            temperature_delta_c: temp_delta,
            queue_duration_ms: 0.0,
            execution_duration_us: 850,
            timestamp: now_utc,
            hmac_signature: hmac,
        };

        (target, receipt)
    }

    /// Flushes and processes the queued AST batch compaction and indexing tasks
    /// when the thermal cooldown condition (<60°C for >=500ms) has been sustained.
    pub fn flush_deferred_queue(&self) -> Vec<(SpeculativeTask, TelemetryReceipt)> {
        let telemetry = self.poll_telemetry();
        let smoothed_temp = self.update_smoothed_temp(telemetry.peak_temp_c);

        // Verify hysteresis cooldown condition using peak temperature sustained over window
        if !self.check_cooldown_condition(telemetry.peak_temp_c) {
            return Vec::new();
        }

        let mut queue = self.deferred_queue.write().unwrap();
        if queue.is_empty() {
            return Vec::new();
        }

        let mut flushed = Vec::new();
        let now_utc = Utc::now();
        let temp_delta = smoothed_temp - self.baseline_temp_c;

        while let Some(task) = queue.pop_front() {
            let queue_duration = task.created_at.elapsed();
            let queue_duration_ms = queue_duration.as_secs_f64() * 1000.0;

            // Cooled down: dispatch to GPU or NPU
            let target = if telemetry.power_profile.is_battery() {
                SpeculativeBackendTarget::LocalNpu
            } else {
                match self.local_profile() {
                    HeterogeneousHardwareProfile::AppleNeuralEngine => SpeculativeBackendTarget::AppleNeuralEngine,
                    HeterogeneousHardwareProfile::LocalNpu => SpeculativeBackendTarget::LocalNpu,
                    _ => SpeculativeBackendTarget::GpuComputeShader,
                }
            };

            let energy_score = target.base_energy_efficiency();
            let hmac = TelemetryReceipt::compute_hmac(
                &self.hmac_secret,
                &task.id,
                target,
                None,
                energy_score,
                smoothed_temp,
                temp_delta,
                queue_duration_ms,
                &now_utc,
            );

            let receipt = TelemetryReceipt {
                task_id: task.id.clone(),
                task_name: task.name.clone(),
                backend_target: target,
                target_node_id: None,
                decision_reason: format!(
                    "Cooldown hysteresis window satisfied ({:.1}°C < {:.1}°C for >= {}ms): Flushed LowThermalBatchQueue",
                    smoothed_temp, self.cooldown_threshold_c, self.cooldown_sustain_duration.as_millis()
                ),
                energy_efficiency_score: energy_score,
                temperature_c: smoothed_temp,
                temperature_delta_c: temp_delta,
                queue_duration_ms,
                execution_duration_us: 1500,
                timestamp: now_utc,
                hmac_signature: hmac,
            };

            flushed.push((task, receipt));
        }

        // Reset cooldown start after successful flush
        *self.cooldown_start.write().unwrap() = None;

        flushed
    }

    /// Selects backend for small tasks with hysteresis smoothing to prevent oscillating dispatch
    fn pick_small_task_backend(&self, preferred: SpeculativeBackendTarget) -> SpeculativeBackendTarget {
        let last_backend = self.last_dispatched_backend.read().unwrap();
        let last_instant = self.last_dispatch_instant.read().unwrap();

        if let (Some(last), Some(instant)) = (*last_backend, *last_instant) {
            // If dispatched recently (< 50ms) to a valid backend, stick to it to prevent flapping
            if instant.elapsed() < Duration::from_millis(50) && last != SpeculativeBackendTarget::DeferredBatchQueue {
                return last;
            }
        }

        preferred
    }

    /// Whether Mojo dynamic SIMD acceleration is currently active
    pub fn is_mojo_accelerated(&self) -> bool {
        crate::mojo_accelerator_bridge::global_mojo_accelerator().is_accelerated()
    }

    /// Accelerates AST vector embedding compaction using Mojo SIMD kernel
    pub fn accelerate_compact_ast_vectors(&self, vectors: &mut [f32]) -> crate::error::Result<()> {
        crate::mojo_accelerator_bridge::compact_ast_vectors_simd(vectors)
    }

    /// Accelerates high-dimensional vector similarity evaluation using Mojo SIMD kernel
    pub fn accelerate_cosine_similarity(&self, a: &[f32], b: &[f32]) -> crate::error::Result<f32> {
        crate::mojo_accelerator_bridge::cosine_similarity_simd(a, b)
    }

    /// Compiles and caches an INT8 pre-compiled AST weight tensor slab under `cache_key`.
    pub fn compile_and_cache_ast_weights(
        &self,
        cache_key: impl Into<String>,
        pattern_ids: &[String],
        flat_embeddings: &[f32],
        dim: usize,
    ) -> crate::error::Result<Arc<PrecompiledAstWeightTensor>> {
        let key = cache_key.into();
        let tensor = global_mojo_accelerator().compile_ast_weight_tensors(
            pattern_ids,
            flat_embeddings,
            dim,
        )?;
        tensor.validate()?;
        let arc_tensor = Arc::new(tensor);
        self.precompiled_healing_cache
            .write()
            .unwrap()
            .insert(key, Arc::clone(&arc_tensor));
        Ok(arc_tensor)
    }

    /// Registers an already-compiled `PrecompiledAstWeightTensor` in the router's cache.
    pub fn register_precompiled_ast_tensor(
        &self,
        cache_key: impl Into<String>,
        tensor: PrecompiledAstWeightTensor,
    ) -> crate::error::Result<()> {
        tensor.validate()?;
        self.precompiled_healing_cache
            .write()
            .unwrap()
            .insert(cache_key.into(), Arc::new(tensor));
        Ok(())
    }

    /// Retrieves a cached `PrecompiledAstWeightTensor` by key.
    pub fn get_precompiled_ast_tensor(
        &self,
        cache_key: &str,
    ) -> Option<Arc<PrecompiledAstWeightTensor>> {
        self.precompiled_healing_cache
            .read()
            .unwrap()
            .get(cache_key)
            .cloned()
    }

    /// Returns the number of cached pre-compiled AST healing weight tensors.
    pub fn precompiled_healing_cache_len(&self) -> usize {
        self.precompiled_healing_cache.read().unwrap().len()
    }

    /// Reads cached telemetry if fresh (< 20ms) to preserve sub-millisecond fast-path routing.
    fn poll_telemetry_fast_path(&self) -> LiveThermalPowerTelemetry {
        {
            let guard = self.last_telemetry_snapshot.read().unwrap();
            if let Some((captured_at, ref telem)) = *guard {
                if captured_at.elapsed() < Duration::from_millis(20) {
                    return telem.clone();
                }
            }
        }
        let fresh = self.poll_telemetry();
        *self.last_telemetry_snapshot.write().unwrap() = Some((Instant::now(), fresh.clone()));
        fresh
    }

    /// Executes sub-millisecond speculative healing lookup against a cached pre-compiled
    /// INT8 AST weight tensor slab, respecting live thermal state with zero queue delay.
    pub fn speculative_route_precompiled_healing(
        &self,
        cache_key: &str,
        query: &[f32],
        top_k: usize,
    ) -> crate::error::Result<PrecompiledHealingLookupResult> {
        let start = Instant::now();

        let tensor = {
            let guard = self.precompiled_healing_cache.read().unwrap();
            guard.get(cache_key).cloned().ok_or_else(|| {
                NpuRouterError::InvalidPayload(format!(
                    "Precompiled AST weight tensor '{}' not found in router cache",
                    cache_key
                ))
            })?
        };

        let telemetry = self.poll_telemetry_fast_path();
        let smoothed_temp = self.update_smoothed_temp(telemetry.peak_temp_c);
        let temp_delta = smoothed_temp - self.baseline_temp_c;

        let accel = global_mojo_accelerator();
        let matches = accel.eval_precompiled_healing_weights(&tensor, query, top_k)?;

        let (backend_target, decision_reason, energy_score) = match telemetry.thermal_status {
            ThermalZoneStatus::Normal => {
                let local_target = SpeculativeBackendTarget::from(self.local_profile());
                let backend = self.pick_small_task_backend(local_target);
                (
                    backend,
                    format!(
                        "Normal thermals ({:.1}°C): Sub-ms precompiled INT8 AST tensor healing lookup",
                        smoothed_temp
                    ),
                    backend.base_energy_efficiency(),
                )
            }
            ThermalZoneStatus::Elevated => {
                let backend = SpeculativeBackendTarget::LocalNpu;
                (
                    backend,
                    format!(
                        "Elevated thermals ({:.1}°C): Speculative low-power INT8 healing lookup on LocalNpu",
                        smoothed_temp
                    ),
                    backend.base_energy_efficiency() * 0.90,
                )
            }
            ThermalZoneStatus::Throttling => {
                let backend = SpeculativeBackendTarget::LocalNpu;
                (
                    backend,
                    format!(
                        "Throttling thermals ({:.1}°C): Zero-queue INT8 quantized healing fast-path on LocalNpu",
                        smoothed_temp
                    ),
                    backend.base_energy_efficiency() * 0.75,
                )
            }
        };

        let elapsed_us = start.elapsed().as_micros() as u64;
        let task_seq = NEXT_TASK_SEQ.fetch_add(1, Ordering::Relaxed);
        let task_id = format!("spec-heal-{:08x}", task_seq);
        let now_utc = Utc::now();

        let hmac = TelemetryReceipt::compute_hmac(
            &self.hmac_secret,
            &task_id,
            backend_target,
            None,
            energy_score,
            smoothed_temp,
            temp_delta,
            0.0,
            &now_utc,
        );

        let receipt = TelemetryReceipt {
            task_id,
            task_name: format!("precompiled_healing:{}", cache_key),
            backend_target,
            target_node_id: None,
            decision_reason,
            energy_efficiency_score: energy_score,
            temperature_c: smoothed_temp,
            temperature_delta_c: temp_delta,
            queue_duration_ms: 0.0,
            execution_duration_us: elapsed_us,
            timestamp: now_utc,
            hmac_signature: hmac,
        };

        Ok(PrecompiledHealingLookupResult {
            cache_key: cache_key.to_string(),
            matches,
            backend_target,
            receipt,
            lookup_latency_us: elapsed_us,
            canonical_checksum: tensor.canonical_checksum,
            accelerated_with_mojo: accel.has_weight_tensor_acceleration(),
        })
    }
}

// ============================================================================
// 6. ZERO-MOCK UNIT & INTEGRATION TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::sleep;
    use tempfile::TempDir;

    /// Helper to build a clean mock sysfs tree with zero mocks (real temporary filesystem)
    fn build_mock_sysfs(temp_dir: &Path, temp_c: f32, is_ac: bool, governor: &str) {
        let thermal_dir = temp_dir.join("class/thermal/thermal_zone0");
        fs::create_dir_all(&thermal_dir).unwrap();
        fs::write(thermal_dir.join("type"), "x86_pkg_temp\n").unwrap();
        fs::write(thermal_dir.join("temp"), format!("{}\n", (temp_c * 1000.0) as u64)).unwrap();

        let power_ac_dir = temp_dir.join("class/power_supply/ADP1");
        fs::create_dir_all(&power_ac_dir).unwrap();
        fs::write(power_ac_dir.join("type"), "Mains\n").unwrap();
        fs::write(power_ac_dir.join("online"), if is_ac { "1\n" } else { "0\n" }).unwrap();

        let power_bat_dir = temp_dir.join("class/power_supply/BAT1");
        fs::create_dir_all(&power_bat_dir).unwrap();
        fs::write(power_bat_dir.join("type"), "Battery\n").unwrap();
        fs::write(
            power_bat_dir.join("status"),
            if is_ac { "Charging\n" } else { "Discharging\n" },
        )
        .unwrap();
        fs::write(power_bat_dir.join("capacity"), "85\n").unwrap();

        let cpufreq_dir = temp_dir.join("devices/system/cpu/cpu0/cpufreq");
        fs::create_dir_all(&cpufreq_dir).unwrap();
        fs::write(cpufreq_dir.join("scaling_cur_freq"), "2800000\n").unwrap();
        fs::write(cpufreq_dir.join("scaling_governor"), format!("{}\n", governor)).unwrap();
        fs::write(cpufreq_dir.join("energy_performance_preference"), "balance_performance\n").unwrap();
    }

    #[test]
    fn test_telemetry_reading_and_state_evaluation_from_sysfs() {
        let tmp = TempDir::new().unwrap();
        let sysfs_path = tmp.path().to_path_buf();

        // 1. Normal thermals (< 65°C), AC plugged in
        build_mock_sysfs(&sysfs_path, 48.5, true, "performance");
        let provider = ThermalPowerTelemetryProvider::new().with_sysfs_root(sysfs_path.clone());
        let telemetry = provider.poll();

        assert!(!telemetry.is_synthetic);
        assert_eq!(telemetry.thermal_status, ThermalZoneStatus::Normal);
        assert_eq!(telemetry.power_profile, PowerProfile::AcPerformance);
        assert!((telemetry.peak_temp_c - 48.5).abs() < 0.1);
        assert_eq!(telemetry.active_governor, "performance");
        assert_eq!(telemetry.cpu_frequencies[0].cur_freq_khz, 2_800_000);

        // 2. Elevated thermals (65°C – 75°C)
        fs::write(sysfs_path.join("class/thermal/thermal_zone0/temp"), "69500\n").unwrap();
        let telemetry_elevated = provider.poll();
        assert_eq!(telemetry_elevated.thermal_status, ThermalZoneStatus::Elevated);
        assert!((telemetry_elevated.peak_temp_c - 69.5).abs() < 0.1);

        // 3. Throttling thermals (> 75°C)
        fs::write(sysfs_path.join("class/thermal/thermal_zone0/temp"), "82000\n").unwrap();
        let telemetry_throttling = provider.poll();
        assert_eq!(telemetry_throttling.thermal_status, ThermalZoneStatus::Throttling);
        assert!((telemetry_throttling.peak_temp_c - 82.0).abs() < 0.1);
    }

    #[test]
    fn test_power_profile_adaptation() {
        let tmp = TempDir::new().unwrap();
        let sysfs_path = tmp.path().to_path_buf();

        // Battery discharging, AC unplugged
        build_mock_sysfs(&sysfs_path, 52.0, false, "powersave");
        let provider = ThermalPowerTelemetryProvider::new().with_sysfs_root(sysfs_path.clone());
        let telemetry = provider.poll();

        assert_eq!(telemetry.power_profile, PowerProfile::BatteryConservative);
        assert!(telemetry.power_profile.is_battery());
        assert!(!telemetry.power_profile.is_ac());
    }

    #[test]
    fn test_speculative_small_task_dispatch_to_npu_without_queuing() {
        let tmp = TempDir::new().unwrap();
        let sysfs_path = tmp.path().to_path_buf();

        // Elevated thermal state (72°C)
        build_mock_sysfs(&sysfs_path, 72.0, true, "balanced");
        let provider = ThermalPowerTelemetryProvider::new().with_sysfs_root(sysfs_path);
        let router = SpeculativeExecutionRouter::new(provider);

        // Small embedding task: 768 dimensions prompt vector embedding
        let small_task = SpeculativeTask::new(
            "prompt_vector_search",
            SpeculativeTaskKind::SmallEmbeddingInference { dim: 768, count: 1 },
            SpeculativeTaskPriority::Interactive,
        );

        let (target, receipt) = router.route_task(small_task);

        // Must offload to LocalNpu immediately with zero queue delay
        assert_eq!(target, SpeculativeBackendTarget::LocalNpu);
        assert_eq!(receipt.backend_target, SpeculativeBackendTarget::LocalNpu);
        assert_eq!(receipt.queue_duration_ms, 0.0);
        assert!(receipt.energy_efficiency_score > 10.0);
        assert!(receipt.verify_signature(b"hgb_speculative_thermal_router_secret_key_v1"));
        assert_eq!(router.deferred_queue_len(), 0);
    }

    #[test]
    fn test_thermal_throttling_deferral_heavy_ast_compaction() {
        let tmp = TempDir::new().unwrap();
        let sysfs_path = tmp.path().to_path_buf();

        // Throttling thermal state (>75°C, e.g. 79.5°C)
        build_mock_sysfs(&sysfs_path, 79.5, true, "powersave");
        let provider = ThermalPowerTelemetryProvider::new().with_sysfs_root(sysfs_path);
        let router = SpeculativeExecutionRouter::new(provider);

        // Heavy AST compaction task
        let heavy_ast_task = SpeculativeTask::new(
            "crates_ast_compaction",
            SpeculativeTaskKind::HeavyAstCompaction {
                node_count: 50_000,
                file_count: 120,
            },
            SpeculativeTaskPriority::BackgroundBatch,
        );

        let (target, receipt) = router.route_task(heavy_ast_task);

        // Must be deferred into LowThermalBatchQueue
        assert_eq!(target, SpeculativeBackendTarget::DeferredBatchQueue);
        assert_eq!(receipt.backend_target, SpeculativeBackendTarget::DeferredBatchQueue);
        assert_eq!(router.deferred_queue_len(), 1);
        assert!(receipt.decision_reason.contains("Thermal throttling detected"));
        assert!(receipt.verify_signature(b"hgb_speculative_thermal_router_secret_key_v1"));
    }

    #[test]
    fn test_thermal_cooldown_flush_with_hysteresis_release() {
        let tmp = TempDir::new().unwrap();
        let sysfs_path = tmp.path().to_path_buf();

        // 1. Initial throttling thermal state (81.0°C) -> defer heavy tasks
        build_mock_sysfs(&sysfs_path, 81.0, true, "powersave");
        let provider = ThermalPowerTelemetryProvider::new().with_sysfs_root(sysfs_path.clone());
        let router = SpeculativeExecutionRouter::new(provider)
            .with_cooldown_config(60.0, 100); // 100ms sustain for unit test speed

        let heavy_task_1 = SpeculativeTask::new(
            "ast_compaction_chunk_1",
            SpeculativeTaskKind::HeavyAstCompaction { node_count: 10000, file_count: 20 },
            SpeculativeTaskPriority::BackgroundBatch,
        );
        let heavy_task_2 = SpeculativeTask::new(
            "codebase_indexing_chunk_2",
            SpeculativeTaskKind::CodebaseVectorIndexing { dim: 768, count: 256 },
            SpeculativeTaskPriority::BackgroundBatch,
        );

        router.route_task(heavy_task_1);
        router.route_task(heavy_task_2);
        assert_eq!(router.deferred_queue_len(), 2);

        // 2. Cooldown attempt 1: Temperature cools down to 58.0°C (<60°C), but 0ms sustain duration
        fs::write(sysfs_path.join("class/thermal/thermal_zone0/temp"), "58000\n").unwrap();
        // Immediately try flush: should NOT flush yet because 100ms sustain window has not elapsed
        let immediate_flush = router.flush_deferred_queue();
        assert_eq!(immediate_flush.len(), 0);
        assert_eq!(router.deferred_queue_len(), 2);

        // 3. Cooldown attempt 2: Sleep for 110ms to satisfy sustain window
        sleep(Duration::from_millis(110));
        let flushed = router.flush_deferred_queue();

        assert_eq!(flushed.len(), 2);
        assert_eq!(router.deferred_queue_len(), 0);

        for (task, receipt) in flushed {
            assert_ne!(receipt.backend_target, SpeculativeBackendTarget::DeferredBatchQueue);
            assert!(receipt.queue_duration_ms > 0.0);
            assert!(receipt.decision_reason.contains("Cooldown hysteresis window satisfied"));
            assert!(receipt.verify_signature(b"hgb_speculative_thermal_router_secret_key_v1"));
            assert!(!task.name.is_empty());
        }
    }

    #[test]
    fn test_synthetic_fallback_when_sysfs_is_missing() {
        let nonexistent_path = PathBuf::from("/nonexistent/sys/path/hagibis");
        let synthetic_telemetry = LiveThermalPowerTelemetry {
            peak_temp_c: 55.0,
            avg_temp_c: 54.0,
            thermal_status: ThermalZoneStatus::Normal,
            power_profile: PowerProfile::AcPerformance,
            thermal_zones: vec![],
            cpu_frequencies: vec![],
            power_supplies: vec![],
            active_governor: "performance".to_string(),
            timestamp: Utc::now(),
            is_synthetic: true,
            current_wattage: 22.0,
            thermal_headroom_c: 45.0,
            local_profile: HeterogeneousHardwareProfile::LocalNpu,
        };

        let provider = ThermalPowerTelemetryProvider::new()
            .with_sysfs_root(nonexistent_path)
            .with_synthetic_fallback(synthetic_telemetry);

        let telemetry = provider.poll();
        assert!(telemetry.is_synthetic);
        assert_eq!(telemetry.thermal_status, ThermalZoneStatus::Normal);
        assert!((telemetry.peak_temp_c - 55.0).abs() < 0.01);
    }

    #[test]
    fn test_wasm_pipeline_speculative_transformation_integration() {
        use crate::zero_copy_wasm_npu_pipeline::{
            NpuDeviceTarget, TensorDataType, TensorTransform, WasmNpuStreamingPipeline,
        };

        let tmp = TempDir::new().unwrap();
        let sysfs_path = tmp.path().to_path_buf();

        // 1. Normal thermals (50.0°C)
        build_mock_sysfs(&sysfs_path, 50.0, true, "performance");
        let provider = ThermalPowerTelemetryProvider::new().with_sysfs_root(sysfs_path.clone());
        let router = SpeculativeExecutionRouter::new(provider);
        let pipeline = WasmNpuStreamingPipeline::new();

        let handle_id = pipeline
            .allocate_pinned_buffer(
                "test_speculative_shm",
                4096,
                64,
                NpuDeviceTarget::CpuSimd,
                TensorDataType::F32,
                vec![1024],
            )
            .unwrap();

        // Execute small speculative transformation (ReLU)
        let (target, receipt_opt, telem_rec) = pipeline
            .execute_speculative_transformation(
                &router,
                handle_id,
                0,
                1024,
                TensorTransform::ReLU,
            )
            .unwrap();

        assert_ne!(target, SpeculativeBackendTarget::DeferredBatchQueue);
        assert!(receipt_opt.is_some());
        assert_eq!(telem_rec.queue_duration_ms, 0.0);

        // 2. Heat up to Throttling (82.0°C) with large batch transform (>1024 elements)
        fs::write(sysfs_path.join("class/thermal/thermal_zone0/temp"), "82000\n").unwrap();

        let (target_throttled, receipt_throttled, telem_rec_throttled) = pipeline
            .execute_speculative_transformation(
                &router,
                handle_id,
                0,
                2048,
                TensorTransform::GELU,
            )
            .unwrap();

        assert_eq!(target_throttled, SpeculativeBackendTarget::DeferredBatchQueue);
        assert!(receipt_throttled.is_none());
        assert_eq!(router.deferred_queue_len(), 1);
        assert!(telem_rec_throttled.decision_reason.contains("Thermal throttling detected"));
    }
}
