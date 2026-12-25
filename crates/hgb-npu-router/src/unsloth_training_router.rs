//! # Unsloth Hardware-Accelerated LoRA/QLoRA Training Router (`hgb-npu-router`)
//!
//! Connects Unsloth's 2x–5x faster LoRA/QLoRA fine-tuning loops with Hagibis's
//! hardware discovery, `GovernorBridge` (`deploy/host/99-hagibis-hardware-governor.rules`),
//! and thermal/RAM safeguards so 8 GB dual-core hosts never hit OOM or thermal shutdown.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::accelerator_backend::OffloadTarget;
use crate::governor_bridge::{GovernorProfile, LiveTelemetrySample};

/// Quantized GGUF export targets supported by Unsloth + Hagibis edge routing.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum UnslothQuantTarget {
    #[serde(rename = "q8_0")]
    Q8_0,
    #[serde(rename = "q4_k_m")]
    Q4_K_M,
    #[serde(rename = "q4_0")]
    Q4_0,
    #[serde(rename = "q2_k")]
    Q2_K,
}

impl UnslothQuantTarget {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Q8_0 => "q8_0",
            Self::Q4_K_M => "q4_k_m",
            Self::Q4_0 => "q4_0",
            Self::Q2_K => "q2_k",
        }
    }
}

/// Execution mode selected for an Unsloth fine-tuning cycle.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum UnslothTrainingMode {
    /// Full CUDA 4-bit QLoRA acceleration (`FastLanguageModel` + `SFTTrainer`).
    Gpu4BitQLoRA,
    /// Hybrid NPU/iGPU embedding + CPU adapter updates over pinned POSIX SHM.
    NpuShmHybrid,
    /// Single-threaded low-RAM dry-run/validation mode for 8 GB dual-core laptops.
    CpuSingleThreadDryRun,
    /// Training paused/rejected due to thermal or available-RAM pressure.
    ThermalPaused,
}

/// Hardware governor constraints aligned with `99-hagibis-hardware-governor.rules`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnslothGovernorConstraints {
    pub thermal_pause_c: f32,
    pub thermal_warm_c: f32,
    pub min_avail_ram_mb: u64,
    pub full_precision_ram_mb: u64,
    pub enforce_sandbox: bool,
}

impl Default for UnslothGovernorConstraints {
    fn default() -> Self {
        Self {
            thermal_pause_c: 78.0,
            thermal_warm_c: 70.0,
            min_avail_ram_mb: 1500,
            full_precision_ram_mb: 4096,
            enforce_sandbox: true,
        }
    }
}

/// Incoming training job specification emitted by the autonomous adaptation loop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnslothTrainingJobSpec {
    pub job_id: String,
    pub base_model: String,
    pub dataset_samples: usize,
    pub requested_lora_r: u32,
    pub requested_max_seq_len: u32,
    pub prefer_gpu: bool,
}

/// Admission decision and hardware-safe hyperparameter plan returned by the router.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnslothTrainingRoutePlan {
    pub job_id: String,
    pub admitted: bool,
    pub mode: UnslothTrainingMode,
    pub target_backend: OffloadTarget,
    pub governor_profile: GovernorProfile,
    pub lora_r: u32,
    pub lora_alpha: u32,
    pub max_seq_len: u32,
    pub batch_size: u32,
    pub grad_accum: u32,
    pub quant_export: UnslothQuantTarget,
    pub env_overrides: BTreeMap<String, String>,
    pub reason: String,
}

/// Stateless telemetry-driven planner for Unsloth training cycles.
pub struct UnslothTrainingRouter;

impl UnslothTrainingRouter {
    /// Plan a single Unsloth LoRA/QLoRA job respecting live thermals, RAM headroom, and GPU/NPU presence.
    pub fn plan_training_job(
        spec: &UnslothTrainingJobSpec,
        telemetry: &LiveTelemetrySample,
        avail_ram_mb: u64,
        has_cuda_gpu: bool,
        has_npu_accel: bool,
        constraints: &UnslothGovernorConstraints,
    ) -> UnslothTrainingRoutePlan {
        let mut env_overrides = BTreeMap::new();
        if constraints.enforce_sandbox {
            env_overrides.insert("HGB_SANDBOX_ENFORCE".to_string(), "1".to_string());
            env_overrides.insert("HGB_SECCOMP_ENFORCE".to_string(), "1".to_string());
            env_overrides.insert("HGB_SHIM_MODE".to_string(), "enforce".to_string());
        }
        // Always cap CPU threads on constrained laptops to prevent thermal spikes
        if !has_cuda_gpu || avail_ram_mb < constraints.full_precision_ram_mb {
            env_overrides.insert("OMP_NUM_THREADS".to_string(), "1".to_string());
            env_overrides.insert("RAYON_NUM_THREADS".to_string(), "1".to_string());
            env_overrides.insert("CARGO_BUILD_JOBS".to_string(), "1".to_string());
            env_overrides.insert("TOKENIZERS_PARALLELISM".to_string(), "false".to_string());
        }

        // 1. Fail-closed thermal & RAM admission gate
        if telemetry.is_thermal_throttling || telemetry.cpu_pkg_temp_c >= constraints.thermal_pause_c {
            return UnslothTrainingRoutePlan {
                job_id: spec.job_id.clone(),
                admitted: false,
                mode: UnslothTrainingMode::ThermalPaused,
                target_backend: OffloadTarget::CpuSimd,
                governor_profile: GovernorProfile::Powersave,
                lora_r: 0,
                lora_alpha: 0,
                max_seq_len: 0,
                batch_size: 0,
                grad_accum: 0,
                quant_export: UnslothQuantTarget::Q2_K,
                env_overrides,
                reason: format!(
                    "Paused by thermal governor: cpu_pkg_temp_c={:.1}C (limit {:.1}C, throttling={})",
                    telemetry.cpu_pkg_temp_c,
                    constraints.thermal_pause_c,
                    telemetry.is_thermal_throttling
                ),
            };
        }

        if avail_ram_mb < constraints.min_avail_ram_mb {
            return UnslothTrainingRoutePlan {
                job_id: spec.job_id.clone(),
                admitted: false,
                mode: UnslothTrainingMode::ThermalPaused,
                target_backend: OffloadTarget::CpuSimd,
                governor_profile: GovernorProfile::Powersave,
                lora_r: 0,
                lora_alpha: 0,
                max_seq_len: 0,
                batch_size: 0,
                grad_accum: 0,
                quant_export: UnslothQuantTarget::Q2_K,
                env_overrides,
                reason: format!(
                    "Paused by memory floor: avail_ram_mb={}MB < min {}MB",
                    avail_ram_mb, constraints.min_avail_ram_mb
                ),
            };
        }

        // 2. Dynamic quantization selection aligned with HardwareAutoQuantizer policy
        let quant_export = if avail_ram_mb < constraints.full_precision_ram_mb || !telemetry.ac_connected {
            UnslothQuantTarget::Q2_K
        } else if telemetry.cpu_pkg_temp_c < constraints.thermal_warm_c {
            UnslothQuantTarget::Q8_0
        } else {
            UnslothQuantTarget::Q4_K_M
        };

        // 3. Backend, governor profile, and LoRA hyperparameter routing
        let clamped_r = spec.requested_lora_r.clamp(4, 32);
        if spec.prefer_gpu && has_cuda_gpu {
            let warm = telemetry.cpu_pkg_temp_c >= constraints.thermal_warm_c;
            let lora_r = if warm { clamped_r.min(16) } else { clamped_r };
            let max_seq_len = spec.requested_max_seq_len.clamp(256, if warm { 1024 } else { 2048 });
            let batch_size = if warm || avail_ram_mb < constraints.full_precision_ram_mb { 1 } else { 2 };
            let grad_accum = if batch_size == 1 { 8 } else { 4 };
            let gov = if telemetry.ac_connected && !warm {
                GovernorProfile::Performance
            } else {
                GovernorProfile::Balanced
            };
            env_overrides.insert("UNSLOTH_USE_4BIT".to_string(), "1".to_string());
            return UnslothTrainingRoutePlan {
                job_id: spec.job_id.clone(),
                admitted: true,
                mode: UnslothTrainingMode::Gpu4BitQLoRA,
                target_backend: OffloadTarget::GenericGpu,
                governor_profile: gov,
                lora_r,
                lora_alpha: lora_r * 2,
                max_seq_len,
                batch_size,
                grad_accum,
                quant_export,
                env_overrides,
                reason: format!(
                    "Admitted CUDA 4-bit QLoRA (temp={:.1}C, ram={}MB, quant={})",
                    telemetry.cpu_pkg_temp_c,
                    avail_ram_mb,
                    quant_export.as_str()
                ),
            };
        }

        if has_npu_accel {
            let lora_r = clamped_r.min(16);
            return UnslothTrainingRoutePlan {
                job_id: spec.job_id.clone(),
                admitted: true,
                mode: UnslothTrainingMode::NpuShmHybrid,
                target_backend: OffloadTarget::IntelNpu,
                governor_profile: GovernorProfile::Balanced,
                lora_r,
                lora_alpha: lora_r * 2,
                max_seq_len: spec.requested_max_seq_len.clamp(256, 1024),
                batch_size: 1,
                grad_accum: 4,
                quant_export,
                env_overrides,
                reason: format!(
                    "Admitted NPU/SHM hybrid training (temp={:.1}C, ram={}MB, quant={})",
                    telemetry.cpu_pkg_temp_c,
                    avail_ram_mb,
                    quant_export.as_str()
                ),
            };
        }

        let lora_r = clamped_r.min(8);
        UnslothTrainingRoutePlan {
            job_id: spec.job_id.clone(),
            admitted: true,
            mode: UnslothTrainingMode::CpuSingleThreadDryRun,
            target_backend: OffloadTarget::CpuSimd,
            governor_profile: if telemetry.ac_connected {
                GovernorProfile::Balanced
            } else {
                GovernorProfile::Powersave
            },
            lora_r,
            lora_alpha: lora_r * 2,
            max_seq_len: spec.requested_max_seq_len.clamp(256, 512),
            batch_size: 1,
            grad_accum: 4,
            quant_export,
            env_overrides,
            reason: format!(
                "No CUDA/NPU available; routed to single-threaded CPU dry-run (temp={:.1}C, ram={}MB, quant={})",
                telemetry.cpu_pkg_temp_c,
                avail_ram_mb,
                quant_export.as_str()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use hgb_core::dynatune_synergy::ThermalSeverity;

    fn sample_telemetry(temp_c: f32, throttling: bool, ac: bool) -> LiveTelemetrySample {
        LiveTelemetrySample {
            cpu_pkg_temp_c: temp_c,
            peak_temp_c: temp_c,
            thermal_headroom_c: 100.0 - temp_c,
            is_thermal_throttling: throttling,
            severity: if throttling { ThermalSeverity::Critical } else { ThermalSeverity::Normal },
            ac_connected: ac,
            active_governor: "balanced".to_string(),
            energy_perf_preference: "balance_performance".to_string(),
            rapl_power_limit_watts: 15.0,
            timestamp: Utc::now(),
        }
    }

    fn base_spec() -> UnslothTrainingJobSpec {
        UnslothTrainingJobSpec {
            job_id: "unsloth-cycle-1".to_string(),
            base_model: "unsloth/Llama-3.2-1B-Instruct-bnb-4bit".to_string(),
            dataset_samples: 6,
            requested_lora_r: 16,
            requested_max_seq_len: 2048,
            prefer_gpu: true,
        }
    }

    #[test]
    fn test_nominal_gpu_qlora_routing() {
        let plan = UnslothTrainingRouter::plan_training_job(
            &base_spec(),
            &sample_telemetry(52.0, false, true),
            8192,
            true,
            false,
            &UnslothGovernorConstraints::default(),
        );
        assert!(plan.admitted);
        assert_eq!(plan.mode, UnslothTrainingMode::Gpu4BitQLoRA);
        assert_eq!(plan.target_backend, OffloadTarget::GenericGpu);
        assert_eq!(plan.governor_profile, GovernorProfile::Performance);
        assert_eq!(plan.quant_export, UnslothQuantTarget::Q8_0);
        assert_eq!(plan.env_overrides.get("HGB_SANDBOX_ENFORCE").map(String::as_str), Some("1"));
    }

    #[test]
    fn test_8gb_cpu_safe_routing_and_q2k_downgrade() {
        let plan = UnslothTrainingRouter::plan_training_job(
            &base_spec(),
            &sample_telemetry(54.0, false, true),
            3200,
            false,
            false,
            &UnslothGovernorConstraints::default(),
        );
        assert!(plan.admitted);
        assert_eq!(plan.mode, UnslothTrainingMode::CpuSingleThreadDryRun);
        assert_eq!(plan.quant_export, UnslothQuantTarget::Q2_K);
        assert_eq!(plan.env_overrides.get("OMP_NUM_THREADS").map(String::as_str), Some("1"));
        assert_eq!(plan.env_overrides.get("CARGO_BUILD_JOBS").map(String::as_str), Some("1"));
    }

    #[test]
    fn test_thermal_and_ram_pause_gates() {
        let hot = UnslothTrainingRouter::plan_training_job(
            &base_spec(),
            &sample_telemetry(82.0, false, true),
            8192,
            true,
            false,
            &UnslothGovernorConstraints::default(),
        );
        assert!(!hot.admitted);
        assert_eq!(hot.mode, UnslothTrainingMode::ThermalPaused);
        assert_eq!(hot.governor_profile, GovernorProfile::Powersave);

        let oom = UnslothTrainingRouter::plan_training_job(
            &base_spec(),
            &sample_telemetry(48.0, false, true),
            900,
            true,
            false,
            &UnslothGovernorConstraints::default(),
        );
        assert!(!oom.admitted);
        assert_eq!(oom.mode, UnslothTrainingMode::ThermalPaused);
    }
}
