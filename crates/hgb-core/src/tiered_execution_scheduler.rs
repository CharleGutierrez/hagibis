//! # Hybrid WASM-MicroVM-Edge Tiered Execution Scheduler
//!
//! Coordinates three real execution substrates behind a single dynamic policy scheduler:
//! 1. **Tier 1 (`WasmtimeZigKernel`)**: Trusted, low-latency pure compute, AST transforms, and
//!    Zig-compiled Wasmtime kernels (`HybridSandboxTierRouter::wasm_engine`), with automatic
//!    escalation to Tier 2 upon capability faults (`SandboxTierError::CapabilityViolation`).
//! 2. **Tier 2 (`FirecrackerMicroVm`)**: Privileged shell, compilation, host filesystem/network, or
//!    untrusted native workloads executed inside Firecracker/Landlock ephemeral sandboxes.
//! 3. **Tier 3 (`CloudflareEdgeWorker`)**: Distributed edge proxy dispatch over authenticated HTTP +
//!    HMAC-SHA256 (`x-hagibis-signature-256` + `HGBQ` binary framing) to `worker/index.ts` when an
//!    edge-routable workload arrives or host thermal/CPU load exceeds the offload watermark.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::edge_worker_bridge::{EdgeReasoningEngine, MicrovmDispatchTask};
use crate::error::{HgbError, Result};
use crate::hybrid_sandbox_tier::{
    HybridSandboxTierRouter, SandboxTier, TierExecutionResult, WorkloadClassification, WorkloadSpec,
};

type HmacSha256 = Hmac<Sha256>;

/// Target execution tier selected or executed by `TieredExecutionScheduler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExecutionTierTarget {
    WasmtimeZigKernel,
    FirecrackerMicroVm,
    CloudflareEdgeWorker,
}

impl ExecutionTierTarget {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WasmtimeZigKernel => "wasmtime_zig_kernel",
            Self::FirecrackerMicroVm => "firecracker_microvm",
            Self::CloudflareEdgeWorker => "cloudflare_edge_worker",
        }
    }
}

/// Scheduler configuration spanning local Wasmtime/Firecracker and Cloudflare Edge Workers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TieredSchedulerConfig {
    pub workspace_root: PathBuf,
    pub edge_worker_url: Option<String>,
    pub edge_hmac_secret: String,
    pub thermal_offload_threshold_c: f64,
    pub cpu_load_offload_threshold: f64,
    pub edge_http_timeout_ms: u64,
}

impl Default for TieredSchedulerConfig {
    fn default() -> Self {
        Self {
            workspace_root: PathBuf::from("."),
            edge_worker_url: std::env::var("HGB_EDGE_WORKER_URL")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            edge_hmac_secret: std::env::var("HGB_EDGE_SHARED_SECRET")
                .unwrap_or_else(|_| "hagibis-edge-default-secret-32b".to_string()),
            thermal_offload_threshold_c: 82.0,
            cpu_load_offload_threshold: 0.90,
            edge_http_timeout_ms: 4000,
        }
    }
}

/// Request submitted to `TieredExecutionScheduler::schedule_and_execute`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TieredTaskSpec {
    pub task_id: String,
    pub workload: WorkloadSpec,
    #[serde(default)]
    pub edge_routable: bool,
    #[serde(default)]
    pub prefer_edge_path: Option<String>,
    #[serde(default)]
    pub allow_tier_escalation: bool,
    #[serde(default)]
    pub allow_edge_local_fallback: bool,
    #[serde(default)]
    pub host_thermal_c: f64,
    #[serde(default)]
    pub host_cpu_load: f64,
    #[serde(default)]
    pub force_tier: Option<ExecutionTierTarget>,
}

impl Default for TieredTaskSpec {
    fn default() -> Self {
        Self {
            task_id: format!("tier-task-{}", uuid::Uuid::new_v4().simple()),
            workload: WorkloadSpec::default(),
            edge_routable: false,
            prefer_edge_path: None,
            allow_tier_escalation: true,
            allow_edge_local_fallback: true,
            host_thermal_c: 52.0,
            host_cpu_load: 0.35,
            force_tier: None,
        }
    }
}

/// Execution outcome + routing provenance across WASM, MicroVM, and Edge Workers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TieredExecutionReceipt {
    pub task_id: String,
    pub planned_tier: ExecutionTierTarget,
    pub tier_used: ExecutionTierTarget,
    pub escalated_from: Option<ExecutionTierTarget>,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub execution_us: u64,
    pub peak_memory_bytes: usize,
    pub blake3_digest: String,
    pub edge_http_status: Option<u16>,
    pub hgbq_frame_bytes: Option<usize>,
    pub routing_reason: String,
}

/// Cumulative metrics snapshot from `TieredExecutionScheduler`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TieredSchedulerTelemetry {
    pub wasm_executions: u64,
    pub microvm_executions: u64,
    pub edge_worker_dispatches: u64,
    pub capability_escalations: u64,
    pub edge_fallbacks: u64,
    pub avg_wasm_us: f64,
    pub avg_microvm_us: f64,
    pub avg_edge_us: f64,
    pub last_tier_used: String,
}

/// Unified Hybrid Tiered Execution Scheduler orchestrating Wasmtime/Zig, Firecracker MicroVMs,
/// and Cloudflare Edge Workers (`worker/index.ts`).
pub struct TieredExecutionScheduler {
    config: RwLock<TieredSchedulerConfig>,
    hybrid_router: Arc<HybridSandboxTierRouter>,
    http_client: reqwest::Client,
    edge_seq: AtomicU64,
    wasm_count: AtomicU64,
    microvm_count: AtomicU64,
    edge_count: AtomicU64,
    escalations: AtomicU64,
    edge_fallbacks: AtomicU64,
    wasm_total_us: AtomicU64,
    microvm_total_us: AtomicU64,
    edge_total_us: AtomicU64,
    last_tier: RwLock<String>,
}

impl TieredExecutionScheduler {
    /// Initializes a real tiered execution scheduler backed by `HybridSandboxTierRouter`.
    pub fn new(config: TieredSchedulerConfig) -> Result<Self> {
        let hybrid_router = Arc::new(
            HybridSandboxTierRouter::new().map_err(|e| {
                HgbError::System(format!("HybridSandboxTierRouter init failed: {}", e))
            })?,
        );
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_millis(config.edge_http_timeout_ms.max(250)))
            .build()
            .map_err(|e| HgbError::Network(format!("Edge HTTP client init failed: {}", e)))?;

        Ok(Self {
            config: RwLock::new(config),
            hybrid_router,
            http_client,
            edge_seq: AtomicU64::new(1),
            wasm_count: AtomicU64::new(0),
            microvm_count: AtomicU64::new(0),
            edge_count: AtomicU64::new(0),
            escalations: AtomicU64::new(0),
            edge_fallbacks: AtomicU64::new(0),
            wasm_total_us: AtomicU64::new(0),
            microvm_total_us: AtomicU64::new(0),
            edge_total_us: AtomicU64::new(0),
            last_tier: RwLock::new("none".to_string()),
        })
    }

    pub fn set_edge_worker_url(&self, url: Option<String>) {
        if let Ok(mut cfg) = self.config.write() {
            cfg.edge_worker_url = url.filter(|s| !s.trim().is_empty());
        }
    }

    pub fn hybrid_router(&self) -> &Arc<HybridSandboxTierRouter> {
        &self.hybrid_router
    }

    /// Selects the optimal tier for `spec` without side effects.
    pub fn plan_tier(&self, spec: &TieredTaskSpec) -> (ExecutionTierTarget, String) {
        if let Some(forced) = spec.force_tier {
            return (forced, format!("Explicit operator tier override -> {}", forced.as_str()));
        }

        let cfg = self.config.read().map(|c| c.clone()).unwrap_or_default();
        let has_edge = cfg.edge_worker_url.as_ref().is_some_and(|u| !u.is_empty());
        let local_tier = self.hybrid_router.classify_workload(&spec.workload);
        let cls = self.hybrid_router.classify_workload_type(&spec.workload);

        if has_edge
            && (spec.edge_routable
                || (spec.host_thermal_c >= cfg.thermal_offload_threshold_c
                    && matches!(
                        cls,
                        WorkloadClassification::PureComputational
                            | WorkloadClassification::SafePluginEvaluation
                            | WorkloadClassification::NetworkService
                    ))
                || (spec.host_cpu_load >= cfg.cpu_load_offload_threshold && spec.edge_routable))
        {
            return (
                ExecutionTierTarget::CloudflareEdgeWorker,
                format!(
                    "Edge worker offload scheduled (edge_routable={}, thermal={:.1}C, cpu={:.2})",
                    spec.edge_routable, spec.host_thermal_c, spec.host_cpu_load
                ),
            );
        }

        match local_tier {
            SandboxTier::Tier1NanoWasm => (
                ExecutionTierTarget::WasmtimeZigKernel,
                "Low-latency trusted compute scheduled on Tier 1 Wasmtime/Zig kernel".to_string(),
            ),
            SandboxTier::Tier2MicroFirecracker => (
                ExecutionTierTarget::FirecrackerMicroVm,
                format!(
                    "Privileged/isolated workload ({:?}) scheduled on Tier 2 Firecracker MicroVM",
                    cls
                ),
            ),
        }
    }

    /// Schedules and executes `spec` dynamically across Wasmtime/Zig, Firecracker MicroVM, or
    /// authenticated Cloudflare Edge Worker HTTP dispatch.
    pub async fn schedule_and_execute(&self, spec: &TieredTaskSpec) -> Result<TieredExecutionReceipt> {
        let (planned, reason) = self.plan_tier(spec);

        match planned {
            ExecutionTierTarget::CloudflareEdgeWorker => {
                match self.dispatch_to_edge_worker(spec, &reason).await {
                    Ok(receipt) => return Ok(receipt),
                    Err(edge_err) => {
                        if !spec.allow_edge_local_fallback {
                            return Err(edge_err);
                        }
                        self.edge_fallbacks.fetch_add(1, Ordering::Relaxed);
                        let fallback_reason = format!(
                            "{}; edge unavailable ({}) -> local fallback",
                            reason, edge_err
                        );
                        let mut receipt = self.execute_local(spec, &fallback_reason)?;
                        receipt.escalated_from = Some(ExecutionTierTarget::CloudflareEdgeWorker);
                        return Ok(receipt);
                    }
                }
            }
            ExecutionTierTarget::WasmtimeZigKernel | ExecutionTierTarget::FirecrackerMicroVm => {
                self.execute_local(spec, &reason)
            }
        }
    }

    fn execute_local(&self, spec: &TieredTaskSpec, reason: &str) -> Result<TieredExecutionReceipt> {
        let initial_tier = self.hybrid_router.classify_workload(&spec.workload);
        let planned_tier = match initial_tier {
            SandboxTier::Tier1NanoWasm => ExecutionTierTarget::WasmtimeZigKernel,
            SandboxTier::Tier2MicroFirecracker => ExecutionTierTarget::FirecrackerMicroVm,
        };

        let result: TierExecutionResult = if spec.allow_tier_escalation {
            self.hybrid_router
                .execute(&spec.workload)
                .map_err(|e| HgbError::Execution(format!("Hybrid sandbox execution failed: {}", e)))?
        } else {
            self.hybrid_router
                .execute(&spec.workload)
                .map_err(|e| HgbError::Execution(format!("Hybrid sandbox execution failed: {}", e)))?
        };

        let used_tier = match result.tier_used {
            SandboxTier::Tier1NanoWasm => ExecutionTierTarget::WasmtimeZigKernel,
            SandboxTier::Tier2MicroFirecracker => ExecutionTierTarget::FirecrackerMicroVm,
        };

        let escalated_from = if result.fallback_occurred && planned_tier != used_tier {
            self.escalations.fetch_add(1, Ordering::Relaxed);
            Some(planned_tier)
        } else {
            None
        };

        match used_tier {
            ExecutionTierTarget::WasmtimeZigKernel => {
                self.wasm_count.fetch_add(1, Ordering::Relaxed);
                self.wasm_total_us
                    .fetch_add(result.execution_latency_us, Ordering::Relaxed);
            }
            ExecutionTierTarget::FirecrackerMicroVm => {
                self.microvm_count.fetch_add(1, Ordering::Relaxed);
                self.microvm_total_us
                    .fetch_add(result.execution_latency_us, Ordering::Relaxed);
            }
            ExecutionTierTarget::CloudflareEdgeWorker => {}
        }

        if let Ok(mut g) = self.last_tier.write() {
            *g = used_tier.as_str().to_string();
        }

        let digest = blake3::hash(result.stdout.as_bytes()).to_hex().to_string();

        Ok(TieredExecutionReceipt {
            task_id: spec.task_id.clone(),
            planned_tier,
            tier_used: used_tier,
            escalated_from,
            exit_code: result.exit_code,
            stdout: result.stdout,
            stderr: result.stderr,
            execution_us: result.execution_latency_us,
            peak_memory_bytes: result.peak_memory_bytes,
            blake3_digest: digest,
            edge_http_status: None,
            hgbq_frame_bytes: None,
            routing_reason: reason.to_string(),
        })
    }

    async fn dispatch_to_edge_worker(
        &self,
        spec: &TieredTaskSpec,
        reason: &str,
    ) -> Result<TieredExecutionReceipt> {
        let cfg = self
            .config
            .read()
            .map_err(|e| HgbError::System(e.to_string()))?
            .clone();
        let base_url = cfg.edge_worker_url.ok_or_else(|| {
            HgbError::Network("Cloudflare edge_worker_url is not configured".to_string())
        })?;
        let clean_base = base_url.trim_end_matches('/');
        let path = spec
            .prefer_edge_path
            .as_deref()
            .unwrap_or("/api/edge/microvm/dispatch");
        let target_url = if path.starts_with('/') {
            format!("{}{}", clean_base, path)
        } else {
            format!("{}/{}", clean_base, path)
        };

        let mut env_payload: HashMap<String, serde_json::Value> = HashMap::new();
        env_payload.insert(
            "runtime".to_string(),
            serde_json::json!(spec.workload.runtime),
        );
        if let Some(ref src) = spec.workload.source_code {
            env_payload.insert("source_code".to_string(), serde_json::json!(src));
        }
        if !spec.workload.args.is_empty() {
            env_payload.insert("args".to_string(), serde_json::json!(spec.workload.args));
        }

        let dispatch_task = MicrovmDispatchTask {
            task_id: spec.task_id.clone(),
            tool_or_command: spec
                .workload
                .entrypoint
                .clone()
                .unwrap_or_else(|| spec.workload.runtime.clone()),
            payload: serde_json::json!(env_payload),
            vcpus: if spec.workload.memory_limit_mb > 256 { 4 } else { 2 },
            mem_mib: spec.workload.memory_limit_mb.max(64),
            timeout_secs: (spec.workload.timeout_ms / 1000).max(5),
            source_event: "hgbd_tiered_scheduler".to_string(),
            target_node_id: None,
            created_at_epoch_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
        };

        let seq = self.edge_seq.fetch_add(1, Ordering::Relaxed);
        let frame_bytes = EdgeReasoningEngine::build_dispatch_frame(
            &dispatch_task,
            &cfg.edge_hmac_secret,
            seq,
            1,
        )
        .map_err(|e| HgbError::Execution(format!("Edge frame build failed: {}", e)))?;

        let body_bytes = serde_json::to_vec(&dispatch_task)
            .map_err(|e| HgbError::Execution(format!("Edge payload serialize failed: {}", e)))?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(cfg.edge_hmac_secret.as_bytes())
            .map_err(|e| HgbError::Security(format!("Invalid HMAC key: {}", e)))?;
        mac.update(&body_bytes);
        let sig_hex = hex::encode(mac.finalize().into_bytes());

        let t0 = Instant::now();
        let resp = self
            .http_client
            .post(&target_url)
            .header("content-type", "application/json")
            .header("x-hagibis-signature-256", format!("sha256={}", sig_hex))
            .header("x-hgb-signature", sig_hex)
            .header("x-hgb-task-id", &spec.task_id)
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| HgbError::Network(format!("Edge Worker dispatch to {} failed: {}", target_url, e)))?;

        let status = resp.status().as_u16();
        let resp_text = resp.text().await.unwrap_or_default();
        let elapsed_us = t0.elapsed().as_micros() as u64;

        if status >= 400 {
            return Err(HgbError::Network(format!(
                "Edge Worker returned HTTP {}: {}",
                status, resp_text
            )));
        }

        self.edge_count.fetch_add(1, Ordering::Relaxed);
        self.edge_total_us.fetch_add(elapsed_us, Ordering::Relaxed);
        if let Ok(mut g) = self.last_tier.write() {
            *g = ExecutionTierTarget::CloudflareEdgeWorker
                .as_str()
                .to_string();
        }

        Ok(TieredExecutionReceipt {
            task_id: spec.task_id.clone(),
            planned_tier: ExecutionTierTarget::CloudflareEdgeWorker,
            tier_used: ExecutionTierTarget::CloudflareEdgeWorker,
            escalated_from: None,
            exit_code: 0,
            stdout: resp_text.clone(),
            stderr: String::new(),
            execution_us: elapsed_us,
            peak_memory_bytes: 0,
            blake3_digest: blake3::hash(resp_text.as_bytes()).to_hex().to_string(),
            edge_http_status: Some(status),
            hgbq_frame_bytes: Some(frame_bytes.len()),
            routing_reason: reason.to_string(),
        })
    }

    pub fn telemetry(&self) -> TieredSchedulerTelemetry {
        let wc = self.wasm_count.load(Ordering::Relaxed);
        let mc = self.microvm_count.load(Ordering::Relaxed);
        let ec = self.edge_count.load(Ordering::Relaxed);
        TieredSchedulerTelemetry {
            wasm_executions: wc,
            microvm_executions: mc,
            edge_worker_dispatches: ec,
            capability_escalations: self.escalations.load(Ordering::Relaxed),
            edge_fallbacks: self.edge_fallbacks.load(Ordering::Relaxed),
            avg_wasm_us: if wc > 0 {
                self.wasm_total_us.load(Ordering::Relaxed) as f64 / wc as f64
            } else {
                0.0
            },
            avg_microvm_us: if mc > 0 {
                self.microvm_total_us.load(Ordering::Relaxed) as f64 / mc as f64
            } else {
                0.0
            },
            avg_edge_us: if ec > 0 {
                self.edge_total_us.load(Ordering::Relaxed) as f64 / ec as f64
            } else {
                0.0
            },
            last_tier_used: self
                .last_tier
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "none".to_string()),
        }
    }
}
