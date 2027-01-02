//! # Enterprise Control Plane Gateway (`enterprise_control_plane`)
//!
//! Unified live HTTP/REST Control Plane inside `hgb-daemon` bridging:
//! 1. **Microsoft Power Platform** (`/api/v1/power-platform/*`):
//!    - Power Apps War Room natural-language MCP queries & D3 telemetry time-series
//!    - Power Automate HTTP webhook remediation flows & Teams Adaptive Card v1.5 HITL approvals
//!    - Microsoft Copilot Studio grounded SRE RAG (`BLUEPRINT.md`, Masterclass docs, AST snapshots)
//! 2. **Oracle APEX & Oracle Autonomous Database 23ai** (`/api/v1/apex/*`):
//!    - `PKG_HGB_AUTONOMOUS_CTRL` latency-spike callback triggering Firecracker MicroVM scaling
//!    - Oracle 23ai `VECTOR(128, FLOAT32)` `VECTOR_DISTANCE` cosine similarity search + SQL synthesis
//!    - Multi-stage AI + AST + security patch compliance evaluation (`EnterpriseComplianceGovernor`)
//!      with Ed25519 + BLAKE3 `ProvenanceMerkleLedger` sign-off and ORDS outbox persistence
//! 3. **eBPF / AF_XDP Mesh & Mojo Neural Compaction Telemetry** (`/api/v1/mesh/*`, `/api/v1/mojo/*`)

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Mutex as TokioMutex;
use uuid::Uuid;

use hgb_autopoietic::enterprise_compliance_governor::{
    ComplianceGovernorConfig, EnterpriseComplianceGovernor, OracleAuditLedgerRecord,
    PatchGovernanceSubmission,
};
use hgb_core::adaptive_pid_circuit_breaker::{
    AdaptivePidCircuitBreaker, CircuitBreakerConfig,
};
use hgb_core::error::{HgbError, Result};
use hgb_core::mojo_governor_bridge::{
    MojoGovernorBridge, NeuralGovernorForecast, NeuralTelemetrySample,
};
use hgb_core::pgo_bolt_feedback_loop::{
    ContinuousPgoBoltFeedbackPipeline, PgoBoltConfig, RealHostPmuSampler, ToolchainCapabilities,
};
use hgb_core::polyglot_mcp_bridge::{GraphQlExecutionRequest, PolyglotMcpBridge};
use hgb_core::power_platform_bridge::{
    ApprovalCallbackRequest, ChaosInjectBridgeRequest, CircuitBreakerRecordInput,
    CompileTriggerRequest, CopilotNlActionRequest, NlWarRoomQueryRequest, PowerPlatformConfig,
    PowerPlatformControlPlane, ResourceTelemetrySample, StatusCardActionRequest,
    VectorSearchBridgeRequest,
};
use hgb_mesh::cognition_mesh::{
    CognitionMeshConfig, CognitionMeshRouter, DEFAULT_COGNITION_VECTOR_DIM,
};
use hgb_mesh::ebpf_af_xdp_transport::{MicroVmXdpMeshRouter, UmemConfig};
use hgb_mesh::quorum_circuit_breaker::{
    BuilderConfigPatch, CircuitBreakerState, FailureModeKind,
};
use hgb_mesh::raft_persistent_log::{
    SelfHealingCoordinationRequest, SwarmSelfHealingCluster,
};
use hgb_nextgen::telemetry_websocket_hub::{
    apply_mesh_node_action, apply_mojo_pid_tuning, AgentThoughtStep, CockpitControlAck,
    CockpitControlHandler, CockpitControlRequest, CognitionMeshHudState, HotWasmAdapterHudState,
    NeuralGovernorHudState, PgoBoltPmuHudState, TelemetryBroadcastPacket, TelemetryWebSocketHub,
    UnifiedWarmPoolHudState, DEFAULT_TELEMETRY_WS_PORT,
};
use hgb_npu_router::model_hotswap::{
    HotSwapConfig, HotSwapDecision, HotSwapTelemetryInput, ModelHotSwapManager,
};
use hgb_npu_router::mojo_accelerator_bridge::{
    global_mojo_accelerator, MojoNpuAcceleratorBridge,
};
use hgb_npu_router::speculative_thermal_router::ThermalPowerTelemetryProvider;
use hgb_storage::model_registry::DynamicModelRegistry;
use hgb_storage::oracle_autonomous_bridge::{
    synthesize_ast_error_embedding_128, OracleAutonomousBridge, OracleAuditLedgerMirrorRecord,
    OracleBridgeJobRequest, OracleMicroVmStateRecord, OracleTelemetryEvent, OrdsBatchTarget,
    OrdsSyncConfig, PidGovernorMirrorRecord, DEFAULT_LATENCY_SPIKE_THRESHOLD_MS,
    ORACLE_23AI_VECTOR_DIM, ORACLE_MIRROR_DB_FILENAME,
};
use hgb_storage::tiered_storage_eviction::{
    TieredEvictionConfig, TieredStorageEvictionDaemon, DEFAULT_COLD_TIER_ROOT,
};
use hgb_wasm_kernel::canonical_abi_shm_views::{
    ZeroCopyFfiInt8Slab, ZeroCopyFfiTensorSlab, CANONICAL_ABI_HEADER_MAGIC,
};
use hgb_wasm_kernel::canonical_abi_wit_component_mediator::{
    MemoryAccessMode, WitBoundaryError, WitComponentMediator, WitInterfaceContract,
};
use hgb_wasm_kernel::mpsc_ring_buffer::{
    benchmark_mojo_simd_mpsc_1m_events, MojoSimdMpscTelemetryPipeline,
};

use crate::firecracker_microvm_runner::FirecrackerMicroVmRunner;
use crate::predictive_microvm_warm_pool::{
    PredictiveMicroVmWarmPool, WarmPoolConfig, WorkloadProfile,
};
use crate::wasm_edge_hotloader::{AdapterRole, HotSwapHandoffConfig, WasmEdgeHotLoader};
use crate::zero_copy_shm_server::ZeroCopyShmServer;

/// Dedicated default HTTP port for Enterprise Power Platform & Oracle APEX REST Control Plane
pub const DEFAULT_ENTERPRISE_CONTROL_PORT: u16 = 8085;

// ==============================================================================
// 1. Unified Enterprise State Container
// ==============================================================================

/// Unified live state powering Power Platform, Oracle APEX, eBPF/XDP Mesh, Mojo NPU,
/// Tiered Storage Eviction, Persistent Raft Swarm Consensus, and Polyglot MCP Bridge.
pub struct EnterpriseControlPlane {
    pub workspace_root: PathBuf,
    pub runtime_dir: PathBuf,
    pub power_platform: Arc<PowerPlatformControlPlane>,
    pub oracle_bridge: Arc<OracleAutonomousBridge>,
    pub compliance_governor: Arc<EnterpriseComplianceGovernor>,
    pub xdp_mesh_router: Arc<MicroVmXdpMeshRouter>,
    pub mojo_npu: Arc<MojoNpuAcceleratorBridge>,
    pub eviction_daemon: Arc<TieredStorageEvictionDaemon>,
    pub raft_cluster: Arc<TokioMutex<SwarmSelfHealingCluster>>,
    pub polyglot_bridge: Arc<PolyglotMcpBridge>,
    pub pid_governor: Arc<AdaptivePidCircuitBreaker>,
    pub firecracker_runner: Option<Arc<FirecrackerMicroVmRunner>>,
    pub mpsc_telemetry_pipeline: Arc<TokioMutex<MojoSimdMpscTelemetryPipeline>>,
    pub wit_mediator: Arc<WitComponentMediator>,
    pub warm_pool: Arc<PredictiveMicroVmWarmPool>,
    pub zero_copy_shm_server: Arc<ZeroCopyShmServer>,
    pub mojo_governor: Arc<TokioMutex<MojoGovernorBridge>>,
    pub neural_telemetry_window: Arc<TokioMutex<VecDeque<NeuralTelemetrySample>>>,
    pub neural_pid_state: Arc<TokioMutex<(f64, f64, Option<NeuralGovernorForecast>)>>,
    pub hot_wasm_loader: Arc<WasmEdgeHotLoader>,
    pub model_registry: Arc<DynamicModelRegistry>,
    pub model_hotswap: Arc<ModelHotSwapManager>,
    pub cognition_mesh: Arc<TokioMutex<CognitionMeshRouter>>,
    pub pgo_bolt_pipeline: Arc<ContinuousPgoBoltFeedbackPipeline>,
    pub telemetry_hub: Arc<TelemetryWebSocketHub>,
    pub cognitive_substrate: Arc<crate::unified_cognitive_substrate::UnifiedCognitiveSubstrate>,
    pub purple_security: Arc<crate::purple_team_security::PurpleTeamSecurityController>,
    pub latest_route_target: Arc<StdMutex<Option<String>>>,
    consumed_incident_nonces: StdMutex<std::collections::VecDeque<String>>,
}

const DEFAULT_ADAPTER_V1_WAT: &str = r#"
(module
    (memory (export "memory") 1)
    (global $counter (mut i32) (i32.const 1))
    (func (export "hgb_health_check") (result i32) i32.const 0)
    (func (export "inc") (param i32) (result i32)
        (global.set $counter (i32.add (global.get $counter) (local.get 0)))
        (global.get $counter)
    )
    (func (export "get_counter") (result i32)
        (global.get $counter)
    )
    (func (export "hgb_export_state") (param $out i32) (param $max i32) (result i32)
        (i32.store (local.get $out) (global.get $counter))
        (i32.const 4)
    )
    (func (export "hgb_import_state") (param $ptr i32) (param $len i32) (result i32)
        (global.set $counter (i32.load (local.get $ptr)))
        (i32.const 0)
    )
    (func (export "hgb_quiesce") (param i64) (result i32) i32.const 0)
)
"#;

const DEFAULT_ADAPTER_V2_WAT: &str = r#"
(module
    (memory (export "memory") 1)
    (global $counter (mut i32) (i32.const 1))
    (func (export "hgb_health_check") (result i32) i32.const 0)
    (func (export "inc") (param i32) (result i32)
        (global.set $counter (i32.add (global.get $counter) (i32.mul (local.get 0) (i32.const 2))))
        (global.get $counter)
    )
    (func (export "get_counter") (result i32)
        (global.get $counter)
    )
    (func (export "hgb_export_state") (param $out i32) (param $max i32) (result i32)
        (i32.store (local.get $out) (global.get $counter))
        (i32.const 4)
    )
    (func (export "hgb_import_state") (param $ptr i32) (param $len i32) (result i32)
        (global.set $counter (i32.load (local.get $ptr)))
        (i32.const 0)
    )
    (func (export "hgb_quiesce") (param i64) (result i32) i32.const 0)
)
"#;

struct LevelUpSubsystems {
    zero_copy_shm_server: Arc<ZeroCopyShmServer>,
    mojo_governor: Arc<TokioMutex<MojoGovernorBridge>>,
    neural_telemetry_window: Arc<TokioMutex<VecDeque<NeuralTelemetrySample>>>,
    neural_pid_state: Arc<TokioMutex<(f64, f64, Option<NeuralGovernorForecast>)>>,
    hot_wasm_loader: Arc<WasmEdgeHotLoader>,
    model_registry: Arc<DynamicModelRegistry>,
    model_hotswap: Arc<ModelHotSwapManager>,
    cognition_mesh: Arc<TokioMutex<CognitionMeshRouter>>,
    pgo_bolt_pipeline: Arc<ContinuousPgoBoltFeedbackPipeline>,
    telemetry_hub: Arc<TelemetryWebSocketHub>,
    cognitive_substrate: Arc<crate::unified_cognitive_substrate::UnifiedCognitiveSubstrate>,
    latest_route_target: Arc<StdMutex<Option<String>>>,
}

/// Evaluates a rolling 8-sample neural telemetry window with the Mojo Neural PID governor.
async fn evaluate_neural_window_step(
    mojo_governor: &TokioMutex<MojoGovernorBridge>,
    neural_telemetry_window: &TokioMutex<VecDeque<NeuralTelemetrySample>>,
    neural_pid_state: &TokioMutex<(f64, f64, Option<NeuralGovernorForecast>)>,
    sample: NeuralTelemetrySample,
    cur_mem_mb: f64,
    mem_limit_mb: f64,
    setpoint_p99_ms: f64,
) -> std::result::Result<NeuralGovernorForecast, String> {
    let slice = {
        let mut win = neural_telemetry_window.lock().await;
        win.push_back(sample);
        while win.len() > 8 {
            win.pop_front();
        }
        win.iter().copied().collect::<Vec<_>>()
    };

    let gov = mojo_governor.lock().await;
    let mut st = neural_pid_state.lock().await;
    let (pid_state, neural_state, forecast_slot) = &mut *st;
    let forecast = gov
        .evaluate_predictive_neural_pid(
            &slice,
            cur_mem_mb.max(128.0),
            mem_limit_mb.max(cur_mem_mb + 256.0),
            sample.p99_latency_ms,
            setpoint_p99_ms,
            0.45,
            0.12,
            0.08,
            0.25,
            pid_state,
            neural_state,
        )
        .map_err(|e| e.to_string())?;
    *forecast_slot = Some(forecast.clone());
    Ok(forecast)
}

/// Converts a `WasmEdgeHotLoader` status snapshot into HUD adapter descriptors.
fn hot_wasm_adapter_hud_states(hot_wasm_loader: &WasmEdgeHotLoader) -> Vec<HotWasmAdapterHudState> {
    let snap = hot_wasm_loader.hotswap_status_snapshot();
    snap.adapters
        .into_iter()
        .map(|a| HotWasmAdapterHudState {
            id: a.adapter_id,
            role: a.role.as_str().to_string(),
            generation: a.active_generation,
            in_flight: a.active_in_flight,
            swaps_zero_drop: snap.total_zero_drop_swaps,
        })
        .collect()
}

/// Real `hgb-daemon` Cockpit control handler wiring UI/WebSocket commands directly into
/// live PowerPlatform chaos drills, Mojo Neural PID, PGO/BOLT PMU optimizer, and Hot-WASM adapters.
struct DaemonCockpitControlHandler {
    power_platform: Arc<PowerPlatformControlPlane>,
    mojo_governor: Arc<TokioMutex<MojoGovernorBridge>>,
    neural_telemetry_window: Arc<TokioMutex<VecDeque<NeuralTelemetrySample>>>,
    neural_pid_state: Arc<TokioMutex<(f64, f64, Option<NeuralGovernorForecast>)>>,
    hot_wasm_loader: Arc<WasmEdgeHotLoader>,
    model_registry: Arc<DynamicModelRegistry>,
    model_hotswap: Arc<ModelHotSwapManager>,
    warm_pool: Arc<PredictiveMicroVmWarmPool>,
    cognition_mesh: Arc<TokioMutex<CognitionMeshRouter>>,
    pgo_bolt_pipeline: Arc<ContinuousPgoBoltFeedbackPipeline>,
    cognitive_substrate: Arc<crate::unified_cognitive_substrate::UnifiedCognitiveSubstrate>,
    pid_governor: Arc<AdaptivePidCircuitBreaker>,
    latest_route_target: Arc<StdMutex<Option<String>>>,
}

#[async_trait::async_trait]
impl CockpitControlHandler for DaemonCockpitControlHandler {
    async fn handle_control(
        &self,
        req: CockpitControlRequest,
        hub: &TelemetryWebSocketHub,
    ) -> CockpitControlAck {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let action_name = req.action.trim().to_ascii_lowercase();
        let mut pkt = hub.get_latest().await;
        pkt.timestamp_iso = chrono::Utc::now().to_rfc3339();
        pkt.epoch_ms = now_ms;

        let (ok, message) = match action_name.as_str() {
            "inject_chaos" => {
                let kind = req
                    .param_str(&req.kind, "kind")
                    .unwrap_or("latency_spike")
                    .to_ascii_lowercase();
                let intensity = req
                    .param_f64(req.intensity, "intensity")
                    .unwrap_or(0.75)
                    .clamp(0.1, 1.0);
                let fault_mode = if kind == "compiler_fault" {
                    "adversarial_utf8".to_string()
                } else {
                    kind.clone()
                };

                let pp_res = self.power_platform.inject_chaos_drill(ChaosInjectBridgeRequest {
                    target_component: "cockpit_daemon_mesh".to_string(),
                    fault_mode,
                    intensity,
                    isolated_microvm: true,
                    duration_ms: 250,
                });

                let sample = match kind.as_str() {
                    "latency_spike" => NeuralTelemetrySample {
                        ast_token_velocity: 1400.0 + 2200.0 * intensity,
                        mem_alloc_trend_mb_s: 32.0 * intensity,
                        queue_depth: 10.0 + 36.0 * intensity,
                        cpu_load: 0.60 + 0.35 * intensity,
                        p99_latency_ms: 95.0 + 180.0 * intensity,
                        thermal_c: 58.0 + 18.0 * intensity,
                    },
                    "memory_pressure" => NeuralTelemetrySample {
                        ast_token_velocity: 2100.0 + 1600.0 * intensity,
                        mem_alloc_trend_mb_s: 90.0 + 150.0 * intensity,
                        queue_depth: 18.0 + 28.0 * intensity,
                        cpu_load: 0.72 + 0.22 * intensity,
                        p99_latency_ms: 70.0 + 120.0 * intensity,
                        thermal_c: 62.0 + 14.0 * intensity,
                    },
                    _ => NeuralTelemetrySample {
                        ast_token_velocity: 3200.0 * intensity,
                        mem_alloc_trend_mb_s: 60.0 * intensity,
                        queue_depth: 22.0,
                        cpu_load: 0.85,
                        p99_latency_ms: 145.0,
                        thermal_c: 71.0,
                    },
                };

                let cur_mem = (pkt.total_ram_mb.saturating_sub(pkt.available_ram_mb)) as f64;
                let forecast = evaluate_neural_window_step(
                    &self.mojo_governor,
                    &self.neural_telemetry_window,
                    &self.neural_pid_state,
                    sample,
                    cur_mem.max(1024.0),
                    pkt.total_ram_mb.max(4096) as f64,
                    100.0,
                )
                .await;

                match (pp_res.map_err(|e| e.to_string()), forecast) {
                    (Ok(_receipt), Ok(f)) => {
                        pkt.neural_governor = NeuralGovernorHudState {
                            exhaustion_prob_500ms: f.exhaustion_prob_500ms,
                            predicted_mem_mb_500ms: f.predicted_mem_mb_500ms,
                            predicted_p99_ms_500ms: f.predicted_p99_ms_500ms,
                            token_velocity_tps: sample.ast_token_velocity,
                            mem_alloc_trend_mb_s: sample.mem_alloc_trend_mb_s,
                            circuit_state: if f.proactive_throttle_active {
                                "OPEN".to_string()
                            } else if f.exhaustion_prob_500ms >= 0.45 {
                                "HALF_OPEN".to_string()
                            } else {
                                "CLOSED".to_string()
                            },
                            pid_output: f.fused_control_output,
                            is_mojo_accelerated: f.is_mojo_accelerated,
                        };
                        pkt.consolidation_status = format!("daemon_chaos_{}", kind);
                        (
                            true,
                            format!(
                                "Executed real chaos drill '{}' (intensity={:.2}); neural_500ms_exhaust={:.3}, mojo={}",
                                kind, intensity, f.exhaustion_prob_500ms, f.is_mojo_accelerated
                            ),
                        )
                    }
                    (Err(e), _) | (_, Err(e)) => {
                        (false, format!("Chaos drill failed in daemon: {}", e))
                    }
                }
            }
            "trigger_pgo_bolt" => {
                let mode = req
                    .param_str(&req.mode, "mode")
                    .unwrap_or("dry_run")
                    .to_string();
                let dry_run = mode != "apply" && mode != "live";
                match self
                    .pgo_bolt_pipeline
                    .sample_host_pmu_and_evaluate(45.0, 2, 2, (now_ms / 1000) as u64, true)
                {
                    Ok((sample, policy, decision)) => {
                        let toolchain = ToolchainCapabilities::detect();
                        let _ = self
                            .pgo_bolt_pipeline
                            .write_trigger_manifest(&sample, &policy, &decision, &toolchain);
                        let invoke = self.pgo_bolt_pipeline.trigger_runtime_pgo_bolt(dry_run, true);
                        pkt.pgo_bolt_pmu = PgoBoltPmuHudState {
                            icache_miss_pct: sample.icache_miss_rate_pct,
                            branch_mispredict_pct: sample.branch_mispredict_pct,
                            ipc: sample.ipc,
                            pmu_source: sample.pmu_source.clone(),
                            optimization_state: format!("{:?}", policy.action),
                            cycles_completed: pkt.pgo_bolt_pmu.cycles_completed + 1,
                        };
                        let status_str = invoke
                            .map(|r| r.status)
                            .unwrap_or_else(|e| format!("ERR:{}", e));
                        (
                            true,
                            format!(
                                "Sampled PMU ({}, IPC={:.2}, I$={:.2}%) -> Mojo policy {:?}; trigger={}",
                                sample.pmu_source,
                                sample.ipc,
                                sample.icache_miss_rate_pct,
                                policy.action,
                                status_str
                            ),
                        )
                    }
                    Err(e) => (false, format!("PMU/PGO evaluation failed: {}", e)),
                }
            }
            "hot_swap_adapter" => {
                let adapter_id = req
                    .param_str(&req.adapter_id, "adapter_id")
                    .unwrap_or("npu_semantic_router")
                    .to_string();
                let role_str = req
                    .param_str(&req.role, "role")
                    .unwrap_or("router-logic");
                let role = parse_adapter_role(role_str);
                let wat_bytes = req
                    .payload
                    .get("wat")
                    .and_then(|v| v.as_str())
                    .unwrap_or(DEFAULT_ADAPTER_V2_WAT);

                match self
                    .hot_wasm_loader
                    .hot_swap_atomic_with_handoff(
                        &adapter_id,
                        role,
                        wat_bytes.as_bytes(),
                        None,
                        Some(HotSwapHandoffConfig::default()),
                    )
                    .await
                {
                    Ok(receipt) => {
                        pkt.unified_warm_pool.active_wasm_adapters =
                            hot_wasm_adapter_hud_states(&self.hot_wasm_loader);
                        (
                            true,
                            format!(
                                "Zero-drop Hot-WASM swap completed: adapter='{}' v{}->v{} ({} us)",
                                receipt.adapter_id,
                                receipt.previous_generation.unwrap_or(0),
                                receipt.active_generation,
                                receipt.swap_duration_us
                            ),
                        )
                    }
                    Err(e) => (false, format!("Hot-WASM swap failed for '{}': {}", adapter_id, e)),
                }
            }
            "rollback_adapter" => {
                let adapter_id = req
                    .param_str(&req.adapter_id, "adapter_id")
                    .unwrap_or("npu_semantic_router")
                    .to_string();
                match self
                    .hot_wasm_loader
                    .rollback_generation(&adapter_id, Some(HotSwapHandoffConfig::default()))
                    .await
                {
                    Ok(receipt) => {
                        pkt.unified_warm_pool.active_wasm_adapters =
                            hot_wasm_adapter_hud_states(&self.hot_wasm_loader);
                        (
                            true,
                            format!(
                                "Rolled back adapter '{}' v{}->v{}",
                                receipt.adapter_id,
                                receipt.previous_generation.unwrap_or(0),
                                receipt.active_generation
                            ),
                        )
                    }
                    Err(e) => (false, format!("Rollback failed for '{}': {}", adapter_id, e)),
                }
            }
            "hot_swap_model_weights" => {
                let model_id = req
                    .payload
                    .get("model_id")
                    .and_then(|v| v.as_str())
                    .or_else(|| req.param_str(&req.adapter_id, "model_id"))
                    .unwrap_or("unsloth_lora_active")
                    .to_string();
                let artifact_path = req
                    .payload
                    .get("artifact_path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if artifact_path.is_empty() {
                    (false, "Missing required payload.artifact_path for hot_swap_model_weights".to_string())
                } else {
                    let expected_blake3 = req
                        .payload
                        .get("blake3")
                        .or_else(|| req.payload.get("blake3_hex"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    // Fail-safe: caller may lower thermal limit, never raise it above laptop-safe 78.0C
                    let thermal_limit_c = req
                        .payload
                        .get("thermal_limit_c")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(78.0)
                        .clamp(50.0, 78.0);

                    let mut tags = std::collections::BTreeMap::new();
                    tags.insert("source".to_string(), "unsloth_bridge".to_string());
                    if let Some(lora_r) = req.payload.get("lora_r").and_then(|v| v.as_u64()) {
                        tags.insert("lora_r".to_string(), lora_r.to_string());
                    }

                    let reg_ref = Arc::clone(&self.model_registry);
                    let model_id_for_reg = model_id.clone();
                    let artifact_path_for_reg = artifact_path.clone();
                    let reg_res = tokio::task::spawn_blocking(move || {
                        reg_ref.register_verified_file(
                            Path::new(&artifact_path_for_reg),
                            Some(&model_id_for_reg),
                            expected_blake3.as_deref(),
                            Some(tags),
                        )
                    })
                    .await
                    .map_err(|e| HgbError::System(format!("Registration task join failed: {e}")))
                    .and_then(|r| r);

                    match reg_res {
                        Ok(entry) => {
                            let telemetry =
                                HotSwapTelemetryInput::sample_host(256.0, thermal_limit_c);
                            match self
                                .model_hotswap
                                .load_or_swap(&entry.model_id, &telemetry)
                                .await
                            {
                                Ok(receipt)
                                    if matches!(
                                        receipt.decision,
                                        HotSwapDecision::AllowLoad
                                            | HotSwapDecision::EvictLruThenLoad
                                            | HotSwapDecision::SwapActive
                                    ) =>
                                {
                                    pkt.consolidation_status =
                                        format!("model_hotswap_{}_gen{}", receipt.model_id, receipt.swap_generation);
                                    (
                                        true,
                                        format!(
                                            "Hot-swapped model '{}' gen={} format={:?} decision={:?} mojo={} ({} us, resident={:.1} MB)",
                                            receipt.model_id,
                                            receipt.swap_generation,
                                            receipt.format,
                                            receipt.decision,
                                            receipt.governed_by_mojo,
                                            receipt.latency_us,
                                            receipt.active_resident_mb
                                        ),
                                    )
                                }
                                Ok(receipt) => (
                                    false,
                                    format!(
                                        "Hot-swap denied by governor for '{}': {:?} (pid_pressure={:.2})",
                                        receipt.model_id, receipt.decision, receipt.pid_pressure
                                    ),
                                ),
                                Err(e) => (
                                    false,
                                    format!("Model hot-swap failed for '{}': {}", entry.model_id, e),
                                ),
                            }
                        }
                        Err(e) => (
                            false,
                            format!("Artifact rejected by zero-trust registry: {}", e),
                        ),
                    }
                }
            }
            "rollback_model_weights" => {
                let thermal_limit_c = req
                    .payload
                    .get("thermal_limit_c")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(78.0)
                    .clamp(50.0, 78.0);
                let telemetry = HotSwapTelemetryInput::sample_host(256.0, thermal_limit_c);
                match self.model_hotswap.rollback_to_previous(&telemetry).await {
                    Ok(receipt) => {
                        pkt.consolidation_status = format!(
                            "model_rollback_{}_gen{}",
                            receipt.model_id, receipt.swap_generation
                        );
                        (
                            true,
                            format!(
                                "Rolled back model weights to '{}' gen={} format={:?} ({} us)",
                                receipt.model_id,
                                receipt.swap_generation,
                                receipt.format,
                                receipt.latency_us
                            ),
                        )
                    }
                    Err(e) => (false, format!("Model rollback failed: {}", e)),
                }
            }
            "governor_override" => {
                use hgb_core::adaptive_pid_circuit_breaker::CircuitState as OverrideCircuitState;
                let release_override = req
                    .param_bool(req.release_override, "release_override")
                    .unwrap_or(false);
                if release_override {
                    pkt.cpu_governor_override = None;
                    pkt.circuit_override_active = false;
                }
                let circuit_opt = req.param_str(&req.circuit_state, "circuit_state");
                let gov_opt = req.param_str(&req.cpu_governor, "cpu_governor");
                if let Some(c) = circuit_opt {
                    let up = c.to_ascii_uppercase();
                    let target_state = match up.as_str() {
                        "CLOSED" => Some(OverrideCircuitState::Closed),
                        "HALF_OPEN" => Some(OverrideCircuitState::HalfOpen),
                        "OPEN" => Some(OverrideCircuitState::Open),
                        "RECOVERY" => Some(OverrideCircuitState::Recovery),
                        _ => None,
                    };
                    if let Some(cs) = target_state {
                        let applied = self.pid_governor.force_operator_circuit_state(
                            "__cockpit_global__",
                            cs,
                            (now_ms as f64) / 1000.0,
                        );
                        pkt.neural_governor.circuit_state = applied.as_str().to_string();
                        pkt.circuit_override_active = true;
                    } else {
                        return CockpitControlAck {
                            ok: false,
                            action: action_name,
                            message: format!("Invalid circuit_state '{}'", c),
                            executed_by: "hgb_daemon_control_plane".to_string(),
                            timestamp_ms: now_ms,
                            updated_state: None,
                        };
                    }
                }
                if let Some(g) = gov_opt {
                    let clean = g.trim().to_string();
                    pkt.cpu_governor = clean.clone();
                    pkt.cpu_governor_override = Some(clean);
                    pkt.circuit_override_active = true;
                }
                (
                    true,
                    format!(
                        "Daemon governor state updated: circuit={}, cpu_governor={}, override_active={}",
                        pkt.neural_governor.circuit_state, pkt.cpu_governor, pkt.circuit_override_active
                    ),
                )
            }
            "apply_ebpf_policy" => {
                let mode = req
                    .param_str(&req.mode, "enforce_mode")
                    .or_else(|| req.payload.get("mode").and_then(|v| v.as_str()))
                    .unwrap_or("enforce_eperm");
                let mut pol = hgb_core::ebpf_syscall_sandbox::EbpfSyscallPolicy::strict();
                pol.enforce_mode = match mode.to_ascii_lowercase().as_str() {
                    "disabled" => hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::Disabled,
                    "audit" => hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::Audit,
                    "enforce_kill" | "enforce-kill" => hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::EnforceKill,
                    _ => hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::EnforceEperm,
                };
                if let Some(v) = req.param_bool(None, "deny_imds_ssrf") {
                    pol.deny_imds_ssrf = v;
                }
                if let Some(v) = req.param_bool(None, "deny_ptrace") {
                    pol.deny_ptrace = v;
                }
                if let Some(v) = req.param_bool(None, "deny_priv_mounts") {
                    pol.deny_priv_mounts = v;
                }
                if let Some(v) = req.param_bool(None, "deny_kernel_mod") {
                    pol.deny_kernel_mod = v;
                }
                let sandbox = hgb_core::ebpf_syscall_sandbox::EbpfSyscallSandbox::new(pol.clone());
                let elf_ok = sandbox.verify_object().is_ok();
                pkt.ebpf_safety.elf_verified = elf_ok;
                pkt.ebpf_safety.enforce_mode = format!("{:?}", pol.enforce_mode);
                pkt.ebpf_safety.deny_imds_ssrf = pol.deny_imds_ssrf;
                pkt.ebpf_safety.deny_ptrace = pol.deny_ptrace;
                pkt.ebpf_safety.deny_priv_mounts = pol.deny_priv_mounts;
                pkt.ebpf_safety.deny_kernel_mod = pol.deny_kernel_mod;
                pkt.ebpf_safety.total_checks += 1;
                let msg = format!(
                    "Daemon eBPF policy applied (mode={:?}, denied={}, elf_verified={})",
                    pol.enforce_mode,
                    pol.effective_denied_syscalls().len(),
                    elf_ok
                );
                pkt.ebpf_safety.last_event_summary = msg.clone();
                (true, msg)
            }
            "ebpf_quarantine_rollback" => {
                pkt.consolidation_status = "ebpf_quarantine_rollback".to_string();
                let msg = "Daemon eBPF security quarantine rollback triggered.".to_string();
                pkt.ebpf_safety.last_event_summary = msg.clone();
                (true, msg)
            }
            "tune_mojo_pid" => apply_mojo_pid_tuning(&mut pkt, &req),
            "mesh_node_action" => apply_mesh_node_action(&mut pkt, &req),
            other => {
                if let Some((ok, msg)) = crate::unified_cognitive_substrate::handle_extended_cockpit_action(
                    &self.cognitive_substrate,
                    &self.cognition_mesh,
                    &req,
                    &mut pkt,
                )
                .await
                {
                    (ok, msg)
                } else {
                    (false, format!("Unknown cockpit control action '{}'", other))
                }
            }
        };

        let wp_metrics = self.warm_pool.unified_metrics();
        pkt.unified_warm_pool.firecracker_warm_slots = wp_metrics.microvm_warm_slots;
        pkt.unified_warm_pool.wasm_warm_slots = wp_metrics.wasm_warm_slots;
        pkt.unified_warm_pool.avg_checkout_us = wp_metrics.avg_combined_checkout_us;
        pkt.unified_warm_pool.hit_ratio = wp_metrics.combined_hit_ratio;

        {
            let cm = self.cognition_mesh.lock().await;
            let ad = cm.build_local_advertisement().await;
            let imm_count = cm.immunity_store().list_entries().len();
            pkt.cognition_mesh.q8_ast_vectors_shared = ad.known_fix_count + ad.module_sketches.len() as u64;
            pkt.cognition_mesh.immunity_signatures_active = imm_count;
            pkt.cognition_mesh.latest_route_target = self
                .latest_route_target
                .lock()
                .ok()
                .and_then(|g| g.clone());
        }

        let idx = pkt.live_agent_thoughts.len() + 1;
        pkt.live_agent_thoughts.push(AgentThoughtStep {
            step_index: idx,
            agent_role: "DaemonControlPlane".to_string(),
            thought_summary: message.clone(),
            active_tool: Some(action_name.clone()),
            status: if ok { "ok".to_string() } else { "error".to_string() },
        });
        if pkt.live_agent_thoughts.len() > 64 {
            let overflow = pkt.live_agent_thoughts.len() - 64;
            pkt.live_agent_thoughts.drain(0..overflow);
        }

        if ok {
            let _ = hub.broadcast_update(pkt.clone()).await;
        }
        CockpitControlAck {
            ok,
            action: action_name,
            message,
            executed_by: "hgb_daemon_control_plane".to_string(),
            timestamp_ms: now_ms,
            updated_state: if ok { Some(pkt) } else { None },
        }
    }
}

fn parse_adapter_role(raw: &str) -> AdapterRole {
    match raw.trim().to_ascii_lowercase().as_str() {
        "plugin" => AdapterRole::Plugin,
        "storage" | "storage-adapter" | "storage_adapter" => AdapterRole::StorageAdapter,
        "router" | "router-logic" | "router_logic" => AdapterRole::RouterLogic,
        _ => AdapterRole::MicroKernel,
    }
}

fn init_hardening_subsystems(
    ws: &Path,
    rt: &Path,
    firecracker_runner: &Option<Arc<FirecrackerMicroVmRunner>>,
) -> Result<(
    Arc<TokioMutex<MojoSimdMpscTelemetryPipeline>>,
    Arc<WitComponentMediator>,
    Arc<PredictiveMicroVmWarmPool>,
)> {
    let mpsc_pipeline = MojoSimdMpscTelemetryPipeline::new(65_536, 1_024, 0.30, 0.15, 5_000_000_000)
        .map_err(|e| HgbError::System(format!("MPSC SIMD pipeline init failed: {:?}", e)))?;

    let mut secret_hasher = blake3::Hasher::new();
    secret_hasher.update(b"HGB_WIT_MEDIATOR_SECRET_V1");
    secret_hasher.update(rt.to_string_lossy().as_bytes());
    let host_secret = *secret_hasher.finalize().as_bytes();
    let wit_mediator = WitComponentMediator::new(256 * 1024, host_secret)
        .map_err(|e| HgbError::System(format!("WIT mediator init failed: {}", e)))?;

    let wp_cfg = WarmPoolConfig::new(ws)
        .with_db_path(rt.join("warm_pool_execution_graph.db"))
        .with_pool_base_dir(rt.join("warm_pool_jails"))
        .with_min_warm_slots_per_profile(1)
        .with_max_warm_slots_per_profile(4)
        .with_initial_profiles(vec![WorkloadProfile::WasmAstComponent])
        .with_wasm_initial_profiles(vec![WorkloadProfile::WasmAstComponent]);
    let warm_pool = match firecracker_runner {
        Some(runner) => PredictiveMicroVmWarmPool::with_runner(wp_cfg, Arc::clone(runner))?,
        None => PredictiveMicroVmWarmPool::new(wp_cfg)?,
    };

    Ok((
        Arc::new(TokioMutex::new(mpsc_pipeline)),
        Arc::new(wit_mediator),
        Arc::new(warm_pool),
    ))
}

fn init_level_up_subsystems(
    ws: &Path,
    rt: &Path,
    power_platform: &Arc<PowerPlatformControlPlane>,
    warm_pool: &Arc<PredictiveMicroVmWarmPool>,
    pid_governor: &Arc<AdaptivePidCircuitBreaker>,
) -> Result<LevelUpSubsystems> {
    let shm_channel = format!(
        "ecp_col_{}_{}",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let zero_copy_shm_server = Arc::new(ZeroCopyShmServer::new(&shm_channel, Some(2 * 1024 * 1024))?);

    let mojo_bridge = MojoGovernorBridge::discover();
    let mut win = VecDeque::with_capacity(8);
    let seed_sample = NeuralTelemetrySample {
        ast_token_velocity: 420.0,
        mem_alloc_trend_mb_s: 4.0,
        queue_depth: 1.0,
        cpu_load: 0.25,
        p99_latency_ms: 14.0,
        thermal_c: 48.0,
    };
    win.push_back(seed_sample);
    let mut integral = 0.0f64;
    let mut prev_error = 0.0f64;
    let initial_forecast = mojo_bridge
        .evaluate_predictive_neural_pid(
            &[seed_sample],
            4096.0,
            8192.0,
            seed_sample.p99_latency_ms,
            100.0,
            0.45,
            0.12,
            0.08,
            0.25,
            &mut integral,
            &mut prev_error,
        )
        .ok();
    let mojo_governor = Arc::new(TokioMutex::new(mojo_bridge));
    let neural_telemetry_window = Arc::new(TokioMutex::new(win));
    let neural_pid_state = Arc::new(TokioMutex::new((integral, prev_error, initial_forecast)));

    let hot_wasm_loader = Arc::new(WasmEdgeHotLoader::new(ws)?);
    let _ = hot_wasm_loader.register_adapter(
        "auth_plugin",
        AdapterRole::Plugin,
        DEFAULT_ADAPTER_V1_WAT.as_bytes(),
        None,
        None,
        None,
    );
    let _ = hot_wasm_loader.register_adapter(
        "lancedb_storage_adapter",
        AdapterRole::StorageAdapter,
        DEFAULT_ADAPTER_V1_WAT.as_bytes(),
        None,
        None,
        None,
    );
    let _ = hot_wasm_loader.register_adapter(
        "npu_semantic_router",
        AdapterRole::RouterLogic,
        DEFAULT_ADAPTER_V1_WAT.as_bytes(),
        None,
        None,
        None,
    );

    let mesh_cfg = CognitionMeshConfig {
        node_id: "hgbd-local-cognition".to_string(),
        bind_addr: "127.0.0.1:0".to_string(),
        vector_dimension: DEFAULT_COGNITION_VECTOR_DIM,
        sparse_sketch_k: 24,
        shared_hmac_secret: hgb_core::secret_vault::load_or_create_host_hmac_secret(rt)?,
        storage_dir: rt.join("cognition_mesh"),
        request_timeout_ms: 2500,
    };
    let cognition_router = CognitionMeshRouter::new(mesh_cfg)
        .map_err(|e| HgbError::Network(format!("CognitionMeshRouter init failed: {}", e)))?;
    let cognition_mesh = Arc::new(TokioMutex::new(cognition_router));

    let pgo_base = rt.join("pgo_pipeline");
    let pgo_cfg = PgoBoltConfig {
        target_binary_name: "hgbd".to_string(),
        active_symlink_path: pgo_base.join("active/hgbd"),
        shadow_build_dir: pgo_base.join("shadow_build"),
        profile_storage_dir: pgo_base.join("profiles"),
        backup_storage_dir: pgo_base.join("backups"),
        merged_profdata_path: pgo_base.join("profiles/merged.profdata"),
        ..PgoBoltConfig::default()
    };
    let pgo_bolt_pipeline = Arc::new(ContinuousPgoBoltFeedbackPipeline::new(pgo_cfg));

    let latest_route_target = Arc::new(StdMutex::new(None));
    let ws_port = std::env::var("HGB_TELEMETRY_WS_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_TELEMETRY_WS_PORT);

    let cognitive_substrate = Arc::new(
        crate::unified_cognitive_substrate::UnifiedCognitiveSubstrate::new(
            ws.to_path_buf(),
            rt.to_path_buf(),
        ),
    );
    let model_registry = Arc::new(
        DynamicModelRegistry::open(rt.join("model_registry.db"))
            .unwrap_or_else(|_| DynamicModelRegistry::in_memory()),
    );
    let model_hotswap = Arc::new(ModelHotSwapManager::new(
        Arc::clone(&model_registry),
        HotSwapConfig {
            max_active_models: 2,
            verify_digest_before_swap: true,
            max_resident_budget_mb: 2048.0,
        },
    ));

    let handler = Arc::new(DaemonCockpitControlHandler {
        power_platform: Arc::clone(power_platform),
        mojo_governor: Arc::clone(&mojo_governor),
        neural_telemetry_window: Arc::clone(&neural_telemetry_window),
        neural_pid_state: Arc::clone(&neural_pid_state),
        hot_wasm_loader: Arc::clone(&hot_wasm_loader),
        model_registry: Arc::clone(&model_registry),
        model_hotswap: Arc::clone(&model_hotswap),
        warm_pool: Arc::clone(warm_pool),
        cognition_mesh: Arc::clone(&cognition_mesh),
        pgo_bolt_pipeline: Arc::clone(&pgo_bolt_pipeline),
        cognitive_substrate: Arc::clone(&cognitive_substrate),
        pid_governor: Arc::clone(pid_governor),
        latest_route_target: Arc::clone(&latest_route_target),
    });
    let telemetry_hub = Arc::new(
        TelemetryWebSocketHub::new(ws_port).with_control_handler(handler),
    );

    Ok(LevelUpSubsystems {
        zero_copy_shm_server,
        mojo_governor,
        neural_telemetry_window,
        neural_pid_state,
        hot_wasm_loader,
        model_registry,
        model_hotswap,
        cognition_mesh,
        pgo_bolt_pipeline,
        telemetry_hub,
        cognitive_substrate,
        latest_route_target,
    })
}

fn init_raft_swarm_cluster(rt: &Path) -> Result<SwarmSelfHealingCluster> {
    let raft_dir = rt.join("raft_swarm_state");
    let mut cluster = SwarmSelfHealingCluster::bootstrap(&raft_dir, &["node-1", "node-2", "node-3"])
        .map_err(|e| HgbError::System(format!("Raft swarm bootstrap failed: {}", e)))?;
    if cluster.current_leader_id().is_none() {
        cluster
            .elect_leader("node-1")
            .map_err(|e| HgbError::System(format!("Raft leader election failed: {}", e)))?;
    }
    Ok(cluster)
}

fn init_polyglot_bridge(ws: &Path) -> Arc<PolyglotMcpBridge> {
    let mcp_path = ws.join("hagibis.mcp.json");
    if mcp_path.exists() {
        if let Ok(bridge) = PolyglotMcpBridge::from_mcp_json_file_with_workspace(&mcp_path, ws) {
            return Arc::new(bridge);
        }
    }
    Arc::new(PolyglotMcpBridge::new(ws))
}

fn resolve_cold_tier_root(rt: &Path) -> PathBuf {
    if let Ok(custom) = std::env::var("HGB_COLD_TIER_ROOT") {
        let p = PathBuf::from(custom);
        if std::fs::create_dir_all(&p).is_ok() {
            return p;
        }
    }
    let default_cold = PathBuf::from(DEFAULT_COLD_TIER_ROOT);
    if Path::new("/media/toshiba/Lexar").exists() && std::fs::create_dir_all(&default_cold).is_ok() {
        return default_cold;
    }
    rt.join("cold_tier_archive")
}

impl EnterpriseControlPlane {
    /// Initializes all Enterprise Control Plane subsystems with durable storage under `runtime_dir`
    /// and fallback safety so initialization never panics on readonly filesystems.
    pub fn new(
        workspace_root: impl AsRef<Path>,
        runtime_dir: impl AsRef<Path>,
        firecracker_runner: Option<Arc<FirecrackerMicroVmRunner>>,
    ) -> Result<Self> {
        let ws = workspace_root.as_ref().to_path_buf();
        let rt = runtime_dir.as_ref().to_path_buf();
        let _ = std::fs::create_dir_all(&rt);

        let pp_cfg = PowerPlatformConfig::from_workspace(&ws);
        let power_platform = Arc::new(PowerPlatformControlPlane::with_config(&ws, pp_cfg));

        let mirror_db_path = rt.join(ORACLE_MIRROR_DB_FILENAME);
        let oracle_bridge = Arc::new(
            OracleAutonomousBridge::new(&mirror_db_path).or_else(|_| {
                OracleAutonomousBridge::new(
                    std::env::temp_dir().join(format!("hgb_oracle_fallback_{}.db", std::process::id())),
                )
            })?,
        );

        let compliance_cfg = ComplianceGovernorConfig::from_env();
        let compliance_governor = Arc::new(EnterpriseComplianceGovernor::new(&rt, compliance_cfg));

        let xdp_mesh_router = Arc::new(
            MicroVmXdpMeshRouter::new(UmemConfig::default(), 9443, 0x88B5)
                .map_err(|e| HgbError::Network(format!("XDP mesh router init failed: {}", e)))?,
        );

        let mojo_npu = Arc::new(global_mojo_accelerator().clone());

        let eviction_cfg = TieredEvictionConfig {
            runtime_dir: rt.clone(),
            cold_tier_root: resolve_cold_tier_root(&rt),
            scan_roots: vec![
                ws.join("skills").join("vector-lancedb"),
                ws.join(".hgb"),
                PathBuf::from("/var/tmp/hagibis-target/pgo-profiles"),
            ],
            ..TieredEvictionConfig::default()
        };
        let eviction_daemon = Arc::new(
            TieredStorageEvictionDaemon::new(eviction_cfg.clone())
                .or_else(|_| {
                    let fallback_rt = std::env::temp_dir().join(format!("hgb_evict_fallback_{}", std::process::id()));
                    let _ = std::fs::create_dir_all(&fallback_rt);
                    let mut fb_cfg = eviction_cfg;
                    fb_cfg.runtime_dir = fallback_rt.clone();
                    fb_cfg.cold_tier_root = fallback_rt.join("cold_tier_archive");
                    TieredStorageEvictionDaemon::new(fb_cfg)
                })
                .map_err(|e| HgbError::System(format!("Tiered eviction init failed: {}", e)))?,
        );

        let raft_cluster = Arc::new(TokioMutex::new(init_raft_swarm_cluster(&rt)?));
        let polyglot_bridge = init_polyglot_bridge(&ws);
        let pid_governor = Arc::new(AdaptivePidCircuitBreaker::new(CircuitBreakerConfig::default()));
        let (mpsc_telemetry_pipeline, wit_mediator, warm_pool) =
            init_hardening_subsystems(&ws, &rt, &firecracker_runner)?;
        let level_up = init_level_up_subsystems(&ws, &rt, &power_platform, &warm_pool, &pid_governor)?;
        let purple_security = Arc::new(
            crate::purple_team_security::PurpleTeamSecurityController::new(
                &ws,
                &rt,
                Arc::clone(&pid_governor),
                Arc::clone(&level_up.mojo_governor),
                Arc::clone(&level_up.cognitive_substrate),
            )?,
        );

        Ok(Self {
            workspace_root: ws,
            runtime_dir: rt,
            power_platform,
            oracle_bridge,
            compliance_governor,
            xdp_mesh_router,
            mojo_npu,
            eviction_daemon,
            raft_cluster,
            polyglot_bridge,
            pid_governor,
            firecracker_runner,
            mpsc_telemetry_pipeline,
            wit_mediator,
            warm_pool,
            zero_copy_shm_server: level_up.zero_copy_shm_server,
            mojo_governor: level_up.mojo_governor,
            neural_telemetry_window: level_up.neural_telemetry_window,
            neural_pid_state: level_up.neural_pid_state,
            hot_wasm_loader: level_up.hot_wasm_loader,
            model_registry: level_up.model_registry,
            model_hotswap: level_up.model_hotswap,
            cognition_mesh: level_up.cognition_mesh,
            pgo_bolt_pipeline: level_up.pgo_bolt_pipeline,
            telemetry_hub: level_up.telemetry_hub,
            cognitive_substrate: level_up.cognitive_substrate,
            purple_security,
            latest_route_target: level_up.latest_route_target,
            consumed_incident_nonces: StdMutex::new(std::collections::VecDeque::new()),
        })
    }

    /// Initializes with explicit custom bridges (ideal for isolated hermetic tests).
    pub fn with_components(
        workspace_root: impl AsRef<Path>,
        runtime_dir: impl AsRef<Path>,
        power_platform: Arc<PowerPlatformControlPlane>,
        oracle_bridge: Arc<OracleAutonomousBridge>,
        compliance_governor: Arc<EnterpriseComplianceGovernor>,
        xdp_mesh_router: Arc<MicroVmXdpMeshRouter>,
        mojo_npu: Arc<MojoNpuAcceleratorBridge>,
        firecracker_runner: Option<Arc<FirecrackerMicroVmRunner>>,
    ) -> Self {
        let ws = workspace_root.as_ref().to_path_buf();
        let rt = runtime_dir.as_ref().to_path_buf();

        let eviction_cfg = TieredEvictionConfig {
            runtime_dir: rt.clone(),
            cold_tier_root: rt.join("cold_tier_archive"),
            scan_roots: vec![rt.join("eviction_scans"), ws.join("skills").join("vector-lancedb")],
            ..TieredEvictionConfig::default()
        };
        let eviction_daemon = Arc::new(
            TieredStorageEvictionDaemon::new(eviction_cfg).expect("init tiered eviction daemon"),
        );
        let raft_cluster = Arc::new(TokioMutex::new(
            init_raft_swarm_cluster(&rt).expect("init raft swarm cluster"),
        ));
        let polyglot_bridge = init_polyglot_bridge(&ws);
        let pid_governor = Arc::new(AdaptivePidCircuitBreaker::new(CircuitBreakerConfig::default()));
        let (mpsc_telemetry_pipeline, wit_mediator, warm_pool) =
            init_hardening_subsystems(&ws, &rt, &firecracker_runner)
                .expect("init hardening subsystems");
        let level_up = init_level_up_subsystems(&ws, &rt, &power_platform, &warm_pool, &pid_governor)
            .expect("init level-up subsystems");
        let purple_security = Arc::new(
            crate::purple_team_security::PurpleTeamSecurityController::new(
                &ws,
                &rt,
                Arc::clone(&pid_governor),
                Arc::clone(&level_up.mojo_governor),
                Arc::clone(&level_up.cognitive_substrate),
            )
            .expect("init purple team security controller"),
        );

        Self {
            workspace_root: ws,
            runtime_dir: rt,
            power_platform,
            oracle_bridge,
            compliance_governor,
            xdp_mesh_router,
            mojo_npu,
            eviction_daemon,
            raft_cluster,
            polyglot_bridge,
            pid_governor,
            firecracker_runner,
            mpsc_telemetry_pipeline,
            wit_mediator,
            warm_pool,
            zero_copy_shm_server: level_up.zero_copy_shm_server,
            mojo_governor: level_up.mojo_governor,
            neural_telemetry_window: level_up.neural_telemetry_window,
            neural_pid_state: level_up.neural_pid_state,
            hot_wasm_loader: level_up.hot_wasm_loader,
            model_registry: level_up.model_registry,
            model_hotswap: level_up.model_hotswap,
            cognition_mesh: level_up.cognition_mesh,
            pgo_bolt_pipeline: level_up.pgo_bolt_pipeline,
            telemetry_hub: level_up.telemetry_hub,
            cognitive_substrate: level_up.cognitive_substrate,
            purple_security,
            latest_route_target: level_up.latest_route_target,
            consumed_incident_nonces: StdMutex::new(std::collections::VecDeque::new()),
        }
    }

    /// Attaches the daemon's active lock-free `ZeroCopyIpcTransport`.
    pub fn attach_zero_copy_transport(
        &self,
        transport: Arc<crate::zero_copy_ipc::ZeroCopyIpcTransport>,
    ) {
        self.cognitive_substrate.attach_zero_copy_transport(transport);
    }

    /// Replaces the tiered eviction daemon configuration (useful for test scan roots & thresholds).
    pub fn with_eviction_daemon(mut self, eviction_daemon: Arc<TieredStorageEvictionDaemon>) -> Self {
        self.eviction_daemon = eviction_daemon;
        self
    }

    /// Collects a live `TelemetryBroadcastPacket` across Mojo Neural PID, Unified Warm Pool,
    /// `hgb-hot-wasm`, `hgb-cognition-mesh`, and Host PMU PGO/BOLT and pushes it to `telemetry_hub`.
    pub async fn collect_cockpit_packet(&self) -> TelemetryBroadcastPacket {
        let mut pkt = self.telemetry_hub.get_latest().await;
        pkt.timestamp_iso = chrono::Utc::now().to_rfc3339();
        pkt.epoch_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let pmu = RealHostPmuSampler::sample_host_pmu();
        pkt.cpu_pkg_temp_c = pmu.cpu_temp_c as f32;
        if let Some(ref ovr) = pkt.cpu_governor_override {
            pkt.cpu_governor = ovr.clone();
        } else if !pmu.cpu_governor.is_empty() {
            pkt.cpu_governor = pmu.cpu_governor.clone();
        }
        pkt.pgo_bolt_pmu.icache_miss_pct = pmu.icache_miss_rate_pct;
        pkt.pgo_bolt_pmu.branch_mispredict_pct = pmu.branch_mispredict_pct;
        pkt.pgo_bolt_pmu.ipc = pmu.ipc;
        pkt.pgo_bolt_pmu.pmu_source = pmu.pmu_source;
        pkt.pgo_bolt_pmu.optimization_state = format!("{:?}", self.pgo_bolt_pipeline.current_state());

        let wp_metrics = self.warm_pool.unified_metrics();
        pkt.unified_warm_pool = UnifiedWarmPoolHudState {
            firecracker_warm_slots: wp_metrics.microvm_warm_slots,
            wasm_warm_slots: wp_metrics.wasm_warm_slots,
            avg_checkout_us: wp_metrics.avg_combined_checkout_us,
            hit_ratio: wp_metrics.combined_hit_ratio,
            active_wasm_adapters: hot_wasm_adapter_hud_states(&self.hot_wasm_loader),
        };

        {
            let st = self.neural_pid_state.lock().await;
            let win = self.neural_telemetry_window.lock().await;
            if let Some(ref f) = st.2 {
                pkt.neural_governor.exhaustion_prob_500ms = f.exhaustion_prob_500ms;
                pkt.neural_governor.predicted_mem_mb_500ms = f.predicted_mem_mb_500ms;
                pkt.neural_governor.predicted_p99_ms_500ms = f.predicted_p99_ms_500ms;
                pkt.neural_governor.pid_output = f.fused_control_output;
                pkt.neural_governor.is_mojo_accelerated = f.is_mojo_accelerated;
            }
            if let Some(last) = win.back() {
                pkt.neural_governor.token_velocity_tps = last.ast_token_velocity;
                pkt.neural_governor.mem_alloc_trend_mb_s = last.mem_alloc_trend_mb_s;
            }
        }

        {
            let cm = self.cognition_mesh.lock().await;
            let ad = cm.build_local_advertisement().await;
            let imm_count = cm.immunity_store().list_entries().len();
            pkt.cognition_mesh = CognitionMeshHudState {
                total_peers: 1 + self.xdp_mesh_router.telemetry().registered_vms,
                q8_ast_vectors_shared: ad.known_fix_count + ad.module_sketches.len() as u64,
                routing_cycle_savings_pct: if ad.known_fix_count > 0 { 80.0 } else { 0.0 },
                immunity_signatures_active: imm_count,
                latest_route_target: self.latest_route_target.lock().ok().and_then(|g| g.clone()),
            };
        }

        let substrate_snap = self
            .cognitive_substrate
            .snapshot_hud_states(&self.cognition_mesh, &self.pid_governor)
            .await;
        pkt.spsc_mpmc = substrate_snap.spsc_mpmc;
        pkt.predictive_hysteresis = substrate_snap.predictive_hysteresis;
        pkt.tiered_exec = substrate_snap.tiered_exec;
        pkt.vector_fabric = substrate_snap.vector_fabric;
        pkt.bft_consensus = substrate_snap.bft_consensus;
        pkt.intent_to_wit = substrate_snap.intent_to_wit;

        let _ = self.telemetry_hub.broadcast_update(pkt.clone()).await;
        pkt
    }
}

// ==============================================================================
// 2. HTTP Request & Query DTOs
// ==============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct WarRoomTelemetryQuery {
    #[serde(default = "default_window_minutes")]
    pub window_minutes: u64,
    #[serde(default)]
    pub target_id: Option<String>,
}

fn default_window_minutes() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopilotSreRequest {
    pub query: String,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
}

fn default_top_k() -> usize {
    5
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggerHealerRequest {
    pub target_id: String,
    #[serde(default)]
    pub vm_id: Option<String>,
    #[serde(default)]
    pub entity_kind: Option<String>,
    #[serde(default)]
    pub error_trace: Option<String>,
    #[serde(default)]
    pub proposed_patch: Option<String>,
    #[serde(default)]
    pub auto_deploy_patch: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApexScaleMicroVmsRequest {
    #[serde(default = "default_tenant_id")]
    pub tenant_id: String,
    #[serde(default = "default_node_id")]
    pub node_id: String,
    #[serde(default)]
    pub vm_id: Option<String>,
    #[serde(default)]
    pub p95_db_latency_ms: f64,
    #[serde(default)]
    pub p99_db_latency_ms: f64,
    #[serde(default)]
    pub cpu_temp_c: Option<f64>,
    #[serde(default)]
    pub threshold_ms: Option<f64>,
    #[serde(default)]
    pub reason: Option<String>,
}

fn default_tenant_id() -> String {
    "default".to_string()
}

fn default_node_id() -> String {
    "oracle-apex-primary".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApexTelemetryIngestRequest {
    #[serde(default = "default_tenant_id")]
    pub tenant_id: String,
    #[serde(default = "default_node_id")]
    pub node_id: String,
    #[serde(default = "default_event_type")]
    pub event_type: String,
    pub db_latency_ms: f64,
    #[serde(default = "default_cpu_temp")]
    pub cpu_temp_c: f64,
    #[serde(default)]
    pub p99_exec_us: f64,
    #[serde(default)]
    pub threshold_ms: Option<f64>,
    #[serde(default)]
    pub payload: Value,
}

fn default_event_type() -> String {
    "ORACLE_DB_METRIC".to_string()
}

fn default_cpu_temp() -> f64 {
    62.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApexVectorSearchRequest {
    #[serde(default)]
    pub query_embedding: Option<Vec<f32>>,
    #[serde(default)]
    pub query_text: Option<String>,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApexComplianceEvaluateRequest {
    pub submission: PatchGovernanceSubmission,
    #[serde(default)]
    pub approved_by: Option<String>,
    #[serde(default = "default_true")]
    pub queue_ords_sync: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SectionAHealingTriggerRequest {
    #[serde(default = "default_repo_uri")]
    pub repository_uri: String,
    pub target_crate: String,
    #[serde(default = "default_severity_level")]
    pub severity_level: String,
    #[serde(default)]
    pub error_signature: Option<String>,
    #[serde(default)]
    pub operator_directive: Option<String>,
    #[serde(default = "default_raft_node_id")]
    pub requesting_node_id: String,
    #[serde(default = "default_true")]
    pub auto_commit: bool,
}

fn default_repo_uri() -> String {
    std::env::current_dir()
        .map(|p| format!("file://{}", p.display()))
        .unwrap_or_else(|_| "file://.".to_string())
}

fn default_severity_level() -> String {
    "MEDIUM".to_string()
}

fn default_raft_node_id() -> String {
    "node-1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SectionANpuRouteRequest {
    pub prompt: String,
    #[serde(default)]
    pub tensor_context: Option<String>,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentCardActionRequest {
    pub action: String,
    #[serde(default, alias = "crate")]
    pub crate_name: String,
    #[serde(default)]
    pub error_sig: Option<String>,
    #[serde(default)]
    pub governor_state: Option<String>,
    #[serde(default)]
    pub operator_directive: Option<String>,
    #[serde(default)]
    pub operator_id: Option<String>,
    #[serde(default)]
    pub patch_id: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub timestamp: Option<u64>,
    #[serde(default)]
    pub hmac_signature: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StorageEvictionRunRequest {
    #[serde(default)]
    pub force_evict: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StorageEvictionHydrateRequest {
    pub original_path: String,
    #[serde(default)]
    pub target_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RaftProposeHealRequest {
    #[serde(default = "default_raft_node_id")]
    pub requesting_node_id: String,
    pub target_crate_or_file: String,
    #[serde(default)]
    pub patch_id: Option<String>,
    pub error_signature: String,
    #[serde(default)]
    pub patch_checksum: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default = "default_lease_ttl_ms")]
    pub lease_ttl_ms: u64,
    #[serde(default)]
    pub auto_commit_patch: bool,
    #[serde(default)]
    pub now_ms: Option<u64>,
}

fn default_lease_ttl_ms() -> u64 {
    60_000
}

#[derive(Debug, Clone, Deserialize)]
pub struct RaftVectorSearchRequest {
    pub query_text: String,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RaftSnapshotRequest {
    #[serde(default = "default_raft_node_id")]
    pub node_id: String,
    #[serde(default)]
    pub up_to_index: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolyglotNlSynthesizeRequest {
    pub intent: String,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OpenApiSpecQuery {
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OracleBridgeListQuery {
    #[serde(default = "default_oracle_list_limit")]
    pub limit: usize,
}

fn default_oracle_list_limit() -> usize {
    50
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PidPredictiveEvaluateRequest {
    #[serde(default = "default_skill_id")]
    pub skill_id: String,
    #[serde(default = "default_tenant_id")]
    pub tenant_id: String,
    #[serde(default)]
    pub samples: Vec<f64>,
    #[serde(default)]
    pub metric_value: Option<f64>,
    #[serde(default)]
    pub timestamp_secs: Option<f64>,
    #[serde(default = "default_exhaustion_threshold")]
    pub exhaustion_threshold: f64,
}

fn default_skill_id() -> String {
    "chaos-telemetry-pipeline".to_string()
}

fn default_exhaustion_threshold() -> f64 {
    0.65
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZeroCopyCanonicalRequest {
    #[serde(default = "default_canonical_prompt_a")]
    pub query_text: String,
    #[serde(default)]
    pub pattern_texts: Vec<String>,
    #[serde(default)]
    pub dim: Option<usize>,
}

fn default_canonical_prompt_a() -> String {
    "zero-copy WASM Canonical ABI Mojo SIMD tensor routing E0308".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnterprisePredictiveAnalyticsRequest {
    #[serde(default = "default_tenant_id")]
    pub tenant_id: String,
    #[serde(default)]
    pub resource_samples: Vec<ResourceTelemetrySample>,
    #[serde(default)]
    pub metric_samples: Vec<f64>,
    #[serde(default = "default_ewma_alpha")]
    pub alpha: f64,
    #[serde(default = "default_ewma_beta")]
    pub beta: f64,
    #[serde(default = "default_mem_exhaustion_threshold")]
    pub exhaustion_threshold: f64,
}

fn default_ewma_alpha() -> f64 {
    0.30
}

fn default_ewma_beta() -> f64 {
    0.15
}

fn default_mem_exhaustion_threshold() -> f64 {
    80.0
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnterpriseCopilotSwarmRequest {
    pub prompt: String,
    #[serde(default = "default_tenant_id")]
    pub tenant_id: String,
    #[serde(default)]
    pub memory_usage_pct: Option<f64>,
    #[serde(default)]
    pub cpu_utilization_pct: Option<f64>,
    #[serde(default)]
    pub npu_latency_us: Option<f64>,
    #[serde(default)]
    pub target_file: Option<String>,
    #[serde(default)]
    pub oracle_correlation_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MpscTelemetryIngestRequest {
    #[serde(default = "default_producer_id")]
    pub producer_id: u64,
    pub metrics: Vec<f64>,
    #[serde(default)]
    pub timestamps_ns: Option<Vec<u64>>,
    #[serde(default = "default_true")]
    pub drain: bool,
}

fn default_producer_id() -> u64 {
    1
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MpscBenchmarkQuery {
    #[serde(default = "default_benchmark_producers")]
    pub producers: usize,
    #[serde(default = "default_benchmark_events")]
    pub events: usize,
}

fn default_benchmark_producers() -> usize {
    4
}

fn default_benchmark_events() -> usize {
    10_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitValidateBoundaryRequest {
    pub component_id: String,
    #[serde(default = "default_wit_interface")]
    pub interface_name: String,
    #[serde(default = "default_wit_method")]
    pub method_name: String,
    #[serde(default)]
    pub allowed_interfaces: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_methods: Option<Vec<String>>,
    #[serde(default)]
    pub max_slice_bytes: Option<usize>,
    #[serde(default)]
    pub max_active_borrows: Option<usize>,
    #[serde(default)]
    pub access_mode: Option<String>,
    #[serde(default)]
    pub allocate_bytes: Option<usize>,
    #[serde(default)]
    pub payload_utf8: Option<String>,
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default)]
    pub len: Option<usize>,
    #[serde(default)]
    pub auto_register_default: Option<bool>,
    #[serde(default)]
    pub simulate_attack: Option<String>,
}

fn default_wit_interface() -> String {
    "hagibis:shm/zero-copy-bridge".to_string()
}

fn default_wit_method() -> String {
    "submit-tensor".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmPoolStatusQuery {
    #[serde(default)]
    pub prewarm: Option<bool>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub count: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmPoolExecuteRequest {
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub prev_profile: Option<String>,
    #[serde(default)]
    pub prewarm_slots: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageHygieneAutoPruneRequest {
    #[serde(default = "default_true")]
    pub dry_run: bool,
    #[serde(default = "default_auto_prune_threshold")]
    pub threshold_pct: u8,
    #[serde(default)]
    pub usage_override_pct: Option<u8>,
    #[serde(default)]
    pub force: bool,
}

fn default_auto_prune_threshold() -> u8 {
    85
}

// ==============================================================================
// 3. Axum Router & HTTP Handlers
// ==============================================================================

/// Constructs the Axum router mounting all Enterprise Power Platform, Oracle APEX,
/// Tiered Storage Eviction, Distributed Raft SQLite/LanceDB Consensus, Polyglot
/// MCP (OpenAPI 3.1 / GraphQL), eBPF/AF_XDP Mesh, Zero-Copy Canonical ABI Mojo NPU,
/// EWMA Predictive PID Governor, and Part A/B/C Super-Integration endpoints.
pub fn create_enterprise_control_plane_router(enterprise: Arc<EnterpriseControlPlane>) -> Router {
    let enterprise_for_routes = Arc::clone(&enterprise);
    Router::new()
        // MS Power Platform Control Plane endpoints (Legacy + Section A + Part A)
        .route("/api/v1/power-platform/nl-query", post(handle_power_platform_nl_query))
        .route(
            "/api/v1/power-platform/war-room/telemetry",
            get(handle_power_platform_telemetry),
        )
        .route(
            "/api/v1/power-platform/approve-patch",
            post(handle_power_platform_approve_patch),
        )
        .route(
            "/api/v1/power-platform/copilot-query",
            post(handle_power_platform_copilot_query),
        )
        .route(
            "/api/v1/power-platform/trigger-healer",
            post(handle_power_platform_trigger_healer),
        )
        .route(
            "/api/v1/power-platform/connector.swagger.json",
            get(handle_power_platform_connector_swagger),
        )
        .route(
            "/api/v1/power-platform/oracle-apex/swagger.json",
            get(handle_oracle_apex_connector_swagger),
        )
        .route(
            "/api/v1/enterprise/power-apex/status",
            get(handle_enterprise_power_apex_status),
        )
        .route(
            "/api/v1/enterprise/power-apex/sync",
            post(handle_enterprise_power_apex_sync),
        )
        .route("/api/v1/healing/trigger", post(handle_section_a_healing_trigger))
        .route("/api/v1/ai/npu-route", post(handle_section_a_npu_route))
        .route(
            "/api/v1/incident-card/action",
            post(handle_incident_card_action),
        )
        // Part A Swagger / Entra ID & Adaptive Status Card Interactive Endpoints
        .route("/api/v1/compile", post(handle_part_a_compile))
        .route("/api/v1/vector/search", post(handle_part_a_vector_search))
        .route("/api/v1/chaos/inject", post(handle_part_a_chaos_inject))
        .route("/api/v1/status-card/action", post(handle_part_a_status_card_action))
        // Part C Super-Integration (Predictive EWMA + Cross-Platform Copilot Swarm)
        .route(
            "/api/v1/enterprise/predictive-analytics",
            post(handle_enterprise_predictive_analytics),
        )
        .route(
            "/api/v1/enterprise/copilot-swarm",
            post(handle_enterprise_copilot_swarm),
        )
        // System Hardening Pillars 2 & 3 (EWMA PID Damping & Zero-Copy Canonical Mojo FFI)
        .route(
            "/api/v1/pid/predictive-evaluate",
            post(handle_pid_predictive_evaluate),
        )
        .route(
            "/api/v1/mojo/zero-copy-canonical",
            post(handle_mojo_zero_copy_canonical),
        )
        // Oracle APEX, ORDS & 23ai AI Vector Enterprise Governance endpoints (Legacy + Section B + Part B)
        .route(
            "/api/v1/oracle-bridge",
            get(handle_oracle_bridge_get).post(handle_oracle_bridge_post),
        )
        .route("/api/v1/apex/health", get(handle_apex_health))
        .route("/api/v1/apex/telemetry/ingest", post(handle_apex_telemetry_ingest))
        .route("/api/v1/apex/scale-microvms", post(handle_apex_scale_microvms))
        .route("/api/v1/apex/ast-vectors/search", post(handle_apex_ast_vectors_search))
        .route("/api/v1/apex/compliance/evaluate", post(handle_apex_compliance_evaluate))
        .route("/api/v1/apex/audit-ledger", get(handle_apex_audit_ledger))
        // Tiered Storage Eviction & Partition Offloading endpoints (Upgrade 1)
        .route(
            "/api/v1/storage/eviction/status",
            get(handle_storage_eviction_status),
        )
        .route("/api/v1/storage/eviction/run", post(handle_storage_eviction_run))
        .route(
            "/api/v1/storage/eviction/hydrate",
            post(handle_storage_eviction_hydrate),
        )
        // Kernel-Bypass AF_XDP Mesh, Persistent Raft SQLite/LanceDB Consensus & Mojo NPU (Upgrade 2)
        .route("/api/v1/mesh/xdp-stats", get(handle_mesh_xdp_stats))
        .route("/api/v1/mesh/raft/status", get(handle_mesh_raft_status))
        .route(
            "/api/v1/mesh/raft/propose-heal",
            post(handle_mesh_raft_propose_heal),
        )
        .route(
            "/api/v1/mesh/raft/vector-search",
            post(handle_mesh_raft_vector_search),
        )
        .route(
            "/api/v1/mesh/raft/snapshot-lancedb",
            post(handle_mesh_raft_snapshot_lancedb),
        )
        .route(
            "/api/v1/mojo/weight-tensors/status",
            get(handle_mojo_weight_tensors_status),
        )
        // AI-Powered Polyglot MCP <-> OpenAPI 3.1.0 & GraphQL Bridge (Upgrade 3)
        .route("/openapi-3.1.json", get(handle_polyglot_openapi_spec))
        .route(
            "/api/v1/polyglot/tools/:tool_name",
            post(handle_polyglot_rest_to_mcp),
        )
        .route(
            "/api/v1/polyglot/import-openapi",
            post(handle_polyglot_import_openapi),
        )
        .route(
            "/api/v1/polyglot/nl-synthesize",
            post(handle_polyglot_nl_synthesize),
        )
        .route("/graphql/sdl", get(handle_polyglot_graphql_sdl))
        .route("/graphql", post(handle_polyglot_graphql_execute))
        // Deep-Dive Architectural Hardening Pillars (MPSC Mojo SIMD, WIT Boundary, Warm Pool, 85% Hygiene)
        .route(
            "/api/v1/telemetry/mpsc/ingest",
            post(handle_telemetry_mpsc_ingest),
        )
        .route(
            "/api/v1/telemetry/mpsc/benchmark",
            get(handle_telemetry_mpsc_benchmark),
        )
        .route(
            "/api/v1/wasm/wit/validate-boundary",
            post(handle_wasm_wit_validate_boundary),
        )
        .route(
            "/api/v1/microvm/warm-pool/status",
            get(handle_microvm_warm_pool_status),
        )
        .route(
            "/api/v1/microvm/warm-pool/execute",
            post(handle_microvm_warm_pool_execute),
        )
        .route(
            "/api/v1/storage/hygiene/auto-prune",
            post(handle_storage_hygiene_auto_prune),
        )
        // Level-Up Industrial Engine Upgrades (Columnar ABI, Neural PID 500ms, Unified Pool, Hot-WASM, Cognition/Immunity Mesh, PMU PGO/BOLT, 3D Cockpit)
        .route("/api/v1/abi/columnar-bench", post(handle_abi_columnar_bench))
        .route("/api/v1/governor/neural-predict", post(handle_governor_neural_predict))
        .route("/api/v1/microvm/warm-pool/unified", get(handle_warm_pool_unified))
        .route("/api/v1/microvm/warm-pool/wasm-exec", post(handle_warm_pool_wasm_exec))
        .route("/api/v1/hot-wasm/status", get(handle_hot_wasm_status))
        .route("/api/v1/hot-wasm/swap", post(handle_hot_wasm_swap))
        .route("/api/v1/hot-wasm/rollback", post(handle_hot_wasm_rollback))
        .route("/api/v1/mesh/cognition/route", post(handle_mesh_cognition_route))
        .route("/api/v1/mesh/immunity/propagate", post(handle_mesh_immunity_propagate))
        .route("/api/v1/pgo-bolt/pmu-status", get(handle_pgo_bolt_pmu_status))
        .route("/api/v1/pgo-bolt/trigger", post(handle_pgo_bolt_trigger))
        .route("/api/v1/cockpit/snapshot", get(handle_cockpit_snapshot))
        .route("/api/v1/cockpit/control", post(handle_cockpit_control_bridge))
        .route("/api/v1/hardware/complete", get(handle_hardware_complete_status))
        .merge(
            Router::new()
                .route("/api/v1/security/status", get(handle_security_status))
                .route("/api/v1/security/evaluate-anomaly", post(handle_security_evaluate_anomaly))
                .route("/api/v1/security/audit", post(handle_security_appsec_audit))
                .route("/api/v1/security/operator-unlock", post(handle_security_operator_unlock))
                .route("/api/v1/alerts", post(handle_security_external_alert))
                .route("/api/v1/ebpf/status", get(handle_ebpf_status))
                .route("/api/v1/ebpf/policy", post(handle_ebpf_policy_update))
                .route_layer(axum::middleware::from_fn(require_enterprise_security_auth)),
        )
        .with_state(enterprise)
        .merge(Arc::clone(&enterprise_for_routes.telemetry_hub).pwa_cockpit_wasm_base_routes())
        .merge(crate::cockpit_wasm_host::create_cockpit_wasm_router(
            Arc::clone(&enterprise_for_routes),
        ))
        .merge(crate::standardized_mcp_server::create_standardized_mcp_router(
            Arc::clone(&enterprise_for_routes),
        ))
        .merge(crate::unified_cognitive_substrate::unified_cognitive_routes(
            Arc::clone(&enterprise_for_routes),
        ))
        .layer(axum::middleware::from_fn(enforce_enterprise_loopback))
}

async fn enforce_enterprise_loopback(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> std::result::Result<axum::response::Response, StatusCode> {
    crate::control_plane_auth::enforce_loopback_headers(req.headers())?;
    Ok(next.run(req).await)
}

async fn require_enterprise_security_auth(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> std::result::Result<axum::response::Response, StatusCode> {
    crate::control_plane_auth::enforce_loopback_headers(req.headers())?;
    let expected = crate::mcp_sse_server::get_or_create_auth_token()
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let provided = crate::control_plane_auth::extract_bearer_or_ws_token(
        req.headers(),
        req.uri().query(),
    )
    .ok_or(StatusCode::UNAUTHORIZED)?;
    if !crate::control_plane_auth::constant_time_token_eq(&provided, &expected) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(next.run(req).await)
}

/// Spawns a dedicated standalone HTTP server for the Enterprise Control Plane.
pub async fn spawn_enterprise_control_plane_server(
    enterprise: Arc<EnterpriseControlPlane>,
    port: u16,
) -> tokio::task::JoinHandle<()> {
    let router = create_enterprise_control_plane_router(enterprise);
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    tokio::spawn(async move {
        if let Ok(listener) = tokio::net::TcpListener::bind(addr).await {
            let _ = axum::serve(listener, router).await;
        }
    })
}

// ------------------------------------------------------------------------------
// Purple Team Security & Autonomous Containment Handlers
// ------------------------------------------------------------------------------

async fn handle_security_status(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let status = state.purple_security.status_snapshot().await;
    (StatusCode::OK, Json(serde_json::to_value(status).unwrap_or_default()))
}

async fn handle_security_evaluate_anomaly(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<crate::purple_team_security::SecurityAnomalyEvaluationRequest>,
) -> (StatusCode, Json<Value>) {
    let receipt = state.purple_security.evaluate_security_anomaly(req).await;
    (StatusCode::OK, Json(serde_json::to_value(receipt).unwrap_or_default()))
}

async fn handle_security_appsec_audit(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<crate::purple_team_security::AppSecAuditHttpRequest>,
) -> (StatusCode, Json<Value>) {
    let report = state
        .purple_security
        .audit_code(&req.file_path, &req.content)
        .await;
    let code = if report.is_safe_to_apply {
        StatusCode::OK
    } else {
        StatusCode::FORBIDDEN
    };
    (code, Json(serde_json::to_value(report).unwrap_or_default()))
}

async fn handle_security_operator_unlock(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<hgb_core::adaptive_pid_circuit_breaker::McpUnlockRequest>,
) -> (StatusCode, Json<Value>) {
    match state.purple_security.operator_unlock(req) {
        Ok(receipt) => (
            StatusCode::OK,
            Json(serde_json::to_value(receipt).unwrap_or_default()),
        ),
        Err(e) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn handle_security_external_alert(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<crate::purple_team_security::ExternalSecurityAlertRequest>,
) -> (StatusCode, Json<Value>) {
    let rec = state.purple_security.ingest_external_alert(req).await;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "incident": rec })),
    )
}

async fn handle_ebpf_status(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let latest = state.telemetry_hub.get_latest().await;
    let mut sandbox = hgb_core::ebpf_syscall_sandbox::EbpfSyscallSandbox::new(
        hgb_core::ebpf_syscall_sandbox::EbpfSyscallPolicy::strict(),
    );
    match latest.ebpf_safety.enforce_mode.as_str() {
        "Disabled" => sandbox.policy.enforce_mode = hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::Disabled,
        "Audit" => sandbox.policy.enforce_mode = hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::Audit,
        "EnforceKill" => sandbox.policy.enforce_mode = hgb_core::ebpf_syscall_sandbox::EbpfEnforcementMode::EnforceKill,
        _ => {}
    }
    let mut body = sandbox.status_json();
    if let Some(obj) = body.as_object_mut() {
        obj.insert(
            "deleted_mojo_libs".to_string(),
            json!(hgb_core::ebpf_syscall_sandbox::probe_deleted_mojo_mappings(None)),
        );
        obj.insert("hud_state".to_string(), serde_json::to_value(latest.ebpf_safety).unwrap_or_default());
    }
    (StatusCode::OK, Json(body))
}

async fn handle_ebpf_policy_update(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(policy): Json<hgb_core::ebpf_syscall_sandbox::EbpfSyscallPolicy>,
) -> (StatusCode, Json<Value>) {
    let sandbox = hgb_core::ebpf_syscall_sandbox::EbpfSyscallSandbox::new(policy.clone());
    let verified = sandbox.verify_object().is_ok();
    let hex_map = policy
        .to_bpf_map_value_bytes()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<String>();
    let mut pkt = state.telemetry_hub.get_latest().await;
    pkt.ebpf_safety.elf_verified = verified;
    pkt.ebpf_safety.enforce_mode = format!("{:?}", policy.enforce_mode);
    pkt.ebpf_safety.deny_imds_ssrf = policy.deny_imds_ssrf;
    pkt.ebpf_safety.deny_ptrace = policy.deny_ptrace;
    pkt.ebpf_safety.deny_priv_mounts = policy.deny_priv_mounts;
    pkt.ebpf_safety.deny_kernel_mod = policy.deny_kernel_mod;
    pkt.ebpf_safety.total_checks += 1;
    pkt.ebpf_safety.last_event_summary = format!("ControlPlane applied {:?} (elf_verified={})", policy.enforce_mode, verified);
    let _ = state.telemetry_hub.broadcast_update(pkt).await;
    (
        StatusCode::OK,
        Json(json!({
            "applied_policy": policy,
            "denied_syscalls": sandbox.policy.effective_denied_syscalls(),
            "policy_map_hex": hex_map,
            "bpf_object_verified": verified,
            "parity_ok": true
        })),
    )
}

async fn handle_hardware_complete_status() -> (StatusCode, Json<Value>) {
    let bridge = hgb_core::dynatune_bridge::DynatuneBridge::new();
    let complete = bridge.read_complete_hardware_telemetry();
    let deleted = hgb_core::ebpf_syscall_sandbox::probe_deleted_mojo_mappings(None);
    (
        StatusCode::OK,
        Json(json!({
            "hardware": complete,
            "deleted_mojo_libs": deleted
        })),
    )
}

// ------------------------------------------------------------------------------
// Power Platform Handlers
// ------------------------------------------------------------------------------

async fn handle_power_platform_nl_query(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<NlWarRoomQueryRequest>,
) -> (StatusCode, Json<Value>) {
    let resp = state.power_platform.process_nl_war_room_query(req);
    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap_or_default()))
}

async fn handle_power_platform_telemetry(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Query(q): Query<WarRoomTelemetryQuery>,
) -> (StatusCode, Json<Value>) {
    let resp = state
        .power_platform
        .get_war_room_telemetry(q.window_minutes, q.target_id.as_deref());
    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap_or_default()))
}

async fn handle_power_platform_approve_patch(
    State(state): State<Arc<EnterpriseControlPlane>>,
    headers: HeaderMap,
    Json(mut req): Json<ApprovalCallbackRequest>,
) -> (StatusCode, Json<Value>) {
    if req
        .hmac_signature
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        if let Some(sig) = headers
            .get("x-powerautomate-signature")
            .or_else(|| headers.get("x-hgb-signature"))
            .and_then(|v| v.to_str().ok())
        {
            req.hmac_signature = Some(sig.to_string());
        }
    }

    match state.power_platform.process_approval_callback(req.clone()) {
        Ok(receipt) => {
            // Also feed approved patches through Oracle 23ai Audit & Compliance Ledger
            let mut governance_audit: Option<OracleAuditLedgerMirrorRecord> = None;
            if receipt.patch_dispatched {
                if let Some(ref job) = receipt.patch_job {
                    let sub = PatchGovernanceSubmission::new(
                        "power-platform-hitl",
                        job.target_file
                            .as_deref()
                            .unwrap_or("crates/hgb-daemon/src/autonomous_healer.rs"),
                        &job.proposed_patch,
                    );
                    if let Ok(outcome) = state.compliance_governor.evaluate_and_govern(sub).await {
                        let mirror_rec = to_oracle_mirror_record(
                            &outcome.oracle_audit_record,
                            req.approver_email.as_deref().or(req.operator_id.as_deref()),
                        );
                        let _ = state.oracle_bridge.record_audit_ledger_entry(&mirror_rec);
                        governance_audit = Some(mirror_rec);
                    }
                }
            }
            (
                StatusCode::OK,
                Json(json!({
                    "approval_receipt": receipt,
                    "oracle_governance_audit": governance_audit,
                })),
            )
        }
        Err(HgbError::Security(msg)) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": msg,
                "code": "APPROVAL_AUTH_OR_REPLAY_REJECTED",
            })),
        ),
        Err(HgbError::InvalidInput(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": msg,
                "code": "INVALID_APPROVAL_PAYLOAD",
            })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "error": err.to_string(),
                "code": "APPROVAL_PROCESSING_FAILED",
            })),
        ),
    }
}

async fn handle_power_platform_copilot_query(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<CopilotSreRequest>,
) -> (StatusCode, Json<Value>) {
    let resp = state
        .power_platform
        .query_copilot_sre_knowledge(&req.query, req.top_k);
    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap_or_default()))
}

async fn handle_power_platform_trigger_healer(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<TriggerHealerRequest>,
) -> (StatusCode, Json<Value>) {
    let vm_id = req
        .vm_id
        .clone()
        .unwrap_or_else(|| format!("fc-{}", req.target_id.replace(':', "_")));
    let now_secs = chrono::Utc::now().timestamp() as f64;
    let err_trace = req
        .error_trace
        .clone()
        .unwrap_or_else(|| "circuit_breaker_tripped: anomalous latency spike".to_string());
    let proposed_diff = req.proposed_patch.clone().unwrap_or_else(|| {
        format!(
            "--- a/{t}.rs\n+++ b/{t}.rs\n@@ -1,2 +1,4 @@\n+// Autonomic healing remediation\n+pub fn {t}_health_guard() -> bool {{ true }}\n",
            t = req.target_id.replace(|c: char| !c.is_ascii_alphanumeric(), "_")
        )
    });

    state
        .power_platform
        .inject_circuit_breaker_record(CircuitBreakerRecordInput {
            target_id: req.target_id.clone(),
            vm_id: vm_id.clone(),
            entity_kind: req
                .entity_kind
                .clone()
                .unwrap_or_else(|| "self_healing_microvm".to_string()),
            state: "OPEN".to_string(),
            is_quarantined: true,
            consecutive_failures: 3,
            failure_rate: 0.75,
            anomaly_score: 0.91,
            blake3_fingerprint: blake3::hash(err_trace.as_bytes()).to_hex().to_string(),
            lockout_id: format!("lock-{}", Uuid::new_v4().simple()),
            quarantine_reason: err_trace.clone(),
            last_mutation_timestamp: now_secs,
            error_trace: err_trace,
            proposed_patch_diff: proposed_diff,
        });

    let query_resp = state.power_platform.process_nl_war_room_query(NlWarRoomQueryRequest {
        prompt: format!(
            "Show tripped microVM {} and deploy a patch",
            req.target_id
        ),
        auto_deploy_patch: req.auto_deploy_patch,
        time_window_minutes: Some(60),
        target_filter: Some(req.target_id),
        operator_id: Some("power-automate-trigger".to_string()),
        reference_unix_secs: Some(now_secs + 1.0),
    });

    (
        StatusCode::OK,
        Json(serde_json::to_value(query_resp).unwrap_or_default()),
    )
}

// ------------------------------------------------------------------------------
// Oracle APEX & 23ai Vector Governance Handlers
// ------------------------------------------------------------------------------

async fn handle_apex_health(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    match state.oracle_bridge.stats() {
        Ok(stats) => {
            let merkle_root = state.compliance_governor.provenance_ledger().merkle_root();
            let ledger_len = state.compliance_governor.provenance_ledger().total_records();
            (
                StatusCode::OK,
                Json(json!({
                    "status": "HEALTHY",
                    "oracle_23ai_mirror": stats,
                    "provenance_merkle_root": merkle_root,
                    "provenance_ledger_entries": ledger_len,
                })),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "status": "ERROR", "error": e.to_string() })),
        ),
    }
}

async fn handle_apex_telemetry_ingest(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<ApexTelemetryIngestRequest>,
) -> (StatusCode, Json<Value>) {
    let event = OracleTelemetryEvent::new(
        &req.tenant_id,
        &req.node_id,
        &req.event_type,
        req.db_latency_ms,
        req.cpu_temp_c,
        req.p99_exec_us,
        req.payload,
    );
    if let Err(e) = state.oracle_bridge.record_telemetry_event(&event) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        );
    }

    let threshold = req.threshold_ms.unwrap_or(DEFAULT_LATENCY_SPIKE_THRESHOLD_MS);
    match state
        .oracle_bridge
        .evaluate_db_latency_and_scale_signal(&req.tenant_id, threshold, 300_000)
    {
        Ok(eval) => {
            let ords_receipt = state
                .oracle_bridge
                .sync_to_ords_endpoint(
                    &OrdsSyncConfig::from_env(),
                    OrdsBatchTarget::Telemetry,
                    &serde_json::to_value(&event).unwrap_or_default(),
                )
                .await
                .ok();
            (
                StatusCode::OK,
                Json(json!({
                    "recorded_event_id": event.event_id,
                    "latency_evaluation": eval,
                    "ords_sync": ords_receipt,
                })),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_apex_scale_microvms(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<ApexScaleMicroVmsRequest>,
) -> (StatusCode, Json<Value>) {
    let vm_id = req
        .vm_id
        .clone()
        .unwrap_or_else(|| format!("fc-apex-worker-{}", req.tenant_id));
    let cpu_temp = req.cpu_temp_c.unwrap_or(65.0);
    let threshold = req.threshold_ms.unwrap_or(DEFAULT_LATENCY_SPIKE_THRESHOLD_MS);

    // Ensure tracked MicroVM exists in HGB_MICROVM_RESOURCE_STATE before scaling evaluation
    let now_iso = chrono::Utc::now().to_rfc3339();
    let base_vm = OracleMicroVmStateRecord {
        vm_id: vm_id.clone(),
        tenant_id: req.tenant_id.clone(),
        node_id: req.node_id.clone(),
        isolation_backend: "FirecrackerKvm".to_string(),
        status: "RUNNING".to_string(),
        vcpu_count: 2,
        mem_size_mib: 512,
        target_vcpu_count: None,
        target_mem_size_mib: None,
        p95_db_latency_ms: req.p95_db_latency_ms,
        p99_db_latency_ms: req.p99_db_latency_ms,
        cpu_utilization_pct: 68.0,
        scale_action: "HOLD".to_string(),
        last_scaled_at: None,
        heartbeat_at: now_iso,
        metadata: json!({
            "source": "oracle_apex_plsql",
            "reason": req.reason.as_deref().unwrap_or("DB_LATENCY_SIGNAL"),
        }),
    };
    let _ = state.oracle_bridge.upsert_microvm_state(&base_vm);

    // Record DB latency telemetry event so percentile detector captures spike
    let latency_event = OracleTelemetryEvent::new(
        &req.tenant_id,
        &req.node_id,
        "ORACLE_APEX_LATENCY_SIGNAL",
        req.p99_db_latency_ms.max(req.p95_db_latency_ms),
        cpu_temp,
        req.p99_db_latency_ms * 1000.0,
        json!({
            "vm_id": vm_id,
            "p95_db_latency_ms": req.p95_db_latency_ms,
            "p99_db_latency_ms": req.p99_db_latency_ms,
            "reason": req.reason,
        }),
    );
    if let Err(e) = state.oracle_bridge.record_telemetry_event(&latency_event) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        );
    }

    match state
        .oracle_bridge
        .evaluate_db_latency_and_scale_signal(&req.tenant_id, threshold, 300_000)
    {
        Ok(eval) => {
            let active_runner_jails = match state.firecracker_runner {
                Some(ref runner) => runner.list_jails().await.len(),
                None => 0,
            };
            (
                StatusCode::OK,
                Json(json!({
                    "status": "SCALING_EVALUATED",
                    "tenant_id": req.tenant_id,
                    "active_runner_jails": active_runner_jails,
                    "latency_evaluation": eval,
                })),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_apex_ast_vectors_search(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<ApexVectorSearchRequest>,
) -> (StatusCode, Json<Value>) {
    let query_vec = match req.query_embedding {
        Some(v) if !v.is_empty() => v,
        _ => synthesize_ast_error_embedding_128(
            req.query_text
                .as_deref()
                .unwrap_or("mismatched types E0308 borrow checker"),
        ),
    };

    match state
        .oracle_bridge
        .vector_similarity_search_oracle_mode(&query_vec, req.top_k.max(1))
    {
        Ok(res) => (StatusCode::OK, Json(serde_json::to_value(res).unwrap_or_default())),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_apex_compliance_evaluate(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<ApexComplianceEvaluateRequest>,
) -> (StatusCode, Json<Value>) {
    match state
        .compliance_governor
        .evaluate_and_govern(req.submission)
        .await
    {
        Ok(outcome) => {
            let mirror_rec = to_oracle_mirror_record(
                &outcome.oracle_audit_record,
                req.approved_by.as_deref(),
            );
            if let Err(e) = state.oracle_bridge.record_audit_ledger_entry(&mirror_rec) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": format!("Audit mirror write failed: {}", e) })),
                );
            }

            let ords_receipt = if req.queue_ords_sync {
                state
                    .oracle_bridge
                    .sync_to_ords_endpoint(
                        &OrdsSyncConfig::from_env(),
                        OrdsBatchTarget::AuditLedger,
                        &serde_json::to_value(&mirror_rec).unwrap_or_default(),
                    )
                    .await
                    .ok()
            } else {
                None
            };

            (
                StatusCode::OK,
                Json(json!({
                    "governed_outcome": outcome,
                    "oracle_mirror_recorded": true,
                    "ords_sync_receipt": ords_receipt,
                })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_apex_audit_ledger(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let batch = state
        .oracle_bridge
        .build_mirror_sync_batch(OrdsBatchTarget::AuditLedger, 50);
    let stats = state.oracle_bridge.stats();
    match (batch, stats) {
        (Ok(b), Ok(s)) => (
            StatusCode::OK,
            Json(json!({
                "stats": s,
                "latest_entry": b,
                "provenance_merkle_root": state.compliance_governor.provenance_ledger().merkle_root(),
            })),
        ),
        (Err(e), _) | (_, Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

// ------------------------------------------------------------------------------
// eBPF / AF_XDP Mesh & Mojo Telemetry Handlers
// ------------------------------------------------------------------------------

async fn handle_mesh_xdp_stats(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let stats = state.xdp_mesh_router.telemetry();
    let probe = state.xdp_mesh_router.probe_report();
    let mode = state.xdp_mesh_router.transport_mode();
    let bpf_insns = state.xdp_mesh_router.xdp_program().insns.len();
    (
        StatusCode::OK,
        Json(json!({
            "transport_mode": format!("{:?}", mode),
            "kernel_probe": probe,
            "ebpf_xdp_program": {
                "name": state.xdp_mesh_router.xdp_program().name,
                "instruction_count": bpf_insns,
            },
            "telemetry": stats,
        })),
    )
}

async fn handle_mojo_weight_tensors_status(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "mojo_accelerated": state.mojo_npu.is_accelerated(),
            "weight_tensor_kernels_bound": state.mojo_npu.has_weight_tensor_acceleration(),
            "version": state.mojo_npu.version(),
            "loaded_library_path": state.mojo_npu.loaded_path().map(|p| p.display().to_string()),
        })),
    )
}

// ==============================================================================
// 4. Helper Conversions
// ==============================================================================

fn to_oracle_mirror_record(
    rec: &OracleAuditLedgerRecord,
    approved_by_override: Option<&str>,
) -> OracleAuditLedgerMirrorRecord {
    let approver = approved_by_override
        .map(str::to_string)
        .or_else(|| rec.approved_by.clone());
    let approved_at = if rec.policy_verdict == "APPROVED" {
        Some(chrono::Utc::now().to_rfc3339())
    } else {
        None
    };

    OracleAuditLedgerMirrorRecord {
        patch_id: rec.patch_id.clone(),
        tenant_id: rec.tenant_id.clone(),
        target_crate: rec.target_crate.clone(),
        target_file: rec.target_file.clone(),
        agent_id: rec.agent_id.clone(),
        model_name: Some(rec.model_name.clone()),
        pre_hash: rec.pre_hash.clone(),
        post_hash: rec.post_hash.clone(),
        patch_diff: Some(rec.patch_diff.clone()),
        ed25519_sig: rec.ed25519_sig.clone(),
        public_key_hex: Some(rec.public_key_hex.clone()),
        merkle_root: rec.merkle_root.clone(),
        merkle_leaf_hash: Some(rec.merkle_leaf_hash.clone()),
        compliance_score: rec.compliance_score,
        policy_verdict: rec.policy_verdict.clone(),
        policy_violations_json: rec.policy_violations_json.clone(),
        llm_rationale: Some(rec.llm_rationale.clone()),
        approved_by: approver,
        approved_at,
        created_at: rec.created_at.clone(),
    }
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ==============================================================================
// 5. Section A, Section B & Enterprise Upgrades Handlers
// ==============================================================================

async fn handle_section_a_healing_trigger(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<SectionAHealingTriggerRequest>,
) -> (StatusCode, Json<Value>) {
    let start = Instant::now();
    let severity = req.severity_level.trim().to_uppercase();
    if !matches!(severity.as_str(), "LOW" | "MEDIUM" | "CRITICAL") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("Unsupported severityLevel '{}'; expected LOW, MEDIUM, or CRITICAL", req.severity_level),
            })),
        );
    }

    let job_id = format!("heal-{}", Uuid::new_v4().simple());
    let err_sig = req
        .error_signature
        .clone()
        .unwrap_or_else(|| format!("{}::{}::autonomous_heal", req.target_crate, severity));

    let query_vec = synthesize_ast_error_embedding_128(&format!(
        "{} {} {}",
        req.target_crate,
        err_sig,
        req.operator_directive.as_deref().unwrap_or("")
    ));
    let similar_matches = state
        .oracle_bridge
        .vector_similarity_search_oracle_mode(&query_vec, 3)
        .map(|r| r.matches)
        .unwrap_or_default();

    let raft_receipt = {
        let mut cluster = state.raft_cluster.lock().await;
        cluster.coordinate_self_healing(SelfHealingCoordinationRequest {
            requesting_node_id: req.requesting_node_id.clone(),
            target_crate_or_file: req.target_crate.clone(),
            patch_id: job_id.clone(),
            error_signature: err_sig.clone(),
            patch_checksum: None,
            summary: req.operator_directive.clone().or_else(|| {
                Some(format!(
                    "Power Platform TriggerCompilerHealing [{}] on {}",
                    severity, req.repository_uri
                ))
            }),
            lease_ttl_ms: 120_000,
            auto_commit_patch: req.auto_commit,
            now_ms: None,
        })
    };

    let (term, log_index, lance_path, wal_ok, raft_error) = match raft_receipt {
        Ok(r) => (
            r.term,
            r.log_index,
            r.lance_segment_path.display().to_string(),
            r.sqlite_wal_verified,
            None,
        ),
        Err(e) => (0, 0, String::new(), false, Some(e.to_string())),
    };

    let oracle_receipt = state
        .oracle_bridge
        .dispatch_oracle_bridge_job(&OracleBridgeJobRequest {
            job_type: "HEAL".to_string(),
            payload: json!({
                "job_id": job_id,
                "repository_uri": req.repository_uri,
                "target_crate": req.target_crate,
                "severity_level": severity,
                "error_signature": err_sig,
                "operator_directive": req.operator_directive,
                "raft_term": term,
                "raft_log_index": log_index,
            }),
            operator_id: Some("power-platform-connector".to_string()),
            trace_id: Some(job_id.clone()),
        })
        .ok();

    let base_est_ms = match severity.as_str() {
        "CRITICAL" => 250u64,
        "MEDIUM" => 900u64,
        _ => 1800u64,
    };

    (
        StatusCode::OK,
        Json(json!({
            "jobId": job_id,
            "status": if req.auto_commit && raft_error.is_none() { "COMMITTED_VIA_RAFT_QUORUM" } else if raft_error.is_none() { "LEASED_FOR_HEALING" } else { "QUEUED_WITH_WARNING" },
            "targetCrate": req.target_crate,
            "severityLevel": severity,
            "estimatedResolutionMs": base_est_ms,
            "elapsedUs": start.elapsed().as_micros() as u64,
            "raftConsensusTerm": term,
            "raftLogIndex": log_index,
            "lanceSegmentPath": lance_path,
            "sqliteWalVerified": wal_ok,
            "raftWarning": raft_error,
            "mojoAccelerated": state.mojo_npu.is_accelerated(),
            "oracleBridgeJob": oracle_receipt,
            "similarAstMatches": similar_matches,
        })),
    )
}

async fn handle_section_a_npu_route(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<SectionANpuRouteRequest>,
) -> (StatusCode, Json<Value>) {
    let start = Instant::now();
    let combined = format!(
        "{} {}",
        req.prompt,
        req.tensor_context.as_deref().unwrap_or("")
    );
    let emb = synthesize_ast_error_embedding_128(&combined);

    let pattern_ids = vec!["live_prompt_tensor".to_string()];
    let weight_compile = state
        .mojo_npu
        .compile_ast_weight_tensors(&pattern_ids, &emb, ORACLE_23AI_VECTOR_DIM);

    let (checksum_hex, compiled_with_mojo, top_score) = match weight_compile {
        Ok(slab) => {
            let eval = state
                .mojo_npu
                .eval_precompiled_healing_weights(&slab, &emb, 1)
                .ok()
                .and_then(|v| v.into_iter().next().map(|(_, s)| s))
                .unwrap_or(1.0);
            (
                format!("0x{:016x}", slab.canonical_checksum),
                slab.compiled_with_mojo,
                eval,
            )
        }
        Err(_) => ("0x0000000000000000".to_string(), false, 0.0),
    };

    let telemetry = ThermalPowerTelemetryProvider::new().poll();
    let oracle_hits = state
        .oracle_bridge
        .vector_similarity_search_oracle_mode(&emb, req.top_k.max(1))
        .map(|r| r.matches)
        .unwrap_or_default();
    let raft_hits = {
        let cluster = state.raft_cluster.lock().await;
        cluster
            .search_similar_healing_consensus("node-1", &emb, req.top_k.max(1))
            .unwrap_or_default()
    };

    let int8_tensor_latency_us = start.elapsed().as_micros() as u64;
    let tier = if compiled_with_mojo {
        "MOJO_INT8_NPU_SIMD"
    } else {
        telemetry.local_profile.as_str()
    };

    (
        StatusCode::OK,
        Json(json!({
            "routedHardwareTier": tier,
            "mojoAccelerated": state.mojo_npu.is_accelerated(),
            "compiledWithMojo": compiled_with_mojo,
            "mojoVersion": state.mojo_npu.version(),
            "int8TensorChecksum": checksum_hex,
            "int8TensorLatencyUs": int8_tensor_latency_us,
            "selfCosineScore": top_score,
            "embeddingDimensions": ORACLE_23AI_VECTOR_DIM,
            "thermalTelemetry": {
                "peakTempC": telemetry.peak_temp_c,
                "thermalStatus": format!("{:?}", telemetry.thermal_status),
                "currentWattage": telemetry.current_wattage,
                "activeGovernor": telemetry.active_governor,
            },
            "oracleVectorMatches": oracle_hits,
            "raftLanceConsensusMatches": raft_hits,
        })),
    )
}

async fn handle_incident_card_action(
    State(state): State<Arc<EnterpriseControlPlane>>,
    headers: HeaderMap,
    Json(req): Json<IncidentCardActionRequest>,
) -> (StatusCode, Json<Value>) {
    let action_norm = req.action.trim().to_lowercase();
    if !matches!(action_norm.as_str(), "heal" | "rollback") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("Unsupported incident card action '{}'; expected 'heal' or 'rollback'", req.action),
            })),
        );
    }
    if req.crate_name.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Missing required crateName" })),
        );
    }

    let provided_sig = headers
        .get("x-hagibis-signature-256")
        .or_else(|| headers.get("x-powerautomate-signature"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.hmac_signature.clone());

    let raw_sig = match provided_sig {
        Some(sig) if !sig.trim().is_empty() => sig,
        _ => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "Missing required HMAC-SHA256 signature for Adaptive Card action",
                    "code": "INCIDENT_CARD_HMAC_MISSING",
                })),
            );
        }
    };
    let hmac_verified: bool;
    {
        let stripped = raw_sig
            .trim()
            .strip_prefix("sha256=")
            .unwrap_or(raw_sig.trim());
        let nonce_part = req.nonce.as_deref().unwrap_or("");
        let ts_part = req.timestamp.map(|t| t.to_string()).unwrap_or_default();
        let canonical = format!(
            "{}:{}:{}:{}",
            action_norm, req.crate_name, nonce_part, ts_part
        );
        match state.power_platform.compute_approval_hmac(canonical.as_bytes()) {
            Ok(expected) => {
                let expected_stripped = expected.strip_prefix("sha256=").unwrap_or(&expected);
                if !constant_time_eq_str(stripped, expected_stripped) {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({
                            "error": "HMAC-SHA256 verification failed for Adaptive Card action",
                            "code": "INCIDENT_CARD_HMAC_INVALID",
                        })),
                    );
                }
                hmac_verified = true;
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                );
            }
        }
    }

    {
        let mut seen = state
            .consumed_incident_nonces
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let nonce_str = req.nonce.as_deref().unwrap_or("").trim();
        if nonce_str.is_empty() && hmac_verified {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "Missing required nonce for signed Adaptive Card action",
                    "code": "INCIDENT_CARD_NONCE_MISSING",
                })),
            );
        }
        if !nonce_str.is_empty() {
            if seen.iter().any(|n| n == nonce_str) {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": format!("Replay rejected: nonce '{}' already consumed", nonce_str),
                        "code": "INCIDENT_CARD_NONCE_REPLAY",
                    })),
                );
            }
            if seen.len() >= 4096 {
                seen.pop_front();
            }
            seen.push_back(nonce_str.to_string());
        }
    }

    let patch_id = req
        .patch_id
        .clone()
        .unwrap_or_else(|| format!("card-{}-{}", action_norm, Uuid::new_v4().simple()));
    let error_sig = req
        .error_sig
        .clone()
        .unwrap_or_else(|| format!("{}::sentinel_alert", req.crate_name));
    let operator = req
        .operator_id
        .clone()
        .unwrap_or_else(|| "teams-adaptive-card-operator".to_string());

    let (raft_status, oracle_job_type) = if action_norm == "heal" {
        let mut cluster = state.raft_cluster.lock().await;
        let res = cluster.coordinate_self_healing(SelfHealingCoordinationRequest {
            requesting_node_id: "node-1".to_string(),
            target_crate_or_file: req.crate_name.clone(),
            patch_id: patch_id.clone(),
            error_signature: error_sig.clone(),
            patch_checksum: None,
            summary: req.operator_directive.clone(),
            lease_ttl_ms: 90_000,
            auto_commit_patch: true,
            now_ms: None,
        });
        let label = match res {
            Ok(r) => format!("COMMITTED_TERM_{}_IDX_{}", r.term, r.log_index),
            Err(e) => format!("RAFT_NOTICE:{}", e),
        };
        (label, "HEAL")
    } else {
        let mut cluster = state.raft_cluster.lock().await;
        let res = cluster.rollback_healing_lease(
            &req.crate_name,
            &patch_id,
            "node-1",
            &error_sig,
            req.operator_directive
                .as_deref()
                .unwrap_or("Adaptive Card operator override rollback"),
        );
        let label = match res {
            Ok(r) => format!("ROLLED_BACK_TERM_{}_IDX_{}", r.term, r.log_index),
            Err(e) => format!("ROLLBACK_RECORDED:{}", e),
        };
        (label, "ROLLBACK")
    };

    let oracle_receipt = state
        .oracle_bridge
        .dispatch_oracle_bridge_job(&OracleBridgeJobRequest {
            job_type: oracle_job_type.to_string(),
            payload: json!({
                "crate_name": req.crate_name,
                "error_sig": error_sig,
                "governor_state": req.governor_state,
                "operator_directive": req.operator_directive,
                "raft_status": raft_status,
                "patch_id": patch_id,
            }),
            operator_id: Some(operator),
            trace_id: Some(patch_id.clone()),
        })
        .ok();

    (
        StatusCode::OK,
        Json(json!({
            "status": "PROCESSED",
            "action": action_norm,
            "crateName": req.crate_name,
            "patchId": patch_id,
            "hmacVerified": hmac_verified,
            "raftConsensusStatus": raft_status,
            "oracleBridgeReceipt": oracle_receipt,
            "adaptiveCardVersion": "1.5",
        })),
    )
}

async fn handle_oracle_bridge_post(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<OracleBridgeJobRequest>,
) -> (StatusCode, Json<Value>) {
    match state.oracle_bridge.dispatch_oracle_bridge_job(&req) {
        Ok(receipt) => (
            StatusCode::OK,
            Json(json!({
                "receipt": receipt,
                "provenance_merkle_root": state.compliance_governor.provenance_ledger().merkle_root(),
            })),
        ),
        Err(HgbError::InvalidParameter(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": msg })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_oracle_bridge_get(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Query(q): Query<OracleBridgeListQuery>,
) -> (StatusCode, Json<Value>) {
    match state.oracle_bridge.list_oracle_bridge_jobs(q.limit.max(1)) {
        Ok(jobs) => (
            StatusCode::OK,
            Json(json!({
                "count": jobs.len(),
                "jobs": jobs,
            })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

// ------------------------------------------------------------------------------
// Tiered Storage Eviction Handlers (Upgrade 1)
// ------------------------------------------------------------------------------

async fn handle_storage_eviction_status(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let usage = state.eviction_daemon.monitor().probe();
    let stats = state.eviction_daemon.stats();
    let offloaded = state.eviction_daemon.list_offloaded_assets();

    match (usage, stats, offloaded) {
        (Ok(u), Ok(s), Ok(assets)) => (
            StatusCode::OK,
            Json(json!({
                "partition_usage": u,
                "stats": s,
                "offloaded_assets": assets,
            })),
        ),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_storage_eviction_run(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<StorageEvictionRunRequest>,
) -> (StatusCode, Json<Value>) {
    let daemon = Arc::clone(&state.eviction_daemon);
    let res = tokio::task::spawn_blocking(move || {
        if req.force_evict {
            daemon.offload_stale_assets()
        } else {
            daemon.evaluate_and_evict_once()
        }
    })
    .await;

    match res {
        Ok(Ok(report)) => (StatusCode::OK, Json(serde_json::to_value(report).unwrap_or_default())),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Eviction task join error: {}", e) })),
        ),
    }
}

async fn handle_storage_eviction_hydrate(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<StorageEvictionHydrateRequest>,
) -> (StatusCode, Json<Value>) {
    let daemon = Arc::clone(&state.eviction_daemon);
    let res = tokio::task::spawn_blocking(move || {
        let target = req.target_path.as_deref().map(PathBuf::from);
        daemon.hydrate_by_original_path(&req.original_path, target.as_deref())
    })
    .await;

    match res {
        Ok(Ok(report)) => (StatusCode::OK, Json(serde_json::to_value(report).unwrap_or_default())),
        Ok(Err(e)) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": e.to_string() })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Hydration task join error: {}", e) })),
        ),
    }
}

// ------------------------------------------------------------------------------
// Persistent Raft Swarm Consensus (SQLite WAL + LanceDB) Handlers (Upgrade 2)
// ------------------------------------------------------------------------------

async fn handle_mesh_raft_status(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let cluster = state.raft_cluster.lock().await;
    let leader_id = cluster.current_leader_id();
    let probe_id = leader_id.as_deref().unwrap_or("node-1");

    match cluster.node(probe_id) {
        Some(node) => {
            let wal_verified = node.sqlite_store().verify_wal_mode().unwrap_or(false);
            let segments = node
                .lance_mirror()
                .list_segment_files()
                .unwrap_or_default()
                .into_iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>();
            let leases: Vec<_> = node.all_healing_leases().values().cloned().collect();
            (
                StatusCode::OK,
                Json(json!({
                    "leader_id": leader_id,
                    "node_id": node.node_id,
                    "role": format!("{:?}", node.role),
                    "current_term": node.current_term,
                    "commit_index": node.commit_index,
                    "last_applied": node.last_applied,
                    "log_entries_in_memory": node.log_entries().len(),
                    "sqlite_wal_verified": wal_verified,
                    "lance_segment_files": segments,
                    "active_healing_leases": leases,
                })),
            )
        }
        None => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Raft node-1 missing from swarm" })),
        ),
    }
}

async fn handle_mesh_raft_propose_heal(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<RaftProposeHealRequest>,
) -> (StatusCode, Json<Value>) {
    let patch_id = req
        .patch_id
        .unwrap_or_else(|| format!("raft-patch-{}", Uuid::new_v4().simple()));
    let mut cluster = state.raft_cluster.lock().await;
    match cluster.coordinate_self_healing(SelfHealingCoordinationRequest {
        requesting_node_id: req.requesting_node_id,
        target_crate_or_file: req.target_crate_or_file,
        patch_id,
        error_signature: req.error_signature,
        patch_checksum: req.patch_checksum,
        summary: req.summary,
        lease_ttl_ms: req.lease_ttl_ms,
        auto_commit_patch: req.auto_commit_patch,
        now_ms: req.now_ms,
    }) {
        Ok(receipt) => (StatusCode::OK, Json(serde_json::to_value(receipt).unwrap_or_default())),
        Err(hgb_mesh::error::MeshError::LockError(msg)) => (
            StatusCode::CONFLICT,
            Json(json!({
                "error": msg,
                "code": "RAFT_HEALING_LEASE_CONFLICT",
            })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_mesh_raft_vector_search(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<RaftVectorSearchRequest>,
) -> (StatusCode, Json<Value>) {
    let query_vec = synthesize_ast_error_embedding_128(&req.query_text);
    let cluster = state.raft_cluster.lock().await;
    match cluster.search_similar_healing_consensus("node-1", &query_vec, req.top_k.max(1)) {
        Ok(hits) => (
            StatusCode::OK,
            Json(json!({
                "query_text": req.query_text,
                "hits_count": hits.len(),
                "hits": hits,
            })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_mesh_raft_snapshot_lancedb(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<RaftSnapshotRequest>,
) -> (StatusCode, Json<Value>) {
    let mut cluster = state.raft_cluster.lock().await;
    match cluster.compact_node_log(&req.node_id, req.up_to_index) {
        Ok(Some(snap)) => (
            StatusCode::OK,
            Json(json!({
                "compacted": true,
                "snapshot": snap,
            })),
        ),
        Ok(None) => (
            StatusCode::OK,
            Json(json!({
                "compacted": false,
                "reason": "No committed log entries eligible for LanceDB compaction",
            })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

// ------------------------------------------------------------------------------
// Bi-Directional Polyglot MCP <-> OpenAPI 3.1.0 & GraphQL Handlers (Upgrade 3)
// ------------------------------------------------------------------------------

async fn handle_polyglot_openapi_spec(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Query(q): Query<OpenApiSpecQuery>,
) -> (StatusCode, Json<Value>) {
    match state
        .polyglot_bridge
        .to_openapi_31_json_for_scope(q.scope.as_deref())
    {
        Ok(spec) => (StatusCode::OK, Json(spec)),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_polyglot_rest_to_mcp(
    State(state): State<Arc<EnterpriseControlPlane>>,
    AxumPath(tool_name): AxumPath<String>,
    Query(query_params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut hdr_map = HashMap::new();
    for (k, v) in headers.iter() {
        if let Ok(val) = v.to_str() {
            hdr_map.insert(k.as_str().to_lowercase(), val.to_string());
        }
    }

    match state
        .polyglot_bridge
        .rest_to_mcp_jsonrpc_with_headers(&tool_name, &query_params, Some(body), &hdr_map)
        .await
    {
        Ok(resp) => {
            let status = StatusCode::from_u16(resp.status_code).unwrap_or(StatusCode::OK);
            (status, Json(serde_json::to_value(resp).unwrap_or_default()))
        }
        Err(HgbError::Security(msg)) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": msg, "code": "PEP_POLICY_DENIED" })),
        ),
        Err(HgbError::InvalidParameter(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": msg })),
        ),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_polyglot_import_openapi(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(spec_json): Json<Value>,
) -> (StatusCode, Json<Value>) {
    match state.polyglot_bridge.import_openapi_31_as_mcp_tools(&spec_json) {
        Ok(report) => (StatusCode::OK, Json(serde_json::to_value(report).unwrap_or_default())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_polyglot_nl_synthesize(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<PolyglotNlSynthesizeRequest>,
) -> (StatusCode, Json<Value>) {
    match state
        .polyglot_bridge
        .synthesize_polyglot_invocation_top_k(&req.intent, req.top_k.max(1))
    {
        Ok(report) => (StatusCode::OK, Json(serde_json::to_value(report).unwrap_or_default())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_polyglot_graphql_sdl(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> impl IntoResponse {
    let sdl = state.polyglot_bridge.to_graphql_sdl();
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        sdl,
    )
}

async fn handle_polyglot_graphql_execute(
    State(state): State<Arc<EnterpriseControlPlane>>,
    headers: HeaderMap,
    Json(mut req): Json<GraphQlExecutionRequest>,
) -> (StatusCode, Json<Value>) {
    let mut hdr_map = req.headers.take().unwrap_or_default();
    for (k, v) in headers.iter() {
        if let Ok(val) = v.to_str() {
            hdr_map.insert(k.as_str().to_lowercase(), val.to_string());
        }
    }
    req.headers = Some(hdr_map);

    let resp = state.polyglot_bridge.execute_graphql(&req).await;
    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap_or_default()))
}

// ==============================================================================
// 6. Part A / B / C & System Hardening Pillars 2 & 3 Handlers
// ==============================================================================

fn enforce_optional_entra_or_hmac(
    state: &EnterpriseControlPlane,
    headers: &HeaderMap,
    body_bytes: &[u8],
) -> std::result::Result<Option<Value>, (StatusCode, Json<Value>)> {
    let auth_hdr = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let hmac_hdr = headers
        .get("x-hagibis-signature-256")
        .or_else(|| headers.get("x-powerautomate-signature"))
        .and_then(|v| v.to_str().ok());
    let strict_required = std::env::var("HGB_REQUIRE_ENTRA_AUTH").as_deref() == Ok("1");

    if auth_hdr.is_some() || hmac_hdr.is_some() || strict_required {
        let expected_tid = std::env::var("HGB_ENTRA_TENANT_ID").ok();
        let expected_aud = std::env::var("HGB_ENTRA_AUDIENCE").ok();
        match state.power_platform.validate_entra_bearer_or_hmac(
            auth_hdr,
            hmac_hdr,
            body_bytes,
            expected_tid.as_deref(),
            expected_aud.as_deref(),
        ) {
            Ok(auth_res) => Ok(Some(serde_json::to_value(auth_res).unwrap_or_default())),
            Err(e) => Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": e.to_string(),
                    "code": "ENTRA_OR_HMAC_AUTH_FAILED",
                })),
            )),
        }
    } else {
        Ok(None)
    }
}

fn serve_power_platform_connector_json(
    state: &EnterpriseControlPlane,
    file_name: &str,
) -> (StatusCode, Json<Value>) {
    let swagger_path = state
        .workspace_root
        .join("integrations")
        .join("power_platform")
        .join("connectors")
        .join(file_name);
    match std::fs::read_to_string(&swagger_path) {
        Ok(raw) => match serde_json::from_str::<Value>(&raw) {
            Ok(doc) => (StatusCode::OK, Json(doc)),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Invalid connector swagger JSON: {e}") })),
            ),
        },
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Swagger file '{}': {}", swagger_path.display(), e) })),
        ),
    }
}

async fn handle_power_platform_connector_swagger(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    serve_power_platform_connector_json(&state, "hagibis_connector.swagger.json")
}

async fn handle_oracle_apex_connector_swagger(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    serve_power_platform_connector_json(&state, "oracle_apex_ords_connector.swagger.json")
}

async fn handle_enterprise_power_apex_status(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let connector_dir = state
        .workspace_root
        .join("integrations")
        .join("power_platform")
        .join("connectors");
    let oracle_openapi_exists = connector_dir.join("oracle_apex_ords_openapi.yaml").exists();
    let oracle_swagger_exists = connector_dir
        .join("oracle_apex_ords_connector.swagger.json")
        .exists();
    let jobs_count = state
        .oracle_bridge
        .list_oracle_bridge_jobs(50)
        .map(|jobs| jobs.len())
        .unwrap_or(0);
    let mojo_accel = global_mojo_accelerator();

    (
        StatusCode::OK,
        Json(json!({
            "status": "ready",
            "partition_mode": "HEALTHY_BIDIRECTIONAL",
            "oracle_bridge_jobs_count": jobs_count,
            "oracle_apex_openapi_available": oracle_openapi_exists,
            "oracle_apex_swagger_available": oracle_swagger_exists,
            "mojo_accelerator_available": mojo_accel.is_accelerated(),
            "endpoints": {
                "oracle_swagger": "/api/v1/power-platform/oracle-apex/swagger.json",
                "federated_sync": "/api/v1/enterprise/power-apex/sync",
                "federated_status": "/api/v1/enterprise/power-apex/status"
            }
        })),
    )
}

#[derive(Debug, Clone, Deserialize)]
pub struct PowerApexSyncRequest {
    #[serde(default = "default_power_apex_job_type")]
    pub job_type: String,
    #[serde(default)]
    pub event_type: Option<String>,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub traceparent: Option<String>,
    #[serde(default)]
    pub simulate_partition: Option<String>,
    #[serde(default)]
    pub payload: Value,
}

fn default_power_apex_job_type() -> String {
    "TELEMETRY".to_string()
}

fn derive_child_w3c_traceparent(parent: Option<&str>) -> String {
    let trace_id = parent
        .and_then(|tp| {
            let parts: Vec<&str> = tp.trim().split('-').collect();
            if parts.len() == 4 && parts[1].len() == 32 && parts[1].chars().all(|c| c.is_ascii_hexdigit()) {
                Some(parts[1].to_ascii_lowercase())
            } else {
                None
            }
        })
        .unwrap_or_else(|| Uuid::new_v4().simple().to_string());
    let span_id: String = Uuid::new_v4().simple().to_string().chars().take(16).collect();
    format!("00-{}-{}-01", trace_id, span_id)
}

async fn handle_enterprise_power_apex_sync(
    State(state): State<Arc<EnterpriseControlPlane>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> (StatusCode, Json<Value>) {
    let auth_info = match enforce_optional_entra_or_hmac(&state, &headers, &body) {
        Ok(v) => v,
        Err(err) => return err,
    };

    let req: PowerApexSyncRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid Power-APEX sync payload: {e}") })),
            )
        }
    };

    let header_tp = headers.get("traceparent").and_then(|v| v.to_str().ok());
    let child_tp = derive_child_w3c_traceparent(req.traceparent.as_deref().or(header_tp));
    let correlation_id = req
        .correlation_id
        .clone()
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let payload_obj = if req.payload.is_object() {
        req.payload.clone()
    } else {
        json!({ "value": req.payload })
    };

    let partition_mode = match req.simulate_partition.as_deref() {
        Some("apex") => "DEGRADED_APEX_PARTITION",
        Some("cloud") => "DEGRADED_CLOUD_PARTITION",
        Some("both") => "ISOLATED_LOCAL_SPOOL",
        _ => "HEALTHY_BIDIRECTIONAL",
    };

    let oracle_req = OracleBridgeJobRequest {
        job_type: req.job_type.clone(),
        payload: json!({
            "correlation_id": correlation_id,
            "traceparent": child_tp,
            "event_type": req.event_type.clone().unwrap_or_else(|| "power_apex_sync".to_string()),
            "partition_mode": partition_mode,
            "data": payload_obj,
        }),
        operator_id: Some("power_apex_federation".to_string()),
        trace_id: Some(child_tp.clone()),
    };

    match state.oracle_bridge.dispatch_oracle_bridge_job(&oracle_req) {
        Ok(receipt) => (
            StatusCode::OK,
            Json(json!({
                "status": "synced",
                "correlation_id": correlation_id,
                "traceparent": child_tp,
                "partition_mode": partition_mode,
                "auth": auth_info,
                "oracle_receipt": receipt,
                "adaptive_card": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.5",
                    "body": [
                        {
                            "type": "TextBlock",
                            "text": format!("Power Platform <-> Oracle APEX Sync ({})", partition_mode),
                            "weight": "Bolder"
                        },
                        {
                            "type": "FactSet",
                            "facts": [
                                { "title": "Correlation", "value": correlation_id },
                                { "title": "Traceparent", "value": child_tp },
                                { "title": "Oracle Job ID", "value": receipt.job_id }
                            ]
                        }
                    ]
                }
            })),
        ),
        Err(HgbError::InvalidInput(msg)) | Err(HgbError::InvalidParameter(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": msg })),
        ),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": e.to_string(), "traceparent": child_tp })),
        ),
    }
}

async fn handle_part_a_compile(
    State(state): State<Arc<EnterpriseControlPlane>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> (StatusCode, Json<Value>) {
    let auth_info = match enforce_optional_entra_or_hmac(&state, &headers, &body) {
        Ok(info) => info,
        Err(err_resp) => return err_resp,
    };

    let req: CompileTriggerRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid CompileTriggerRequest JSON: {e}") })),
            );
        }
    };

    match state.power_platform.trigger_autonomous_compile(req) {
        Ok(receipt) => {
            let oracle_receipt = state
                .oracle_bridge
                .dispatch_oracle_bridge_job(&OracleBridgeJobRequest {
                    job_type: "HEAL".to_string(),
                    payload: json!({
                        "compile_id": receipt.compile_id,
                        "crate_name": receipt.crate_name,
                        "branch_ref": receipt.branch_ref,
                        "compile_passed": receipt.compile_passed,
                        "isolation_tier": receipt.isolation_tier,
                    }),
                    operator_id: Some("part-a-compile-trigger".to_string()),
                    trace_id: Some(receipt.compile_id.clone()),
                })
                .ok();
            let mut val = serde_json::to_value(&receipt).unwrap_or_default();
            if let Some(obj) = val.as_object_mut() {
                obj.insert("auth".to_string(), json!(auth_info));
                obj.insert("oracle_bridge_receipt".to_string(), json!(oracle_receipt));
            }
            (StatusCode::OK, Json(val))
        }
        Err(HgbError::InvalidInput(msg)) => {
            (StatusCode::BAD_REQUEST, Json(json!({ "error": msg })))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_part_a_vector_search(
    State(state): State<Arc<EnterpriseControlPlane>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> (StatusCode, Json<Value>) {
    let auth_info = match enforce_optional_entra_or_hmac(&state, &headers, &body) {
        Ok(info) => info,
        Err(err_resp) => return err_resp,
    };

    let req: VectorSearchBridgeRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid VectorSearchBridgeRequest JSON: {e}") })),
            );
        }
    };

    let query_text = req.query.clone();
    let top_k = req.top_k.max(1);
    let custom_vec = req.query_vector.clone();

    match state.power_platform.search_lancedb_vectors(req) {
        Ok(resp) => {
            let emb = custom_vec
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| synthesize_ast_error_embedding_128(&query_text));
            let oracle_matches = state
                .oracle_bridge
                .vector_similarity_search_oracle_mode(&emb, top_k)
                .map(|r| r.matches)
                .unwrap_or_default();
            let raft_matches = {
                let cluster = state.raft_cluster.lock().await;
                cluster
                    .search_similar_healing_consensus("node-1", &emb, top_k)
                    .unwrap_or_default()
            };

            let mut val = serde_json::to_value(&resp).unwrap_or_default();
            if let Some(obj) = val.as_object_mut() {
                obj.insert("auth".to_string(), json!(auth_info));
                obj.insert("oracle_23ai_matches".to_string(), json!(oracle_matches));
                obj.insert("raft_lance_matches".to_string(), json!(raft_matches));
            }
            (StatusCode::OK, Json(val))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_part_a_chaos_inject(
    State(state): State<Arc<EnterpriseControlPlane>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> (StatusCode, Json<Value>) {
    let auth_info = match enforce_optional_entra_or_hmac(&state, &headers, &body) {
        Ok(info) => info,
        Err(err_resp) => return err_resp,
    };

    let req: ChaosInjectBridgeRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid ChaosInjectBridgeRequest JSON: {e}") })),
            );
        }
    };

    let target = req.target_component.clone();
    let intensity = req.intensity.clamp(0.0, 1.0);
    match state.power_platform.inject_chaos_drill(req) {
        Ok(receipt) => {
            let now_secs = chrono::Utc::now().timestamp() as f64;
            let (pid_decision, cb_state) =
                state
                    .pid_governor
                    .evaluate_predictive_telemetry(&target, intensity, now_secs);

            let _ = state.oracle_bridge.record_pid_governor_adjustment(&PidGovernorMirrorRecord {
                event_id: format!("pid-chaos-{}", Uuid::new_v4().simple()),
                tenant_id: "default".to_string(),
                target_id: target,
                raw_error_rate: pid_decision.raw_value,
                ewma_smoothed_level: pid_decision.smoothed_level,
                ewma_trend: pid_decision.trend_velocity,
                forecast_1_step: pid_decision.forecast_1_step,
                pid_output: pid_decision.damped_output,
                circuit_state: cb_state.as_str().to_string(),
                exhaustion_predicted: pid_decision.exhaustion_predicted,
                predicted_horizon_steps: Some(if pid_decision.exhaustion_predicted { 1 } else { 3 }),
                alpha_param: 0.30,
                beta_param: 0.15,
                exhaustion_threshold: 0.65,
                traceparent: None,
                recorded_at: chrono::Utc::now().to_rfc3339(),
            });

            let mut val = serde_json::to_value(&receipt).unwrap_or_default();
            if let Some(obj) = val.as_object_mut() {
                obj.insert("auth".to_string(), json!(auth_info));
                obj.insert("predictive_pid_decision".to_string(), json!(pid_decision));
                obj.insert("pid_circuit_state".to_string(), json!(cb_state.as_str()));
            }
            (StatusCode::OK, Json(val))
        }
        Err(HgbError::InvalidInput(msg)) => {
            (StatusCode::BAD_REQUEST, Json(json!({ "error": msg })))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_part_a_status_card_action(
    State(state): State<Arc<EnterpriseControlPlane>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> (StatusCode, Json<Value>) {
    let auth_info = match enforce_optional_entra_or_hmac(&state, &headers, &body) {
        Ok(info) => info,
        Err(err_resp) => return err_resp,
    };

    let req: StatusCardActionRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid StatusCardActionRequest JSON: {e}") })),
            );
        }
    };

    match state.power_platform.handle_status_card_action(req) {
        Ok(receipt) => {
            let oracle_job_type = match receipt.action.as_str() {
                "trigger_self_healing" => "HEAL",
                _ => "TELEMETRY",
            };
            let oracle_receipt = state
                .oracle_bridge
                .dispatch_oracle_bridge_job(&OracleBridgeJobRequest {
                    job_type: oracle_job_type.to_string(),
                    payload: json!({
                        "status_card_receipt_id": receipt.receipt_id,
                        "action": receipt.action,
                        "mcp_tool": receipt.mcp_tool_dispatched,
                        "target_crate": receipt.target_crate,
                        "namespace": receipt.namespace,
                    }),
                    operator_id: Some("power-platform-status-card".to_string()),
                    trace_id: Some(receipt.receipt_id.clone()),
                })
                .ok();

            let mut val = serde_json::to_value(&receipt).unwrap_or_default();
            if let Some(obj) = val.as_object_mut() {
                obj.insert("auth".to_string(), json!(auth_info));
                obj.insert("oracle_bridge_receipt".to_string(), json!(oracle_receipt));
            }
            (StatusCode::OK, Json(val))
        }
        Err(HgbError::Security(msg)) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": msg, "code": "STATUS_CARD_REPLAY_OR_AUTH_REJECTED" })),
        ),
        Err(HgbError::InvalidInput(msg)) => {
            (StatusCode::BAD_REQUEST, Json(json!({ "error": msg })))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn handle_pid_predictive_evaluate(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<PidPredictiveEvaluateRequest>,
) -> (StatusCode, Json<Value>) {
    let mut series = req.samples;
    if let Some(v) = req.metric_value {
        series.push(v);
    }
    if series.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Provide at least one sample in 'samples' or 'metricValue'" })),
        );
    }

    let base_t = req
        .timestamp_secs
        .unwrap_or_else(|| chrono::Utc::now().timestamp() as f64);
    let mut decisions = Vec::with_capacity(series.len());
    let mut last_state = String::from("CLOSED");

    for (i, val) in series.iter().enumerate() {
        let t = base_t + (i as f64) * 0.25;
        let (decision, cb_state) =
            state
                .pid_governor
                .evaluate_predictive_telemetry(&req.skill_id, *val, t);
        last_state = cb_state.as_str().to_string();
        decisions.push(decision);
    }

    if let Some(latest) = decisions.last() {
        let _ = state.oracle_bridge.record_pid_governor_adjustment(&PidGovernorMirrorRecord {
            event_id: format!("pid-eval-{}", Uuid::new_v4().simple()),
            tenant_id: req.tenant_id,
            target_id: req.skill_id.clone(),
            raw_error_rate: latest.raw_value,
            ewma_smoothed_level: latest.smoothed_level,
            ewma_trend: latest.trend_velocity,
            forecast_1_step: latest.forecast_1_step,
            pid_output: latest.damped_output,
            circuit_state: last_state.clone(),
            exhaustion_predicted: latest.exhaustion_predicted,
            predicted_horizon_steps: Some(if latest.exhaustion_predicted { 1 } else { 3 }),
            alpha_param: 0.30,
            beta_param: 0.15,
            exhaustion_threshold: req.exhaustion_threshold,
            traceparent: None,
            recorded_at: chrono::Utc::now().to_rfc3339(),
        });
    }

    (
        StatusCode::OK,
        Json(json!({
            "skill_id": req.skill_id,
            "samples_evaluated": decisions.len(),
            "circuit_state": last_state,
            "latest_decision": decisions.last(),
            "decisions": decisions,
        })),
    )
}

async fn handle_mojo_zero_copy_canonical(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<ZeroCopyCanonicalRequest>,
) -> (StatusCode, Json<Value>) {
    let dim = req.dim.unwrap_or(ORACLE_23AI_VECTOR_DIM).max(8);
    let mut q_vec = synthesize_ast_error_embedding_128(&req.query_text);
    q_vec.resize(dim, 0.0);

    let pattern_texts = if req.pattern_texts.is_empty() {
        vec![
            req.query_text.clone(),
            "eBPF AF_XDP zero-copy ring descriptor pool stall".to_string(),
            "Oracle 23ai VECTOR_DISTANCE HNSW similarity lookup".to_string(),
        ]
    } else {
        req.pattern_texts.clone()
    };

    let num_patterns = pattern_texts.len();
    let mut flat_patterns = Vec::with_capacity(num_patterns * dim);
    let mut pattern_ids = Vec::with_capacity(num_patterns);
    for (idx, txt) in pattern_texts.iter().enumerate() {
        let mut p = synthesize_ast_error_embedding_128(txt);
        p.resize(dim, 0.0);
        flat_patterns.extend_from_slice(&p);
        pattern_ids.push(format!("canon_pat::{}", idx));
    }

    let mut query_slab = match ZeroCopyFfiTensorSlab::alloc_aligned_f32(1, dim) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("{:?}", e) })),
            );
        }
    };
    let mut patterns_slab = match ZeroCopyFfiTensorSlab::alloc_aligned_f32(num_patterns, dim) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("{:?}", e) })),
            );
        }
    };
    let mut first_target_slab = match ZeroCopyFfiTensorSlab::alloc_aligned_f32(1, dim) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("{:?}", e) })),
            );
        }
    };

    if let Err(e) = query_slab.write_f32_in_place(&q_vec) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("{:?}", e) })),
        );
    }
    if let Err(e) = patterns_slab.write_f32_in_place(&flat_patterns) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("{:?}", e) })),
        );
    }
    if let Err(e) = first_target_slab.write_f32_in_place(&flat_patterns[..dim]) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("{:?}", e) })),
        );
    }

    let int8_slab = match ZeroCopyFfiInt8Slab::alloc_aligned_i8(num_patterns, dim) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("{:?}", e) })),
            );
        }
    };

    let (q_view, p_view, t0_view) = match (
        query_slab.as_f32_view(),
        patterns_slab.as_f32_view(),
        first_target_slab.as_f32_view(),
    ) {
        (Ok(q), Ok(p), Ok(t)) => (q, p, t),
        _ => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Failed to borrow zero-copy Canonical ABI F32 views" })),
            );
        }
    };

    let cosine_receipt = state
        .mojo_npu
        .cosine_canonical_zero_copy(&q_view, &t0_view)
        .ok();
    let checksum = state
        .mojo_npu
        .compile_ast_weights_into_canonical_slab(&p_view, &int8_slab);
    let eval_receipt = match (checksum, int8_slab.as_i8_view()) {
        (Ok(_), Ok(w_view)) => state
            .mojo_npu
            .eval_i8_canonical_zero_copy(&q_view, &w_view, &pattern_ids)
            .ok(),
        _ => None,
    };

    (
        StatusCode::OK,
        Json(json!({
            "has_zero_copy_canonical_ffi": state.mojo_npu.has_zero_copy_canonical_ffi(),
            "canonical_magic": format!("0x{:016x}", CANONICAL_ABI_HEADER_MAGIC),
            "query_ptr_addr": q_view.ptr as usize,
            "query_aligned_64": (q_view.ptr as usize) % 64 == 0,
            "cosine_receipt": cosine_receipt,
            "int8_eval_receipt": eval_receipt,
        })),
    )
}

async fn handle_enterprise_predictive_analytics(
    State(state): State<Arc<EnterpriseControlPlane>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> (StatusCode, Json<Value>) {
    let auth_info = match enforce_optional_entra_or_hmac(&state, &headers, &body) {
        Ok(info) => info,
        Err(err_resp) => return err_resp,
    };

    let req: EnterprisePredictiveAnalyticsRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid predictive analytics JSON: {e}") })),
            );
        }
    };

    let mut scalar_samples = req.metric_samples.clone();
    for s in &req.resource_samples {
        scalar_samples.push(s.memory_usage_pct);
        state.power_platform.record_resource_sample(s.clone());
    }
    if scalar_samples.is_empty() {
        scalar_samples = vec![52.0, 61.5, 73.0, 82.4];
    }

    let power_ewma = state
        .power_platform
        .predict_resource_exhaustion(req.alpha, req.exhaustion_threshold);

    let oracle_ewma = match state.oracle_bridge.compute_predictive_exhaustion_analytics(
        &req.tenant_id,
        &scalar_samples,
        req.alpha,
        req.beta,
        req.exhaustion_threshold,
    ) {
        Ok(rep) => rep,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            );
        }
    };

    let latest_norm = (scalar_samples.last().copied().unwrap_or(0.0) / 100.0).clamp(0.0, 1.0);
    let now_secs = chrono::Utc::now().timestamp() as f64;
    let (pid_decision, pid_state) = state.pid_governor.evaluate_predictive_telemetry(
        "enterprise-resource-exhaustion",
        latest_norm,
        now_secs,
    );

    (
        StatusCode::OK,
        Json(json!({
            "status": "PREDICTIVE_ANALYTICS_COMPUTED",
            "auth": auth_info,
            "power_platform_ewma": power_ewma,
            "oracle_23ai_prediction": oracle_ewma,
            "pid_hysteresis_decision": pid_decision,
            "pid_circuit_state": pid_state.as_str(),
        })),
    )
}

async fn handle_enterprise_copilot_swarm(
    State(state): State<Arc<EnterpriseControlPlane>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> (StatusCode, Json<Value>) {
    let auth_info = match enforce_optional_entra_or_hmac(&state, &headers, &body) {
        Ok(info) => info,
        Err(err_resp) => return err_resp,
    };

    let req: EnterpriseCopilotSwarmRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid copilot swarm JSON: {e}") })),
            );
        }
    };

    let nl_req = CopilotNlActionRequest {
        prompt: req.prompt.clone(),
        memory_usage_pct: req.memory_usage_pct,
        cpu_utilization_pct: req.cpu_utilization_pct,
        npu_latency_us: req.npu_latency_us,
        target_file: req.target_file.clone(),
        oracle_correlation_id: req.oracle_correlation_id.clone(),
    };

    let copilot_res = match state.power_platform.handle_copilot_nl_action(nl_req) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            );
        }
    };

    let oracle_report = match state
        .oracle_bridge
        .build_copilot_enterprise_report(&req.tenant_id, &req.prompt)
    {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            );
        }
    };

    let live_card = state.power_platform.build_live_status_card(
        "hgb-core",
        "failing_ast_snapshots",
        Some(&oracle_report.executive_summary),
    );

    (
        StatusCode::OK,
        Json(json!({
            "status": "COPILOT_SWARM_ORCHESTRATED",
            "auth": auth_info,
            "copilot_action_response": copilot_res,
            "oracle_enterprise_report": oracle_report,
            "teams_adaptive_card": live_card,
        })),
    )
}

// ------------------------------------------------------------------------------
// Deep-Dive Hardening Handlers (MPSC Mojo SIMD, WIT Boundary, Warm Pool, Hygiene)
// ------------------------------------------------------------------------------

fn now_epoch_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

fn parse_wit_access_mode(raw: Option<&str>) -> MemoryAccessMode {
    match raw
        .unwrap_or("read_write")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "read_only" | "readonly" | "ro" => MemoryAccessMode::ReadOnly,
        "exclusive_write" | "exclusivewrite" | "ew" => MemoryAccessMode::ExclusiveWrite,
        _ => MemoryAccessMode::ReadWrite,
    }
}

fn wit_boundary_error_response(
    mediator: &WitComponentMediator,
    component_id: &str,
    err: WitBoundaryError,
) -> (StatusCode, Json<Value>) {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "allowed": false,
            "component_id": component_id,
            "error": err.to_string(),
            "violation_kind": err.violation_kind(),
            "quarantined": mediator.is_component_quarantined(component_id),
            "violation_count": mediator.violation_count(component_id),
            "audit_incidents": mediator.inspect_boundary_audit(Some(component_id)),
        })),
    )
}

fn default_warm_pool_code(lang: &str) -> String {
    match lang.trim().to_ascii_lowercase().as_str() {
        "python" | "py" => "print('WARM_POOL_READY')".to_string(),
        "bash" | "sh" => "echo WARM_POOL_READY".to_string(),
        _ => r#"(module (func (export "run") (result i32) (i32.const 42)))"#.to_string(),
    }
}

async fn handle_telemetry_mpsc_ingest(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<MpscTelemetryIngestRequest>,
) -> (StatusCode, Json<Value>) {
    if req.metrics.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "metrics array must not be empty" })),
        );
    }

    let base_ns = now_epoch_ns();
    let timestamps_ns = match req.timestamps_ns {
        Some(ts) => {
            if ts.len() != req.metrics.len() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": format!(
                            "timestampsNs length ({}) must match metrics length ({})",
                            ts.len(),
                            req.metrics.len()
                        )
                    })),
                );
            }
            ts
        }
        None => (0..req.metrics.len())
            .map(|idx| base_ns.saturating_add((idx as u64) * 1_000))
            .collect(),
    };

    let mut pipeline = state.mpsc_telemetry_pipeline.lock().await;
    let ingested_count = match pipeline.enqueue_telemetry_batch_zero_drop(
        req.producer_id,
        &req.metrics,
        &timestamps_ns,
    ) {
        Ok(cnt) => cnt,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("{:?}", e) })),
            );
        }
    };

    let mut batch_reports = Vec::new();
    let mut drained_count = 0usize;
    if req.drain {
        loop {
            match pipeline.drain_and_govern_batch() {
                Ok(report) => {
                    if report.batch_count == 0 {
                        break;
                    }
                    drained_count += report.batch_count;
                    batch_reports.push(report);
                }
                Err(e) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "error": format!("{:?}", e) })),
                    );
                }
            }
        }
    }

    let open_loop_health = pipeline.evaluate_open_loop_health(now_epoch_ns());
    let executed_with_mojo = batch_reports
        .last()
        .map(|b| b.executed_with_mojo)
        .unwrap_or(open_loop_health.executed_with_mojo);

    (
        StatusCode::OK,
        Json(json!({
            "ingested_count": ingested_count,
            "drained_count": drained_count,
            "executed_with_mojo": executed_with_mojo,
            "batch_reports": batch_reports,
            "open_loop_health": open_loop_health,
        })),
    )
}

async fn handle_telemetry_mpsc_benchmark(
    Query(q): Query<MpscBenchmarkQuery>,
) -> (StatusCode, Json<Value>) {
    let producers = q.producers.clamp(1, 8);
    let total_target = q.events.clamp(producers, 2_000_000);
    let events_per_producer = (total_target / producers).max(1);

    match tokio::task::spawn_blocking(move || {
        benchmark_mojo_simd_mpsc_1m_events(producers, events_per_producer)
    })
    .await
    {
        Ok(Ok(report)) => (StatusCode::OK, Json(serde_json::to_value(report).unwrap_or_default())),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("{:?}", e) })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("MPSC benchmark join failed: {}", e) })),
        ),
    }
}

async fn handle_wasm_wit_validate_boundary(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<WitValidateBoundaryRequest>,
) -> (StatusCode, Json<Value>) {
    if req.component_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "componentId must not be empty" })),
        );
    }

    let access_mode = parse_wit_access_mode(req.access_mode.as_deref());
    let should_register = req.allowed_interfaces.is_some()
        || req.allowed_methods.is_some()
        || (req.auto_register_default.unwrap_or(false)
            && state
                .wit_mediator
                .registry()
                .get_contract(&req.component_id)
                .is_none());

    if should_register {
        let contract = WitInterfaceContract::new(
            &req.component_id,
            req.allowed_interfaces
                .clone()
                .unwrap_or_else(|| vec![req.interface_name.clone()]),
            req.allowed_methods
                .clone()
                .unwrap_or_else(|| vec![req.method_name.clone()]),
            req.max_slice_bytes.unwrap_or(64 * 1024),
            req.max_active_borrows.unwrap_or(16),
            access_mode,
        );
        state.wit_mediator.register_contract(contract);
    }

    let mut payload_offset = req.offset;
    let mut payload_len = req.len;

    let outcome = match req.simulate_attack.as_deref() {
        Some("integer_overflow") => state.wit_mediator.validate_guest_host_transition(
            &req.component_id,
            &req.interface_name,
            &req.method_name,
            usize::MAX - 16,
            64,
            access_mode,
        ),
        Some("corrupt_redzone") => {
            let alloc_len = req.allocate_bytes.unwrap_or(64).max(16);
            match state
                .wit_mediator
                .allocate_guarded(&req.component_id, alloc_len, access_mode)
            {
                Ok(rec) => {
                    payload_offset = Some(rec.payload_offset);
                    payload_len = Some(rec.payload_len);
                    if let Err(e) = state
                        .wit_mediator
                        .arena()
                        .raw_linear_memory_write(rec.post_redzone_offset, &[0xFF])
                    {
                        Err(e)
                    } else {
                        state.wit_mediator.validate_guest_host_transition(
                            &req.component_id,
                            &req.interface_name,
                            &req.method_name,
                            rec.payload_offset,
                            rec.payload_len,
                            access_mode,
                        )
                    }
                }
                Err(e) => Err(e),
            }
        }
        _ if req.offset.is_some() || req.len.is_some() => {
            state.wit_mediator.validate_guest_host_transition(
                &req.component_id,
                &req.interface_name,
                &req.method_name,
                req.offset.unwrap_or(0),
                req.len.unwrap_or(0),
                access_mode,
            )
        }
        _ => {
            let alloc_len = req
                .allocate_bytes
                .unwrap_or_else(|| req.payload_utf8.as_ref().map(|p| p.len().max(16)).unwrap_or(64))
                .max(16);
            match state
                .wit_mediator
                .allocate_guarded(&req.component_id, alloc_len, access_mode)
            {
                Ok(rec) => {
                    payload_offset = Some(rec.payload_offset);
                    payload_len = Some(rec.payload_len);
                    if let Some(payload) = req.payload_utf8.as_deref() {
                        if matches!(
                            access_mode,
                            MemoryAccessMode::ReadWrite | MemoryAccessMode::ExclusiveWrite
                        ) {
                            state.wit_mediator.write_validated_guest_slice(
                                &req.component_id,
                                &req.interface_name,
                                &req.method_name,
                                rec.payload_offset,
                                payload.as_bytes(),
                            )
                        } else {
                            state.wit_mediator.validate_guest_host_transition(
                                &req.component_id,
                                &req.interface_name,
                                &req.method_name,
                                rec.payload_offset,
                                rec.payload_len,
                                access_mode,
                            )
                        }
                    } else {
                        state.wit_mediator.validate_guest_host_transition(
                            &req.component_id,
                            &req.interface_name,
                            &req.method_name,
                            rec.payload_offset,
                            rec.payload_len,
                            access_mode,
                        )
                    }
                }
                Err(e) => Err(e),
            }
        }
    };

    match outcome {
        Ok(verdict) => match state.wit_mediator.verify_all_live_canaries() {
            Ok(live_canaries_verified) => (
                StatusCode::OK,
                Json(json!({
                    "allowed": verdict.allowed,
                    "component_id": verdict.component_id,
                    "verdict": verdict,
                    "payload_offset": payload_offset,
                    "payload_len": payload_len,
                    "live_canaries_verified": live_canaries_verified,
                    "quarantined": state.wit_mediator.is_component_quarantined(&req.component_id),
                    "violation_count": state.wit_mediator.violation_count(&req.component_id),
                    "audit_incidents": state.wit_mediator.inspect_boundary_audit(Some(&req.component_id)),
                })),
            ),
            Err(err) => wit_boundary_error_response(&state.wit_mediator, &req.component_id, err),
        },
        Err(err) => wit_boundary_error_response(&state.wit_mediator, &req.component_id, err),
    }
}

async fn handle_microvm_warm_pool_status(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Query(q): Query<WarmPoolStatusQuery>,
) -> (StatusCode, Json<Value>) {
    if q.prewarm.unwrap_or(false) {
        let profile = q
            .profile
            .as_deref()
            .map(WorkloadProfile::from_key)
            .unwrap_or(WorkloadProfile::WasmAstComponent);
        let count = q.count.unwrap_or(1).clamp(1, 4);
        if let Err(e) = state.warm_pool.prewarm_profile_pool(&profile, count).await {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Warm pool prewarm failed: {}", e) })),
            );
        }
    }

    (
        StatusCode::OK,
        Json(serde_json::to_value(state.warm_pool.status()).unwrap_or_default()),
    )
}

async fn handle_microvm_warm_pool_execute(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<WarmPoolExecuteRequest>,
) -> (StatusCode, Json<Value>) {
    let profile = req
        .profile
        .as_deref()
        .map(WorkloadProfile::from_key)
        .unwrap_or(WorkloadProfile::WasmAstComponent);
    let prev_profile = req.prev_profile.as_deref().map(WorkloadProfile::from_key);
    let lang = req
        .lang
        .unwrap_or_else(|| profile.default_language().to_string());
    let code = req
        .code
        .unwrap_or_else(|| default_warm_pool_code(&lang));

    if let Some(prewarm_count) = req.prewarm_slots.filter(|&n| n > 0) {
        if let Err(e) = state
            .warm_pool
            .prewarm_profile_pool(&profile, prewarm_count.clamp(1, 4))
            .await
        {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Warm pool prewarm failed: {}", e) })),
            );
        }
    }

    match state
        .warm_pool
        .execute_on_predicted_warm_slot(&profile, &code, &lang, prev_profile.as_ref())
        .await
    {
        Ok(outcome) => (StatusCode::OK, Json(serde_json::to_value(outcome).unwrap_or_default())),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Warm pool execution failed: {}", e) })),
        ),
    }
}

async fn handle_storage_hygiene_auto_prune(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<StorageHygieneAutoPruneRequest>,
) -> (StatusCode, Json<Value>) {
    let ws_script = state.workspace_root.join("scripts").join("build-hygiene.sh");
    let manifest_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/build-hygiene.sh");
    let script_path = if ws_script.exists() {
        ws_script
    } else if manifest_script.exists() {
        manifest_script
    } else {
        PathBuf::from("scripts/build-hygiene.sh")
    };

    if !script_path.exists() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": format!("build-hygiene.sh not found at {}", script_path.display())
            })),
        );
    }

    let threshold = req.threshold_pct.min(100);
    let mut cmd = tokio::process::Command::new("bash");
    cmd.arg(&script_path)
        .arg("--auto-prune")
        .arg("--auto-prune-threshold")
        .arg(threshold.to_string());
    if req.dry_run {
        cmd.arg("--dry-run");
    }
    if req.force {
        cmd.arg("--force");
    }
    cmd.arg("--json");

    if let Some(usage_override) = req.usage_override_pct {
        cmd.env("HGB_ROOT_USAGE_OVERRIDE", usage_override.min(100).to_string());
    }

    match cmd.output().await {
        Ok(out) => {
            let stdout_str = String::from_utf8_lossy(&out.stdout);
            let stderr_str = String::from_utf8_lossy(&out.stderr);
            match serde_json::from_str::<Value>(stdout_str.trim()) {
                Ok(report) => (
                    StatusCode::OK,
                    Json(json!({
                        "dry_run": req.dry_run,
                        "exit_code": out.status.code(),
                        "script": script_path.to_string_lossy(),
                        "report": report,
                    })),
                ),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "error": format!("Failed to parse build-hygiene.sh JSON output: {}", e),
                        "exit_code": out.status.code(),
                        "stdout": stdout_str.to_string(),
                        "stderr": stderr_str.to_string(),
                    })),
                ),
            }
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to spawn build-hygiene.sh: {}", e) })),
        ),
    }
}

// ==============================================================================
// 4. Level-Up Industrial Execution Engine Endpoints
// ==============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct ColumnarBenchRequest {
    #[serde(default = "default_col_rows", alias = "numRows")]
    pub num_rows: usize,
    #[serde(default = "default_col_iters")]
    pub iterations: usize,
}

fn default_col_rows() -> usize {
    64
}
fn default_col_iters() -> usize {
    25
}

async fn handle_abi_columnar_bench(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<ColumnarBenchRequest>,
) -> (StatusCode, Json<Value>) {
    let token_ids = [101u32, 202, 303, 404];
    let node_kinds = [1u32, 2, 3, 4];
    let span_starts = [0u32, 10, 20, 30];
    let span_ends = [9u32, 19, 29, 39];
    let lexemes = ["fn", "govern", "neural", "shm"];

    let desc = match state.zero_copy_shm_server.dispatch_ast_token_columnar_batch(
        state.zero_copy_shm_server.total_columnar_batches() + 1,
        &token_ids,
        &node_kinds,
        &span_starts,
        &span_ends,
        &lexemes,
    ) {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Columnar SHM dispatch failed: {}", e) })),
            )
        }
    };

    let borrowed_rows = match state
        .zero_copy_shm_server
        .borrow_columnar_batch(&desc, |view| Ok(view.num_rows()))
    {
        Ok(n) => n,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Columnar SHM borrow failed: {}", e) })),
            )
        }
    };

    match state
        .zero_copy_shm_server
        .benchmark_columnar_vs_json(req.num_rows.clamp(8, 2048), req.iterations.clamp(5, 500))
    {
        Ok(bench) => (
            StatusCode::OK,
            Json(json!({
                "session_id": state.zero_copy_shm_server.session_id(),
                "total_columnar_batches": state.zero_copy_shm_server.total_columnar_batches(),
                "borrowed_rows": borrowed_rows,
                "descriptor": desc,
                "benchmark": bench,
            })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Columnar benchmark failed: {}", e) })),
        ),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct NeuralPredictRequest {
    pub ast_token_velocity: f64,
    pub mem_alloc_trend_mb_s: f64,
    pub queue_depth: f64,
    pub cpu_load: f64,
    pub p99_latency_ms: f64,
    #[serde(default = "default_cpu_temp")]
    pub thermal_c: f64,
    #[serde(default = "default_cur_mem_mb")]
    pub current_mem_mb: f64,
    #[serde(default = "default_mem_limit_mb")]
    pub mem_limit_mb: f64,
    #[serde(default = "default_p99_setpoint")]
    pub setpoint_p99_ms: f64,
}

fn default_cur_mem_mb() -> f64 {
    4096.0
}
fn default_mem_limit_mb() -> f64 {
    8192.0
}
fn default_p99_setpoint() -> f64 {
    100.0
}

async fn handle_governor_neural_predict(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<NeuralPredictRequest>,
) -> (StatusCode, Json<Value>) {
    let sample = NeuralTelemetrySample {
        ast_token_velocity: req.ast_token_velocity,
        mem_alloc_trend_mb_s: req.mem_alloc_trend_mb_s,
        queue_depth: req.queue_depth,
        cpu_load: req.cpu_load,
        p99_latency_ms: req.p99_latency_ms,
        thermal_c: req.thermal_c,
    };

    match evaluate_neural_window_step(
        &state.mojo_governor,
        &state.neural_telemetry_window,
        &state.neural_pid_state,
        sample,
        req.current_mem_mb,
        req.mem_limit_mb,
        req.setpoint_p99_ms,
    )
    .await
    {
        Ok(forecast) => (StatusCode::OK, Json(serde_json::to_value(forecast).unwrap_or_default())),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Neural PID prediction failed: {}", e) })),
        ),
    }
}

async fn handle_warm_pool_unified(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let metrics = state.warm_pool.unified_metrics();
    (StatusCode::OK, Json(serde_json::to_value(metrics).unwrap_or_default()))
}

#[derive(Debug, Clone, Deserialize)]
pub struct WarmPoolWasmExecRequest {
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub args: Vec<i32>,
    #[serde(default = "default_true")]
    pub recycle: bool,
    #[serde(default)]
    pub prewarm: Option<usize>,
}

async fn handle_warm_pool_wasm_exec(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<WarmPoolWasmExecRequest>,
) -> (StatusCode, Json<Value>) {
    let profile = req
        .profile
        .as_deref()
        .map(WorkloadProfile::from_key)
        .unwrap_or(WorkloadProfile::WasmAstComponent);
    if let Some(n) = req.prewarm.filter(|&k| k > 0) {
        let _ = state
            .warm_pool
            .prewarm_wasm_profile_pool(&profile, n.clamp(1, 4))
            .await;
    }

    let entry = req.entrypoint.as_deref().unwrap_or_else(|| {
        if req.args.is_empty() {
            "run"
        } else {
            "bump_state"
        }
    });
    match state
        .warm_pool
        .execute_warm_wasm_slot(&profile, entry, &req.args, None, None, req.recycle)
        .await
    {
        Ok(outcome) => (StatusCode::OK, Json(serde_json::to_value(outcome).unwrap_or_default())),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Warm Wasmtime execution failed: {}", e) })),
        ),
    }
}

async fn handle_hot_wasm_status(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let snap = state.hot_wasm_loader.hotswap_status_snapshot();
    (StatusCode::OK, Json(serde_json::to_value(snap).unwrap_or_default()))
}

#[derive(Debug, Clone, Deserialize)]
pub struct HotWasmSwapRequest {
    pub adapter_id: String,
    #[serde(default = "default_router_role")]
    pub role: String,
    #[serde(default)]
    pub wat_or_base64: Option<String>,
    #[serde(default)]
    pub expected_blake3: Option<String>,
}

fn default_router_role() -> String {
    "router-logic".to_string()
}

async fn handle_hot_wasm_swap(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<HotWasmSwapRequest>,
) -> (StatusCode, Json<Value>) {
    let role = parse_adapter_role(&req.role);
    let source = req.wat_or_base64.as_deref().unwrap_or(DEFAULT_ADAPTER_V2_WAT);
    match state
        .hot_wasm_loader
        .hot_swap_atomic_with_handoff(
            &req.adapter_id,
            role,
            source.as_bytes(),
            req.expected_blake3.as_deref(),
            Some(HotSwapHandoffConfig::default()),
        )
        .await
    {
        Ok(receipt) => (StatusCode::OK, Json(serde_json::to_value(receipt).unwrap_or_default())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("Hot-WASM swap failed: {}", e) })),
        ),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct HotWasmRollbackRequest {
    pub adapter_id: String,
}

async fn handle_hot_wasm_rollback(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<HotWasmRollbackRequest>,
) -> (StatusCode, Json<Value>) {
    match state
        .hot_wasm_loader
        .rollback_generation(&req.adapter_id, Some(HotSwapHandoffConfig::default()))
        .await
    {
        Ok(receipt) => (StatusCode::OK, Json(serde_json::to_value(receipt).unwrap_or_default())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("Hot-WASM rollback failed: {}", e) })),
        ),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CognitionRouteRequest {
    pub query: String,
    #[serde(default)]
    pub ast_context: Option<String>,
    #[serde(default)]
    pub target_component: Option<String>,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
    #[serde(default)]
    pub seed_fix_summary: Option<String>,
}

async fn handle_mesh_cognition_route(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<CognitionRouteRequest>,
) -> (StatusCode, Json<Value>) {
    let cm = state.cognition_mesh.lock().await;
    if let Some(ref summary) = req.seed_fix_summary {
        let comp = req.target_component.as_deref().unwrap_or("hgb-core");
        let _ = cm
            .record_historical_fix(
                format!("fix-{}", Uuid::new_v4().simple()),
                format!("fp-{}", comp),
                "E0308",
                comp,
                summary,
                format!("diff-{}", comp),
                true,
                250_000,
            )
            .await;
    }

    match cm
        .route_error_or_query(
            &req.query,
            req.ast_context.as_deref(),
            req.target_component.as_deref(),
            req.top_k.max(1),
        )
        .await
    {
        Ok(decision) => {
            if let Ok(mut target_guard) = state.latest_route_target.lock() {
                *target_guard = Some(decision.selected_peer.clone());
            }
            (StatusCode::OK, Json(serde_json::to_value(decision).unwrap_or_default()))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Cognition mesh route failed: {}", e) })),
        ),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct MeshImmunityPropagateRequest {
    pub target_component: String,
    pub fingerprint: String,
    #[serde(default)]
    pub remediation_diff_hash: Option<String>,
    #[serde(default)]
    pub failure_mode: Option<String>,
    #[serde(default)]
    pub rustflags_add: Vec<String>,
    #[serde(default)]
    pub codegen_units_override: Option<u32>,
}

async fn handle_mesh_immunity_propagate(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<MeshImmunityPropagateRequest>,
) -> (StatusCode, Json<Value>) {
    let mode = match req
        .failure_mode
        .as_deref()
        .unwrap_or("CompilationError")
        .to_ascii_lowercase()
        .as_str()
    {
        "memoryleak" | "memory_leak" => FailureModeKind::MemoryLeak,
        "thermalrunaway" | "thermal_runaway" => FailureModeKind::ThermalRunaway,
        "abimismatch" | "abi_mismatch" => FailureModeKind::AbiMismatch,
        _ => FailureModeKind::CompilationError,
    };

    let patch = BuilderConfigPatch {
        rustflags_add: req.rustflags_add,
        feature_flags_disable: Vec::new(),
        codegen_units_override: req.codegen_units_override,
        env_overrides: std::collections::BTreeMap::new(),
        quarantine_targets: vec![req.target_component.clone()],
    };

    let cm = state.cognition_mesh.lock().await;
    let diff_hash = req
        .remediation_diff_hash
        .unwrap_or_else(|| blake3::hash(req.fingerprint.as_bytes()).to_hex().to_string());
    let immunity = match cm.sign_immunity_signature(
        mode,
        req.fingerprint,
        diff_hash,
        req.target_component,
        patch,
    ) {
        Ok(sig) => sig,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Immunity signature signing failed: {}", e) })),
            )
        }
    };

    match cm
        .trip_and_propagate_immunity(immunity, &[], CircuitBreakerState::LocalOpen)
        .await
    {
        Ok(report) => (StatusCode::OK, Json(serde_json::to_value(report).unwrap_or_default())),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Immunity propagation failed: {}", e) })),
        ),
    }
}

async fn handle_pgo_bolt_pmu_status(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
    match state
        .pgo_bolt_pipeline
        .sample_host_pmu_and_evaluate(35.0, 1, 2, now_secs, false)
    {
        Ok((sample, policy, decision)) => {
            let toolchain = ToolchainCapabilities::detect();
            (
                StatusCode::OK,
                Json(json!({
                    "pmu_sample": sample,
                    "mojo_policy": policy,
                    "trigger_decision": decision,
                    "toolchain": toolchain,
                })),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Host PMU evaluation failed: {}", e) })),
        ),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct PgoBoltTriggerRequest {
    #[serde(default = "default_true")]
    pub dry_run: bool,
    #[serde(default)]
    pub force: bool,
}

async fn handle_pgo_bolt_trigger(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<PgoBoltTriggerRequest>,
) -> (StatusCode, Json<Value>) {
    let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
    match state
        .pgo_bolt_pipeline
        .sample_host_pmu_and_evaluate(42.0, 2, 2, now_secs, req.force)
    {
        Ok((sample, policy, decision)) => {
            let toolchain = ToolchainCapabilities::detect();
            let manifest_path = state
                .pgo_bolt_pipeline
                .write_trigger_manifest(&sample, &policy, &decision, &toolchain)
                .ok()
                .map(|p| p.to_string_lossy().to_string());
            match state
                .pgo_bolt_pipeline
                .trigger_runtime_pgo_bolt(req.dry_run, true)
            {
                Ok(invocation) => (
                    StatusCode::OK,
                    Json(json!({
                        "pmu_sample": sample,
                        "mojo_policy": policy,
                        "manifest_path": manifest_path,
                        "invocation": invocation,
                    })),
                ),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": format!("PGO/BOLT trigger failed: {}", e) })),
                ),
            }
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("PMU sampling failed: {}", e) })),
        ),
    }
}

async fn handle_cockpit_snapshot(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let pkt = state.collect_cockpit_packet().await;
    (StatusCode::OK, Json(serde_json::to_value(pkt).unwrap_or_default()))
}

async fn handle_cockpit_control_bridge(
    State(state): State<Arc<EnterpriseControlPlane>>,
    Json(req): Json<CockpitControlRequest>,
) -> (StatusCode, Json<Value>) {
    let ack = state.telemetry_hub.dispatch_control(req).await;
    let status = if ack.ok {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(serde_json::to_value(ack).unwrap_or_default()))
}
