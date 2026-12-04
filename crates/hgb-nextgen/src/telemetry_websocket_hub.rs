//! # Pillar V: Real-Time Telemetry HUD & PWA Command Center WebSocket Hub
//!
//! Production-grade WebSocket telemetry streaming engine and interactive 3D Autonomous Cockpit bridge:
//! 1. High-frequency WebSocket broadcaster streaming live telemetry across Neural PID Governor,
//!    Unified Firecracker/Wasmtime Warm Pool + Hot-WASM adapters, Cognition Mesh, and PGO/BOLT PMU.
//! 2. Pluggable `CockpitControlHandler` trait wired to both WebSocket inbound control frames and
//!    HTTP `/api/cockpit/control` + `/api/cockpit/state` endpoints.
//! 3. Strict CORS origin validation and configurable Bearer / `X-Hgb-Token` authentication.
//! 4. Embedded interactive 3D Autonomous Cockpit PWA asset at `/cockpit`.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, RwLock};

use hgb_core::error::Result;

/// Default WebSocket port for the Cockpit HUD stream
pub const DEFAULT_TELEMETRY_WS_PORT: u16 = 8998;

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Telemetry details for an active Firecracker microVM instance
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MicrovmHudTelemetry {
    pub vm_id: String,
    pub allocated_ram_mb: u64,
    pub cpu_util_pct: f32,
    pub state: String,
    pub running_tool: Option<String>,
}

/// Telemetry details for a remote node in the cluster mesh
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClusterNodeHudTelemetry {
    pub node_id: String,
    pub endpoint: String,
    pub latency_ms: f32,
    pub status: String,
    pub active_microvms: usize,
}

/// Step in an active agent's live thought chain
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentThoughtStep {
    pub step_index: usize,
    pub agent_role: String,
    pub thought_summary: String,
    pub active_tool: Option<String>,
    pub status: String,
}

/// 500ms-ahead Neural PID Governor & Circuit Breaker telemetry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NeuralGovernorHudState {
    pub exhaustion_prob_500ms: f64,
    pub predicted_mem_mb_500ms: f64,
    pub predicted_p99_ms_500ms: f64,
    pub token_velocity_tps: f64,
    pub mem_alloc_trend_mb_s: f64,
    pub circuit_state: String,
    pub pid_output: f64,
    pub is_mojo_accelerated: bool,
}

impl Default for NeuralGovernorHudState {
    fn default() -> Self {
        Self {
            exhaustion_prob_500ms: 0.04,
            predicted_mem_mb_500ms: 4120.0,
            predicted_p99_ms_500ms: 14.5,
            token_velocity_tps: 0.0,
            mem_alloc_trend_mb_s: 0.0,
            circuit_state: "CLOSED".to_string(),
            pid_output: 0.0,
            is_mojo_accelerated: false,
        }
    }
}

/// Live Hot-WASM zero-drop adapter state for the Cockpit HUD
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct HotWasmAdapterHudState {
    pub id: String,
    pub role: String,
    pub generation: u64,
    pub in_flight: u64,
    pub swaps_zero_drop: u64,
}

impl Default for HotWasmAdapterHudState {
    fn default() -> Self {
        Self {
            id: "hgb-hot-wasm-core".to_string(),
            role: "router".to_string(),
            generation: 1,
            in_flight: 0,
            swaps_zero_drop: 0,
        }
    }
}

/// Unified Firecracker MicroVM & Wasmtime Warm Pool telemetry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct UnifiedWarmPoolHudState {
    pub firecracker_warm_slots: usize,
    pub wasm_warm_slots: usize,
    pub avg_checkout_us: f64,
    pub hit_ratio: f64,
    pub active_wasm_adapters: Vec<HotWasmAdapterHudState>,
}

impl Default for UnifiedWarmPoolHudState {
    fn default() -> Self {
        Self {
            firecracker_warm_slots: 0,
            wasm_warm_slots: 0,
            avg_checkout_us: 0.0,
            hit_ratio: 0.0,
            active_wasm_adapters: Vec::new(),
        }
    }
}

/// Hagibis Cognition Mesh semantic routing & immunity telemetry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CognitionMeshHudState {
    pub total_peers: usize,
    pub q8_ast_vectors_shared: u64,
    pub routing_cycle_savings_pct: f64,
    pub immunity_signatures_active: usize,
    pub latest_route_target: Option<String>,
}

impl Default for CognitionMeshHudState {
    fn default() -> Self {
        Self {
            total_peers: 0,
            q8_ast_vectors_shared: 0,
            routing_cycle_savings_pct: 0.0,
            immunity_signatures_active: 0,
            latest_route_target: None,
        }
    }
}

/// PGO / BOLT Hardware Performance Monitoring Unit (PMU) telemetry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PgoBoltPmuHudState {
    pub icache_miss_pct: f64,
    pub branch_mispredict_pct: f64,
    pub ipc: f64,
    pub pmu_source: String,
    pub optimization_state: String,
    pub cycles_completed: u64,
}

impl Default for PgoBoltPmuHudState {
    fn default() -> Self {
        Self {
            icache_miss_pct: 0.0,
            branch_mispredict_pct: 0.0,
            ipc: 0.0,
            pmu_source: "baseline_telemetry".to_string(),
            optimization_state: "idle".to_string(),
            cycles_completed: 0,
        }
    }
}

/// Comprehensive telemetry packet broadcasted over WebSockets to Cockpit PWA clients
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryBroadcastPacket {
    pub timestamp_iso: String,
    pub epoch_ms: u64,
    pub cpu_pkg_temp_c: f32,
    pub cpu_governor: String,
    pub cpu_freq_mhz: u64,
    pub mglru_min_ttl_ms: u64,
    pub memory_psi_avg10: f32,
    pub available_ram_mb: u64,
    pub total_ram_mb: u64,
    pub active_microvms: Vec<MicrovmHudTelemetry>,
    pub cluster_mesh_nodes: Vec<ClusterNodeHudTelemetry>,
    pub live_agent_thoughts: Vec<AgentThoughtStep>,
    pub consolidation_status: String,
    #[serde(default)]
    pub neural_governor: NeuralGovernorHudState,
    #[serde(default)]
    pub unified_warm_pool: UnifiedWarmPoolHudState,
    #[serde(default)]
    pub cognition_mesh: CognitionMeshHudState,
    #[serde(default)]
    pub pgo_bolt_pmu: PgoBoltPmuHudState,
}

impl Default for TelemetryBroadcastPacket {
    fn default() -> Self {
        Self {
            timestamp_iso: Utc::now().to_rfc3339(),
            epoch_ms: now_epoch_ms(),
            cpu_pkg_temp_c: 48.0,
            cpu_governor: "performance".to_string(),
            cpu_freq_mhz: 3400,
            mglru_min_ttl_ms: 1000,
            memory_psi_avg10: 0.05,
            available_ram_mb: 4096,
            total_ram_mb: 8192,
            active_microvms: Vec::new(),
            cluster_mesh_nodes: Vec::new(),
            live_agent_thoughts: Vec::new(),
            consolidation_status: "idle".to_string(),
            neural_governor: NeuralGovernorHudState::default(),
            unified_warm_pool: UnifiedWarmPoolHudState::default(),
            cognition_mesh: CognitionMeshHudState::default(),
            pgo_bolt_pmu: PgoBoltPmuHudState::default(),
        }
    }
}

/// Interactive cockpit control command sent from the PWA UI or WebSocket client
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CockpitControlRequest {
    #[serde(alias = "command")]
    pub action: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub intensity: Option<f64>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub adapter_id: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub circuit_state: Option<String>,
    #[serde(default)]
    pub cpu_governor: Option<String>,
    #[serde(default)]
    pub payload: serde_json::Value,
}

impl CockpitControlRequest {
    pub fn param_str<'a>(&'a self, direct: &'a Option<String>, key: &str) -> Option<&'a str> {
        direct
            .as_deref()
            .or_else(|| self.payload.get(key).and_then(|v| v.as_str()))
    }

    pub fn param_f64(&self, direct: Option<f64>, key: &str) -> Option<f64> {
        direct.or_else(|| self.payload.get(key).and_then(|v| v.as_f64()))
    }
}

/// Structured server acknowledgment for cockpit control actions
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CockpitControlAck {
    pub ok: bool,
    pub action: String,
    pub message: String,
    pub executed_by: String,
    pub timestamp_ms: u64,
    #[serde(default)]
    pub updated_state: Option<TelemetryBroadcastPacket>,
}

/// Pluggable async control handler mounted by `hgb-daemon` or standalone hub
#[async_trait::async_trait]
pub trait CockpitControlHandler: Send + Sync {
    async fn handle_control(
        &self,
        req: CockpitControlRequest,
        hub: &TelemetryWebSocketHub,
    ) -> CockpitControlAck;
}

/// Default control handler updating live hub telemetry/chaos state accurately without
/// claiming external kernel or hardware actions it did not execute.
pub struct DefaultCockpitControlHandler;

#[async_trait::async_trait]
impl CockpitControlHandler for DefaultCockpitControlHandler {
    async fn handle_control(
        &self,
        req: CockpitControlRequest,
        hub: &TelemetryWebSocketHub,
    ) -> CockpitControlAck {
        let now_ms = now_epoch_ms();
        let mut packet = hub.get_latest().await;
        packet.timestamp_iso = Utc::now().to_rfc3339();
        packet.epoch_ms = now_ms;

        let push_thought = |pkt: &mut TelemetryBroadcastPacket, role: &str, msg: String, status: &str| {
            let idx = pkt.live_agent_thoughts.len() + 1;
            pkt.live_agent_thoughts.push(AgentThoughtStep {
                step_index: idx,
                agent_role: role.to_string(),
                thought_summary: msg,
                active_tool: Some("cockpit_control".to_string()),
                status: status.to_string(),
            });
            if pkt.live_agent_thoughts.len() > 64 {
                let overflow = pkt.live_agent_thoughts.len() - 64;
                pkt.live_agent_thoughts.drain(0..overflow);
            }
        };

        let action_name = req.action.trim().to_ascii_lowercase();
        let (ok, msg) = match action_name.as_str() {
            "inject_chaos" => {
                let kind = req
                    .param_str(&req.kind, "kind")
                    .unwrap_or("latency_spike")
                    .to_ascii_lowercase();
                let intensity = req
                    .param_f64(req.intensity, "intensity")
                    .unwrap_or(0.75)
                    .clamp(0.1, 1.0);

                match kind.as_str() {
                    "latency_spike" => {
                        packet.neural_governor.predicted_p99_ms_500ms += 120.0 * intensity;
                        packet.neural_governor.exhaustion_prob_500ms =
                            (packet.neural_governor.exhaustion_prob_500ms + 0.45 * intensity).min(0.99);
                        packet.neural_governor.pid_output =
                            (packet.neural_governor.pid_output + intensity * 0.8).min(1.0);
                        packet.neural_governor.circuit_state = if intensity >= 0.7 {
                            "OPEN".to_string()
                        } else {
                            "HALF_OPEN".to_string()
                        };
                        packet.consolidation_status = "chaos_latency_spike_recorded".to_string();
                        let thought_msg = format!(
                            "Recorded latency_spike perturbation (intensity={:.2}); predicted_p99={:.1}ms, circuit={}",
                            intensity,
                            packet.neural_governor.predicted_p99_ms_500ms,
                            packet.neural_governor.circuit_state
                        );
                        push_thought(&mut packet, "ChaosHubState", thought_msg, "warning");
                        (
                            true,
                            format!(
                                "Hub telemetry updated for chaos kind='latency_spike' (intensity={:.2}); no host kernel syscall invoked.",
                                intensity
                            ),
                        )
                    }
                    "memory_pressure" => {
                        let delta_mb = (512.0 * intensity).round() as u64;
                        packet.available_ram_mb = packet.available_ram_mb.saturating_sub(delta_mb).max(256);
                        packet.memory_psi_avg10 = (packet.memory_psi_avg10 + (0.45 * intensity as f32)).min(0.99);
                        packet.neural_governor.mem_alloc_trend_mb_s += 85.0 * intensity;
                        packet.neural_governor.predicted_mem_mb_500ms += 320.0 * intensity;
                        packet.neural_governor.exhaustion_prob_500ms =
                            (packet.neural_governor.exhaustion_prob_500ms + 0.50 * intensity).min(0.99);
                        packet.neural_governor.circuit_state = if intensity >= 0.65 {
                            "OPEN".to_string()
                        } else {
                            "HALF_OPEN".to_string()
                        };
                        packet.consolidation_status = "chaos_memory_pressure_recorded".to_string();
                        let thought_msg = format!(
                            "Recorded memory_pressure perturbation (intensity={:.2}); PSI={:.2}, avail={}MB",
                            intensity, packet.memory_psi_avg10, packet.available_ram_mb
                        );
                        push_thought(&mut packet, "ChaosHubState", thought_msg, "warning");
                        (
                            true,
                            format!(
                                "Hub telemetry updated for chaos kind='memory_pressure' (intensity={:.2}); no host cgroup mutated.",
                                intensity
                            ),
                        )
                    }
                    "compiler_fault" => {
                        packet.pgo_bolt_pmu.icache_miss_pct =
                            (packet.pgo_bolt_pmu.icache_miss_pct + 9.5 * intensity).min(45.0);
                        packet.pgo_bolt_pmu.branch_mispredict_pct =
                            (packet.pgo_bolt_pmu.branch_mispredict_pct + 5.2 * intensity).min(30.0);
                        packet.pgo_bolt_pmu.optimization_state = "fault_detected_needs_pgo".to_string();
                        packet.cognition_mesh.immunity_signatures_active += 1;
                        packet.consolidation_status = "chaos_compiler_fault_recorded".to_string();
                        let thought_msg = format!(
                            "Recorded compiler_fault perturbation (intensity={:.2}); icache_miss={:.1}%",
                            intensity, packet.pgo_bolt_pmu.icache_miss_pct
                        );
                        push_thought(&mut packet, "ChaosHubState", thought_msg, "warning");
                        (
                            true,
                            format!(
                                "Hub telemetry updated for chaos kind='compiler_fault' (intensity={:.2}); immunity signature counter incremented.",
                                intensity
                            ),
                        )
                    }
                    other => (
                        false,
                        format!(
                            "Unsupported chaos kind '{}'; expected latency_spike | memory_pressure | compiler_fault",
                            other
                        ),
                    ),
                }
            }
            "trigger_pgo_bolt" => {
                let mode = req
                    .param_str(&req.mode, "mode")
                    .unwrap_or("auto")
                    .to_string();
                packet.pgo_bolt_pmu.cycles_completed += 1;
                packet.pgo_bolt_pmu.optimization_state = format!("scheduled_hub_cycle({})", mode);
                if packet.pgo_bolt_pmu.icache_miss_pct > 2.0 {
                    packet.pgo_bolt_pmu.icache_miss_pct = (packet.pgo_bolt_pmu.icache_miss_pct * 0.55).max(1.2);
                }
                if packet.pgo_bolt_pmu.branch_mispredict_pct > 1.5 {
                    packet.pgo_bolt_pmu.branch_mispredict_pct =
                        (packet.pgo_bolt_pmu.branch_mispredict_pct * 0.6).max(0.8);
                }
                packet.consolidation_status = "pgo_bolt_cycle_recorded".to_string();
                let thought_msg = format!(
                    "Recorded PGO/BOLT cycle #{} (mode='{}') in hub telemetry (no external binary rewrite in standalone hub mode)",
                    packet.pgo_bolt_pmu.cycles_completed, mode
                );
                push_thought(&mut packet, "PgoBoltScheduler", thought_msg, "ok");
                (
                    true,
                    format!(
                        "Hub telemetry updated: PGO/BOLT cycle #{} recorded with mode='{}' (mount daemon handler for binary relinking).",
                        packet.pgo_bolt_pmu.cycles_completed, mode
                    ),
                )
            }
            "hot_swap_adapter" => {
                let target_id = req
                    .param_str(&req.adapter_id, "adapter_id")
                    .map(str::to_string);
                let role = req
                    .param_str(&req.role, "role")
                    .unwrap_or("router")
                    .to_string();
                let updated_gen = if let Some(id) = target_id.clone() {
                    if let Some(ad) = packet
                        .unified_warm_pool
                        .active_wasm_adapters
                        .iter_mut()
                        .find(|a| a.id == id)
                    {
                        ad.generation += 1;
                        ad.swaps_zero_drop += 1;
                        (ad.id.clone(), ad.generation, ad.swaps_zero_drop)
                    } else {
                        let ad = HotWasmAdapterHudState {
                            id: id.clone(),
                            role,
                            generation: 2,
                            in_flight: 0,
                            swaps_zero_drop: 1,
                        };
                        packet.unified_warm_pool.active_wasm_adapters.push(ad);
                        (id, 2, 1)
                    }
                } else if let Some(ad) = packet.unified_warm_pool.active_wasm_adapters.first_mut() {
                    ad.generation += 1;
                    ad.swaps_zero_drop += 1;
                    (ad.id.clone(), ad.generation, ad.swaps_zero_drop)
                } else {
                    let ad = HotWasmAdapterHudState {
                        id: "hgb-hot-wasm-core".to_string(),
                        role,
                        generation: 2,
                        in_flight: 0,
                        swaps_zero_drop: 1,
                    };
                    packet.unified_warm_pool.active_wasm_adapters.push(ad);
                    ("hgb-hot-wasm-core".to_string(), 2, 1)
                };
                push_thought(
                    &mut packet,
                    "HotWasmManager",
                    format!(
                        "Hot-swapped adapter '{}' to generation {} (zero-drop swaps={})",
                        updated_gen.0, updated_gen.1, updated_gen.2
                    ),
                    "ok",
                );
                (
                    true,
                    format!(
                        "Hot-WASM adapter '{}' advanced to generation v{} (swaps_zero_drop={}).",
                        updated_gen.0, updated_gen.1, updated_gen.2
                    ),
                )
            }
            "rollback_adapter" => {
                let target_id = req
                    .param_str(&req.adapter_id, "adapter_id")
                    .map(str::to_string);
                let found = if let Some(id) = target_id {
                    packet
                        .unified_warm_pool
                        .active_wasm_adapters
                        .iter_mut()
                        .find(|a| a.id == id)
                } else {
                    packet.unified_warm_pool.active_wasm_adapters.first_mut()
                };

                if let Some(ad) = found {
                    if ad.generation > 1 {
                        ad.generation -= 1;
                        ad.swaps_zero_drop += 1;
                        let msg = format!(
                            "Rolled back adapter '{}' to generation v{} (swaps_zero_drop={}).",
                            ad.id, ad.generation, ad.swaps_zero_drop
                        );
                        let thought_msg = msg.clone();
                        push_thought(&mut packet, "HotWasmManager", thought_msg, "ok");
                        (true, msg)
                    } else {
                        (
                            true,
                            format!(
                                "Adapter '{}' is already at baseline generation v1.",
                                ad.id
                            ),
                        )
                    }
                } else {
                    (false, "No active Hot-WASM adapter registered to roll back.".to_string())
                }
            }
            "governor_override" => {
                let circuit_opt = req
                    .param_str(&req.circuit_state, "circuit_state")
                    .map(|s| s.to_ascii_uppercase());
                let gov_opt = req
                    .param_str(&req.cpu_governor, "cpu_governor")
                    .or_else(|| req.param_str(&req.mode, "mode"))
                    .map(|s| s.to_ascii_lowercase());

                if let Some(ref c) = circuit_opt {
                    if !matches!(c.as_str(), "CLOSED" | "HALF_OPEN" | "OPEN" | "RECOVERY") {
                        return CockpitControlAck {
                            ok: false,
                            action: action_name,
                            message: format!(
                                "Invalid circuit_state '{}'; expected CLOSED | HALF_OPEN | OPEN | RECOVERY",
                                c
                            ),
                            executed_by: "hub_telemetry_state".to_string(),
                            timestamp_ms: now_ms,
                            updated_state: None,
                        };
                    }
                    packet.neural_governor.circuit_state = c.clone();
                    if c == "CLOSED" || c == "RECOVERY" {
                        packet.neural_governor.exhaustion_prob_500ms =
                            packet.neural_governor.exhaustion_prob_500ms.min(0.18);
                        packet.consolidation_status = "nominal".to_string();
                    }
                }
                if let Some(ref g) = gov_opt {
                    if !matches!(g.as_str(), "performance" | "balanced" | "powersave") {
                        return CockpitControlAck {
                            ok: false,
                            action: action_name,
                            message: format!(
                                "Invalid cpu_governor '{}'; expected performance | balanced | powersave",
                                g
                            ),
                            executed_by: "hub_telemetry_state".to_string(),
                            timestamp_ms: now_ms,
                            updated_state: None,
                        };
                    }
                    packet.cpu_governor = g.clone();
                }

                if circuit_opt.is_none() && gov_opt.is_none() {
                    return CockpitControlAck {
                        ok: false,
                        action: action_name,
                        message: "governor_override requires circuit_state or cpu_governor".to_string(),
                        executed_by: "hub_telemetry_state".to_string(),
                        timestamp_ms: now_ms,
                        updated_state: None,
                    };
                }

                let thought_msg = format!(
                    "Governor override applied in hub state: circuit={}, cpu_governor={}",
                    packet.neural_governor.circuit_state, packet.cpu_governor
                );
                push_thought(&mut packet, "NeuralGovernorOverride", thought_msg, "ok");
                (
                    true,
                    format!(
                        "Governor state updated in hub telemetry: circuit={}, cpu_governor={}.",
                        packet.neural_governor.circuit_state, packet.cpu_governor
                    ),
                )
            }
            other => (false, format!("Unknown cockpit control action '{}'", other)),
        };

        if ok {
            let _ = hub.broadcast_update(packet.clone()).await;
            CockpitControlAck {
                ok: true,
                action: action_name,
                message: msg,
                executed_by: "hub_telemetry_state".to_string(),
                timestamp_ms: now_ms,
                updated_state: Some(packet),
            }
        } else {
            CockpitControlAck {
                ok: false,
                action: action_name,
                message: msg,
                executed_by: "hub_telemetry_state".to_string(),
                timestamp_ms: now_ms,
                updated_state: None,
            }
        }
    }
}

/// Real-time WebSocket hub coordinating telemetry streams and controls to Cockpit PWA clients
pub struct TelemetryWebSocketHub {
    listen_addr: SocketAddr,
    broadcast_tx: broadcast::Sender<TelemetryBroadcastPacket>,
    latest_packet: Arc<RwLock<TelemetryBroadcastPacket>>,
    total_broadcasts: AtomicU64,
    active_client_connections: AtomicU64,
    is_running: AtomicBool,
    auth_token: RwLock<Option<String>>,
    control_handler: RwLock<Arc<dyn CockpitControlHandler>>,
}

impl TelemetryWebSocketHub {
    pub fn new(listen_port: u16) -> Self {
        let listen_addr = SocketAddr::from(([127, 0, 0, 1], listen_port));
        let (broadcast_tx, _) = broadcast::channel(128);

        Self {
            listen_addr,
            broadcast_tx,
            latest_packet: Arc::new(RwLock::new(TelemetryBroadcastPacket::default())),
            total_broadcasts: AtomicU64::new(0),
            active_client_connections: AtomicU64::new(0),
            is_running: AtomicBool::new(false),
            auth_token: RwLock::new(None),
            control_handler: RwLock::new(Arc::new(DefaultCockpitControlHandler)),
        }
    }

    /// Configure an optional Bearer / `X-Hgb-Token` authentication secret
    pub fn with_auth_token(self, token: Option<String>) -> Self {
        Self {
            auth_token: RwLock::new(token),
            ..self
        }
    }

    /// Configure the bind IP address; non-loopback bindings auto-enable an auth token if unset
    pub fn with_bind_addr(mut self, addr: IpAddr) -> Self {
        let port = self.listen_addr.port();
        self.listen_addr = SocketAddr::new(addr, port);
        if !addr.is_loopback() {
            let needs_token = self
                .auth_token
                .try_read()
                .map(|g| g.is_none())
                .unwrap_or(true);
            if needs_token {
                self.auth_token = RwLock::new(Some(uuid::Uuid::new_v4().to_string()));
            }
        }
        self
    }

    /// Mount a custom pluggable `CockpitControlHandler` (e.g. from `hgb-daemon`)
    pub fn with_control_handler(self, handler: Arc<dyn CockpitControlHandler>) -> Self {
        Self {
            control_handler: RwLock::new(handler),
            ..self
        }
    }

    /// Dynamically attach or replace the `CockpitControlHandler`
    pub async fn set_control_handler(&self, handler: Arc<dyn CockpitControlHandler>) {
        *self.control_handler.write().await = handler;
    }

    /// Dynamically update the authentication token
    pub async fn set_auth_token(&self, token: Option<String>) {
        *self.auth_token.write().await = token;
    }

    /// Synchronously update the authentication token when uncontended (used by sync builders)
    pub fn try_set_auth_token(&self, token: Option<String>) {
        if let Ok(mut guard) = self.auth_token.try_write() {
            *guard = token;
        }
    }

    /// Read the active authentication token (if configured)
    pub async fn auth_token(&self) -> Option<String> {
        self.auth_token.read().await.clone()
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Validate CORS Origin against local loopback addresses and server port
    pub fn is_allowed_origin(origin: &str, server_port: u16) -> bool {
        let Ok(parsed) = reqwest::Url::parse(origin) else {
            return false;
        };
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return false;
        }
        match parsed.host_str() {
            Some("127.0.0.1") | Some("localhost") | Some("[::1]") | Some("::1") => {
                if let Some(port) = parsed.port() {
                    port == server_port || server_port == 0
                } else {
                    true
                }
            }
            _ => false,
        }
    }

    fn inject_security_headers(headers: &mut HeaderMap) {
        headers.insert(
            "Content-Security-Policy",
            "default-src 'self' 'unsafe-inline' 'unsafe-eval' data: blob: ws: wss:;"
                .parse()
                .unwrap(),
        );
        headers.insert("X-Content-Type-Options", "nosniff".parse().unwrap());
        headers.insert("X-Frame-Options", "DENY".parse().unwrap());
    }

    /// Push an updated telemetry packet and broadcast to all connected WebSocket clients
    pub async fn broadcast_update(&self, packet: TelemetryBroadcastPacket) -> Result<usize> {
        self.total_broadcasts.fetch_add(1, Ordering::Relaxed);
        {
            let mut latest = self.latest_packet.write().await;
            *latest = packet.clone();
        }

        let count = self.broadcast_tx.send(packet).unwrap_or(0);
        Ok(count)
    }

    /// Retrieve the most recently broadcasted telemetry state
    pub async fn get_latest(&self) -> TelemetryBroadcastPacket {
        self.latest_packet.read().await.clone()
    }

    /// Execute a cockpit control action via the mounted `CockpitControlHandler`
    pub async fn dispatch_control(&self, req: CockpitControlRequest) -> CockpitControlAck {
        let handler = self.control_handler.read().await.clone();
        handler.handle_control(req, self).await
    }

    /// Upgrade a WebSocket connection using this hub's broadcast and control channels
    pub async fn handle_socket_upgrade(self: Arc<Self>, ws: WebSocketUpgrade) -> Response {
        ws.on_upgrade(move |socket| async move {
            self.handle_socket(socket).await;
        })
    }

    /// Build the Axum router for telemetry WebSocket, HTTP cockpit control/state, and HTML UI
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(
                "/ws/telemetry",
                get(|ws: WebSocketUpgrade, State(hub): State<Arc<Self>>| async move {
                    hub.handle_socket_upgrade(ws).await
                }),
            )
            .route(
                "/api/cockpit/state",
                get(|State(hub): State<Arc<Self>>| async move {
                    Json(hub.get_latest().await)
                }),
            )
            .route(
                "/api/cockpit/control",
                post(
                    |State(hub): State<Arc<Self>>, Json(req): Json<CockpitControlRequest>| async move {
                        let ack = hub.dispatch_control(req).await;
                        let status = if ack.ok {
                            StatusCode::OK
                        } else {
                            StatusCode::BAD_REQUEST
                        };
                        (status, Json(ack))
                    },
                ),
            )
            .route("/cockpit", get(|| async { Html(COCKPIT_PWA_HTML) }))
            .route(
                "/health",
                get(|| async { "{\"status\":\"ok\",\"service\":\"telemetry_hub\"}" }),
            )
            .layer(axum::middleware::from_fn_with_state(
                self.clone(),
                Self::auth_middleware,
            ))
            .layer(axum::middleware::from_fn_with_state(
                self.clone(),
                Self::cors_middleware,
            ))
            .with_state(self)
    }

    async fn cors_middleware(
        State(hub): State<Arc<Self>>,
        req: Request,
        next: Next,
    ) -> Response {
        let origin_header = req
            .headers()
            .get("origin")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string());
        let port = hub.listen_addr.port();

        if let Some(ref origin) = origin_header {
            if !Self::is_allowed_origin(origin, port) {
                let mut resp = Response::new(axum::body::Body::from(
                    "Forbidden: Invalid CORS Origin",
                ));
                *resp.status_mut() = StatusCode::FORBIDDEN;
                Self::inject_security_headers(resp.headers_mut());
                return resp;
            }
        }

        if req.method() == Method::OPTIONS {
            let mut resp = Response::new(axum::body::Body::empty());
            let headers = resp.headers_mut();
            if let Some(ref origin) = origin_header {
                if let Ok(val) = origin.parse() {
                    headers.insert("Access-Control-Allow-Origin", val);
                    headers.insert("Vary", "Origin".parse().unwrap());
                }
            }
            headers.insert(
                "Access-Control-Allow-Methods",
                "GET, POST, OPTIONS".parse().unwrap(),
            );
            headers.insert(
                "Access-Control-Allow-Headers",
                "Authorization, Content-Type, X-Hgb-Token, Accept, Origin"
                    .parse()
                    .unwrap(),
            );
            headers.insert("Access-Control-Allow-Credentials", "true".parse().unwrap());
            headers.insert("Access-Control-Max-Age", "86400".parse().unwrap());
            Self::inject_security_headers(headers);
            return resp;
        }

        let mut response = next.run(req).await;
        let headers = response.headers_mut();
        if let Some(ref origin) = origin_header {
            if Self::is_allowed_origin(origin, port) {
                if let Ok(val) = origin.parse() {
                    headers.insert("Access-Control-Allow-Origin", val);
                    headers.insert("Vary", "Origin".parse().unwrap());
                }
            }
        }
        headers.insert(
            "Access-Control-Allow-Methods",
            "GET, POST, OPTIONS".parse().unwrap(),
        );
        headers.insert(
            "Access-Control-Allow-Headers",
            "Authorization, Content-Type, X-Hgb-Token, Accept, Origin"
                .parse()
                .unwrap(),
        );
        headers.insert("Access-Control-Allow-Credentials", "true".parse().unwrap());
        Self::inject_security_headers(headers);
        response
    }

    async fn auth_middleware(
        State(hub): State<Arc<Self>>,
        req: Request,
        next: Next,
    ) -> Response {
        let path = req.uri().path();
        if path == "/cockpit" || path == "/health" || req.method() == Method::OPTIONS {
            return next.run(req).await;
        }

        let token_opt = hub.auth_token.read().await.clone();
        let require_auth = token_opt.is_some() || !hub.listen_addr.ip().is_loopback();

        if require_auth {
            let auth_hdr = req.headers().get("authorization").and_then(|h| h.to_str().ok());
            let custom_hdr = req.headers().get("x-hgb-token").and_then(|h| h.to_str().ok());
            let query_token = req.uri().query().and_then(|q| {
                q.split('&').find_map(|pair| {
                    let mut parts = pair.splitn(2, '=');
                    if parts.next() == Some("token") {
                        parts.next()
                    } else {
                        None
                    }
                })
            });

            let provided = auth_hdr
                .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
                .or(custom_hdr)
                .or(query_token);

            let authorized = match token_opt {
                Some(ref expected) => provided == Some(expected.as_str()),
                None => false,
            };

            if !authorized {
                let mut resp = Response::new(axum::body::Body::from(
                    serde_json::json!({
                        "error": "Authentication required for cockpit telemetry and control endpoints.",
                        "auth_required": true
                    })
                    .to_string(),
                ));
                *resp.status_mut() = StatusCode::UNAUTHORIZED;
                resp.headers_mut().insert(
                    axum::http::header::CONTENT_TYPE,
                    "application/json".parse().unwrap(),
                );
                return resp;
            }
        }

        next.run(req).await
    }

    async fn handle_socket(self: Arc<Self>, mut socket: WebSocket) {
        self.active_client_connections.fetch_add(1, Ordering::Relaxed);
        let mut rx = self.broadcast_tx.subscribe();

        // Send initial state immediately
        let initial = self.get_latest().await;
        if let Ok(json) = serde_json::to_string(&initial) {
            if socket.send(Message::Text(json)).await.is_err() {
                self.active_client_connections.fetch_sub(1, Ordering::Relaxed);
                return;
            }
        }

        // Stream telemetry updates while also accepting live control frames from Cockpit clients
        loop {
            tokio::select! {
                recv_res = rx.recv() => {
                    match recv_res {
                        Ok(packet) => {
                            if let Ok(json) = serde_json::to_string(&packet) {
                                if socket.send(Message::Text(json)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::debug!("Telemetry client lagged behind; skipped {} broadcast packets", skipped);
                            continue;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                inbound = socket.recv() => {
                    match inbound {
                        Some(Ok(Message::Text(txt))) => {
                            if let Ok(req) = serde_json::from_str::<CockpitControlRequest>(&txt) {
                                let ack = self.dispatch_control(req).await;
                                if let Ok(ack_json) = serde_json::to_string(&ack) {
                                    if socket.send(Message::Text(ack_json)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            if socket.send(Message::Pong(payload)).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Err(_)) => break,
                        _ => {}
                    }
                }
            }
        }

        self.active_client_connections.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.total_broadcasts.load(Ordering::Relaxed),
            self.active_client_connections.load(Ordering::Relaxed),
        )
    }

    pub fn is_running(&self) -> bool {
        self.is_running.load(Ordering::Relaxed)
    }
}

/// Embedded interactive 3D Autonomous Cockpit HTML/PWA served at `/cockpit`
pub const COCKPIT_PWA_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Hagibis 3D Autonomous Cockpit PWA</title>
  <style>
    :root {
      --bg: #070b14;
      --panel: rgba(15, 23, 42, 0.88);
      --border: #1e293b;
      --accent: #38bdf8;
      --green: #10b981;
      --amber: #f59e0b;
      --red: #ef4444;
      --purple: #a855f7;
      --text: #f8fafc;
      --muted: #94a3b8;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    body { background: var(--bg); color: var(--text); min-height: 100vh; padding: 14px; display: flex; flex-direction: column; gap: 12px; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
    h1 { font-size: 16px; font-weight: 700; color: var(--accent); display: flex; align-items: center; gap: 8px; }
    .badge { padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; border: 1px solid var(--border); background: #0f172a; }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; }
    .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px; }
    .card-title { font-size: 10px; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted); margin-bottom: 6px; display: flex; justify-content: space-between; align-items: center; }
    .metric { font-size: 22px; font-weight: 700; }
    .sub { font-size: 11px; color: var(--muted); margin-top: 3px; }
    .main-split { display: grid; grid-template-columns: 1.45fr 1fr; gap: 12px; }
    @media (max-width: 960px) { .main-split { grid-template-columns: 1fr; } }
    #cockpit-3d-canvas { width: 100%; height: 320px; background: radial-gradient(circle at center, #0f172a 0%, #050811 100%); border: 1px solid var(--border); border-radius: 8px; cursor: grab; display: block; }
    #cockpit-3d-canvas:active { cursor: grabbing; }
    #cockpit-ts-canvas { width: 100%; height: 180px; background: #050811; border: 1px solid var(--border); border-radius: 8px; display: block; }
    .controls-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
    button { background: #1e293b; color: var(--text); border: 1px solid #334155; border-radius: 6px; padding: 6px 10px; font-size: 11px; font-weight: 600; cursor: pointer; }
    button:hover { border-color: var(--accent); }
    button:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .btn-warn { background: #451a03; border-color: #b45309; color: #fde68a; }
    .btn-danger { background: #450a0a; border-color: #991b1b; color: #fecaca; }
    .btn-ok { background: #064e3b; border-color: #059669; color: #a7f3d0; }
    .btn-accent { background: #082f49; border-color: #0284c7; color: #bae6fd; }
    .adapter-list { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px; margin-top: 8px; }
    .adapter-card { background: #090d16; border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; font-size: 11px; }
    .stream-log { background: #050811; border: 1px solid var(--border); border-radius: 8px; padding: 10px; height: 150px; overflow-y: auto; font-size: 11px; line-height: 1.5; color: #cbd5e1; }
  </style>
</head>
<body>
  <header>
    <h1>Hagibis 3D Autonomous Cockpit PWA</h1>
    <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
      <span id="gpu-badge" class="badge">3D Projection Ready</span>
      <span id="circuit-badge" class="badge">CIRCUIT: CLOSED</span>
      <span id="conn-badge" class="badge">CONNECTING...</span>
    </div>
  </header>

  <section class="kpi-grid" aria-label="Autonomous Subsystem KPIs">
    <div class="card">
      <div class="card-title"><span>Neural PID 500ms Forecast</span><span id="mojo-badge">Rust</span></div>
      <div id="exhaust-val" class="metric">4.0 %</div>
      <div id="governor-sub" class="sub">P99(500ms): 14.5ms | PID: 0.00</div>
    </div>
    <div class="card">
      <div class="card-title"><span>Unified Warm Pool</span><span id="pool-hit">0% Hit</span></div>
      <div id="pool-slots" class="metric">0 FC / 0 Wasm</div>
      <div id="pool-sub" class="sub">Checkout: 0.0 us | RAM: 4096/8192 MB</div>
    </div>
    <div class="card">
      <div class="card-title"><span>Cognition Mesh</span><span id="mesh-savings">0.0% Saved</span></div>
      <div id="mesh-peers" class="metric">0 Peers</div>
      <div id="mesh-sub" class="sub">Q8 AST: 0 | Immunity: 0</div>
    </div>
    <div class="card">
      <div class="card-title"><span>PGO / BOLT PMU</span><span id="pmu-source">baseline</span></div>
      <div id="pmu-icache" class="metric">0.0 % I$ Miss</div>
      <div id="pmu-sub" class="sub">Branch Mispred: 0.0% | IPC: 0.00 | Cycles: 0</div>
    </div>
  </section>

  <div class="main-split">
    <div class="card">
      <div class="card-title">
        <span>Interactive 3D Cognition Mesh & Warm Pool Topology (Drag Orbit / Wheel Zoom / Click Pick)</span>
        <button type="button" onclick="resetCamera()" aria-label="Reset 3D Camera">Reset View</button>
      </div>
      <canvas id="cockpit-3d-canvas" aria-label="Interactive 3D Cognition Mesh Canvas"></canvas>
      <div id="node-inspector" class="sub" style="margin-top:8px;">Click any 3D mesh peer, microVM, or Hot-WASM node to inspect live metrics.</div>
    </div>

    <div class="card" style="display:flex; flex-direction:column; gap:10px;">
      <div class="card-title"><span>Actual vs 500ms-Ahead Neural Predicted Telemetry</span><span id="cpu-sub">48.0 C</span></div>
      <canvas id="cockpit-ts-canvas" aria-label="Neural Prediction Time Series Chart"></canvas>
      <div class="card-title" style="margin-top:4px;"><span>Autonomous Controls & Chaos Injection</span></div>
      <div class="controls-row">
        <label style="font-size:11px; display:flex; align-items:center; gap:6px;">
          Intensity <input id="chaos-intensity" type="range" min="0.1" max="1.0" step="0.05" value="0.75" aria-label="Chaos Intensity">
        </label>
        <button type="button" class="btn-warn" onclick="sendControl({action:'inject_chaos', kind:'latency_spike', intensity:getIntensity()})" aria-label="Inject Latency Spike">Latency Spike</button>
        <button type="button" class="btn-danger" onclick="sendControl({action:'inject_chaos', kind:'memory_pressure', intensity:getIntensity()})" aria-label="Inject Memory Pressure">Memory Pressure</button>
        <button type="button" class="btn-danger" onclick="sendControl({action:'inject_chaos', kind:'compiler_fault', intensity:getIntensity()})" aria-label="Inject Compiler Fault">Compiler Fault</button>
      </div>
      <div class="controls-row">
        <button type="button" class="btn-accent" onclick="sendControl({action:'trigger_pgo_bolt', mode:'auto'})" aria-label="Trigger PGO BOLT Optimization">Trigger PGO/BOLT</button>
        <button type="button" class="btn-ok" onclick="sendControl({action:'hot_swap_adapter'})" aria-label="Hot-Swap WASM Adapter">Hot-Swap WASM</button>
        <button type="button" onclick="sendControl({action:'rollback_adapter'})" aria-label="Rollback WASM Adapter">Rollback WASM</button>
        <button type="button" class="btn-ok" onclick="sendControl({action:'governor_override', circuit_state:'CLOSED', cpu_governor:'performance'})" aria-label="Reset Governor to Closed">Gov: CLOSED</button>
      </div>
    </div>
  </div>

  <div class="card">
    <div class="card-title"><span>Hot-WASM Zero-Drop Adapter Generations & Warm Pool Rack</span></div>
    <div id="adapter-rack" class="adapter-list"></div>
  </div>

  <div class="card">
    <div class="card-title"><span>Live Control Acknowledgments & Agent Thought Stream</span></div>
    <div id="thought-stream" class="stream-log">Waiting for telemetry stream...</div>
  </div>

  <script>
    const token = new URLSearchParams(window.location.search).get('token') || sessionStorage.getItem('hgb_token') || '';
    if (token) sessionStorage.setItem('hgb_token', token);
    const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${wsProto}//${window.location.host}/ws/telemetry${token ? '?token=' + encodeURIComponent(token) : ''}`;
    const canvas3d = document.getElementById('cockpit-3d-canvas');
    const ctx3d = canvas3d.getContext('2d');
    const canvasTs = document.getElementById('cockpit-ts-canvas');
    const ctxTs = canvasTs.getContext('2d');

    let latestPacket = null;
    let camYaw = 0.45, camPitch = 0.28, camZoom = 1.0;
    let isDragging = false, dragX = 0, dragY = 0;
    let projectedNodes = [];
    let selectedNodeId = null;
    const historySeries = [];

    function getIntensity() {
      return parseFloat(document.getElementById('chaos-intensity').value || '0.75');
    }

    function resetCamera() {
      camYaw = 0.45; camPitch = 0.28; camZoom = 1.0;
    }

    function appendLog(line, color = '#cbd5e1') {
      const box = document.getElementById('thought-stream');
      const div = document.createElement('div');
      div.style.color = color;
      div.textContent = line;
      box.prepend(div);
      while (box.children.length > 60) box.removeChild(box.lastChild);
    }

    async function sendControl(req) {
      try {
        const headers = { 'Content-Type': 'application/json' };
        if (token) {
          headers['Authorization'] = 'Bearer ' + token;
          headers['X-Hgb-Token'] = token;
        }
        const res = await fetch('/api/cockpit/control', {
          method: 'POST',
          headers,
          body: JSON.stringify(req),
        });
        const ack = await res.json();
        appendLog(`[ACK:${ack.ok ? 'OK' : 'ERR'}] [${ack.executed_by}] ${ack.action}: ${ack.message}`, ack.ok ? '#10b981' : '#ef4444');
        if (ack.updated_state) applyTelemetry(ack.updated_state);
      } catch (err) {
        appendLog(`[CTRL ERR] ${err}`, '#ef4444');
      }
    }

    function applyTelemetry(data) {
      if (!data || !data.timestamp_iso) return;
      latestPacket = data;
      const ng = data.neural_governor || {};
      const wp = data.unified_warm_pool || {};
      const cm = data.cognition_mesh || {};
      const pmu = data.pgo_bolt_pmu || {};

      document.getElementById('exhaust-val').textContent = `${((ng.exhaustion_prob_500ms || 0) * 100).toFixed(1)} %`;
      document.getElementById('governor-sub').textContent = `P99(500ms): ${(ng.predicted_p99_ms_500ms || 0).toFixed(1)}ms | PID: ${(ng.pid_output || 0).toFixed(2)} | TPS: ${(ng.token_velocity_tps || 0).toFixed(1)}`;
      document.getElementById('mojo-badge').textContent = ng.is_mojo_accelerated ? 'MOJO SIMD' : 'Rust PID';
      document.getElementById('circuit-badge').textContent = `CIRCUIT: ${ng.circuit_state || 'CLOSED'}`;

      document.getElementById('pool-slots').textContent = `${wp.firecracker_warm_slots || 0} FC / ${wp.wasm_warm_slots || 0} Wasm`;
      document.getElementById('pool-hit').textContent = `${((wp.hit_ratio || 0) * 100).toFixed(1)}% Hit`;
      document.getElementById('pool-sub').textContent = `Checkout: ${(wp.avg_checkout_us || 0).toFixed(1)} us | RAM: ${data.available_ram_mb}/${data.total_ram_mb} MB`;

      document.getElementById('mesh-peers').textContent = `${cm.total_peers || (data.cluster_mesh_nodes || []).length} Peers`;
      document.getElementById('mesh-savings').textContent = `${(cm.routing_cycle_savings_pct || 0).toFixed(1)}% Saved`;
      document.getElementById('mesh-sub').textContent = `Q8 AST: ${cm.q8_ast_vectors_shared || 0} | Immunity: ${cm.immunity_signatures_active || 0}`;

      document.getElementById('pmu-icache').textContent = `${(pmu.icache_miss_pct || 0).toFixed(1)} % I$ Miss`;
      document.getElementById('pmu-source').textContent = pmu.pmu_source || 'baseline';
      document.getElementById('pmu-sub').textContent = `Branch: ${(pmu.branch_mispredict_pct || 0).toFixed(1)}% | IPC: ${(pmu.ipc || 0).toFixed(2)} | Cycles: ${pmu.cycles_completed || 0}`;
      document.getElementById('cpu-sub').textContent = `${(data.cpu_pkg_temp_c || 0).toFixed(1)} C | ${data.cpu_governor || 'perf'}`;

      const rack = document.getElementById('adapter-rack');
      const adapters = wp.active_wasm_adapters || [];
      if (adapters.length === 0) {
        rack.innerHTML = '<div class="sub">No active Hot-WASM adapters registered yet. Click Hot-Swap WASM to initialize one.</div>';
      } else {
        rack.innerHTML = adapters.map(a => `
          <div class="adapter-card">
            <div style="display:flex; justify-content:space-between; font-weight:700; color:#38bdf8;">
              <span>${a.id}</span><span>v${a.generation}</span>
            </div>
            <div class="sub">Role: ${a.role} | In-Flight: ${a.in_flight} | Zero-Drop Swaps: ${a.swaps_zero_drop}</div>
            <div class="controls-row">
              <button type="button" onclick="sendControl({action:'hot_swap_adapter', adapter_id:'${a.id}', role:'${a.role}'})">Swap v${a.generation + 1}</button>
              <button type="button" onclick="sendControl({action:'rollback_adapter', adapter_id:'${a.id}'})">Rollback</button>
            </div>
          </div>
        `).join('');
      }

      const usedMem = Math.max(0, (data.total_ram_mb || 8192) - (data.available_ram_mb || 4096));
      historySeries.push({
        actualMem: usedMem,
        predMem: ng.predicted_mem_mb_500ms || usedMem,
        predP99: ng.predicted_p99_ms_500ms || 14.5,
        icache: pmu.icache_miss_pct || 0,
      });
      if (historySeries.length > 60) historySeries.shift();
      drawTimeSeries();
    }

    function buildMeshEntities() {
      const nodes = [{ id: 'hagibis-core', role: 'HypervisorCore', x: 0, y: 0, z: 0, color: '#38bdf8', radius: 13, meta: 'Core Telemetry & Governor Hub' }];
      const edges = [];
      if (!latestPacket) return { nodes, edges };

      const peers = latestPacket.cluster_mesh_nodes || [];
      peers.forEach((p, i) => {
        const ang = (i / Math.max(1, peers.length)) * Math.PI * 2;
        nodes.push({
          id: p.node_id,
          role: 'MeshPeer',
          x: Math.cos(ang) * 120,
          y: Math.sin(ang * 1.5) * 35,
          z: Math.sin(ang) * 120,
          color: '#a855f7',
          radius: 9,
          meta: `${p.endpoint} | ${p.latency_ms.toFixed(1)}ms | ${p.status} | VMs: ${p.active_microvms}`,
        });
        edges.push({ from: 'hagibis-core', to: p.node_id, active: latestPacket.cognition_mesh?.latest_route_target === p.node_id });
      });

      const vms = latestPacket.active_microvms || [];
      vms.forEach((vm, i) => {
        const ang = (i / Math.max(1, vms.length)) * Math.PI * 2 + 0.5;
        nodes.push({
          id: vm.vm_id,
          role: 'FirecrackerVM',
          x: Math.cos(ang) * 75,
          y: -48 + (i % 3) * 24,
          z: Math.sin(ang) * 75,
          color: '#10b981',
          radius: 8,
          meta: `${vm.allocated_ram_mb}MB | CPU ${vm.cpu_util_pct.toFixed(1)}% | ${vm.state} | Tool: ${vm.running_tool || 'idle'}`,
        });
        edges.push({ from: 'hagibis-core', to: vm.vm_id, active: vm.state === 'running' });
      });

      const adapters = latestPacket.unified_warm_pool?.active_wasm_adapters || [];
      adapters.forEach((ad, i) => {
        const ang = (i / Math.max(1, adapters.length)) * Math.PI * 2 + 1.1;
        nodes.push({
          id: ad.id,
          role: 'HotWasmAdapter',
          x: Math.cos(ang) * 58,
          y: 48,
          z: Math.sin(ang) * 58,
          color: '#f59e0b',
          radius: 7,
          meta: `v${ad.generation} | role=${ad.role} | in_flight=${ad.in_flight} | swaps=${ad.swaps_zero_drop}`,
        });
        edges.push({ from: 'hagibis-core', to: ad.id, active: ad.in_flight > 0 });
      });

      return { nodes, edges };
    }

    function projectPoint(x, y, z, w, h) {
      const cy = Math.cos(camYaw), sy = Math.sin(camYaw);
      const cp = Math.cos(camPitch), sp = Math.sin(camPitch);
      const x1 = x * cy - z * sy;
      const z1 = x * sy + z * cy;
      const y2 = y * cp - z1 * sp;
      const z2 = y * sp + z1 * cp;
      const fov = 340 * camZoom;
      const dist = fov + z2 + 220;
      const scale = dist > 20 ? fov / dist : 0.05;
      return { sx: w / 2 + x1 * scale, sy: h / 2 + y2 * scale, z: z2, scale };
    }

    function draw3dFrame(t) {
      const rect = canvas3d.getBoundingClientRect();
      if (rect.width > 0 && (canvas3d.width !== Math.floor(rect.width) || canvas3d.height !== Math.floor(rect.height))) {
        canvas3d.width = Math.floor(rect.width);
        canvas3d.height = Math.floor(rect.height);
      }
      const w = canvas3d.width || 640, h = canvas3d.height || 320;
      ctx3d.clearRect(0, 0, w, h);

      const { nodes, edges } = buildMeshEntities();
      const map = {};
      projectedNodes = nodes.map(n => {
        const p = projectPoint(n.x, n.y, n.z, w, h);
        const item = { ...n, ...p };
        map[n.id] = item;
        return item;
      }).sort((a, b) => b.z - a.z);

      edges.forEach(e => {
        const a = map[e.from], b = map[e.to];
        if (!a || !b) return;
        ctx3d.strokeStyle = e.active ? 'rgba(56, 189, 248, 0.85)' : 'rgba(148, 163, 184, 0.25)';
        ctx3d.lineWidth = e.active ? 2 : 1;
        ctx3d.beginPath();
        ctx3d.moveTo(a.sx, a.sy);
        ctx3d.lineTo(b.sx, b.sy);
        ctx3d.stroke();
      });

      const immCount = latestPacket?.cognition_mesh?.immunity_signatures_active || 0;
      if (immCount > 0 && map['hagibis-core']) {
        const pulse = ((t || 0) * 0.04) % 90;
        ctx3d.strokeStyle = `rgba(168, 85, 247, ${Math.max(0.05, 1 - pulse / 90)})`;
        ctx3d.lineWidth = 1.5;
        ctx3d.beginPath();
        ctx3d.arc(map['hagibis-core'].sx, map['hagibis-core'].sy, 14 + pulse, 0, Math.PI * 2);
        ctx3d.stroke();
      }

      projectedNodes.forEach(n => {
        const r = Math.max(4, n.radius * n.scale);
        ctx3d.fillStyle = n.color;
        ctx3d.beginPath();
        ctx3d.arc(n.sx, n.sy, r, 0, Math.PI * 2);
        ctx3d.fill();
        if (selectedNodeId === n.id) {
          ctx3d.strokeStyle = '#ffffff';
          ctx3d.lineWidth = 2;
          ctx3d.beginPath();
          ctx3d.arc(n.sx, n.sy, r + 4, 0, Math.PI * 2);
          ctx3d.stroke();
        }
        ctx3d.fillStyle = '#e2e8f0';
        ctx3d.font = '10px monospace';
        ctx3d.fillText(n.id, n.sx + r + 4, n.sy + 3);
      });

      if (!isDragging) camYaw += 0.0025;
      requestAnimationFrame(draw3dFrame);
    }

    function drawTimeSeries() {
      const rect = canvasTs.getBoundingClientRect();
      if (rect.width > 0) {
        canvasTs.width = Math.floor(rect.width);
        canvasTs.height = Math.floor(rect.height);
      }
      const w = canvasTs.width || 400, h = canvasTs.height || 180;
      ctxTs.clearRect(0, 0, w, h);
      if (historySeries.length < 2) return;

      const maxMem = Math.max(8192, ...historySeries.map(s => Math.max(s.actualMem, s.predMem)));
      const maxP99 = Math.max(100, ...historySeries.map(s => s.predP99));

      const plot = (getter, maxVal, color, dashed) => {
        ctxTs.strokeStyle = color;
        ctxTs.lineWidth = 2;
        ctxTs.setLineDash(dashed ? [5, 4] : []);
        ctxTs.beginPath();
        historySeries.forEach((pt, idx) => {
          const x = (idx / (historySeries.length - 1)) * (w - 16) + 8;
          const y = h - 14 - (Math.min(maxVal, getter(pt)) / maxVal) * (h - 28);
          if (idx === 0) ctxTs.moveTo(x, y); else ctxTs.lineTo(x, y);
        });
        ctxTs.stroke();
        ctxTs.setLineDash([]);
      };

      plot(s => s.actualMem, maxMem, '#38bdf8', false);
      plot(s => s.predMem, maxMem, '#f59e0b', true);
      plot(s => s.predP99, maxP99, '#10b981', false);

      ctxTs.fillStyle = '#94a3b8';
      ctxTs.font = '10px monospace';
      ctxTs.fillText('Actual Mem (cyan) | 500ms Pred Mem (amber dashed) | Pred P99 (green)', 8, 12);
    }

    canvas3d.addEventListener('pointerdown', e => { isDragging = true; dragX = e.clientX; dragY = e.clientY; });
    window.addEventListener('pointerup', () => { isDragging = false; });
    window.addEventListener('pointermove', e => {
      if (!isDragging) return;
      camYaw += (e.clientX - dragX) * 0.01;
      camPitch = Math.max(-1.3, Math.min(1.3, camPitch + (e.clientY - dragY) * 0.01));
      dragX = e.clientX; dragY = e.clientY;
    });
    canvas3d.addEventListener('wheel', e => {
      e.preventDefault();
      camZoom = Math.max(0.45, Math.min(2.5, camZoom * (e.deltaY > 0 ? 0.92 : 1.08)));
    }, { passive: false });
    canvas3d.addEventListener('click', e => {
      const rect = canvas3d.getBoundingClientRect();
      const px = e.clientX - rect.left, py = e.clientY - rect.top;
      let hit = null, best = 20;
      for (const n of projectedNodes) {
        const d = Math.hypot(n.sx - px, n.sy - py);
        if (d < best) { best = d; hit = n; }
      }
      if (hit) {
        selectedNodeId = hit.id;
        document.getElementById('node-inspector').textContent = `Selected [${hit.role}] ${hit.id}: ${hit.meta}`;
      }
    });

    const ws = new WebSocket(wsUrl);
    ws.onopen = () => {
      const b = document.getElementById('conn-badge');
      b.textContent = 'STREAM ONLINE';
      b.style.color = '#10b981';
      b.style.borderColor = '#10b981';
    };
    ws.onclose = () => {
      const b = document.getElementById('conn-badge');
      b.textContent = 'DISCONNECTED';
      b.style.color = '#ef4444';
      b.style.borderColor = '#ef4444';
    };
    ws.onmessage = ev => {
      const msg = JSON.parse(ev.data);
      if (msg.timestamp_iso) {
        applyTelemetry(msg);
        if (msg.live_agent_thoughts && msg.live_agent_thoughts.length > 0) {
          const last = msg.live_agent_thoughts[msg.live_agent_thoughts.length - 1];
          appendLog(`[${last.agent_role}] ${last.thought_summary}`);
        }
      } else if (typeof msg.ok === 'boolean') {
        appendLog(`[WS ACK] ${msg.action}: ${msg.message}`, msg.ok ? '#10b981' : '#ef4444');
        if (msg.updated_state) applyTelemetry(msg.updated_state);
      }
    };

    requestAnimationFrame(draw3dFrame);
  </script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_telemetry_websocket_hub_broadcast() {
        let hub = Arc::new(TelemetryWebSocketHub::new(18998));
        let mut rx = hub.broadcast_tx.subscribe();

        let mut packet = TelemetryBroadcastPacket::default();
        packet.cpu_pkg_temp_c = 52.4;
        packet.cpu_governor = "performance".to_string();
        packet.active_microvms.push(MicrovmHudTelemetry {
            vm_id: "vm-test-1".to_string(),
            allocated_ram_mb: 512,
            cpu_util_pct: 14.2,
            state: "running".to_string(),
            running_tool: Some("hgb_bolt_optimize_binary".to_string()),
        });
        packet.neural_governor.exhaustion_prob_500ms = 0.22;
        packet.unified_warm_pool.firecracker_warm_slots = 3;
        packet.cognition_mesh.total_peers = 4;
        packet.pgo_bolt_pmu.icache_miss_pct = 2.7;

        let receivers = hub.broadcast_update(packet.clone()).await.expect("broadcast");
        assert_eq!(receivers, 1);

        let received = rx.recv().await.expect("receive packet");
        assert_eq!(received.cpu_pkg_temp_c, 52.4);
        assert_eq!(received.active_microvms.len(), 1);
        assert_eq!(received.neural_governor.exhaustion_prob_500ms, 0.22);
        assert_eq!(received.unified_warm_pool.firecracker_warm_slots, 3);
        assert_eq!(received.cognition_mesh.total_peers, 4);
        assert_eq!(received.pgo_bolt_pmu.icache_miss_pct, 2.7);

        let latest = hub.get_latest().await;
        assert_eq!(latest.cpu_pkg_temp_c, 52.4);

        let (broadcasts, _) = hub.stats();
        assert_eq!(broadcasts, 1);
    }

    #[tokio::test]
    async fn test_telemetry_websocket_hub_lag_resilience() {
        let hub = Arc::new(TelemetryWebSocketHub::new(18999));
        let mut rx = hub.broadcast_tx.subscribe();

        for i in 0..150 {
            let mut packet = TelemetryBroadcastPacket::default();
            packet.cpu_freq_mhz = 2000 + i;
            let _ = hub.broadcast_update(packet).await.unwrap();
        }

        match rx.recv().await {
            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                assert!(skipped > 0);
            }
            Ok(_) => panic!("Expected Lagged error due to slow consumer"),
            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                panic!("Channel should not be closed")
            }
        }

        let post_lag = rx.recv().await.expect("receive latest after lag recovery");
        assert!(post_lag.cpu_freq_mhz >= 2020);
    }

    #[test]
    fn test_telemetry_packet_backwards_compatibility() {
        let legacy_json = r#"{
            "timestamp_iso": "2026-10-25T00:00:00Z",
            "epoch_ms": 1761350400000,
            "cpu_pkg_temp_c": 49.5,
            "cpu_governor": "balanced",
            "cpu_freq_mhz": 2800,
            "mglru_min_ttl_ms": 1000,
            "memory_psi_avg10": 0.12,
            "available_ram_mb": 4096,
            "total_ram_mb": 8192,
            "active_microvms": [],
            "cluster_mesh_nodes": [],
            "live_agent_thoughts": [],
            "consolidation_status": "idle"
        }"#;
        let parsed: TelemetryBroadcastPacket =
            serde_json::from_str(legacy_json).expect("legacy JSON must deserialize cleanly");
        assert_eq!(parsed.cpu_pkg_temp_c, 49.5);
        assert_eq!(parsed.neural_governor.circuit_state, "CLOSED");
        assert_eq!(parsed.pgo_bolt_pmu.optimization_state, "idle");
    }

    #[tokio::test]
    async fn test_hub_cors_auth_and_default_control_handler() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hub = Arc::new(
            TelemetryWebSocketHub::new(port).with_auth_token(Some("secret-hub-token".into())),
        );
        let app = hub.clone().router();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://127.0.0.1:{}", port);

        // 1. Untrusted origin rejected with 403
        let resp = client
            .get(format!("{}/api/cockpit/state", base))
            .header("Origin", "https://evil.com")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);

        // 2. Unauthenticated request rejected with 401
        let resp = client
            .get(format!("{}/api/cockpit/state", base))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 3. Authenticated chaos control mutates live state accurately
        let allowed_origin = format!("http://127.0.0.1:{}", port);
        let resp = client
            .post(format!("{}/api/cockpit/control", base))
            .header("Origin", &allowed_origin)
            .header("Authorization", "Bearer secret-hub-token")
            .json(&serde_json::json!({
                "action": "inject_chaos",
                "kind": "latency_spike",
                "intensity": 0.8
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("Access-Control-Allow-Origin")
                .and_then(|v| v.to_str().ok()),
            Some(allowed_origin.as_str())
        );
        let latest = hub.get_latest().await;
        assert_eq!(latest.neural_governor.circuit_state, "OPEN");
        assert!(latest.neural_governor.predicted_p99_ms_500ms > 100.0);
    }
}
