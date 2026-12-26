//! Unified Control Plane UI ("Cockpit") Rust/WASM Host (`cockpit_wasm_host`)
//!
//! Serves the compiled `wasm32-unknown-unknown` `hgb_cockpit_wasm.wasm` asset
//! (`assets/hgb_cockpit_wasm.wasm`), a browser host loader using
//! `WebAssembly.instantiateStreaming` + live `/ws/telemetry` & `/cockpit/snapshot.json`
//! telemetry feeds, and an in-process Wasmtime verification/SSR helper.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::enterprise_control_plane::EnterpriseControlPlane;

/// Compiled Rust `wasm32-unknown-unknown` Cockpit UI module.
pub const COCKPIT_WASM_BYTES: &[u8] = include_bytes!("../../../assets/hgb_cockpit_wasm.wasm");

/// Self-contained browser host loading `/cockpit/hgb_cockpit.wasm` via
/// `WebAssembly.instantiateStreaming`, feeding it live telemetry from
/// `/cockpit/snapshot.json` and `/ws/telemetry`.
pub const COCKPIT_WASM_HOST_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Hagibis Unified Control Plane Cockpit (Rust/WASM)</title>
<link rel="manifest" href="/manifest.json">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<style>
  :root {
    --bg: #070b14;
    --panel: rgba(15, 23, 42, 0.92);
    --border: #1e293b;
    --accent: #38bdf8;
    --green: #10b981;
    --amber: #f59e0b;
    --red: #ef4444;
    --text: #f8fafc;
    --muted: #94a3b8;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 16px;
    background: radial-gradient(circle at top right, #0c172b 0%, var(--bg) 65%);
    color: var(--text);
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
  .cockpit-bar {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    padding-bottom: 12px;
    margin-bottom: 14px;
    border-bottom: 1px solid var(--border);
  }
  .brand { font-size: 16px; font-weight: 700; color: var(--accent); }
  .pill {
    display: inline-block;
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 11px;
    border: 1px solid var(--border);
    background: var(--panel);
  }
  .pill.live { border-color: var(--green); color: var(--green); }
  .pill.warn { border-color: var(--amber); color: var(--amber); }
  .controls { display: flex; flex-wrap: wrap; gap: 8px; }
  button, a.nav-btn {
    background: #0f172a;
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 11px;
    cursor: pointer;
    text-decoration: none;
  }
  button:hover, a.nav-btn:hover { border-color: var(--accent); color: var(--accent); }
  #cockpit-wasm-mount { min-height: 360px; }
  .hgb-wasm-dash, .hgb-cockpit { display: flex; flex-direction: column; gap: 14px; }
  .hgb-header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; padding: 10px 12px; background: var(--panel); border: 1px solid var(--border); border-radius: 10px; }
  .hgb-kpi-row {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 10px;
  }
  .hgb-panels-grid, .hgb-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr));
    gap: 12px;
  }
  .hgb-card, .panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px;
  }
  .hgb-card h3, .panel h3 {
    margin: 0 0 8px 0;
    font-size: 12px;
    color: var(--accent);
    text-transform: uppercase;
    letter-spacing: 0.7px;
  }
  .badge-ok { background: #064e3b; color: #34d399; padding: 2px 6px; border-radius: 6px; font-size: 10px; }
  .badge-warn { background: #78350f; color: #fbbf24; padding: 2px 6px; border-radius: 6px; font-size: 10px; }
  .badge-crit { background: #7f1d1d; color: #f87171; padding: 2px 6px; border-radius: 6px; font-size: 10px; }
  .vm-card { background: #0f172a; border: 1px solid var(--border); border-radius: 8px; padding: 8px; margin-top: 6px; }
  .kv-row { display: flex; justify-content: space-between; gap: 8px; font-size: 11px; padding: 3px 0; border-bottom: 1px solid rgba(51,65,85,0.4); }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
  .chip { background: #0f172a; border: 1px solid var(--border); border-radius: 999px; padding: 2px 8px; font-size: 10px; }
  .hgb-feedback { padding: 8px 10px; border-radius: 8px; background: #0f172a; border: 1px solid var(--accent); font-size: 11px; }
  .btn { background: #0f172a; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 5px 9px; font-size: 11px; cursor: pointer; }
  .btn:hover { border-color: var(--accent); color: var(--accent); }
  svg { width: 100%; height: auto; display: block; border-radius: 8px; }
</style>
</head>
<body>
  <header class="cockpit-bar">
    <div>
      <span class="brand">Hagibis Control Plane Cockpit &middot; Rust/WASM</span>
      <span id="wasm-status" class="pill warn">Loading /cockpit/hgb_cockpit.wasm...</span>
      <span id="ws-status" class="pill">WS: /ws/telemetry connecting</span>
    </div>
    <div class="controls">
      <button onclick="sendControl('reset_circuit_breaker')">Reset PID Circuit</button>
      <button onclick="sendControl('trigger_pgo_bolt')">Evaluate Predictive PGO</button>
      <button onclick="sendControl('office365_sync')">Office 365 Sync</button>
      <button onclick="sendControl('office365_desktop_handoff')">Office 365 Desktop URI</button>
      <a class="nav-btn" href="/cockpit/snapshot.json" target="_blank">Snapshot JSON</a>
      <a class="nav-btn" href="/mcp/tools" target="_blank">MCP Catalog</a>
      <a class="nav-btn" href="/cockpit/legacy">Legacy PWA HUD</a>
    </div>
  </header>

  <main id="cockpit-wasm-mount">
    <p style="color:#94a3b8;">Initializing Hagibis Rust/WASM telemetry renderer...</p>
  </main>

<script>
(function() {
  const decoder = new TextDecoder("utf-8");
  const encoder = new TextEncoder();
  let wasmExports = null;
  let wsBackoffMs = 2000;
  let wsTimer = null;
  let activeWs = null;

  function readAuthToken() {
    try {
      const hash = new URLSearchParams((location.hash || "").replace(/^#/, ""));
      const search = new URLSearchParams(location.search || "");
      const fromUrl = hash.get("hgb_token") || hash.get("token") || search.get("token");
      if (fromUrl) {
        sessionStorage.setItem("hgb_cockpit_token", fromUrl);
        sessionStorage.setItem("hgb_token", fromUrl);
        if (history.replaceState) {
          hash.delete("hgb_token");
          hash.delete("token");
          search.delete("token");
          const nextSearch = search.toString();
          const nextHash = hash.toString();
          history.replaceState(null, "", location.pathname + (nextSearch ? "?" + nextSearch : "") + (nextHash ? "#" + nextHash : ""));
        }
        return fromUrl;
      }
      return sessionStorage.getItem("hgb_cockpit_token") || sessionStorage.getItem("hgb_token") || "";
    } catch (_) { return ""; }
  }
  function authHeaders(extra) {
    const h = Object.assign({}, extra || {});
    const tok = readAuthToken();
    if (tok) h["x-hgb-token"] = tok;
    return h;
  }

  function renderTelemetryPayload(payloadObj) {
    if (!wasmExports) return;
    const jsonText = typeof payloadObj === "string" ? payloadObj : JSON.stringify(payloadObj);
    const bytes = encoder.encode(jsonText);
    const ptr = wasmExports.alloc(bytes.length);
    if (!ptr) return;
    new Uint8Array(wasmExports.memory.buffer, ptr, bytes.length).set(bytes);
    const rc = wasmExports.cockpit_wasm_ingest_json(ptr, bytes.length);
    wasmExports.dealloc(ptr, bytes.length);
    if (rc === 0) {
      const htmlPtr = wasmExports.cockpit_wasm_render_dashboard();
      const htmlLen = wasmExports.cockpit_wasm_last_render_len();
      if (htmlPtr && htmlLen > 0) {
        const htmlBytes = new Uint8Array(wasmExports.memory.buffer, htmlPtr, htmlLen);
        document.getElementById("cockpit-wasm-mount").innerHTML = decoder.decode(htmlBytes);
      }
    }
  }

  window.sendControl = async function(action, payloadObj) {
    try {
      const resp = await fetch("/api/cockpit/control", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ action: action, payload: payloadObj || {} })
      });
      const data = await resp.json();
      if (!resp.ok) {
        console.warn("Control rejected:", resp.status, data);
        return data;
      }
      renderTelemetryPayload(data);
      return data;
    } catch (err) {
      console.error("Control dispatch failed:", err);
    }
  };

  document.getElementById("cockpit-wasm-mount").addEventListener("click", function(ev) {
    const btn = ev.target && ev.target.closest ? ev.target.closest("button[data-action]") : null;
    if (!btn) return;
    const action = btn.getAttribute("data-action");
    if (!action) return;
    const payload = {};
    if (btn.dataset && btn.dataset.mode) payload.mode = btn.dataset.mode;
    window.sendControl(action, payload);
  });

  async function refreshSnapshot() {
    if (document.hidden || (activeWs && activeWs.readyState === WebSocket.OPEN)) return;
    try {
      const resp = await fetch("/cockpit/snapshot.json", { headers: authHeaders() });
      if (resp.ok) {
        renderTelemetryPayload(await resp.text());
      }
    } catch (err) {
      console.warn("Snapshot refresh warning:", err);
    }
  }

  function connectTelemetryWs() {
    if (activeWs) {
      try { activeWs.close(); } catch (_) {}
      activeWs = null;
    }
    const tok = readAuthToken();
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const qs = tok ? ("?token=" + encodeURIComponent(tok)) : "";
    const ws = new WebSocket(proto + "//" + location.host + "/ws/telemetry" + qs);
    activeWs = ws;
    const wsBadge = document.getElementById("ws-status");
    ws.onopen = function() {
      wsBackoffMs = 2000;
      wsBadge.textContent = "WS: /ws/telemetry LIVE";
      wsBadge.className = "pill live";
    };
    ws.onmessage = function(ev) {
      if (!document.hidden) renderTelemetryPayload(ev.data);
    };
    ws.onerror = function() {
      wsBadge.textContent = "WS: error";
      wsBadge.className = "pill warn";
    };
    ws.onclose = function() {
      if (activeWs === ws) activeWs = null;
      wsBadge.textContent = "WS: reconnecting...";
      wsBadge.className = "pill warn";
      if (wsTimer) clearTimeout(wsTimer);
      if (!document.hidden) {
        wsTimer = setTimeout(connectTelemetryWs, wsBackoffMs);
        wsBackoffMs = Math.min(30000, wsBackoffMs * 2);
      }
    };
  }

  async function bootWasmCockpit() {
    const statusBadge = document.getElementById("wasm-status");
    try {
      let result;
      if (WebAssembly.instantiateStreaming) {
        try {
          result = await WebAssembly.instantiateStreaming(fetch("/cockpit/hgb_cockpit.wasm"), {});
        } catch (_streamErr) {
          const buf = await (await fetch("/cockpit/hgb_cockpit.wasm")).arrayBuffer();
          result = await WebAssembly.instantiate(buf, {});
        }
      } else {
        const buf = await (await fetch("/cockpit/hgb_cockpit.wasm")).arrayBuffer();
        result = await WebAssembly.instantiate(buf, {});
      }
      wasmExports = result.instance.exports;
      wasmExports.cockpit_wasm_init();
      const ver = typeof wasmExports.cockpit_wasm_version === "function"
        ? wasmExports.cockpit_wasm_version()
        : 2;
      statusBadge.textContent = "WASM v" + ver + " ACTIVE";
      statusBadge.className = "pill live";
      await refreshSnapshot();
      connectTelemetryWs();
      document.addEventListener("visibilitychange", function() {
        if (!document.hidden && !activeWs) {
          wsBackoffMs = 2000;
          connectTelemetryWs();
          refreshSnapshot();
        }
      });
      setInterval(refreshSnapshot, 3000);
    } catch (err) {
      statusBadge.textContent = "WASM Load Error: " + err;
      statusBadge.className = "pill warn";
    }
  }

  bootWasmCockpit();
})();
</script>
</body>
</html>
"##;

/// Executes `COCKPIT_WASM_BYTES` directly via `wasmtime` to verify linear-memory C-ABI
/// roundtrip and render a real live HTML/SVG cockpit panel server-side.
pub fn execute_cockpit_wasm_render(snapshot_json: &str) -> std::result::Result<(u32, String), String> {
    let mut config = wasmtime::Config::new();
    config.consume_fuel(true);
    config.wasm_memory64(false);
    config.max_wasm_stack(512 * 1024);
    let engine = wasmtime::Engine::new(&config)
        .map_err(|e| format!("Failed initializing hardened cockpit Wasmtime engine: {}", e))?;
    let module = wasmtime::Module::new(&engine, COCKPIT_WASM_BYTES)
        .map_err(|e| format!("Failed compiling hgb_cockpit_wasm.wasm: {}", e))?;
    let limits = wasmtime::StoreLimitsBuilder::new()
        .memory_size(32 * 1024 * 1024)
        .build();
    let mut store = wasmtime::Store::new(&engine, limits);
    store.limiter(|lim| lim);
    let _ = store.set_fuel(10_000_000);
    let instance = wasmtime::Instance::new(&mut store, &module, &[])
        .map_err(|e| format!("Failed instantiating hgb_cockpit_wasm.wasm: {}", e))?;

    let memory = instance
        .get_memory(&mut store, "memory")
        .ok_or_else(|| "Cockpit WASM missing linear memory export".to_string())?;
    let fn_init = instance
        .get_typed_func::<(), u32>(&mut store, "cockpit_wasm_init")
        .map_err(|e| format!("Missing cockpit_wasm_init export: {}", e))?;
    let fn_alloc = instance
        .get_typed_func::<u32, u32>(&mut store, "alloc")
        .map_err(|e| format!("Missing alloc export: {}", e))?;
    let fn_dealloc = instance
        .get_typed_func::<(u32, u32), ()>(&mut store, "dealloc")
        .map_err(|e| format!("Missing dealloc export: {}", e))?;
    let fn_ingest = instance
        .get_typed_func::<(u32, u32), i32>(&mut store, "cockpit_wasm_ingest_json")
        .map_err(|e| format!("Missing cockpit_wasm_ingest_json export: {}", e))?;
    let fn_render = instance
        .get_typed_func::<(), u32>(&mut store, "cockpit_wasm_render_dashboard")
        .map_err(|e| format!("Missing cockpit_wasm_render_dashboard export: {}", e))?;
    let fn_len = instance
        .get_typed_func::<(), u32>(&mut store, "cockpit_wasm_last_render_len")
        .map_err(|e| format!("Missing cockpit_wasm_last_render_len export: {}", e))?;

    let version = fn_init
        .call(&mut store, ())
        .map_err(|e| format!("cockpit_wasm_init trapped: {}", e))?;

    let bytes = snapshot_json.as_bytes();
    let ptr = fn_alloc
        .call(&mut store, bytes.len() as u32)
        .map_err(|e| format!("alloc trapped: {}", e))?;
    if ptr == 0 && !bytes.is_empty() {
        return Err("WASM alloc returned null pointer".to_string());
    }
    memory
        .write(&mut store, ptr as usize, bytes)
        .map_err(|e| format!("WASM memory write failed: {}", e))?;

    let ingest_rc = fn_ingest
        .call(&mut store, (ptr, bytes.len() as u32))
        .map_err(|e| format!("cockpit_wasm_ingest_json trapped: {}", e))?;
    fn_dealloc
        .call(&mut store, (ptr, bytes.len() as u32))
        .map_err(|e| format!("dealloc trapped: {}", e))?;
    if ingest_rc != 0 {
        return Err(format!("cockpit_wasm_ingest_json returned error code {}", ingest_rc));
    }

    let html_ptr = fn_render
        .call(&mut store, ())
        .map_err(|e| format!("cockpit_wasm_render_dashboard trapped: {}", e))?;
    let html_len = fn_len
        .call(&mut store, ())
        .map_err(|e| format!("cockpit_wasm_last_render_len trapped: {}", e))?;
    let mut out = vec![0u8; html_len as usize];
    memory
        .read(&store, html_ptr as usize, &mut out)
        .map_err(|e| format!("WASM render memory read failed: {}", e))?;
    let html = String::from_utf8(out)
        .map_err(|e| format!("WASM rendered invalid UTF-8 HTML: {}", e))?;
    Ok((version, html))
}

/// Builds the comprehensive JSON telemetry snapshot consumed by `/cockpit/snapshot.json`
/// and `hgb_cockpit_wasm.wasm`.
pub async fn build_cockpit_wasm_snapshot(state: &Arc<EnterpriseControlPlane>) -> Value {
    let pkt = state.collect_cockpit_packet().await;
    let mut snap = serde_json::to_value(&pkt).unwrap_or_else(|_| json!({}));

    let canary_status = state.cognitive_substrate.canary_controller.status().ok();
    let provenance_summary = match state.cognitive_substrate.ensure_provenance_engine().await {
        Ok(engine) => json!({
            "merkle_root": engine.merkle_root(),
            "transitions_count": engine.transitions().len(),
            "latest_safe_sequence": engine.latest_safe_checkpoint().map(|t| t.sequence_id),
        }),
        Err(_) => json!({
            "merkle_root": "unavailable",
            "transitions_count": 0,
        }),
    };

    let (npu_pct, igpu_pct, cpu_pct, thermal_c, pred_thermal_500ms) = {
        let mut router = state.cognitive_substrate.pgo_router.lock().unwrap_or_else(|e| e.into_inner());
        let sample = router.poll_sample(router.history.last());
        let (fc, pol) = router.model.decide_pgo_policy(&sample, "all", None);
        (
            pol.preemptive_npu_weights.npu_weight * 100.0,
            pol.preemptive_npu_weights.igpu_weight * 100.0,
            pol.preemptive_npu_weights.cpu_weight * 100.0,
            sample.thermal_c,
            fc.pred_thermal_c_500ms,
        )
    };

    let (dp_spent, dp_budget, dp_delta, smpc_rounds) = {
        let fp = state.cognitive_substrate.federated_privacy.lock().await;
        (
            fp.accountant.current_epsilon(),
            fp.max_epsilon,
            fp.delta,
            fp.smpc_rounds_completed,
        )
    };

    if let Some(obj) = snap.as_object_mut() {
        obj.insert(
            "npu_router".to_string(),
            json!({
                "npu_weight_pct": npu_pct,
                "igpu_weight_pct": igpu_pct,
                "cpu_weight_pct": cpu_pct,
                "active_route_target": pkt
                    .cognition_mesh
                    .latest_route_target
                    .clone()
                    .unwrap_or_else(|| "hgbd-local-npu".to_string()),
                "mojo_accelerated": pkt.neural_governor.is_mojo_accelerated,
                "thermal_status": if thermal_c >= 78.0 {
                    "Critical"
                } else if thermal_c >= 70.0 {
                    "Elevated"
                } else {
                    "Normal"
                },
                "pred_thermal_c_500ms": pred_thermal_500ms,
            }),
        );

        let cs_json = canary_status.as_ref();
        obj.insert(
            "canary_ledger".to_string(),
            json!({
                "status": cs_json.map(|c| c.status.as_str()).unwrap_or("READY"),
                "active_sha256": cs_json
                    .and_then(|c| c.active_sha256.as_deref())
                    .unwrap_or("genesis_verified"),
                "last_healthy_sha256": cs_json
                    .and_then(|c| c.last_healthy_sha256.as_deref())
                    .unwrap_or("genesis_verified"),
                "rollback_count": cs_json.map(|c| c.rollback_count).unwrap_or(0),
                "symlinks_intact": cs_json.map(|c| c.symlinks_intact).unwrap_or(true),
                "last_boot_duration_ms": cs_json.map(|c| c.last_boot_duration_ms).unwrap_or(12),
                "provenance": provenance_summary,
            }),
        );

        obj.insert(
            "privacy_budget".to_string(),
            json!({
                "dp_epsilon_spent": dp_spent,
                "dp_epsilon_budget": dp_budget,
                "delta": dp_delta,
                "smpc_rounds_completed": smpc_rounds,
            }),
        );

        obj.insert(
            "active_mcp_tools".to_string(),
            json!([
                "hgb_orchestrator_dispatch",
                "hgb_npu_route",
                "hgb_lancedb_search",
                "hgb_lancedb_upsert",
                "hgb_self_heal",
                "hgb_provenance_rollback",
                "hgb_wasm_sandbox_exec",
                "hgb_office365_sync",
                "hgb_office365_desktop_launch",
            ]),
        );

        let office_snap = match state.cognitive_substrate.ensure_office_bridge().await {
            Ok(engine) => serde_json::to_value(engine.cockpit_snapshot()).unwrap_or_default(),
            Err(_) => json!({
                "connected": false,
                "active_documents": 0,
                "pending_offline_queue": 0,
                "total_saves": 0,
                "total_conflicts_resolved": 0,
                "circuit_state": "CLOSED",
                "wit_validated": false,
            }),
        };
        obj.insert("office365".to_string(), office_snap);

        obj.insert(
            "agent_swarm".to_string(),
            json!([
                {
                    "agent_id": "primary-governor",
                    "spiffe_id": "spiffe://hagibis.mesh/ns/local/sa/primary-governor",
                    "role": "MojoPidGovernor",
                    "status": if pkt.neural_governor.exhaustion_prob_500ms >= 0.7 { "THROTTLED" } else { "RUNNING" },
                    "npu_alloc_pct": if pkt.neural_governor.exhaustion_prob_500ms >= 0.7 { 25.0 } else { 40.0 },
                    "tokens_used": pkt.tiered_exec.wasm_executions.saturating_mul(256),
                    "token_budget": 100_000,
                    "cost_usd": 0.0,
                    "cost_budget_usd": 5.0,
                    "hot_swapped_plugins": pkt.unified_warm_pool.active_wasm_adapters.len(),
                    "deadlock_score": 0.0,
                    "thermal_c": thermal_c,
                    "queue_depth": 0
                }
            ]),
        );

        let lookahead_action = if pkt.neural_governor.exhaustion_prob_500ms >= 0.7 {
            "PREEMPTIVE_SHED"
        } else {
            "NOMINAL"
        };
        obj.insert(
            "forecast".to_string(),
            json!({
                "spike_prob_500ms": pkt.neural_governor.exhaustion_prob_500ms,
                "pred_mem_mb_500ms": pkt.neural_governor.predicted_mem_mb_500ms,
                "pred_p99_ms_500ms": pkt.neural_governor.predicted_p99_ms_500ms,
                "pred_thermal_c_500ms": pred_thermal_500ms,
                "recommended_action": lookahead_action,
                "action_label": lookahead_action,
                "npu_clock_gate_pct": if pkt.neural_governor.exhaustion_prob_500ms >= 0.7 { 50 } else { 100 },
            }),
        );
    }

    snap
}

async fn handle_cockpit_wasm_bytes() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/wasm"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        COCKPIT_WASM_BYTES,
    )
        .into_response()
}

async fn handle_cockpit_wasm_snapshot(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> (StatusCode, Json<Value>) {
    let snap = build_cockpit_wasm_snapshot(&state).await;
    (StatusCode::OK, Json(snap))
}

async fn handle_cockpit_wasm_ssr_render(
    State(state): State<Arc<EnterpriseControlPlane>>,
) -> Response {
    let snap = build_cockpit_wasm_snapshot(&state).await;
    let json_text = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string());
    match execute_cockpit_wasm_render(&json_text) {
        Ok((_, body)) => (StatusCode::OK, Html(body)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
    }
}

/// Mounts the Unified Control Plane Rust/WASM Cockpit routes onto `hgbd`.
pub fn create_cockpit_wasm_router(state: Arc<EnterpriseControlPlane>) -> Router {
    Router::new()
        .route("/cockpit", get(|| async { Html(COCKPIT_WASM_HOST_HTML) }))
        .route(
            "/cockpit/wasm",
            get(|| async { Html(COCKPIT_WASM_HOST_HTML) }),
        )
        .route("/cockpit/hgb_cockpit.wasm", get(handle_cockpit_wasm_bytes))
        .route(
            "/cockpit/hgb_cockpit_wasm.wasm",
            get(handle_cockpit_wasm_bytes),
        )
        .route(
            "/cockpit/snapshot.json",
            get(handle_cockpit_wasm_snapshot),
        )
        .route(
            "/cockpit/render.html",
            get(handle_cockpit_wasm_ssr_render),
        )
        .with_state(state)
}
