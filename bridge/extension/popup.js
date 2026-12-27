"use strict";

const PIPELINE_STAGES = [
  "L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8",
  "L9", "L10", "L11", "L12", "L13", "L14", "L15", "L16",
];
let currentIdeUrl = "http://127.0.0.1:4173";
let currentCockpitUrl = "http://127.0.0.1:8998/cockpit";
let lastMacroSteps = [];
let killSwitchEngaged = false;
let animRunning = false;
let animCancel = false;
let selectedModelId = "";

function setKillSwitchVisual(engaged) {
  killSwitchEngaged = Boolean(engaged);
  const btn = document.getElementById("btn-kill-switch");
  if (!btn) return;
  btn.classList.toggle("engaged", killSwitchEngaged);
  btn.textContent = killSwitchEngaged ? "Release Kill" : "Kill-Switch";
}

function initProcessGrid() {
  const grid = document.getElementById("proc-grid");
  if (!grid || grid.childElementCount > 0) return;
  PIPELINE_STAGES.forEach((stage, idx) => {
    const node = document.createElement("button");
    node.type = "button";
    node.className = "proc-node";
    node.id = `proc-node-${stage}`;
    node.textContent = stage;
    node.title = `Step ${stage}`;
    node.addEventListener("click", () => runPipelineStage(stage, idx));
    grid.appendChild(node);
  });
}

async function runPipelineStage(stage, idx) {
  const node = document.getElementById(`proc-node-${stage}`);
  const cap = document.getElementById("proc-caption");
  const bar = document.getElementById("proc-svg-progress");
  if (node) node.className = "proc-node active";
  if (cap) cap.textContent = `Running ${stage}...`;
  if (bar) bar.setAttribute("x2", String(Math.round(((idx + 0.5) / PIPELINE_STAGES.length) * 320)));
  const res = await browser.runtime.sendMessage({
    type: "hagibis_ui_run_action",
    action: "pipeline_step",
    params: { stage },
  });
  const ok = Boolean(res && res.ok && (!res.data || res.data.passed !== false));
  if (node) node.className = ok ? "proc-node ok" : "proc-node err";
  if (bar) bar.setAttribute("x2", String(Math.round(((idx + 1) / PIPELINE_STAGES.length) * 320)));
  if (cap) {
    const detail = (res && res.data && (res.data.summary || res.data.error)) || (res && res.error) || (ok ? "PASS" : "FAIL");
    cap.textContent = `${stage}: ${String(detail).slice(0, 72)}`;
  }
  return ok;
}

async function animateAllStages() {
  if (animRunning) return;
  animRunning = true;
  animCancel = false;
  PIPELINE_STAGES.forEach((s) => {
    const el = document.getElementById(`proc-node-${s}`);
    if (el) el.className = "proc-node";
  });
  for (let i = 0; i < PIPELINE_STAGES.length; i++) {
    if (animCancel) break;
    await runPipelineStage(PIPELINE_STAGES[i], i);
  }
  animRunning = false;
}

async function loadIdeModels() {
  const sel = document.getElementById("select-ai-model");
  const badge = document.getElementById("active-model-badge");
  const res = await runAction("ide_models");
  if (!sel || !res || !res.ok || !res.data) return;
  const models = Array.isArray(res.data.models) ? res.data.models : [];
  const active = res.data.active_model || res.data.current_model || "";
  selectedModelId = active;
  if (badge) badge.textContent = active ? String(active).slice(0, 22) : "--";
  sel.textContent = "";
  models.forEach((m) => {
    const opt = document.createElement("option");
    const id = typeof m === "string" ? m : (m.id || m.model || "");
    const prov = typeof m === "object" && m.provider ? ` [${m.provider}]` : "";
    opt.value = id;
    opt.textContent = `${id}${prov}`;
    opt.dataset.provider = typeof m === "object" && m.provider ? m.provider : "";
    if (id === active) opt.selected = true;
    sel.appendChild(opt);
  });
}

function setOutput(obj) {
  const el = document.getElementById("output-box");
  if (!el) return;
  if (typeof obj === "string") {
    el.textContent = obj;
    return;
  }
  try {
    el.textContent = JSON.stringify(obj, null, 2).slice(0, 6000);
  } catch (_) {
    el.textContent = String(obj);
  }
}

function showScreenshot(dataUrl) {
  const img = document.getElementById("shot-preview");
  if (!img || !dataUrl) return;
  img.src = dataUrl;
  img.classList.add("visible");
}

function classifyEvent(type) {
  const t = String(type || "").toLowerCase();
  if (t.includes("error") || t.includes("fail")) return "is-error";
  if (t.includes("network") || t.includes("ajax") || t.includes("ws_frame")) return "is-net";
  if (t.includes("tab") || t.includes("webnav") || t.includes("download")) return "is-tab";
  return "";
}

function renderEvents(events) {
  const list = document.getElementById("event-list");
  if (!list) return;
  list.textContent = "";
  const items = Array.isArray(events) ? events : [];
  if (items.length === 0) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "No recent telemetry events.";
    list.appendChild(empty);
    return;
  }
  items.slice(0, 40).forEach((ev) => {
    const row = document.createElement("div");
    row.className = `event-item ${classifyEvent(ev.type)}`;
    const meta = document.createElement("div");
    meta.className = "event-meta";
    const t = document.createElement("strong");
    t.textContent = ev.type || "event";
    const ts = document.createElement("span");
    ts.textContent = ev.ts_ms ? new Date(ev.ts_ms).toLocaleTimeString() : "";
    meta.appendChild(t);
    meta.appendChild(ts);
    row.appendChild(meta);
    if (ev.detail || ev.url) {
      const body = document.createElement("div");
      body.textContent = ev.detail || ev.url;
      row.appendChild(body);
    }
    list.appendChild(row);
  });
}

async function refreshStatus() {
  try {
    const st = await browser.runtime.sendMessage({ type: "hagibis_ui_get_status" });
    if (!st) return;
    if (st.settings && st.settings.ideUrl) currentIdeUrl = st.settings.ideUrl;
    if (st.settings && st.settings.cockpitUrl) currentCockpitUrl = st.settings.cockpitUrl;
    const badge = document.getElementById("status-badge");
    if (badge) {
      badge.textContent = st.connected ? "CONNECTED" : "OFFLINE";
      badge.className = st.connected ? "badge ok" : "badge err";
    }
    const meta = document.getElementById("ext-meta");
    if (meta) meta.textContent = `v${st.version || "0.3.0"} • ${st.protocol_version || "hgb-ff-mv3-v1"}`;
    document.getElementById("stat-pid").textContent = st.host_pid ? String(st.host_pid) : "--";
    document.getElementById("stat-rtt").textContent = st.last_rtt_ms !== null && st.last_rtt_ms !== undefined ? `${st.last_rtt_ms}ms` : "--";
    document.getElementById("stat-queue").textContent = String(st.queued_events || 0);
    document.getElementById("stat-events").textContent = String((st.recent_events || []).length);
    renderEvents(st.recent_events);
  } catch (err) {
    setOutput(`Status error: ${err}`);
  }
}

async function runAction(action, params) {
  setOutput(`Running ${action}...`);
  try {
    const res = await browser.runtime.sendMessage({
      type: "hagibis_ui_run_action",
      action,
      params: params || {},
    });
    setOutput(res);
    return res;
  } catch (err) {
    setOutput(`Action ${action} failed: ${err}`);
    return null;
  }
}

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.tab;
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("active", p.id === `panel-${target}`));
  });
});

document.getElementById("btn-ping").addEventListener("click", async () => {
  const res = await browser.runtime.sendMessage({ type: "hagibis_ui_ping" });
  setOutput(res);
  await refreshStatus();
});

document.getElementById("btn-reconnect").addEventListener("click", async () => {
  const res = await browser.runtime.sendMessage({ type: "hagibis_ui_reconnect" });
  setOutput(res);
  await refreshStatus();
});

document.getElementById("btn-send-ctx").addEventListener("click", () => runAction("send_page_context"));

document.getElementById("btn-screenshot").addEventListener("click", async () => {
  const res = await runAction("capture_screenshot", { send_native: true });
  if (res && res.ok && res.data_url) showScreenshot(res.data_url);
});

document.getElementById("btn-pick-element").addEventListener("click", async () => {
  await runAction("start_picker");
  window.close();
});

document.getElementById("btn-kill-switch").addEventListener("click", async () => {
  const next = !killSwitchEngaged;
  const res = await runAction("ide_kill_switch", { engaged: next, reason: "firefox_popup_toggle" });
  if (res && res.ok) setKillSwitchVisual(next);
});

document.getElementById("btn-sidebar").addEventListener("click", async () => {
  if (browser.sidebarAction && typeof browser.sidebarAction.open === "function") {
    await browser.sidebarAction.open();
    window.close();
  } else {
    setOutput("Sidebar API unavailable in this context.");
  }
});

document.getElementById("btn-open-cockpit").addEventListener("click", () => {
  browser.tabs.create({ url: currentCockpitUrl });
});

document.getElementById("btn-open-ide").addEventListener("click", () => {
  browser.tabs.create({ url: currentIdeUrl });
});

document.getElementById("btn-options").addEventListener("click", () => {
  if (browser.runtime.openOptionsPage) browser.runtime.openOptionsPage();
});

document.getElementById("btn-semantic-dom").addEventListener("click", () => runAction("semantic_dom", { max_nodes: 120 }));
document.getElementById("btn-extract-intel").addEventListener("click", () => runAction("extract_intelligence", { send_native: true }));
document.getElementById("btn-hmr-reload").addEventListener("click", () => runAction("hmr_reload"));
document.getElementById("btn-copy-output").addEventListener("click", async () => {
  const txt = document.getElementById("output-box").textContent || "";
  if (navigator.clipboard && navigator.clipboard.writeText) {
    await navigator.clipboard.writeText(txt);
    setOutput("Copied output to clipboard.");
  } else {
    setOutput("Clipboard API unavailable.");
  }
});

document.getElementById("btn-dom-query").addEventListener("click", () => {
  runAction("dom_query", { selector: document.getElementById("input-dom-selector").value });
});
document.getElementById("btn-highlight-el").addEventListener("click", () => {
  runAction("highlight_selector", { selector: document.getElementById("input-dom-selector").value, duration_ms: 2500 });
});
document.getElementById("btn-computed-style").addEventListener("click", () => {
  runAction("computed_style", { selector: document.getElementById("input-style-selector").value });
});

document.getElementById("btn-exec-script").addEventListener("click", () => {
  runAction("exec_script", {
    world: document.getElementById("select-world").value,
    code: document.getElementById("input-script-code").value,
  });
});
document.getElementById("btn-dispatch-event").addEventListener("click", () => {
  const kind = document.getElementById("select-event-kind").value;
  runAction("dispatch_event", {
    selector: document.getElementById("input-event-selector").value,
    event_kind: kind,
    text: document.getElementById("input-event-text").value,
    delta_y: kind === "scroll" ? 320 : undefined,
  });
});

document.getElementById("btn-macro-start").addEventListener("click", async () => {
  const res = await runAction("macro_start");
  if (res && res.ok) document.getElementById("macro-status").textContent = "recording";
});
document.getElementById("btn-macro-stop").addEventListener("click", async () => {
  const res = await runAction("macro_stop");
  if (res && res.ok) {
    const steps = (res.result && res.result.steps) || res.steps || [];
    lastMacroSteps = Array.isArray(steps) ? steps : [];
    document.getElementById("macro-status").textContent = `${lastMacroSteps.length} steps`;
  }
});
document.getElementById("btn-macro-replay").addEventListener("click", async () => {
  if (!lastMacroSteps.length) {
    const fetched = await runAction("macro_get");
    lastMacroSteps = (fetched && fetched.result && fetched.result.steps) || [];
  }
  await runAction("macro_replay", { steps: lastMacroSteps });
});

document.getElementById("btn-bookmark-save").addEventListener("click", () => runAction("bookmark_save"));
document.getElementById("btn-download-list").addEventListener("click", () => runAction("download_list"));

document.getElementById("btn-tab-list").addEventListener("click", async () => {
  const res = await runAction("tab_list");
  const container = document.getElementById("tab-list-container");
  container.textContent = "";
  if (!res || !res.ok || !Array.isArray(res.tabs)) {
    container.textContent = "Failed to list tabs.";
    return;
  }
  res.tabs.forEach((t) => {
    const item = document.createElement("div");
    item.className = "tab-item";
    const title = document.createElement("span");
    title.className = "tab-item-title";
    title.textContent = `${t.active ? "* " : ""}${t.title || t.url || `Tab ${t.id}`}`;
    const go = document.createElement("button");
    go.type = "button";
    go.className = "btn";
    go.textContent = "Focus";
    go.addEventListener("click", () => runAction("tab_activate", { tab_id: t.id }));
    item.appendChild(title);
    item.appendChild(go);
    container.appendChild(item);
  });
});

document.getElementById("btn-set-mock").addEventListener("click", () => {
  runAction("set_network_mock", {
    mock: {
      url_pattern: document.getElementById("input-mock-pattern").value,
      status: Number(document.getElementById("input-mock-status").value || 200),
      headers: { "Content-Type": "application/json" },
      body: document.getElementById("input-mock-body").value,
    },
  });
});
document.getElementById("btn-clear-mocks").addEventListener("click", () => runAction("clear_network_mocks"));
document.getElementById("btn-export-state").addEventListener("click", () => runAction("export_state"));
document.getElementById("btn-storage-inspect").addEventListener("click", () => runAction("storage_inspect", { reveal: false }));
document.getElementById("btn-clear-storage").addEventListener("click", () => runAction("clear_site_storage"));
document.getElementById("btn-import-state").addEventListener("click", () => {
  try {
    const parsed = JSON.parse(document.getElementById("input-import-state").value || "{}");
    runAction("import_state_json", { state: parsed });
  } catch (err) {
    setOutput(`Invalid state JSON: ${err}`);
  }
});

document.getElementById("btn-ask-hagibis").addEventListener("click", () => {
  const prompt = document.getElementById("input-ai-prompt").value.trim();
  if (!prompt) return;
  const sel = document.getElementById("select-ai-model");
  const model = sel && sel.value ? sel.value : selectedModelId;
  runAction("ask_hagibis", { prompt, model: model || undefined, use_ide: true });
});
document.getElementById("btn-ide-status").addEventListener("click", async () => {
  const res = await runAction("ide_status");
  if (res && res.ok && res.data && typeof res.data.kill_switch_engaged === "boolean") {
    setKillSwitchVisual(res.data.kill_switch_engaged);
  }
});
document.getElementById("btn-refresh-models").addEventListener("click", loadIdeModels);
document.getElementById("btn-apply-model").addEventListener("click", async () => {
  const sel = document.getElementById("select-ai-model");
  if (!sel || !sel.value) return;
  const opt = sel.options[sel.selectedIndex];
  const provider = opt && opt.dataset ? opt.dataset.provider : undefined;
  const res = await runAction("ide_select_model", { model: sel.value, provider: provider || undefined });
  if (res && res.ok) {
    selectedModelId = sel.value;
    const badge = document.getElementById("active-model-badge");
    if (badge) badge.textContent = sel.value.slice(0, 22);
  }
});
document.getElementById("btn-anim-run").addEventListener("click", animateAllStages);
document.getElementById("btn-anim-stop").addEventListener("click", () => { animCancel = true; });

async function refreshFirefoxProcs() {
  const res = await runAction("firefox_proc_list");
  const container = document.getElementById("proc-tree-list");
  const badge = document.getElementById("proc-mem-badge");
  if (!container) return;
  container.textContent = "";
  if (!res || !res.ok || !Array.isArray(res.processes)) {
    if (badge) badge.textContent = "ERR";
    const msg = document.createElement("div");
    msg.className = "muted";
    msg.textContent = (res && res.error) || "Process list unavailable.";
    container.appendChild(msg);
    return;
  }
  if (badge) badge.textContent = `${res.total_pss_mb || 0}MB / ${res.host_mem_available_mb || 0}MB free`;
  res.processes.slice(0, 15).forEach((p) => {
    const row = document.createElement("div");
    row.className = "tab-item";
    const label = document.createElement("span");
    label.className = "tab-item-title";
    label.textContent = `${p.pid} [${p.role}] ${p.pss_mb}MB ${p.threads}T n=${p.nice}`;
    const niceBtn = document.createElement("button");
    niceBtn.type = "button";
    niceBtn.className = "btn";
    niceBtn.textContent = "Nice";
    niceBtn.addEventListener("click", async () => {
      await runAction("firefox_proc_nice", { pid: p.pid, nice: 15 });
      await refreshFirefoxProcs();
    });
    const killBtn = document.createElement("button");
    killBtn.type = "button";
    killBtn.className = "btn danger";
    killBtn.textContent = "Kill";
    killBtn.disabled = !p.safe_to_terminate;
    killBtn.title = p.safe_to_terminate ? "Terminate disposable child process" : "Protected browser process";
    killBtn.addEventListener("click", async () => {
      await runAction("firefox_proc_terminate", { pid: p.pid });
      await refreshFirefoxProcs();
    });
    row.appendChild(label);
    row.appendChild(niceBtn);
    row.appendChild(killBtn);
    container.appendChild(row);
  });
}

document.getElementById("btn-proc-refresh").addEventListener("click", refreshFirefoxProcs);
document.getElementById("btn-mem-pressure").addEventListener("click", () => runAction("firefox_mem_pressure"));
document.getElementById("btn-discard-idle").addEventListener("click", () => runAction("tab_discard", { all_background: true }));

document.getElementById("btn-necko-add").addEventListener("click", () => {
  const urlPattern = document.getElementById("input-necko-pattern").value.trim();
  const block = document.getElementById("chk-necko-block").checked;
  const hdrLine = document.getElementById("input-necko-hdr").value.trim();
  let respHeaders = null;
  if (hdrLine.includes(":")) {
    const idx = hdrLine.indexOf(":");
    respHeaders = { [hdrLine.slice(0, idx).trim()]: hdrLine.slice(idx + 1).trim() };
  }
  runAction("net_rule_add", { url_pattern: urlPattern, block, resp_headers: respHeaders });
});
document.getElementById("btn-necko-list").addEventListener("click", () => runAction("net_rule_list"));
document.getElementById("btn-necko-clear").addEventListener("click", () => runAction("net_rule_clear"));

document.getElementById("btn-container-create").addEventListener("click", () => {
  const name = document.getElementById("input-container-name").value.trim();
  if (!name) return;
  runAction("container_create", { name, color: "toolbar", icon: "circle" });
});
document.getElementById("btn-container-list").addEventListener("click", () => runAction("container_list"));

document.getElementById("btn-purge-cache").addEventListener("click", () => {
  runAction("browsing_data_clear", { data_types: { cache: true, serviceWorkers: true } });
});
document.getElementById("btn-sessions-recent").addEventListener("click", () => runAction("sessions_recent", { max_results: 10 }));
document.getElementById("btn-sessions-restore").addEventListener("click", () => runAction("sessions_restore"));
document.getElementById("btn-addon-list").addEventListener("click", () => runAction("addon_list"));
document.getElementById("btn-privacy-get").addEventListener("click", () => runAction("privacy_get"));
document.getElementById("btn-dns-resolve").addEventListener("click", () => {
  const hostname = document.getElementById("input-dns-host").value.trim();
  if (hostname) runAction("dns_resolve", { hostname });
});
document.getElementById("btn-history-search").addEventListener("click", () => {
  const query = document.getElementById("input-history-query").value.trim();
  runAction("history_search", { query, max_results: 15 });
});

document.getElementById("btn-clear-events").addEventListener("click", async () => {
  await browser.runtime.sendMessage({ type: "hagibis_ui_clear_events" });
  await refreshStatus();
});

initProcessGrid();
refreshStatus();
// Hydrate Kill-Switch state silently from Web IDE
browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action: "ide_status", params: {} })
  .then((res) => {
    if (res && res.ok && res.data && typeof res.data.kill_switch_engaged === "boolean") {
      setKillSwitchVisual(res.data.kill_switch_engaged);
    }
  }).catch(() => {});
setInterval(refreshStatus, 2500);
