"use strict";

let activeFilter = "all";
let lastEvents = [];
let macroRecording = false;

function matchesFilter(type, filter) {
  if (filter === "all") return true;
  const t = String(type || "").toLowerCase();
  if (filter === "error") return t.includes("error") || t.includes("fail");
  if (filter === "network") return t.includes("network") || t.includes("ajax") || t.includes("ws_frame");
  if (filter === "dom") return t.includes("dom") || t.includes("layout") || t.includes("element_picked");
  if (filter === "tab") return t.includes("tab") || t.includes("webnav") || t.includes("download");
  return true;
}

function renderStream() {
  const container = document.getElementById("sb-events");
  container.textContent = "";
  const filtered = lastEvents.filter((ev) => matchesFilter(ev.type, activeFilter));
  if (filtered.length === 0) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "No matching events.";
    container.appendChild(empty);
    return;
  }
  filtered.slice(0, 50).forEach((ev) => {
    const el = document.createElement("div");
    const t = String(ev.type || "").toLowerCase();
    const cls = (t.includes("error") || t.includes("fail")) ? "is-error"
      : (t.includes("network") || t.includes("ajax") || t.includes("ws_frame")) ? "is-net"
      : (t.includes("tab") || t.includes("webnav") || t.includes("download")) ? "is-tab" : "";
    el.className = `event-item ${cls}`;
    const meta = document.createElement("div");
    meta.className = "event-meta";
    const name = document.createElement("strong");
    name.textContent = ev.type || "event";
    const time = document.createElement("span");
    time.textContent = ev.ts_ms ? new Date(ev.ts_ms).toLocaleTimeString() : "";
    meta.appendChild(name);
    meta.appendChild(time);
    el.appendChild(meta);
    if (ev.detail || ev.url) {
      const d = document.createElement("div");
      d.textContent = ev.detail || ev.url;
      el.appendChild(d);
    }
    container.appendChild(el);
  });
}

async function poll() {
  try {
    const st = await browser.runtime.sendMessage({ type: "hagibis_ui_get_status" });
    if (!st) return;
    const badge = document.getElementById("sb-badge");
    badge.textContent = st.connected ? "CONNECTED" : "OFFLINE";
    badge.className = st.connected ? "badge ok" : "badge err";
    document.getElementById("sb-stats").textContent =
      `PID ${st.host_pid || "--"} • RTT ${st.last_rtt_ms ?? "--"}ms • Queue ${st.queued_events || 0}`;
    lastEvents = Array.isArray(st.recent_events) ? st.recent_events : [];
    renderStream();
  } catch (err) {
    document.getElementById("sb-output").textContent = `Poll error: ${err}`;
  }
}

document.querySelectorAll("[data-filter]").forEach((btn) => {
  btn.addEventListener("click", () => {
    activeFilter = btn.dataset.filter;
    document.querySelectorAll("[data-filter]").forEach((b) => b.classList.toggle("active-filter", b === btn));
    renderStream();
  });
});

async function sbRun(action, params) {
  try {
    return await browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action, params: params || {} });
  } catch (err) {
    return { ok: false, error: String(err && err.message ? err.message : err) };
  }
}

document.getElementById("sb-send-ctx").addEventListener("click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("send_page_context"), null, 2);
});
document.getElementById("sb-semantic").addEventListener("click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("semantic_dom", { max_nodes: 80 }), null, 2).slice(0, 5000);
});
document.getElementById("sb-intel").addEventListener("click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("extract_intelligence", { send_native: true }), null, 2).slice(0, 5000);
});
document.getElementById("sb-pick").addEventListener("click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("start_picker"), null, 2);
});
document.getElementById("sb-shot").addEventListener("click", async () => {
  const res = await sbRun("capture_screenshot", { send_native: true });
  if (res && res.ok && res.data_url) {
    const img = document.getElementById("sb-shot-preview");
    img.src = res.data_url;
    img.classList.add("visible");
  }
  document.getElementById("sb-output").textContent = JSON.stringify({ ok: res && res.ok, byte_len: res && res.byte_len }, null, 2);
});
document.getElementById("sb-macro").addEventListener("click", async () => {
  const btn = document.getElementById("sb-macro");
  if (!macroRecording) {
    const res = await sbRun("macro_start");
    if (res && res.ok) {
      macroRecording = true;
      btn.textContent = "Stop Macro";
      btn.classList.add("danger");
    }
    document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
  } else {
    const res = await sbRun("macro_stop");
    macroRecording = false;
    btn.textContent = "Rec Macro";
    btn.classList.remove("danger");
    document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2).slice(0, 5000);
  }
});
document.getElementById("sb-export").addEventListener("click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("export_state"), null, 2);
});
document.getElementById("sb-procs").addEventListener("click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("firefox_proc_list"), null, 2).slice(0, 5000);
});
document.getElementById("sb-discard").addEventListener("click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("tab_discard", { all_background: true }), null, 2);
});
document.getElementById("sb-ping").addEventListener("click", async () => {
  try {
    const res = await browser.runtime.sendMessage({ type: "hagibis_ui_ping" });
    document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
  } catch (err) {
    document.getElementById("sb-output").textContent = `Ping error: ${err}`;
  }
  await poll();
});
document.getElementById("sb-copy").addEventListener("click", async () => {
  try {
    const txt = document.getElementById("sb-output").textContent || "";
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(txt);
      document.getElementById("sb-output").textContent = "Copied to clipboard.";
    }
  } catch (err) {
    document.getElementById("sb-output").textContent = `Copy error: ${err}`;
  }
});
document.getElementById("sb-model-load").addEventListener("click", async () => {
  const res = await sbRun("ide_models");
  document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2).slice(0, 4000);
  if (!res || !res.ok || !res.data) return;
  const sel = document.getElementById("sb-model-select");
  const badge = document.getElementById("sb-model-badge");
  const active = res.data.active_model || res.data.current_model || "";
  if (badge) badge.textContent = active ? String(active).slice(0, 20) : "--";
  sel.textContent = "";
  (res.data.models || []).forEach((m) => {
    const id = typeof m === "string" ? m : (m.id || m.model || "");
    const opt = document.createElement("option");
    opt.value = id;
    opt.textContent = typeof m === "object" && m.provider ? `${id} [${m.provider}]` : id;
    opt.dataset.provider = typeof m === "object" && m.provider ? m.provider : "";
    if (id === active) opt.selected = true;
    sel.appendChild(opt);
  });
});
document.getElementById("sb-model-use").addEventListener("click", async () => {
  const sel = document.getElementById("sb-model-select");
  if (!sel || !sel.value) return;
  const opt = sel.options[sel.selectedIndex];
  const res = await sbRun("ide_select_model", {
    model: sel.value,
    provider: opt && opt.dataset && opt.dataset.provider ? opt.dataset.provider : undefined,
  });
  document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
  if (res && res.ok) document.getElementById("sb-model-badge").textContent = sel.value.slice(0, 20);
});
document.getElementById("sb-ask").addEventListener("click", async () => {
  const prompt = document.getElementById("sb-prompt").value.trim();
  if (!prompt) return;
  const sel = document.getElementById("sb-model-select");
  const res = await sbRun("ask_hagibis", {
    prompt,
    model: sel && sel.value ? sel.value : undefined,
    use_ide: true,
  });
  document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2).slice(0, 5000);
});
document.getElementById("sb-clear").addEventListener("click", async () => {
  try {
    await browser.runtime.sendMessage({ type: "hagibis_ui_clear_events" });
  } catch (_) {}
  await poll();
});

poll();
setInterval(poll, 2000);
