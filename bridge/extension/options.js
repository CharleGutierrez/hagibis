"use strict";

let domainRules = [];

function renderDomainRules() {
  const list = document.getElementById("opt-rules-list");
  list.textContent = "";
  if (!domainRules.length) {
    list.textContent = "No per-domain rules configured.";
    return;
  }
  domainRules.forEach((rule, idx) => {
    const row = document.createElement("div");
    row.className = "rule-item";
    const meta = document.createElement("div");
    meta.className = "rule-item-meta";
    const parts = [rule.host || "*"];
    if (rule.css) parts.push("CSS");
    if (rule.mock_url) parts.push(`mock:${rule.mock_url}(${rule.mock_status || 200})`);
    meta.textContent = parts.join(" • ");
    const del = document.createElement("button");
    del.type = "button";
    del.className = "btn danger";
    del.textContent = "Delete";
    del.addEventListener("click", () => {
      domainRules.splice(idx, 1);
      renderDomainRules();
    });
    row.appendChild(meta);
    row.appendChild(del);
    list.appendChild(row);
  });
}

async function loadOptions() {
  try {
    const st = await browser.runtime.sendMessage({ type: "hagibis_ui_get_status" });
    if (!st) return;
    const badge = document.getElementById("opt-badge");
    badge.textContent = st.connected ? "CONNECTED" : "OFFLINE";
    badge.className = st.connected ? "badge ok" : "badge err";
    const s = st.settings || {};
    const streams = s.streams || {};
    const modelUrlEl = document.getElementById("opt-model-url");
    if (modelUrlEl) modelUrlEl.value = s.modelUrl || "http://127.0.0.1:11434";
    document.getElementById("opt-ide-url").value = s.ideUrl || "http://127.0.0.1:4173";
    document.getElementById("opt-ide-token").value = s.ideToken || "";
    document.getElementById("opt-hmr").checked = s.hmrEnabled !== false;
    document.getElementById("opt-dom").checked = streams.dom_mutation !== false;
    document.getElementById("opt-ws").checked = streams.ws_frame !== false;
    document.getElementById("opt-layout").checked = streams.layout_thrash !== false;
    document.getElementById("opt-ajax").checked = streams.ajax_activity !== false;
    document.getElementById("opt-webnav").checked = streams.web_navigation !== false;
    document.getElementById("opt-tabs").checked = streams.tabs !== false;
    domainRules = Array.isArray(s.domainRules) ? s.domainRules.slice() : [];
    renderDomainRules();
  } catch (err) {
    document.getElementById("opt-feedback").textContent = `Load failed: ${err}`;
  }
}

document.getElementById("opt-rule-add").addEventListener("click", () => {
  const host = document.getElementById("opt-rule-host").value.trim();
  if (!host) return;
  domainRules.push({
    host,
    css: document.getElementById("opt-rule-css").value,
    mock_url: document.getElementById("opt-rule-mock-url").value.trim(),
    mock_status: Number(document.getElementById("opt-rule-mock-status").value || 200),
    mock_body: document.getElementById("opt-rule-mock-body").value,
  });
  document.getElementById("opt-rule-host").value = "";
  document.getElementById("opt-rule-css").value = "";
  document.getElementById("opt-rule-mock-url").value = "";
  document.getElementById("opt-rule-mock-body").value = "";
  renderDomainRules();
});

function isLoopbackHttpUrl(raw) {
  return /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?\/?$/i.test(String(raw || "").trim());
}

document.getElementById("opt-save").addEventListener("click", async () => {
  const modelUrlEl = document.getElementById("opt-model-url");
  const modelUrl = (modelUrlEl ? modelUrlEl.value.trim() : "") || "http://127.0.0.1:11434";
  if (!isLoopbackHttpUrl(modelUrl)) {
    document.getElementById("opt-feedback").textContent = "Model Switcher URL must be loopback http://127.0.0.1|localhost.";
    return;
  }
  const ideUrl = document.getElementById("opt-ide-url").value.trim() || "http://127.0.0.1:4173";
  if (!isLoopbackHttpUrl(ideUrl)) {
    document.getElementById("opt-feedback").textContent = "IDE URL must be loopback http://127.0.0.1|localhost.";
    return;
  }
  const settings = {
    modelUrl: modelUrl.replace(/\/+$/, ""),
    ideUrl: ideUrl.replace(/\/+$/, ""),
    ideToken: document.getElementById("opt-ide-token").value.trim(),
    hmrEnabled: document.getElementById("opt-hmr").checked,
    streams: {
      dom_mutation: document.getElementById("opt-dom").checked,
      ws_frame: document.getElementById("opt-ws").checked,
      layout_thrash: document.getElementById("opt-layout").checked,
      ajax_activity: document.getElementById("opt-ajax").checked,
      web_navigation: document.getElementById("opt-webnav").checked,
      tabs: document.getElementById("opt-tabs").checked,
    },
    domainRules,
  };
  const res = await browser.runtime.sendMessage({ type: "hagibis_ui_save_settings", settings });
  document.getElementById("opt-feedback").textContent = res && res.ok ? "Saved!" : "Save failed.";
});

document.getElementById("opt-test").addEventListener("click", async () => {
  const modelUrlEl = document.getElementById("opt-model-url");
  const typedModelUrl = ((modelUrlEl ? modelUrlEl.value.trim() : "") || "http://127.0.0.1:11434").replace(/\/+$/, "");
  const typedUrl = document.getElementById("opt-ide-url").value.trim().replace(/\/+$/, "") || "http://127.0.0.1:4173";
  const typedToken = document.getElementById("opt-ide-token").value.trim();
  const nativePing = await browser.runtime.sendMessage({ type: "hagibis_ui_ping" });
  let modelCheck = { ok: false, skipped: true };
  if (isLoopbackHttpUrl(typedModelUrl)) {
    try {
      const probePath = /:11434$/i.test(typedModelUrl) ? "/api/tags" : "/api/models";
      const resp = await fetch(`${typedModelUrl}${probePath}`, { method: "GET" });
      modelCheck = { ok: resp.ok, status: resp.status, url: typedModelUrl };
    } catch (err) {
      modelCheck = { ok: false, error: String(err && err.message ? err.message : err) };
    }
  }
  let ideCheck = { ok: false, skipped: true };
  if (isLoopbackHttpUrl(typedUrl)) {
    try {
      const headers = typedToken ? { Authorization: `Bearer ${typedToken}` } : {};
      const resp = await fetch(`${typedUrl}/api/models`, { method: "GET", headers });
      ideCheck = { ok: resp.ok, status: resp.status, url: typedUrl };
    } catch (err) {
      ideCheck = { ok: false, error: String(err && err.message ? err.message : err) };
    }
  } else {
    ideCheck = { ok: false, error: "ide_url_must_be_loopback" };
  }
  // Does not overwrite unsaved form inputs!
  document.getElementById("opt-diag").textContent = JSON.stringify({ native_ping: nativePing, model_probe: modelCheck, ide_probe: ideCheck }, null, 2);
});

loadOptions();
