"use strict";

let domainRules = [];
let promptSnippets = [];

function renderPromptSnippets() {
  const list = document.getElementById("opt-snippets-list");
  if (!list) return;
  list.textContent = "";
  if (!promptSnippets.length) {
    list.textContent = "No custom prompt snippets saved.";
    return;
  }
  promptSnippets.forEach((snip, idx) => {
    const row = document.createElement("div");
    row.className = "rule-item";
    const meta = document.createElement("div");
    meta.className = "rule-item-meta";
    meta.textContent = `${snip.name} — ${snip.prompt.slice(0, 80)}`;
    const del = document.createElement("button");
    del.type = "button";
    del.className = "btn danger";
    del.textContent = "Delete";
    del.addEventListener("click", () => {
      promptSnippets.splice(idx, 1);
      renderPromptSnippets();
    });
    row.appendChild(meta);
    row.appendChild(del);
    list.appendChild(row);
  });
}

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
    const st = await browser.runtime.sendMessage({ type: "hagibis_ui_get_status", include_token: true });
    if (!st) return;
    const badge = document.getElementById("opt-badge");
    badge.textContent = st.connected ? "CONNECTED" : "OFFLINE";
    badge.className = st.connected ? "badge ok" : "badge err";
    const s = st.settings || {};
    const streams = s.streams || {};
    const modelUrlEl = document.getElementById("opt-model-url");
    if (modelUrlEl) modelUrlEl.value = s.modelUrl || "http://127.0.0.1:11434";
    const cockpitUrlEl = document.getElementById("opt-cockpit-url");
    if (cockpitUrlEl) cockpitUrlEl.value = s.cockpitUrl || "http://127.0.0.1:8998/cockpit";
    document.getElementById("opt-ide-url").value = s.ideUrl || "http://127.0.0.1:4173";
    document.getElementById("opt-ide-token").value = s.ideToken || "";
    const aiBackendEl = document.getElementById("opt-ai-backend");
    if (aiBackendEl) aiBackendEl.value = s.aiBackend === "workspace_agent" ? "workspace_agent" : "ollama";
    document.getElementById("opt-hmr").checked = s.hmrEnabled !== false;
    const autoRamEl = document.getElementById("opt-auto-ram-guard");
    if (autoRamEl) autoRamEl.checked = Boolean(s.autoRamGuard);
    document.getElementById("opt-dom").checked = streams.dom_mutation !== false;
    document.getElementById("opt-ws").checked = streams.ws_frame !== false;
    document.getElementById("opt-layout").checked = streams.layout_thrash !== false;
    document.getElementById("opt-ajax").checked = streams.ajax_activity !== false;
    document.getElementById("opt-webnav").checked = streams.web_navigation !== false;
    document.getElementById("opt-tabs").checked = streams.tabs !== false;
    domainRules = Array.isArray(s.domainRules) ? s.domainRules.slice() : [];
    renderDomainRules();
    promptSnippets = Array.isArray(s.promptSnippets) ? s.promptSnippets.slice() : [];
    renderPromptSnippets();
    const deniedEl = document.getElementById("opt-denied-domains");
    if (deniedEl) deniedEl.value = Array.isArray(s.deniedDomains) ? s.deniedDomains.join("\n") : "";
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

const optSnippetAddBtn = document.getElementById("opt-snippet-add");
if (optSnippetAddBtn) {
  optSnippetAddBtn.addEventListener("click", () => {
    const nameEl = document.getElementById("opt-snippet-name");
    const promptEl = document.getElementById("opt-snippet-prompt");
    const name = nameEl ? nameEl.value.trim() : "";
    const prompt = promptEl ? promptEl.value.trim() : "";
    if (!name || !prompt) return;
    promptSnippets.push({ name: name.slice(0, 40), prompt: prompt.slice(0, 600) });
    if (nameEl) nameEl.value = "";
    if (promptEl) promptEl.value = "";
    renderPromptSnippets();
  });
}

function isLoopbackOriginUrl(raw) {
  try {
    const s = String(raw || "").trim();
    if (!/^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?\/?$/i.test(s)) return false;
    const u = new URL(s);
    if (u.port) {
      const p = Number(u.port);
      if (!Number.isInteger(p) || p < 1 || p > 65535) return false;
    }
    return true;
  } catch (_) {
    return false;
  }
}

function isLoopbackHttpUrl(raw) {
  try {
    const s = String(raw || "").trim();
    if (!/^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?(?:[/?#].*)?$/i.test(s)) return false;
    const u = new URL(s);
    if (u.port) {
      const p = Number(u.port);
      if (!Number.isInteger(p) || p < 1 || p > 65535) return false;
    }
    return true;
  } catch (_) {
    return false;
  }
}

document.getElementById("opt-save").addEventListener("click", async () => {
  const modelUrlEl = document.getElementById("opt-model-url");
  const modelUrl = (modelUrlEl ? modelUrlEl.value.trim() : "") || "http://127.0.0.1:11434";
  if (!isLoopbackOriginUrl(modelUrl)) {
    document.getElementById("opt-feedback").textContent = "Model Switcher URL must be loopback http://127.0.0.1|localhost.";
    return;
  }
  const cockpitUrlEl = document.getElementById("opt-cockpit-url");
  const cockpitUrl = (cockpitUrlEl ? cockpitUrlEl.value.trim() : "") || "http://127.0.0.1:8998/cockpit";
  if (!isLoopbackHttpUrl(cockpitUrl)) {
    document.getElementById("opt-feedback").textContent = "Cockpit URL must be loopback http://127.0.0.1|localhost.";
    return;
  }
  const ideUrl = document.getElementById("opt-ide-url").value.trim() || "http://127.0.0.1:4173";
  if (!isLoopbackOriginUrl(ideUrl)) {
    document.getElementById("opt-feedback").textContent = "IDE URL must be loopback http://127.0.0.1|localhost.";
    return;
  }
  const settings = {
    modelUrl: modelUrl.replace(/\/+$/, ""),
    cockpitUrl,
    ideUrl: ideUrl.replace(/\/+$/, ""),
    ideToken: document.getElementById("opt-ide-token").value.trim(),
    aiBackend: (() => {
      const el = document.getElementById("opt-ai-backend");
      return el && el.value === "workspace_agent" ? "workspace_agent" : "ollama";
    })(),
    autoRamGuard: (() => {
      const el = document.getElementById("opt-auto-ram-guard");
      return Boolean(el && el.checked);
    })(),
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
    promptSnippets,
    deniedDomains: (() => {
      const el = document.getElementById("opt-denied-domains");
      return el ? el.value.split(/[\r\n,]+/).map((x) => x.trim()).filter(Boolean) : [];
    })(),
  };
  try {
    const res = await browser.runtime.sendMessage({ type: "hagibis_ui_save_settings", settings });
    document.getElementById("opt-feedback").textContent = res && res.ok ? "Saved!" : "Save failed.";
  } catch (err) {
    document.getElementById("opt-feedback").textContent = `Save error: ${(err && err.message) || err}`;
  }
});

document.getElementById("opt-test").addEventListener("click", async () => {
  const modelUrlEl = document.getElementById("opt-model-url");
  const typedModelUrl = ((modelUrlEl ? modelUrlEl.value.trim() : "") || "http://127.0.0.1:11434").replace(/\/+$/, "");
  const typedUrl = document.getElementById("opt-ide-url").value.trim().replace(/\/+$/, "") || "http://127.0.0.1:4173";
  const typedToken = document.getElementById("opt-ide-token").value.trim();
  let nativePing;
  try {
    nativePing = await browser.runtime.sendMessage({ type: "hagibis_ui_ping" });
  } catch (err) {
    nativePing = { ok: false, error: String((err && err.message) || err) };
  }
  let modelCheck = { ok: false, skipped: true };
  if (isLoopbackOriginUrl(typedModelUrl)) {
    try {
      const probePath = /:11434$/i.test(typedModelUrl) ? "/api/tags" : "/api/models";
      const resp = await fetch(`${typedModelUrl}${probePath}`, { method: "GET" });
      modelCheck = { ok: resp.ok, status: resp.status, url: typedModelUrl };
    } catch (err) {
      modelCheck = { ok: false, error: String(err && err.message ? err.message : err) };
    }
  }
  let ideCheck = { ok: false, skipped: true };
  if (isLoopbackOriginUrl(typedUrl)) {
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
