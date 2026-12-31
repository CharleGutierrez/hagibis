"use strict";

let domainRules = [];
let promptSnippets = [];
let optIsDirty = false;

function setOptFeedback(msg, kind) {
  const el = document.getElementById("opt-feedback");
  if (!el) return;
  el.textContent = String(msg || "");
  el.className = kind === "err" ? "err" : (kind === "ok" ? "ok" : "muted");
}

function setOptDirty(dirty) {
  optIsDirty = Boolean(dirty);
  const badge = document.getElementById("opt-dirty-badge");
  if (badge && badge.style) badge.style.display = optIsDirty ? "inline-block" : "none";
  if (optIsDirty) {
    const fb = document.getElementById("opt-feedback");
    if (fb && fb.textContent === "Saved!") {
      fb.textContent = "";
      fb.className = "muted";
    }
  }
}

if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
  window.addEventListener("beforeunload", (ev) => {
    if (!optIsDirty) return;
    ev.preventDefault();
    ev.returnValue = "";
  });
}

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
      setOptDirty(true);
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
      setOptDirty(true);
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
    setOptDirty(false);
  } catch (err) {
    setOptFeedback(`Load failed: ${err}`, "err");
  }
}

document.getElementById("opt-rule-add").addEventListener("click", () => {
  const rawHost = document.getElementById("opt-rule-host").value.trim();
  const host = rawHost.toLowerCase().replace(/^https?:\/\//i, "").split(/[/?#:]/)[0];
  if (!host) {
    setOptFeedback("Enter a host pattern to add a rule.", "err");
    return;
  }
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
  setOptDirty(true);
  setOptFeedback("Rule added — click Save Settings to persist.", "ok");
  renderDomainRules();
});

const optSnippetAddBtn = document.getElementById("opt-snippet-add");
if (optSnippetAddBtn) {
  optSnippetAddBtn.addEventListener("click", () => {
    const nameEl = document.getElementById("opt-snippet-name");
    const promptEl = document.getElementById("opt-snippet-prompt");
    const name = nameEl ? nameEl.value.trim() : "";
    const prompt = promptEl ? promptEl.value.trim() : "";
    if (!name || !prompt) {
      setOptFeedback("Enter both snippet label and prompt template.", "err");
      return;
    }
    promptSnippets.push({ name: name.slice(0, 40), prompt: prompt.slice(0, 600) });
    if (nameEl) nameEl.value = "";
    if (promptEl) promptEl.value = "";
    setOptDirty(true);
    setOptFeedback("Snippet added — click Save Settings to persist.", "ok");
    renderPromptSnippets();
  });
}

for (const dirtyId of ["opt-model-url", "opt-cockpit-url", "opt-ide-url", "opt-ide-token", "opt-ai-backend", "opt-hmr", "opt-auto-ram-guard", "opt-dom", "opt-ws", "opt-layout", "opt-ajax", "opt-webnav", "opt-tabs", "opt-denied-domains"]) {
  const el = document.getElementById(dirtyId);
  if (el && typeof el.addEventListener === "function") {
    el.addEventListener("change", () => setOptDirty(true));
    el.addEventListener("input", () => setOptDirty(true));
  }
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
    setOptFeedback("Model Switcher URL must be loopback http://127.0.0.1|localhost.", "err");
    return;
  }
  const cockpitUrlEl = document.getElementById("opt-cockpit-url");
  const cockpitUrl = (cockpitUrlEl ? cockpitUrlEl.value.trim() : "") || "http://127.0.0.1:8998/cockpit";
  if (!isLoopbackHttpUrl(cockpitUrl)) {
    setOptFeedback("Cockpit URL must be loopback http://127.0.0.1|localhost.", "err");
    return;
  }
  const ideUrl = document.getElementById("opt-ide-url").value.trim() || "http://127.0.0.1:4173";
  if (!isLoopbackOriginUrl(ideUrl)) {
    setOptFeedback("IDE URL must be loopback http://127.0.0.1|localhost.", "err");
    return;
  }
  const pendingRuleHost = (document.getElementById("opt-rule-host") || {}).value || "";
  const pendingSnipName = (document.getElementById("opt-snippet-name") || {}).value || "";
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
    if (res && res.ok) {
      setOptDirty(false);
      if (pendingRuleHost.trim() || pendingSnipName.trim()) {
        setOptFeedback("Saved! (Note: un-added rule/snippet text was not added — click Add Rule / Add.)", "ok");
      } else {
        setOptFeedback("Saved!", "ok");
      }
    } else {
      setOptFeedback("Save failed.", "err");
    }
  } catch (err) {
    setOptFeedback(`Save error: ${(err && err.message) || err}`, "err");
  }
});

async function optFetchProbe(url, opts) {
  const ctrl = typeof AbortController === "function" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => { try { ctrl.abort(); } catch (_) {} }, 5000) : null;
  try {
    const o = opts && typeof opts === "object" ? { ...opts } : {};
    if (ctrl) o.signal = ctrl.signal;
    return await fetch(url, o);
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

document.getElementById("opt-test").addEventListener("click", async () => {
  const testBtn = document.getElementById("opt-test");
  const diagEl = document.getElementById("opt-diag");
  if (testBtn && testBtn.disabled) return;
  const origLabel = testBtn ? testBtn.textContent : "Test Native Connection";
  if (testBtn) { testBtn.disabled = true; testBtn.textContent = "Testing..."; }
  if (diagEl) diagEl.textContent = "Probing Native Host, Model, Cockpit, and Web IDE...";
  try {
    const modelUrlEl = document.getElementById("opt-model-url");
    const typedModelUrl = ((modelUrlEl ? modelUrlEl.value.trim() : "") || "http://127.0.0.1:11434").replace(/\/+$/, "");
    const cockpitUrlEl = document.getElementById("opt-cockpit-url");
    const typedCockpitUrl = ((cockpitUrlEl ? cockpitUrlEl.value.trim() : "") || "http://127.0.0.1:8998/cockpit").replace(/\/+$/, "");
    const typedUrl = document.getElementById("opt-ide-url").value.trim().replace(/\/+$/, "") || "http://127.0.0.1:4173";
    const typedToken = document.getElementById("opt-ide-token").value.trim();
    let nativePing;
    try {
      nativePing = await browser.runtime.sendMessage({ type: "hagibis_ui_ping" });
    } catch (err) {
      nativePing = { ok: false, error: String((err && err.message) || err) };
    }
    const badge = document.getElementById("opt-badge");
    if (badge) {
      badge.textContent = nativePing && nativePing.ok ? "CONNECTED" : "OFFLINE";
      badge.className = nativePing && nativePing.ok ? "badge ok" : "badge err";
    }
    let modelCheck = { ok: false, skipped: true };
    if (isLoopbackOriginUrl(typedModelUrl)) {
      try {
        const probePath = /:11434$/i.test(typedModelUrl) ? "/api/tags" : "/api/models";
        const resp = await optFetchProbe(`${typedModelUrl}${probePath}`, { method: "GET" });
        modelCheck = { ok: resp.ok, status: resp.status, url: typedModelUrl };
      } catch (err) {
        modelCheck = { ok: false, error: String(err && err.message ? err.message : err) };
      }
    }
    let cockpitCheck = { ok: false, skipped: true };
    if (isLoopbackHttpUrl(typedCockpitUrl)) {
      try {
        let resp = await optFetchProbe(typedCockpitUrl, { method: "GET" });
        if (resp.status === 404) {
          const origin = new URL(typedCockpitUrl).origin;
          resp = await optFetchProbe(`${origin}/api/health`, { method: "GET" });
        }
        cockpitCheck = { ok: resp.ok, status: resp.status, url: typedCockpitUrl };
      } catch (err) {
        cockpitCheck = { ok: false, error: String(err && err.message ? err.message : err) };
      }
    }
    let ideCheck = { ok: false, skipped: true };
    if (isLoopbackOriginUrl(typedUrl)) {
      try {
        const headers = typedToken ? { Authorization: `Bearer ${typedToken}` } : {};
        const resp = await optFetchProbe(`${typedUrl}/api/models`, { method: "GET", headers });
        ideCheck = { ok: resp.ok, status: resp.status, url: typedUrl };
      } catch (err) {
        ideCheck = { ok: false, error: String(err && err.message ? err.message : err) };
      }
    } else {
      ideCheck = { ok: false, error: "ide_url_must_be_loopback" };
    }
    if (diagEl) {
      diagEl.textContent = JSON.stringify({
        native_ping: nativePing,
        model_probe: modelCheck,
        cockpit_probe: cockpitCheck,
        ide_probe: ideCheck,
      }, null, 2);
    }
  } finally {
    if (testBtn) { testBtn.disabled = false; testBtn.textContent = origLabel; }
  }
});

loadOptions();
