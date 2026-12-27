"use strict";

const NATIVE_HOST = "hagibis_firefox_bridge";
const KEEPALIVE_ALARM = "hagibis_native_keepalive";
const PROTOCOL_VERSION = "hgb-ff-mv3-v1";
const MAX_PENDING_EVENTS = 128;
const MAX_UI_EVENTS = 60;
const SETTINGS_STORAGE_KEY = "hagibis_bridge_settings_v1";

const DEFAULT_SETTINGS = {
  modelUrl: "http://127.0.0.1:11434",
  selectedModel: "qwen2.5-coder:1.5b",
  cockpitUrl: "http://127.0.0.1:8998/cockpit",
  ideUrl: "http://127.0.0.1:4173",
  ideToken: "",
  hmrEnabled: true,
  domainRules: [],
  streams: {
    dom_mutation: true,
    ws_frame: true,
    layout_thrash: true,
    ajax_activity: true,
    web_navigation: true,
    tabs: true,
  },
};

let nativePort = null;
let reconnectDelayMs = 1000;
let reconnectTimer = null;
let settingsReadyPromise = null;
const MAX_RECONNECT_MS = 30000;
const pendingRequests = new Map();
const pendingEvents = [];
const pendingUiPings = new Map();
const pendingHostRpcs = new Map();
let uiPingSeq = 0;
let hostRpcSeq = 0;
let ruleIdSeq = 0;
let proxyRuleIdSeq = 0;
const MAX_NECKO_RULES = 64;
const MAX_PROXY_RULES = 32;
const MAX_RESPONSE_FILTER_BYTES = 262144; // 256 KiB cap for 8 GB host safety
const neckoRules = [];
const proxyRules = [];

const INTERNAL_KERNEL_COMMANDS = new Set([
  "firefox_proc_list", "firefox_proc_nice", "firefox_proc_terminate", "firefox_mem_pressure",
  "net_rule_add", "net_rule_list", "net_rule_clear",
  "container_list", "container_create", "container_remove", "container_open_tab",
  "tab_discard", "tab_reload", "tab_duplicate", "tab_pin", "tab_mute", "tab_zoom", "tab_move", "tab_save_pdf",
  "browsing_data_clear",
  "history_search", "history_delete_url",
  "sessions_recent", "sessions_restore",
  "addon_list", "addon_set_enabled",
  "privacy_get", "privacy_set",
  "proxy_rule_add", "proxy_rule_list", "proxy_rule_clear",
  "dns_resolve",
  "script_register", "script_list", "script_unregister",
  "css_insert", "css_remove",
  "download_start", "download_control",
]);

const bridgeState = {
  connected: false,
  hostPid: null,
  lastPongMs: null,
  lastRttMs: null,
  recentEvents: [],
  settings: {
    modelUrl: DEFAULT_SETTINGS.modelUrl,
    selectedModel: DEFAULT_SETTINGS.selectedModel,
    cockpitUrl: DEFAULT_SETTINGS.cockpitUrl,
    ideUrl: DEFAULT_SETTINGS.ideUrl,
    ideToken: DEFAULT_SETTINGS.ideToken,
    hmrEnabled: DEFAULT_SETTINGS.hmrEnabled,
    domainRules: [],
    streams: { ...DEFAULT_SETTINGS.streams },
  },
};

function updateActionBadge(connected) {
  if (!browser.action || typeof browser.action.setBadgeText !== "function") return;
  try {
    browser.action.setBadgeText({ text: connected ? "ON" : "OFF" });
    if (typeof browser.action.setBadgeBackgroundColor === "function") {
      browser.action.setBadgeBackgroundColor({ color: connected ? "#16a34a" : "#dc2626" });
    }
  } catch (_) {}
}

function recordUiEvent(envelope) {
  try {
    const type = String((envelope && envelope.type) || "event");
    if (type === "ping" || type === "pong") return;
    const summary = {
      type,
      ts_ms: (envelope && envelope.ts_ms) || Date.now(),
      url: envelope && envelope.url ? String(envelope.url).slice(0, 140) : "",
      tab_id: envelope && envelope.tab_id !== undefined ? envelope.tab_id : null,
      detail: "",
    };
    if (envelope && envelope.error) summary.detail = String(envelope.error).slice(0, 160);
    else if (envelope && envelope.status_code) summary.detail = `HTTP ${envelope.status_code}`;
    else if (envelope && envelope.data && typeof envelope.data === "object") {
      if (envelope.data.message) summary.detail = String(envelope.data.message).slice(0, 160);
      else if (envelope.data.text) summary.detail = String(envelope.data.text).slice(0, 160);
      else if (envelope.data.count !== undefined) summary.detail = `count=${envelope.data.count}`;
      else if (envelope.data.direction) summary.detail = `${envelope.data.direction} ${envelope.data.byte_length || 0}B`;
    }
    bridgeState.recentEvents.unshift(summary);
    if (bridgeState.recentEvents.length > MAX_UI_EVENTS) {
      bridgeState.recentEvents.length = MAX_UI_EVENTS;
    }
  } catch (_) {}
}

function sanitizeDomainRules(rules) {
  if (!Array.isArray(rules)) return [];
  return rules
    .filter((r) => r && typeof r === "object" && typeof r.host === "string" && r.host.trim())
    .slice(0, 64)
    .map((r) => ({
      host: r.host.trim().toLowerCase(),
      css: typeof r.css === "string" ? r.css.slice(0, 16384) : "",
      mock_url: typeof r.mock_url === "string" ? r.mock_url.trim().slice(0, 512) : "",
      mock_status: Number(r.mock_status || 200),
      mock_body: typeof r.mock_body === "string" ? r.mock_body.slice(0, 32768) : "",
    }));
}

function assertLoopbackIdeUrl(rawUrl) {
  const s = String(rawUrl || "").trim().replace(/\/+$/, "");
  const m = s.match(/^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?$/i);
  if (!m) {
    throw new Error("ide_url_must_be_loopback");
  }
  return s;
}

function loadSettings() {
  if (settingsReadyPromise) return settingsReadyPromise;
  if (!browser.storage || !browser.storage.local || typeof browser.storage.local.get !== "function") {
    settingsReadyPromise = Promise.resolve(bridgeState.settings);
    return settingsReadyPromise;
  }
  settingsReadyPromise = Promise.resolve(browser.storage.local.get(SETTINGS_STORAGE_KEY))
    .then((res) => {
      const saved = res && res[SETTINGS_STORAGE_KEY];
      if (!saved || typeof saved !== "object") return bridgeState.settings;
      bridgeState.settings = {
        modelUrl: typeof saved.modelUrl === "string" && saved.modelUrl.trim() ? saved.modelUrl.trim() : DEFAULT_SETTINGS.modelUrl,
        selectedModel: typeof saved.selectedModel === "string" && saved.selectedModel.trim() ? saved.selectedModel.trim() : DEFAULT_SETTINGS.selectedModel,
        cockpitUrl: typeof saved.cockpitUrl === "string" && saved.cockpitUrl.trim() ? saved.cockpitUrl.trim() : DEFAULT_SETTINGS.cockpitUrl,
        ideUrl: typeof saved.ideUrl === "string" && saved.ideUrl.trim() ? saved.ideUrl.trim() : DEFAULT_SETTINGS.ideUrl,
        ideToken: typeof saved.ideToken === "string" ? saved.ideToken.trim() : "",
        hmrEnabled: saved.hmrEnabled !== false,
        domainRules: sanitizeDomainRules(saved.domainRules),
        streams: { ...DEFAULT_SETTINGS.streams, ...(saved.streams || {}) },
      };
      return bridgeState.settings;
    })
    .catch(() => bridgeState.settings);
  return settingsReadyPromise;
}

function synthesizeCookieUrl(c) {
  if (c && typeof c.url === "string" && c.url.trim()) return c.url.trim();
  const domain = String((c && c.domain) || "").trim().replace(/^\./, "");
  if (!domain) return "";
  const scheme = c && c.secure ? "https" : "http";
  const path = c && c.path ? String(c.path) : "/";
  return `${scheme}://${domain}${path.startsWith("/") ? path : `/${path}`}`;
}

async function sendTabMessageSafe(tabId, message) {
  try {
    return await browser.tabs.sendMessage(tabId, message, { frameId: 0 });
  } catch (err) {
    const msg = String((err && err.message) || err || "");
    if (
      msg.includes("Receiving end does not exist") &&
      browser.scripting &&
      typeof browser.scripting.executeScript === "function"
    ) {
      await browser.scripting.executeScript({ target: { tabId }, files: ["content_bridge.js"] });
      return browser.tabs.sendMessage(tabId, message, { frameId: 0 });
    }
    throw err;
  }
}

async function executeUserScriptSafe(tabId, world, code, args) {
  const safeWorld = world === "MAIN" ? "MAIN" : "ISOLATED";
  if (!browser.scripting || typeof browser.scripting.executeScript !== "function") {
    return { ok: false, error: "scripting_api_unavailable", results: [] };
  }
  if (safeWorld === "ISOLATED") {
    // MV3 forbids eval / new Function in ISOLATED world; execute safe built-in reads directly or run in MAIN world.
    try {
      const results = await browser.scripting.executeScript({
        target: { tabId },
        world: "MAIN",
        func: (src) => {
          try {
            // eslint-disable-next-line no-eval
            return { ok: true, value: (0, eval)(`(function(){ ${src} })()`) };
          } catch (e) {
            return { ok: false, error: "csp_blocked_or_eval_failed", detail: String(e && e.message || e) };
          }
        },
        args: [String(code || "return document.title;")],
      });
      return { ok: true, tab_id: tabId, world: "MAIN", results };
    } catch (e) {
      return { ok: false, error: "scripting_exec_failed", detail: String(e && e.message || e), results: [] };
    }
  }
  try {
    const results = await browser.scripting.executeScript({
      target: { tabId },
      world: "MAIN",
      func: (src, fnArgs) => {
        try {
          return { ok: true, value: (new Function("...args", src))(...fnArgs) };
        } catch (e) {
          return { ok: false, error: "csp_blocked_or_eval_failed", detail: String(e && e.message || e) };
        }
      },
      args: [String(code || "return document.title;"), Array.isArray(args) ? args : []],
    });
    return { ok: true, tab_id: tabId, world: "MAIN", results };
  } catch (e) {
    return { ok: false, error: "scripting_exec_failed", detail: String(e && e.message || e), results: [] };
  }
}

function isStreamAllowedBySettings(type) {
  const s = bridgeState.settings.streams || DEFAULT_SETTINGS.streams;
  if (type === "dom_mutation") return s.dom_mutation !== false;
  if (type === "ws_frame") return s.ws_frame !== false;
  if (type === "layout_thrash") return s.layout_thrash !== false;
  if (type === "ajax_activity") return s.ajax_activity !== false;
  if (type === "webnav_committed" || type === "webnav_completed" || type === "webnav_error") {
    return s.web_navigation !== false;
  }
  if (type === "tab_created" || type === "tab_removed" || type === "tab_activated" || type === "tab_updated") {
    return s.tabs !== false;
  }
  return true;
}

function saveSettings(next) {
  const merged = {
    modelUrl: (next && typeof next.modelUrl === "string" && next.modelUrl.trim())
      ? next.modelUrl.trim().replace(/\/+$/, "")
      : (bridgeState.settings.modelUrl || DEFAULT_SETTINGS.modelUrl),
    selectedModel: (next && typeof next.selectedModel === "string" && next.selectedModel.trim())
      ? next.selectedModel.trim()
      : (bridgeState.settings.selectedModel || DEFAULT_SETTINGS.selectedModel),
    cockpitUrl: (next && typeof next.cockpitUrl === "string" && next.cockpitUrl.trim())
      ? next.cockpitUrl.trim()
      : (bridgeState.settings.cockpitUrl || DEFAULT_SETTINGS.cockpitUrl),
    ideUrl: (next && typeof next.ideUrl === "string" && next.ideUrl.trim())
      ? next.ideUrl.trim()
      : bridgeState.settings.ideUrl,
    ideToken: next && typeof next.ideToken === "string"
      ? next.ideToken.trim()
      : bridgeState.settings.ideToken,
    hmrEnabled: next && typeof next.hmrEnabled === "boolean" ? next.hmrEnabled : bridgeState.settings.hmrEnabled,
    domainRules: next && Array.isArray(next.domainRules)
      ? sanitizeDomainRules(next.domainRules)
      : bridgeState.settings.domainRules,
    streams: { ...DEFAULT_SETTINGS.streams, ...bridgeState.settings.streams, ...((next && next.streams) || {}) },
  };
  bridgeState.settings = merged;
  if (browser.storage && browser.storage.local && typeof browser.storage.local.set === "function") {
    return browser.storage.local.set({ [SETTINGS_STORAGE_KEY]: merged }).then(() => merged);
  }
  return Promise.resolve(merged);
}

async function applyDomainRulesForTab(tabId, url) {
  const rules = bridgeState.settings.domainRules;
  if (!tabId || !url || !Array.isArray(rules) || rules.length === 0) return { ok: true, applied: 0 };
  const hostMatch = String(url).match(/^https?:\/\/([^/:?#]+)/i);
  const host = hostMatch ? hostMatch[1].toLowerCase() : "";
  if (!host) return { ok: true, applied: 0 };
  let applied = 0;
  for (const rule of rules) {
    if (rule.host !== "*" && host !== rule.host && !host.endsWith(`.${rule.host}`)) continue;
    if (rule.css) {
      try {
        await browser.tabs.sendMessage(tabId, {
          type: "hagibis_hmr_apply",
          hmr_id: `rule-${rule.host}`,
          css: rule.css,
        });
        applied += 1;
      } catch (_) {}
    }
    if (rule.mock_url) {
      try {
        await browser.tabs.sendMessage(tabId, {
          type: "hagibis_set_network_mock",
          mock: {
            url_pattern: rule.mock_url,
            status: rule.mock_status || 200,
            headers: { "Content-Type": "application/json" },
            body: rule.mock_body || "{}",
          },
        });
        applied += 1;
      } catch (_) {}
    }
  }
  return { ok: true, host, applied };
}

function enqueuePending(envelope) {
  if (pendingEvents.length >= MAX_PENDING_EVENTS) {
    pendingEvents.shift();
  }
  pendingEvents.push(envelope);
}

function wrapEnvelope(msg) {
  if (msg && typeof msg === "object") {
    return {
      ...msg,
      protocol_version: msg.protocol_version || PROTOCOL_VERSION,
    };
  }
  return { protocol_version: PROTOCOL_VERSION, value: msg };
}

function serializeTab(t) {
  return {
    id: t.id,
    windowId: t.windowId,
    index: t.index,
    active: Boolean(t.active),
    url: t.url || "",
    title: t.title || "",
    status: t.status || "",
  };
}

function postNative(msg) {
  const envelope = wrapEnvelope(msg);
  recordUiEvent(envelope);
  if (!nativePort) {
    enqueuePending(envelope);
    return false;
  }
  try {
    nativePort.postMessage(envelope);
    return true;
  } catch (err) {
    console.warn("[Hagibis] postNative failed:", err);
    enqueuePending(envelope);
    scheduleReconnect();
    return false;
  }
}

function scheduleReconnect() {
  if (nativePort) {
    try { nativePort.disconnect(); } catch (_) {}
    nativePort = null;
  }
  if (reconnectTimer !== null) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  const wait = reconnectDelayMs;
  reconnectDelayMs = Math.min(reconnectDelayMs * 2, MAX_RECONNECT_MS);
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connectNativeHost();
  }, wait);
}

function connectNativeHost() {
  if (nativePort) return;
  try {
    nativePort = browser.runtime.connectNative(NATIVE_HOST);
  } catch (err) {
    console.error("[Hagibis] connectNative threw:", err);
    scheduleReconnect();
    return;
  }

  nativePort.onDisconnect.addListener(() => {
    const err = browser.runtime.lastError;
    console.warn("[Hagibis] Native host disconnected:", err ? err.message : "EOF");
    nativePort = null;
    bridgeState.connected = false;
    updateActionBadge(false);
    for (const [id, entry] of pendingUiPings.entries()) {
      clearTimeout(entry.timer);
      entry.resolve({ ok: false, error: "native_host_disconnected" });
      pendingUiPings.delete(id);
    }
    for (const [id, entry] of pendingHostRpcs.entries()) {
      clearTimeout(entry.timer);
      entry.resolve({ ok: false, error: "native_host_disconnected" });
      pendingHostRpcs.delete(id);
    }
    scheduleReconnect();
  });

  nativePort.onMessage.addListener((msg) => {
    reconnectDelayMs = 1000;
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "host_ready") {
      bridgeState.connected = true;
      bridgeState.hostPid = msg.pid || null;
      if (typeof msg.ide_token === "string" && msg.ide_token.trim() && !bridgeState.settings.ideToken) {
        bridgeState.settings.ideToken = msg.ide_token.trim();
      }
      updateActionBadge(true);
      recordUiEvent({ type: "host_ready", detail: `pid=${msg.pid || "?"}`, ts_ms: Date.now() });
      return;
    }
    if (msg.type === "pong") {
      const now = Date.now();
      bridgeState.connected = true;
      bridgeState.lastPongMs = msg.host_ts_ms || msg.ts_ms || now;
      if (typeof msg.client_ts_ms === "number") {
        bridgeState.lastRttMs = Math.max(0, now - msg.client_ts_ms);
      }
      if (msg.request_id && pendingUiPings.has(msg.request_id)) {
        const entry = pendingUiPings.get(msg.request_id);
        clearTimeout(entry.timer);
        pendingUiPings.delete(msg.request_id);
        entry.resolve({
          ok: true,
          rtt_ms: bridgeState.lastRttMs,
          host_ts_ms: bridgeState.lastPongMs,
          host_pid: bridgeState.hostPid,
        });
      }
      return;
    }
    if (msg.type === "host_rpc_result") {
      const id = msg.request_id;
      if (id && pendingHostRpcs.has(id)) {
        const entry = pendingHostRpcs.get(id);
        clearTimeout(entry.timer);
        pendingHostRpcs.delete(id);
        entry.resolve(msg.result || { ok: false, error: "empty_host_rpc_result" });
      }
      return;
    }
    if (msg.type === "ipc_command") {
      recordUiEvent({ type: `cmd:${msg.topic || ""}`, ts_ms: Date.now() });
      handleIpcCommand(msg.topic || "", msg.payload || {}).catch((err) => {
        postNative({ type: "command_error", topic: msg.topic, error: String(err) });
      });
    }
  });

  bridgeState.connected = true;
  updateActionBadge(true);
  postNative({ type: "extension_hello", version: browser.runtime.getManifest().version });

  while (nativePort && pendingEvents.length > 0) {
    const queued = pendingEvents.shift();
    try {
      nativePort.postMessage(queued);
    } catch (err) {
      console.warn("[Hagibis] Flushing pendingEvents failed:", err);
      pendingEvents.unshift(queued);
      scheduleReconnect();
      break;
    }
  }
}

async function handleIpcCommand(topic, payload) {
  const cmd = payload.command || topic.split(".").pop();
  const reqId = payload.request_id || null;

  if (cmd === "ping") {
    postNative({
      type: "pong",
      request_id: reqId,
      client_ts_ms: payload.client_ts_ms ?? null,
      host_ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "tab_list") {
    const tabs = await browser.tabs.query({});
    postNative({
      type: "tab_list_result",
      request_id: reqId,
      tabs: tabs.map(serializeTab),
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "tab_create") {
    const tab = await browser.tabs.create({
      url: payload.url || "about:blank",
      active: payload.active !== false,
    });
    postNative({
      type: "tab_create_result",
      request_id: reqId,
      tab: serializeTab(tab),
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "tab_activate") {
    const tab = await browser.tabs.update(Number(payload.tab_id), { active: true });
    postNative({
      type: "tab_activate_result",
      request_id: reqId,
      tab: serializeTab(tab),
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "tab_close") {
    const tabId = Number(payload.tab_id);
    await browser.tabs.remove(tabId);
    postNative({
      type: "tab_close_result",
      request_id: reqId,
      tab_id: tabId,
      closed: true,
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "tab_navigate") {
    const tab = await browser.tabs.update(Number(payload.tab_id), { url: String(payload.url) });
    postNative({
      type: "tab_navigate_result",
      request_id: reqId,
      tab: serializeTab(tab),
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "export_state") {
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    const cookies = tab && tab.url ? await browser.cookies.getAll({ url: tab.url }) : [];
    let domState = null;
    if (tab && tab.id) {
      try {
        domState = await browser.tabs.sendMessage(tab.id, { type: "hagibis_export_dom_state" });
      } catch (_) {}
    }
    postNative({
      type: "state_snapshot",
      request_id: reqId,
      url: tab ? tab.url : null,
      cookies,
      dom_state: domState,
    });
    return;
  }

  if (cmd === "import_state") {
    const cookies = Array.isArray(payload.cookies) ? payload.cookies : [];
    let imported = 0;
    for (const c of cookies) {
      const cookieUrl = synthesizeCookieUrl(c);
      if (!cookieUrl || !c.name) continue;
      try {
        await browser.cookies.set({
          url: cookieUrl,
          name: c.name,
          value: c.value || "",
          path: c.path || "/",
          secure: Boolean(c.secure),
          httpOnly: Boolean(c.httpOnly),
        });
        imported += 1;
      } catch (_) {}
    }
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    if (tab && tab.id && payload.dom_state) {
      await sendTabMessageSafe(tab.id, {
        type: "hagibis_import_dom_state",
        dom_state: payload.dom_state,
      });
    }
    postNative({ type: "state_imported", request_id: reqId, cookie_count: imported });
    return;
  }

  if (cmd === "hmr_apply" || topic.startsWith("firefox.hmr.") || topic.startsWith("hmr.")) {
    await loadSettings();
    if (!bridgeState.settings.hmrEnabled) {
      postNative({ type: "hmr_ack", request_id: reqId, applied_tabs: 0, skipped: "hmr_disabled" });
      return;
    }
    const tabs = await browser.tabs.query({ url: ["http://127.0.0.1/*", "http://localhost/*"] });
    let applied = 0;
    for (const tab of tabs) {
      if (!tab.id) continue;
      try {
        await sendTabMessageSafe(tab.id, {
          type: "hagibis_hmr_apply",
          hmr_id: payload.rel_path || payload.hmr_id || "default",
          event_type: payload.event_type || "css_hot_swap",
          css: typeof payload.inline_content === "string"
            ? payload.inline_content
            : (typeof payload.css === "string" ? payload.css : null),
          selector: typeof payload.selector === "string" ? payload.selector : null,
          html: typeof payload.html === "string" ? payload.html : null,
        });
        applied += 1;
      } catch (_) {}
    }
    postNative({ type: "hmr_ack", request_id: reqId, applied_tabs: applied });
    return;
  }

  if (cmd === "dom_query") {
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.id) return;
    const res = await browser.tabs.sendMessage(tab.id, {
      type: "hagibis_dom_query",
      selector: payload.selector || "*",
    });
    postNative({ type: "dom_query_result", request_id: reqId, result: res });
    return;
  }

  async function resolveTargetTabId() {
    if (payload && payload.tab_id !== undefined && payload.tab_id !== null && payload.tab_id !== "") {
      const parsed = Number(payload.tab_id);
      if (Number.isFinite(parsed)) return parsed;
    }
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    return tab && typeof tab.id === "number" ? tab.id : null;
  }

  if (cmd === "exec_script") {
    const world = payload.world === "MAIN" ? "MAIN" : "ISOLATED";
    if (!browser.scripting || typeof browser.scripting.executeScript !== "function") {
      postNative({
        type: "exec_script_result",
        request_id: reqId,
        tab_id: null,
        world,
        results: [],
        error: "scripting_api_unavailable",
        ts_ms: Date.now(),
      });
      return;
    }
    const tabId = await resolveTargetTabId();
    if (tabId === null) {
      postNative({
        type: "exec_script_result",
        request_id: reqId,
        tab_id: null,
        world,
        results: [],
        error: "no_target_tab",
        ts_ms: Date.now(),
      });
      return;
    }
    const execRes = await executeUserScriptSafe(
      tabId,
      world,
      String(payload.code || ""),
      Array.isArray(payload.args) ? payload.args : []
    );
    postNative({
      type: "exec_script_result",
      request_id: reqId,
      tab_id: tabId,
      world: execRes.world || world,
      results: execRes.results || [],
      error: execRes.ok ? undefined : execRes.error,
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "window_list") {
    if (!browser.windows || typeof browser.windows.getAll !== "function") {
      postNative({
        type: "window_list_result",
        request_id: reqId,
        windows: [],
        error: "windows_api_unavailable",
        ts_ms: Date.now(),
      });
      return;
    }
    const windows = await browser.windows.getAll({ populate: false });
    postNative({
      type: "window_list_result",
      request_id: reqId,
      windows,
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "window_create") {
    if (!browser.windows || typeof browser.windows.create !== "function") {
      postNative({
        type: "window_create_result",
        request_id: reqId,
        window: null,
        error: "windows_api_unavailable",
        ts_ms: Date.now(),
      });
      return;
    }
    const createOpts = { focused: payload.focused !== false };
    if (payload.url !== undefined) createOpts.url = payload.url;
    if (payload.width !== undefined) createOpts.width = payload.width;
    if (payload.height !== undefined) createOpts.height = payload.height;
    const win = await browser.windows.create(createOpts);
    postNative({
      type: "window_create_result",
      request_id: reqId,
      window: win,
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "window_focus") {
    if (!browser.windows || typeof browser.windows.update !== "function") {
      postNative({
        type: "window_focus_result",
        request_id: reqId,
        window: null,
        error: "windows_api_unavailable",
        ts_ms: Date.now(),
      });
      return;
    }
    const win = await browser.windows.update(Number(payload.window_id), { focused: true });
    postNative({
      type: "window_focus_result",
      request_id: reqId,
      window: win,
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "window_close") {
    const windowId = Number(payload.window_id);
    if (!browser.windows || typeof browser.windows.remove !== "function") {
      postNative({
        type: "window_close_result",
        request_id: reqId,
        window_id: windowId,
        closed: false,
        error: "windows_api_unavailable",
        ts_ms: Date.now(),
      });
      return;
    }
    await browser.windows.remove(windowId);
    postNative({
      type: "window_close_result",
      request_id: reqId,
      window_id: windowId,
      closed: true,
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "get_computed_style") {
    const tabId = await resolveTargetTabId();
    if (tabId === null) {
      postNative({
        type: "computed_style_result",
        request_id: reqId,
        tab_id: null,
        result: null,
        error: "no_target_tab",
        ts_ms: Date.now(),
      });
      return;
    }
    const result = await browser.tabs.sendMessage(tabId, {
      type: "hagibis_get_computed_style",
      selector: payload.selector,
      properties: payload.properties,
    });
    postNative({
      type: "computed_style_result",
      request_id: reqId,
      tab_id: tabId,
      result,
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "dispatch_synthetic_event") {
    const tabId = await resolveTargetTabId();
    if (tabId === null) {
      postNative({
        type: "synthetic_event_result",
        request_id: reqId,
        tab_id: null,
        result: null,
        error: "no_target_tab",
        ts_ms: Date.now(),
      });
      return;
    }
    const result = await browser.tabs.sendMessage(tabId, {
      ...payload,
      type: "hagibis_dispatch_synthetic_event",
    });
    postNative({
      type: "synthetic_event_result",
      request_id: reqId,
      tab_id: tabId,
      result,
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "get_semantic_dom") {
    const tabId = await resolveTargetTabId();
    if (tabId === null) {
      postNative({
        type: "semantic_dom_result",
        request_id: reqId,
        tab_id: null,
        result: null,
        error: "no_target_tab",
        ts_ms: Date.now(),
      });
      return;
    }
    const result = await browser.tabs.sendMessage(tabId, {
      type: "hagibis_get_semantic_dom",
      max_nodes: payload.max_nodes,
    });
    postNative({
      type: "semantic_dom_result",
      request_id: reqId,
      tab_id: tabId,
      result,
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "set_network_mock") {
    const tabId = await resolveTargetTabId();
    if (tabId === null) {
      postNative({
        type: "network_mock_result",
        request_id: reqId,
        tab_id: null,
        result: null,
        error: "no_target_tab",
        ts_ms: Date.now(),
      });
      return;
    }
    const result = await browser.tabs.sendMessage(tabId, {
      type: "hagibis_set_network_mock",
      mock: payload.mock || payload,
    });
    postNative({
      type: "network_mock_result",
      request_id: reqId,
      tab_id: tabId,
      result,
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "clear_network_mocks") {
    const tabId = await resolveTargetTabId();
    if (tabId === null) {
      postNative({
        type: "network_mock_result",
        request_id: reqId,
        tab_id: null,
        result: null,
        error: "no_target_tab",
        ts_ms: Date.now(),
      });
      return;
    }
    const result = await browser.tabs.sendMessage(tabId, {
      type: "hagibis_clear_network_mocks",
    });
    postNative({
      type: "network_mock_result",
      request_id: reqId,
      tab_id: tabId,
      result,
      ts_ms: Date.now(),
    });
    return;
  }

  if (INTERNAL_KERNEL_COMMANDS.has(cmd)) {
    const activeTab = await getActiveTabSafe();
    const tId = (payload && payload.tab_id !== undefined && payload.tab_id !== null && payload.tab_id !== "")
      ? Number(payload.tab_id)
      : (activeTab ? activeTab.id : null);
    const result = await executeInternalKernelCommand(cmd, payload, activeTab, tId);
    postNative({
      type: "kernel_cmd_result",
      command: cmd,
      request_id: reqId,
      result,
      ts_ms: Date.now(),
    });
    return;
  }
}

function sendHostRpc(rpcType, params) {
  return new Promise((resolve) => {
    if (!nativePort) {
      connectNativeHost();
    }
    if (!nativePort) {
      resolve({ ok: false, error: "native_host_unavailable" });
      return;
    }
    const reqId = `hrpc-${++hostRpcSeq}-${Date.now()}`;
    const timer = setTimeout(() => {
      pendingHostRpcs.delete(reqId);
      resolve({ ok: false, error: "host_rpc_timeout" });
    }, 3000);
    pendingHostRpcs.set(reqId, { resolve, timer });
    const sent = postNative({ ...(params || {}), type: rpcType, request_id: reqId });
    if (!sent) {
      clearTimeout(timer);
      pendingHostRpcs.delete(reqId);
      resolve({ ok: false, error: "post_failed" });
    }
  });
}

function matchNeckoRule(url, rule) {
  if (!rule || !rule.url_pattern) return false;
  const u = String(url || "");
  if (rule.is_regex) {
    try { return new RegExp(rule.url_pattern).test(u); } catch (_) { return false; }
  }
  return u.includes(rule.url_pattern);
}

function applyHeaderMutations(existingHeaders, mutations) {
  if (!Array.isArray(existingHeaders) || !mutations || typeof mutations !== "object") return existingHeaders;
  const out = existingHeaders.slice();
  for (const [k, v] of Object.entries(mutations)) {
    const lk = String(k).toLowerCase();
    const idx = out.findIndex((h) => h && String(h.name || "").toLowerCase() === lk);
    if (v === null || v === undefined || v === "") {
      if (idx >= 0) out.splice(idx, 1);
    } else if (idx >= 0) {
      out[idx] = { name: out[idx].name, value: String(v) };
    } else {
      out.push({ name: String(k), value: String(v) });
    }
  }
  return out;
}

function attachResponseBodyRewrite(requestId, findStr, replaceStr) {
  if (!browser.webRequest || typeof browser.webRequest.filterResponseData !== "function") return;
  let filter;
  try {
    filter = browser.webRequest.filterResponseData(requestId);
  } catch (_) {
    return;
  }
  const dec = typeof TextDecoder === "function" ? new TextDecoder("utf-8") : null;
  const enc = typeof TextEncoder === "function" ? new TextEncoder() : null;
  if (!dec || !enc) return;
  let totalBytes = 0;
  let overflow = false;
  const chunks = [];
  filter.ondata = (ev) => {
    const bytes = new Uint8Array(ev.data);
    totalBytes += bytes.byteLength;
    if (overflow || totalBytes > MAX_RESPONSE_FILTER_BYTES) {
      overflow = true;
      filter.write(bytes);
      return;
    }
    chunks.push(bytes);
  };
  filter.onstop = () => {
    if (!overflow && chunks.length > 0) {
      const merged = new Uint8Array(totalBytes);
      let off = 0;
      for (const c of chunks) { merged.set(c, off); off += c.byteLength; }
      const txt = dec.decode(merged);
      const next = txt.split(findStr).join(replaceStr);
      filter.write(enc.encode(next));
    }
    filter.close();
  };
  filter.onerror = () => { try { filter.disconnect(); } catch (_) {} };
}

function matchProxyRule(urlStr) {
  if (!proxyRules.length) return null;
  let host = "";
  try { host = new URL(String(urlStr || "")).hostname.toLowerCase(); } catch (_) { return null; }
  for (let i = proxyRules.length - 1; i >= 0; i--) {
    const r = proxyRules[i];
    const pat = String(r.host_pattern || "").toLowerCase();
    if (!pat) continue;
    if (pat === "*" || host === pat || host.endsWith(`.${pat}`) || host.includes(pat)) {
      if (r.type === "direct") return { type: "direct" };
      return { type: r.type || "http", host: r.host, port: Number(r.port || 8080) };
    }
  }
  return null;
}

async function executeInternalKernelCommand(cmd, p, tab, tabId) {
  const params = p && typeof p === "object" ? p : {};

  // 1. OS-level Firefox Process Tree & Memory Control (via Native Host /proc)
  if (cmd === "firefox_proc_list") return sendHostRpc("host_proc_list", {});
  if (cmd === "firefox_mem_pressure") return sendHostRpc("host_mem_pressure", {});
  if (cmd === "firefox_proc_nice") {
    return sendHostRpc("host_proc_nice", { pid: Number(params.pid || 0), nice: Number(params.nice ?? 10) });
  }
  if (cmd === "firefox_proc_terminate") {
    return sendHostRpc("host_proc_terminate", { pid: Number(params.pid || 0), force: Boolean(params.force) });
  }

  // 2. Necko Request-Level Intercept, Blocking, Headers & filterResponseData
  if (cmd === "net_rule_add") {
    const pat = String(params.url_pattern || "").trim();
    if (!pat) return { ok: false, error: "url_pattern_required" };
    if (neckoRules.length >= MAX_NECKO_RULES) neckoRules.shift();
    const rule = {
      id: `nr-${++ruleIdSeq}`,
      url_pattern: pat.slice(0, 512),
      is_regex: Boolean(params.is_regex),
      block: Boolean(params.block),
      req_headers: params.req_headers && typeof params.req_headers === "object" ? params.req_headers : null,
      resp_headers: params.resp_headers && typeof params.resp_headers === "object" ? params.resp_headers : null,
      rewrite_find: typeof params.rewrite_find === "string" ? params.rewrite_find.slice(0, 512) : "",
      rewrite_replace: typeof params.rewrite_replace === "string" ? params.rewrite_replace.slice(0, 2048) : "",
    };
    neckoRules.push(rule);
    return { ok: true, rule, count: neckoRules.length };
  }
  if (cmd === "net_rule_list") return { ok: true, count: neckoRules.length, rules: neckoRules.slice() };
  if (cmd === "net_rule_clear") {
    const cleared = neckoRules.length;
    neckoRules.length = 0;
    return { ok: true, cleared };
  }

  // 3. Multi-Account Sandbox Containers (contextualIdentities)
  if (cmd === "container_list") {
    if (!browser.contextualIdentities || typeof browser.contextualIdentities.query !== "function") {
      return { ok: false, error: "contextual_identities_unavailable" };
    }
    const list = await browser.contextualIdentities.query({});
    return { ok: true, containers: list };
  }
  if (cmd === "container_create") {
    if (!browser.contextualIdentities || typeof browser.contextualIdentities.create !== "function") {
      return { ok: false, error: "contextual_identities_unavailable" };
    }
    const name = String(params.name || "").trim();
    if (!name) return { ok: false, error: "container_name_required" };
    const created = await browser.contextualIdentities.create({
      name: name.slice(0, 64),
      color: String(params.color || "blue"),
      icon: String(params.icon || "fingerprint"),
    });
    return { ok: true, container: created };
  }
  if (cmd === "container_remove") {
    if (!browser.contextualIdentities || typeof browser.contextualIdentities.remove !== "function") {
      return { ok: false, error: "contextual_identities_unavailable" };
    }
    const csid = String(params.cookie_store_id || params.cookieStoreId || "").trim();
    if (!csid) return { ok: false, error: "cookie_store_id_required" };
    const removed = await browser.contextualIdentities.remove(csid);
    return { ok: true, removed };
  }
  if (cmd === "container_open_tab") {
    if (!browser.tabs || typeof browser.tabs.create !== "function") {
      return { ok: false, error: "tabs_api_unavailable" };
    }
    const csid = String(params.cookie_store_id || params.cookieStoreId || "").trim();
    if (!csid) return { ok: false, error: "cookie_store_id_required" };
    const createdTab = await browser.tabs.create({
      url: String(params.url || "about:blank"),
      cookieStoreId: csid,
      active: params.active !== false,
    });
    return { ok: true, tab: serializeTab(createdTab) };
  }

  // 4. Full Tab Process Lifecycle & 8 GB Memory Reclamation
  if (cmd === "tab_discard") {
    if (!browser.tabs || typeof browser.tabs.discard !== "function") {
      return { ok: false, error: "tab_discard_unavailable" };
    }
    if (params.all_background) {
      const allTabs = await browser.tabs.query({});
      const targets = allTabs
        .filter((t) => t && !t.active && !t.audible && !t.pinned && !t.discarded && typeof t.id === "number")
        .map((t) => t.id);
      if (targets.length > 0) await browser.tabs.discard(targets);
      return { ok: true, discarded_count: targets.length, discarded_ids: targets };
    }
    if (tabId === null) return { ok: false, error: "no_target_tab" };
    await browser.tabs.discard(tabId);
    return { ok: true, discarded_ids: [tabId] };
  }
  if (cmd === "tab_reload") {
    if (tabId === null || !browser.tabs || typeof browser.tabs.reload !== "function") {
      return { ok: false, error: "tab_reload_unavailable" };
    }
    await browser.tabs.reload(tabId, { bypassCache: Boolean(params.bypass_cache) });
    return { ok: true, tab_id: tabId, bypass_cache: Boolean(params.bypass_cache) };
  }
  if (cmd === "tab_duplicate") {
    if (tabId === null || !browser.tabs || typeof browser.tabs.duplicate !== "function") {
      return { ok: false, error: "tab_duplicate_unavailable" };
    }
    const dup = await browser.tabs.duplicate(tabId);
    return { ok: true, tab: serializeTab(dup) };
  }
  if (cmd === "tab_pin") {
    if (tabId === null) return { ok: false, error: "no_target_tab" };
    const updated = await browser.tabs.update(tabId, { pinned: Boolean(params.pinned) });
    return { ok: true, tab: serializeTab(updated) };
  }
  if (cmd === "tab_mute") {
    if (tabId === null) return { ok: false, error: "no_target_tab" };
    const updated = await browser.tabs.update(tabId, { muted: Boolean(params.muted) });
    return { ok: true, tab: serializeTab(updated) };
  }
  if (cmd === "tab_zoom") {
    if (tabId === null || !browser.tabs || typeof browser.tabs.setZoom !== "function") {
      return { ok: false, error: "tab_zoom_unavailable" };
    }
    const zf = Math.max(0.3, Math.min(5.0, Number(params.zoom_factor || 1.0)));
    await browser.tabs.setZoom(tabId, zf);
    return { ok: true, tab_id: tabId, zoom_factor: zf };
  }
  if (cmd === "tab_move") {
    if (tabId === null || !browser.tabs || typeof browser.tabs.move !== "function") {
      return { ok: false, error: "tab_move_unavailable" };
    }
    const moved = await browser.tabs.move(tabId, { index: Number(params.index ?? -1) });
    return { ok: true, moved };
  }
  if (cmd === "tab_save_pdf") {
    if (!browser.tabs || typeof browser.tabs.saveAsPDF !== "function") {
      return { ok: false, error: "tab_save_pdf_unavailable" };
    }
    const status = await browser.tabs.saveAsPDF(params.page_settings || {});
    return { ok: true, status };
  }

  // 5. Browsing Data & Cache Purge
  if (cmd === "browsing_data_clear") {
    if (!browser.browsingData || typeof browser.browsingData.remove !== "function") {
      return { ok: false, error: "browsing_data_unavailable" };
    }
    const opts = {};
    if (typeof params.since_ms === "number" && params.since_ms >= 0) opts.since = params.since_ms;
    if (Array.isArray(params.hostnames) && params.hostnames.length > 0) opts.hostnames = params.hostnames;
    const dataTypes = params.data_types && typeof params.data_types === "object"
      ? params.data_types
      : { cache: true, serviceWorkers: true };
    await browser.browsingData.remove(opts, dataTypes);
    return { ok: true, options: opts, data_types: dataTypes };
  }

  // 6. History & Sessions Chrono-Warp
  if (cmd === "history_search") {
    if (!browser.history || typeof browser.history.search !== "function") {
      return { ok: false, error: "history_api_unavailable" };
    }
    const items = await browser.history.search({
      text: String(params.query || ""),
      maxResults: Math.max(1, Math.min(100, Number(params.max_results || 20))),
    });
    return { ok: true, count: items.length, items };
  }
  if (cmd === "history_delete_url") {
    if (!browser.history || typeof browser.history.deleteUrl !== "function") {
      return { ok: false, error: "history_api_unavailable" };
    }
    const url = String(params.url || "").trim();
    if (!url) return { ok: false, error: "url_required" };
    await browser.history.deleteUrl({ url });
    return { ok: true, deleted_url: url };
  }
  if (cmd === "sessions_recent") {
    if (!browser.sessions || typeof browser.sessions.getRecentlyClosed !== "function") {
      return { ok: false, error: "sessions_api_unavailable" };
    }
    const recent = await browser.sessions.getRecentlyClosed({
      maxResults: Math.max(1, Math.min(25, Number(params.max_results || 10))),
    });
    return { ok: true, count: recent.length, sessions: recent };
  }
  if (cmd === "sessions_restore") {
    if (!browser.sessions || typeof browser.sessions.restore !== "function") {
      return { ok: false, error: "sessions_api_unavailable" };
    }
    const sid = params.session_id ? String(params.session_id) : undefined;
    const restored = await browser.sessions.restore(sid);
    return { ok: true, restored };
  }

  // 7. Add-ons / Extensions Inspector & Toggle (management)
  if (cmd === "addon_list") {
    if (!browser.management || typeof browser.management.getAll !== "function") {
      return { ok: false, error: "management_api_unavailable" };
    }
    const all = await browser.management.getAll();
    const addons = all.map((a) => ({
      id: a.id,
      name: a.name,
      version: a.version,
      enabled: Boolean(a.enabled),
      type: a.type,
      mayDisable: Boolean(a.mayDisable),
    }));
    return { ok: true, count: addons.length, addons };
  }
  if (cmd === "addon_set_enabled") {
    if (!browser.management || typeof browser.management.setEnabled !== "function") {
      return { ok: false, error: "management_api_unavailable" };
    }
    const id = String(params.id || "").trim();
    if (!id) return { ok: false, error: "addon_id_required" };
    const selfId = (browser.runtime && browser.runtime.id) || "hagibis-bridge@local.hagibis";
    if (id === selfId && params.enabled === false && !params.allow_self) {
      return { ok: false, error: "refused_self_disable" };
    }
    await browser.management.setEnabled(id, Boolean(params.enabled));
    return { ok: true, id, enabled: Boolean(params.enabled) };
  }

  // 8. Privacy, Dynamic Proxy Routing & Internal DNS
  if (cmd === "privacy_get") {
    if (!browser.privacy) return { ok: false, error: "privacy_api_unavailable" };
    const out = {};
    for (const [grp, name] of [
      ["network", "networkPredictionEnabled"],
      ["network", "peerConnectionEnabled"],
      ["websites", "cookieConfig"],
      ["websites", "trackingProtectionMode"],
      ["websites", "firstPartyIsolate"],
    ]) {
      try {
        if (browser.privacy[grp] && browser.privacy[grp][name] && typeof browser.privacy[grp][name].get === "function") {
          out[`${grp}.${name}`] = await browser.privacy[grp][name].get({});
        }
      } catch (_) {}
    }
    return { ok: true, settings: out };
  }
  if (cmd === "privacy_set") {
    if (!browser.privacy) return { ok: false, error: "privacy_api_unavailable" };
    const grp = String(params.group || "").trim();
    const key = String(params.key || "").trim();
    const setting = browser.privacy[grp] && browser.privacy[grp][key];
    if (!setting || typeof setting.set !== "function") {
      return { ok: false, error: `unknown_privacy_setting:${grp}.${key}` };
    }
    const ok = await setting.set({ value: params.value });
    return { ok: Boolean(ok), group: grp, key, value: params.value };
  }
  if (cmd === "proxy_rule_add") {
    const hostPat = String(params.host_pattern || "").trim();
    if (!hostPat) return { ok: false, error: "host_pattern_required" };
    if (proxyRules.length >= MAX_PROXY_RULES) proxyRules.shift();
    const pType = String(params.type || "direct").toLowerCase();
    const rule = {
      id: `pr-${++proxyRuleIdSeq}`,
      host_pattern: hostPat,
      type: ["http", "https", "socks", "socks4", "direct"].includes(pType) ? pType : "direct",
      host: params.host ? String(params.host) : "",
      port: Number(params.port || 0),
    };
    proxyRules.push(rule);
    return { ok: true, rule, count: proxyRules.length };
  }
  if (cmd === "proxy_rule_list") return { ok: true, count: proxyRules.length, rules: proxyRules.slice() };
  if (cmd === "proxy_rule_clear") {
    const cleared = proxyRules.length;
    proxyRules.length = 0;
    return { ok: true, cleared };
  }
  if (cmd === "dns_resolve") {
    if (!browser.dns || typeof browser.dns.resolve !== "function") {
      return { ok: false, error: "dns_api_unavailable" };
    }
    const hostname = String(params.hostname || "").trim();
    if (!hostname) return { ok: false, error: "hostname_required" };
    const flags = Array.isArray(params.flags) ? params.flags : ["canonical_name"];
    const record = await browser.dns.resolve(hostname, flags);
    return { ok: true, hostname, record };
  }

  // 9. Dynamic Content Scripts, CSS Injection & Download Control
  if (cmd === "script_register") {
    if (!browser.scripting || typeof browser.scripting.registerContentScripts !== "function") {
      return { ok: false, error: "scripting_register_unavailable" };
    }
    const spec = params.script && typeof params.script === "object" ? params.script : params;
    await browser.scripting.registerContentScripts([spec]);
    return { ok: true, id: spec.id || null };
  }
  if (cmd === "script_list") {
    if (!browser.scripting || typeof browser.scripting.getRegisteredContentScripts !== "function") {
      return { ok: false, error: "scripting_register_unavailable" };
    }
    const scripts = await browser.scripting.getRegisteredContentScripts();
    return { ok: true, count: scripts.length, scripts };
  }
  if (cmd === "script_unregister") {
    if (!browser.scripting || typeof browser.scripting.unregisterContentScripts !== "function") {
      return { ok: false, error: "scripting_register_unavailable" };
    }
    const ids = Array.isArray(params.ids) ? params.ids : (params.id ? [String(params.id)] : undefined);
    await browser.scripting.unregisterContentScripts(ids ? { ids } : undefined);
    return { ok: true, ids: ids || "all" };
  }
  if (cmd === "css_insert" || cmd === "css_remove") {
    if (tabId === null || !browser.scripting) return { ok: false, error: "scripting_css_unavailable" };
    const css = String(params.css || "");
    if (!css) return { ok: false, error: "css_required" };
    if (cmd === "css_insert") {
      await browser.scripting.insertCSS({ target: { tabId }, css });
    } else {
      await browser.scripting.removeCSS({ target: { tabId }, css });
    }
    return { ok: true, tab_id: tabId, bytes: css.length };
  }
  if (cmd === "download_start") {
    if (!browser.downloads || typeof browser.downloads.download !== "function") {
      return { ok: false, error: "downloads_api_unavailable" };
    }
    const dlUrl = String(params.url || "").trim();
    if (!/^https?:\/\//i.test(dlUrl)) {
      return { ok: false, error: "download_url_must_be_http_or_https" };
    }
    const dlOpts = { url: dlUrl };
    if (params.filename) dlOpts.filename = String(params.filename);
    const id = await browser.downloads.download(dlOpts);
    return { ok: true, download_id: id, url: dlUrl };
  }
  if (cmd === "download_control") {
    if (!browser.downloads) return { ok: false, error: "downloads_api_unavailable" };
    const id = Number(params.download_id);
    const op = String(params.op || "").toLowerCase();
    if (!Number.isFinite(id)) return { ok: false, error: "invalid_download_id" };
    if (op === "pause" && typeof browser.downloads.pause === "function") await browser.downloads.pause(id);
    else if (op === "resume" && typeof browser.downloads.resume === "function") await browser.downloads.resume(id);
    else if (op === "cancel" && typeof browser.downloads.cancel === "function") await browser.downloads.cancel(id);
    else return { ok: false, error: `unsupported_download_op:${op}` };
    return { ok: true, download_id: id, op };
  }

  return { ok: false, error: `unknown_kernel_cmd:${cmd}` };
}

async function getActiveTabSafe() {
  if (!browser.tabs || typeof browser.tabs.query !== "function") return null;
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  return tab || null;
}

function sendUiPing() {
  return new Promise((resolve) => {
    if (!nativePort) {
      connectNativeHost();
    }
    if (!nativePort) {
      resolve({ ok: false, error: "native_host_unavailable" });
      return;
    }
    const reqId = `ui-ping-${++uiPingSeq}-${Date.now()}`;
    const timer = setTimeout(() => {
      pendingUiPings.delete(reqId);
      resolve({ ok: false, error: "ping_timeout" });
    }, 2500);
    pendingUiPings.set(reqId, { resolve, timer });
    const sent = postNative({ type: "ping", request_id: reqId, client_ts_ms: Date.now() });
    if (!sent) {
      clearTimeout(timer);
      pendingUiPings.delete(reqId);
      resolve({ ok: false, error: "post_failed" });
    }
  });
}

async function runUiAction(action, params) {
  await loadSettings();
  const p = params && typeof params === "object" ? params : {};
  let tab = null;
  if (p.tab_id !== undefined && p.tab_id !== null && p.tab_id !== "") {
    const parsed = Number(p.tab_id);
    if (Number.isFinite(parsed) && browser.tabs && typeof browser.tabs.get === "function") {
      try { tab = await browser.tabs.get(parsed); } catch (_) {}
    }
  }
  if (!tab) tab = await getActiveTabSafe();
  const tabId = p.tab_id !== undefined && p.tab_id !== null && p.tab_id !== "" ? Number(p.tab_id) : (tab ? tab.id : null);

  if (action === "tab_list") {
    const tabs = await browser.tabs.query({});
    return { ok: true, tabs: tabs.map(serializeTab) };
  }
  if (action === "tab_activate") {
    const updated = await browser.tabs.update(Number(p.tab_id), { active: true });
    return { ok: true, tab: serializeTab(updated) };
  }
  if (action === "semantic_dom") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const result = await browser.tabs.sendMessage(tabId, {
      type: "hagibis_get_semantic_dom",
      max_nodes: Number(p.max_nodes || 120),
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "dom_query") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const result = await browser.tabs.sendMessage(tabId, {
      type: "hagibis_dom_query",
      selector: String(p.selector || "button, a, input"),
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "computed_style") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const result = await browser.tabs.sendMessage(tabId, {
      type: "hagibis_get_computed_style",
      selector: String(p.selector || "body"),
      properties: Array.isArray(p.properties) ? p.properties : undefined,
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "dispatch_event") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const result = await browser.tabs.sendMessage(tabId, {
      ...p,
      type: "hagibis_dispatch_synthetic_event",
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "exec_script") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    if (!browser.scripting || typeof browser.scripting.executeScript !== "function") {
      return { ok: false, error: "scripting_api_unavailable" };
    }
    const execRes = await executeUserScriptSafe(
      tabId,
      p.world === "MAIN" ? "MAIN" : "ISOLATED",
      String(p.code || "return document.title;"),
      Array.isArray(p.args) ? p.args : []
    );
    return execRes;
  }
  if (action === "export_state") {
    if (!tab || !tab.url) return { ok: false, error: "no_active_tab" };
    const cookies = browser.cookies ? await browser.cookies.getAll({ url: tab.url }) : [];
    const normalizedCookies = cookies.map((c) => ({ ...c, url: synthesizeCookieUrl(c) || tab.url }));
    let domState = null;
    try {
      domState = await sendTabMessageSafe(tab.id, { type: "hagibis_export_dom_state" });
    } catch (_) {}
    const snapshot = {
      type: "state_snapshot",
      source: "extension_ui",
      url: tab.url,
      cookies: normalizedCookies,
      dom_state: domState,
      ts_ms: Date.now(),
    };
    postNative(snapshot);
    return {
      ok: true,
      url: tab.url,
      cookie_count: normalizedCookies.length,
      local_storage_keys: domState && domState.localStorage ? Object.keys(domState.localStorage).length : 0,
      indexed_db_count: domState && domState.indexedDB ? Object.keys(domState.indexedDB).length : 0,
      form_fields: domState && domState.form && Array.isArray(domState.form.fields) ? domState.form.fields.length : 0,
      state: {
        url: tab.url,
        cookies: normalizedCookies,
        dom_state: domState,
        exported_at_ms: snapshot.ts_ms,
      },
    };
  }
  if (action === "hmr_reload") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const result = await browser.tabs.sendMessage(tabId, {
      type: "hagibis_hmr_apply",
      hmr_id: "manual",
      event_type: "js_reload",
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "set_network_mock") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const result = await browser.tabs.sendMessage(tabId, {
      type: "hagibis_set_network_mock",
      mock: p.mock || p,
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "clear_network_mocks") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const result = await browser.tabs.sendMessage(tabId, {
      type: "hagibis_clear_network_mocks",
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "send_page_context") {
    if (!tab || tabId === null) return { ok: false, error: "no_active_tab" };
    let sem = null;
    try {
      sem = await browser.tabs.sendMessage(tabId, { type: "hagibis_get_semantic_dom", max_nodes: 80 });
    } catch (_) {}
    postNative({
      type: "page_context",
      tab_id: tabId,
      url: tab.url || "",
      title: tab.title || "",
      semantic_dom: sem,
      ts_ms: Date.now(),
    });
    return {
      ok: true,
      sent: true,
      node_count: sem && Array.isArray(sem.nodes) ? sem.nodes.length : 0,
    };
  }
  if (action === "capture_screenshot") {
    if (!browser.tabs || typeof browser.tabs.captureVisibleTab !== "function") {
      return { ok: false, error: "capture_api_unavailable" };
    }
    const dataUrl = await browser.tabs.captureVisibleTab(null, { format: "png" });
    const byteLen = typeof dataUrl === "string" ? dataUrl.length : 0;
    if (p.send_native !== false) {
      postNative({
        type: "tab_screenshot",
        tab_id: tabId,
        url: tab ? tab.url || "" : "",
        data_url: dataUrl,
        byte_len: byteLen,
        ts_ms: Date.now(),
      });
    }
    return { ok: true, data_url: dataUrl, byte_len: byteLen };
  }
  if (action === "start_picker" || action === "stop_picker" || action === "highlight_selector") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const msgType = action === "start_picker"
      ? "hagibis_start_picker"
      : action === "stop_picker"
        ? "hagibis_stop_picker"
        : "hagibis_highlight_selector";
    const result = await browser.tabs.sendMessage(tabId, {
      type: msgType,
      selector: p.selector,
      duration_ms: p.duration_ms,
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "macro_start" || action === "macro_stop" || action === "macro_get" || action === "macro_replay") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const msgType = `hagibis_${action}`;
    const result = await browser.tabs.sendMessage(tabId, {
      type: msgType,
      steps: p.steps,
    });
    if (action === "macro_stop" && result && Array.isArray(result.steps) && result.steps.length > 0) {
      postNative({
        type: "macro_recorded",
        tab_id: tabId,
        url: tab ? tab.url || "" : "",
        steps: result.steps,
        ts_ms: Date.now(),
      });
    }
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "extract_intelligence") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const intelligence = await browser.tabs.sendMessage(tabId, {
      type: "hagibis_extract_intelligence",
    });
    if (p.send_native !== false) {
      postNative({
        type: "page_intelligence",
        tab_id: tabId,
        url: tab ? tab.url || "" : "",
        intelligence,
        ts_ms: Date.now(),
      });
    }
    return { ok: true, tab_id: tabId, intelligence };
  }
  if (action === "storage_inspect") {
    if (!tab || !tab.url) return { ok: false, error: "no_active_tab" };
    const cookies = browser.cookies ? await browser.cookies.getAll({ url: tab.url }) : [];
    const maskedCookies = cookies.map((c) => ({
      name: c.name,
      domain: c.domain,
      path: c.path,
      secure: Boolean(c.secure),
      httpOnly: Boolean(c.httpOnly),
      value: p.reveal === true ? c.value : "[MASKED]",
    }));
    let domState = null;
    try {
      domState = await browser.tabs.sendMessage(tab.id, { type: "hagibis_export_dom_state" });
    } catch (_) {}
    return {
      ok: true,
      url: tab.url,
      cookies: maskedCookies,
      localStorage_keys: domState && domState.localStorage ? Object.keys(domState.localStorage) : [],
      sessionStorage_keys: domState && domState.sessionStorage ? Object.keys(domState.sessionStorage) : [],
      indexedDB_dbs: domState && domState.indexedDB ? Object.keys(domState.indexedDB) : [],
      form_fields: domState && domState.form && Array.isArray(domState.form.fields) ? domState.form.fields.length : 0,
    };
  }
  if (action === "import_state_json") {
    const st = p.state && typeof p.state === "object" ? p.state : {};
    const cookies = Array.isArray(st.cookies) ? st.cookies : [];
    let importedCookies = 0;
    if (browser.cookies && typeof browser.cookies.set === "function") {
      for (const c of cookies) {
        const cookieUrl = synthesizeCookieUrl(c);
        if (!c || !cookieUrl || !c.name) continue;
        try {
          await browser.cookies.set({
            url: cookieUrl,
            name: c.name,
            value: String(c.value || ""),
            path: c.path || "/",
            secure: Boolean(c.secure),
            httpOnly: Boolean(c.httpOnly),
          });
          importedCookies += 1;
        } catch (_) {}
      }
    }
    if (tabId !== null && st.dom_state) {
      await sendTabMessageSafe(tabId, {
        type: "hagibis_import_dom_state",
        dom_state: st.dom_state,
      });
    }
    return { ok: true, cookies_imported: importedCookies, dom_restored: Boolean(st.dom_state) };
  }
  if (action === "clear_site_storage") {
    if (!tab || !tab.url) return { ok: false, error: "no_active_tab" };
    let removedCookies = 0;
    if (browser.cookies && typeof browser.cookies.getAll === "function" && typeof browser.cookies.remove === "function") {
      const cookies = await browser.cookies.getAll({ url: tab.url });
      for (const c of cookies) {
        try {
          await browser.cookies.remove({ url: tab.url, name: c.name });
          removedCookies += 1;
        } catch (_) {}
      }
    }
    let domRes = null;
    try {
      domRes = await browser.tabs.sendMessage(tab.id, { type: "hagibis_clear_site_storage" });
    } catch (_) {}
    return { ok: true, cookies_removed: removedCookies, dom: domRes };
  }
  if (action === "download_list") {
    if (!browser.downloads || typeof browser.downloads.search !== "function") {
      return { ok: false, error: "downloads_api_unavailable" };
    }
    const items = await browser.downloads.search({ limit: 15, orderBy: ["-startTime"] });
    return {
      ok: true,
      downloads: (items || []).map((d) => ({
        id: d.id,
        filename: d.filename,
        url: d.url,
        state: d.state,
        bytesReceived: d.bytesReceived,
        totalBytes: d.totalBytes,
      })),
    };
  }
  if (action === "bookmark_save") {
    if (!tab || !tab.url) return { ok: false, error: "no_active_tab" };
    if (!browser.bookmarks || typeof browser.bookmarks.create !== "function") {
      return { ok: false, error: "bookmarks_api_unavailable" };
    }
    let folderId = null;
    if (typeof browser.bookmarks.search === "function") {
      const found = await browser.bookmarks.search({ title: "Hagibis Captures" });
      const folder = (found || []).find((b) => !b.url);
      if (folder) folderId = folder.id;
    }
    if (!folderId) {
      const created = await browser.bookmarks.create({ title: "Hagibis Captures" });
      folderId = created ? created.id : null;
    }
    const bm = await browser.bookmarks.create({
      parentId: folderId || undefined,
      title: tab.title || tab.url,
      url: tab.url,
    });
    return { ok: true, bookmark: bm };
  }
  if (action === "ide_status" || action === "ide_kill_switch") {
    const baseUrl = assertLoopbackIdeUrl(bridgeState.settings.ideUrl);
    if (typeof fetch !== "function") return { ok: false, error: "fetch_unavailable" };
    const headers = { "Content-Type": "application/json" };
    if (bridgeState.settings.ideToken) {
      headers.Authorization = `Bearer ${bridgeState.settings.ideToken}`;
    }
    if (action === "ide_status") {
      const resp = await fetch(`${baseUrl}/api/cognitive/status`, { method: "GET", headers });
      const body = await resp.json().catch(() => ({}));
      return { ok: resp.ok, status: resp.status, data: body };
    }
    const resp = await fetch(`${baseUrl}/api/cognitive/kill_switch`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        engaged: Boolean(p.engaged),
        reason: String(p.reason || "firefox_extension"),
      }),
    });
    const body = await resp.json().catch(() => ({}));
    return { ok: resp.ok, status: resp.status, data: body };
  }
  if (action === "ide_models") {
    const modelBase = assertLoopbackIdeUrl(bridgeState.settings.modelUrl || DEFAULT_SETTINGS.modelUrl);
    const isOllamaPort = /:11434$/i.test(modelBase);
    if (isOllamaPort) {
      const resp = await fetch(`${modelBase}/api/tags`, { method: "GET" });
      const raw = await resp.json().catch(() => ({}));
      const list = Array.isArray(raw.models)
        ? raw.models.map((m) => ({
            id: m.name || m.model || "",
            provider: "ollama",
            size: m.size || 0,
          })).filter((m) => m.id)
        : [];
      const active = bridgeState.settings.selectedModel || (list[0] ? list[0].id : "");
      return {
        ok: resp.ok,
        status: resp.status,
        source: "ollama",
        endpoint: modelBase,
        data: { active_model: active, models: list },
      };
    }
    const headers = {};
    if (bridgeState.settings.ideToken) {
      headers.Authorization = `Bearer ${bridgeState.settings.ideToken}`;
    }
    const resp = await fetch(`${modelBase}/api/models`, { method: "GET", headers });
    const data = await resp.json().catch(() => ({}));
    return { ok: resp.ok, status: resp.status, source: "web_ide", endpoint: modelBase, data };
  }
  if (action === "ide_select_model") {
    const modelBase = assertLoopbackIdeUrl(bridgeState.settings.modelUrl || DEFAULT_SETTINGS.modelUrl);
    const chosen = String(p.model || "").trim();
    if (!chosen) return { ok: false, error: "empty_model" };
    await saveSettings({ selectedModel: chosen });
    const isOllamaPort = /:11434$/i.test(modelBase);
    if (isOllamaPort) {
      // Best-effort sync to Web IDE if running, never failing Ollama selection when IDE is closed
      try {
        const ideBase = assertLoopbackIdeUrl(bridgeState.settings.ideUrl);
        const headers = { "Content-Type": "application/json" };
        if (bridgeState.settings.ideToken) headers.Authorization = `Bearer ${bridgeState.settings.ideToken}`;
        await fetch(`${ideBase}/api/model/select`, {
          method: "POST",
          headers,
          body: JSON.stringify({ model: chosen, provider: p.provider || "ollama" }),
        });
      } catch (_) {}
      return {
        ok: true,
        status: 200,
        source: "ollama",
        endpoint: modelBase,
        data: { ok: true, active_model: chosen, provider: p.provider || "ollama" },
      };
    }
    const headers = { "Content-Type": "application/json" };
    if (bridgeState.settings.ideToken) {
      headers.Authorization = `Bearer ${bridgeState.settings.ideToken}`;
    }
    const resp = await fetch(`${modelBase}/api/model/select`, {
      method: "POST",
      headers,
      body: JSON.stringify({ model: chosen, provider: p.provider ? String(p.provider).trim() : undefined }),
    });
    const data = await resp.json().catch(() => ({}));
    return { ok: resp.ok, status: resp.status, source: "web_ide", endpoint: modelBase, data };
  }
  if (action === "pipeline_step") {
    const baseUrl = assertLoopbackIdeUrl(bridgeState.settings.ideUrl);
    const headers = { "Content-Type": "application/json" };
    if (bridgeState.settings.ideToken) {
      headers.Authorization = `Bearer ${bridgeState.settings.ideToken}`;
    }
    const stage = String(p.stage || "L16").trim().toUpperCase();
    const resp = await fetch(`${baseUrl}/api/cognitive/pipeline/step`, {
      method: "POST",
      headers,
      body: JSON.stringify({ layer: stage, stage }),
    });
    const data = await resp.json().catch(() => ({}));
    return { ok: resp.ok, status: resp.status, stage, data };
  }
  if (action === "ask_hagibis") {
    const prompt = String(p.prompt || "").trim();
    if (!prompt) return { ok: false, error: "empty_prompt" };
    const url = tab ? tab.url || "" : "";
    const title = tab ? tab.title || "" : "";
    postNative({ type: "ai_prompt", prompt, url, title, ts_ms: Date.now() });
    if (p.use_ide !== false && typeof fetch === "function") {
      try {
        const modelBase = assertLoopbackIdeUrl(bridgeState.settings.modelUrl || DEFAULT_SETTINGS.modelUrl);
        if (/:11434$/i.test(modelBase)) {
          const model = String(p.model || bridgeState.settings.selectedModel || DEFAULT_SETTINGS.selectedModel).trim();
          const content = url ? `[Page: ${url}]\n${prompt}` : prompt;
          const resp = await fetch(`${modelBase}/api/chat`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              model,
              messages: [{ role: "user", content }],
              stream: false,
              keep_alive: "2m",
            }),
          });
          if (resp.ok) {
            const data = await resp.json().catch(() => ({}));
            return { ok: true, mode: "ollama", model, endpoint: modelBase, data };
          }
        }
      } catch (_) {}
      try {
        const baseUrl = assertLoopbackIdeUrl(bridgeState.settings.ideUrl);
        const headers = { "Content-Type": "application/json" };
        if (bridgeState.settings.ideToken) {
          headers.Authorization = `Bearer ${bridgeState.settings.ideToken}`;
        }
        const chatBody = { prompt, context_url: url };
        if (p.context) chatBody.context = String(p.context).slice(0, 8192);
        if (p.model) chatBody.model = String(p.model).trim();
        const resp = await fetch(`${baseUrl}/api/chat`, {
          method: "POST",
          headers,
          body: JSON.stringify(chatBody),
        });
        if (resp.ok) {
          const data = await resp.json().catch(() => ({}));
          return { ok: true, mode: "web_ide", data };
        }
      } catch (_) {}
    }
    return { ok: true, mode: "native_relay", queued: true };
  }
  if (action === "apply_domain_rules") {
    if (!tab || tabId === null) return { ok: false, error: "no_active_tab" };
    return applyDomainRulesForTab(tabId, tab.url || "");
  }
  if (INTERNAL_KERNEL_COMMANDS.has(action)) {
    return executeInternalKernelCommand(action, p, tab, tabId);
  }
  return { ok: false, error: `unknown_action:${action}` };
}

function getUiStatusSnapshot() {
  const version = (browser.runtime && typeof browser.runtime.getManifest === "function")
    ? browser.runtime.getManifest().version
    : "0.2.0";
  return {
    ok: true,
    connected: Boolean(nativePort) && bridgeState.connected,
    native_port_open: Boolean(nativePort),
    host_name: NATIVE_HOST,
    host_pid: bridgeState.hostPid,
    protocol_version: PROTOCOL_VERSION,
    version,
    queued_events: pendingEvents.length,
    last_pong_ms: bridgeState.lastPongMs,
    last_rtt_ms: bridgeState.lastRttMs,
    recent_events: bridgeState.recentEvents.slice(0, MAX_UI_EVENTS),
    settings: bridgeState.settings,
  };
}

browser.runtime.onMessage.addListener((msg, sender) => {
  if (!msg || typeof msg !== "object") return;
  if (msg.hagibis_event) {
    if (!isStreamAllowedBySettings(msg.hagibis_event)) {
      return;
    }
    postNative({
      type: msg.hagibis_event,
      tab_id: sender.tab ? sender.tab.id : null,
      url: sender.url || (sender.tab ? sender.tab.url : ""),
      ts_ms: Date.now(),
      data: msg.data || {},
    });
    return;
  }
  if (msg.type === "hagibis_ui_get_status") {
    return Promise.resolve(getUiStatusSnapshot());
  }
  if (msg.type === "hagibis_ui_ping") {
    return sendUiPing();
  }
  if (msg.type === "hagibis_ui_reconnect") {
    reconnectDelayMs = 1000;
    if (nativePort) {
      try { nativePort.disconnect(); } catch (_) {}
      nativePort = null;
    }
    connectNativeHost();
    return Promise.resolve(getUiStatusSnapshot());
  }
  if (msg.type === "hagibis_ui_clear_events") {
    bridgeState.recentEvents.length = 0;
    return Promise.resolve({ ok: true });
  }
  if (msg.type === "hagibis_ui_save_settings") {
    return saveSettings(msg.settings).then((settings) => ({ ok: true, settings }));
  }
  if (msg.type === "hagibis_ui_run_action") {
    return runUiAction(String(msg.action || ""), msg.params || {}).catch((err) => ({
      ok: false,
      error: String(err && err.message ? err.message : err),
    }));
  }
});

browser.webRequest.onBeforeRequest.addListener(
  (details) => {
    pendingRequests.set(details.requestId, { t0: Date.now(), url: details.url, method: details.method });
    if (pendingRequests.size > 512) {
      const oldestKey = pendingRequests.keys().next().value;
      pendingRequests.delete(oldestKey);
    }
  },
  { urls: ["http://*/*", "https://*/*"] }
);

browser.webRequest.onCompleted.addListener(
  (details) => {
    const start = pendingRequests.get(details.requestId);
    pendingRequests.delete(details.requestId);
    if (details.statusCode >= 400) {
      postNative({
        type: "network_failure",
        url: details.url,
        method: details.method,
        status_code: details.statusCode,
        duration_ms: start ? Date.now() - start.t0 : 0,
        tab_id: details.tabId,
      });
    }
  },
  { urls: ["http://*/*", "https://*/*"] }
);

browser.webRequest.onErrorOccurred.addListener(
  (details) => {
    const start = pendingRequests.get(details.requestId);
    pendingRequests.delete(details.requestId);
    postNative({
      type: "network_failure",
      url: details.url,
      method: details.method,
      status_code: 0,
      error_text: details.error,
      duration_ms: start ? Date.now() - start.t0 : 0,
      tab_id: details.tabId,
    });
  },
  { urls: ["http://*/*", "https://*/*"] }
);

// Register blocking Necko interceptors (guarded for non-blocking test mocks)
try {
  browser.webRequest.onBeforeRequest.addListener(
    (details) => {
      if (neckoRules.length === 0) return;
      for (const r of neckoRules) {
        if (!matchNeckoRule(details.url, r)) continue;
        if (r.block) {
          postNative({ type: "network_blocked", url: details.url, rule_id: r.id, tab_id: details.tabId, ts_ms: Date.now() });
          return { cancel: true };
        }
        if (r.rewrite_find) {
          attachResponseBodyRewrite(details.requestId, r.rewrite_find, r.rewrite_replace || "");
        }
      }
    },
    { urls: ["http://*/*", "https://*/*"] },
    ["blocking"]
  );
} catch (_) {}

if (browser.webRequest && browser.webRequest.onBeforeSendHeaders) {
  try {
    browser.webRequest.onBeforeSendHeaders.addListener(
      (details) => {
        if (neckoRules.length === 0 || !details.requestHeaders) return;
        let headers = details.requestHeaders;
        let changed = false;
        for (const r of neckoRules) {
          if (r.req_headers && matchNeckoRule(details.url, r)) {
            headers = applyHeaderMutations(headers, r.req_headers);
            changed = true;
          }
        }
        if (changed) return { requestHeaders: headers };
      },
      { urls: ["http://*/*", "https://*/*"] },
      ["blocking", "requestHeaders"]
    );
  } catch (_) {}
}

if (browser.webRequest && browser.webRequest.onHeadersReceived) {
  try {
    browser.webRequest.onHeadersReceived.addListener(
      (details) => {
        if (neckoRules.length === 0 || !details.responseHeaders) return;
        let headers = details.responseHeaders;
        let changed = false;
        for (const r of neckoRules) {
          if (r.resp_headers && matchNeckoRule(details.url, r)) {
            headers = applyHeaderMutations(headers, r.resp_headers);
            changed = true;
          }
        }
        if (changed) return { responseHeaders: headers };
      },
      { urls: ["http://*/*", "https://*/*"] },
      ["blocking", "responseHeaders"]
    );
  } catch (_) {}
}

if (browser.proxy && browser.proxy.onRequest && typeof browser.proxy.onRequest.addListener === "function") {
  try {
    browser.proxy.onRequest.addListener(
      (details) => matchProxyRule(details.url),
      { urls: ["http://*/*", "https://*/*"] }
    );
  } catch (_) {}
}

if (browser.tabs && browser.tabs.onCreated) {
  browser.tabs.onCreated.addListener((tab) => {
    if (!isStreamAllowedBySettings("tab_created")) return;
    postNative({
      type: "tab_created",
      tab_id: tab ? tab.id : null,
      window_id: tab ? tab.windowId : null,
      index: tab ? tab.index : null,
      active: Boolean(tab && tab.active),
      url: tab && tab.url ? tab.url : "",
      title: tab && tab.title ? tab.title : "",
      status: tab && tab.status ? tab.status : "",
      ts_ms: Date.now(),
    });
  });
}

if (browser.tabs && browser.tabs.onRemoved) {
  browser.tabs.onRemoved.addListener((tabId, removeInfo) => {
    if (!isStreamAllowedBySettings("tab_removed")) return;
    postNative({
      type: "tab_removed",
      tab_id: tabId,
      window_id: removeInfo ? removeInfo.windowId : null,
      is_window_closing: Boolean(removeInfo && removeInfo.isWindowClosing),
      ts_ms: Date.now(),
    });
  });
}

if (browser.tabs && browser.tabs.onActivated) {
  browser.tabs.onActivated.addListener((activeInfo) => {
    if (!isStreamAllowedBySettings("tab_activated")) return;
    postNative({
      type: "tab_activated",
      tab_id: activeInfo ? activeInfo.tabId : null,
      window_id: activeInfo ? activeInfo.windowId : null,
      previous_tab_id: activeInfo && activeInfo.previousTabId !== undefined ? activeInfo.previousTabId : null,
      ts_ms: Date.now(),
    });
  });
}

if (browser.tabs && browser.tabs.onUpdated) {
  browser.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (
      !changeInfo ||
      (!Object.prototype.hasOwnProperty.call(changeInfo, "status") &&
        !Object.prototype.hasOwnProperty.call(changeInfo, "url") &&
        !Object.prototype.hasOwnProperty.call(changeInfo, "title"))
    ) {
      return;
    }
    postNative({
      type: "tab_updated",
      tab_id: tabId,
      change: changeInfo,
      url: tab && tab.url ? tab.url : "",
      title: tab && tab.title ? tab.title : "",
      status: tab && tab.status ? tab.status : "",
      ts_ms: Date.now(),
    });
  });
}

if (browser.webNavigation && browser.webNavigation.onCommitted) {
  browser.webNavigation.onCommitted.addListener((details) => {
    if (!isStreamAllowedBySettings("webnav_committed")) return;
    postNative({
      type: "webnav_committed",
      tab_id: details.tabId,
      frame_id: details.frameId,
      url: details.url || "",
      transition_type: details.transitionType || "",
      ts_ms: Date.now(),
    });
  });
}

if (browser.webNavigation && browser.webNavigation.onCompleted) {
  browser.webNavigation.onCompleted.addListener((details) => {
    if (isStreamAllowedBySettings("webnav_completed")) {
      postNative({
        type: "webnav_completed",
        tab_id: details.tabId,
        frame_id: details.frameId,
        url: details.url || "",
        ts_ms: Date.now(),
      });
    }
    if (details.frameId === 0 && bridgeState.settings.domainRules.length > 0) {
      applyDomainRulesForTab(details.tabId, details.url || "").catch(() => {});
    }
  });
}

if (browser.webNavigation && browser.webNavigation.onErrorOccurred) {
  browser.webNavigation.onErrorOccurred.addListener((details) => {
    postNative({
      type: "webnav_error",
      tab_id: details.tabId,
      frame_id: details.frameId,
      url: details.url || "",
      error: details.error || "",
      ts_ms: Date.now(),
    });
  });
}

function installContextMenus() {
  if (!browser.contextMenus || typeof browser.contextMenus.create !== "function") return;
  try {
    if (typeof browser.contextMenus.removeAll === "function") {
      Promise.resolve(browser.contextMenus.removeAll())
        .then(() => createMenuItems())
        .catch(() => createMenuItems());
    } else {
      createMenuItems();
    }
  } catch (_) {}
}

function createMenuItems() {
  try {
    browser.contextMenus.create({
      id: "hagibis-root",
      title: "Hagibis AI Bridge",
      contexts: ["all"],
    });
    browser.contextMenus.create({
      id: "hagibis-send-selection",
      parentId: "hagibis-root",
      title: "Send Selection to Hagibis",
      contexts: ["selection"],
    });
    browser.contextMenus.create({
      id: "hagibis-send-semantic",
      parentId: "hagibis-root",
      title: "Send Page Semantic DOM to Hagibis",
      contexts: ["page", "frame"],
    });
    browser.contextMenus.create({
      id: "hagibis-export-state",
      parentId: "hagibis-root",
      title: "Export Tab State to Hagibis",
      contexts: ["page"],
    });
    browser.contextMenus.create({
      id: "hagibis-open-sidebar",
      parentId: "hagibis-root",
      title: "Open Hagibis Symbiosis Sidebar",
      contexts: ["all"],
    });
    browser.contextMenus.create({
      id: "hagibis-pick-element",
      parentId: "hagibis-root",
      title: "Pick Element for Hagibis",
      contexts: ["all"],
    });
    browser.contextMenus.create({
      id: "hagibis-capture-shot",
      parentId: "hagibis-root",
      title: "Capture Screenshot for Hagibis",
      contexts: ["page"],
    });
  } catch (_) {}
}

if (browser.contextMenus && browser.contextMenus.onClicked) {
  browser.contextMenus.onClicked.addListener((info, tab) => {
    if (info.menuItemId === "hagibis-send-selection") {
      postNative({
        type: "selection_context",
        tab_id: tab ? tab.id : null,
        url: info.pageUrl || (tab ? tab.url : ""),
        selection_text: String(info.selectionText || "").slice(0, 8192),
        ts_ms: Date.now(),
      });
    } else if (info.menuItemId === "hagibis-send-semantic") {
      runUiAction("send_page_context", { tab_id: tab ? tab.id : null }).catch(() => {});
    } else if (info.menuItemId === "hagibis-export-state") {
      runUiAction("export_state", { tab_id: tab ? tab.id : null }).catch(() => {});
    } else if (info.menuItemId === "hagibis-open-sidebar") {
      if (browser.sidebarAction && typeof browser.sidebarAction.open === "function") {
        browser.sidebarAction.open().catch(() => {});
      }
    } else if (info.menuItemId === "hagibis-pick-element") {
      runUiAction("start_picker", { tab_id: tab ? tab.id : null }).catch(() => {});
    } else if (info.menuItemId === "hagibis-capture-shot") {
      runUiAction("capture_screenshot", { tab_id: tab ? tab.id : null, send_native: true }).catch(() => {});
    }
  });
}

if (browser.downloads && browser.downloads.onChanged) {
  browser.downloads.onChanged.addListener((delta) => {
    postNative({
      type: "download_changed",
      download_id: delta ? delta.id : null,
      state: delta && delta.state ? delta.state.current : null,
      ts_ms: Date.now(),
    });
  });
}

if (browser.omnibox && browser.omnibox.onInputChanged) {
  const OMNIBOX_SUGGESTIONS = [
    { content: "ping", description: "hgb ping — Ping Native Messaging host" },
    { content: "ide", description: "hgb ide — Open Hagibis Web IDE" },
    { content: "dom", description: "hgb dom — Extract semantic viewport DOM" },
    { content: "md", description: "hgb md — Extract Markdown / tables / A11y" },
    { content: "pick", description: "hgb pick — Activate visual element picker" },
    { content: "shot", description: "hgb shot — Capture visible tab screenshot" },
    { content: "ask ", description: "hgb ask <prompt> — Ask Hagibis AI about active tab" },
  ];
  browser.omnibox.onInputChanged.addListener((text, suggest) => {
    const q = String(text || "").trim().toLowerCase();
    const hits = OMNIBOX_SUGGESTIONS.filter((s) => !q || s.content.includes(q) || s.description.toLowerCase().includes(q));
    try { suggest(hits); } catch (_) {}
  });
}

if (browser.omnibox && browser.omnibox.onInputEntered) {
  browser.omnibox.onInputEntered.addListener((text) => {
    const raw = String(text || "").trim();
    const lower = raw.toLowerCase();
    if (lower === "ping") {
      sendUiPing().catch(() => {});
    } else if (lower === "ide") {
      if (browser.tabs && browser.tabs.create) browser.tabs.create({ url: bridgeState.settings.ideUrl });
    } else if (lower === "dom") {
      runUiAction("send_page_context", {}).catch(() => {});
    } else if (lower === "md") {
      runUiAction("extract_intelligence", { send_native: true }).catch(() => {});
    } else if (lower === "pick") {
      runUiAction("start_picker", {}).catch(() => {});
    } else if (lower === "shot") {
      runUiAction("capture_screenshot", { send_native: true }).catch(() => {});
    } else if (lower.startsWith("ask ")) {
      runUiAction("ask_hagibis", { prompt: raw.slice(4).trim(), use_ide: true }).catch(() => {});
    } else if (raw) {
      runUiAction("ask_hagibis", { prompt: raw, use_ide: true }).catch(() => {});
    }
  });
}

browser.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
browser.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === KEEPALIVE_ALARM) {
    if (!nativePort) connectNativeHost();
    else postNative({ type: "ping" });
  }
});

loadSettings();
installContextMenus();
updateActionBadge(false);
connectNativeHost();
